// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! JIT。意味論を IR に記録し、x86-64 の機械語にして実行する。
//!
//! 設計は docs/architecture/execution.md。インタプリタはオラクルとして残り、
//! JIT の実行はブロックの境界ごとに同じ CPU 状態・メモリを与える
//! ことを差分試験 `heavy_jit_diff` が確かめる。
//!
//! ```text
//! entry pc ──> Translate::key ──> blocks hit ──> 機械語
//!                  │ miss
//!                  └─> hot[pc] += 1 ──> 閾値未満 ──> IR 解釈
//!                                      閾値到達 ──> Translate::record
//!                                                  ──> optimize ──> compile
//! ```

// unsafe 許可クレート（docs/architecture/workspace.md「`unsafe` の扱い」）。
// 生成した機械語を実行するため。
#![allow(unsafe_code)]

pub mod ctx;
// ホストのバックエンドはホストの ISA ごとのモジュールに閉じる
// （docs/architecture/host.md）。生成コードは sysv64 呼出し規約で `rt`
// の関数を呼ぶので、x86-64 の Unix 系ホストだけが機械語を持てる。
#[cfg(all(unix, target_arch = "x86_64"))]
mod rt;
pub use rt::rt_counts_dump;
#[cfg(all(unix, target_arch = "x86_64"))]
mod x64;

/// ホストのバックエンド。対応ホストでは `x64`、それ以外では
/// コンパイルが常に失敗するスタブになり、ブロックは IR 解釈で走る。
#[cfg(all(unix, target_arch = "x86_64"))]
use x64 as backend;

/// バックエンドのないホスト向けのスタブ。`Compiled` は決して
/// 作られないので `Jit` の機械語の経路には入らない。
#[cfg(not(all(unix, target_arch = "x86_64")))]
mod backend {
    use polyisa_ir::Recorded;

    use crate::ctx::RtCtx;

    /// 対応ホストのバックエンドがないため作られないブロック。
    pub struct Compiled;

    impl Compiled {
        /// 実体がないため呼ばれない。
        ///
        /// # 安全性
        /// `Compiled` を得る経路がない。
        pub unsafe fn call(&self, _ctx: *mut RtCtx) {}
    }

    /// 対応ホストのバックエンドがないため常に `None`。
    pub fn compile(_rec: &Recorded) -> Option<Compiled> {
        None
    }
}

use std::collections::{HashMap, HashSet};

/// u64 キー用の軽量ハッシュ。std の SipHash はブロック検索の
/// ホットパスで大きな固定費になるため、乗算 1 回で済ませる。
/// キーは pc ベースで無害（ adversarial な入力は来ない）。
#[derive(Clone, Default)]
struct FastHasher(u64);

impl core::hash::Hasher for FastHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0 ^ v).wrapping_mul(0x0100_0000_01b3);
    }
}

impl core::hash::BuildHasher for FastHasher {
    type Hasher = FastHasher;
    fn build_hasher(&self) -> FastHasher {
        FastHasher(0)
    }
}

type FastMap<K, V> = HashMap<K, V, FastHasher>;

/// secondary cache の総エントリ数上限。実行可能メモリが無制限に
/// 増えないよう止める。超えた分は単に登録しない（従来どおり毎回
/// 翻訳するだけで正しさには無関係）。
// Gap: GAP-0102
fn sec_cap() -> usize {
    static V: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *V.get_or_init(|| {
        std::env::var("POLYISA_JIT_SECCAP")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(262_144)
    })
}

/// `mem` の `start..end` を fetch アクセスで読んで FNV-1a で
/// ハッシュする。読めない範囲があれば `None`（その候補は外れ扱い）。
fn hash_fetch(mem: &polyisa_mem::AddressSpace, start: u64, end: u64) -> Option<u64> {
    const ACC: polyisa_mem::Access = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Natural,
        kind: polyisa_mem::AccessKind::Fetch,
    };
    if end <= start {
        return None;
    }
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    let mut buf = [0u8; 256];
    let mut a = start;
    while a < end {
        let n = ((end - a) as usize).min(buf.len());
        mem.read(polyisa_mem::VirtAddr(a), &mut buf[..n], ACC)
            .ok()?;
        for &x in &buf[..n] {
            h = (h ^ u64::from(x)).wrapping_mul(0x0100_0000_01b3);
        }
        a += n as u64;
    }
    Some(h)
}

use polyisa_engine::interp::InterpBackend;
use polyisa_ir::{IrOutcome, Recorded};
use polyisa_sem::GuestException;

pub use ctx::{RtCtx, read_exc, write_exc};

/// ブロック実行の終わり方。`IrOutcome` と形を揃える。
#[derive(Clone, Debug)]
pub enum BlockExit {
    /// 次の fetch 先。
    Next(u64),
    /// 例外で抜けた。`pc` は例外を起こした命令、`next` はその直後。
    Raise {
        e: GuestException,
        pc: u64,
        next: u64,
    },
    /// 未実装の操作に当たった。
    Unimpl { pc: u64 },
}

impl From<IrOutcome> for BlockExit {
    fn from(o: IrOutcome) -> Self {
        match o {
            IrOutcome::Next(pc) => Self::Next(pc),
            IrOutcome::Raise { e, pc, next } => Self::Raise { e, pc, next },
            IrOutcome::Unimpl { pc } => Self::Unimpl { pc },
        }
    }
}

/// `record` が定数として埋め込んだ fs/gs ベース（使ったものだけ）。
/// secondary cache のエントリ条件に使う: 使っていないベースは鍵から
/// 外れるので、TLS 番地の違うスレッド間でも翻訳を共有できる。
#[derive(Clone, Copy, Debug, Default)]
pub struct SegUse {
    /// ブロックが FS 上書き付きアクセスで読んだベース。
    pub fs: Option<u64>,
    /// ブロックが GS 上書き付きアクセスで読んだベース。
    pub gs: Option<u64>,
}

/// ISA ごとの翻訳器。`key` はブロックの同一性（モードや FS ベースなど
/// 意味が変わる状況も含める）、`record` は `entry` からの直線ブロックを
/// `IrBackend` に記録して `Recorded` にする。
pub trait Translate {
    /// `pc` のブロックの同一性。
    fn key(&self, b: &InterpBackend, pc: u64) -> u64;
    /// `entry` から 1 ブロックを記録する。記録できない（境界から始まる
    /// 命令）なら `None`。返す前に `optimize` を掛けること。
    fn record(&self, b: &mut InterpBackend, entry: u64) -> Option<Recorded>;

    /// content-keyed secondary cache の鍵。`pc` と翻訳に影響する
    /// モード・機能・パラメータを畳む。世代・空間 ID・fs/gs は畳まない
    /// （fs/gs はエントリ側で照合する）。`None`（既定）は secondary
    /// cache を使わない。
    fn ckey(&self, _b: &InterpBackend, _pc: u64) -> Option<u64> {
        None
    }

    /// 現在の fs/gs ベース。secondary エントリの seg 条件と照合する。
    fn seg_bases(&self, _b: &InterpBackend) -> (u64, u64) {
        (0, 0)
    }

    /// 直前の `record` が埋め込んだ fs/gs（使った分だけ）。
    fn seg_used(&self) -> SegUse {
        SegUse::default()
    }
}

/// secondary cache のエントリ。`blocks` が世代・空間 ID で無効に
/// なるのに対し、こちらはブロックのバイト列のハッシュで引くので
/// execve やコード書き換えを跨いで翻訳を再利用できる。正しさの根拠:
/// 参照時に現在のメモリ内容からハッシュを取り直すので、内容が変われ
/// ば必ず外れて再翻訳される。
struct Sec {
    /// 記録が読んだ範囲の終端（`rec.fall`）。`entry` は鍵の pc。
    end: u64,
    /// 記録時の `entry..end` のバイト列ハッシュ。
    hash: u64,
    /// ブロックが埋め込んだ fs/gs ベース（使った分だけ）。
    fs: Option<u64>,
    gs: Option<u64>,
    /// ブロックの guest 命令数。
    insns: u32,
    /// 記録結果。機械語の再利用が効かない下位経路（IR 解釈）や
    /// verify の keep 用に残す。コンパイル済みになったら verify
    /// 以外では捨ててエントリを軽くする。`ircache`/`blocks` と
    /// `Rc` で共有して再エントリの複製を避ける。
    rec: Option<std::rc::Rc<polyisa_ir::Recorded>>,
    /// コンパイル済みなら機械語。`blocks` と `Rc` で共有する。
    code: Option<std::rc::Rc<backend::Compiled>>,
}

/// `blocks` の値型: 機械語・verify 用の記録・guest 命令数。
/// secondary cache とは `Rc` で機械語と記録を共有する。
type BlockCell = (
    std::rc::Rc<backend::Compiled>,
    Option<std::rc::Rc<polyisa_ir::Recorded>>,
    u32,
);

/// JIT 実行器。ブロックのキャッシュと呼び出し回数を持つ。
pub struct Jit {
    blocks: FastMap<u64, BlockCell>,
    /// 内容で索引する二次キャッシュ。鍵は `Translate::ckey`
    /// （pc + モード）。同一 pc に内容の違う翻訳が複数残りうる
    /// （自己書換え・fs/gs 違い）ので候補は Vec。
    secondary: FastMap<u64, Vec<Sec>>,
    /// secondary の総エントリ数。実行可能メモリが無制限に増えないよう
    /// 上限を設ける（`sec_cap`）。
    sec_len: usize,
    /// secondary のヒット/ミス（POLYISA_STATS 出力用）。
    sec_hit: u64,
    sec_miss: u64,
    /// 直近に実行したブロックの guest 命令数。連鎖の量子計算に使う。
    cur_insns: u32,
    /// まだコンパイルしていない入口の呼び出し数。
    hot: FastMap<u64, u32>,
    /// 記録できない入口（機械語にしないまま IR 解釈で走る）。
    cold: HashSet<u64>,
    /// コンパイルする閾値。
    threshold: u32,
    /// 機械語で走ったブロック数。
    ran: u64,
    /// 連結可能性の計測（POLYISA_CHAIN_MEASURE）。送出元 pc ごとの
    /// 前回遷移先。同一なら直接分岐相当で連結できる。
    chain_src: std::collections::HashMap<u64, u64>,
    chain_mono: u64,
    chain_poly: u64,
    /// IR 解釈で走ったブロック数。
    interp: u64,
    /// ironly モードの記録キャッシュ（compiled を使わない診断用）。
    ircache: FastMap<u64, std::rc::Rc<polyisa_ir::Recorded>>,
    /// invalidate の発行回数（診断）。
    ninv: u64,
    /// exec_block の呼び出し数（連鎖の先頭）。ran との比で平均連鎖長が出る。
    chains: u64,
    /// 全ブロックを IR 解釈と照合し、divergence で panic する試験
    /// モード。env の POLYISA_JIT_VERIFY はプロセス全体に効くが、
    /// これはインスタンス単位で、テストが明示的に有効化するためのもの。
    verify: bool,
}

impl Default for Jit {
    fn default() -> Self {
        Self::new()
    }
}

impl Jit {
    #[must_use]
    pub fn new() -> Self {
        Self {
            blocks: FastMap::default(),
            secondary: FastMap::default(),
            sec_len: 0,
            sec_hit: 0,
            sec_miss: 0,
            cur_insns: 1,
            hot: FastMap::default(),
            cold: HashSet::new(),
            threshold: std::env::var("POLYISA_JIT_THRESHOLD")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(64),
            ran: 0,
            interp: 0,
            chains: 0,
            chain_src: HashMap::new(),
            chain_mono: 0,
            chain_poly: 0,
            ircache: FastMap::default(),
            ninv: 0,
            verify: false,
        }
    }

    /// 連結可能性の集計（単形态・多形态の遷移回数）。
    #[must_use]
    pub fn chain_stats(&self) -> (u64, u64) {
        (self.chain_mono, self.chain_poly)
    }

    /// コンパイル閾値を変える（試験が 1 にして即コンパイルさせるため）。
    pub fn set_threshold(&mut self, n: u32) {
        self.threshold = n;
    }

    /// 全ブロックの実行を IR 解釈と照合し、divergence で panic する
    /// 試験モードを有効にする。遅いのでベンチでは使わない。
    /// compile 時の fast memory path 抑制はインスタンスを辿れない
    /// ためプロセス全域のフラグに倒す（診断用途では支障ない）。
    pub fn set_verify(&mut self, on: bool) {
        self.verify = on;
        if on {
            VERIFY_GLOBAL.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// コンパイル済みブロック数。
    #[must_use]
    pub fn compiled(&self) -> usize {
        self.blocks.len()
    }

    /// 機械語 / IR 解釈で走ったブロック数。
    #[must_use]
    pub fn stats(&self) -> (u64, u64) {
        (self.ran, self.interp)
    }

    /// secondary cache のヒット/ミス回数。
    #[must_use]
    pub fn sec_stats(&self) -> (u64, u64) {
        (self.sec_hit, self.sec_miss)
    }

    /// secondary cache のエントリ数。
    #[must_use]
    pub fn sec_entries(&self) -> usize {
        self.sec_len
    }

    /// exec_block 呼び出し数。ran/chains が平均連鎖長。
    #[must_use]
    pub fn chains(&self) -> u64 {
        self.chains
    }

    /// ブロックを全部捨てる（コードの書き込み・フォーク）。
    pub fn invalidate(&mut self) {
        self.ninv += 1;
        if std::env::var_os("POLYISA_JIT_INVLOG").is_some() {
            eprintln!("invalidate #{}", self.ninv);
        }
        self.blocks.clear();
        self.hot.clear();
        self.cold.clear();
        self.ircache.clear();
    }

    /// `env.backend` の上で `pc` のブロックを 1 つ実行し、さらに
    /// 出口のターゲットがコンパイル済みなら連結して続ける。
    /// 返り値は最後のブロックの出口と、実行したブロックの総数
    /// （連結分を含む。呼び出し側は steps にその数を足す）。
    /// 入口の命令が記録できないときは `None`（呼び出し側はインタプリタ
    /// で 1 命令進める）。
    ///
    /// 連結は lookup ベースのソフトウェア連結で、ターゲットごとに
    /// key を計算し直すので fs/gs ベースの変化にも正しい。上限は
    /// preemption と step 予算の粒度を保つためのもので、スピンする
    /// ブロック（自己ループ）でも連結が永久に回らないようにする。
    pub fn exec_block<T: Translate>(
        &mut self,
        b: &mut InterpBackend,
        t: &T,
        pc: u64,
    ) -> Option<(BlockExit, u64)> {
        self.chains += 1;
        let first = self.exec_one(b, t, pc)?;
        let mut exit = first;
        // 連鎖の予算は guest 命令数で計る。ブロック数だと最大 16 命令の
        // ブロックが 512 連なって scheduler の量子を大きく破壊するので
        // 実命令数に比例させる。既定は 512 命令。
        let budget = std::env::var("POLYISA_JIT_CHAIN_INSNS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(512);
        let mut total = u64::from(self.cur_insns.max(1));
        // 診断: POLYISA_JIT_NOCHAIN で連結を止める（trace 比較用）。
        let nochain = std::env::var_os("POLYISA_JIT_NOCHAIN").is_some();
        let prof = std::env::var_os("POLYISA_JIT_PROF").is_some();
        while total < budget && !nochain {
            let BlockExit::Next(target) = exit else {
                break;
            };
            let key = t.key(b, target);
            let Some((c, keep, insns)) = self.blocks.get(&key) else {
                break;
            };
            let insns = *insns;
            if prof {
                unsafe {
                    let t0 = core::arch::x86_64::_rdtsc();
                    let (x, inv) = run_verified(b, c, keep.as_deref(), self.verify);
                    let t1 = core::arch::x86_64::_rdtsc();
                    PROF_GUEST.fetch_add(t1 - t0, core::sync::atomic::Ordering::Relaxed);
                    self.ran += 1;
                    total += u64::from(insns.max(1));
                    if inv {
                        self.invalidate();
                    }
                    exit = x;
                }
            } else {
                let (x, inv) = run_verified(b, c, keep.as_deref(), self.verify);
                self.ran += 1;
                total += u64::from(insns.max(1));
                if inv {
                    self.invalidate();
                }
                exit = x;
            }
        }
        Some((exit, total))
    }

    /// 1 ブロックだけ実行する従来の経路（compile/hot/cold の処理）。
    fn exec_one<T: Translate>(
        &mut self,
        b: &mut InterpBackend,
        t: &T,
        pc: u64,
    ) -> Option<BlockExit> {
        let key = t.key(b, pc);
        if self.cold.contains(&key) {
            return None;
        }
        if ironly_enabled() {
            if let Some(r) = self.ircache.get(&key) {
                let r = r.clone();
                return Some(self.exec_ir(b, &r));
            }
            return match t.record(b, pc) {
                Some(r) => {
                    let r = std::rc::Rc::new(r);
                    self.ircache.insert(key, std::rc::Rc::clone(&r));
                    Some(self.exec_ir(b, &r))
                }
                None => {
                    self.cold.insert(key);
                    None
                }
            };
        }
        if let Some((c, keep, insns)) = self.blocks.get(&key) {
            self.cur_insns = *insns;
            let (x, inv) = run_verified(b, c, keep.as_deref(), self.verify);
            self.ran += 1;
            if chain_measure_enabled()
                && let BlockExit::Next(target) = x
            {
                match self.chain_src.insert(pc, target) {
                    Some(prev) if prev == target => self.chain_mono += 1,
                    Some(_) => self.chain_poly += 1,
                    None => self.chain_mono += 1,
                }
            }
            if inv {
                self.invalidate();
            }
            return Some(x);
        }
        // fast miss。翻訳に入る前に内容で引く二次キャッシュを見る。
        // エントリはバイト列のハッシュで照合するので世代・空間を跨いで
        // 再利用でき、内容が変われば必ず外れて従来経路に落ちる。
        let ck = t.ckey(b, pc);
        let sec = ck.and_then(|ck| self.sec_find(b, t, ck, pc).map(|i| (ck, i)));
        if ck.is_some() {
            if sec.is_some() {
                self.sec_hit += 1;
            } else {
                self.sec_miss += 1;
            }
        }
        if let Some((ck, i)) = sec {
            let e = &self.secondary.get(&ck).expect("sec_find が返した鍵")[i];
            if let Some(c) = &e.code {
                // 機械語ごと再利用: 記録も翻訳も飛ばして fast cache に載せる。
                let c = std::rc::Rc::clone(c);
                let insns = e.insns;
                let keep = (verify_enabled() || self.verify)
                    .then(|| e.rec.clone())
                    .flatten();
                self.cur_insns = insns;
                self.blocks.insert(key, (c, keep, insns));
                let (c, keep, _) = self.blocks.get(&key).expect("直前に挿入");
                let (x, inv) = run_verified(b, c, keep.as_deref(), self.verify);
                self.ran += 1;
                if inv {
                    self.invalidate();
                }
                return Some(x);
            }
        }
        let n = self.hot.entry(key).or_insert(0);
        *n += 1;
        if *n < self.threshold {
            // 閾値に届くまでは IR 解釈で走る。記録は確定的なので
            // キャッシュして再利用する（コード書き込みでは
            // invalidate が ircache ごと全て落とす）。
            if let Some((ck, i)) = sec {
                // 二次キャッシュの記録を再利用して記録自体を飛ばす。
                let r = self.secondary.get(&ck).expect("sec_find が返した鍵")[i]
                    .rec
                    .clone()
                    .expect("code なしのエントリは rec を持つ");
                self.ircache.insert(key, std::rc::Rc::clone(&r));
                return Some(self.exec_ir(b, &r));
            }
            if let Some(r) = self.ircache.get(&key) {
                let r = r.clone();
                return Some(self.exec_ir(b, &r));
            }
            return match t.record(b, pc) {
                Some(r) => {
                    let r = std::rc::Rc::new(r);
                    if let Some(ck) = ck {
                        self.sec_insert(b, t, ck, pc, &r, None);
                    }
                    self.ircache.insert(key, std::rc::Rc::clone(&r));
                    Some(self.exec_ir(b, &r))
                }
                None => {
                    self.cold.insert(key);
                    None
                }
            };
        }
        self.hot.remove(&key);
        // 二次キャッシュの記録があれば翻訳へ直行（記録を飛ばす）。
        let (r, sec_slot) = match sec {
            Some((ck, i)) => (
                self.secondary.get(&ck).expect("sec_find が返した鍵")[i]
                    .rec
                    .clone()
                    .expect("code なしのエントリは rec を持つ"),
                Some((ck, i)),
            ),
            None => match t.record(b, pc) {
                Some(r) => (std::rc::Rc::new(r), None),
                None => {
                    self.cold.insert(key);
                    return None;
                }
            },
        };
        match backend::compile(&r) {
            Some(c) => {
                let c = std::rc::Rc::new(c);
                if let Some(ck) = ck {
                    match sec_slot {
                        Some((ck, i)) => {
                            let e =
                                &mut self.secondary.get_mut(&ck).expect("sec_find が返した鍵")[i];
                            e.code = Some(std::rc::Rc::clone(&c));
                            // 機械語があるなら verify 以外では記録を捨てて
                            // エントリを軽くする。
                            if !verify_enabled() && !self.verify {
                                e.rec = None;
                            }
                        }
                        None => self.sec_insert(b, t, ck, pc, &r, Some(std::rc::Rc::clone(&c))),
                    }
                }
                let keep = if verify_enabled() || self.verify {
                    Some(std::rc::Rc::clone(&r))
                } else {
                    None
                };
                self.cur_insns = r.insns;
                self.blocks.insert(key, (c, keep, r.insns));
                let (_, keep, _) = self.blocks.get(&key).expect("直前に挿入");
                let keep = keep.clone();
                let c = &self.blocks.get(&key).expect("直前に挿入").0;
                let (x, inv) = run_verified(b, c, keep.as_deref(), self.verify);
                self.ran += 1;
                if inv {
                    self.invalidate();
                }
                Some(x)
            }
            None => Some(self.exec_ir(b, &r)),
        }
    }

    /// secondary cache の参照。`ck` の候補のうち、ブロックが使う
    /// fs/gs が現在値と一致し、かつ現在のメモリ内容のハッシュが
    /// 記録時と一致するものの index を返す。
    fn sec_find<T: Translate>(&self, b: &InterpBackend, t: &T, ck: u64, pc: u64) -> Option<usize> {
        let v = self.secondary.get(&ck)?;
        let (fs, gs) = t.seg_bases(b);
        v.iter().position(|e| {
            e.fs.is_none_or(|x| x == fs)
                && e.gs.is_none_or(|x| x == gs)
                && hash_fetch(&b.mem, pc, e.end) == Some(e.hash)
        })
    }

    /// secondary cache への登録。`rec` のバイト列（entry..fall）を
    /// 現在のメモリからハッシュして内容鍵の一部にする。
    fn sec_insert<T: Translate>(
        &mut self,
        b: &InterpBackend,
        t: &T,
        ck: u64,
        pc: u64,
        rec: &std::rc::Rc<Recorded>,
        code: Option<std::rc::Rc<backend::Compiled>>,
    ) {
        if self.sec_len >= sec_cap() {
            return;
        }
        let Some(hash) = hash_fetch(&b.mem, pc, rec.fall) else {
            return;
        };
        let su = t.seg_used();
        // 機械語付きなら verify 以外では記録を持たない（エントリを軽くする）。
        let keep_rec = code.is_none() || verify_enabled() || self.verify;
        self.secondary.entry(ck).or_default().push(Sec {
            end: rec.fall,
            hash,
            fs: su.fs,
            gs: su.gs,
            insns: rec.insns,
            rec: keep_rec.then(|| std::rc::Rc::clone(rec)),
            code,
        });
        self.sec_len += 1;
    }

    /// 記録したブロックを IR 解釈で走らせる。
    fn exec_ir(&mut self, b: &mut InterpBackend, r: &Recorded) -> BlockExit {
        self.interp += 1;
        self.cur_insns = r.insns;
        polyisa_ir::exec(&r.ir, b, r.fall).into()
    }
}

/// POLYISA_JIT_VERIFY: コンパイル済みブロックの実行を IR 解釈と照合する
/// 診断。state を snapshot し、compiled のあとに復元して IR 解釈を走らせ、
/// ctrl outcome と state を比較する。ずれたら entry と差分を報告する。
/// verify がプロセス内で一度でも有効化されたか。compile 時の
/// fast memory path 抑制に使う（x64 側から参照）。
/// POLYISA_JIT_PROF の計測用カウンタ（rdtsc 累計）。
pub static PROF_GUEST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub static VERIFY_GLOBAL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn verify_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| {
        let on = std::env::var_os("POLYISA_JIT_VERIFY").is_some();
        if on {
            VERIFY_GLOBAL.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        on
    })
}

/// POLYISA_JIT_VERIFY=fail のとき divergence を即座に死にする。
/// 報告だけして進むとノイズに埋れて見落とすため。panic にすると
/// ユニットテストではテスト失敗として捕捉できる。
fn verify_fail(entry: u64) -> ! {
    panic!("JIT VERIFY FAIL at {entry:#x}")
}

fn verify_fail_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_JIT_VERIFY").is_some_and(|v| v == "fail"))
}

/// POLYISA_JIT_IRONLY: 全ブロックを IR 解釈だけで実行する診断。
fn ironly_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_JIT_IRONLY").is_some())
}

fn run_verified(
    b: &mut InterpBackend,
    c: &backend::Compiled,
    ir: Option<&polyisa_ir::Recorded>,
    fail: bool,
) -> (BlockExit, bool) {
    let Some(rec) = ir else {
        return call_block(b, c);
    };
    // Store を含むブロックは照合できない: compiled の store がメモリを
    // 変えたあと IR 解釈が同じ番地を読むと入力がずれる。load-only の
    // ブロックだけを照合する。
    fn has_store(ops: &[polyisa_ir::Inst]) -> bool {
        ops.iter().any(|o| match o {
            polyisa_ir::Inst::Store { .. } => true,
            polyisa_ir::Inst::If { t, f, .. } => has_store(t) || has_store(f),
            _ => false,
        })
    }
    let stores = has_store(&rec.ir.ops);
    let pre = b.state.clone();
    let pre_ctrl = b.ctrl;
    let pre_resv = b.reservation;
    let pre_fp = b.fp_flags;
    polyisa_ir::exec::MEMLOG_ON.with(|c| c.set(true));
    polyisa_ir::exec::MEMLOG.with(|l| l.borrow_mut().clear());
    // 常に IR を先に走らせ、memlog_pre でメモリを逆順復元してから
    // compiled を pristine な入力で走らせる。これで store を含む
    // ブロックも偽陽性なしに照合できる（二重実行問題の根本解決）。
    let _ = stores;
    polyisa_ir::exec::MEMLOG_PRE.with(|l| l.borrow_mut().clear());
    let ir_out0 = polyisa_ir::exec(&rec.ir, b, rec.fall);
    let ir_post = b.state.clone();
    let ir_post_resv = b.reservation;
    let ir_post_fp = b.fp_flags;
    let ir_log0 = polyisa_ir::exec::MEMLOG.with(|l| l.borrow().clone());
    polyisa_ir::exec::MEMLOG.with(|l| l.borrow_mut().clear());
    // 最終メモリ状態の照合に使うページ集合を集める。op==1 は store。
    // fast memory path は memlog を通らないため、照合はアクセス列で
    // なく最終状態に対して行う（production 経路の検証を可能にする）。
    let mut write_pages = std::collections::BTreeSet::new();
    let mut read_pages = std::collections::BTreeSet::new();
    for (op, addr, bits, _) in &ir_log0 {
        let end = addr + u64::from(*bits / 8).max(1) - 1;
        for page in (addr >> 12)..=(end >> 12) {
            if *op == 1 {
                write_pages.insert(page);
            } else {
                read_pages.insert(page);
            }
        }
    }
    // 書かれたページの post-IR 最終状態を読み取る。読めないページ
    // （write-only 等）は None で、照合から外す。
    let read_page = |mem: &polyisa_mem::AddressSpace, page: u64| -> Option<Box<[u8; 4096]>> {
        let mut buf = Box::new([0u8; 4096]);
        mem.read(
            polyisa_mem::VirtAddr(page << 12),
            &mut buf[..],
            polyisa_mem::Access::DATA_LE,
        )
        .ok()
        .map(|()| buf)
    };
    let write_snap: Vec<(u64, Option<Box<[u8; 4096]>>)> = write_pages
        .iter()
        .map(|&pg| (pg, read_page(&b.mem, pg)))
        .collect();
    // メモリを逆順で復元する（後の store から先に戻す）。
    let pres = polyisa_ir::exec::MEMLOG_PRE.with(|l| l.borrow().clone());
    polyisa_ir::exec::MEMLOG_PRE.with(|l| l.borrow_mut().clear());
    for (addr, bits, prior) in pres.iter().rev() {
        let nbytes = usize::try_from(*bits / 8).unwrap_or(0).max(1);
        let bytes = prior.to_le_bytes();
        let _ = b
            .mem
            .write(polyisa_mem::VirtAddr(*addr), &bytes[..nbytes.min(16)]);
    }
    b.state.clone_from(&pre);
    b.ctrl = pre_ctrl;
    b.reservation = pre_resv;
    b.fp_flags = pre_fp;
    // IR 実行が load_reserved/store_conditional を通じて mem 側の
    // resv_active を変えているかもしれない。復元した予約と整合させる。
    b.mem.set_resv_active(pre_resv.valid);
    // load だけされて書かれなかったページは sentinel: compiled が
    // 誤った番地へ書けばここで変化する。rollback 後の事前値を取る。
    let sentinel_snap: Vec<(u64, Option<Box<[u8; 4096]>>)> = read_pages
        .difference(&write_pages)
        .map(|&pg| (pg, read_page(&b.mem, pg)))
        .collect();
    // 最終メモリ状態の照合。write ページは IR の最終状態と、
    // sentinel ページは事前値と一致しなければならない。
    let memdiff = |mem: &polyisa_mem::AddressSpace,
                   label: &str,
                   snap: &[(u64, Option<Box<[u8; 4096]>>)],
                   diff: &mut Vec<String>| {
        for (pg, prior) in snap {
            let Some(prior) = prior else { continue };
            let now = read_page(mem, *pg);
            let Some(now) = now else {
                diff.push(format!("mem[{pg:#x}]: unreadable after mc ({label})"));
                continue;
            };
            if prior[..] != now[..] {
                let off = prior
                    .iter()
                    .zip(now.iter())
                    .position(|(a, b)| a != b)
                    .unwrap_or(0);
                diff.push(format!(
                    "mem[{pg:#x}]: first diff at +{off:#x}: want={:#x} got={:#x} ({label})",
                    prior[off], now[off]
                ));
            }
        }
    };
    let (x, inv) = call_block(b, c);
    polyisa_ir::exec::MEMLOG.with(|l| l.borrow_mut().clear());
    polyisa_ir::exec::MEMLOG_PRE.with(|l| l.borrow_mut().clear());
    let BlockExit::Next(mc_pc) = x else {
        polyisa_ir::exec::MEMLOG_ON.with(|c| c.set(false));
        // mc が non-Next で抜けた。exit の種別・pc・next・例外を IR と
        // 構造的に比較する。IR が Next なら compiled だけが fault した
        // ことになり、両者 non-Next でも内容が違えば divergence。
        // faulting block の誤ったアドレス計算は state 比較に出ない
        // ためここでしか検出できない。
        let matched = match (&x, &ir_out0) {
            (
                BlockExit::Raise {
                    e: e1,
                    pc: p1,
                    next: n1,
                },
                polyisa_ir::IrOutcome::Raise {
                    e: e2,
                    pc: p2,
                    next: n2,
                },
            ) => p1 == p2 && n1 == n2 && e1 == e2,
            (BlockExit::Unimpl { pc: p1 }, polyisa_ir::IrOutcome::Unimpl { pc: p2 }) => p1 == p2,
            _ => false,
        };
        if !matched {
            eprintln!(
                "JIT VERIFY divergence at {:#x}: exit mismatch mc={x:?} ir={ir_out0:?}",
                rec.entry
            );
            // offline 再現用に入力 state を吐く。
            let mut hex = String::new();
            for (i, v) in pre.iter().enumerate() {
                if *v != 0 {
                    hex.push_str(&format!("{i:#x}:{v:#x} "));
                }
            }
            eprintln!("  pre: {hex}");
            if fail || verify_fail_enabled() {
                verify_fail(rec.entry);
            }
        } else {
            // outcome は一致した。fault までの prefix で済んだ
            // memory/state/reservation も IR と一致しなければならない。
            // IR は fault 地点で止まるため ir_post/write_snap は
            // まさにその地点の状態を映している。
            let mut diff = Vec::new();
            memdiff(&b.mem, "write", &write_snap, &mut diff);
            memdiff(&b.mem, "sentinel", &sentinel_snap, &mut diff);
            if b.reservation != ir_post_resv {
                diff.push(format!(
                    "reservation: ir={ir_post_resv:?} mc={:?}",
                    b.reservation
                ));
            }
            if b.fp_flags != ir_post_fp {
                diff.push(format!("fp_flags: ir={ir_post_fp:#x} mc={:#x}", b.fp_flags));
            }
            for (off, (iv, mv)) in ir_post.iter().zip(b.state.iter()).enumerate() {
                if iv != mv {
                    diff.push(format!("state[{off:#x}]: ir={iv:#x} mc={mv:#x}"));
                    if diff.len() > 8 {
                        break;
                    }
                }
            }
            if !diff.is_empty() {
                eprintln!(
                    "JIT VERIFY divergence at {:#x} (non-Next prefix):",
                    rec.entry
                );
                for d in &diff {
                    eprintln!("  {d}");
                }
                if fail || verify_fail_enabled() {
                    verify_fail(rec.entry);
                }
            }
        }
        return (x, inv);
    };
    let mc_state = b.state.clone();
    let mc_ctrl = b.ctrl;
    let (ir_out, ir_state, _ir_log) = (ir_out0, ir_post, ir_log0);
    polyisa_ir::exec::MEMLOG_ON.with(|c| c.set(false));
    let ir_pc = match ir_out {
        polyisa_ir::IrOutcome::Next(pc) => pc,
        _ => {
            // IR は例外や未実装で抜けたのに compiled は通常終了した。
            // これは divergence であり、mc の結果を信用してはいけない。
            eprintln!(
                "JIT VERIFY divergence at {:#x}: IR exits non-Next ({ir_out:?}) but mc continues to {mc_pc:#x}",
                rec.entry
            );
            if fail || verify_fail_enabled() {
                verify_fail(rec.entry);
            }
            b.state.clone_from(&mc_state);
            b.ctrl = mc_ctrl;
            return (x, inv);
        }
    };
    // 比較では IR の post-state を使う（store 有りでは事前に取ってある）。
    b.state.clone_from(&ir_state);
    let mut diff = Vec::new();
    if ir_pc != mc_pc {
        diff.push(format!("ctrl: ir={ir_pc:#x} mc={mc_pc:#x}"));
    }
    if b.reservation != ir_post_resv {
        diff.push(format!(
            "reservation: ir={:?} mc={:?}",
            ir_post_resv, b.reservation
        ));
    }
    if b.fp_flags != ir_post_fp {
        diff.push(format!("fp_flags: ir={ir_post_fp:#x} mc={:#x}", b.fp_flags));
    }
    memdiff(&b.mem, "write", &write_snap, &mut diff);
    memdiff(&b.mem, "sentinel", &sentinel_snap, &mut diff);
    for (off, (iv, mv)) in b.state.iter().zip(mc_state.iter()).enumerate() {
        if iv != mv {
            diff.push(format!("state[{off:#x}]: ir={iv:#x} mc={mv:#x}"));
            if diff.len() > 8 {
                break;
            }
        }
    }
    if !diff.is_empty() {
        eprintln!(
            "JIT VERIFY divergence at {:#x} (fall {:#x}):",
            rec.entry, rec.fall
        );
        for d in &diff {
            eprintln!("  {d}");
        }
        // 入力 state のダンプ（offline 再現用）。
        let mut hex = String::new();
        for (i, v) in pre.iter().enumerate() {
            if *v != 0 {
                hex.push_str(&format!("{i:#x}:{v:#x} "));
            }
        }
        eprintln!("  pre: {hex}");
        if fail || verify_fail_enabled() {
            verify_fail(rec.entry);
        }
    }
    // mc の結果を復元して続行する（IR の store は同じ値なので無害）
    if std::env::var_os("POLYISA_JIT_IRCONT").is_some() {
        // 診断: IR の結果で続行する。store は IR が先に済ませている
        // ため、compiled の store が二度効くことはない（同じ値）。
        b.state.clone_from(&ir_state);
        return (BlockExit::Next(ir_pc), inv);
    }
    b.state.clone_from(&mc_state);
    b.ctrl = mc_ctrl;
    (x, inv)
}

/// コンパイル済みブロックを実行し、`RtCtx` の出口を `BlockExit` にする。
/// 2 番目の返り値はブロックの破棄要求（コードのページへの書き込み）。
fn call_block(b: &mut InterpBackend, c: &backend::Compiled) -> (BlockExit, bool) {
    let mut ctx = RtCtx {
        backend: core::ptr::from_mut(b) as usize,
        state: b.state.as_mut_ptr() as usize,
        pc: 0,
        next: 0,
        code: 0,
        exc_kind: 0,
        exc_code: 0,
        exc_flags: 0,
        exc_addr: 0,
        invalidate: 0,
        tlb_base: b.mem.jit_tlb_ptr() as u64,
    };
    // SAFETY: ctx はこの呼び出しの間だけ有効で、backend/state は
    // 生きた InterpBackend を指す。生成コードは ctx 経由だけが触る。
    unsafe { c.call(&mut ctx) };
    let x = match ctx.code {
        0 => BlockExit::Next(ctx.pc),
        1 => BlockExit::Raise {
            e: read_exc(&ctx),
            pc: ctx.pc,
            next: ctx.next,
        },
        // 2 および未知のコードは Unimpl にする。未知のコードを Next
        // に折り畳むと生成コードのバグが無言の誤実行になる。
        _ => BlockExit::Unimpl { pc: ctx.pc },
    };
    (x, ctx.invalidate != 0)
}

// 生成コードを試すので、バックエンドを持つホストだけで走らせる。
#[cfg(all(test, unix, target_arch = "x86_64"))]
mod tests {
    use super::*;
    use polyisa_ir::IrBackend;
    use polyisa_sem::{Backend, StateRef, W64};

    /// 意味論: `state[8] = state[0]*2 + 5`。インタプリタと
    /// 生成コードで同じ結果になるはず。
    fn prog<B: Backend>(b: &mut B) -> Result<(), B::Exit> {
        let a = b.get(StateRef::<W64>::from_offset(0));
        let two = b.konst::<W64>(2);
        let five = b.konst::<W64>(5);
        let m = b.mul(a, two);
        let s = b.add(m, five);
        b.set(StateRef::<W64>::from_offset(8), s);
        Ok(())
    }

    fn record() -> polyisa_ir::Recorded {
        let mut irb = IrBackend::new();
        irb.cur_pc = 0x100;
        irb.cur_next = 0x104;
        if let Err(e) = prog(&mut irb) {
            irb.abort(e);
        }
        polyisa_ir::optimize(&mut irb.ir);
        polyisa_ir::Recorded {
            entry: 0x100,
            fall: 0x104,
            ir: irb.ir,
            insns: 1,
        }
    }

    #[test]
    fn compiled_block_matches_ir_exec() {
        let rec = record();
        // IR 解釈側。
        let mut want = InterpBackend::new(64);
        want.set(StateRef::<W64>::from_offset(0), 3);
        let out = polyisa_ir::exec(&rec.ir, &mut want, rec.fall);
        // 生成コード側。
        let c = backend::compile(&rec).expect("コンパイルできる");
        let mut got = InterpBackend::new(64);
        got.set(StateRef::<W64>::from_offset(0), 3);
        let (x, _inv) = call_block(&mut got, &c);
        assert_eq!(
            got.get(StateRef::<W64>::from_offset(8)),
            want.get(StateRef::<W64>::from_offset(8)),
        );
        assert_eq!(got.get(StateRef::<W64>::from_offset(8)), 11);
        assert!(matches!(x, BlockExit::Next(0x104)), "{x:?}");
        assert!(matches!(out, polyisa_ir::IrOutcome::Next(0x104)), "{out:?}");
    }

    #[test]
    fn compiled_block_raise() {
        // 例外で抜けるブロック: code=raise で BlockExit::Raise。
        let mut irb = IrBackend::new();
        irb.cur_pc = 0x100;
        irb.cur_next = 0x104;
        let e: Result<(), _> = Err(irb.raise(polyisa_sem::GuestException {
            kind: polyisa_sem::ExceptionKind::Undefined,
            code: 7,
            addr: None,
            in_delay_slot: false,
        }));
        if let Err(x) = e {
            irb.abort(x);
        }
        let rec = polyisa_ir::Recorded {
            entry: 0x100,
            fall: 0x104,
            ir: irb.ir,
            insns: 1,
        };
        let c = backend::compile(&rec).expect("コンパイルできる");
        let mut b = InterpBackend::new(64);
        let (x, _inv) = call_block(&mut b, &c);
        match x {
            BlockExit::Raise { e, pc, next } => {
                assert_eq!(e.kind, polyisa_sem::ExceptionKind::Undefined);
                assert_eq!(e.code, 7);
                assert_eq!(pc, 0x100);
                assert_eq!(next, 0x104);
            }
            _ => panic!("Raise で抜けるはず: {x:?}"),
        }
    }
}

#[cfg(all(test, unix, target_arch = "x86_64"))]
mod shift_tests {
    use super::*;
    use polyisa_ir::IrBackend;
    use polyisa_sem::{Backend, StateRef, W32, W64};

    /// variable shift の codegen 検証。count を state から読む
    /// （定数だと畳まれるため）。data >> count / << count を計算し、
    /// IR 解釈と生成コードで比較する。
    fn rec_shift(w32: bool, op: u8) -> polyisa_ir::Recorded {
        fn prog<B: Backend>(b: &mut B, w32: bool, op: u8) -> Result<(), B::Exit> {
            if w32 {
                let x64 = b.get(StateRef::<W64>::from_offset(0));
                let x = b.trunc::<W64, W32>(x64);
                let c64 = b.get(StateRef::<W64>::from_offset(8));
                let c = b.trunc::<W64, W32>(c64);
                let v = match op {
                    0 => b.shl::<W32>(x, c),
                    1 => b.shr_l::<W32>(x, c),
                    _ => b.shr_a::<W32>(x, c),
                };
                let v64 = b.zext::<W32, W64>(v);
                b.set(StateRef::<W64>::from_offset(16), v64);
            } else {
                let x = b.get(StateRef::<W64>::from_offset(0));
                let c = b.get(StateRef::<W64>::from_offset(8));
                let v = match op {
                    0 => b.shl::<W64>(x, c),
                    1 => b.shr_l::<W64>(x, c),
                    _ => b.shr_a::<W64>(x, c),
                };
                b.set(StateRef::<W64>::from_offset(16), v);
            }
            Ok(())
        }
        let mut irb = IrBackend::new();
        irb.cur_pc = 0x100;
        irb.cur_next = 0x104;
        if let Err(e) = prog(&mut irb, w32, op) {
            irb.abort(e);
        }
        polyisa_ir::optimize(&mut irb.ir);
        polyisa_ir::Recorded {
            entry: 0x100,
            fall: 0x104,
            ir: irb.ir,
            insns: 1,
        }
    }

    fn run_case(w32: bool, op: u8, data: u64, count: u64) {
        let rec = rec_shift(w32, op);
        let mut want = InterpBackend::new(64);
        want.set(StateRef::<W64>::from_offset(0), data);
        want.set(StateRef::<W64>::from_offset(8), count);
        polyisa_ir::exec(&rec.ir, &mut want, rec.fall);
        let c = backend::compile(&rec).expect("コンパイルできる");
        let mut got = InterpBackend::new(64);
        got.set(StateRef::<W64>::from_offset(0), data);
        got.set(StateRef::<W64>::from_offset(8), count);
        call_block(&mut got, &c);
        let wv = want.get(StateRef::<W64>::from_offset(16));
        let gv = got.get(StateRef::<W64>::from_offset(16));
        assert_eq!(
            wv, gv,
            "w32={w32} op={op} data={data:#x} count={count}: ir={wv:#x} mc={gv:#x}"
        );
    }

    #[test]
    fn shift_codegen_matches_ir() {
        let datas = [
            1u64,
            0x8000_0000_0000_0000,
            0xdead_beef_1234_5678,
            0xffff_ffff,
            0x1_0000_0000,
        ];
        for w32 in [true, false] {
            for op in 0..3u8 {
                for &data in &datas {
                    for count in 0..70u64 {
                        run_case(w32, op, data, count);
                    }
                }
            }
        }
    }
}

#[cfg(all(test, unix, target_arch = "x86_64"))]
mod fuzz_tests {
    use super::*;
    use polyisa_ir::{Inst, Ir, Wid};
    use polyisa_sem::{Backend, Cmp, StateRef, W64};

    /// 乱択した命令列で IR 解釈と生成コードを比較する。
    /// state field は少数に絞り（cache が働くように）、width を混ぜる。
    #[test]
    fn fuzz_ops_match_ir() {
        let mut seed = std::env::var("FUZZ_SEED")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(1);
        let niter = std::env::var("FUZZ_ITER")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(200);
        let mut memops_seen = 0u64;
        for it in 0..niter {
            // xorshift
            let mut rnd = || {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed
            };
            let mut ops: Vec<Inst> = Vec::new();
            let mut next_id: u32 = 0;
            let mut ids: Vec<(u32, Wid)> = Vec::new();
            let offs = [0u32, 8, 16];
            let ws = [Wid::W8, Wid::W16, Wid::W32, Wid::W64];
            // 初期値を state から読む
            for &o in &offs {
                for &w in &ws {
                    let d = next_id;
                    next_id += 1;
                    ops.push(Inst::Get { d, off: o, w });
                    ids.push((d, w));
                }
            }
            // メモリ操作のアドレス定数。3 ページの写像内で、
            // ページ端を跨ぐアクセスを厚めにする。
            let membase = 0x1_0000u64;
            let mut addr_ids: Vec<u32> = Vec::new();
            for _ in 0..3 {
                let off = match rnd() % 4 {
                    0 => 0xff4 + rnd() % 0x18,
                    1 => 0x1ff4 + rnd() % 0x18,
                    2 => rnd() % 0x2f00,
                    _ => (rnd() % 0x2f00) & !7,
                };
                let d = next_id;
                next_id += 1;
                ops.push(Inst::Const {
                    d,
                    w: Wid::W64,
                    v: u128::from(membase + off),
                });
                ids.push((d, Wid::W64));
                addr_ids.push(d);
            }
            let nops = 20 + rnd() % 30;
            for _ in 0..nops {
                let kind = rnd() % 8;
                match kind {
                    6 => {
                        // load: 結果を後続の演算の入力に使える
                        let addr = addr_ids[(rnd() as usize) % addr_ids.len()];
                        let w = ws[(rnd() as usize) % ws.len()];
                        let d = next_id;
                        next_id += 1;
                        ops.push(Inst::Load {
                            d,
                            addr,
                            w,
                            acc: polyisa_mem::Access {
                                endian: polyisa_mem::Endian::Le,
                                align: polyisa_mem::Align::Unaligned,
                                kind: polyisa_mem::AccessKind::DataRead,
                            },
                            pc: 0x100,
                            next: 0x104,
                        });
                        ids.push((d, w));
                    }
                    7 => {
                        // store: 値は同じ幅の既存の id から
                        let addr = addr_ids[(rnd() as usize) % addr_ids.len()];
                        let mut pick = None;
                        for _ in 0..8 {
                            let (v, w) = ids[(rnd() as usize) % ids.len()];
                            if w != Wid::W1 && w != Wid::W128 {
                                pick = Some((v, w));
                                break;
                            }
                        }
                        if let Some((v, w)) = pick {
                            ops.push(Inst::Store {
                                addr,
                                v,
                                w,
                                acc: polyisa_mem::Access {
                                    endian: polyisa_mem::Endian::Le,
                                    align: polyisa_mem::Align::Unaligned,
                                    kind: polyisa_mem::AccessKind::DataWrite,
                                },
                                pc: 0x100,
                                next: 0x104,
                            });
                        }
                    }
                    0..=2 => {
                        // bin op
                        let (a, wa) = ids[(rnd() as usize) % ids.len()];
                        let (b, wb) = ids[(rnd() as usize) % ids.len()];
                        if wa != wb || wa == Wid::W1 {
                            continue;
                        }
                        let op = match rnd() % 16 {
                            0 => polyisa_ir::BinOp::Add,
                            1 => polyisa_ir::BinOp::Sub,
                            2 => polyisa_ir::BinOp::And,
                            3 => polyisa_ir::BinOp::Or,
                            4 => polyisa_ir::BinOp::Xor,
                            5 => polyisa_ir::BinOp::Shl,
                            6 => polyisa_ir::BinOp::ShrL,
                            7 => polyisa_ir::BinOp::ShrA,
                            8 => polyisa_ir::BinOp::Udiv,
                            9 => polyisa_ir::BinOp::Urem,
                            10 => polyisa_ir::BinOp::Sdiv,
                            11 => polyisa_ir::BinOp::Srem,
                            12 => polyisa_ir::BinOp::Mulh,
                            13 => polyisa_ir::BinOp::Mulhu,
                            14 => polyisa_ir::BinOp::Mulhsu,
                            _ => polyisa_ir::BinOp::Mul,
                        };
                        let d = next_id;
                        next_id += 1;
                        ops.push(Inst::Bin { d, op, a, b, w: wa });
                        ids.push((d, wa));
                    }
                    3 => {
                        // select
                        let cands: Vec<_> =
                            ids.iter().filter(|(_, w)| *w != Wid::W1).copied().collect();
                        if cands.is_empty() {
                            continue;
                        }
                        let (t, wt) = cands[(rnd() as usize) % cands.len()];
                        let matching: Vec<_> =
                            cands.iter().filter(|(_, w)| *w == wt).copied().collect();
                        let (f, _) = matching[(rnd() as usize) % matching.len()];
                        // 条件は cmp から作る
                        let (ca, wa) = ids[(rnd() as usize) % ids.len()];
                        let (cb, wb) = ids[(rnd() as usize) % ids.len()];
                        if wa != wb || wa == Wid::W1 {
                            continue;
                        }
                        let cd = next_id;
                        next_id += 1;
                        let cop = match rnd() % 10 {
                            0 => Cmp::Eq,
                            1 => Cmp::Ne,
                            2 => Cmp::LtU,
                            3 => Cmp::LtS,
                            4 => Cmp::GtU,
                            5 => Cmp::GtS,
                            6 => Cmp::LeU,
                            7 => Cmp::LeS,
                            8 => Cmp::GeU,
                            _ => Cmp::GeS,
                        };
                        ops.push(Inst::Cmp {
                            d: cd,
                            op: cop,
                            a: ca,
                            b: cb,
                            w: wa,
                        });
                        ids.push((cd, Wid::W1));
                        let d = next_id;
                        next_id += 1;
                        ops.push(Inst::Sel {
                            d,
                            c: cd,
                            t,
                            f,
                            w: wt,
                        });
                        ids.push((d, wt));
                    }
                    4 => {
                        // state への Set
                        let matching: Vec<_> = ids.clone();
                        let (v, wv) = matching[(rnd() as usize) % matching.len()];
                        if wv == Wid::W1 {
                            continue;
                        }
                        let off = offs[(rnd() as usize) % offs.len()];
                        let w = if wv == Wid::W64 { Wid::W64 } else { Wid::W32 };
                        // width を合わせるため同幅の値だけ使う
                        let vv = if wv == w {
                            v
                        } else if w == Wid::W64 {
                            // zext
                            let d = next_id;
                            next_id += 1;
                            ops.push(Inst::Ext {
                                d,
                                op: polyisa_ir::Ext::Zext,
                                a: v,
                                from: wv,
                                to: w,
                            });
                            d
                        } else {
                            let d = next_id;
                            next_id += 1;
                            ops.push(Inst::Ext {
                                d,
                                op: polyisa_ir::Ext::Trunc,
                                a: v,
                                from: wv,
                                to: w,
                            });
                            d
                        };
                        ops.push(Inst::Set { off, w, v: vv });
                    }
                    _ => {
                        // ext
                        let (a, wa) = ids[(rnd() as usize) % ids.len()];
                        if wa == Wid::W1 {
                            continue;
                        }
                        let to = if wa == Wid::W64 {
                            Wid::W32
                        } else {
                            // 狭い幅から W64 への拡大を優先（movsx8/16 + REX.W
                            // の経路を直接打つ）。たまに W32 止まりも混ぜる。
                            if wa != Wid::W32 && rnd() % 2 == 0 {
                                Wid::W32
                            } else {
                                Wid::W64
                            }
                        };
                        let op = if to == Wid::W64 {
                            match rnd() % 3 {
                                0 => polyisa_ir::Ext::Zext,
                                1 => polyisa_ir::Ext::Sext,
                                // 拡大方向の Trunc: IR では意味を持ちうる
                                // 形で、codegen が from 幅で読むべき箇所。
                                _ => polyisa_ir::Ext::Trunc,
                            }
                        } else {
                            polyisa_ir::Ext::Trunc
                        };
                        let d = next_id;
                        next_id += 1;
                        ops.push(Inst::Ext {
                            d,
                            op,
                            a,
                            from: wa,
                            to,
                        });
                        ids.push((d, to));
                    }
                }
            }
            // 末尾に Branch を 1〜2 本入れる（flags を読む制御フロー）。
            // target は fall とは別の値。W1 の id があるときだけ。
            let w1s: Vec<u32> = ids
                .iter()
                .filter(|(_, w)| *w == Wid::W1)
                .map(|(i, _)| *i)
                .collect();
            let nbranches = if w1s.is_empty() { 0 } else { 1 + (rnd() % 2) };
            for bi in 0..nbranches {
                let c = w1s[(rnd() as usize) % w1s.len()];
                ops.push(Inst::Branch {
                    c,
                    target: 0x200 + bi * 0x10,
                });
            }
            memops_seen += ops
                .iter()
                .filter(|o| matches!(o, Inst::Load { .. } | Inst::Store { .. }))
                .count() as u64;
            let nw = next_id as usize;
            #[allow(clippy::needless_update)]
            let mut ir = Ir {
                ops,
                wids: {
                    // wids は id ごとの幅。id 順に並べる
                    let mut v = vec![Wid::W64; nw];
                    for &(id, w) in &ids {
                        v[id as usize] = w;
                    }
                    v
                },
                ..Default::default()
            };
            polyisa_ir::optimize(&mut ir);
            let rec = polyisa_ir::Recorded {
                entry: 0x100,
                fall: 0x104,
                ir,
                insns: 1,
            };
            // 端例を厚めに: 0/1/-1/各幅の境界ビットを高確率で混ぜる。
            // 除算の 0 除算や INT_MIN/-1、シフト幅の境界を踏むため。
            let edge = |r: u64| -> u64 {
                match r % 8 {
                    0 => 0,
                    1 => 1,
                    2 => u64::MAX,
                    3 => 0x8000_0000_0000_0000,
                    4 => 0xffff_ffff,
                    5 => 0x8000_0000,
                    6 => 0xffff,
                    _ => r,
                }
            };
            let data = [edge(rnd()), edge(rnd()), edge(rnd())];
            let mut want = InterpBackend::new(64);
            let mut got = InterpBackend::new(64);
            for (i, &x) in data.iter().enumerate() {
                want.set(StateRef::<W64>::from_offset(i * 8), x);
                got.set(StateRef::<W64>::from_offset(i * 8), x);
            }
            // メモリを両 backend に同じ内容で写像する。
            for b in [&mut want, &mut got] {
                b.mem
                    .map(polyisa_mem::VirtAddr(membase), 3, polyisa_mem::Perms::RW)
                    .unwrap();
                let mut init = [0u8; 0x3000];
                for (i, x) in init.iter_mut().enumerate() {
                    *x = (i as u8).wrapping_mul(37).wrapping_add(11);
                }
                b.mem.write(polyisa_mem::VirtAddr(membase), &init).unwrap();
            }
            let want_out = polyisa_ir::exec(&rec.ir, &mut want, rec.fall);
            if std::env::var("FUZZ_DUMP").is_ok() && it == 7 {
                for (i, op) in rec.ir.ops.iter().enumerate() {
                    eprintln!("{i}: {op:?}");
                }
                eprintln!("fall={:#x}", rec.fall);
            }
            let Some(c) = backend::compile(&rec) else {
                continue;
            };
            let (got_out, _) = call_block(&mut got, &c);
            // ctrl outcome の比較 — Branch の判定が一致するか
            let want_pc = match want_out {
                polyisa_ir::IrOutcome::Next(pc) => pc,
                _ => continue,
            };
            let got_pc = match got_out {
                BlockExit::Next(pc) => pc,
                _ => u64::MAX,
            };
            assert_eq!(
                want_pc, got_pc,
                "iter={it} ctrl: ir={want_pc:#x} mc={got_pc:#x}"
            );
            for (i, _) in data.iter().enumerate() {
                for bits in [32u32, 64] {
                    let mask = if bits == 32 { 0xffff_ffffu64 } else { u64::MAX };
                    let wv = want.get(StateRef::<W64>::from_offset(i * 8)) & mask;
                    let gv = got.get(StateRef::<W64>::from_offset(i * 8)) & mask;
                    assert_eq!(
                        wv,
                        gv,
                        "iter={it} off={} bits={bits}: ir={wv:#x} mc={gv:#x}",
                        i * 8
                    );
                }
            }
            // 最終メモリの比較。store を含むブロックの検証になる。
            for pg in 0..3u64 {
                let mut wbuf = [0u8; 4096];
                let mut gbuf = [0u8; 4096];
                let pa = polyisa_mem::VirtAddr(membase + pg * 0x1000);
                want.mem
                    .read(pa, &mut wbuf, polyisa_mem::Access::DATA_LE)
                    .unwrap();
                got.mem
                    .read(pa, &mut gbuf, polyisa_mem::Access::DATA_LE)
                    .unwrap();
                if wbuf != gbuf {
                    let off = wbuf
                        .iter()
                        .zip(gbuf.iter())
                        .position(|(a, b)| a != b)
                        .unwrap();
                    panic!(
                        "iter={it} mem page {pg} diff at +{off:#x}: ir={:#x} mc={:#x}",
                        wbuf[off], gbuf[off]
                    );
                }
            }
        }
        // witness: memory op が生成されなければ検証になっていない。
        assert!(
            memops_seen > 0,
            "no memory ops generated in {niter} iterations — fuzz is vacuous"
        );
    }
}

/// POLYISA_CHAIN_MEASURE の OnceLock キャッシュ。
fn chain_measure_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_CHAIN_MEASURE").is_some())
}

/// signed/幅 torture（plan7 H3）: Ext の正準形・signed cmp・幅混合の
/// 連鎖を IR 解釈と生成コードで照合する。
#[cfg(all(test, unix, target_arch = "x86_64"))]
mod width_torture_tests {
    use super::*;
    use polyisa_ir::IrBackend;
    use polyisa_sem::{Backend, Cmp, StateRef, W8, W32, W64};

    /// `prog` を IR 解釈と生成コードで走らせて全 state を照合し、
    /// さらに `check` で期待値を検証する。
    fn run_both(
        prog: impl Fn(&mut IrBackend) -> Result<(), polyisa_ir::IrExit>,
        init: &[(usize, u64)],
    ) -> InterpBackend {
        let mut irb = IrBackend::new();
        irb.cur_pc = 0x100;
        irb.cur_next = 0x104;
        if let Err(e) = prog(&mut irb) {
            irb.abort(e);
        }
        polyisa_ir::optimize(&mut irb.ir);
        let rec = polyisa_ir::Recorded {
            entry: 0x100,
            fall: 0x104,
            ir: irb.ir,
            insns: 1,
        };
        let mut want = InterpBackend::new(128);
        let mut got = InterpBackend::new(128);
        for (off, v) in init {
            want.set(StateRef::<W64>::from_offset(*off), *v);
            got.set(StateRef::<W64>::from_offset(*off), *v);
        }
        let _ = polyisa_ir::exec(&rec.ir, &mut want, rec.fall);
        let c = backend::compile(&rec).expect("コンパイルできる");
        let (x, _inv) = call_block(&mut got, &c);
        assert!(matches!(x, BlockExit::Next(0x104)), "{x:?}");
        for off in [0usize, 8, 16, 24, 32, 40, 48, 56] {
            assert_eq!(
                got.get(StateRef::<W64>::from_offset(off)),
                want.get(StateRef::<W64>::from_offset(off)),
                "state[{off}] が IR 解釈とずれる",
            );
        }
        got
    }

    /// sext i8(-1) → W32 → zext W64 は 0xffffffff。
    /// 正準形でない sext 出力（0xffffffffffffffff）がキャッシュに載ると
    /// zext のキャッシュ再利用でそのまま漏れる（S3 のバグ）。
    #[test]
    fn sext_output_is_canonical() {
        let mut got = run_both(
            |b| {
                let a = b.get(StateRef::<W8>::from_offset(0));
                let s: polyisa_ir::IrVal = b.sext::<W8, W32>(a);
                let z = b.zext::<W32, W64>(s);
                b.set(StateRef::<W64>::from_offset(8), z);
                Ok(())
            },
            &[(0, 0xff)],
        );
        assert_eq!(got.get(StateRef::<W64>::from_offset(8)), 0xffff_ffff);
    }

    /// sext → そのまま W64 で観測。0xffffffffffffffff になるのが正しい。
    #[test]
    fn sext_to_w64_sign_extends() {
        let mut got = run_both(
            |b| {
                let a = b.get(StateRef::<W8>::from_offset(0));
                let s = b.sext::<W8, W64>(a);
                b.set(StateRef::<W64>::from_offset(8), s);
                Ok(())
            },
            &[(0, 0x80)],
        );
        assert_eq!(
            got.get(StateRef::<W64>::from_offset(8)),
            0xffff_ffff_ffff_ff80
        );
    }

    /// trunc W64→W32 は上位を捨てる。0x1_00000000 → 0。
    #[test]
    fn trunc_drops_high_bits() {
        let mut got = run_both(
            |b| {
                let a = b.get(StateRef::<W64>::from_offset(0));
                let t = b.trunc::<W64, W32>(a);
                let z = b.zext::<W32, W64>(t);
                b.set(StateRef::<W64>::from_offset(8), z);
                Ok(())
            },
            &[(0, 0x1_0000_0005)],
        );
        assert_eq!(got.get(StateRef::<W64>::from_offset(8)), 5);
    }

    /// W32 signed cmp: 0xffffffff は signed では -1。
    /// LtS(-1, 1) は真、LtU(0xffffffff, 1) は偽。64 ビット幅で比較すると
    /// どちらも逆になるので幅正確性の検出になる。
    #[test]
    fn signed_cmp_w32_highbit() {
        let mut got = run_both(
            |b| {
                let a = b.get(StateRef::<W32>::from_offset(0));
                let one = b.konst::<W32>(1);
                let one64 = b.konst::<W64>(1);
                let zero64 = b.konst::<W64>(0);
                let c1 = b.cmp::<W32>(Cmp::LtS, a, one);
                let z1 = b.select::<W64>(c1, one64, zero64);
                b.set(StateRef::<W64>::from_offset(8), z1);
                let c2 = b.cmp::<W32>(Cmp::LtU, a, one);
                let z2 = b.select::<W64>(c2, one64, zero64);
                b.set(StateRef::<W64>::from_offset(16), z2);
                Ok(())
            },
            &[(0, 0xffff_ffff)],
        );
        assert_eq!(got.get(StateRef::<W64>::from_offset(8)), 1, "LtS(-1,1)");
        assert_eq!(got.get(StateRef::<W64>::from_offset(16)), 0, "LtU(-1,1)");
    }

    /// cmp → select の連鎖。signed の大小で選ぶ値が変わる。
    #[test]
    fn cmp_sel_chain_signed() {
        let mut got = run_both(
            |b| {
                let a = b.get(StateRef::<W32>::from_offset(0));
                let one = b.konst::<W32>(1);
                let c = b.cmp::<W32>(Cmp::LtS, a, one);
                let tt = b.konst::<W64>(111);
                let ff = b.konst::<W64>(222);
                let s = b.select::<W64>(c, tt, ff);
                b.set(StateRef::<W64>::from_offset(8), s);
                Ok(())
            },
            &[(0, 0xffff_ffff)],
        );
        assert_eq!(got.get(StateRef::<W64>::from_offset(8)), 111);
    }
}
