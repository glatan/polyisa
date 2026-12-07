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
// 計装レジストリは sysv64 ABI を持たないホストでも参照するので
// rt から分離してある(wasm 自己ホストの統計出力)。
mod rtcount;
pub use rtcount::{rt_counts_dump, rt_store_widths};
#[cfg(all(unix, target_arch = "x86_64"))]
mod x64;

mod chain;
mod prof;
mod sec_cache;
mod verify;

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

        /// 実体がないため常に `None`。
        pub fn chain_addr(&self) -> Option<usize> {
            None
        }

        /// 実体がないため 0。
        pub fn req_frame(&self) -> u32 {
            0
        }

        /// 実体がないため常に `None`。
        pub fn patch_at(&self, _rx: usize, _f: impl FnOnce(*mut u8)) -> Option<()> {
            None
        }

        /// 実体がないため常に `None`。
        pub fn site_read(&self, _rx: usize, _off: usize) -> Option<u64> {
            None
        }
    }

    /// 対応ホストのバックエンドがないため常に `None`。
    pub fn compile_opts(_rec: &Recorded, _chain: bool) -> Option<Compiled> {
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

/// fast cache（blocks）の件数上限。世代の進まない長寿命プロセスで
/// invalidate が走らず機械語が蓄積し続けるのを防ぐ暫定措置。上限を超えたら
/// invalidate と同様にすべて破棄する（ブロック連結はエポックで無効化されるため
/// 正当性には影響しないが、再翻訳のコストは増える）。
/// 0（既定）なら上限なし。
fn block_cap() -> usize {
    static V: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *V.get_or_init(|| {
        std::env::var("POLYISA_JIT_BLOCKCAP")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    })
}

/// キャッシュ済み翻訳の再利用で `record` を省略するとき、その副作用
/// （ブロックのバイト列を含むページにコード印を付ける）を再現する。
/// この印は世代進行の条件であり、欠落するとブロックへの書き込み
/// （内側 JIT のパッチ等）で世代が進まず、fast cache に古い翻訳が残存する。
fn remark_code(mem: &mut polyisa_mem::AddressSpace, start: u64, end: u64) {
    if end <= start {
        return;
    }
    let mut a = start;
    loop {
        mem.mark_code(polyisa_mem::VirtAddr(a));
        let next = (a | 0xfff).wrapping_add(1);
        if next >= end || next == 0 {
            break;
        }
        a = next;
    }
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

/// `blocks` の値型: 機械語・verify 用の記録・guest 命令数・entry pc。
/// secondary cache とは `Rc` で機械語と記録を共有する。
/// キャッシュ鍵は pc と generation 等を XOR で畳み込んだ値であり、
/// 別 pc のブロックと衝突しうる。ヒット時に entry pc を照合して衝突を排除する。
type BlockCell = (
    std::rc::Rc<backend::Compiled>,
    Option<std::rc::Rc<polyisa_ir::Recorded>>,
    u32,
    u64,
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
    /// ミスの理由別内訳: ck にエントリ自体がない / fs/gs が全候補で
    /// 不一致 / seg の合う候補はあるが内容ハッシュが不一致。
    sec_miss_noent: u64,
    sec_miss_seg: u64,
    sec_miss_hash: u64,
    /// clock 退避の巡回キュー。挿入順の (ck, seq) を持ち、cap 到達時に
    /// 先頭から取り出して 2nd-chance の対象か退避かを決める。
    sec_ring: std::collections::VecDeque<(u64, u64)>,
    /// `Sec::seq` の発行元。
    sec_seq: u64,
    /// cap 到達時に退避対象がなく登録を諦めた回数（POLYISA_STATS 出力用）。
    sec_dropped: u64,
    /// eviction で掃除したエントリ数（POLYISA_STATS 出力用）。
    sec_evicted: u64,
    /// M6 計装: secondary hit のうち機械語をそのまま再利用した回数。
    sec_hit_code: u64,
    /// M6 計装: secondary hit のうち記録だけを再利用した回数。
    sec_hit_rec: u64,
    /// M6 計装: 空間×鍵での初訪回数（per-space 再暖機イベント）。
    first_visits: u64,
    /// M6 計装: 初訪を観測した空間（space_id）の集合。
    spaces_seen: HashSet<u64>,
    /// M6 計装: 空間ごとのコンパイル回数。
    compiles_per_space: FastMap<u64, u64>,
    /// M6 計装: 内容（ck,バイト列ハッシュ）ごとのコンパイル回数。
    /// 2 以上のエントリは fs/gs 違いか同 pc 別内容の再コンパイル。
    compiles_per_content: FastMap<(u64, u64), u32>,
    /// M6 計装: コンパイルの起因。secondary の記録再利用とミス理由別。
    compile_via_rec: u64,
    compile_via_noent: u64,
    compile_via_seg: u64,
    compile_via_hash: u64,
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
    /// 機械連結: Next 出口でホストへ戻らず、生成コードから hook を
    /// 呼んで連結先ブロックの chain entry へ直接 jmp する。
    /// 既定で有効（POLYISA_JIT_NOMC で無効化）。`set_mc` で切り替える。
    mc: bool,
    /// 機械連結（hook・遅延パッチの直跳び含む）で実行したブロックの累計。
    mc_ran: u64,
    /// `chain_lookup` の呼び出し回数（遅延パッチが効くと増えない）。
    mc_calls: u64,
    /// 遅延パッチで張り替えたサイト数の累計。
    mc_patched: u64,
    /// ブロック破棄ごとに進めるカウンタ。張り替え済みの直跳びが
    /// 解放済みコードへ飛ばないよう、連鎖エポックの成分に使う。
    epoch: u64,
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
            sec_miss_noent: 0,
            sec_miss_seg: 0,
            sec_miss_hash: 0,
            sec_ring: std::collections::VecDeque::new(),
            sec_seq: 0,
            sec_dropped: 0,
            sec_evicted: 0,
            sec_hit_code: 0,
            sec_hit_rec: 0,
            first_visits: 0,
            spaces_seen: HashSet::new(),
            compiles_per_space: FastMap::default(),
            compiles_per_content: FastMap::default(),
            compile_via_rec: 0,
            compile_via_noent: 0,
            compile_via_seg: 0,
            compile_via_hash: 0,
            cur_insns: 1,
            hot: FastMap::default(),
            cold: HashSet::new(),
            // 既定は 16。IR 解釈はコンパイル済み実行より桁違いにコストが高く、
            // os-linux ビルド計測で 64→16 は実行時間が 25〜30% 短縮された（4 や 1 との差は誤差範囲）。
            threshold: std::env::var("POLYISA_JIT_THRESHOLD")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(4),
            ran: 0,
            interp: 0,
            chains: 0,
            chain_src: HashMap::new(),
            chain_mono: 0,
            chain_poly: 0,
            ircache: FastMap::default(),
            ninv: 0,
            verify: false,
            mc: mc_enabled(),
            mc_ran: 0,
            mc_calls: 0,
            mc_patched: 0,
            epoch: 1,
        }
    }

    /// 連結可能性の集計（単形態・多形態の遷移回数）。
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

    /// 機械連結を切り替える。連結対応の ABI はコンパイル時に決まる
    /// ため、有効化後にコンパイルされるブロックから chain entry を
    /// 持つ。verify 有効時は実行側の条件で連結しない。
    pub fn set_mc(&mut self, on: bool) {
        self.mc = on;
    }

    /// 機械連結（hook 経由・遅延パッチの直跳び含む）で実行したブロックの累計。
    #[must_use]
    pub fn mc_ran(&self) -> u64 {
        self.mc_ran
    }

    /// `chain_lookup` の呼び出し回数。遅延パッチで張り替えられた
    /// 遷移は hook を呼ばないため、連結が効くと増えない。
    #[must_use]
    pub fn mc_calls(&self) -> u64 {
        self.mc_calls
    }

    /// 遅延パッチで張り替えたサイト数の累計。
    #[must_use]
    pub fn mc_patched(&self) -> u64 {
        self.mc_patched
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
    /// eviction で掃除したエントリ数。
    pub fn sec_evicted(&self) -> u64 {
        self.sec_evicted
    }

    pub fn sec_stats(&self) -> (u64, u64) {
        (self.sec_hit, self.sec_miss)
    }

    /// secondary cache のミスの理由別内訳（エントリなし/fs・gs不一致/内容不一致）。
    #[must_use]
    pub fn sec_miss_kinds(&self) -> (u64, u64, u64) {
        (self.sec_miss_noent, self.sec_miss_seg, self.sec_miss_hash)
    }

    /// cap 到達時に退避対象がなく登録を諦めた回数。
    #[must_use]
    pub fn sec_dropped(&self) -> u64 {
        self.sec_dropped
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
        // 先に連鎖エポックを進める: 解放される Compiled へ張り替え済みの
        // 直跳びは残るが、ctx.chain_epoch が変わるため次の実行では
        // 全て hook 退路へ落ちる。
        self.epoch = self.epoch.wrapping_add(1).max(1);
        self.ninv += 1;
        if std::env::var_os("POLYISA_JIT_INVLOG").is_some() {
            eprintln!("invalidate #{}", self.ninv);
        }
        self.blocks.clear();
        self.hot.clear();
        self.cold.clear();
        self.ircache.clear();
    }

    /// 連鎖エポック: 遷移の正しさに関わる非 pc 成分の畳み。
    /// invalidate・世代・空間・fs/gs・モードが変われば値が変わる
    /// （x86 key は xor 畳なので `key(b,pc)=pc^key(b,0)` が成り立ち、
    /// サイトの (pc,epoch) 検査で遷移の完全鍵一致を代替できる）。
    /// 0 にならないよう正規化する（site の未パッチ表現が 0 なので）。
    fn chain_epoch<T: Translate>(&self, t: &T, b: &InterpBackend) -> u64 {
        (self.epoch ^ t.key(b, 0) ^ b.mem.generation() ^ b.mem.space_id()).max(1)
    }

    /// `env.backend` の上で `pc` のブロックを 1 つ実行し、さらに
    /// 出口のターゲットがコンパイル済みなら連結して続ける。
    /// 返り値は最後のブロックの出口と、実行したブロックの総数
    /// （連結分を含む。呼び出し側は steps にその数を足す）。
    /// 入口の命令が記録できないときは `None`（呼び出し側はインタプリタ
    /// で 1 命令進める）。
    ///
    /// 連結は lookup ベース。機械連結（`set_mc`/POLYISA_JIT_MC）では
    /// 生成コードが Next 出口から hook を呼び、連結先の chain entry
    /// へホストを介さず直接 jmp する。どちらの経路でもターゲット
    /// ごとに key を計算し直すので fs/gs ベースの変化にも正しい。
    /// 上限は preemption と step 予算の粒度を保つためのもので、
    /// スピンするブロック（自己ループ）でも連結が永久に回らない
    /// ようにする。
    pub fn exec_block<T: Translate>(
        &mut self,
        b: &mut InterpBackend,
        t: &T,
        pc: u64,
    ) -> Option<(BlockExit, u64)> {
        // POLYISA_JIT_PROF: exec_block 全体（翻訳・検索・実行の総量）。
        // 内側の成分（guest/ir/record/compile/sec）との差が
        // dispatch・帳簿の残りになる。
        prof_tick(prof_enabled(), &PROF_EXEC, || {
            self.exec_block_body(b, t, pc)
        })
    }

    /// `exec_block` の本体（計装の外側）。
    fn exec_block_body<T: Translate>(
        &mut self,
        b: &mut InterpBackend,
        t: &T,
        pc: u64,
    ) -> Option<(BlockExit, u64)> {
        self.chains += 1;
        // 連鎖の予算は guest 命令数で計る。ブロック数だと最大 16 命令の
        // ブロックが 512 連なって scheduler の量子を大きく破壊するので
        // 実命令数に比例させる。既定は 512 命令。
        let budget = chain_budget();
        // 診断: POLYISA_JIT_NOCHAIN で連結を止める（trace 比較用）。
        let nochain = nochain_enabled();
        let prof = prof_enabled();
        // 機械連結の状態。verify 中は hook を立てず、ブロック単位の
        // 照合を守る（X4: verify 有効時は chain 無効化の約束）。
        let scope = ChainScope {
            blocks: &raw const self.blocks,
            t,
        };
        let ep = self.chain_epoch(t, b);
        #[cfg(all(unix, target_arch = "x86_64"))]
        let hook = chain_lookup::<T> as *const () as usize;
        #[cfg(not(all(unix, target_arch = "x86_64")))]
        let hook = 0usize;
        let mut chain =
            (self.mc && !nochain && !verify_enabled() && !self.verify).then(|| ChainIo {
                hook,
                data: core::ptr::from_ref(&scope) as usize,
                budget,
                insns: 0,
                ran: 0,
                epoch: ep,
                calls: 0,
                patches: 0,
            });
        let first = self.exec_one(b, t, pc, &mut chain)?;
        let mut exit = first;
        // total は guest 命令数。機械連結の内側で消費した分は
        // ctx.chain_insns 経由で ch.insns に戻る。
        let mut total = match &chain {
            Some(ch) if ch.insns != 0 => ch.insns,
            _ => u64::from(self.cur_insns.max(1)),
        };
        while total < budget && !nochain {
            let BlockExit::Next(target) = exit else {
                break;
            };
            let key = t.key(b, target);
            let Some((c, keep, insns, _)) = self.blocks.get(&key).filter(|cell| cell.3 == target)
            else {
                break;
            };
            let insns = *insns;
            // シード = このブロックを含めた累計。連結が内側で伸びた分は
            // 戻り値として上書きされる。エポックもここで引き直す
            // （直前のブロックが invalidate を起こしていても新しい値を使う）。
            if let Some(ch) = chain.as_mut() {
                ch.insns = total + u64::from(insns.max(1));
                ch.epoch = self.chain_epoch(t, b);
            }
            let (x, inv) = prof_tick(prof, &PROF_GUEST, || {
                run_verified(b, c, keep.as_deref(), self.verify, &mut chain)
            });
            self.ran += 1;
            total = match &chain {
                Some(ch) => ch.insns,
                None => total + u64::from(insns.max(1)),
            };
            if inv {
                self.invalidate();
            }
            exit = x;
        }
        if let Some(ch) = chain {
            // 機械連結で実行したブロックも ran に数える
            // （avg_len = ran/chains が実連鎖長を映すように）。
            self.ran += ch.ran;
            self.mc_ran += ch.ran;
            self.mc_calls += ch.calls;
            self.mc_patched += ch.patches;
        }
        Some((exit, total))
    }

    /// 1 ブロックだけ実行する従来の経路（compile/hot/cold の処理）。
    fn exec_one<T: Translate>(
        &mut self,
        b: &mut InterpBackend,
        t: &T,
        pc: u64,
        chain: &mut Option<ChainIo>,
    ) -> Option<BlockExit> {
        let prof = prof_enabled();
        let key = t.key(b, pc);
        if self.cold.contains(&key) {
            return None;
        }
        if ironly_enabled() {
            // entry pc を照合して XOR 鍵の衝突（別 pc のブロックを返す）を排除する。
            if let Some(r) = self.ircache.get(&key).filter(|r| r.entry == pc) {
                let r = r.clone();
                remark_code(&mut b.mem, pc, r.fall);
                return Some(self.exec_ir(b, &r));
            }
            return match record_block(prof, t, b, pc) {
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
        // entry pc を照合して XOR 鍵の衝突（別 pc のブロックを返す）を排除する。
        if let Some((c, keep, insns, _)) = self.blocks.get(&key).filter(|cell| cell.3 == pc) {
            self.cur_insns = *insns;
            if let Some(ch) = chain.as_mut() {
                ch.insns = u64::from(self.cur_insns.max(1));
                ch.epoch = self.chain_epoch(t, b);
            }
            let (x, inv) = prof_tick(prof, &PROF_GUEST, || {
                run_verified(b, c, keep.as_deref(), self.verify, chain)
            });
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
        // fast miss。同世代の再訪は ircache で済ませ、内容で引く
        // 二次キャッシュの照合（ハッシュ）自体を飛ばす。二次キャッシュの
        // エントリはバイト列のハッシュで照合するので世代・空間を跨いで
        // 再利用でき、内容が変われば必ず外れて従来経路に落ちる。
        let n = {
            let n = self.hot.entry(key).or_insert(0);
            *n += 1;
            *n
        };
        if n == 1 {
            // M6 計装: この空間・世代・seg・モードでの初訪。
            self.first_visits += 1;
            self.spaces_seen.insert(b.mem.space_id());
        }
        if n < self.threshold
            && !noircache_enabled()
            && let Some(r) = self.ircache.get(&key).filter(|r| r.entry == pc)
        {
            remark_code(&mut b.mem, pc, r.fall);
            let warm = warm_opt();
            if warm != 0 && u64::from(n) == warm && !r.ir.opt {
                // 暖まったブロックは 1 度だけ最適化してキャッシュを
                // 差し替える。冷たいまま終わるブロックの optimize を
                // 払わないための遅延化。
                let rr = opt_rec(r);
                self.ircache.insert(key, std::rc::Rc::clone(&rr));
                return Some(self.exec_ir(b, &rr));
            }
            let r = r.clone();
            return Some(self.exec_ir(b, &r));
        }
        let ck = if nosec_enabled() { None } else { t.ckey(b, pc) };
        let mut miss = SecFind::NoEntry;
        let sec =
            ck.and_then(
                |ck| match prof_tick(prof, &PROF_SEC, || self.sec_find(b, t, ck, pc)) {
                    SecFind::Hit(i) => Some((ck, i)),
                    m => {
                        miss = m;
                        None
                    }
                },
            );
        if ck.is_some() {
            if sec.is_some() {
                self.sec_hit += 1;
            } else {
                self.sec_miss += 1;
                match miss {
                    SecFind::Hit(_) => {}
                    SecFind::NoEntry => self.sec_miss_noent += 1,
                    SecFind::Seg => self.sec_miss_seg += 1,
                    SecFind::Hash => self.sec_miss_hash += 1,
                }
            }
        }
        if let Some((ck, i)) = sec {
            {
                let e = &mut self.secondary.get_mut(&ck).expect("sec_find が返した鍵")[i];
                e.hits += 1;
            }
            let e = &self.secondary.get(&ck).expect("sec_find が返した鍵")[i];
            let end = e.end;
            if let Some(c) = &e.code {
                self.sec_hit_code += 1;
                remark_code(&mut b.mem, pc, end);
                // 機械語ごと再利用: 記録も翻訳も飛ばして fast cache に載せる。
                let c = std::rc::Rc::clone(c);
                let insns = e.insns;
                let keep = (verify_enabled() || self.verify)
                    .then(|| e.rec.clone())
                    .flatten();
                self.cur_insns = insns;
                // 機械語で走るようになった鍵の IR は二度と引かれない
                // （blocks の参照が先に来る）。ircache に残すとプロセス
                // 数だけ複製されたまま溜まるのでここで外す。
                self.ircache.remove(&key);
                let c2 = std::rc::Rc::clone(&c);
                let keep2 = keep.clone();
                self.blocks.insert(key, (c, keep, insns, pc));
                let cap = block_cap();
                if cap != 0 && self.blocks.len() >= cap {
                    // 上限を超えたので fast cache ごと全て破棄する。ブロック連結は
                    // エポックで無効化される。挿入したばかりの機械語は
                    // Rc の clone を手元に持つのでこの実行には使える。
                    self.invalidate();
                }
                let (c, keep) = (c2, keep2);
                if let Some(ch) = chain.as_mut() {
                    ch.insns = u64::from(insns.max(1));
                    ch.epoch = self.chain_epoch(t, b);
                }
                let (x, inv) = prof_tick(prof, &PROF_GUEST, || {
                    run_verified(b, &c, keep.as_deref(), self.verify, chain)
                });
                self.ran += 1;
                if inv {
                    self.invalidate();
                }
                return Some(x);
            }
        }
        if n < self.threshold {
            // 閾値に届くまでは IR 解釈で走る。記録は確定的なので
            // キャッシュして再利用する（コード書き込みでは
            // invalidate が ircache ごと全て落とす）。
            if let Some((ck, i)) = sec {
                self.sec_hit_rec += 1;
                // 二次キャッシュの記録を再利用して記録自体を飛ばす。
                let r = self.secondary.get(&ck).expect("sec_find が返した鍵")[i]
                    .rec
                    .clone()
                    .expect("code なしのエントリは rec を持つ");
                remark_code(&mut b.mem, pc, r.fall);
                if !noircache_enabled() {
                    self.ircache.insert(key, std::rc::Rc::clone(&r));
                }
                return Some(self.exec_ir(b, &r));
            }
            return match record_block(prof, t, b, pc) {
                Some(r) => {
                    let r = std::rc::Rc::new(r);
                    if let Some(ck) = ck {
                        prof_tick(prof, &PROF_SEC, || self.sec_insert(b, t, ck, pc, &r, None));
                    }
                    if !noircache_enabled() {
                        self.ircache.insert(key, std::rc::Rc::clone(&r));
                    }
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
            Some((ck, i)) => {
                self.sec_hit_rec += 1;
                let r = self.secondary.get(&ck).expect("sec_find が返した鍵")[i]
                    .rec
                    .clone()
                    .expect("code なしのエントリは rec を持つ");
                remark_code(&mut b.mem, pc, r.fall);
                (r, Some((ck, i)))
            }
            None => match record_block(prof, t, b, pc) {
                Some(r) => (std::rc::Rc::new(r), None),
                None => {
                    self.cold.insert(key);
                    return None;
                }
            },
        };
        // 遅延最適化: 記録は未最適化のままキャッシュされるので、翻訳の
        // 直前に最適化を保証する。暖機済み（あるいは二次キャッシュ由来の
        // 最適化済み）なら `Ir::opt` で no-op になり二重適用は起きない。
        let r = opt_rec(&r);
        // 機械連結対応でコンパイルするのは実行側でも連結し得るとき
        // だけ。verify 中は連結しないので従来形でよい。
        let mc = self.mc && !self.verify && !verify_enabled();
        // M6 計装: 空間別のコンパイル数と起因（記録再利用 / ミス理由）。
        *self.compiles_per_space.entry(b.mem.space_id()).or_insert(0) += 1;
        if sec.is_some() {
            self.compile_via_rec += 1;
        } else {
            match miss {
                SecFind::NoEntry | SecFind::Hit(_) => self.compile_via_noent += 1,
                SecFind::Seg => self.compile_via_seg += 1,
                SecFind::Hash => self.compile_via_hash += 1,
            }
        }
        let ct0 = host_tsc();
        PROF_IR_OPS.fetch_add(r.ir.ops.len() as u64, core::sync::atomic::Ordering::Relaxed);
        let cres = backend::compile_opts(&r, mc);
        let ct1 = host_tsc();
        PROF_COMPILE_TICKS.fetch_add(ct1 - ct0, core::sync::atomic::Ordering::Relaxed);
        PROF_COMPILE_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        match cres {
            Some(c) => {
                let c = std::rc::Rc::new(c);
                if let Some(ck) = ck {
                    match sec_slot {
                        Some((ck, i)) => {
                            let e =
                                &mut self.secondary.get_mut(&ck).expect("sec_find が返した鍵")[i];
                            e.code = Some(std::rc::Rc::clone(&c));
                            *self.compiles_per_content.entry((ck, e.hash)).or_insert(0) += 1;
                            // 機械語があるなら verify 以外では記録を捨てて
                            // エントリを軽くする。
                            if !verify_enabled() && !self.verify {
                                e.rec = None;
                            }
                        }
                        None => prof_tick(prof, &PROF_SEC, || {
                            self.sec_insert(b, t, ck, pc, &r, Some(std::rc::Rc::clone(&c)))
                        }),
                    }
                }
                let keep = if verify_enabled() || self.verify {
                    Some(std::rc::Rc::clone(&r))
                } else {
                    None
                };
                self.cur_insns = r.insns;
                // 暖機期間に積んだ IR は翻訳後は到達不能。保持し続けると
                // コンパイル中心の負荷で全ブロック分の IR が残り、
                // メモリ天井の主犯になる（マルチクレートで 17GB を実測）。
                self.ircache.remove(&key);
                let c2 = std::rc::Rc::clone(&c);
                let keep2 = keep.clone();
                self.blocks.insert(key, (c, keep, r.insns, pc));
                let cap = block_cap();
                if cap != 0 && self.blocks.len() >= cap {
                    self.invalidate();
                }
                let keep = keep2;
                let c = &c2;
                if let Some(ch) = chain.as_mut() {
                    ch.insns = u64::from(r.insns.max(1));
                    ch.epoch = self.chain_epoch(t, b);
                }
                let (x, inv) = prof_tick(prof, &PROF_GUEST, || {
                    run_verified(b, c, keep.as_deref(), self.verify, chain)
                });
                self.ran += 1;
                if inv {
                    self.invalidate();
                }
                Some(x)
            }
            None => Some(self.exec_ir(b, &r)),
        }
    }

    /// 記録したブロックを IR 解釈で走らせる。
    fn exec_ir(&mut self, b: &mut InterpBackend, r: &Recorded) -> BlockExit {
        self.interp += 1;
        self.cur_insns = r.insns;
        prof_tick(prof_enabled(), &PROF_IR, || {
            polyisa_ir::exec(&r.ir, b, r.fall).into()
        })
    }
}

pub use prof::{
    CHAIN_ALT, CHAIN_COLD, CHAIN_STALE, CHAIN_UNRES, MEMFAST_BLOCKS, MEMFAST_LD, MEMFAST_ST,
    PROF_C_MEM, PROF_C_PASS1, PROF_C_PASS2, PROF_COMPILE_COUNT, PROF_COMPILE_TICKS, PROF_EXEC,
    PROF_FUSE_FAIL, PROF_FUSE_HIT, PROF_FUSE_MISS, PROF_FUSE_TICKS, PROF_GUEST, PROF_HOOK,
    PROF_INTERP, PROF_IR, PROF_IR_OPS, PROF_R_DECODE, PROF_R_EMIT, PROF_R_OPT, PROF_RECORD,
    PROF_RECORD_N, PROF_SCHED, PROF_SEC, host_tsc, prof_enabled,
};
pub use verify::VERIFY_GLOBAL;

#[cfg(all(unix, target_arch = "x86_64"))]
use chain::chain_lookup;
use chain::{ChainIo, ChainScope, chain_budget, mc_enabled, nochain_enabled};
use prof::{chain_measure_enabled, prof_tick};
use sec_cache::{Sec, SecFind};
use verify::{run_verified, verify_enabled};

/// `t.record` を `PROF_RECORD` で計り、呼出し数を `PROF_RECORD_N` に足す。
fn record_block<T: Translate>(
    prof: bool,
    t: &T,
    b: &mut InterpBackend,
    pc: u64,
) -> Option<Recorded> {
    if prof {
        PROF_RECORD_N.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    prof_tick(prof, &PROF_RECORD, || t.record(b, pc))
}

/// POLYISA_JIT_WARMOPT: IR 解釈のまま `n` 回実行されたブロックを
/// 最適化する閾値（既定 0=暖機最適化なし）。記録時の一律 optimize だと翻訳されない
/// 冷たいブロックにまで全額払うことになり、暖機中の最適化も 8-63 回しか
/// 実行されないブロックでは解釈の高速化を回収できない（ctest cold 計測:
/// warm=8 で r_opt 48G ticks vs warm=0 で 11G、IR 解釈の増加は +20G に留まる）。
/// 翻訳時だけの最適化が最良なので既定は 0。起動時解決。
fn warm_opt() -> u64 {
    static ONCE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| {
        std::env::var("POLYISA_JIT_WARMOPT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    })
}

/// `rc` の IR が未最適化なら複製して最適化した新しい `Rc` を返す。
/// 最適化済みなら元をそのまま返す。`Ir::opt` フラグで冪等。
fn opt_rec(rc: &std::rc::Rc<polyisa_ir::Recorded>) -> std::rc::Rc<polyisa_ir::Recorded> {
    if rc.ir.opt {
        return std::rc::Rc::clone(rc);
    }
    let mut rr = (**rc).clone();
    let t0 = host_tsc();
    polyisa_ir::optimize(&mut rr.ir);
    PROF_R_OPT.fetch_add(
        host_tsc().wrapping_sub(t0),
        core::sync::atomic::Ordering::Relaxed,
    );
    std::rc::Rc::new(rr)
}

/// POLYISA_JIT_IRONLY: 全ブロックを IR 解釈だけで実行する診断。
/// 診断: ircache を無効化して記録を毎回やり直す（メモリ削減効果の
/// 測定用。POLYISA_JIT_NOIRCACHE）。
fn noircache_enabled() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_JIT_NOIRCACHE").is_some())
}

fn ironly_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_JIT_IRONLY").is_some())
}

/// 診断: POLYISA_JIT_NOSEC で二次キャッシュを無効化する（古いキャッシュ残存の切り分け用）。
fn nosec_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_JIT_NOSEC").is_some())
}

// 生成コードを試すので、バックエンドを持つホストだけで走らせる。
#[cfg(all(test, unix, target_arch = "x86_64"))]
mod chain_tests;
#[cfg(all(test, unix, target_arch = "x86_64"))]
mod fuzz_tests;
#[cfg(all(test, unix, target_arch = "x86_64"))]
mod shift_tests;
#[cfg(all(test, unix, target_arch = "x86_64"))]
mod tests;
#[cfg(all(test, unix, target_arch = "x86_64"))]
mod width_torture_tests;
