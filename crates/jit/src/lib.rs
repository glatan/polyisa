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

use ctx::chain_site;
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

/// `sec_find` の結果。ミスの理由を `sec_miss_*` で分類するため分ける。
enum SecFind {
    /// 内容の合うエントリの index。
    Hit(usize),
    /// `ck` にエントリ自体がない（まだ記録されていないか、evict 済み）。
    NoEntry,
    /// エントリはあるが fs/gs が全候補で不一致。
    Seg,
    /// fs/gs の合う候補はあるが内容ハッシュが全て不一致
    /// （読めない範囲を含む候補もこちら）。
    Hash,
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
    /// 挿入順の番号。退避巡回（`sec_ring`）の指す対象を特定する。
    seq: u64,
    /// 再利用された回数。一度も hit していないエントリは
    /// 単発ブロックの可能性が高く、上限到達時の eviction 対象にする。
    hits: u32,
    /// 挿入後まだ退避巡回を経ていない。若いエントリは hit していなくても
    /// 1 回の巡回までは生き残る（挿入直後に再利用機会が来る前に
    /// 掃除で消えるのを防ぐ）。
    young: bool,
    /// 記録結果。機械語の再利用が効かない下位経路（IR 解釈）や
    /// verify の keep 用に残す。コンパイル済みになったら verify
    /// 以外では捨ててエントリを軽くする。`ircache`/`blocks` と
    /// `Rc` で共有して再エントリの複製を避ける。
    rec: Option<std::rc::Rc<polyisa_ir::Recorded>>,
    /// コンパイル済みなら機械語。`blocks` と `Rc` で共有する。
    code: Option<std::rc::Rc<backend::Compiled>>,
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

    /// M6 計装の集約（POLYISA_STATS 出力用）。per-space 再暖機の定量:
    /// 空間ごとの初訪・コンパイル数、secondary hit の内訳（機械語の
    /// そのまま再利用 / 記録のみ再利用）、コンパイルの起因、同一内容の
    /// 再コンパイル（fs/gs 違い・同 pc 別内容）を返す。
    #[must_use]
    pub fn m6_report(&self) -> String {
        let dup_contents = self
            .compiles_per_content
            .values()
            .filter(|&&n| n > 1)
            .count();
        let excess: u64 = self
            .compiles_per_content
            .values()
            .map(|&n| u64::from(n.saturating_sub(1)))
            .sum();
        let max_per_space = self.compiles_per_space.values().copied().max().unwrap_or(0);
        format!(
            "first_visits={} spaces={} spaces_w_compile={} max_compiles_per_space={} sec_hit_code={} sec_hit_rec={} compile_via rec={} noent={} seg={} hash={} dup_contents={} excess_compiles={} ninv={}",
            self.first_visits,
            self.spaces_seen.len(),
            self.compiles_per_space.len(),
            max_per_space,
            self.sec_hit_code,
            self.sec_hit_rec,
            self.compile_via_rec,
            self.compile_via_noent,
            self.compile_via_seg,
            self.compile_via_hash,
            dup_contents,
            excess,
            self.ninv,
        )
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

    /// JIT 構造のメモリ見積もり（診断。単位はバイトと件数）。
    /// Vec の capacity ベースで、FastMap/HashMap の overhead は
    /// エントリ当たり 40B の近似。機械語は mmap なので含まない。
    #[must_use]
    pub fn mem_report(&self) -> String {
        let ir_bytes_of = |r: &polyisa_ir::Recorded| {
            r.ir.ops.capacity() * core::mem::size_of::<polyisa_ir::Inst>() + r.ir.wids.capacity()
        };
        let mut nblocks = 0usize;
        let mut blocks_ir = 0usize;
        let mut blocks_ir_n = 0usize;
        for cell in self.blocks.values() {
            nblocks += 1;
            if let Some(r) = &cell.1 {
                blocks_ir += ir_bytes_of(r);
                blocks_ir_n += 1;
            }
        }
        let mut nsec = 0usize;
        let mut sec_ir = 0usize;
        let mut sec_ir_n = 0usize;
        for v in self.secondary.values() {
            for sec in v.iter() {
                nsec += 1;
                if let Some(r) = &sec.rec {
                    sec_ir += ir_bytes_of(r);
                    sec_ir_n += 1;
                }
            }
        }
        let mut nirc = 0usize;
        let mut irc_ir = 0usize;
        for r in self.ircache.values() {
            nirc += 1;
            irc_ir += ir_bytes_of(r);
        }
        format!(
            "blocks={} blocks_ir_mb={} blocks_ir_n={} sec={} sec_ir_mb={} sec_ir_n={} ircache={} irc_ir_mb={} hot={} cold={}",
            nblocks,
            blocks_ir / 1048576,
            blocks_ir_n,
            nsec,
            sec_ir / 1048576,
            sec_ir_n,
            nirc,
            irc_ir / 1048576,
            self.hot.len(),
            self.cold.len()
        )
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

    /// secondary cache の参照。`ck` の候補のうち、ブロックが使う
    /// fs/gs が現在値と一致し、かつ現在のメモリ内容のハッシュが
    /// 記録時と一致するものを返す。ミスの理由も分類して返す。
    fn sec_find<T: Translate>(&self, b: &InterpBackend, t: &T, ck: u64, pc: u64) -> SecFind {
        let Some(v) = self.secondary.get(&ck) else {
            return SecFind::NoEntry;
        };
        let (fs, gs) = t.seg_bases(b);
        let mut seg_ok = false;
        for (i, e) in v.iter().enumerate() {
            if !(e.fs.is_none_or(|x| x == fs) && e.gs.is_none_or(|x| x == gs)) {
                continue;
            }
            seg_ok = true;
            if hash_fetch(&b.mem, pc, e.end) == Some(e.hash) {
                return SecFind::Hit(i);
            }
        }
        if seg_ok { SecFind::Hash } else { SecFind::Seg }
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
        let Some(hash) = hash_fetch(&b.mem, pc, rec.fall) else {
            return;
        };
        if code.is_some() {
            *self.compiles_per_content.entry((ck, hash)).or_insert(0) += 1;
        }
        if self.sec_len >= sec_cap() && !self.sec_evict_one() {
            // clock が一周しても退避対象がない = 全部が直近に再利用
            // された働いているキャッシュなので挿入を諦める。
            self.sec_dropped += 1;
            return;
        }
        let su = t.seg_used();
        self.sec_seq += 1;
        let seq = self.sec_seq;
        self.sec_ring.push_back((ck, seq));
        // 機械語付きなら verify 以外では記録を持たない（エントリを軽くする）。
        let keep_rec = code.is_none() || verify_enabled() || self.verify;
        self.secondary.entry(ck).or_default().push(Sec {
            end: rec.fall,
            hash,
            fs: su.fs,
            gs: su.gs,
            insns: rec.insns,
            seq,
            hits: 0,
            young: true,
            rec: keep_rec.then(|| std::rc::Rc::clone(rec)),
            code,
        });
        self.sec_len += 1;
    }

    /// cap 到達時に挿入順で 1 エントリ退避する。退避対象は
    /// 「一度も hit せず、1 回の巡回猶予も経た」エントリに限る
    /// （再利用実績のあるエントリは保護する）。保護されたものは
    /// 末尾へ回し直す。探索は定数個で打ち切り（次の挿入時に続きから
    /// 進む）ので、見つからなければ挿入側が諦める。打ち切らないと
    /// 全エントリが生きている状態で挿入ごとに全走査になってしまう。
    fn sec_evict_one(&mut self) -> bool {
        for _ in 0..64 {
            let Some((ck, seq)) = self.sec_ring.pop_front() else {
                return false;
            };
            let Some(v) = self.secondary.get_mut(&ck) else {
                continue; // 既に消えたエントリの残骸
            };
            let Some(i) = v.iter().position(|e| e.seq == seq) else {
                continue;
            };
            let e = &mut v[i];
            if e.hits > 0 {
                // 再利用実績あり: 保護して末尾へ回し直す。
                self.sec_ring.push_back((ck, seq));
                continue;
            }
            if e.young {
                // 挿入直後: 猶予を 1 回だけ与えて末尾へ回し直す。
                e.young = false;
                self.sec_ring.push_back((ck, seq));
                continue;
            }
            v.remove(i);
            if v.is_empty() {
                self.secondary.remove(&ck);
            }
            self.sec_len -= 1;
            self.sec_evicted += 1;
            return true;
        }
        false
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

/// POLYISA_JIT_VERIFY: コンパイル済みブロックの実行を IR 解釈と照合する
/// 診断。state を snapshot し、compiled のあとに復元して IR 解釈を走らせ、
/// ctrl outcome と state を比較する。ずれたら entry と差分を報告する。
/// verify がプロセス内で一度でも有効化されたか。compile 時の
/// fast memory path 抑制に使う（x64 側から参照）。
/// POLYISA_JIT_PROF の計測用カウンタ（rdtsc 累計）。
pub static PROF_GUEST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// compile_opts に費やした rdtsc 総数と回数(診断)。
pub static PROF_COMPILE_TICKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static PROF_C_PASS1: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static PROF_C_PASS2: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static PROF_C_MEM: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// FlagsX86→抽出→分岐 の融合が決まった分岐 op の数（適用率計測）。
pub static PROF_FUSE_HIT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// 融合できなかった `If`/`Branch` op の数。
pub static PROF_FUSE_MISS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// 純粋旗錐なのに融合できなかった分岐の数（適用率の残り分）。
pub static PROF_FUSE_FAIL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// 融合検出パス自体の rdtsc 累計（POLYISA_JIT_PROF 分解用）。
pub static PROF_FUSE_TICKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static PROF_COMPILE_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 計測用: コンパイルした IR の総 op 数。
pub static PROF_IR_OPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `exec_block` 全体の rdtsc 総数（JIT 管理下の実行・翻訳・検索の全量）。
/// 内側の成分（GUEST/IR/RECORD/COMPILE/SEC）との差が dispatch・帳簿の残り。
pub static PROF_EXEC: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `polyisa_ir::exec`（IR 解釈で実行したブロック）の rdtsc 総数。
pub static PROF_IR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `Translate::record`（デコード記録 + optimize を含む）の rdtsc 総数。
pub static PROF_RECORD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `Translate::record` の呼出し回数。`PROF_RECORD` との対で
/// 1 回あたりのコストが出る。
pub static PROF_RECORD_N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `record` の内訳（翻訳器側が区間を計って足す）: 命令デコード /
/// IR emit / `polyisa_ir::optimize`。和と `PROF_RECORD` の差が
/// 記録ループの残り（IrBackend の初期化・境界判定・rollback 等）。
pub static PROF_R_DECODE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static PROF_R_EMIT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static PROF_R_OPT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// secondary cache の検索・登録（内容ハッシュを含む）の rdtsc 総数。
pub static PROF_SEC: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 生成コードから呼ぶ `chain_lookup` の rdtsc 総数。`PROF_GUEST` の内訳。
pub static PROF_HOOK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 記録できない入口をインタプリタで 1 命令進めた時間の rdtsc 総数
/// （計測は呼び出し側の `cli` が行う）。
pub static PROF_INTERP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `after_step_n`（スケジューラの量子計算・シグナル配送・ preempt）
/// の rdtsc 総数。exec_block の外側で wall の残りを分解するためのもの
/// （計測は呼び出し側の `cli` が行う）。
pub static PROF_SCHED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// コンパイル済みブロック中の fast-path 適格メモリ操作の計数。
pub static MEMFAST_BLOCKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static MEMFAST_LD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static MEMFAST_ST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// POLYISA_CHAIN_MEASURE 計装: `chain_lookup` 呼出の内訳。
/// UNRES = 完全鍵でターゲットが引けなかった（未翻訳・世代/空間違い）、
/// ALT = サイトがこのエポックで別ターゲットに束縛済み（条件分岐の
/// 第2方向や多形態の交互）、STALE = サイトが過去エポック束縛
/// （CNT>0）、COLD = サイトがまだ一度も張られていない。
pub static CHAIN_UNRES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static CHAIN_ALT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static CHAIN_STALE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static CHAIN_COLD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// POLYISA_JIT_PROF: 区間計測の有効化。既定では rdtsc の発行自体を
/// 省くため、各計測点はこのフラグで囲う（OnceLock で 1 回だけ解決）。
#[must_use]
pub fn prof_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_JIT_PROF").is_some())
}

/// rdtsc の値。wall やフォールバック側の区間を呼び出し側（cli 等）
/// が計測カウンタと同じ単位で揃えるための公開版。x86-64 以外では 0。
#[must_use]
#[inline]
pub fn host_tsc() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: x86-64 の基本命令 RDTSC は常に利用可能でメモリに触れない。
        unsafe { core::arch::x86_64::_rdtsc() }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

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

/// `on` のときだけ区間を rdtsc で計り `ctr` に足す。無効時は
/// `f` をそのまま呼ぶ（コストは分岐 1 つ）。
#[inline]
fn prof_tick<R>(on: bool, ctr: &std::sync::atomic::AtomicU64, f: impl FnOnce() -> R) -> R {
    if !on {
        return f();
    }
    let t0 = host_tsc();
    let r = f();
    let t1 = host_tsc();
    ctr.fetch_add(t1 - t0, core::sync::atomic::Ordering::Relaxed);
    r
}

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

/// POLYISA_JIT_CHAIN_INSNS: 連鎖の guest 命令数予算（既定 512）。
/// exec_block ごとに env を読むのはホットパスで無駄なので起動時に解決する。
fn chain_budget() -> u64 {
    static ONCE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| {
        std::env::var("POLYISA_JIT_CHAIN_INSNS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(512)
    })
}

/// POLYISA_JIT_NOCHAIN: 連結を止める診断フラグ（起動時解決）。
fn nochain_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_JIT_NOCHAIN").is_some())
}

/// 診断: POLYISA_JIT_NOSEC で二次キャッシュを無効化する（古いキャッシュ残存の切り分け用）。
fn nosec_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_JIT_NOSEC").is_some())
}

fn run_verified(
    b: &mut InterpBackend,
    c: &backend::Compiled,
    ir: Option<&polyisa_ir::Recorded>,
    fail: bool,
    chain: &mut Option<ChainIo>,
) -> (BlockExit, bool) {
    let Some(rec) = ir else {
        return call_block(b, c, chain);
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
    let (x, inv) = call_block(b, c, &mut None);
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

/// `chain_hook` が触るもの。生成コードの実行中は読み出しだけを
/// 行う（`blocks` への挿入・invalidate は呼び出しの合間にホスト側で
/// 起こるので、実行中に参照するマップは不変）。
struct ChainScope<T: Translate> {
    blocks: *const FastMap<u64, BlockCell>,
    t: *const T,
}

/// `exec_block` から生成コードへ渡す機械連結の状態。
/// `insns` はこの呼び出しまでの累計 guest 命令数のシードで、
/// `call_block` が ctx へ移し、連結した分を足して戻す。
struct ChainIo {
    /// `chain_lookup::<T>` の番地。0 なら生成コードは連結を試みない。
    hook: usize,
    /// `ChainScope<T>` へのポインタ。
    data: usize,
    /// 連鎖の命令数上限。
    budget: u64,
    /// シード → 戻りの累計 guest 命令数。
    insns: u64,
    /// hook/直跳び経由で実行したブロックの累計。
    ran: u64,
    /// 連鎖エポック（`Jit::chain_epoch` の値）。invalidate や世代・
    /// 空間の変化で張り替え済みサイトを無効化する。call_block 直前の
    /// シード点で都度再計算する（exec_block 途中の invalidate に追従）。
    epoch: u64,
    /// `chain_lookup` の呼び出し累計。
    calls: u64,
    /// 遅延パッチの張り替え累計。
    patches: u64,
}

/// Next 出口から生成コードが呼ぶ連結先探索。`pc` のブロックの
/// chain entry を返し、連結できなければ 0 を返す。
/// 完全鍵を毎回引くので世代・空間・fs/gs・モードの違いは lookup の
/// 不命中として正しく処理される（遷移ごとの鍵検証を兼ねる）。
///
/// 解決した遷移は `site` が指すパッチサイトを (ctrl,epoch) 検査つきの
/// 直跳びへ張り替え、以後の遷移は hook を通らない。張り替えるのは
/// サイトの EPO が現在の `chain_epoch` と違うときだけで、同一エポック
/// 内の多形態ターゲットは先着の束縛を維持したまま hook 経由で処理する。
/// `site` は生成コードが `lea` で渡す自身のサイト先頭、`src` はその
/// ブロックの entry（ソースを現在鍵で引いて site の所属を検査する）。
///
/// # 安全性
/// `ctx` は生成コードの実行中だけ有効な `RtCtx` で、`ctx.chain_data`
/// は呼び出し側が生かしている `ChainScope<T>` を指す。`site` は
/// 呼び出し元ブロックのコード内を指す（`patch_at` が範囲を検査する）。
#[cfg(all(unix, target_arch = "x86_64"))]
unsafe extern "sysv64" fn chain_lookup<T: Translate>(
    ctx: *mut RtCtx,
    pc: u64,
    site: *mut u8,
    src: u64,
) -> u64 {
    // 計装時だけ区間を計る（guest 実行時間の内訳として数える）。
    prof_tick(prof_enabled(), &PROF_HOOK, || {
        // SAFETY: chain_lookup の呼び出し規約が chain_lookup_body と同一の前提を保証する。
        unsafe { chain_lookup_body::<T>(ctx, pc, site, src) }
    })
}

/// `chain_lookup` の本体（計装の外側）。安全性は `chain_lookup` と同じ。
unsafe fn chain_lookup_body<T: Translate>(
    ctx: *mut RtCtx,
    pc: u64,
    site: *mut u8,
    src: u64,
) -> u64 {
    // SAFETY: 上記。hook は `call` でしか呼ばれず、ctx/backend は
    // 生きたものを指す。
    let ctx = unsafe { &mut *ctx };
    ctx.pc = pc;
    ctx.chain_calls += 1;
    if ctx.invalidate != 0 {
        return 0;
    }
    // SAFETY: ctx.chain_data は呼び出し元が生かしている共有可能な ChainScope<T> を指す。
    let sc = unsafe { &*(ctx.chain_data as *const ChainScope<T>) };
    // SAFETY: ctx.backend は呼び出しの間だけ排他に借用できる生きた InterpBackend を指す。
    let b = unsafe { &mut *(ctx.backend as *mut InterpBackend) };
    // SAFETY: sc.t は ChainScope の生存期間中不変に保たれる Translate 実装を指す。
    let t = unsafe { &*sc.t };
    // SAFETY: sc.blocks はブロック実行中変更されないブロック表を指す。
    let blocks = unsafe { &*sc.blocks };
    let key = t.key(b, pc);
    let meas = chain_measure_enabled();
    let Some((c, _, insns, _)) = blocks.get(&key).filter(|cell| cell.3 == pc) else {
        if meas {
            CHAIN_UNRES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        return 0;
    };
    let Some(addr) = c.chain_addr() else { return 0 };
    // 遅延パッチ: 解決した遷移を直跳びに張り替える。frame/budget の
    // 条件はサイトが都度検査するので、今回が連結不能でも張ってよい。
    if !site.is_null() && ctx.chain_epoch != 0 {
        let skey = t.key(b, src);
        if let Some((sc_, _, _, _)) = blocks.get(&skey).filter(|cell| cell.3 == src) {
            if meas {
                use core::sync::atomic::Ordering::Relaxed;
                let epo = sc_.site_read(site as usize, chain_site::EPO).unwrap_or(0);
                if epo == ctx.chain_epoch {
                    CHAIN_ALT.fetch_add(1, Relaxed);
                } else if sc_.site_read(site as usize, chain_site::CNT).unwrap_or(0) == 0 {
                    CHAIN_COLD.fetch_add(1, Relaxed);
                } else {
                    CHAIN_STALE.fetch_add(1, Relaxed);
                }
            }
            let epoch = ctx.chain_epoch;
            // EPO は RX のまま読めるので、現行束縛なら書き込み窓を
            // 開けない。多形態の別ターゲットはここで抜ける。
            if sc_.site_read(site as usize, chain_site::EPO) != Some(epoch) {
                // エポックが交互するサイト（fs/gs が頻繁に変わる文脈）
                // は張り替えても発火しないので回数を打ち切る。打ち止め
                // 後は束縛済み側だけ直跳びし、残りは hook のまま処理する。
                // Gap: GAP-0103
                const PATCH_MAX: u64 = 16;
                let cnt = sc_
                    .site_read(site as usize, chain_site::CNT)
                    .unwrap_or(u64::MAX);
                if cnt < PATCH_MAX {
                    let req = u64::from(c.req_frame());
                    let n = (*insns).max(1);
                    let mut applied = false;
                    let _ = sc_.patch_at(site as usize, |w| unsafe {
                        // SAFETY: w は patch_at が検査したサイト内の番地。
                        (w.add(chain_site::EXP) as *mut u64).write_unaligned(pc);
                        (w.add(chain_site::REQ) as *mut u64).write_unaligned(req);
                        (w.add(chain_site::INSNS) as *mut u32).write_unaligned(n);
                        (w.add(chain_site::TGT) as *mut u64).write_unaligned(addr as u64);
                        (w.add(chain_site::CNT) as *mut u64).write_unaligned(cnt + 1);
                        // 最後に EPO を書いて「このエポックで張り済み」にする。
                        (w.add(chain_site::EPO) as *mut u64).write_unaligned(epoch);
                        applied = true;
                    });
                    if applied {
                        ctx.chain_patches += 1;
                    }
                }
            }
        }
    }
    // フレームは連結元のまま使い回すので、収まらないターゲットと
    // 量子超過はホスト側のソフトウェア連結へ任せる。
    if u64::from(c.req_frame()) > ctx.chain_frame || ctx.chain_insns >= ctx.chain_budget {
        return 0;
    }
    ctx.chain_insns += u64::from((*insns).max(1));
    ctx.chain_ran += 1;
    addr as u64
}

/// 機械連結は既定で有効（Next 出口でホストへ戻らず直接 jmp）。
/// POLYISA_JIT_NOMC で無効化できる。compute で 1.75x・compile で
/// -18% の実測があり、chain_tests のオラクル照合を通っている。
fn mc_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_JIT_NOMC").is_none())
}

/// コンパイル済みブロックを実行し、`RtCtx` の出口を `BlockExit` にする。
/// 2 番目の返り値はブロックの破棄要求（コードのページへの書き込み）。
fn call_block(
    b: &mut InterpBackend,
    c: &backend::Compiled,
    chain: &mut Option<ChainIo>,
) -> (BlockExit, bool) {
    let ch = chain.as_mut();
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
        chain_hook: ch.as_ref().map_or(0, |x| x.hook),
        chain_data: ch.as_ref().map_or(0, |x| x.data),
        chain_sp: 0,
        chain_frame: 0,
        chain_insns: ch.as_ref().map_or(0, |x| x.insns),
        chain_budget: ch.as_ref().map_or(0, |x| x.budget),
        chain_ran: 0,
        chain_epoch: ch.as_ref().map_or(0, |x| x.epoch),
        chain_calls: 0,
        chain_patches: 0,
        mem_ld_page: u64::MAX,
        mem_ld_delta: 0,
        mem_st_page: u64::MAX,
        mem_st_delta: 0,
    };
    // SAFETY: ctx はこの呼び出しの間だけ有効で、backend/state は
    // 生きた InterpBackend を指す。生成コードは ctx 経由だけが触る。
    unsafe { c.call(&mut ctx) };
    if let Some(ch) = ch {
        ch.insns = ctx.chain_insns;
        ch.ran += ctx.chain_ran;
        ch.calls += ctx.chain_calls;
        ch.patches += ctx.chain_patches;
    }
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
        let c = backend::compile_opts(&rec, false).expect("コンパイルできる");
        let mut got = InterpBackend::new(64);
        got.set(StateRef::<W64>::from_offset(0), 3);
        let (x, _inv) = call_block(&mut got, &c, &mut None);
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
        let c = backend::compile_opts(&rec, false).expect("コンパイルできる");
        let mut b = InterpBackend::new(64);
        let (x, _inv) = call_block(&mut b, &c, &mut None);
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

    /// M4: FlagsX86→抽出→If/Branch の融合経路の照合。
    /// kind(add/sub/logic)×抽出条件の形×被演算子の直積で、IR 解釈と
    /// 生成コードの結果（If 腕が書く state と Branch の出口）を比較する。
    #[test]
    fn fused_flags_branch_matches_ir_exec() {
        use polyisa_ir::{BinOp, Inst, Ir, Wid};
        use polyisa_sem::{Cmp, W32};

        // 抽出条件の形。フラグワード f (W32) から W1 条件を作る
        // op 列を push してその Id を返す。guest の cc() の IR 展開をなぞる。
        fn cone_ops(ops: &mut Vec<Inst>, wids: &mut Vec<Wid>, f: u32, shape: u8) -> u32 {
            fn def(wids: &mut Vec<Wid>, w: Wid) -> u32 {
                let d = wids.len() as u32;
                wids.push(w);
                d
            }
            fn konst(ops: &mut Vec<Inst>, wids: &mut Vec<Wid>, v: u128) -> u32 {
                let d = def(wids, Wid::W32);
                ops.push(Inst::Const { d, w: Wid::W32, v });
                d
            }
            fn and(ops: &mut Vec<Inst>, wids: &mut Vec<Wid>, a: u32, k: u128) -> u32 {
                let k = konst(ops, wids, k);
                let d = def(wids, Wid::W32);
                ops.push(Inst::Bin {
                    d,
                    op: BinOp::And,
                    a,
                    b: k,
                    w: Wid::W32,
                });
                d
            }
            fn cmp(ops: &mut Vec<Inst>, wids: &mut Vec<Wid>, op: Cmp, a: u32, b: u32) -> u32 {
                let d = def(wids, Wid::W1);
                ops.push(Inst::Cmp {
                    d,
                    op,
                    a,
                    b,
                    w: Wid::W32,
                });
                d
            }
            fn num(ops: &mut Vec<Inst>, wids: &mut Vec<Wid>, c: u32) -> u32 {
                let one = konst(ops, wids, 1);
                let z = konst(ops, wids, 0);
                let d = def(wids, Wid::W32);
                ops.push(Inst::Sel {
                    d,
                    c,
                    t: one,
                    f: z,
                    w: Wid::W32,
                });
                d
            }
            fn or(ops: &mut Vec<Inst>, wids: &mut Vec<Wid>, a: u32, b: u32) -> u32 {
                let d = def(wids, Wid::W32);
                ops.push(Inst::Bin {
                    d,
                    op: BinOp::Or,
                    a,
                    b,
                    w: Wid::W32,
                });
                d
            }
            let zero = konst(ops, wids, 0);
            match shape {
                0 => {
                    let m = and(ops, wids, f, 0x40);
                    cmp(ops, wids, Cmp::Ne, m, zero) // ZF
                }
                1 => {
                    let m = and(ops, wids, f, 0x40);
                    cmp(ops, wids, Cmp::Eq, m, zero) // !ZF
                }
                2 => {
                    let m = and(ops, wids, f, 0x01);
                    cmp(ops, wids, Cmp::Ne, m, zero) // CF
                }
                3 => {
                    let m = and(ops, wids, f, 0x01);
                    cmp(ops, wids, Cmp::Eq, m, zero) // !CF
                }
                4 => {
                    let m = and(ops, wids, f, 0x80);
                    cmp(ops, wids, Cmp::Ne, m, zero) // SF
                }
                5 => {
                    let m = and(ops, wids, f, 0x800);
                    cmp(ops, wids, Cmp::Ne, m, zero) // OF
                }
                6 => {
                    let m = and(ops, wids, f, 0x04);
                    cmp(ops, wids, Cmp::Ne, m, zero) // PF
                }
                7 => {
                    // CF|ZF (jbe)
                    let cf = and(ops, wids, f, 0x01);
                    let zf = and(ops, wids, f, 0x40);
                    let o = or(ops, wids, cf, zf);
                    cmp(ops, wids, Cmp::Ne, o, zero)
                }
                8 | 9 => {
                    // sf==of (jge) / sf!=of (jl)
                    let m1 = and(ops, wids, f, 0x80);
                    let c1 = cmp(ops, wids, Cmp::Ne, m1, zero);
                    let sn = num(ops, wids, c1);
                    let m2 = and(ops, wids, f, 0x800);
                    let c2 = cmp(ops, wids, Cmp::Ne, m2, zero);
                    let on = num(ops, wids, c2);
                    let op = if shape == 8 { Cmp::Eq } else { Cmp::Ne };
                    cmp(ops, wids, op, sn, on)
                }
                _ => {
                    // !CF & !ZF (ja): !(cf|zf)
                    let cf = and(ops, wids, f, 0x01);
                    let zf = and(ops, wids, f, 0x40);
                    let o = or(ops, wids, cf, zf);
                    cmp(ops, wids, Cmp::Eq, o, zero)
                }
            }
        }

        // (x, y, old_flags) の入力セット。非旗ビットにゴミを入れて
        // 併合側の経路も実際に通す。
        let cases32: [(u64, u64, u64); 10] = [
            (0, 0, 0x202),
            (1, 1, 0xffff0b57),
            (0, 1, 0x202),
            (0x7fff_ffff, 1, 0xffff0b57),
            (0x8000_0000, 0x7fff_ffff, 0x202),
            (0xffff_ffff, 1, 0xffff0b57),
            (0x1234_5678, 0x9abc_def0, 0x202),
            (5, 5, 0xffff0b57),
            (0xffff_ffff, 0xffff_ffff, 0x202),
            (0x4000_0000, 0x4000_0000, 0xffff0b57),
        ];
        let cases64: [(u64, u64, u64); 4] = [
            (0, 0, 0x202),
            (0x8000_0000_0000_0000, 1, 0xffff0b57),
            (u64::MAX, 1, 0x202),
            (0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000, 0xffff0b57),
        ];

        let hit0 = PROF_FUSE_HIT.load(core::sync::atomic::Ordering::Relaxed);
        for wide in [false, true] {
            let w = if wide { Wid::W64 } else { Wid::W32 };
            let cases: &[(u64, u64, u64)] = if wide { &cases64 } else { &cases32 };
            for kind in 0u8..3 {
                for shape in 0u8..11 {
                    for &(xi, yi, oldi) in cases.iter() {
                        let mut wids: Vec<Wid> = Vec::new();
                        let mut ops: Vec<Inst> = Vec::new();
                        macro_rules! def {
                            ($w:expr) => {{
                                let d = wids.len() as u32;
                                wids.push($w);
                                d
                            }};
                        }
                        let x = def!(w);
                        ops.push(Inst::Get { d: x, off: 0, w });
                        let y = def!(w);
                        ops.push(Inst::Get { d: y, off: 8, w });
                        let v = def!(w);
                        let bop = match kind {
                            0 => BinOp::Add,
                            1 => BinOp::Sub,
                            _ => BinOp::And,
                        };
                        ops.push(Inst::Bin {
                            d: v,
                            op: bop,
                            a: x,
                            b: y,
                            w,
                        });
                        let old = def!(Wid::W32);
                        ops.push(Inst::Get {
                            d: old,
                            off: 68,
                            w: Wid::W32,
                        });
                        let bits = def!(Wid::W32);
                        ops.push(Inst::FlagsX86 {
                            d: bits,
                            kind,
                            x,
                            y,
                            v,
                            w,
                        });
                        let km = def!(Wid::W32);
                        ops.push(Inst::Const {
                            d: km,
                            w: Wid::W32,
                            v: !0x8D5u64 as u128,
                        });
                        let cleared = def!(Wid::W32);
                        ops.push(Inst::Bin {
                            d: cleared,
                            op: BinOp::And,
                            a: old,
                            b: km,
                            w: Wid::W32,
                        });
                        let f = def!(Wid::W32);
                        ops.push(Inst::Bin {
                            d: f,
                            op: BinOp::Or,
                            a: cleared,
                            b: bits,
                            w: Wid::W32,
                        });
                        ops.push(Inst::Set {
                            off: 68,
                            w: Wid::W32,
                            v: f,
                        });
                        let c = cone_ops(&mut ops, &mut wids, f, shape);
                        // If: 条件で off 16 に 0xAA/0xBB を書き分ける。
                        // Branch: 条件で 0x300 に飛ぶ（両方を同一 IR に混ぜると
                        // Branch 先の制御が絡むので If と Branch は別 rec）。
                        for use_branch in [false, true] {
                            let mut ops2 = ops.clone();
                            let mut wids2 = wids.clone();
                            if use_branch {
                                ops2.push(Inst::Branch { c, target: 0x300 });
                            } else {
                                let ka = wids2.len() as u32;
                                wids2.push(Wid::W64);
                                ops2.push(Inst::Const {
                                    d: ka,
                                    w: Wid::W64,
                                    v: 0xAA,
                                });
                                let kb = wids2.len() as u32;
                                wids2.push(Wid::W64);
                                ops2.push(Inst::Const {
                                    d: kb,
                                    w: Wid::W64,
                                    v: 0xBB,
                                });
                                ops2.push(Inst::If {
                                    c,
                                    t: vec![Inst::Set {
                                        off: 16,
                                        w: Wid::W64,
                                        v: ka,
                                    }],
                                    f: vec![Inst::Set {
                                        off: 16,
                                        w: Wid::W64,
                                        v: kb,
                                    }],
                                });
                            }
                            let mut ir = Ir {
                                wids: wids2,
                                ops: ops2,
                                opt: false,
                            };
                            polyisa_ir::optimize(&mut ir);
                            let rec = polyisa_ir::Recorded {
                                entry: 0x100,
                                fall: 0x104,
                                ir,
                                insns: 1,
                            };
                            // IR 解釈
                            let mut want = InterpBackend::new(128);
                            want.set(StateRef::<W64>::from_offset(0), xi);
                            want.set(StateRef::<W64>::from_offset(8), yi);
                            want.set(StateRef::<W32>::from_offset(68), oldi as u32);
                            let out = polyisa_ir::exec(&rec.ir, &mut want, rec.fall);
                            // 生成コード
                            let cc = backend::compile_opts(&rec, false).expect("コンパイル");
                            let mut got = InterpBackend::new(128);
                            got.set(StateRef::<W64>::from_offset(0), xi);
                            got.set(StateRef::<W64>::from_offset(8), yi);
                            got.set(StateRef::<W32>::from_offset(68), oldi as u32);
                            let (x_out, _inv) = call_block(&mut got, &cc, &mut None);
                            assert_eq!(
                                got.get(StateRef::<W32>::from_offset(68)),
                                want.get(StateRef::<W32>::from_offset(68)),
                                "eflags wide={wide} kind={kind} shape={shape} x={xi:#x} y={yi:#x} old={oldi:#x} br={use_branch}"
                            );
                            if use_branch {
                                let want_next = match out {
                                    polyisa_ir::IrOutcome::Next(t) => t,
                                    o => panic!("IR exec {o:?}"),
                                };
                                let got_next = match x_out {
                                    BlockExit::Next(t) => t,
                                    o => panic!("compiled {o:?}"),
                                };
                                assert_eq!(
                                    got_next, want_next,
                                    "branch wide={wide} kind={kind} shape={shape} x={xi:#x} y={yi:#x} br"
                                );
                            } else {
                                assert_eq!(
                                    got.get(StateRef::<W64>::from_offset(16)),
                                    want.get(StateRef::<W64>::from_offset(16)),
                                    "if-arm wide={wide} kind={kind} shape={shape} x={xi:#x} y={yi:#x} old={oldi:#x}"
                                );
                            }
                        }
                    }
                }
            }
        }
        // 全 shape×kind×幅で融合が立ったこと（立たなければこのテストは
        // 融合経路を何も検証していないことになる）。
        let hits = PROF_FUSE_HIT.load(core::sync::atomic::Ordering::Relaxed) - hit0;
        // 並列テストの分も足り得るので下限だけ見る。
        assert!(
            hits >= (2 * 3 * 11 * 10 + 2 * 3 * 11 * 4) as u64,
            "hits={hits}"
        );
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
        let c = backend::compile_opts(&rec, false).expect("コンパイルできる");
        let mut got = InterpBackend::new(64);
        got.set(StateRef::<W64>::from_offset(0), data);
        got.set(StateRef::<W64>::from_offset(8), count);
        call_block(&mut got, &c, &mut None);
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
                opt: false,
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
            let Some(c) = backend::compile_opts(&rec, false) else {
                continue;
            };
            let (got_out, _) = call_block(&mut got, &c, &mut None);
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
        let c = backend::compile_opts(&rec, false).expect("コンパイルできる");
        let (x, _inv) = call_block(&mut got, &c, &mut None);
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

    /// 除算インライン化のエッジケース: IR は全域定義(0 除算は商=全ビット1・
    /// 剰余=被除数、MIN/-1 は wrapping)なので host の div/idiv の trap を
    /// 起こさず IR の答えと一致しなければならない。
    #[test]
    fn div_edge_cases_match_ir() {
        // (dividend, divisor) の組を W64/W32・4 演算で網羅する。
        let cases: &[u64] = &[
            0,
            1,
            7,
            100,
            u64::from(u32::MAX),
            1u64 << 63,
            u64::MAX,
            // i64::MIN 相当
            1u64 << 63,
        ];
        for &a in cases {
            for &b in cases {
                let mut got = run_both(
                    move |bb| {
                        let x = bb.get(StateRef::<W64>::from_offset(0));
                        let y = bb.get(StateRef::<W64>::from_offset(8));
                        let q = bb.udiv::<W64>(x, y);
                        bb.set(StateRef::<W64>::from_offset(16), q);
                        let r = bb.urem::<W64>(x, y);
                        bb.set(StateRef::<W64>::from_offset(24), r);
                        let sq = bb.sdiv::<W64>(x, y);
                        bb.set(StateRef::<W64>::from_offset(32), sq);
                        let sr = bb.srem::<W64>(x, y);
                        bb.set(StateRef::<W64>::from_offset(40), sr);
                        Ok(())
                    },
                    &[(0, a), (8, b)],
                );
                let _ = got.get(StateRef::<W64>::from_offset(16));
            }
        }
        // -1 除算・MIN/-1 の定点(符号ありで特に重要)。
        for (a, b) in [
            (100u64, u64::MAX),     // 100 / -1
            (1u64 << 63, u64::MAX), // MIN / -1
            (u64::MAX, u64::MAX),   // -1 / -1
            (0, u64::MAX),          // 0 / -1
        ] {
            run_both(
                move |bb| {
                    let x = bb.get(StateRef::<W64>::from_offset(0));
                    let y = bb.get(StateRef::<W64>::from_offset(8));
                    let sq = bb.sdiv::<W64>(x, y);
                    bb.set(StateRef::<W64>::from_offset(16), sq);
                    let sr = bb.srem::<W64>(x, y);
                    bb.set(StateRef::<W64>::from_offset(24), sr);
                    Ok(())
                },
                &[(0, a), (8, b)],
            );
        }
        // W32 の経路も独立に打つ(32 ビット除算の正準化)。
        for (a, b) in [
            (100u64, 7u64),
            (100, 0),
            (0xffff_ffff, 1),
            (0x8000_0000, 0xffff_ffff), // i32::MIN / -1
            (7, 0),
        ] {
            run_both(
                move |bb| {
                    let x = bb.get(StateRef::<W32>::from_offset(0));
                    let y = bb.get(StateRef::<W32>::from_offset(8));
                    let q = bb.udiv::<W32>(x, y);
                    bb.set(StateRef::<W32>::from_offset(16), q);
                    let r = bb.urem::<W32>(x, y);
                    bb.set(StateRef::<W32>::from_offset(20), r);
                    let sq = bb.sdiv::<W32>(x, y);
                    bb.set(StateRef::<W32>::from_offset(24), sq);
                    let sr = bb.srem::<W32>(x, y);
                    bb.set(StateRef::<W32>::from_offset(28), sr);
                    Ok(())
                },
                &[(0, a), (8, b)],
            );
        }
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

/// 機械連結（`set_mc`）の照合。連鎖全体を IR 解釈のオラクルと比べる:
/// 同じ初期 state/memory から連鎖全体を走らせ、最終の
/// state/memory/出口が一致することを見る。生成コードを実行するので
/// バックエンドを持つホスト限定。
#[cfg(all(test, unix, target_arch = "x86_64"))]
mod chain_tests {
    use super::*;
    use polyisa_ir::{Inst, Ir, Wid};
    use polyisa_mem::{Access, AccessKind, Align, Endian, Perms, VirtAddr};
    use polyisa_sem::{ExceptionKind, GuestException};

    /// pc だけで引く翻訳器。ブロックは `map` に置いた `Recorded`。
    struct Tx {
        map: HashMap<u64, Recorded>,
    }

    impl Translate for Tx {
        fn key(&self, _b: &InterpBackend, pc: u64) -> u64 {
            pc
        }
        fn record(&self, _b: &mut InterpBackend, entry: u64) -> Option<Recorded> {
            self.map.get(&entry).cloned()
        }
    }

    /// 何もしないで `fall` へ抜けるブロック。
    fn blk_fall(entry: u64, fall: u64, insns: u32) -> Recorded {
        Recorded {
            entry,
            fall,
            ir: Ir::default(),
            insns,
        }
    }

    /// `state[off] = v` して `target` へ Jump するブロック。
    fn blk_jmp(entry: u64, target: u64, off: u32, v: u64, insns: u32) -> Recorded {
        Recorded {
            entry,
            fall: entry + 4,
            ir: Ir {
                opt: false,
                wids: vec![Wid::W64, Wid::W64],
                ops: vec![
                    Inst::Const {
                        d: 0,
                        w: Wid::W64,
                        v: u128::from(v),
                    },
                    Inst::Set {
                        off,
                        w: Wid::W64,
                        v: 0,
                    },
                    Inst::Const {
                        d: 1,
                        w: Wid::W64,
                        v: u128::from(target),
                    },
                    Inst::Jump { v: 1 },
                ],
            },
            insns,
        }
    }

    /// Jit の連鎖と同じ規則で IR 解釈を回すオラクル: `pc` から map 上の
    /// ブロックを順に実行し、最終の出口と消費した guest 命令数を返す。
    /// `jit_run` と同じく、連鎖の予算は exec_block の区切りに過ぎず
    /// 呼び出し側が次の exec_block で続けるため、予算では止めない。
    fn oracle(b: &mut InterpBackend, tx: &Tx, mut pc: u64) -> (BlockExit, u64) {
        let mut total = 0u64;
        loop {
            let Some(r) = tx.map.get(&pc) else {
                return (BlockExit::Next(pc), total);
            };
            total += u64::from(r.insns.max(1));
            match polyisa_ir::exec(&r.ir, b, r.fall) {
                IrOutcome::Next(t) if tx.map.contains_key(&t) => pc = t,
                o => return (o.into(), total),
            }
        }
    }

    /// exec_block を連鎖が切れるまで回す。map に無い番地・例外・
    /// Unimpl で止まり、最終の出口と消費した命令数の合計を返す。
    /// `map` は停止判定用の pc 一覧（通常は翻訳器の持つ map）。
    fn jit_run<T: Translate>(
        jit: &mut Jit,
        tx: &T,
        map: &HashMap<u64, Recorded>,
        b: &mut InterpBackend,
        mut pc: u64,
    ) -> (BlockExit, u64) {
        let mut total = 0u64;
        for _ in 0..64 {
            let (x, n) = jit.exec_block(b, tx, pc).expect("記録できるブロック");
            total += n;
            match x {
                BlockExit::Next(t) if map.contains_key(&t) => pc = t,
                x => return (x, total),
            }
        }
        panic!("連鎖が止まらない");
    }

    /// 出口の一致（`BlockExit` には PartialEq がない）。
    fn same_exit(a: &BlockExit, b: &BlockExit) -> bool {
        match (a, b) {
            (BlockExit::Next(x), BlockExit::Next(y)) => x == y,
            (
                BlockExit::Raise {
                    e: e1,
                    pc: p1,
                    next: n1,
                },
                BlockExit::Raise {
                    e: e2,
                    pc: p2,
                    next: n2,
                },
            ) => e1 == e2 && p1 == p2 && n1 == n2,
            (BlockExit::Unimpl { pc: p1 }, BlockExit::Unimpl { pc: p2 }) => p1 == p2,
            _ => false,
        }
    }

    /// state・予約・fp フラグ・指定ページの中身が一致するか見る。
    fn assert_same(want: &InterpBackend, got: &InterpBackend, pages: &[u64]) {
        assert_eq!(got.state, want.state, "state");
        assert_eq!(got.reservation, want.reservation, "reservation");
        assert_eq!(got.fp_flags, want.fp_flags, "fp_flags");
        for &p in pages {
            let mut w = [0u8; 4096];
            let mut g = [0u8; 4096];
            want.mem
                .read(VirtAddr(p), &mut w, Access::DATA_LE)
                .expect("want page");
            got.mem
                .read(VirtAddr(p), &mut g, Access::DATA_LE)
                .expect("got page");
            assert_eq!(g, w, "page {p:#x}");
        }
    }

    /// mc 有効の Jit（ブロックは初回からコンパイル）。
    fn mc_jit() -> Jit {
        let mut jit = Jit::new();
        jit.set_threshold(1);
        jit.set_mc(true);
        jit
    }

    /// POLYISA_JIT_VERIFY が立つ環境では機械連結は設計上無効になる
    /// （hook が立たずブロックも連結非対応で作られる）。「連結した」
    /// ことの主張はその環境では落とす。オラクル照合自体は有効なまま。
    fn chaining_possible() -> bool {
        !verify_enabled()
    }

    /// 方向別サイトが有効な場合だけ検査できる項目用。
    fn two_site_possible() -> bool {
        chaining_possible() && x64::chain2_enabled()
    }

    /// 直線連結: A→B→C と機械連結で進み、未翻訳の番地で止まる。
    /// 全体を IR オラクルと照合する。
    #[test]
    fn chain_basic_matches_oracle() {
        let tx = Tx {
            map: HashMap::from([
                (0x100, blk_jmp(0x100, 0x200, 0, 7, 1)),
                (0x200, blk_fall(0x200, 0x300, 2)),
                (0x300, blk_jmp(0x300, 0x400, 8, 9, 1)),
            ]),
        };
        let mut jit = mc_jit();
        let mut got = InterpBackend::new(64);
        // 連結先を全てコンパイル済みにするため1周回す。
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        got.state.fill(0);
        let mc0 = jit.mc_ran();
        let (gx, gn) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let mut want = InterpBackend::new(64);
        let (wx, wn) = oracle(&mut want, &tx, 0x100);
        assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
        assert_eq!(gn, wn, "消費命令数");
        assert_same(&want, &got, &[]);
        // 少なくとも2ブロックは機械連結で実行されていること。
        if chaining_possible() {
            assert!(jit.mc_ran() >= mc0 + 2, "機械連結が発火していない");
        }
    }

    /// 多形態: Jump のターゲットが state 依存。両方の行き先で
    /// 連鎖全体を IR オラクルと照合する。
    #[test]
    fn chain_polymorphic_matches_oracle() {
        // 0x100: v0 = Get(off0); Jump v0.
        let head = Recorded {
            entry: 0x100,
            fall: 0x104,
            ir: Ir {
                opt: false,
                wids: vec![Wid::W64],
                ops: vec![
                    Inst::Get {
                        d: 0,
                        off: 0,
                        w: Wid::W64,
                    },
                    Inst::Jump { v: 0 },
                ],
            },
            insns: 1,
        };
        let tx = Tx {
            map: HashMap::from([
                (0x100, head),
                (0x300, blk_jmp(0x300, 0x500, 8, 0x300, 1)),
                (0x400, blk_jmp(0x400, 0x500, 8, 0x400, 1)),
                (0x500, blk_fall(0x500, 0x600, 1)),
            ]),
        };
        let mut jit = mc_jit();
        // 両方の経路をコンパイル済みにする。
        for &dst in &[0x300u64, 0x400] {
            let mut warm = InterpBackend::new(64);
            warm.state[..8].copy_from_slice(&dst.to_le_bytes());
            let _ = jit_run(&mut jit, &tx, &tx.map, &mut warm, 0x100);
        }
        for &dst in &[0x300u64, 0x400] {
            let mut got = InterpBackend::new(64);
            got.state[..8].copy_from_slice(&dst.to_le_bytes());
            let mc0 = jit.mc_ran();
            let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
            let mut want = InterpBackend::new(64);
            want.state[..8].copy_from_slice(&dst.to_le_bytes());
            let (wx, _) = oracle(&mut want, &tx, 0x100);
            assert!(same_exit(&gx, &wx), "dst {dst:#x}: {gx:?} vs {wx:?}");
            assert_same(&want, &got, &[]);
            if chaining_possible() {
                assert!(jit.mc_ran() > mc0, "dst {dst:#x}: 機械連結が発火していない");
            }
        }
    }

    /// 連鎖の途中で例外: 先頭ブロックは継続し、2 番目で Raise。
    /// 例外の情報と残った state が IR オラクルと一致すること。
    #[test]
    fn chain_raise_mid_matches_oracle() {
        let e = GuestException {
            kind: ExceptionKind::Protection,
            code: 0xdead,
            addr: None,
            in_delay_slot: false,
        };
        let boom = Recorded {
            entry: 0x200,
            fall: 0x204,
            ir: Ir {
                opt: false,
                wids: vec![],
                ops: vec![Inst::Exit {
                    e,
                    pc: 0x200,
                    next: 0x204,
                }],
            },
            insns: 1,
        };
        let tx = Tx {
            map: HashMap::from([
                (0x100, blk_jmp(0x100, 0x200, 0, 7, 1)),
                (0x200, boom),
                (0x300, blk_fall(0x300, 0x400, 1)),
            ]),
        };
        let mut jit = mc_jit();
        let mut got = InterpBackend::new(64);
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        got.state.fill(0);
        let mc0 = jit.mc_ran();
        let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let mut want = InterpBackend::new(64);
        let (wx, _) = oracle(&mut want, &tx, 0x100);
        assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
        assert_same(&want, &got, &[]);
        if chaining_possible() {
            assert!(jit.mc_ran() > mc0);
        }
    }

    /// 連鎖の途中で Unimpl: 先頭は継続し、2 番目で Unimpl。
    #[test]
    fn chain_unimpl_mid_matches_oracle() {
        let boom = Recorded {
            entry: 0x200,
            fall: 0x204,
            ir: Ir {
                opt: false,
                wids: vec![],
                ops: vec![Inst::Unimpl { pc: 0x200 }],
            },
            insns: 1,
        };
        let tx = Tx {
            map: HashMap::from([(0x100, blk_jmp(0x100, 0x200, 0, 7, 1)), (0x200, boom)]),
        };
        let mut jit = mc_jit();
        let mut got = InterpBackend::new(64);
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        got.state.fill(0);
        let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let mut want = InterpBackend::new(64);
        let (wx, _) = oracle(&mut want, &tx, 0x100);
        assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
        assert_same(&want, &got, &[]);
    }

    /// 連鎖の途中のメモリフォールト: 2 番目ブロックが未写像番地へ
    /// store して PageFault で抜ける。例外アドレスも照合する。
    #[test]
    fn chain_fault_mid_matches_oracle() {
        // 0x200: [0x9_0000] = 0x11 （未写像 → フォールト）。
        let acc = Access {
            endian: Endian::Le,
            align: Align::Natural,
            kind: AccessKind::DataWrite,
        };
        let boom = Recorded {
            entry: 0x200,
            fall: 0x204,
            ir: Ir {
                opt: false,
                wids: vec![Wid::W64, Wid::W64],
                ops: vec![
                    Inst::Const {
                        d: 0,
                        w: Wid::W64,
                        v: 0x9_0000,
                    },
                    Inst::Const {
                        d: 1,
                        w: Wid::W64,
                        v: 0x11,
                    },
                    Inst::Store {
                        addr: 0,
                        v: 1,
                        w: Wid::W64,
                        acc,
                        pc: 0x200,
                        next: 0x204,
                    },
                ],
            },
            insns: 1,
        };
        let tx = Tx {
            map: HashMap::from([(0x100, blk_jmp(0x100, 0x200, 0, 7, 1)), (0x200, boom)]),
        };
        let mut jit = mc_jit();
        let mut got = InterpBackend::new(64);
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        got.state.fill(0);
        let mc0 = jit.mc_ran();
        let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let mut want = InterpBackend::new(64);
        let (wx, _) = oracle(&mut want, &tx, 0x100);
        assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
        assert_same(&want, &got, &[]);
        if chaining_possible() {
            assert!(jit.mc_ran() > mc0, "フォールトまで機械連結が発火していない");
        }
    }

    /// 連鎖の途中でコードページへの書き込み: invalidate で連鎖を切り、
    /// ホスト側が全キャッシュを破棄して再翻訳しても最終状態が合う。
    #[test]
    fn chain_invalidate_mid() {
        // 0x100: [0x1_0000] = 1; Next 0x200。0x1_0000 は code 印付き。
        let acc = Access {
            endian: Endian::Le,
            align: Align::Natural,
            kind: AccessKind::DataWrite,
        };
        let writer = Recorded {
            entry: 0x100,
            fall: 0x200,
            ir: Ir {
                opt: false,
                wids: vec![Wid::W64, Wid::W64],
                ops: vec![
                    Inst::Const {
                        d: 0,
                        w: Wid::W64,
                        v: 0x1_0000,
                    },
                    Inst::Const {
                        d: 1,
                        w: Wid::W64,
                        v: 1,
                    },
                    Inst::Store {
                        addr: 0,
                        v: 1,
                        w: Wid::W64,
                        acc,
                        pc: 0x100,
                        next: 0x104,
                    },
                ],
            },
            insns: 1,
        };
        let tx = Tx {
            map: HashMap::from([
                (0x100, writer),
                (0x200, blk_jmp(0x200, 0x300, 0, 7, 1)),
                (0x300, blk_fall(0x300, 0x400, 1)),
            ]),
        };
        let mut jit = mc_jit();
        let mut got = InterpBackend::new(64);
        got.mem.map(VirtAddr(0x1_0000), 1, Perms::RW).unwrap();
        // code 印を付けてから1周（コンパイル）してから本番。
        got.mem.mark_code(VirtAddr(0x1_0000));
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        got.state.fill(0);
        got.mem
            .write(VirtAddr(0x1_0000), &[0u8; 8])
            .expect("reset page");
        let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);

        let mut want = InterpBackend::new(64);
        want.mem.map(VirtAddr(0x1_0000), 1, Perms::RW).unwrap();
        let (wx, _) = oracle(&mut want, &tx, 0x100);
        assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
        assert_same(&want, &got, &[0x1_0000]);
    }

    /// 連鎖内の LdRes → StCond: 予約がブロックを跨いで正しく残る。
    #[test]
    fn chain_reservation_matches_oracle() {
        let acc_lr = Access {
            endian: Endian::Le,
            align: Align::Natural,
            kind: AccessKind::LoadReserved,
        };
        let acc_sc = Access {
            endian: Endian::Le,
            align: Align::Natural,
            kind: AccessKind::StoreConditional,
        };
        // 0x100: d0 = LdRes([0x1_0000]); state[0] = d0; Next 0x200。
        let ldr = Recorded {
            entry: 0x100,
            fall: 0x200,
            ir: Ir {
                opt: false,
                wids: vec![Wid::W64, Wid::W64],
                ops: vec![
                    Inst::Const {
                        d: 0,
                        w: Wid::W64,
                        v: 0x1_0000,
                    },
                    Inst::LdRes {
                        d: 1,
                        addr: 0,
                        w: Wid::W64,
                        acc: acc_lr,
                        pc: 0x100,
                        next: 0x104,
                    },
                    Inst::Set {
                        off: 0,
                        w: Wid::W64,
                        v: 1,
                    },
                ],
            },
            insns: 1,
        };
        // 0x200: d2 = StCond([0x1_0000], 0x55)（W1）;
        // state[8] = d2 ? 1 : 0; Next 0x300。
        let stc = Recorded {
            entry: 0x200,
            fall: 0x300,
            ir: Ir {
                opt: false,
                wids: vec![Wid::W64, Wid::W64, Wid::W1, Wid::W64, Wid::W64, Wid::W64],
                ops: vec![
                    Inst::Const {
                        d: 0,
                        w: Wid::W64,
                        v: 0x1_0000,
                    },
                    Inst::Const {
                        d: 1,
                        w: Wid::W64,
                        v: 0x55,
                    },
                    Inst::StCond {
                        d: 2,
                        addr: 0,
                        v: 1,
                        w: Wid::W64,
                        acc: acc_sc,
                        pc: 0x200,
                        next: 0x204,
                    },
                    Inst::Const {
                        d: 3,
                        w: Wid::W64,
                        v: 1,
                    },
                    Inst::Const {
                        d: 4,
                        w: Wid::W64,
                        v: 0,
                    },
                    Inst::Sel {
                        d: 5,
                        c: 2,
                        t: 3,
                        f: 4,
                        w: Wid::W64,
                    },
                    Inst::Set {
                        off: 8,
                        w: Wid::W64,
                        v: 5,
                    },
                ],
            },
            insns: 1,
        };
        let tx = Tx {
            map: HashMap::from([
                (0x100, ldr),
                (0x200, stc),
                (0x300, blk_fall(0x300, 0x400, 1)),
            ]),
        };
        let mut jit = mc_jit();
        let mut got = InterpBackend::new(64);
        got.mem.map(VirtAddr(0x1_0000), 1, Perms::RW).unwrap();
        got.mem.write(VirtAddr(0x1_0000), &[7u8; 8]).unwrap();
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        // 本番: 予約を初期状態へ戻してから機械連結で回す。
        got.state.fill(0);
        got.reservation = polyisa_mem::Reservation::empty();
        got.mem.write(VirtAddr(0x1_0000), &[7u8; 8]).unwrap();
        let mc0 = jit.mc_ran();
        let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);

        let mut want = InterpBackend::new(64);
        want.mem.map(VirtAddr(0x1_0000), 1, Perms::RW).unwrap();
        want.mem.write(VirtAddr(0x1_0000), &[7u8; 8]).unwrap();
        let (wx, _) = oracle(&mut want, &tx, 0x100);
        assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
        assert_same(&want, &got, &[0x1_0000]);
        if chaining_possible() {
            assert!(jit.mc_ran() > mc0);
        }
    }

    /// 命令数予算: 100 命令のブロック 8 個は 512 で 6 個目までしか
    /// 連鎖しない。途中で切れたところから host 側が再開して全体は
    /// オラクルと一致する。パッチ済みでも同じ境界で切れることを
    /// 2 回目の exec_block で見る（hook を呼ばずに予算が効く）。
    #[test]
    fn chain_budget_matches_oracle() {
        let mut map = HashMap::new();
        for i in 0..8u64 {
            let pc = 0x100 + i * 0x100;
            map.insert(pc, blk_fall(pc, pc + 0x100, 100));
        }
        let tx = Tx { map };
        let mut jit = mc_jit();
        let mut got = InterpBackend::new(64);
        // 全ブロックをコンパイル済みにする。
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);

        // 本番: 1 回の exec_block で 0x100 から 0x600 まで進み、
        // 予算で Next(0x700) を返すはず（600 >= 512 で hook が切る）。
        let mc0 = jit.mc_ran();
        let (x, n) = jit.exec_block(&mut got, &tx, 0x100).unwrap();
        assert!(matches!(x, BlockExit::Next(0x700)), "{x:?}");
        assert_eq!(n, 600);
        if chaining_possible() {
            assert!(jit.mc_ran() >= mc0 + 5, "機械連結が発火していない");
        }

        // 2 回目: 全サイトが張り済みなら hook を一度も呼ばず、
        // それでも予算境界は変わらない。
        let c0 = jit.mc_calls();
        let (x, n) = jit.exec_block(&mut got, &tx, 0x100).unwrap();
        assert!(matches!(x, BlockExit::Next(0x700)), "{x:?}");
        assert_eq!(n, 600);
        if chaining_possible() {
            assert_eq!(jit.mc_calls(), c0, "張り済みサイトが hook を呼んだ");
        }

        // 残りも回して全体をオラクルと照合する。
        let mut got2 = InterpBackend::new(64);
        let (gx, gn) = jit_run(&mut jit, &tx, &tx.map, &mut got2, 0x100);
        let mut want = InterpBackend::new(64);
        let (wx, wn) = oracle(&mut want, &tx, 0x100);
        assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
        assert_eq!(gn, wn, "消費命令数");
        assert_same(&want, &got2, &[]);
    }

    /// フレーム不適合の退路: 大きなフレームを要するターゲットは
    /// 機械連結を断って host 側で実行し、全体はオラクルと一致する。
    #[test]
    fn chain_frame_fallback_matches_oracle() {
        // 0x200 は 64 個の W128 値を持つ大きなフレームのブロック。
        let mut big_wids = Vec::new();
        let mut big_ops = Vec::new();
        for i in 0..64u32 {
            big_wids.push(Wid::W128);
            big_ops.push(Inst::Const {
                d: i,
                w: Wid::W128,
                v: u128::from(i) << 64 | u128::from(i),
            });
        }
        // 最後の値を state へ書いて確認できるようにする。
        big_wids.push(Wid::W64);
        big_ops.push(Inst::Const {
            d: 64,
            w: Wid::W64,
            v: 0xbeef,
        });
        big_ops.push(Inst::Set {
            off: 0,
            w: Wid::W64,
            v: 64,
        });
        let big = Recorded {
            entry: 0x200,
            fall: 0x300,
            ir: Ir {
                opt: false,
                wids: big_wids,
                ops: big_ops,
            },
            insns: 1,
        };
        let tx = Tx {
            map: HashMap::from([
                (0x100, blk_jmp(0x100, 0x200, 8, 7, 1)),
                (0x200, big),
                (0x300, blk_fall(0x300, 0x400, 1)),
            ]),
        };
        let mut jit = mc_jit();
        let mut got = InterpBackend::new(64);
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        got.state.fill(0);
        let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let mut want = InterpBackend::new(64);
        let (wx, _) = oracle(&mut want, &tx, 0x100);
        assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
        assert_same(&want, &got, &[]);
    }

    /// 例外の in_delay_slot とアドレスが連鎖を跨いでも失われない。
    #[test]
    fn chain_exception_fields_match_oracle() {
        let e = GuestException {
            kind: ExceptionKind::PageFault,
            code: 0x1234,
            addr: Some(0x7777_0000),
            in_delay_slot: true,
        };
        let boom = Recorded {
            entry: 0x200,
            fall: 0x204,
            ir: Ir {
                opt: false,
                wids: vec![],
                ops: vec![Inst::Exit {
                    e,
                    pc: 0x1ff,
                    next: 0x203,
                }],
            },
            insns: 1,
        };
        let tx = Tx {
            map: HashMap::from([(0x100, blk_jmp(0x100, 0x200, 0, 3, 1)), (0x200, boom)]),
        };
        let mut jit = mc_jit();
        let mut got = InterpBackend::new(64);
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        got.state.fill(0);
        let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let mut want = InterpBackend::new(64);
        let (wx, _) = oracle(&mut want, &tx, 0x100);
        assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
        match gx {
            BlockExit::Raise { e: ge, .. } => assert_eq!(ge, e, "例外フィールド"),
            x => panic!("Raise を期待したが {x:?}"),
        }
    }

    /// verify 有効時は機械連結しない（X4: verify ⇒ chain 無効の約束）。
    /// `set_verify` で有効化した Jit では hook が立たず、ブロックも
    /// 連結非対応の ABI でコンパイルされる。
    #[test]
    fn chain_disabled_when_verify() {
        let tx = Tx {
            map: HashMap::from([
                (0x100, blk_jmp(0x100, 0x200, 0, 7, 1)),
                (0x200, blk_fall(0x200, 0x300, 2)),
            ]),
        };
        let mut jit = Jit::new();
        jit.set_threshold(1);
        jit.set_mc(true);
        jit.set_verify(true);
        let mut got = InterpBackend::new(64);
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        assert_eq!(jit.mc_ran(), 0, "verify 中に機械連結した");
        let mut want = InterpBackend::new(64);
        let (wx, _) = oracle(&mut want, &tx, 0x100);
        let mut got2 = InterpBackend::new(64);
        let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got2, 0x100);
        assert!(same_exit(&gx, &wx));
        assert_same(&want, &got2, &[]);
        assert_eq!(jit.mc_ran(), 0, "verify 中に機械連結した");
    }

    /// 遅延パッチ: 解決済みの遷移は直跳びに張り替わり、hook を通らない。
    /// 2 周目で全サイトを張らせ、3 周目は末端の未解決遷移だけが
    /// hook を呼ぶことを確かめる。
    #[test]
    fn chain_patch_bypasses_hook() {
        let tx = Tx {
            map: HashMap::from([
                (0x100, blk_jmp(0x100, 0x200, 0, 7, 1)),
                (0x200, blk_fall(0x200, 0x300, 2)),
                (0x300, blk_jmp(0x300, 0x400, 8, 9, 1)),
            ]),
        };
        let mut jit = mc_jit();
        let mut got = InterpBackend::new(64);
        // 1 周目: コンパイル（ターゲットが後追いで張られない）。
        // 2 周目: hook が全遷移を解決してサイトを張る。
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        if chaining_possible() {
            assert!(jit.mc_patched() >= 2, "サイトが張られていない");
        }
        // 3 周目: 張り済み遷移は hook なし。末端の 0x300→0x400
        // （未翻訳）だけが hook を呼ぶ。
        got.state.fill(0);
        let c0 = jit.mc_calls();
        let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let mut want = InterpBackend::new(64);
        let (wx, _) = oracle(&mut want, &tx, 0x100);
        assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
        assert_same(&want, &got, &[]);
        if chaining_possible() {
            assert_eq!(
                jit.mc_calls() - c0,
                1,
                "張り済みサイトが hook を呼んだ（末端 miss のみ許容）"
            );
        }
    }

    /// 遅延パッチの多形態: サイトは先着 1 ターゲットに束縛される。
    /// 束縛先は直跳びで hook を呼ばず、別ターゲットは毎回 hook 経由で
    /// 正しく解決されること。
    #[test]
    fn chain_patch_polymorphic_binds_first() {
        // 0x100: v0 = Get(off0); Jump v0。
        // ターゲットと同じフレームになるよう幅を揃える
        // （frame 不足の退路があると hook 回数の差が見えなくなる）。
        let head = Recorded {
            entry: 0x100,
            fall: 0x104,
            ir: Ir {
                opt: false,
                wids: vec![Wid::W64, Wid::W64],
                ops: vec![
                    Inst::Get {
                        d: 0,
                        off: 0,
                        w: Wid::W64,
                    },
                    Inst::Jump { v: 0 },
                ],
            },
            insns: 1,
        };
        let tx = Tx {
            map: HashMap::from([
                (0x100, head),
                (0x300, blk_jmp(0x300, 0x500, 8, 0x300, 1)),
                (0x400, blk_jmp(0x400, 0x500, 8, 0x400, 1)),
                (0x500, blk_fall(0x500, 0x600, 1)),
            ]),
        };
        let mut jit = mc_jit();
        // バックエンドを使い回してエポックを安定させる
        // （AddressSpace ごとに space_id が違い、毎回張り替えになる）。
        let mut got = InterpBackend::new(64);
        // 全ブロックをコンパイル + 両 dst の経路を通しておく。
        for &dst in &[0x300u64, 0x400] {
            got.state.fill(0);
            got.state[..8].copy_from_slice(&dst.to_le_bytes());
            let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        }
        // 本番: 各 dst を 2 回連続で回し、2 回目の hook 呼び出し数を
        // 比べる。先着で束縛された dst は末端 miss のみ、非束縛は
        // 多形態サイトが毎回 hook へ落ちるので多い。
        let mut costs = HashMap::new();
        for &dst in &[0x300u64, 0x400] {
            for run in 0..2 {
                got.state.fill(0);
                got.state[..8].copy_from_slice(&dst.to_le_bytes());
                let c0 = jit.mc_calls();
                let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
                let mut want = InterpBackend::new(64);
                want.state[..8].copy_from_slice(&dst.to_le_bytes());
                let (wx, _) = oracle(&mut want, &tx, 0x100);
                assert!(same_exit(&gx, &wx), "dst {dst:#x}: {gx:?} vs {wx:?}");
                assert_same(&want, &got, &[]);
                if run == 1 {
                    costs.insert(dst, jit.mc_calls() - c0);
                }
            }
        }
        if chaining_possible() {
            let (bound, unbound) = if costs[&0x300] < costs[&0x400] {
                (0x300u64, 0x400u64)
            } else {
                (0x400u64, 0x300u64)
            };
            assert_eq!(costs[&bound], 1, "束縛先 {bound:#x} が hook を呼んだ");
            assert!(
                costs[&unbound] > costs[&bound],
                "非束縛先が hook 経由でない: {costs:?}"
            );
        }
    }

    /// 遅延パッチの無効化: invalidate は全張り替えを古いエポックにする。
    /// 解放済み番地へ跳ばないよう、張り済みサイトは hook 退路へ落ち、
    /// 新しいエポックで張り直される。ckey 対応の翻訳器で
    /// secondary キャッシュ経由の「同じ Compiled の再利用」を通す。
    #[test]
    fn chain_patch_epoch_kills_stale_jumps() {
        /// 内容鍵を持つ翻訳器（secondary キャッシュの再利用を通す）。
        struct TxCk {
            map: HashMap<u64, Recorded>,
        }
        impl Translate for TxCk {
            fn key(&self, _b: &InterpBackend, pc: u64) -> u64 {
                pc
            }
            fn record(&self, _b: &mut InterpBackend, entry: u64) -> Option<Recorded> {
                self.map.get(&entry).cloned()
            }
            fn ckey(&self, _b: &InterpBackend, pc: u64) -> Option<u64> {
                Some(pc)
            }
        }
        let tx = TxCk {
            map: HashMap::from([
                (0x100, blk_jmp(0x100, 0x200, 0, 7, 1)),
                (0x200, blk_fall(0x200, 0x300, 2)),
                (0x300, blk_jmp(0x300, 0x400, 8, 9, 1)),
            ]),
        };
        let txo = Tx {
            map: tx.map.clone(),
        };
        let mut jit = mc_jit();
        let mut got = InterpBackend::new(64);
        // sec_find の内容ハッシュが読めるようブロック範囲を写像する。
        got.mem.map(VirtAddr(0x0), 1, Perms::RX).unwrap();
        // コンパイル + 全サイト張り替え。
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let p0 = jit.mc_patched();
        // ブロックを全捨て → エポックが進む。secondary が同じ
        // Compiled（= 同じ張り済みサイト）を再利用する経路を通す。
        jit.invalidate();
        got.state.fill(0);
        // 1 回目: 古いエポックの張り替えは発火せず、全遷移が hook 経由。
        // （ターゲットが blocks に戻るのは段階的なので張り直しも後追い。）
        let c0 = jit.mc_calls();
        let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let mut want = InterpBackend::new(64);
        want.mem.map(VirtAddr(0x0), 1, Perms::RX).unwrap();
        let (wx, _) = oracle(&mut want, &txo, 0x100);
        assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
        assert_same(&want, &got, &[0x0]);
        if chaining_possible() {
            assert_eq!(
                jit.mc_calls() - c0,
                3,
                "無効化後に古いエポックの張り替えが発火した"
            );
        }
        // 2 回目: blocks が埋まり、古いサイトが新しいエポックで張り直される。
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        if chaining_possible() {
            assert!(jit.mc_patched() > p0, "無効化後に張り直されていない");
        }
        // 3 回目: 張り直し後は再び hook を呼ばない（末端 miss のみ）。
        got.state.fill(0);
        let c1 = jit.mc_calls();
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        if chaining_possible() {
            assert_eq!(jit.mc_calls() - c1, 1, "張り直し後も hook を呼んでいる");
        }
    }

    /// エポックが交互するサイトは張り替えを打ち切る。generation を
    /// 往復させると chain_epoch が毎回変わるので、放任では遷移ごとに
    /// 張り替え（書き込み窓）が走る。打ち止め後は束縛側のエポックだけ
    /// 直跳びし、もう片側は hook で正しく解決され続けること。
    #[test]
    fn chain_patch_throttles_epoch_thrash() {
        let tx = Tx {
            map: HashMap::from([
                (0x100, blk_jmp(0x100, 0x200, 0, 7, 1)),
                (0x200, blk_fall(0x200, 0x300, 2)),
                (0x300, blk_jmp(0x300, 0x400, 8, 9, 1)),
            ]),
        };
        let mut jit = mc_jit();
        let mut got = InterpBackend::new(64);
        // コンパイル + 張り替え。
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        // generation を 2 値で往復: chain_epoch が毎回変わり、放任
        // ではサイトが run ごとに張り替わる。
        for i in 0..40u64 {
            got.mem.set_generation(1 + (i & 1));
            got.state.fill(0);
            let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
            let mut want = InterpBackend::new(64);
            want.mem.set_generation(1 + (i & 1));
            let (wx, _) = oracle(&mut want, &tx, 0x100);
            assert!(same_exit(&gx, &wx), "iter {i}: {gx:?} vs {wx:?}");
            assert_same(&want, &got, &[]);
        }
        if chaining_possible() {
            // 3 サイト × 上限 16 が張り替えの天井。放任なら交互する
            // 40 run で 100 回を超える。
            assert!(
                jit.mc_patched() <= 3 * 16,
                "張り替えが打ち切られていない: {}",
                jit.mc_patched()
            );
        }
        // 打ち止め後も実行は正しい: 束縛側エポックの run は直跳び
        // （末端 miss のみ）、もう片側は全遷移が hook 経由（3 回）。
        for g in [1u64, 2] {
            got.mem.set_generation(g);
            got.state.fill(0);
            let c0 = jit.mc_calls();
            let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
            let mut want = InterpBackend::new(64);
            want.mem.set_generation(g);
            let (wx, _) = oracle(&mut want, &tx, 0x100);
            assert!(same_exit(&gx, &wx));
            if chaining_possible() {
                let calls = jit.mc_calls() - c0;
                assert!(
                    (1..=3).contains(&calls),
                    "gen={g}: 末端 miss 以外の hook: {calls}"
                );
            }
        }
    }

    /// 末端 If の方向別サイト: `If { c, t:[Set, Jump{konst}], f:[] }` は
    /// taken/fall に別々のサイトを立て、両方向とも遅延パッチで直跳びに
    /// なる。単一サイトでは第2方向が永遠に hook を呼ぶので、張り替え
    /// 後の hook 呼出数が分岐の検査になる。全体は IR オラクルと照合。
    #[test]
    fn chain_jcc_two_sites_matches_oracle() {
        // 0x100: if state[0] != 0 { state[16] = 7; goto 0x200 } else { 0x300 }。
        // 実際の x86 Jcc と同じく、定数は上位 op、腕は [Set, Jump]。
        let head = Recorded {
            entry: 0x100,
            fall: 0x300,
            ir: Ir {
                opt: false,
                wids: vec![Wid::W64, Wid::W64, Wid::W1, Wid::W64, Wid::W64],
                ops: vec![
                    Inst::Get {
                        d: 0,
                        off: 0,
                        w: Wid::W64,
                    },
                    Inst::Const {
                        d: 1,
                        w: Wid::W64,
                        v: 0,
                    },
                    Inst::Cmp {
                        d: 2,
                        op: polyisa_sem::Cmp::Ne,
                        a: 0,
                        b: 1,
                        w: Wid::W64,
                    },
                    Inst::Const {
                        d: 3,
                        w: Wid::W64,
                        v: 7,
                    },
                    Inst::Const {
                        d: 4,
                        w: Wid::W64,
                        v: 0x200,
                    },
                    Inst::If {
                        c: 2,
                        t: vec![
                            Inst::Set {
                                off: 16,
                                w: Wid::W64,
                                v: 3,
                            },
                            Inst::Jump { v: 4 },
                        ],
                        f: vec![],
                    },
                ],
            },
            insns: 1,
        };
        let tx = Tx {
            map: HashMap::from([
                (0x100, head),
                (0x200, blk_jmp(0x200, 0x400, 8, 0xAA, 1)),
                (0x300, blk_jmp(0x300, 0x400, 8, 0xBB, 1)),
                (0x400, blk_fall(0x400, 0x500, 1)),
            ]),
        };
        let mut jit = mc_jit();
        let mut got = InterpBackend::new(64);
        // 2 周ずつ: 1 周目でコンパイル、2 周目で両サイトを張る。
        for _ in 0..2 {
            for d in [1u64, 0] {
                got.state.fill(0);
                got.state[..8].copy_from_slice(&d.to_le_bytes());
                let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
            }
        }
        // 本番: 両方向ともサイト hit。hook を呼ぶのは末端の未翻訳
        // 遷移（0x400→0x500）だけなので各 run の増分は 1。
        // 単一サイトでは第2方向が毎回 hook を呼び 2 になる。
        for d in [1u64, 0] {
            got.state.fill(0);
            got.state[..8].copy_from_slice(&d.to_le_bytes());
            let mc0 = jit.mc_ran();
            let c0 = jit.mc_calls();
            let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
            let mut want = InterpBackend::new(64);
            want.state[..8].copy_from_slice(&d.to_le_bytes());
            let (wx, _) = oracle(&mut want, &tx, 0x100);
            assert!(same_exit(&gx, &wx), "d={d}: {gx:?} vs {wx:?}");
            assert_same(&want, &got, &[]);
            // POLYISA_JIT_NORAN はサイトの RMW を止めるので
            // mc_ran は増えない（hit 自体は起きている）。
            if chaining_possible() && x64::ran_stats_enabled() {
                assert!(jit.mc_ran() > mc0, "d={d}: 機械連結が発火していない");
            }
            if two_site_possible() {
                assert_eq!(
                    jit.mc_calls() - c0,
                    1,
                    "d={d}: 方向別サイトの hit なら hook は末端 miss のみ"
                );
            }
        }
    }

    /// M3 レビュー項1の回帰: t 腕内でキャッシュ対象フィールドを
    /// 汚したあと Exit(epi 出口)で抜ける形。dirty を dirty0 に
    /// 復元するだけだとエピローグの write-back 集合から t 側が
    /// 抜け、state[16] の更新が静かに失われる。
    #[test]
    fn chain_two_site_taken_arm_exit_writes_back_dirty() {
        let e = GuestException {
            kind: ExceptionKind::Protection,
            code: 0xbeef,
            addr: None,
            in_delay_slot: false,
        };
        // 0x100: if state[0] != 0 { state[16] = 7; raise; goto 0x200 }
        //        else { 0x300 }
        // 腕末尾が Jump{konst} なので二サイト化の対象。実行は Exit
        // で抜けるので Jump には到達しない。
        let head = Recorded {
            entry: 0x100,
            fall: 0x300,
            ir: Ir {
                opt: false,
                wids: vec![Wid::W64, Wid::W64, Wid::W1, Wid::W64, Wid::W64],
                ops: vec![
                    Inst::Get {
                        d: 0,
                        off: 0,
                        w: Wid::W64,
                    },
                    Inst::Const {
                        d: 1,
                        w: Wid::W64,
                        v: 0,
                    },
                    Inst::Cmp {
                        d: 2,
                        op: polyisa_sem::Cmp::Ne,
                        a: 0,
                        b: 1,
                        w: Wid::W64,
                    },
                    Inst::Const {
                        d: 3,
                        w: Wid::W64,
                        v: 7,
                    },
                    Inst::Const {
                        d: 4,
                        w: Wid::W64,
                        v: 0x200,
                    },
                    Inst::If {
                        c: 2,
                        t: vec![
                            Inst::Set {
                                off: 16,
                                w: Wid::W64,
                                v: 3,
                            },
                            Inst::Exit {
                                e,
                                pc: 0x108,
                                next: 0x110,
                            },
                            Inst::Jump { v: 4 },
                        ],
                        f: vec![],
                    },
                ],
            },
            insns: 1,
        };
        let tx = Tx {
            map: HashMap::from([
                (0x100, head),
                (0x200, blk_fall(0x200, 0x208, 1)),
                (0x300, blk_fall(0x300, 0x308, 1)),
            ]),
        };
        let mut jit = mc_jit();
        let mut got = InterpBackend::new(64);
        // コンパイルを通す 1 周目(条件真で t 腕の経路を compile)。
        got.state[..8].copy_from_slice(&1u64.to_le_bytes());
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        // 本番: 条件真で t 腕に入り Exit で抜ける。state[16]=7 が
        // 書き戻されていなければオラクルとずれる。
        got.state.fill(0);
        got.state[..8].copy_from_slice(&1u64.to_le_bytes());
        let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let mut want = InterpBackend::new(64);
        want.state[..8].copy_from_slice(&1u64.to_le_bytes());
        let (wx, _) = oracle(&mut want, &tx, 0x100);
        assert!(same_exit(&gx, &wx), "{gx:?} vs {wx:?}");
        assert_same(&want, &got, &[]);
    }

    /// 鍵が衝突する別 pc のブロックをヒット扱いしない（e20761a2 の回帰）。
    /// pc を低位 8bit に畳む翻訳器で 0x100 と 0x1100 の鍵を衝突させ、
    /// 0x1100 の実行が 0x100 のブロックではなく正しいブロックを実行することを見る。
    #[test]
    fn cache_hit_rejects_colliding_entry_pc() {
        struct TxFold {
            map: HashMap<u64, Recorded>,
        }
        impl Translate for TxFold {
            fn key(&self, _b: &InterpBackend, pc: u64) -> u64 {
                pc & 0xff
            }
            fn record(&self, _b: &mut InterpBackend, entry: u64) -> Option<Recorded> {
                self.map.get(&entry).cloned()
            }
        }
        // 0x100 は 0x9000 へ、0x1100 は 0xa000 へ跳ぶ。鍵はどちらも 0x00。
        let tx = TxFold {
            map: HashMap::from([
                (0x100, blk_jmp(0x100, 0x9000, 0, 1, 1)),
                (0x1100, blk_jmp(0x1100, 0xa000, 0, 1, 1)),
            ]),
        };
        let mut jit = mc_jit();
        let mut b = InterpBackend::new(64);
        b.mem.map(VirtAddr(0x0), 1, Perms::RX).unwrap();
        // 0x100 を実行し、鍵 0x00 に 0x100 のコンパイル済みブロックを載せる。
        let (x1, _) = jit.exec_block(&mut b, &tx, 0x100).expect("record 0x100");
        assert!(matches!(x1, BlockExit::Next(0x9000)), "{x1:?}");
        // 0x1100 の実行は鍵 0x00 にヒットするが entry が違うのでミス扱いになり、
        // 0x1100 のブロックを記録・実行して 0xa000 へ抜けなければならない。
        // entry 検証がないと 0x100 のブロックを再実行して 0x9000 へ跳ぶ。
        let (x2, _) = jit.exec_block(&mut b, &tx, 0x1100).expect("record 0x1100");
        assert!(
            matches!(x2, BlockExit::Next(0xa000)),
            "衝突した別 pc のブロックを実行した: {x2:?}"
        );
    }

    #[test]
    fn secondary_cache_reuse_remarks_code_pages() {
        // fdf5e4c3（入れ子実行時の異常終了対策）の回帰: mmap アリーナの VA 再利用で
        // 同じバイト列のページに二次キャッシュがヒットし record を飛ばして
        // 再利用するとき、ブロックのページにコードの印が付き直されなければ
        // ならない。印が欠けると RW 相（パッチ中）の書き込みで世代が進まず、
        // fast cache の古い翻訳が残存する。
        //
        // 実際の翻訳器は record の中でフェッチしたページに印を付け、鍵には
        // 世代を畳む。mock でもその 2 点を再現する。
        struct TxMark {
            map: HashMap<u64, Recorded>,
        }
        impl Translate for TxMark {
            fn key(&self, b: &InterpBackend, pc: u64) -> u64 {
                pc ^ (b.mem.generation() << 32)
            }
            fn record(&self, b: &mut InterpBackend, entry: u64) -> Option<Recorded> {
                let r = self.map.get(&entry).cloned()?;
                b.mem.mark_code(VirtAddr(entry));
                Some(r)
            }
            fn ckey(&self, _b: &InterpBackend, _pc: u64) -> Option<u64> {
                Some(1)
            }
        }
        let tx = TxMark {
            map: HashMap::from([(0x1000, blk_jmp(0x1000, 0x9000, 0, 1, 1))]),
        };
        let mut jit = mc_jit();
        let mut b = InterpBackend::new(64);
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        b.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        // 1 度目の実行 — 記録され、ページに印が付き、二次キャッシュに登録される。
        let (x1, _) = jit.exec_block(&mut b, &tx, 0x1000).expect("record 0x1000");
        assert!(matches!(x1, BlockExit::Next(0x9000)), "{x1:?}");
        // VA 再利用の再現: いったん外して写像し直す。新しいフレームは無印で、
        // 内容はゼロのまま（記録時と同じバイト列）。X を持つページの差し替え
        // なので世代は進む。
        b.mem.unmap(VirtAddr(0x1000), 1);
        b.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        // 2 度目の実行 — 世代が進んだので fast cache は外れ、内容ハッシュの
        // 一致で二次キャッシュにヒットし record を飛ばして再利用する。
        let (h0, _) = jit.sec_stats();
        let (x2, _) = jit.exec_block(&mut b, &tx, 0x1000).expect("exec 0x1000");
        assert!(matches!(x2, BlockExit::Next(0x9000)), "{x2:?}");
        let (h1, _) = jit.sec_stats();
        assert!(h1 > h0, "二次キャッシュのヒット経路であること");
        // 印の有無は世代進行で検査する。内側 JIT のパッチ相の再現:
        // RW に落とすと X が消えるので、書き込みで世代が進むかは印だけに
        // かかる。
        b.mem.protect(VirtAddr(0x1000), 1, Perms::RW).unwrap();
        let g0 = b.mem.generation();
        b.mem.write(VirtAddr(0x1000), &[0x90]).unwrap();
        assert!(
            b.mem.generation() > g0,
            "再利用で印が付き直されていれば書き込みで世代が進む（fdf5e4c3）"
        );
    }
}
