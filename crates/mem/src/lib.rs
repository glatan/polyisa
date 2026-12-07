// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ゲストメモリ。ソフトウェアページ表、ページフレーム、ソフトウェア TLB。
//!
//! 詳しくは [ゲストメモリ](../../../docs/architecture/memory.md) を参照。

// unsafe 許可クレート（docs/architecture/workspace.md「`unsafe` の扱い」）。
// TLB 高速経路でページフレームのホストポインタを直接読み書きするため。
#![allow(unsafe_code)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// read/write の呼び出し回数（POLYISA_STATS のメモリ経路計測）。
/// 計測のためだけの診断で、Relaxed の 1 加算だけがコスト。
static MEM_READS: AtomicU64 = AtomicU64::new(0);
static MEM_WRITES: AtomicU64 = AtomicU64::new(0);
static TLB_HITS: AtomicU64 = AtomicU64::new(0);
static TLB_MISSES: AtomicU64 = AtomicU64::new(0);
/// lazy fill の実績（ページ数と読み出しバイト数）。
static LAZY_FILL_PAGES: AtomicU64 = AtomicU64::new(0);
static LAZY_FILL_BYTES: AtomicU64 = AtomicU64::new(0);

/// 実体化済みフレームの生存量（POLYISA_STATS のメモリ消費分解）。
/// `Real` の Vec が作られるたびに増え、FrameData の drop で減る。
/// lazy ページは fill の時点で数える（Vec の確保点）。生存バイト数
/// と host RSS の比較で fragmentation と論理リークを分ける。
static FRAME_LIVE: AtomicU64 = AtomicU64::new(0);
static FRAME_LIVE_BYTES: AtomicU64 = AtomicU64::new(0);
/// 累積の確保・解放回数（churn の診断）。
static FRAME_ALLOCS: AtomicU64 = AtomicU64::new(0);
static FRAME_FREES: AtomicU64 = AtomicU64::new(0);
/// 生存バイト数の高水位（host RSS との比較で overhead を分離する）。
static FRAME_LIVE_BYTES_PEAK: AtomicU64 = AtomicU64::new(0);
/// ページ表エントリの総数（全 Mem インスタンスの合算）。
/// 実体化有無に関わらずエントリ自体の overhead を測る。
static PAGE_ENTRIES: AtomicU64 = AtomicU64::new(0);
/// 生存する Mem インスタンスの総数（プロセス退出時の解放漏れ検出用）。
static MEM_INSTANCES: AtomicU64 = AtomicU64::new(0);

/// 生存 Mem インスタンス数を返す（診断用）。
#[must_use]
pub fn mem_instance_count() -> u64 {
    MEM_INSTANCES.load(Ordering::Relaxed)
}

/// ページ表エントリ数のグローバル合計を返す（診断用）。
#[must_use]
pub fn page_entry_count() -> u64 {
    PAGE_ENTRIES.load(Ordering::Relaxed)
}

/// 実体フレームの確保を帳簿に記す。
fn frame_alloc(bytes: u64) {
    FRAME_LIVE.fetch_add(1, Ordering::Relaxed);
    let cur = FRAME_LIVE_BYTES.fetch_add(bytes, Ordering::Relaxed) + bytes;
    // frame 確保はページ単位で稀なので CAS 更新のコストは無視できる。
    let mut peak = FRAME_LIVE_BYTES_PEAK.load(Ordering::Relaxed);
    while cur > peak {
        match FRAME_LIVE_BYTES_PEAK.compare_exchange_weak(
            peak,
            cur,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(p) => peak = p,
        }
    }
    FRAME_ALLOCS.fetch_add(1, Ordering::Relaxed);
}

/// 実体フレームの解放を帳簿に記す。
fn frame_free(bytes: u64) {
    FRAME_LIVE.fetch_sub(1, Ordering::Relaxed);
    FRAME_LIVE_BYTES.fetch_sub(bytes, Ordering::Relaxed);
    FRAME_FREES.fetch_add(1, Ordering::Relaxed);
}

/// フレームの生存量と累積 churn を返す（診断用）。
/// (live, live_bytes, allocs, frees)。
#[must_use]
pub fn frame_counts() -> (u64, u64, u64, u64) {
    (
        FRAME_LIVE.load(Ordering::Relaxed),
        FRAME_LIVE_BYTES.load(Ordering::Relaxed),
        FRAME_ALLOCS.load(Ordering::Relaxed),
        FRAME_FREES.load(Ordering::Relaxed),
    )
}

/// 生存バイト数の高水位を返す（診断用）。
#[must_use]
pub fn frame_live_bytes_peak() -> u64 {
    FRAME_LIVE_BYTES_PEAK.load(Ordering::Relaxed)
}

/// read/write に費やした時間の総数（ナノ秒。POLYISA_JIT_PROF 指定時
/// だけ計測）。read は fetch・IR 解釈・rt の低速経路・OS パーソナリ
/// ティのコピーを全部含む包括量で、JIT 側の成分とは重複して数えら
/// れる。mem は host クレートに依存できず cfg も使えないため、
/// rdtsc ではなく Instant で計る（診断専用）。
static MEM_READ_NS: AtomicU64 = AtomicU64::new(0);
static MEM_WRITE_NS: AtomicU64 = AtomicU64::new(0);

/// read/write の累積時間を返す（POLYISA_JIT_PROF の診断用）。
/// 計測 overhead を含む上限値（`prof_now` のコメント）。
#[must_use]
pub fn mem_access_time() -> (std::time::Duration, std::time::Duration) {
    (
        std::time::Duration::from_nanos(MEM_READ_NS.load(Ordering::Relaxed)),
        std::time::Duration::from_nanos(MEM_WRITE_NS.load(Ordering::Relaxed)),
    )
}

/// POLYISA_JIT_PROF 指定時だけ mem の区間計測を有効にする。
fn mem_prof() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_JIT_PROF").is_some())
}

/// 区間計測の時刻源。`Instant::now` は vDSO 経由で 1 回 20ns 以上
/// かかり、アクセスごとに 2 回挟むと計測自体が mem 時間を倍程度に
/// 歪める点に注意（MEM_*_NS は実コストに計測 overhead を含む上限値
/// として読む）。rdtsc は x86-64 専用で mem は host アーキテクチャ
/// 非依存の規則（devtool の cfg 検査）なので使えない。
#[inline]
fn prof_now() -> std::time::Instant {
    std::time::Instant::now()
}

/// lazy fill の累計（ページ数, 読み出しバイト数）。診断用。
#[must_use]
pub fn lazy_fill_counts() -> (u64, u64) {
    (
        LAZY_FILL_PAGES.load(Ordering::Relaxed),
        LAZY_FILL_BYTES.load(Ordering::Relaxed),
    )
}

/// TLB の命中・不命中の累計を返す（診断用）。
#[must_use]
pub fn tlb_counts() -> (u64, u64) {
    (
        TLB_HITS.load(Ordering::Relaxed),
        TLB_MISSES.load(Ordering::Relaxed),
    )
}

/// アドレス空間ごとの直接写像 TLB の段数。2 冪とする。
const TLB_ENTRIES: usize = 4096;

/// 読み出し・書き込みの累計回数を返す（診断用）。
#[must_use]
pub fn access_counts() -> (u64, u64) {
    (
        MEM_READS.load(Ordering::Relaxed),
        MEM_WRITES.load(Ordering::Relaxed),
    )
}

/// 管理の単位。ゲストのページはこの整数倍として扱う。
pub const PAGE_SIZE: u64 = 4096;
/// ページ内オフセットのマスク。
pub const PAGE_MASK: u64 = PAGE_SIZE - 1;

/// ゲストの仮想アドレス。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct VirtAddr(pub u64);

/// ページ番号（アドレスを [`PAGE_SIZE`] で割った値）。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct PageNo(pub u64);

impl VirtAddr {
    /// ページ番号とページ内オフセットに分ける。
    #[must_use]
    pub const fn split(self) -> (PageNo, u32) {
        (PageNo(self.0 / PAGE_SIZE), (self.0 % PAGE_SIZE) as u32)
    }
}

/// バイト列の解釈。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Endian {
    Le,
    Be,
}

/// アライメントの扱い。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Align {
    /// 自然な境界を要求する。違反は例外になる。
    Natural,
    /// 要求しない。境界をまたぐ場合は両ページの許可を確かめる。
    Unaligned,
}

/// アクセスの種類。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AccessKind {
    DataRead,
    DataWrite,
    Fetch,
    AtomicRw,
    LoadReserved,
    StoreConditional,
}

/// 意味論がアクセスごとに指定する属性。デコード時に決まる。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Access {
    pub endian: Endian,
    pub align: Align,
    pub kind: AccessKind,
}

impl Access {
    pub const DATA_LE: Self = Self {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::DataRead,
    };
}

/// 読み書き実行の許可。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Perms(pub u8);

impl Perms {
    pub const NONE: Self = Self(0);
    pub const R: Self = Self(1);
    pub const W: Self = Self(2);
    pub const X: Self = Self(4);
    pub const RW: Self = Self(1 | 2);
    pub const RX: Self = Self(1 | 4);

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// file-backed ページの遅延 fill 元。`file` は写像時に複製した
/// ハンドルを想定し、ゲスト fd の close 後も読める。
#[derive(Clone, Debug)]
struct FileBacking {
    file: Arc<std::fs::File>,
    /// このページの先頭に対応するファイルオフセット。
    offset: u64,
    /// 有効バイト数（`PAGE_SIZE` 以下）。残りはゼロ（BSS）。
    len: u32,
}

/// フレームの実体。`Lazy` は初アクセスで 1 ページぶんだけ読む。
///
/// 共有（fork や TLB 項目の複製）のまま fill しても内容は裏付けが
/// 決める値で同じなので、実体化は Arc の内側（`OnceCell`）で行い
/// 兄弟からも見えるようにする（ページキャッシュの近似）。書き込みで
/// 私物化するときだけ `make_mut` が実体を新しい Vec へ移す（COW）。
#[derive(Debug)]
enum FrameData {
    /// 実体化済み。
    Real(Vec<u8>),
    /// 遅延 fill。`bytes` は初アクセスで満たされ、`faulted` は
    /// 読み出し失敗の記録（以後のアクセスは PageFault 扱い）。
    Lazy {
        backing: FileBacking,
        bytes: std::sync::OnceLock<Vec<u8>>,
        faulted: std::sync::atomic::AtomicBool,
    },
}

impl Clone for FrameData {
    fn clone(&self) -> Self {
        match self {
            Self::Real(v) => {
                let v = v.clone();
                frame_alloc(v.len() as u64);
                Self::Real(v)
            }
            Self::Lazy {
                backing,
                bytes,
                faulted,
            } => {
                // OnceLock の複製は初期化済みなら中の Vec を写す
                // （新しい確保）。生存量の帳簿に乗せる。
                let bytes = bytes.clone();
                if bytes.get().is_some() {
                    frame_alloc(PAGE_SIZE);
                }
                Self::Lazy {
                    backing: backing.clone(),
                    bytes,
                    faulted: std::sync::atomic::AtomicBool::new(faulted.load(Ordering::Relaxed)),
                }
            }
        }
    }
}

impl Drop for FrameData {
    fn drop(&mut self) {
        match self {
            Self::Real(v) => frame_free(v.len() as u64),
            // fill 済みの lazy は Vec を抱えている。take 済み
            // （ensure_real で実体を移した）なら確保は移動していて
            // ここでは減らさない。
            Self::Lazy { bytes, .. } => {
                if bytes.get().is_some() {
                    frame_free(PAGE_SIZE);
                }
            }
        }
    }
}

/// lazy ページの実体を用意する。`backing.len` まで読み、残りはゼロ。
/// IO エラーは `faulted` に記録して全ゼロのページを返す（呼び出し側が
/// `faulted()` で PageFault にする）。
fn fill_page(backing: &FileBacking, faulted: &std::sync::atomic::AtomicBool) -> Vec<u8> {
    // backing の File は写像が専有する独立ハンドルで、位置の
    // 消費者は fill だけ。ただし複製ハンドルはファイル位置を共有
    // し、同一ファイルの別写像のハンドルとも位置を共有しうるので、
    // 全 fill を大域錠に掛けてシークと読み出しを直列にする
    // （pread 相当）。fill は初アクセス 1 回だけなので競合は稀。
    use std::io::{Read as _, Seek as _, SeekFrom};
    static FILL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _g = FILL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut v = vec![0u8; PAGE_SIZE as usize];
    let want = backing.len as usize;
    let mut done = 0usize;
    while done < want {
        let pos = backing.offset + done as u64;
        let r = (&backing.file as &std::fs::File)
            .seek(SeekFrom::Start(pos))
            .and_then(|_| (&backing.file as &std::fs::File).read(&mut v[done..want]));
        match r {
            Ok(0) => break,
            Ok(n) => {
                done += n;
                LAZY_FILL_BYTES.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(_) => {
                faulted.store(true, Ordering::Relaxed);
                break;
            }
        }
    }
    LAZY_FILL_PAGES.fetch_add(1, Ordering::Relaxed);
    frame_alloc(PAGE_SIZE);
    v
}

/// 4 KiB のゲストのデータ。複数のアドレス空間で共有できる。
///
/// `has_code`・`shared_file` はこの構体自身の印で、共有バッファ
/// （`Arc`）の内側には入らない。複製は Arc だけを共有するため、
/// 片方の印替えや COW が他方に波及することはない。
#[derive(Clone, Debug)]
pub struct PageFrame {
    data: Arc<FrameData>,
    /// デコード済みのブロックを含む。書き込みは低速経路を通る。
    pub has_code: bool,
    /// 共有のファイル写像に属する。書き戻しの対象になる。
    pub shared_file: bool,
}

impl PageFrame {
    /// ゼロ埋めのフレームを作る。
    #[must_use]
    pub fn zeroed() -> Self {
        frame_alloc(PAGE_SIZE);
        Self {
            data: Arc::new(FrameData::Real(vec![0u8; PAGE_SIZE as usize])),
            has_code: false,
            shared_file: false,
        }
    }

    /// 全 anon ページで共有するゼロフレーム。静的に 1 本保持するので
    /// 参照数は常に 2 以上になり、直接書き込み可（`JIT_TLB_DIRECT_W`）
    /// の対象にはならない。書き込みは `make_mut` の COW で私物化される。
    fn shared_zero() -> Self {
        static ZERO: std::sync::OnceLock<Arc<FrameData>> = std::sync::OnceLock::new();
        let data = Arc::clone(ZERO.get_or_init(|| {
            frame_alloc(PAGE_SIZE);
            Arc::new(FrameData::Real(vec![0u8; PAGE_SIZE as usize]))
        }));
        Self {
            data,
            has_code: false,
            shared_file: false,
        }
    }

    /// ファイル裏付けの遅延フレーム。初アクセスで `backing` を読む。
    fn lazy(backing: FileBacking) -> Self {
        Self {
            data: Arc::new(FrameData::Lazy {
                backing,
                bytes: std::sync::OnceLock::new(),
                faulted: std::sync::atomic::AtomicBool::new(false),
            }),
            has_code: false,
            shared_file: false,
        }
    }

    /// 内容を指定して作る。長さは [`PAGE_SIZE`] とする。
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PAGE_SIZE as usize {
            return None;
        }
        frame_alloc(PAGE_SIZE);
        Some(Self {
            data: Arc::new(FrameData::Real(bytes.to_vec())),
            has_code: false,
            shared_file: false,
        })
    }

    /// 読み出し専用のバイト列。lazy フレームはここで実体化する。
    /// fill に失敗していれば全ゼロを返す（`faulted` で判定する）。
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match &*self.data {
            FrameData::Real(v) => v,
            FrameData::Lazy {
                backing,
                bytes,
                faulted,
            } => bytes.get_or_init(|| fill_page(backing, faulted)),
        }
    }

    /// lazy fill に失敗したフレームか。アクセス側は PageFault にする
    /// （実 OS の SIGBUS 相当）。未 fill ならここで fill を確定させる。
    #[must_use]
    pub fn faulted(&self) -> bool {
        match &*self.data {
            FrameData::Real(_) => false,
            FrameData::Lazy { faulted, .. } => {
                let _ = self.as_slice();
                faulted.load(Ordering::Relaxed)
            }
        }
    }

    /// 実体化済みか。lazy 裏付けの未アクセスページは false。
    /// fill は起こさない。MAP_SHARED の書き戻しが未タッチページを
    /// 省くために使う。
    #[must_use]
    pub fn is_materialized(&self) -> bool {
        match &*self.data {
            FrameData::Real(_) => true,
            FrameData::Lazy { bytes, .. } => bytes.get().is_some(),
        }
    }

    /// 実体を `Real` にする。lazy フレームは fill を確定させてから
    /// 実体を取り出す（共有なら内容を写した私物にする）。
    fn ensure_real(&mut self) {
        if matches!(&*self.data, FrameData::Real(_)) {
            return;
        }
        // 共有のまま OnceCell を満たしても内容は同じ（設計は
        // FrameData のコメント）。失敗は faulted に残り、呼び出し側の
        // faulted() が PageFault にする。
        let _ = self.as_slice();
        if Arc::strong_count(&self.data) == 1 {
            // 独占なら Vec をそのまま取り出して Real に換える。
            let taken = match Arc::get_mut(&mut self.data) {
                Some(FrameData::Lazy { bytes, .. }) => bytes.take(),
                _ => None,
            };
            if let Some(v) = taken {
                self.data = Arc::new(FrameData::Real(v));
                return;
            }
        }
        let v = self.as_slice().to_vec();
        frame_alloc(v.len() as u64);
        self.data = Arc::new(FrameData::Real(v));
    }

    /// 書き込み用に取り出す。共有されているときは複製する（COW）。
    pub fn make_mut(&mut self) -> &mut Vec<u8> {
        self.has_code = false;
        self.ensure_real();
        match Arc::make_mut(&mut self.data) {
            FrameData::Real(v) => v,
            FrameData::Lazy { .. } => unreachable!("ensure_real が Real にする"),
        }
    }

    /// 共有の参照数。COW の判定に使う。
    #[must_use]
    pub fn strong_count(&self) -> usize {
        Arc::strong_count(&self.data)
    }
}

/// ページ表の項目。
#[derive(Clone, Debug)]
struct Entry {
    frame: PageFrame,
    perms: Perms,
    cow: bool,
}

/// JIT の生成コードから直接引くための固定レイアウト TLB 項目。
/// 32 バイトちょうど。`tag` はページ番号で、無効は `u64::MAX`
/// （有効なページ番号になり得ない）。`host` はフレームの先頭を
/// 指す生ポインタで、命は本体側の TLB 項目の `Arc` が握る。
/// 本体の項目が死ぬとき必ず同時にこちらも無効化するので、
/// 生ポインタが dangling になることはない。
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct JitTlbEntry {
    pub tag: u64,
    pub host: u64,
    pub perms: u64,
    pub pad: u64,
}

/// shadow 項目の `perms` に載せる直接書き込み可能ビット（bit 8）。
/// 生成コードの store fast path はこのビットがある項目にだけ
/// 直接書く。フレームが独占で、コードでもファイル共有でもない
/// ときだけ充填時に立てる。
pub const JIT_TLB_DIRECT_W: u64 = 0x100;

/// 無効な項目。
pub const JIT_TLB_INVALID: JitTlbEntry = JitTlbEntry {
    tag: u64::MAX,
    host: 0,
    perms: 0,
    pad: 0,
};

/// shadow TLB の段数。本体と同じにする。
pub const JIT_TLB_ENTRIES: usize = TLB_ENTRIES;

/// 疎なアドレス空間。ページ番号から項目への写像を持つ。
#[derive(Clone, Debug)]
pub struct AddressSpace {
    pages: BTreeMap<PageNo, Entry>,
    /// 確保済みフレーム総量の上限。`None` は無制限。
    pub frame_limit: Option<u64>,
    /// 読み出しの変換キャッシュ。書き込み・構造変更で無効化する。
    ///
    /// 項目はページフレームの `Arc` を共有するため、書き込み側は
    /// `make_mut` の前に必ず項目を落とす。そうしないと参照数が
    /// 増えて毎回複製が起きるうえ、COW で分かれたあとに古い
    /// フレームを読み続ける。
    tlb: RefCell<Vec<Option<TlbEntry>>>,
    /// JIT 用の固定レイアウトの写像。本体 `tlb` の鏡で、本体に
    /// 項目があるときだけ有効な項目を持つ。生成コードはこれを
    /// 直接読む。
    jit_tlb: RefCell<Vec<JitTlbEntry>>,
    /// この空間の一意 id。fork や execve の差し替えで別空間の
    /// ブロックと鍵が衝突しないように、JIT の鍵に混ぜる。
    space_id: u64,
    /// 実行可能な内容が変わった回数。JIT のブロック鍵に混ぜる。
    ///
    /// コードになりうるページへの書き込みと構造変更で進む。
    /// execve のようにページ表ごと差し替えるときは差し替え側が
    /// 古い値を引き継いで進める。
    generation: std::cell::Cell<u64>,
    /// いずれかの vCPU に有効な予約（load-linked の予約）がある。
    /// ある間は JIT TLB の DIRECT_W を充填しない。fastmem の直接
    /// ストアは予約の解除を経由できないため、予約が有効な間は
    /// ストアを低速経路に誘導して正しく予約を潰させる。
    resv_active: std::cell::Cell<bool>,
}

fn next_space_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl AddressSpace {
    /// この空間の一意 id。JIT がブロックの鍵に混ぜる。
    #[must_use]
    pub fn space_id(&self) -> u64 {
        self.space_id
    }

    /// 実行可能な内容の世代。JIT がブロックの鍵に混ぜる。
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.get()
    }

    /// 世代を進める。ページ表ごとの差し替え（execve）で使う。
    pub fn bump_generation(&self) {
        self.generation.set(self.generation.get() + 1);
    }

    /// 世代を設定する。差し替え前の空間の世代を引き継ぐときに使う。
    pub fn set_generation(&self, g: u64) {
        self.generation.set(g);
    }
}

impl Default for AddressSpace {
    fn default() -> Self {
        Self::new()
    }
}

fn new_tlb() -> RefCell<Vec<Option<TlbEntry>>> {
    RefCell::new(vec![None; TLB_ENTRIES])
}

fn tlb_disabled() -> bool {
    use std::sync::OnceLock;
    static V: OnceLock<bool> = OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_MEM_NOTLB").is_some())
}

/// 診断: POLYISA_MEM_PARANOID で全書き込みに世代進行を強制する。
fn paranoid_write_bump() -> bool {
    use std::sync::OnceLock;
    static V: OnceLock<bool> = OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_MEM_PARANOID").is_some())
}

/// 診断: POLYISA_MEM_NOJITTLB で JIT 用 shadow TLB の充填をすべて止め、
/// 生成コードの fastmem を無効化する（切り分け用）。
fn jit_tlb_disabled() -> bool {
    use std::sync::OnceLock;
    static V: OnceLock<bool> = OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_MEM_NOJITTLB").is_some())
}

/// 診断: POLYISA_MEM_WLOG=<path> で全ての write 本体を
/// `seq addr len hash` の行で書き出す。interp と jit で同じ系列を
/// 出力させて diff し、最初に食い違う write（誤実行の起点）を特定する。
/// fast path を無効化しないと jit は write_body を迂回するため、比較時は
/// POLYISA_JIT_NOFASTMEM と併用する。hash は buf の FNV-1a。
fn wlog(addr: VirtAddr, buf: &[u8]) {
    use std::sync::{Mutex, OnceLock};
    struct Sink {
        ctr: u64,
        out: std::io::BufWriter<std::fs::File>,
    }
    static SINK: OnceLock<Option<Mutex<Sink>>> = OnceLock::new();
    let Some(mu) = SINK
        .get_or_init(|| {
            std::env::var("POLYISA_MEM_WLOG").ok().and_then(|p| {
                std::fs::File::create(p).ok().map(|f| {
                    Mutex::new(Sink {
                        ctr: 0,
                        out: std::io::BufWriter::new(f),
                    })
                })
            })
        })
        .as_ref()
    else {
        return;
    };
    use std::io::Write as _;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in buf {
        h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut g = mu.lock().unwrap();
    g.ctr += 1;
    let ctr = g.ctr;
    // 値の先頭 16 バイトを hex で残す（len<=16 の write がほとんどで、
    // 不一致の実値を見るため）。大きい write は hash だけにする。
    if buf.len() <= 16 {
        let mut hexs = String::with_capacity(buf.len() * 2);
        for &bb in buf {
            hexs.push_str(&format!("{bb:02x}"));
        }
        let _ = writeln!(
            g.out,
            "{} {:#x} {} {:#x} {}",
            ctr,
            addr.0,
            buf.len(),
            h,
            hexs
        );
    } else {
        let _ = writeln!(g.out, "{} {:#x} {} {:#x}", ctr, addr.0, buf.len(), h);
    }
    // 長時間実行でも差分比較できるよう逐次 flush する（低速だが診断用）。
    let _ = g.out.flush();
}

/// 診断: POLYISA_MEM_RLOG=<path> で全ての data read（fetch 以外）本体を
/// `seq addr len hash [hex]` の行で書き出す。書き込み列が一致する状況で
/// ロードや制御フローの誤りを捉えるために使う。fastmem を無効化しないと jit は
/// read_body を迂回するため POLYISA_JIT_NOFASTMEM（および POLYISA_MEM_NOJITTLB）と併用する。
fn rlog(addr: VirtAddr, buf: &[u8]) {
    use std::sync::{Mutex, OnceLock};
    struct Sink {
        ctr: u64,
        out: std::io::BufWriter<std::fs::File>,
    }
    static SINK: OnceLock<Option<Mutex<Sink>>> = OnceLock::new();
    let Some(mu) = SINK
        .get_or_init(|| {
            std::env::var("POLYISA_MEM_RLOG").ok().and_then(|p| {
                std::fs::File::create(p).ok().map(|f| {
                    Mutex::new(Sink {
                        ctr: 0,
                        out: std::io::BufWriter::new(f),
                    })
                })
            })
        })
        .as_ref()
    else {
        return;
    };
    use std::io::Write as _;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in buf {
        h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut g = mu.lock().unwrap();
    g.ctr += 1;
    let ctr = g.ctr;
    if buf.len() <= 16 {
        let mut hexs = String::with_capacity(buf.len() * 2);
        for &bb in buf {
            hexs.push_str(&format!("{bb:02x}"));
        }
        let _ = writeln!(
            g.out,
            "{} {:#x} {} {:#x} {}",
            ctr,
            addr.0,
            buf.len(),
            h,
            hexs
        );
    } else {
        let _ = writeln!(g.out, "{} {:#x} {} {:#x}", ctr, addr.0, buf.len(), h);
    }
    let _ = g.out.flush();
}

/// 診断: POLYISA_MEM_TLBCHK で TLB ヒットのフレーム同一性をページ表と
/// 照合する（古いエントリの捕捉用）。
fn tlb_check() -> bool {
    use std::sync::OnceLock;
    static V: OnceLock<bool> = OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_MEM_TLBCHK").is_some())
}

impl Drop for AddressSpace {
    fn drop(&mut self) {
        PAGE_ENTRIES.fetch_sub(self.pages.len() as u64, Ordering::Relaxed);
        MEM_INSTANCES.fetch_sub(1, Ordering::Relaxed);
    }
}

fn tlb_index(no: PageNo) -> usize {
    (no.0 as usize) & (TLB_ENTRIES - 1)
}

impl AddressSpace {
    #[must_use]
    pub fn new() -> Self {
        MEM_INSTANCES.fetch_add(1, Ordering::Relaxed);
        Self {
            pages: BTreeMap::new(),
            frame_limit: None,
            tlb: new_tlb(),
            jit_tlb: RefCell::new(vec![JIT_TLB_INVALID; JIT_TLB_ENTRIES]),
            space_id: next_space_id(),
            generation: std::cell::Cell::new(0),
            resv_active: std::cell::Cell::new(false),
        }
    }

    /// ページ数を数える。
    #[must_use]
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// ページが写像済みかどうか。許可は問わない。
    /// brk 縮小後の再拡張や mmap の空き探索で既存内容の保護に使う。
    #[must_use]
    pub fn is_mapped(&self, page: PageNo) -> bool {
        self.pages.contains_key(&page)
    }

    /// 範囲を写像する。範囲はページ境界に整列しているとする。
    pub fn map(&mut self, base: VirtAddr, count: u64, perms: Perms) -> Result<(), MemError> {
        if !base.0.is_multiple_of(PAGE_SIZE) {
            return Err(MemError::NotAligned);
        }
        if let Some(limit) = self.frame_limit
            && (self.pages.len() as u64) + count > limit
        {
            return Err(MemError::OutOfMemory);
        }
        let mut touches_code = perms.contains(Perms::X);
        // anon ページは全プロセス共有のゼロフレームで置き、最初の
        // 書き込みの COW で私物化する。写像時にページの実体は作らない。
        let zero = PageFrame::shared_zero();
        for i in 0..count {
            let no = PageNo(base.0 / PAGE_SIZE + i);
            // MAP_FIXED 等で既存のコードページを上書きする場合も
            // 世代を進める必要がある。
            if let Some(old) = self.pages.get(&no)
                && (old.perms.contains(Perms::X) || old.frame.has_code)
            {
                touches_code = true;
            }
            if self
                .pages
                .insert(
                    no,
                    Entry {
                        frame: zero.clone(),
                        perms,
                        cow: false,
                    },
                )
                .is_none()
            {
                PAGE_ENTRIES.fetch_add(1, Ordering::Relaxed);
            }
        }
        // データ専用の mmap は世代に触れない。malloc 主体の負荷で
        // ブロック鍵が毎回変わると JIT が再コンパイルに沈む。
        self.invalidate_tlb_exec(touches_code);
        Ok(())
    }

    /// ファイル裏付けで範囲を写像する。`file` の `offset` から
    /// `len` バイトが内容で、各ページは初アクセスで 1 ページぶん
    /// だけ読む（写像時に全量は読まない）。`len` 未満の末尾ページの
    /// 残りと `len` 以降のページは共有ゼロページになる。
    /// `file` はゲスト fd の生存に依存しない複製ハンドルを渡すこと。
    /// `shared` は MAP_SHARED の書き戻し対象の印。
    // Gap: GAP-0033
    #[allow(clippy::too_many_arguments)]
    pub fn map_file(
        &mut self,
        base: VirtAddr,
        count: u64,
        perms: Perms,
        file: Arc<std::fs::File>,
        offset: u64,
        len: u64,
        shared: bool,
    ) -> Result<(), MemError> {
        if !base.0.is_multiple_of(PAGE_SIZE) {
            return Err(MemError::NotAligned);
        }
        if let Some(limit) = self.frame_limit
            && (self.pages.len() as u64) + count > limit
        {
            return Err(MemError::OutOfMemory);
        }
        let mut touches_code = perms.contains(Perms::X);
        let zero = PageFrame::shared_zero();
        for i in 0..count {
            let no = PageNo(base.0 / PAGE_SIZE + i);
            if let Some(old) = self.pages.get(&no)
                && (old.perms.contains(Perms::X) || old.frame.has_code)
            {
                touches_code = true;
            }
            let avail = len.saturating_sub(i * PAGE_SIZE).min(PAGE_SIZE) as u32;
            let mut frame = if avail == 0 {
                zero.clone()
            } else {
                PageFrame::lazy(FileBacking {
                    file: Arc::clone(&file),
                    offset: offset + i * PAGE_SIZE,
                    len: avail,
                })
            };
            // 共有印は lazy ページにだけ立てる。ゼロの末尾ページは
            // ファイル内容を持たないので書き戻し対象にしない。
            frame.shared_file = shared && avail > 0;
            if self
                .pages
                .insert(
                    no,
                    Entry {
                        frame,
                        perms,
                        cow: false,
                    },
                )
                .is_none()
            {
                PAGE_ENTRIES.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.invalidate_tlb_exec(touches_code);
        Ok(())
    }

    /// MAP_SHARED の書き戻し対象か（共有印あり・実体化済み）。
    /// lazy で未アクセスのページは内容がファイルと同一なので
    /// 書き戻し不要。fill は起こさない。
    #[must_use]
    pub fn page_needs_writeback(&self, no: PageNo) -> bool {
        self.pages
            .get(&no)
            .is_some_and(|e| e.frame.shared_file && e.frame.is_materialized())
    }

    /// JIT 用 shadow TLB の先頭ポインタ。生成コードが直接読む。
    /// 中身は invalidation で書き換わるが、Vec の確保は固定なので
    /// ポインタ自体は空間の寿命いっぱい有効。
    #[must_use]
    pub fn jit_tlb_ptr(&self) -> *const JitTlbEntry {
        self.jit_tlb.borrow().as_ptr()
    }

    /// 予約の有効状態を記録する。変化時に JIT TLB を全無効化し、
    /// 既存の DIRECT_W 項目を剥がす（有効化）か再充填可能にする
    /// （無効化）。予約は稀なので全無効化のコストは問題にならない。
    pub fn set_resv_active(&self, on: bool) {
        if self.resv_active.get() == on {
            return;
        }
        self.resv_active.set(on);
        for e in self.jit_tlb.borrow_mut().iter_mut() {
            *e = JIT_TLB_INVALID;
        }
    }

    /// 予約が有効か。JIT TLB への DIRECT_W 充填可否の判定に使う。
    pub fn resv_active(&self) -> bool {
        self.resv_active.get()
    }

    /// 範囲の写像を外す。
    pub fn unmap(&mut self, base: VirtAddr, count: u64) {
        let mut had_code = false;
        for i in 0..count {
            if let Some(e) = self
                .pages
                .remove(&PageNo(base.0 / PAGE_SIZE + i))
                .inspect(|_| {
                    PAGE_ENTRIES.fetch_sub(1, Ordering::Relaxed);
                })
                && (e.perms.contains(Perms::X) || e.frame.has_code)
            {
                had_code = true;
            }
        }
        self.invalidate_tlb_exec(had_code);
    }

    /// ページの許可を返す。未写像は None。mremap の拡張が引き継ぐ。
    #[must_use]
    pub fn perms_of(&self, no: PageNo) -> Option<Perms> {
        self.pages.get(&no).map(|e| e.perms)
    }

    /// 範囲の写像を新しいベースへ移す（mremap の移動）。移動元に無い
    /// ページは移さず、移動先は空いていること。フレームは共有されるので
    /// 内容のコピーは起こらず、lazy ページの裏付けもそのまま引き継ぐ。
    pub fn move_range(&mut self, old_base: VirtAddr, count: u64, new_base: VirtAddr) {
        let mut moved = Vec::new();
        let mut had_code = false;
        for i in 0..count {
            let no = PageNo(old_base.0 / PAGE_SIZE + i);
            if let Some(e) = self.pages.remove(&no).inspect(|_| {
                PAGE_ENTRIES.fetch_sub(1, Ordering::Relaxed);
            }) {
                if e.perms.contains(Perms::X) || e.frame.has_code {
                    had_code = true;
                }
                moved.push((i, e));
            }
        }
        for (i, e) in moved {
            if self
                .pages
                .insert(PageNo(new_base.0 / PAGE_SIZE + i), e)
                .is_none()
            {
                PAGE_ENTRIES.fetch_add(1, Ordering::Relaxed);
            }
        }
        // 移動元と移動先の両方で TLB を無効化する。move は稀なので
        // 粗く全無効化する。
        self.invalidate_tlb_exec(true);
        let _ = had_code;
    }

    /// 写像済み範囲の許可を変える（mprotect 相当）。範囲はページ境界に
    /// 整列しているとする。未写像のページがあれば `PageFault` で失敗し、
    /// そのページより前の変更は残る。OS パーソナリティの mprotect 実装と、
    /// PMP のない M モードを模すテストハーネスが使う。
    pub fn protect(&mut self, base: VirtAddr, count: u64, perms: Perms) -> Result<(), MemError> {
        if !base.0.is_multiple_of(PAGE_SIZE) {
            return Err(MemError::NotAligned);
        }
        let mut touches_code = perms.contains(Perms::X);
        let mut result = Ok(());
        for i in 0..count {
            let Some(entry) = self.pages.get_mut(&PageNo(base.0 / PAGE_SIZE + i)) else {
                result = Err(MemError::PageFault);
                break;
            };
            if entry.perms.contains(Perms::X) || entry.frame.has_code {
                touches_code = true;
            }
            entry.perms = perms;
        }
        // 途中失敗でも適用済みのページがあるので無効化は必ず行う。
        // これを飛ばすと RW→RX 等の変更が TLB・世代に反映されず、
        // 古い許可や翻訳が残る。
        self.invalidate_tlb_exec(touches_code);
        result
    }

    /// TLB の全項目を落とす。`exec` — 実行可能な内容に影響するとき —
    /// なら世代も進める。構造変更で呼ぶ。
    fn invalidate_tlb_exec(&self, exec: bool) {
        for e in self.tlb.borrow_mut().iter_mut() {
            *e = None;
        }
        for e in self.jit_tlb.borrow_mut().iter_mut() {
            *e = JIT_TLB_INVALID;
        }
        if exec {
            self.bump_generation();
        }
    }

    /// バイト列を読む。未写像や許可不足ではエラーを返す。
    pub fn read(&self, addr: VirtAddr, buf: &mut [u8], acc: Access) -> Result<(), MemError> {
        MEM_READS.fetch_add(1, Ordering::Relaxed);
        let r = if mem_prof() {
            let t0 = prof_now();
            let r = self.read_body(addr, buf, acc);
            MEM_READ_NS.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
            r
        } else {
            self.read_body(addr, buf, acc)
        };
        // 診断: データ読み取り（fetch 以外）の読取値を記録する（成功時のみ）。
        if r.is_ok() && !matches!(acc.kind, AccessKind::Fetch) {
            rlog(addr, buf);
        }
        r
    }

    /// `read` の本体（区間計測の外側）。
    fn read_body(&self, addr: VirtAddr, buf: &mut [u8], acc: Access) -> Result<(), MemError> {
        let kind_perm = match acc.kind {
            AccessKind::DataRead | AccessKind::AtomicRw | AccessKind::LoadReserved => Perms::R,
            AccessKind::Fetch => Perms::X,
            // probe(addr,len,DataWrite/StoreConditional) は「書き込み
            // 系アクセスが可能か」の検査なので、読み出し経路でも
            // W を要求する（実際の store 側の検査と揃える）。
            AccessKind::DataWrite | AccessKind::StoreConditional => Perms::W,
        };
        let mut off = 0;
        while off < buf.len() {
            let (no, page_off) = VirtAddr(addr.0 + off as u64).split();
            let idx = tlb_index(no);
            let n = ((PAGE_SIZE as usize) - (page_off as usize)).min(buf.len() - off);
            let hit = !tlb_disabled() && {
                let tlb = self.tlb.borrow();
                match &tlb[idx] {
                    Some(e) if e.tag == no && e.perms.contains(kind_perm) => {
                        TLB_HITS.fetch_add(1, Ordering::Relaxed);
                        // 診断: エントリのフレームがページ表の現行フレームと
                        // 一致するか照合する。不一致なら無効化漏れの古いエントリ。
                        if tlb_check() {
                            let fresh = self
                                .pages
                                .get(&no)
                                .map(|en| en.frame.as_slice().as_ptr() as usize);
                            let cached = e.frame.as_slice().as_ptr() as usize;
                            if fresh != Some(cached) {
                                eprintln!(
                                    "TLBCHK: stale entry page={:#x} cached={:#x} fresh={:?}",
                                    addr.0 + off as u64,
                                    cached,
                                    fresh
                                );
                            }
                        }
                        buf[off..off + n].copy_from_slice(
                            &e.frame.as_slice()[page_off as usize..page_off as usize + n],
                        );
                        true
                    }
                    _ => false,
                }
            };
            if !hit {
                let entry = self.pages.get(&no).ok_or(MemError::PageFault)?;
                if !entry.perms.contains(kind_perm) {
                    return Err(MemError::PageFault);
                }
                // lazy fill の失敗は PageFault（実 OS の SIGBUS 相当）。
                if entry.frame.faulted() {
                    return Err(MemError::PageFault);
                }
                TLB_MISSES.fetch_add(1, Ordering::Relaxed);
                buf[off..off + n].copy_from_slice(
                    &entry.frame.as_slice()[page_off as usize..page_off as usize + n],
                );
                // 直接書き込みの可否は mem-TLB に clone する前の
                // 参照数で判定する（1 ならページ表だけが持つ独占）。
                let direct_w = if entry.perms.contains(Perms::W)
                    && !entry.perms.contains(Perms::X)
                    && !entry.frame.has_code
                    && !entry.frame.shared_file
                    && entry.frame.strong_count() == 1
                    && !self.resv_active.get()
                {
                    JIT_TLB_DIRECT_W
                } else {
                    0
                };
                self.tlb.borrow_mut()[idx] = Some(TlbEntry {
                    tag: no,
                    frame: entry.frame.clone(),
                    perms: entry.perms,
                });
                if jit_tlb_disabled() {
                    self.jit_tlb.borrow_mut()[idx] = JIT_TLB_INVALID;
                } else {
                    self.jit_tlb.borrow_mut()[idx] = JitTlbEntry {
                        tag: no.0,
                        host: entry.frame.as_slice().as_ptr() as u64,
                        perms: u64::from(entry.perms.0) | direct_w,
                        pad: 0,
                    };
                }
            }
            off += n;
        }
        Ok(())
    }

    /// バイト列を書く。COW の複製はここで行う。
    pub fn write(&mut self, addr: VirtAddr, buf: &[u8]) -> Result<(), MemError> {
        MEM_WRITES.fetch_add(1, Ordering::Relaxed);
        if mem_prof() {
            let t0 = prof_now();
            let r = self.write_body(addr, buf);
            MEM_WRITE_NS.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
            return r;
        }
        self.write_body(addr, buf)
    }

    /// `write` の本体（区間計測の外側）。
    fn write_body(&mut self, addr: VirtAddr, buf: &[u8]) -> Result<(), MemError> {
        wlog(addr, buf);
        let mut off = 0;
        while off < buf.len() {
            let (no, page_off) = VirtAddr(addr.0 + off as u64).split();
            // `make_mut` の参照数判定の前に TLB の共有を外す。
            let ti = tlb_index(no);
            self.tlb.borrow_mut()[ti] = None;
            let entry = self.pages.get_mut(&no).ok_or(MemError::PageFault)?;
            if !entry.perms.contains(Perms::W) {
                return Err(MemError::PageFault);
            }
            // lazy fill の失敗は PageFault。fill を確定させてから
            // make_mut の私物化へ進む。
            if entry.frame.faulted() {
                return Err(MemError::PageFault);
            }
            let is_code = entry.perms.contains(Perms::X) || entry.frame.has_code;
            let n = ((PAGE_SIZE as usize) - (page_off as usize)).min(buf.len() - off);
            // shadow TLB は本体への参照を持たない（生ポインタだけ）ので
            // `make_mut` の判定には影響しない。退避が要るのは実際に
            // 複製が起きて古い buffer が死ぬときだけで、それはコピー
            // 前後のポインタ比較で分かる。独占フレームへの連続した
            // 書き込みで項目を残し、JIT の直接アクセスを機能させる。
            let before = entry.frame.as_slice().as_ptr();
            let frame = entry.frame.make_mut();
            frame[page_off as usize..page_off as usize + n].copy_from_slice(&buf[off..off + n]);
            if frame.as_ptr() != before {
                self.jit_tlb.borrow_mut()[ti] = JIT_TLB_INVALID;
            } else {
                // 書き込み済みの独占フレームは直接書き込みの対象に
                // なる。充填しておくと store fast path が初回から
                // 動く。make_mut 済みなので参照数は常に 1。
                let direct_w = if !is_code
                    && !entry.frame.shared_file
                    && entry.frame.strong_count() == 1
                    && !self.resv_active.get()
                {
                    JIT_TLB_DIRECT_W
                } else {
                    0
                };
                if jit_tlb_disabled() {
                    self.jit_tlb.borrow_mut()[ti] = JIT_TLB_INVALID;
                } else {
                    self.jit_tlb.borrow_mut()[ti] = JitTlbEntry {
                        tag: no.0,
                        host: entry.frame.as_slice().as_ptr() as u64,
                        perms: u64::from(entry.perms.0) | direct_w,
                        pad: 0,
                    };
                }
            }
            entry.cow = false;
            // 借用が終わってから世代を進める。
            // 診断: POLYISA_MEM_PARANOID 指定時は全書き込みで世代を進める
            // （無効化漏れが原因か切り分けるため。これで再現するなら無効化漏れではない）。
            if is_code || paranoid_write_bump() {
                self.bump_generation();
            }
            off += n;
        }
        Ok(())
    }

    /// 多バイト値を読む。`acc` のエンディアンで変換し、整列を検査する。
    pub fn read_value(
        &self,
        addr: VirtAddr,
        width_bytes: usize,
        acc: Access,
    ) -> Result<u64, MemError> {
        if width_bytes == 0 || width_bytes > 8 {
            return Err(MemError::NotAligned);
        }
        if acc.align == Align::Natural && !addr.0.is_multiple_of(width_bytes as u64) {
            return Err(MemError::NotAligned);
        }
        let mut buf = [0u8; 8];
        self.read(addr, &mut buf[..width_bytes], acc)?;
        let v = match acc.endian {
            Endian::Le => polyisa_bits::read_le(&buf[..width_bytes], width_bytes),
            Endian::Be => polyisa_bits::read_be(&buf[..width_bytes], width_bytes),
        };
        v.ok_or(MemError::PageFault)
    }

    /// 多バイト値を書く。`read_value` と対称の変換と検査を行う。
    pub fn write_value(
        &mut self,
        addr: VirtAddr,
        value: u64,
        width_bytes: usize,
        acc: Access,
    ) -> Result<(), MemError> {
        if width_bytes == 0 || width_bytes > 8 {
            return Err(MemError::NotAligned);
        }
        if acc.align == Align::Natural && !addr.0.is_multiple_of(width_bytes as u64) {
            return Err(MemError::NotAligned);
        }
        // 書き込み権限の検査は `write` が行う。ここでは変換だけして渡す。
        let mut buf = [0u8; 8];
        let ok = match acc.endian {
            Endian::Le => polyisa_bits::write_le(&mut buf[..width_bytes], value, width_bytes),
            Endian::Be => polyisa_bits::write_be(&mut buf[..width_bytes], value, width_bytes),
        };
        if !ok {
            return Err(MemError::NotAligned);
        }
        self.write(addr, &buf[..width_bytes])
    }

    /// `fork` のための複製。書き込み可のページを COW にする。
    ///
    /// 親子でページフレームの `Arc` を共有し、最初の書き込みで
    /// [`PageFrame::make_mut`] が複製する。親側の印の付け替えは不要である。
    /// lazy フレームの fill は Arc の内側（`OnceCell`）で行うため、
    /// 片方の実体化は他方にも見えるが内容は裏付けが決める同じ値で、
    /// COW 意味論は保たれる。
    #[must_use]
    pub fn fork(&self) -> Self {
        MEM_INSTANCES.fetch_add(1, Ordering::Relaxed);
        let mut child = Self {
            pages: BTreeMap::new(),
            frame_limit: self.frame_limit,
            tlb: new_tlb(),
            jit_tlb: RefCell::new(vec![JIT_TLB_INVALID; JIT_TLB_ENTRIES]),
            // 子は別空間として扱う。写りは一致していても、独立に
            // 進む世代では親のブロックと衝突しうるため。
            space_id: next_space_id(),
            generation: std::cell::Cell::new(0),
            resv_active: std::cell::Cell::new(self.resv_active.get()),
        };
        for (no, e) in &self.pages {
            let cow = e.perms.contains(Perms::W);
            if child
                .pages
                .insert(
                    *no,
                    Entry {
                        frame: e.frame.clone(),
                        perms: e.perms,
                        cow,
                    },
                )
                .is_none()
            {
                PAGE_ENTRIES.fetch_add(1, Ordering::Relaxed);
            }
        }
        // 書き込み時の複製は `PageFrame::make_mut`（`Arc::make_mut`）が行う。
        // `cow` 印は将来の低速経路の分岐のために残す。
        //
        // ここからフレームは親子で共有される。親の shadow TLB に
        // ある直接書き込み可の項目はもう安全でない（COW を介さず
        // 書くと子に見えてしまう）ので全項目を落とす。fork は
        // 稀なので粗く落とす。read の充填は共有後の参照数で
        // DIRECT_W を立てないため、以後の充填は安全になる。
        for e in self.jit_tlb.borrow_mut().iter_mut() {
            *e = JIT_TLB_INVALID;
        }
        child
    }

    /// 指定のページにコード印を付ける。
    ///
    /// `has_code` は PageFrame 自身の印で共有バッファ（Arc）の内側に
    /// は入らない。共有ゼロフレームや lazy フレームの複製は Arc だけを
    /// 共有するため、印を付けても同じ実体を共有する他のページには
    /// 波及しない。私物化は不要で、以後の書き込みは `make_mut` が
    /// 印を落として私物化する。
    pub fn mark_code(&mut self, addr: VirtAddr) {
        let (no, _) = addr.split();
        if let Some(e) = self.pages.get_mut(&no) {
            e.frame.has_code = true;
            // データ時代に直接書き込み可で充填された項目が残って
            // いると、JIT がコードページへ検査なしに書いてしまい
            // 再コンパイルを逃す。読み出しには影響しないので、
            // 項目は残して直接書き込みビットだけ落とす。
            let ti = tlb_index(no);
            let mut jt = self.jit_tlb.borrow_mut();
            if jt[ti].tag == no.0 {
                jt[ti].perms &= !JIT_TLB_DIRECT_W;
            }
        }
    }

    /// `addr` のあるページがコードとして使われたか、実行許可を持つか。
    /// JIT が自己書き換えコード（書き込み→実行）の検出に使う。
    #[must_use]
    pub fn may_contain_code(&self, addr: VirtAddr) -> bool {
        let (no, _) = addr.split();
        match self.pages.get(&no) {
            Some(e) => e.perms.contains(Perms::X) || e.frame.has_code,
            None => false,
        }
    }
}

/// メモリ操作の失敗。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemError {
    PageFault,
    NotAligned,
    OutOfMemory,
}

impl core::fmt::Display for MemError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PageFault => f.write_str("ページフォールト（未写像または権限違反）"),
            Self::NotAligned => f.write_str("アライメント違反"),
            Self::OutOfMemory => f.write_str("メモリ不足"),
        }
    }
}

impl core::error::Error for MemError {}

/// vCPU ごとの変換キャッシュ。直接写像の小さな表として持つ。
#[derive(Clone, Debug)]
pub struct Tlb {
    entries: Vec<Option<TlbEntry>>,
}

#[derive(Clone, Debug)]
struct TlbEntry {
    tag: PageNo,
    frame: PageFrame,
    perms: Perms,
}

impl Tlb {
    #[must_use]
    pub fn new(size: usize) -> Self {
        Self {
            entries: vec![None; size.max(1)],
        }
    }

    /// 添字を計算する。タグの比較は呼び出し側で行う。
    #[must_use]
    pub fn index(&self, no: PageNo) -> usize {
        (no.0 as usize) % self.entries.len()
    }

    /// 項目を更新する。
    pub fn insert(&mut self, no: PageNo, frame: PageFrame, perms: Perms) {
        let i = self.index(no);
        self.entries[i] = Some(TlbEntry {
            tag: no,
            frame,
            perms,
        });
    }

    /// 項目を探す。タグが一致しなければ `None`。
    #[must_use]
    pub fn lookup(&self, no: PageNo) -> Option<(&PageFrame, Perms)> {
        let i = self.index(no);
        match &self.entries[i] {
            Some(e) if e.tag == no => Some((&e.frame, e.perms)),
            _ => None,
        }
    }

    /// すべて無効化する。写像の変更、ブロックの無効化で呼ぶ。
    pub fn invalidate_all(&mut self) {
        for e in self.entries.iter_mut() {
            *e = None;
        }
    }
}

/// 予約付きロードの予約。vCPU ごとに一つ持つ。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Reservation {
    pub addr: VirtAddr,
    pub len: u32,
    pub valid: bool,
}

impl Reservation {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            addr: VirtAddr(0),
            len: 0,
            valid: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_read_write() {
        let mut aspace = AddressSpace::new();
        aspace.map(VirtAddr(0x1000), 1, Perms::RW).unwrap();
        aspace.write(VirtAddr(0x1000), &[1, 2, 3, 4]).unwrap();
        let mut buf = [0u8; 4];
        aspace
            .read(VirtAddr(0x1000), &mut buf, Access::DATA_LE)
            .unwrap();
        assert_eq!(buf, [1, 2, 3, 4]);
    }

    #[test]
    fn unmapped_is_fault() {
        let aspace = AddressSpace::new();
        let mut buf = [0u8; 1];
        assert_eq!(
            aspace.read(VirtAddr(0x0), &mut buf, Access::DATA_LE),
            Err(MemError::PageFault)
        );
    }

    #[test]
    fn is_mapped_reports_occupancy() {
        let mut aspace = AddressSpace::new();
        assert!(!aspace.is_mapped(PageNo(1)));
        aspace.map(VirtAddr(0x1000), 1, Perms::RW).unwrap();
        assert!(aspace.is_mapped(PageNo(1)));
        assert!(!aspace.is_mapped(PageNo(2)));
        aspace.unmap(VirtAddr(0x1000), 1);
        assert!(!aspace.is_mapped(PageNo(1)));
    }

    #[test]
    fn endian_values_and_align() {
        let mut aspace = AddressSpace::new();
        aspace.map(VirtAddr(0x1000), 1, Perms::RW).unwrap();
        let le = Access {
            endian: Endian::Le,
            align: Align::Natural,
            kind: AccessKind::DataRead,
        };
        aspace
            .write_value(VirtAddr(0x1000), 0x1234_5678, 4, le)
            .unwrap();
        assert_eq!(
            aspace.read_value(VirtAddr(0x1000), 4, le).unwrap(),
            0x1234_5678
        );
        let be = Access {
            endian: Endian::Be,
            ..le
        };
        aspace
            .write_value(VirtAddr(0x1000), 0x1234_5678, 4, be)
            .unwrap();
        assert_eq!(
            aspace.read_value(VirtAddr(0x1000), 4, be).unwrap(),
            0x1234_5678
        );
        // 自然整列の違反。
        assert_eq!(
            aspace.read_value(VirtAddr(0x1001), 4, le),
            Err(MemError::NotAligned)
        );
        // 非整列可なら通る。
        let un = Access {
            align: Align::Unaligned,
            ..le
        };
        assert!(aspace.read_value(VirtAddr(0x1001), 4, un).is_ok());
    }

    #[test]
    fn fork_shares_frame() {
        let mut parent = AddressSpace::new();
        parent.map(VirtAddr(0x0), 1, Perms::RW).unwrap();
        parent.write(VirtAddr(0x0), &[9]).unwrap();
        let mut child = parent.fork();
        let mut buf = [0u8; 1];
        child
            .read(VirtAddr(0x0), &mut buf, Access::DATA_LE)
            .unwrap();
        assert_eq!(buf, [9]);
        child.write(VirtAddr(0x0), &[7]).unwrap();
        child
            .read(VirtAddr(0x0), &mut buf, Access::DATA_LE)
            .unwrap();
        assert_eq!(buf, [7]);
        parent
            .read(VirtAddr(0x0), &mut buf, Access::DATA_LE)
            .unwrap();
        assert_eq!(buf, [9]);
    }

    #[test]
    fn fork_isolates_parent_writes_and_drops_tlb() {
        let mut parent = AddressSpace::new();
        parent.map(VirtAddr(0x0), 1, Perms::RW).unwrap();
        parent.write(VirtAddr(0x0), &[9]).unwrap();
        // 親の shadow TLB を充填させる（read/write 経由で項目ができる）。
        let mut buf = [0u8; 1];
        parent
            .read(VirtAddr(0x0), &mut buf, Access::DATA_LE)
            .unwrap();
        let child = parent.fork();
        // fork は親の jit_tlb を全項目無効化する。無効化しないと
        // JIT の fast path が共有フレームへ検査なしに書き込み、
        // 親の書き込みが子に見える。
        assert!(
            parent.jit_tlb.borrow().iter().all(|e| e.tag == u64::MAX),
            "parent jit_tlb must be invalidated after fork"
        );
        // 子は独立した space_id を持つ。
        assert_ne!(parent.space_id, child.space_id);
        drop(child);
    }

    #[test]
    fn fork_parent_write_not_visible_to_child() {
        let mut parent = AddressSpace::new();
        parent.map(VirtAddr(0x0), 1, Perms::RW).unwrap();
        parent.write(VirtAddr(0x0), &[9]).unwrap();
        let child = parent.fork();
        // fork 後に親が書き込んでも子には見えない（親→子方向の分離）。
        parent.write(VirtAddr(0x0), &[5]).unwrap();
        let mut buf = [0u8; 1];
        child
            .read(VirtAddr(0x0), &mut buf, Access::DATA_LE)
            .unwrap();
        assert_eq!(buf, [9], "child must still see pre-fork value");
        parent
            .read(VirtAddr(0x0), &mut buf, Access::DATA_LE)
            .unwrap();
        assert_eq!(buf, [5]);
    }

    #[test]
    fn protect_changes_perms() {
        let mut aspace = AddressSpace::new();
        aspace.map(VirtAddr(0x1000), 2, Perms::RW).unwrap();
        let fetch = Access {
            endian: Endian::Le,
            align: Align::Natural,
            kind: AccessKind::Fetch,
        };
        // X なしでは fetch が失敗する。
        let mut buf = [0u8; 1];
        assert_eq!(
            aspace.read(VirtAddr(0x1000), &mut buf, fetch),
            Err(MemError::PageFault)
        );
        // 許可を足すと通る。未写像には失敗する。
        aspace
            .protect(
                VirtAddr(0x1000),
                2,
                Perms(Perms::R.0 | Perms::W.0 | Perms::X.0),
            )
            .unwrap();
        assert!(aspace.read(VirtAddr(0x1000), &mut buf, fetch).is_ok());
        assert_eq!(
            aspace.protect(VirtAddr(0x3000), 1, Perms::R),
            Err(MemError::PageFault)
        );
        // 非整列の base は拒否する。
        assert_eq!(
            aspace.protect(VirtAddr(0x1001), 1, Perms::R),
            Err(MemError::NotAligned)
        );
    }

    #[test]
    fn protect_partial_failure_still_invalidates() {
        let mut aspace = AddressSpace::new();
        aspace.map(VirtAddr(0x1000), 2, Perms::RW).unwrap();
        aspace.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
        // 未写像領域（0x3000）を跨ぐ範囲への RWX 変更は途中失敗するが、
        // 適用済みページの許可変更は世代に反映されなければならない。
        let g0 = aspace.generation();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        assert_eq!(
            aspace.protect(VirtAddr(0x1000), 4, rwx),
            Err(MemError::PageFault)
        );
        assert!(
            aspace.generation() > g0,
            "途中失敗でも世代は進む: {} -> {}",
            g0,
            aspace.generation()
        );
        // 適用済みページには新しい許可が載っている。
        let fetch = Access {
            endian: Endian::Le,
            align: Align::Natural,
            kind: AccessKind::Fetch,
        };
        let mut buf = [0u8; 1];
        assert!(aspace.read(VirtAddr(0x1000), &mut buf, fetch).is_ok());
        // 穴の先は未適用のまま。
        assert_eq!(
            aspace.read(VirtAddr(0x4000), &mut buf, fetch),
            Err(MemError::PageFault)
        );
    }

    #[test]
    fn tlb_insert_lookup_invalidate() {
        let mut tlb = Tlb::new(8);
        let f = PageFrame::zeroed();
        tlb.insert(PageNo(3), f, Perms::R);
        assert!(tlb.lookup(PageNo(3)).is_some());
        assert!(tlb.lookup(PageNo(4)).is_none());
        tlb.invalidate_all();
        assert!(tlb.lookup(PageNo(3)).is_none());
    }

    #[test]
    fn anon_pages_share_zero_frame() {
        let mut aspace = AddressSpace::new();
        aspace.map(VirtAddr(0x1000), 3, Perms::RW).unwrap();
        // 共有ゼロフレームは静的に保持されるため参照数は 2 以上
        // （直接書き込み可の対象にならない）。
        let e0 = aspace.pages.get(&PageNo(1)).unwrap();
        assert!(e0.frame.strong_count() >= 2);
        // 片方への書き込みは COW で私物化され、他ページはゼロのまま。
        aspace.write(VirtAddr(0x1000), &[7]).unwrap();
        let mut buf = [0u8; 1];
        aspace
            .read(VirtAddr(0x2000), &mut buf, Access::DATA_LE)
            .unwrap();
        assert_eq!(buf, [0]);
        aspace
            .read(VirtAddr(0x1000), &mut buf, Access::DATA_LE)
            .unwrap();
        assert_eq!(buf, [7]);
    }

    #[test]
    fn mark_code_on_shared_zero_does_not_leak() {
        let mut aspace = AddressSpace::new();
        aspace.map(VirtAddr(0x1000), 2, Perms::RW).unwrap();
        aspace.mark_code(VirtAddr(0x1000));
        // 印は PageFrame 自身のもので、共有実体を介して他ページに
        // 波及しない。
        assert!(aspace.may_contain_code(VirtAddr(0x1000)));
        assert!(!aspace.may_contain_code(VirtAddr(0x2000)));
    }

    fn temp_file(bytes: &[u8]) -> (std::path::PathBuf, Arc<std::fs::File>) {
        let path = std::env::temp_dir().join(format!(
            "polyisa-mem-test-{}-{}",
            std::process::id(),
            bytes.len()
        ));
        std::fs::write(&path, bytes).unwrap();
        let f = Arc::new(std::fs::File::open(&path).unwrap());
        (path, f)
    }

    #[test]
    fn map_file_fills_pages_lazily() {
        let mut img = vec![0u8; PAGE_SIZE as usize];
        img.extend_from_slice(b"page1-content");
        img.extend_from_slice(&[0u8; PAGE_SIZE as usize]);
        img.extend_from_slice(b"page3-tail");
        let (path, file) = temp_file(&img);
        let mut aspace = AddressSpace::new();
        // len は 2 ページ目まで。3 ページ目は長さ外で共有ゼロページ。
        aspace
            .map_file(
                VirtAddr(0x8000),
                3,
                Perms::RW,
                file,
                0,
                (PAGE_SIZE * 2) + 10,
                false,
            )
            .unwrap();
        // 未アクセスでは実体化しない。
        assert!(!aspace.page_needs_writeback(PageNo(8)));
        let mut buf = [0u8; 16];
        aspace
            .read(VirtAddr(0x9000), &mut buf, Access::DATA_LE)
            .unwrap();
        assert_eq!(&buf[..13], b"page1-content");
        // 3 ページ目は len 外でゼロ。
        let mut z = [1u8; 8];
        aspace
            .read(VirtAddr(0xa000), &mut z, Access::DATA_LE)
            .unwrap();
        assert_eq!(z, [0u8; 8]);
        // 書き込みは私物化しても裏付けの内容を引き継ぐ。
        aspace.write(VirtAddr(0x9000), b"XX").unwrap();
        aspace
            .read(VirtAddr(0x9000), &mut buf, Access::DATA_LE)
            .unwrap();
        assert_eq!(&buf[..13], b"XXge1-content");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn map_file_fork_shares_fill_not_writes() {
        let (path, file) = temp_file(b"shared-file-page");
        let mut parent = AddressSpace::new();
        parent
            .map_file(VirtAddr(0x5000), 1, Perms::RW, file, 0, 16, false)
            .unwrap();
        let child = parent.fork();
        // 子が先に読むと fill は共有 Arc の内側で行われ、親からも
        // 同じ内容が見える。
        let mut buf = [0u8; 16];
        child
            .read(VirtAddr(0x5000), &mut buf, Access::DATA_LE)
            .unwrap();
        assert_eq!(&buf, b"shared-file-page");
        parent
            .read(VirtAddr(0x5000), &mut buf, Access::DATA_LE)
            .unwrap();
        assert_eq!(&buf, b"shared-file-page");
        // 親の書き込みは私物化され子には見えない。
        parent.write(VirtAddr(0x5000), b"ZZ").unwrap();
        child
            .read(VirtAddr(0x5000), &mut buf, Access::DATA_LE)
            .unwrap();
        assert_eq!(&buf, b"shared-file-page");
        parent
            .read(VirtAddr(0x5000), &mut buf, Access::DATA_LE)
            .unwrap();
        assert_eq!(&buf[..2], b"ZZ");
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(unix)]
    #[test]
    fn map_file_fill_error_is_pagefault() {
        // ディレクトリを開くと read_at が失敗する（EISDIR）。
        let dir = std::env::temp_dir();
        let file = Arc::new(std::fs::File::open(&dir).unwrap());
        let mut aspace = AddressSpace::new();
        aspace
            .map_file(VirtAddr(0x4000), 1, Perms::RW, file, 0, 16, false)
            .unwrap();
        let mut buf = [0u8; 4];
        assert_eq!(
            aspace.read(VirtAddr(0x4000), &mut buf, Access::DATA_LE),
            Err(MemError::PageFault)
        );
        assert_eq!(
            aspace.write(VirtAddr(0x4000), &[1]),
            Err(MemError::PageFault)
        );
    }

    #[test]
    fn shared_file_writeback_predicate() {
        let (path, file) = temp_file(b"abcdefgh");
        let mut aspace = AddressSpace::new();
        aspace
            .map_file(VirtAddr(0x3000), 1, Perms::RW, file, 0, 8, true)
            .unwrap();
        // 未アクセスは書き戻し対象ではない（内容はファイルと同一）。
        assert!(!aspace.page_needs_writeback(PageNo(3)));
        let mut buf = [0u8; 1];
        aspace
            .read(VirtAddr(0x3000), &mut buf, Access::DATA_LE)
            .unwrap();
        assert!(aspace.page_needs_writeback(PageNo(3)));
        let _ = std::fs::remove_file(&path);
    }
}
