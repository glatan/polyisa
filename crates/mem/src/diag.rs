// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! メモリアクセス・TLB・フレーム確保の診断カウンタと読み書きログである。

use std::sync::atomic::{AtomicU64, Ordering};

use crate::VirtAddr;

/// read/write の呼び出し回数（POLYISA_STATS のメモリ経路計測）。
/// 計測のためだけの診断で、Relaxed の 1 加算だけがコスト。
pub(crate) static MEM_READS: AtomicU64 = AtomicU64::new(0);
pub(crate) static MEM_WRITES: AtomicU64 = AtomicU64::new(0);
pub(crate) static TLB_HITS: AtomicU64 = AtomicU64::new(0);
pub(crate) static TLB_MISSES: AtomicU64 = AtomicU64::new(0);
/// lazy fill の実績（ページ数と読み出しバイト数）。
pub(crate) static LAZY_FILL_PAGES: AtomicU64 = AtomicU64::new(0);
pub(crate) static LAZY_FILL_BYTES: AtomicU64 = AtomicU64::new(0);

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
pub(crate) static PAGE_ENTRIES: AtomicU64 = AtomicU64::new(0);
/// 生存する Mem インスタンスの総数（プロセス退出時の解放漏れ検出用）。
pub(crate) static MEM_INSTANCES: AtomicU64 = AtomicU64::new(0);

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
pub(crate) fn frame_alloc(bytes: u64) {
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
pub(crate) fn frame_free(bytes: u64) {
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
pub(crate) static MEM_READ_NS: AtomicU64 = AtomicU64::new(0);
pub(crate) static MEM_WRITE_NS: AtomicU64 = AtomicU64::new(0);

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
pub(crate) fn mem_prof() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_JIT_PROF").is_some())
}

/// 区間計測の時刻源。`Instant::now` は vDSO 経由で 1 回 20ns 以上
/// かかり、アクセスごとに 2 回挟むと計測自体が mem 時間を倍程度に
/// 歪める点に注意（MEM_*_NS は実コストに計測 overhead を含む上限値
/// として読む）。rdtsc は x86-64 専用で mem は host アーキテクチャ
/// 非依存の規則（devtool の cfg 検査）なので使えない。
#[inline]
pub(crate) fn prof_now() -> std::time::Instant {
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

/// 読み出し・書き込みの累計回数を返す（診断用）。
#[must_use]
pub fn access_counts() -> (u64, u64) {
    (
        MEM_READS.load(Ordering::Relaxed),
        MEM_WRITES.load(Ordering::Relaxed),
    )
}

pub(crate) fn tlb_disabled() -> bool {
    use std::sync::OnceLock;
    static V: OnceLock<bool> = OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_MEM_NOTLB").is_some())
}

/// 診断: POLYISA_MEM_PARANOID で全書き込みに世代進行を強制する。
pub(crate) fn paranoid_write_bump() -> bool {
    use std::sync::OnceLock;
    static V: OnceLock<bool> = OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_MEM_PARANOID").is_some())
}

/// 診断: POLYISA_MEM_NOJITTLB で JIT 用 shadow TLB の充填をすべて止め、
/// 生成コードの fastmem を無効化する（切り分け用）。
pub(crate) fn jit_tlb_disabled() -> bool {
    use std::sync::OnceLock;
    static V: OnceLock<bool> = OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_MEM_NOJITTLB").is_some())
}

/// 診断: POLYISA_MEM_WLOG=<path> で全ての write 本体を
/// `seq addr len hash` の行で書き出す。interp と jit で同じ系列を
/// 出力させて diff し、最初に食い違う write（誤実行の起点）を特定する。
/// fast path を無効化しないと jit は write_body を迂回するため、比較時は
/// POLYISA_JIT_NOFASTMEM と併用する。hash は buf の FNV-1a。
pub(crate) fn wlog(addr: VirtAddr, buf: &[u8]) {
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
pub(crate) fn rlog(addr: VirtAddr, buf: &[u8]) {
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
pub(crate) fn tlb_check() -> bool {
    use std::sync::OnceLock;
    static V: OnceLock<bool> = OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_MEM_TLBCHK").is_some())
}
