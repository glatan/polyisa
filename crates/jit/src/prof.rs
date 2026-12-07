// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! JIT 実行・翻訳・連結のプロファイル計測カウンタとタイミング関数である。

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

/// `on` のときだけ区間を rdtsc で計り `ctr` に足す。無効時は
/// `f` をそのまま呼ぶ（コストは分岐 1 つ）。
#[inline]
pub(crate) fn prof_tick<R>(
    on: bool,
    ctr: &std::sync::atomic::AtomicU64,
    f: impl FnOnce() -> R,
) -> R {
    if !on {
        return f();
    }
    let t0 = host_tsc();
    let r = f();
    let t1 = host_tsc();
    ctr.fetch_add(t1 - t0, core::sync::atomic::Ordering::Relaxed);
    r
}

/// POLYISA_CHAIN_MEASURE の OnceLock キャッシュ。
pub(crate) fn chain_measure_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_CHAIN_MEASURE").is_some())
}
