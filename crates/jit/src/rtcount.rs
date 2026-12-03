// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! rt helper の呼出し計装。sysv64 ABI を持たない非 x86-64 ホストでも
//! 参照できるよう rt モジュールから分離してある(wasm 自己ホストで
//! 統計出力が必要)。

/// rt 関数の呼び出し頻度（計装。POLYISA_RT_COUNT で有効化）。
/// 頻度測定専用で、時間計測ではないので mutex のコストは問題にしない。
static RT_COUNTS: std::sync::Mutex<Option<std::collections::HashMap<&'static str, u64>>> =
    std::sync::Mutex::new(None);

/// POLYISA_RT_COUNT の有効化判定。rt helper は実行中に数百万回
/// 呼ばれるため、環境変数の走査を毎回行わず一度だけ確かめる。
pub(crate) fn rt_count_enabled() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_RT_COUNT").is_some())
}

/// rt_store の幅別分布(W128 フォールバック仮説の検証用)。
/// index: 0=W8 1=W16 2=W32 3=W64 4=W128 5=other。
static RT_STORE_W: [core::sync::atomic::AtomicU64; 6] = [
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
];

pub(crate) fn rt_store_w_count(w: u64) {
    if !rt_count_enabled() {
        return;
    }
    let i = match w {
        8 => 0,
        16 => 1,
        32 => 2,
        64 => 3,
        128 => 4,
        _ => 5,
    };
    RT_STORE_W[i].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

/// 幅別カウンタのスナップショットを返す（診断出力用）。
#[must_use]
pub fn rt_store_widths() -> [u64; 6] {
    [
        RT_STORE_W[0].load(core::sync::atomic::Ordering::Relaxed),
        RT_STORE_W[1].load(core::sync::atomic::Ordering::Relaxed),
        RT_STORE_W[2].load(core::sync::atomic::Ordering::Relaxed),
        RT_STORE_W[3].load(core::sync::atomic::Ordering::Relaxed),
        RT_STORE_W[4].load(core::sync::atomic::Ordering::Relaxed),
        RT_STORE_W[5].load(core::sync::atomic::Ordering::Relaxed),
    ]
}

pub(crate) fn rt_count(name: &'static str) {
    if !rt_count_enabled() {
        return;
    }
    let mut g = RT_COUNTS.lock().unwrap_or_else(|e| e.into_inner());
    *g.get_or_insert_with(std::collections::HashMap::new)
        .entry(name)
        .or_insert(0) += 1;
}

/// 計装の読み出し。実行終了時に表示する。
pub fn rt_counts_dump() -> Vec<(String, u64)> {
    let g = RT_COUNTS.lock().unwrap_or_else(|e| e.into_inner());
    let mut v: Vec<(String, u64)> = g
        .as_ref()
        .map(|m| m.iter().map(|(k, v)| ((*k).to_string(), *v)).collect())
        .unwrap_or_default();
    v.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    v
}
