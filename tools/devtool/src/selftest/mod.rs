// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! エミュレーション内セルフテスト基盤（実行・分割・集計・比較）。
//!
//! 以下のサブコマンドを提供する:
//! - `compare`（`selftest:compare`）: ネイティブ基準結果とエミュレーション実行結果の比較
//! - `run`（`selftest:run`）: リリース版 `polyisa-cli` 配下でのコマンド実行とログ保存
//! - `shard`（`selftest:shard`）: テストバイナリの列挙と並列分割実行
//! - `summarize`（`selftest:summarize`）: shard 出力ディレクトリの集計と対称性報告

mod compare;
mod run;
mod shard;
mod summarize;

use std::path::Path;

pub(crate) use compare::{cmd_compare, compare_sets, load_shard_dir, strip_hash_suffix};
pub(crate) use run::cmd_run;
pub(crate) use shard::{
    ShardEnv, cmd_shard, enumerate_with_env, parse_artifact_line, run_parallel_shard,
};
pub(crate) use summarize::cmd_summarize;

/// パス文字列の末尾要素（ファイル名）を返す。
pub(crate) fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// UTF-8 として厳密でないバイト列も許容してファイルを読み込む。
pub(super) fn read_text(path: &str) -> Result<String, String> {
    let raw = std::fs::read(path).map_err(|e| format!("{e}: {path}"))?;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

/// stdout と stderr に同じログファイルを渡すため、新規作成して複製する。
pub(crate) fn open_log_pair(path: &Path) -> Result<(std::fs::File, std::fs::File), String> {
    let out = std::fs::File::create(path)
        .map_err(|e| format!("{} を作成できない: {e}", path.display()))?;
    let err = out
        .try_clone()
        .map_err(|e| format!("{} の複製に失敗: {e}", path.display()))?;
    Ok((out, err))
}

/// x86-64 ホスト向け Rust ツールチェインのルートディレクトリを返す。
pub(crate) fn toolchain_dir() -> String {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    std::env::var("RUSTUP_TOOLCHAIN_DIR")
        .unwrap_or_else(|_| format!("{home}/.rustup/toolchains/stable-x86_64-unknown-linux-gnu"))
}

/// 簡易の ISO 8601 タイムスタンプを返す。
///
/// `date -Is` を試行し、失敗時は UNIX 時刻から UTC で組み立てる。
pub(crate) fn now_iso() -> String {
    if let Ok(out) = std::process::Command::new("date").arg("-Is").output()
        && out.status.success()
        && let Ok(t) = String::from_utf8(out.stdout)
    {
        let t = t.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86400;
    let tod = secs % 86400;
    let (h, m, sec) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    // グレゴリオ暦の日付を epoch 日から求める（1970-01-01 = 0）。
    let mut y = 1970i64;
    let mut rest = days as i64;
    loop {
        let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let len = if leap { 366 } else { 365 };
        if rest < len {
            break;
        }
        rest -= len;
        y += 1;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let mdays = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut mo = 0usize;
    for (i, &ml) in mdays.iter().enumerate() {
        if rest < ml {
            mo = i + 1;
            break;
        }
        rest -= ml;
    }
    let d = rest + 1;
    // ローカルオフセットは扱わず UTC とする（比較・経過時間の用途に十分）。
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{sec:02}+00:00")
}
