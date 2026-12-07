// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! shard 出力の集計とネイティブ基準との比較（`selftest:summarize`）。
//!
//! `<shard-outdir>` 内の `.rc` / `.log` を走査して有効な出力を連結し、
//! ネイティブ基準ログとの対称性を報告する。

use std::path::PathBuf;

use super::compare::compare_simple_text;
use super::read_text;

const SUMMARIZE_USAGE: &str = "使い方: devtool selftest:summarize <shard-outdir> [native-log]

shard 出力ディレクトリの .rc/.log を集計し、ネイティブ基準との対称性を
報告する。native-log の既定は .local/selftest/native-baseline-full.txt";

/// `devtool selftest:summarize` の入口。
pub(crate) fn cmd_summarize(args: &[String]) -> i32 {
    let Some(outdir) = args.first() else {
        eprintln!("{SUMMARIZE_USAGE}");
        return 2;
    };
    let native = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| ".local/selftest/native-baseline-full.txt".to_string());
    let out = PathBuf::from(outdir);
    let rd = match std::fs::read_dir(&out) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("summarize: {e}: {}", out.display());
            return 2;
        }
    };
    let mut rcs: Vec<String> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|n| n.ends_with(".rc"))
        .collect();
    rcs.sort();

    let mut merged = String::new();
    let mut errbin = 0u32;
    for rcname in rcs {
        let name = rcname.strip_suffix(".rc").unwrap_or(&rcname);
        let rcpath = out.join(&rcname);
        let logpath = out.join(format!("{name}.log"));
        let rctext = std::fs::read_to_string(&rcpath).unwrap_or_default();
        let lograw = std::fs::read(&logpath).unwrap_or_default();
        let logtext = String::from_utf8_lossy(&lograw);
        if !rctext.starts_with("rc=0") && !logtext.contains("test result") {
            errbin += 1;
            println!("[err] {name} ({})", rctext.trim());
            continue;
        }
        // NUL を落として連結する。
        merged.push_str(&logtext.replace('\0', ""));
        merged.push('\n');
    }

    let base_text = match read_text(&native) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("summarize: {e}");
            return 2;
        }
    };
    let rc = compare_simple_text(&base_text, &[merged]);
    println!("binaries with error/no output: {errbin}");
    rc
}
