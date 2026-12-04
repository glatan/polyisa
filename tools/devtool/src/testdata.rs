// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! `tools/testdata/manifest.txt` に従う外部テストデータの取得と版確認。

use std::path::Path;

/// テストデータの取得。`tools/testdata/manifest.txt` の定義に従い、
/// 取得先がなければ `git clone` して版を合わせ、あれば版の一致を確かめる。
pub(crate) fn cmd_testdata_fetch(root: &Path) -> i32 {
    let manifest = root.join("tools/testdata/manifest.txt");
    let body = match std::fs::read_to_string(&manifest) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("testdata:fetch: manifest.txt を読み込めない: {e}");
            return 1;
        }
    };
    let mut failed = false;
    for (lineno, line) in body.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (id, url, rev, dest) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(a), Some(b), Some(c), Some(d)) if parts.next().is_none() => (a, b, c, d),
            _ => {
                eprintln!(
                    "testdata:fetch: {} 行目: 形式が不正（ID・URL・版・配置先の 4 項目が必要）",
                    lineno + 1
                );
                failed = true;
                continue;
            }
        };
        if id.is_empty() || url.is_empty() || rev.is_empty() || dest.is_empty() {
            eprintln!("testdata:fetch: {} 行目: 空の項目がある", lineno + 1);
            failed = true;
            continue;
        }
        if dest.split('/').any(|c| c == "..") {
            eprintln!(
                "testdata:fetch: {} 行目: 配置先に `..` は使えない",
                lineno + 1
            );
            failed = true;
            continue;
        }
        let dir = root.join(dest);
        if !dir.join(".git").exists() {
            println!("testdata:fetch: {id} を取得中（{url} {rev}）");
            if let Err(e) = fetch_clone(url, rev, &dir) {
                eprintln!("testdata:fetch: {id}: {e}");
                // 中途半端な複製を残さない。次回は最初からやり直す。
                let _ = std::fs::remove_dir_all(&dir);
                failed = true;
            }
            continue;
        }
        match git_head(&dir) {
            Ok(h) if h.starts_with(rev) || rev.starts_with(&h) => {
                println!("testdata:fetch: {id} の版は一致している（{h}）");
            }
            Ok(h) => {
                eprintln!(
                    "testdata:fetch: {id}: 版が一致しない（定義: {rev}、現在: {h}）。手動で合わせること"
                );
                failed = true;
            }
            Err(e) => {
                eprintln!("testdata:fetch: {id}: 版の確認に失敗: {e}");
                failed = true;
            }
        }
    }
    i32::from(failed)
}

/// 空の場所に複製し、指定の版に合わせる。
fn fetch_clone(url: &str, rev: &str, dir: &Path) -> Result<(), String> {
    let dir_s = dir.to_string_lossy().to_string();
    let run_in = |dir_arg: &str, args: &[&str]| -> Result<String, String> {
        let out = std::process::Command::new("git")
            .args(["-C", dir_arg])
            .args(args)
            .output()
            .map_err(|e| format!("git の起動に失敗: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git -C {dir_arg} {} が失敗: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("ディレクトリ {} の作成に失敗: {e}", parent.display()))?;
    }
    let run = |args: &[&str]| -> Result<String, String> {
        let out = std::process::Command::new("git")
            .args(args)
            .output()
            .map_err(|e| format!("git の起動に失敗: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git {} が失敗: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    run(&["clone", url, &dir_s])?;
    run_in(&dir_s, &["checkout", rev]).map(|_| ())
}

/// 配置先の HEAD を読む。
fn git_head(dir: &Path) -> Result<String, String> {
    let out = std::process::Command::new("git")
        .args(["-C"])
        .arg(dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| format!("git の起動に失敗: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "rev-parse が失敗: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}
