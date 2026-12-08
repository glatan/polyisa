// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! `tools/testdata/manifest.txt` に従う外部テストデータの取得と版確認。

use std::path::Path;

/// テストデータの取得。`tools/testdata/manifest.txt` の定義に従い、
/// 取得先がなければ取得して版を合わせ、あれば版の一致を確かめる。
///
/// 行の形式は `ID URL 版 配置先`（git 複製）か、
/// `ID URL 版 配置先 moo-gz <subdir>`。後者はリポジトリの `<subdir>` だけを
/// 部分複製し、中の `*.gz` を gzip 解凍して配置先へ平置きする
/// （SingleStepTests の `.MOO.gz` 用）。gzip 解凍は外部クレートを
/// 増やさないためシステムの `gzip` コマンドに委ねる。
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
        let parts: Vec<&str> = line.split_whitespace().collect();
        let bad = parts.len() != 4 && parts.len() != 6
            || parts.iter().take(4).any(|p| p.is_empty())
            || parts.len() == 6 && parts[4] != "moo-gz";
        if bad {
            eprintln!(
                "testdata:fetch: {} 行目: 形式が不正（ID・URL・版・配置先の 4 項目、または moo-gz つきの 6 項目が必要）",
                lineno + 1
            );
            failed = true;
            continue;
        }
        let (id, url, rev, dest) = (parts[0], parts[1], parts[2], parts[3]);
        let subdir = (parts.len() == 6).then(|| parts[5]);
        if dest.split('/').any(|c| c == "..") {
            eprintln!(
                "testdata:fetch: {} 行目: 配置先に `..` は使えない",
                lineno + 1
            );
            failed = true;
            continue;
        }
        if let Some(sd) = subdir
            && (sd.split('/').any(|c| c == ".." || c.is_empty()) || sd.starts_with('/'))
        {
            eprintln!(
                "testdata:fetch: {} 行目: 複製内の探索先が不正（`..`・空要素・絶対パスは使えない）",
                lineno + 1
            );
            failed = true;
            continue;
        }
        let dir = root.join(dest);
        let ok = match subdir {
            None => fetch_git(id, url, rev, &dir),
            Some(sd) => fetch_moo_gz(id, url, rev, &dir, sd),
        };
        failed |= !ok;
    }
    i32::from(failed)
}

/// git 複製の項目。配置先がなければ複製して版を合わせ、あれば版を確かめる。
fn fetch_git(id: &str, url: &str, rev: &str, dir: &Path) -> bool {
    if !dir.join(".git").exists() {
        println!("testdata:fetch: {id} を取得中（{url} {rev}）");
        if let Err(e) = fetch_clone(url, rev, dir) {
            eprintln!("testdata:fetch: {id}: {e}");
            // 中途半端な複製を残さない。次回は最初からやり直す。
            let _ = std::fs::remove_dir_all(dir);
            return false;
        }
        return true;
    }
    match git_head(dir) {
        Ok(h) if h.starts_with(rev) || rev.starts_with(&h) => {
            println!("testdata:fetch: {id} の版は一致している（{h}）");
            true
        }
        Ok(h) => {
            eprintln!(
                "testdata:fetch: {id}: 版が一致しない（定義: {rev}、現在: {h}）。手動で合わせること"
            );
            false
        }
        Err(e) => {
            eprintln!("testdata:fetch: {id}: 版の確認に失敗: {e}");
            false
        }
    }
}

/// moo-gz 項目の版印ファイル名。配置先は git 複製ではないので、
/// 版の確認は取得時に書いたこの印で行う。
const STAMP: &str = ".fetch-rev";

/// `*.gz` 平置き項目。版印が合えば何もしない。なければリポジトリの
/// `subdir` だけを部分複製（blob 無し＋sparse-checkout）し、中の `*.gz` を
/// 解凍して配置先へ平置きする。複製は解凍後に消す。
fn fetch_moo_gz(id: &str, url: &str, rev: &str, dir: &Path, subdir: &str) -> bool {
    let stamp = dir.join(STAMP);
    if dir.is_dir()
        && let Ok(cur) = std::fs::read_to_string(&stamp)
    {
        let cur = cur.trim();
        if cur.starts_with(rev) || rev.starts_with(cur) {
            println!("testdata:fetch: {id} の版は一致している（{cur}）");
            return true;
        }
        eprintln!(
            "testdata:fetch: {id}: 版が一致しない（定義: {rev}、現在: {cur}）。配置先を消してやり直すこと"
        );
        return false;
    }
    if dir.exists() && !stamp.exists() {
        eprintln!(
            "testdata:fetch: {id}: {} はあるが版印 {STAMP} がない。手配置のデータなので、正しさを確かめてから消してやり直すこと",
            dir.display()
        );
        return false;
    }
    println!("testdata:fetch: {id} を取得中（{url} {rev} の {subdir}）");
    match fetch_moo_gz_inner(url, rev, dir, subdir) {
        Err(e) => {
            eprintln!("testdata:fetch: {id}: {e}");
            let _ = std::fs::remove_dir_all(dir);
            false
        }
        Ok(()) => true,
    }
}

fn fetch_moo_gz_inner(url: &str, rev: &str, dir: &Path, subdir: &str) -> Result<(), String> {
    let parent = dir
        .parent()
        .ok_or_else(|| format!("配置先 {} に親がない", dir.display()))?;
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("{} の作成に失敗: {e}", parent.display()))?;
    // 部分複製の一時置き場。終われば消す。
    let tmp = parent.join(format!(
        ".tmp-fetch-{}",
        dir.file_name().unwrap_or_default().to_string_lossy()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    let result = fetch_moo_gz_at(url, rev, dir, subdir, &tmp);
    let _ = std::fs::remove_dir_all(&tmp);
    result
}

fn fetch_moo_gz_at(
    url: &str,
    rev: &str,
    dir: &Path,
    subdir: &str,
    tmp: &Path,
) -> Result<(), String> {
    git(&["clone", "--filter=blob:none", "--no-checkout", url])
        .arg(tmp)
        .run()?;
    let t = tmp.to_string_lossy().to_string();
    git_in(&t, &["sparse-checkout", "init", "--cone"]).run()?;
    git_in(&t, &["sparse-checkout", "set", subdir]).run()?;
    git_in(&t, &["checkout", rev]).run()?;
    let head = git_in(&t, &["rev-parse", "HEAD"]).output()?;
    let src = tmp.join(subdir);
    let mut names: Vec<String> = std::fs::read_dir(&src)
        .map_err(|e| format!("{} を読めない: {e}", src.display()))?
        .filter_map(|e| {
            let n = e.ok()?.file_name().into_string().ok()?;
            n.strip_suffix(".gz").map(str::to_owned)
        })
        .collect();
    if names.is_empty() {
        return Err(format!("{subdir} に *.gz がない"));
    }
    names.sort();
    std::fs::create_dir_all(dir).map_err(|e| format!("{} の作成に失敗: {e}", dir.display()))?;
    for n in &names {
        let gz = src.join(format!("{n}.gz"));
        let out = dir.join(n);
        gunzip(&gz, &out)?;
    }
    println!("testdata:fetch: {} 件を解凍した", names.len());
    std::fs::write(dir.join(STAMP), format!("{head}\n"))
        .map_err(|e| format!("版印の書き込みに失敗: {e}"))?;
    Ok(())
}

/// `gzip -dc` で 1 ファイルを解凍する。外部クレートを増やさないため
/// システムの gzip に委ねる（git と同じく開発環境の前提コマンド）。
fn gunzip(gz: &Path, out: &Path) -> Result<(), String> {
    let f =
        std::fs::File::create(out).map_err(|e| format!("{} の作成に失敗: {e}", out.display()))?;
    let status = std::process::Command::new("gzip")
        .arg("-dc")
        .arg(gz)
        .stdout(f)
        .status()
        .map_err(|e| format!("gzip の起動に失敗: {e}"))?;
    if !status.success() {
        let _ = std::fs::remove_file(out);
        return Err(format!("gzip -dc {} が失敗", gz.display()));
    }
    Ok(())
}

/// git コマンドの組み立て。
fn git(args: &[&str]) -> GitCmd {
    let mut cmd = std::process::Command::new("git");
    cmd.args(args);
    GitCmd(cmd)
}

/// 複製内で動かす git コマンドの組み立て。
fn git_in(dir: &str, args: &[&str]) -> GitCmd {
    let mut cmd = std::process::Command::new("git");
    cmd.args(["-C", dir]).args(args);
    GitCmd(cmd)
}

struct GitCmd(std::process::Command);

impl GitCmd {
    fn arg(&mut self, a: &std::path::Path) -> &mut Self {
        self.0.arg(a);
        self
    }
    fn run(&mut self) -> Result<(), String> {
        self.output().map(|_| ())
    }
    fn output(&mut self) -> Result<String, String> {
        let out = self
            .0
            .output()
            .map_err(|e| format!("git の起動に失敗: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git {:?} が失敗: {}",
                self.0.get_args().collect::<Vec<_>>(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }
}

/// 空の場所に複製し、指定の版に合わせる。
fn fetch_clone(url: &str, rev: &str, dir: &Path) -> Result<(), String> {
    let dir_s = dir.to_string_lossy().to_string();
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("ディレクトリ {} の作成に失敗: {e}", parent.display()))?;
    }
    git(&["clone", url]).arg(dir).run()?;
    git_in(&dir_s, &["checkout", rev]).run()
}

/// 配置先の HEAD を読む。
fn git_head(dir: &Path) -> Result<String, String> {
    git_in(&dir.to_string_lossy(), &["rev-parse", "HEAD"]).output()
}
