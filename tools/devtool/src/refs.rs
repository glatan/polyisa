// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 参照資料台帳（`docs/references.md`）、出典注記（`Ref:`）、規則 9、著作権・SPDX 表示の検査。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// 台帳の表が読め、ID が `^(SPEC|SRC|TEST|BIN|MEAS|TOOL)-` に従うことを確かめる。
/// 利用条件の妥当性は所有者が確認し、ここでは書式だけを見る。
pub(crate) fn check_refs_register(root: &Path) -> Result<usize, String> {
    let path = root.join("docs/references.md");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let shape_errors = check_table_shape(&text);
    if !shape_errors.is_empty() {
        return Err(shape_errors.join("\n  "));
    }
    let table = parse_register(&text);
    if table.is_empty() {
        return Err("台帳に登録された ID が見つからない".to_string());
    }
    Ok(table.len())
}

/// 台帳の表の行が 8 列であることを確かめる。セル内の `\|` は列と数えない。
fn check_table_shape(text: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if !t.starts_with("| ") || !t.ends_with('|') {
            continue;
        }
        let unescaped = t.replace("\\|", "\u{1}");
        let cells: Vec<&str> = unescaped.split('|').collect();
        let first = cells.get(1).map(|c| c.trim()).unwrap_or("");
        if !(first == "ID" || is_register_id(first)) {
            continue;
        }
        // `| a | ... | h |` は 8 セルで 10 要素になる。
        if cells.len() != 10 {
            violations.push(format!(
                "references.md:{}: {} 列（8 列であること）",
                i + 1,
                cells.len() - 2
            ));
        }
    }
    violations
}

/// `refs:check` の本体。`docs/references.md` の「機械的な検査」1〜5 を行う。
pub(crate) fn check_refs_full(root: &Path) -> Result<(), String> {
    let text =
        std::fs::read_to_string(root.join("docs/references.md")).map_err(|e| e.to_string())?;
    let table = parse_register(&text);
    if table.is_empty() {
        return Err("台帳に登録された ID が見つからない".to_string());
    }
    let mut violations = Vec::new();

    // 1・2：固定書式の注記の走査。`// Ref: ID`（Rust）、`reference ID;` と `ref ID`（ISADL）。
    for hit in scan_notations(root) {
        match table.get(&hit.id) {
            None => violations.push(format!(
                "{}:{}: 台帳にない ID {}",
                hit.file, hit.line, hit.id
            )),
            Some(entry) => {
                if !entry.uses.iter().any(|u| u == &hit.need) {
                    violations.push(format!(
                        "{}:{}: {} に用途 {:?} の許可がない",
                        hit.file, hit.line, hit.id, hit.need
                    ));
                }
            }
        }
    }

    // 取得定義の突き合わせ。用途 `T` が必須。
    let manifest = root.join("tools/testdata/manifest.txt");
    if manifest.exists() {
        let text = std::fs::read_to_string(&manifest).map_err(|e| e.to_string())?;
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let id = line.split_whitespace().next().unwrap_or("");
            match table.get(id) {
                None => violations.push(format!("manifest.txt:{}: 台帳にない ID {id}", i + 1)),
                Some(entry) => {
                    if !entry.uses.iter().any(|u| u == "T") {
                        violations.push(format!(
                            "manifest.txt:{}: {id} に用途 'T' の許可がない",
                            i + 1
                        ));
                    }
                }
            }
        }
    }

    // 3：`.testdata/` の除外。`.gitignore` と `git ls-files` の両方を見る。
    if let Err(e) = check_testdata_untracked(root) {
        violations.push(e);
    }

    // 4（規則 9）：ISA・ABI の事実を書く場所に二次実装の名前は書けない。
    violations.extend(scan_forbidden_impls(root));

    // 5：著作権表示と SPDX 識別子の走査。台帳は対象外。
    violations.extend(scan_notices(root));

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations.join("\n  "))
    }
}

/// 台帳の項目。specreqs の検査でも版と用途を参照する。
pub(crate) struct RegisterEntry {
    pub(crate) issuer: String,
    pub(crate) rev: String,
    pub(crate) uses: Vec<String>,
}

/// 台帳ファイルを読む。
pub(crate) fn load_register(root: &Path) -> Result<BTreeMap<String, RegisterEntry>, String> {
    let text =
        std::fs::read_to_string(root.join("docs/references.md")).map_err(|e| e.to_string())?;
    Ok(parse_register(&text))
}

/// 台帳の表を読む。`版` と `用途` の列だけを使う。
pub(crate) fn parse_register(text: &str) -> BTreeMap<String, RegisterEntry> {
    let mut table = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if !line.starts_with("| ") {
            continue;
        }
        let cols: Vec<String> = line
            .replace("\\|", "\u{1}")
            .split('|')
            .map(|c| c.trim().to_string())
            .collect();
        let cols: Vec<&str> = cols.iter().map(String::as_str).collect();
        // `| ID | 名称 | 発行者 | 版 | 対象 | 利用条件 | 用途 | 備考 |` の 8 列。
        if cols.len() < 9 {
            continue;
        }
        let (id, issuer, rev, uses) = (cols[1], cols[3], cols[4], cols[7]);
        if !is_register_id(id) {
            continue;
        }
        let uses = uses
            .split(',')
            .map(str::trim)
            .filter(|u| !u.is_empty() && *u != "—")
            .map(str::to_string)
            .collect();
        table.insert(
            id.to_string(),
            RegisterEntry {
                issuer: issuer.to_string(),
                rev: rev.to_string(),
                uses,
            },
        );
    }
    table
}

/// 規則 9 の走査。ISA・ABI の事実を書く場所（`guests/*/spec`、
/// `guests/*/src`、`crates/*/src` の `.rs`。`crates/testkit` は
/// ツール要件表のため対象外）に二次実装の名前（大文字小文字不問）が
/// 現れたら違反とする。オラクルとテスト入力は `tests/` 側にあり対象外。
fn scan_forbidden_impls(root: &Path) -> Vec<String> {
    const BAD: &[&str] = &["qemu", "binutils", "llvm", "capstone", "unicorn", "bochs"];
    let mut out = Vec::new();
    let mut files = Vec::new();
    if let Ok(guests) = std::fs::read_dir(root.join("guests")) {
        for g in guests.flatten() {
            for sub in ["spec", "src"] {
                collect_files(&g.path().join(sub), &mut files);
            }
        }
    }
    if let Ok(crates) = std::fs::read_dir(root.join("crates")) {
        for c in crates.flatten() {
            if c.file_name() == "testkit" {
                continue;
            }
            collect_files(&c.path().join("src"), &mut files);
        }
    }
    files.sort();
    for f in files {
        if f.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        let rel = f.strip_prefix(root).unwrap_or(&f).display().to_string();
        for (i, line) in text.lines().enumerate() {
            let low = line.to_lowercase();
            for bad in BAD {
                if low.contains(bad) {
                    out.push(format!("{}:{}: 二次実装名 {bad:?}（規則 9）", rel, i + 1));
                }
            }
        }
    }
    out
}

/// 固定書式の注記の 1 件。`need` は参照の場所に応じた用途。
struct NotationHit {
    file: String,
    line: usize,
    id: String,
    need: String,
}

/// 成果物の注記を集める。対象は `crates/`、`guests/`、`tools/`。
/// Rust では `// Ref: ID` / `//! Ref: ID`、ISADL では `reference ID;` と `ref ID` を拾う。
fn scan_notations(root: &Path) -> Vec<NotationHit> {
    let mut out = Vec::new();
    for base in ["crates", "guests", "tools"] {
        let mut files = Vec::new();
        collect_files(&root.join(base), &mut files);
        files.sort();
        for f in files {
            let ext = f.extension().and_then(|s| s.to_str()).unwrap_or("");
            if ext != "rs" && ext != "isadl" {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&f) else {
                continue;
            };
            let rel = f.strip_prefix(root).unwrap_or(&f).display().to_string();
            for (i, line) in text.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                // Rust の注記はコメントで書くので、元の行から探す。
                for id in find_ids(line, "// Ref:")
                    .into_iter()
                    .chain(find_ids(line, "//! Ref:"))
                {
                    out.push(NotationHit {
                        file: rel.clone(),
                        line: i + 1,
                        id,
                        need: "F".to_string(),
                    });
                }
                if ext == "isadl" {
                    for id in find_ids(code, "reference") {
                        out.push(NotationHit {
                            file: rel.clone(),
                            line: i + 1,
                            id,
                            need: "F".to_string(),
                        });
                    }
                    for id in find_ids(code, "ref") {
                        out.push(NotationHit {
                            file: rel.clone(),
                            line: i + 1,
                            id,
                            need: "F".to_string(),
                        });
                    }
                }
            }
        }
    }
    out
}

/// 行から接頭辞の直後に続く台帳の ID をすべて拾う。
/// `ref` だけは `reference` の前方一致を除く。
fn find_ids(line: &str, marker: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(pos) = rest.find(marker) {
        let end = pos + marker.len();
        if marker == "ref"
            && rest[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
        {
            rest = &rest[end..];
            continue;
        }
        rest = &rest[end..];
        for token in rest.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')) {
            if is_register_id(token) && !out.iter().any(|t| t == token) {
                out.push(token.to_string());
            }
        }
    }
    out
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            // 生成物と取得物は走査しない。`.git` は内部で配布対象外、
            // `.local` は追跡されないスクラッチ領域で配布対象外。
            if let Some(name) = p.file_name().and_then(|s| s.to_str())
                && (name == "target" || name == ".testdata" || name == ".git" || name == ".local")
            {
                continue;
            }
            collect_files(&p, out);
        } else {
            out.push(p);
        }
    }
}

/// `.testdata/` が追跡対象外かどうか。`.gitignore` と `git ls-files` を見る。
fn check_testdata_untracked(root: &Path) -> Result<(), String> {
    let ignore = std::fs::read_to_string(root.join(".gitignore")).unwrap_or_default();
    if !ignore.lines().any(|l| l.trim() == ".testdata/") {
        return Err(".testdata/ が .gitignore に含まれていない".to_string());
    }
    let out = std::process::Command::new("git")
        .args(["ls-files", ".testdata/"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("git ls-files の起動に失敗: {e}"))?;
    if !out.status.success() {
        return Err("git ls-files の実行に失敗".to_string());
    }
    let tracked = String::from_utf8_lossy(&out.stdout);
    if tracked.lines().next().is_some() {
        return Err(".testdata/ が git の追跡対象に含まれている".to_string());
    }
    Ok(())
}

/// 1 行が第三者の著作権表示・ライセンス識別子に当たるかどうか。
/// 自前のデュアルライセンス表示と自前の著作権行は許可する。
fn notice_violation(line: &str) -> bool {
    // 検査自身のソースに文字列が現れないよう、動的に組み立てる。
    let copy: String = ["Copy", "right"].concat();
    let spdx: String = ["SPDX-", "License-Identifier"].concat();
    // 自前の表示は許可する。第三者の同表記ファイルの素通りは受容する（同条件のため実害なし）。
    let own_copy: String = ["polyisa contri", "butors"].concat();
    if line.contains(&spdx) {
        // 自前のデュアルライセンスの表示は許可する。
        return !line.contains("MIT OR Apache-2.0");
    }
    if line.contains(&copy) || line.contains('\u{a9}') {
        return !line.contains(&own_copy);
    }
    false
}

/// 著作権表示と SPDX 識別子の走査。`docs/references.md` は対象外。
fn scan_notices(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut files = Vec::new();
    collect_files(root, &mut files);
    files.sort();
    for f in files {
        let rel = f.strip_prefix(root).unwrap_or(&f).display().to_string();
        if rel == "docs/references.md" {
            continue;
        }
        if rel == "LICENSE-MIT" || rel == "LICENSE-APACHE" {
            continue;
        }
        if rel.starts_with(".git/")
            || rel.contains("/target/")
            || rel.starts_with(".testdata/")
            || rel.starts_with(".cache/")
        {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        for (i, line) in text.lines().enumerate() {
            if notice_violation(line) {
                out.push(format!(
                    "{}:{}: 第三者の著作権・ライセンス表示の疑い",
                    rel,
                    i + 1
                ));
            }
        }
    }
    out
}

fn is_register_id(id: &str) -> bool {
    const PREFIXES: [&str; 6] = ["SPEC-", "SRC-", "TEST-", "BIN-", "MEAS-", "TOOL-"];
    PREFIXES.iter().any(|p| id.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_id_prefixes() {
        assert!(is_register_id("SPEC-RISCV-UNPRIV"));
        assert!(is_register_id("TOOL-RUST"));
        assert!(!is_register_id("FOO-BAR"));
        assert!(!is_register_id("| ID |"));
    }

    #[test]
    fn refs_register_is_readable() {
        let root = crate::workspace_root();
        let n = check_refs_register(&root).expect("references.md should parse");
        assert!(n > 60, "expected many IDs, got {n}");
    }

    #[test]
    fn refs_full_passes_on_current_tree() {
        let root = crate::workspace_root();
        assert!(check_refs_full(&root).is_ok());
    }

    #[test]
    fn register_uses_parsed() {
        let text = "| ID | 名称 | 発行者 | 版 | 対象 | 利用条件 | 用途 | 備考 |\n\
                    |---|---|---|---|---|---|---|---|\n\
                    | SPEC-FOO | x | y | — | z | w | R,F | |\n\
                    | TOOL-BAR | x | y | — | z | w | — | |";
        let t = parse_register(text);
        assert_eq!(t["SPEC-FOO"].uses, vec!["R".to_string(), "F".to_string()]);
        assert!(t["TOOL-BAR"].uses.is_empty());
    }

    #[test]
    fn notation_ids_found() {
        // 検査対象の書式を直接書くと走査に拾われるため、動的に組み立てる。
        let marker: String = ["/", "/ Ref:"].concat();
        let line = format!("{marker} SPEC-RISCV-UNPRIV §2.4");
        assert_eq!(
            find_ids(&line, &marker),
            vec!["SPEC-RISCV-UNPRIV".to_string()]
        );
        assert!(find_ids("// just a comment", &marker).is_empty());
    }

    #[test]
    fn notice_allowlist() {
        // 走査対象の文字列を直接書くと走査に拾われるため、動的に組み立てる。
        let spdx: String = ["SPDX-", "License-Identifier"].concat();
        let copy: String = ["Copy", "right"].concat();
        let own_copy: String = ["polyisa contri", "butors"].concat();
        assert!(!notice_violation(&format!("// {spdx}: MIT OR Apache-2.0")));
        assert!(notice_violation(&format!("// {spdx}: GPL-3.0-only")));
        assert!(!notice_violation(&format!("// {copy} (c) {own_copy}")));
        assert!(notice_violation(&format!("// {copy} (c) someone-else")));
        assert!(notice_violation(&format!("{} 2026 someone", '\u{a9}')));
    }
}
