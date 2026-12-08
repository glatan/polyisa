// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! テスト関数の直上に置く `Covers:` 注記の走査。

use std::collections::BTreeSet;
use std::path::Path;

use super::ledger::{self, Ledger};

#[derive(Clone, Debug)]
pub(crate) struct CoverHit {
    pub(crate) req: String,
    pub(crate) input: String,
    pub(crate) output: String,
    pub(crate) obs: String,
    pub(crate) oracle: String,
    pub(crate) ctx: Vec<(String, Vec<String>)>,
    pub(crate) file: String,
    pub(crate) line: usize,
    pub(crate) test: String,
    pub(crate) ignored: bool,
}

pub(crate) fn scan(root: &Path, ledger: &Ledger) -> (Vec<CoverHit>, Vec<String>) {
    let mut files = Vec::new();
    for base in ["crates", "guests", "tools"] {
        crate::collect_rs_recursive(&root.join(base), &mut files);
    }
    files.sort();
    let mut hits = Vec::new();
    let mut errors = Vec::new();
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        let rel = file
            .strip_prefix(root)
            .unwrap_or(&file)
            .display()
            .to_string();
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if !line.trim_start().starts_with("// Covers:") {
                continue;
            }
            let at = format!("{rel}:{}", i + 1);
            let parsed = parse_cover(line, &at, ledger, &mut errors);
            let located = locate_test(&lines, i, &at);
            match (parsed, located) {
                (Some(mut hit), Ok((test, ignored))) => {
                    hit.file = rel.clone();
                    hit.line = i + 1;
                    hit.test = test;
                    hit.ignored = ignored;
                    hits.push(hit);
                }
                (Some(_), Err(e)) => errors.push(e),
                _ => {}
            }
        }
    }
    (hits, errors)
}

fn parse_cover(
    line: &str,
    at: &str,
    ledger: &Ledger,
    errors: &mut Vec<String>,
) -> Option<CoverHit> {
    let pos = line.find("// Covers:")?;
    let body = line[pos + "// Covers:".len()..].trim();
    let mut tokens = body.split_whitespace();
    let Some(req) = tokens.next() else {
        errors.push(format!("{at}: Covers には要件 ID が必要"));
        return None;
    };
    if !ledger.active_requirement(req) {
        errors.push(format!(
            "{at}: Covers は lifecycle=active の要件だけを指す（{req}）"
        ));
    }
    let mut input = None;
    let mut output = None;
    let mut obs = None;
    let mut oracle = None;
    let mut ctx = None;
    let mut seen = BTreeSet::new();
    for token in tokens {
        let Some((key, value)) = token.split_once('=') else {
            errors.push(format!(
                "{at}: 証拠属性は key=value の形であること: {token:?}"
            ));
            continue;
        };
        if value.is_empty() || !seen.insert(key.to_string()) {
            errors.push(format!("{at}: 証拠属性 {key:?} が空または重複している"));
            continue;
        }
        match key {
            "in" => input = Some(value.to_string()),
            "out" => output = Some(value.to_string()),
            "obs" => obs = Some(value.to_string()),
            "oracle" => oracle = Some(value.to_string()),
            "ctx" => ctx = Some(parse_ctx(value, at, errors)),
            _ => errors.push(format!("{at}: 未定義の証拠属性 {key:?}")),
        }
    }
    let (ins, outs, obss, oracles) = ledger::evidence_vocab();
    for (key, value, allowed) in [
        ("in", input.as_deref(), ins),
        ("out", output.as_deref(), outs),
        ("obs", obs.as_deref(), obss),
        ("oracle", oracle.as_deref(), oracles),
    ] {
        match value {
            Some(value) if allowed.contains(&value) => {}
            Some(value) => errors.push(format!("{at}: {key} の値 {value:?} は未定義")),
            None => errors.push(format!("{at}: {key} が必要")),
        }
    }
    let req_has_applicability = ledger
        .requirement(req)
        .is_some_and(|r| r.get("applicability").is_some());
    if req_has_applicability && ctx.is_none() {
        errors.push(format!("{at}: applicability を持つ要件には ctx が必要"));
    }
    Some(CoverHit {
        req: req.to_string(),
        input: input.unwrap_or_default(),
        output: output.unwrap_or_default(),
        obs: obs.unwrap_or_default(),
        oracle: oracle.unwrap_or_default(),
        ctx: ctx.unwrap_or_default(),
        file: String::new(),
        line: 0,
        test: String::new(),
        ignored: false,
    })
}

fn parse_ctx(text: &str, at: &str, errors: &mut Vec<String>) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    if text.starts_with('{') || text.ends_with('}') {
        errors.push(format!("{at}: ctx は key:value;key:value の略記で書く"));
    }
    for part in text.split(';') {
        let Some((key, values)) = part.split_once(':') else {
            errors.push(format!("{at}: ctx の項は key:value であること: {part:?}"));
            continue;
        };
        if !ledger::applicability_keys().contains(&key) {
            errors.push(format!("{at}: ctx に未定義のキー {key:?}"));
        }
        if !seen.insert(key.to_string()) {
            errors.push(format!("{at}: ctx キー {key:?} が重複している"));
        }
        let values: Vec<String> = values
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
            .collect();
        if values.is_empty() {
            errors.push(format!("{at}: ctx キー {key:?} に値がない"));
        }
        for value in &values {
            validate_ctx_value(key, value, at, errors);
        }
        out.push((key.to_string(), values));
    }
    out
}

fn validate_ctx_value(key: &str, value: &str, at: &str, errors: &mut Vec<String>) {
    let ok = match key {
        "modes" => matches!(value, "16" | "32" | "64"),
        "widths" => matches!(value, "8" | "16" | "32" | "64" | "80"),
        "privilege" => matches!(value, "cpl0" | "cpl3" | "hosted-user"),
        "vendor" => matches!(value, "intel" | "amd"),
        _ => true,
    };
    if !ok {
        errors.push(format!("{at}: ctx の {key} に未定義の値 {value:?}"));
    }
}

fn locate_test(lines: &[&str], cover_line: usize, at: &str) -> Result<(String, bool), String> {
    let mut i = cover_line + 1;
    while i < lines.len() && lines[i].trim_start().starts_with("//") {
        i += 1;
    }
    if i >= lines.len() || !lines[i].trim_start().starts_with("#[test]") {
        return Err(format!(
            "{at}: Covers は #[test] 属性の直上の連続したコメントブロックに置く"
        ));
    }
    let mut ignored = false;
    let mut j = i;
    while j < lines.len() {
        let line = lines[j].trim_start();
        if line.starts_with("#[ignore]") {
            ignored = true;
        }
        if let Some(name) = function_name(line) {
            return Ok((name, ignored));
        }
        if line.starts_with("#[") {
            j += 1;
            continue;
        }
        return Err(format!("{at}: #[test] の後にテスト関数がない"));
    }
    Err(format!("{at}: #[test] の後にテスト関数がない"))
}

fn function_name(line: &str) -> Option<String> {
    let pos = line.find("fn ")?;
    let rest = &line[pos + 3..];
    let len = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .count();
    if len == 0 {
        None
    } else {
        Some(rest.chars().take(len).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_function_after_test_attribute() {
        let lines = [
            "// Covers: REQ-X86-0001 in=point out=full obs=direct oracle=spec",
            "#[test]",
            "#[ignore]",
            "fn example() {}",
        ];
        assert_eq!(locate_test(&lines, 0, "x:1"), Ok(("example".into(), true)));
    }

    #[test]
    fn rejects_blank_between_cover_and_test() {
        let lines = ["// Covers: x", "", "#[test]", "fn example() {}"];
        assert!(locate_test(&lines, 0, "x:1").is_err());
    }
}
