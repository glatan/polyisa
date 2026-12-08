// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 静的な要件対応表 `traceability.md` の生成。

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use crate::json::Json;

use super::covers::CoverHit;
use super::ledger::{self, Ledger};

const NOTICE: &str = "このファイルは `devtool specreqs` により自動生成されるため、直接編集しないこと。スキーマと運用規則は [../README.md](../README.md) を参照。";

pub(crate) fn write_traceability(ledger: &Ledger, covers: &[CoverHit]) -> Result<PathBuf, String> {
    let path = ledger.dir.join("traceability.md");
    std::fs::write(&path, generate(ledger, covers))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

pub(crate) fn check_traceability_fresh(ledger: &Ledger, covers: &[CoverHit]) -> Result<(), String> {
    let path = ledger.dir.join("traceability.md");
    let expected = generate(ledger, covers);
    let actual = std::fs::read_to_string(&path)
        .map_err(|e| format!("{}: {e}（devtool specreqs で生成する）", path.display()))?;
    if actual == expected {
        Ok(())
    } else {
        Err(format!(
            "{} が最新ではない（devtool specreqs で再生成する）",
            path.display()
        ))
    }
}

fn generate(ledger: &Ledger, covers: &[CoverHit]) -> String {
    let mut out = String::new();
    out.push_str(&format!("# {} 仕様要件の静的対応表\n\n", ledger.isa));
    out.push_str(NOTICE);
    out.push_str("\n\n静的な連結だけを示す。テストの合格・失敗や実行時レポートは `target/specreqs/` 側に分離する。\n\n");

    let impls: BTreeMap<&str, &Json> = ledger
        .implementation
        .rows
        .iter()
        .filter_map(|row| ledger::str_field(&row.value, "req").map(|req| (req, &row.value)))
        .collect();
    let active_covers: Vec<&CoverHit> = covers.iter().filter(|hit| !hit.ignored).collect();
    let ignored = covers.len() - active_covers.len();

    out.push_str("## 集計\n\n");
    out.push_str(&md_table(
        &["対象", "件数"],
        &[
            vec![
                "requirements".into(),
                ledger.requirements.rows.len().to_string(),
            ],
            vec![
                "implementation".into(),
                ledger.implementation.rows.len().to_string(),
            ],
            vec!["encodings".into(), ledger.encodings.rows.len().to_string()],
            vec![
                "suite-map cases".into(),
                ledger.suite_map.rows.len().to_string(),
            ],
            vec!["Covers 注記".into(), active_covers.len().to_string()],
            vec!["#[ignore] で除外".into(), ignored.to_string()],
        ],
    ));
    out.push('\n');

    out.push_str("## 要件\n\n");
    let mut rows = Vec::new();
    for row in &ledger.requirements.rows {
        let req = &row.value;
        let id = ledger::str_field(req, "id").unwrap_or("");
        let impl_row = impls.get(id);
        let evidence = evidence_count(id, ledger, &active_covers);
        rows.push(vec![
            format!("`{id}`"),
            ledger::str_field(req, "lifecycle").unwrap_or("").into(),
            ledger::str_field(req, "kind").unwrap_or("").into(),
            ledger::str_field(req, "normativity").unwrap_or("").into(),
            impl_row
                .and_then(|v| ledger::str_field(v, "scope"))
                .unwrap_or("—")
                .into(),
            impl_row
                .and_then(|v| ledger::str_field(v, "status"))
                .unwrap_or("—")
                .into(),
            evidence,
            md_escape(ledger::str_field(req, "summary").unwrap_or("")),
        ]);
    }
    out.push_str(&md_table(
        &[
            "ID",
            "lifecycle",
            "kind",
            "normativity",
            "scope",
            "status",
            "静的証拠",
            "summary",
        ],
        &rows,
    ));
    out.push('\n');

    out.push_str("## encoding 分母\n\n");
    let mut enc_rows = Vec::new();
    for row in &ledger.encodings.rows {
        let enc = &row.value;
        let reqs = enc
            .get("reqs")
            .and_then(Json::as_arr)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Json::as_str)
                    .map(|req| mark_provisional(ledger, req))
                    .collect::<Vec<_>>()
                    .join("<br>")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "—".into());
        enc_rows.push(vec![
            format!(
                "`{}`",
                ledger::canonical_json(enc.get("key").unwrap_or(&Json::Null))
            ),
            ledger::str_field(enc, "class").unwrap_or("").into(),
            ledger::str_field(enc, "decode").unwrap_or("—").into(),
            reqs,
        ]);
    }
    out.push_str(&md_table(
        &["encoding key", "class", "decode", "requirements"],
        &enc_rows,
    ));
    out.push_str(
        "\n`decode` は x86map の実装側センサスからの転写で、命令意味論の実装状態ではない。\n\n",
    );

    out.push_str("## 外部スイート\n\n");
    let mut suite_rows = Vec::new();
    for row in &ledger.suite_map.rows {
        let item = &row.value;
        let reqs = item
            .get("covers")
            .and_then(Json::as_arr)
            .map(|covers| {
                covers
                    .iter()
                    .filter_map(|cover| ledger::str_field(cover, "req"))
                    .map(|req| mark_provisional(ledger, req))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>()
                    .join("<br>")
            })
            .unwrap_or_else(|| "—".into());
        suite_rows.push(vec![
            format!("`{}`", ledger::str_field(item, "suite").unwrap_or("")),
            format!("`{}`", ledger::str_field(item, "case").unwrap_or("")),
            reqs,
        ]);
    }
    out.push_str(&md_table(&["suite", "case", "requirements"], &suite_rows));
    out.push('\n');

    out.push_str("## テスト関数の Covers 注記\n\n");
    let mut cover_rows = Vec::new();
    for hit in &active_covers {
        cover_rows.push(vec![
            format!("`{}`", hit.req),
            format!("`{}`", hit.test),
            format!("`{}:{}`", hit.file, hit.line),
            format!(
                "in={} out={} obs={} oracle={}",
                hit.input, hit.output, hit.obs, hit.oracle
            ),
            render_ctx(hit),
        ]);
    }
    out.push_str(&md_table(
        &["requirement", "test", "位置", "証拠属性", "ctx"],
        &cover_rows,
    ));
    out
}

fn evidence_count(id: &str, ledger: &Ledger, covers: &[&CoverHit]) -> String {
    let tests = covers.iter().filter(|hit| hit.req == id).count();
    let encodings = ledger
        .encodings
        .rows
        .iter()
        .filter(|row| {
            row.value
                .get("reqs")
                .and_then(Json::as_arr)
                .is_some_and(|items| items.iter().any(|v| v.as_str() == Some(id)))
        })
        .count();
    let suites = ledger
        .suite_map
        .rows
        .iter()
        .filter(|row| {
            row.value
                .get("covers")
                .and_then(Json::as_arr)
                .is_some_and(|items| {
                    items
                        .iter()
                        .any(|cover| ledger::str_field(cover, "req") == Some(id))
                })
        })
        .count();
    format!("test {tests} / encoding {encodings} / suite {suites}")
}

fn mark_provisional(ledger: &Ledger, req: &str) -> String {
    if ledger
        .requirement(req)
        .and_then(|v| ledger::str_field(v, "lifecycle"))
        == Some("provisional")
    {
        format!("`{req}`（provisional）")
    } else {
        format!("`{req}`")
    }
}

fn render_ctx(hit: &CoverHit) -> String {
    if hit.ctx.is_empty() {
        return "—".into();
    }
    hit.ctx
        .iter()
        .map(|(key, values)| format!("{key}:{}", values.join(",")))
        .collect::<Vec<_>>()
        .join(";")
}

fn md_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    out.push_str("| ");
    out.push_str(&headers.join(" | "));
    out.push_str(" |\n|");
    for _ in headers {
        out.push_str("---|");
    }
    out.push('\n');
    for row in rows {
        out.push_str("| ");
        out.push_str(&row.join(" | "));
        out.push_str(" |\n");
    }
    out.push('\n');
    out
}

fn md_escape(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}
