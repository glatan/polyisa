// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 実行結果レポート生成の骨格。phase 1 では JUnit の正準 ID と状態を写し出す。

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::json::{self, Json};

use super::junit::scan_junit;

pub(crate) fn write_report(
    root: &Path,
    input: Option<&str>,
) -> Result<(Vec<PathBuf>, Vec<String>), String> {
    let input_path = input
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target/nextest/full/junit.xml"));
    let text = std::fs::read_to_string(&input_path)
        .map_err(|e| format!("{}: {e}", input_path.display()))?;
    let cases = scan_junit(&text).map_err(|e| format!("{}: {e}", input_path.display()))?;
    let out_dir = root.join("target/specreqs/x86");
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("{}: {e}", out_dir.display()))?;
    let out_path = out_dir.join("junit-cases.jsonl");

    let mut lines = vec![json::write_line(&Json::Obj(vec![(
        "schema".into(),
        Json::Str("specreqs.junit-cases/1".into()),
    )]))];
    let mtime_secs = std::fs::metadata(&input_path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|mtime| mtime.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs());
    if let Some(mtime_secs) = mtime_secs {
        lines.push(json::write_line(&Json::Obj(vec![
            ("type".into(), Json::Str("input".into())),
            ("path".into(), Json::Str(input_path.display().to_string())),
            ("mtime-secs".into(), Json::Num(mtime_secs as f64)),
            ("cases".into(), Json::Num(cases.len() as f64)),
        ])));
    }
    for case in &cases {
        let mut row = vec![
            ("id".into(), Json::Str(case.canonical_id.clone())),
            ("suite".into(), Json::Str(case.suite.clone())),
            ("case".into(), Json::Str(case.name.clone())),
            ("status".into(), Json::Str(case.status.clone())),
        ];
        if let Some(time) = &case.time {
            row.push(("time".into(), Json::Str(time.clone())));
        }
        lines.push(json::write_line(&Json::Obj(row)));
    }
    std::fs::write(&out_path, format!("{}\n", lines.join("\n")))
        .map_err(|e| format!("{}: {e}", out_path.display()))?;

    let mut warnings = Vec::new();
    if let Ok(meta) = std::fs::metadata(&input_path)
        && let Ok(modified) = meta.modified()
        && let Ok(age) = SystemTime::now().duration_since(modified)
        && age > Duration::from_secs(24 * 60 * 60)
    {
        warnings.push(format!(
            "{}: 入力が古い可能性がある（{} 時間経過）",
            input_path.display(),
            age.as_secs() / 3600
        ));
    }
    if cases.is_empty() {
        warnings.push(format!("{}: testcase が 0 件", input_path.display()));
    }
    Ok((vec![out_path], warnings))
}
