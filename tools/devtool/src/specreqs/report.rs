// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 実行結果レポートの生成。JUnit・SST JSONL を Covers/suite-map に連結し、
//! セルごとの検証状態を導出する。

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::json::{self, Json};

use super::covers::CoverHit;
use super::junit::{JunitCase, scan_junit};
use super::ledger::{self, Ledger};

const NO_EVIDENCE: &str = "no evidence";
const STATIC_ONLY: &str = "static only";
const NOT_RUN: &str = "not-run";
const FAILING_LINKED: &str = "failing-linked";
const VERIFIED: &str = "verified";
const POSITIVE_EVIDENCE: &str = "positive evidence";
const CHOICE_PINNED: &str = "choice-pinned";
const CHOICE_BROKEN: &str = "choice-broken";

#[derive(Clone, Debug, PartialEq, Eq)]
enum Execution {
    NoData,
    RejectedPartial,
    NotSelected,
    MissingData,
    Skipped,
    Passed,
    Failed,
}

impl Execution {
    fn as_str(&self) -> &'static str {
        match self {
            Self::NoData => "no-data",
            Self::RejectedPartial => "rejected-partial",
            Self::NotSelected => "not-selected",
            Self::MissingData => "missing-data",
            Self::Skipped => "skipped",
            Self::Passed => "passed",
            Self::Failed => "failed",
        }
    }

    fn has_run_data(&self) -> bool {
        !matches!(self, Self::NoData | Self::RejectedPartial)
    }

    fn effective(&self) -> bool {
        matches!(self, Self::Passed | Self::Failed)
    }
}

#[derive(Clone, Debug)]
enum EvidenceSource {
    Test {
        canonical_id: String,
        test: String,
        file: String,
        line: usize,
    },
    Suite {
        suite: String,
        case: String,
        harness: String,
    },
}

#[derive(Clone, Debug)]
struct Evidence {
    req: String,
    input: String,
    output: String,
    obs: String,
    oracle: String,
    ctx: Vec<(String, Vec<String>)>,
    source: EvidenceSource,
    execution: Execution,
    detail: String,
}

#[derive(Debug)]
struct CellResult {
    cell: BTreeMap<String, String>,
    state: &'static str,
    evidence: Vec<usize>,
}

#[derive(Debug)]
struct RequirementResult {
    id: String,
    kind: String,
    normativity: String,
    lifecycle: String,
    summary: String,
    verified: bool,
    state_counts: BTreeMap<&'static str, usize>,
    cells: Vec<CellResult>,
}

#[derive(Debug)]
struct FailingLinked {
    req: String,
    cell: String,
    state: &'static str,
    evidence: Evidence,
}

struct JunitInput {
    path: PathBuf,
    mtime_secs: Option<u64>,
    cases: Vec<JunitCase>,
}

#[derive(Debug)]
struct SstRun {
    suite: String,
    full: bool,
}

#[derive(Debug)]
struct SstFile {
    suite: String,
    file: String,
    run: usize,
    total: usize,
    parsed: usize,
    executed: usize,
    skipped: usize,
    diffs: usize,
    moo: String,
}

#[derive(Debug)]
struct SstFailure {
    suite: String,
    file: String,
    run: usize,
    id: String,
    diffs: Vec<String>,
}

#[derive(Debug, Default)]
struct SstData {
    runs_total: usize,
    accepted_runs: usize,
    rejected_runs: usize,
    accepted_suites: BTreeSet<String>,
    rejected_suites: BTreeSet<String>,
    files: BTreeMap<(String, String), SstFile>,
    failures: BTreeMap<(String, String), Vec<SstFailure>>,
}

struct SstInput {
    path: PathBuf,
    mtime_secs: Option<u64>,
    data: SstData,
}

pub(crate) fn write_report(
    root: &Path,
    junit_input: Option<&str>,
    sst_input: Option<&str>,
    ledger: &Ledger,
    hits: &[CoverHit],
    mut warnings: Vec<String>,
) -> Result<(Vec<PathBuf>, Vec<String>), String> {
    let junit = load_junit(root, junit_input, &mut warnings)?;
    let sst = load_sst(root, sst_input, &mut warnings)?;
    let evidence = build_evidence(
        root,
        ledger,
        hits,
        junit.as_ref(),
        sst.as_ref(),
        &mut warnings,
    );
    let requirements = evaluate(ledger, &evidence);
    let failing = collect_failing(&requirements, &evidence);

    let out_dir = root.join("target/specreqs/x86");
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("{}: {e}", out_dir.display()))?;
    let mut paths = Vec::new();

    let report_jsonl_path = out_dir.join("report.jsonl");
    std::fs::write(
        &report_jsonl_path,
        report_jsonl(
            &requirements,
            &evidence,
            junit.as_ref(),
            sst.as_ref(),
            &warnings,
        ),
    )
    .map_err(|e| format!("{}: {e}", report_jsonl_path.display()))?;
    paths.push(report_jsonl_path);

    let failing_path = out_dir.join("failing-linked.jsonl");
    std::fs::write(&failing_path, failing_jsonl(&failing))
        .map_err(|e| format!("{}: {e}", failing_path.display()))?;
    paths.push(failing_path);

    let report_md = out_dir.join("report.md");
    std::fs::write(
        &report_md,
        markdown(
            &requirements,
            &evidence,
            junit.as_ref(),
            sst.as_ref(),
            &failing,
            &warnings,
        ),
    )
    .map_err(|e| format!("{}: {e}", report_md.display()))?;
    paths.push(report_md);

    if let Some(junit) = &junit {
        let cases_path = write_junit_cases(&out_dir, junit)?;
        paths.push(cases_path);
    }
    Ok((paths, warnings))
}

fn load_junit(
    root: &Path,
    input: Option<&str>,
    warnings: &mut Vec<String>,
) -> Result<Option<JunitInput>, String> {
    let explicit = input.is_some();
    let input_path = input
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target/nextest/full/junit.xml"));
    let text = match std::fs::read_to_string(&input_path) {
        Ok(text) => text,
        Err(e) if explicit => return Err(format!("{}: {e}", input_path.display())),
        Err(e) => {
            warnings.push(format!("{}: JUnit を読めない（{e}）", input_path.display()));
            return Ok(None);
        }
    };
    let cases = scan_junit(&text).map_err(|e| format!("{}: {e}", input_path.display()))?;
    let mtime_secs = mtime_secs(&input_path);
    if let Some(age) = input_age(&input_path)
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
    Ok(Some(JunitInput {
        path: input_path,
        mtime_secs,
        cases,
    }))
}

fn load_sst(
    root: &Path,
    input: Option<&str>,
    warnings: &mut Vec<String>,
) -> Result<Option<SstInput>, String> {
    let Some(input_path) = select_sst_input(root, input) else {
        warnings.push("SST JSONL が指定されていない。suite-map は静的連結だけとして扱う".into());
        return Ok(None);
    };
    let text = std::fs::read_to_string(&input_path)
        .map_err(|e| format!("{}: {e}", input_path.display()))?;
    let (data, mut parse_warnings) =
        parse_sst(&text).map_err(|e| format!("{}: {e}", input_path.display()))?;
    warnings.append(&mut parse_warnings);
    if data.rejected_runs != 0 {
        warnings.push(format!(
            "{}: full=false の SST 実行 {} 件は証拠として受理しない",
            input_path.display(),
            data.rejected_runs
        ));
    }
    if data.accepted_runs == 0 {
        warnings.push(format!(
            "{}: 受理できる full=true の SST 実行がない",
            input_path.display()
        ));
    }
    let mtime_secs = mtime_secs(&input_path);
    Ok(Some(SstInput {
        path: input_path,
        mtime_secs,
        data,
    }))
}

fn select_sst_input(root: &Path, input: Option<&str>) -> Option<PathBuf> {
    if let Some(input) = input {
        return Some(PathBuf::from(input));
    }
    if let Some(env) = std::env::var_os("POLYISA_SST_REPORT")
        && !env.is_empty()
    {
        return Some(PathBuf::from(env));
    }
    [
        root.join("target/specreqs/x86/sst-report.jsonl"),
        root.join("target/sst-report.jsonl"),
    ]
    .into_iter()
    .find(|path| path.is_file())
}

fn build_evidence(
    root: &Path,
    ledger: &Ledger,
    hits: &[CoverHit],
    junit: Option<&JunitInput>,
    sst: Option<&SstInput>,
    warnings: &mut Vec<String>,
) -> Vec<Evidence> {
    let mut out = Vec::new();
    let mut cases = BTreeMap::new();
    if let Some(junit) = junit {
        for case in &junit.cases {
            if cases
                .insert(case.canonical_id.clone(), case.status.clone())
                .is_some()
            {
                warnings.push(format!(
                    "{}: testcase ID {} が重複している。後のレコードを使う",
                    junit.path.display(),
                    case.canonical_id
                ));
            }
        }
    }

    for hit in hits.iter().filter(|hit| !hit.ignored) {
        let canonical_id = canonical_test_id(root, hit).unwrap_or_else(|| {
            warnings.push(format!(
                "{}:{}: テスト ID をファイル位置から推定できない（{}）",
                hit.file, hit.line, hit.test
            ));
            hit.test.clone()
        });
        let (execution, detail) = match junit {
            None => (Execution::NoData, String::new()),
            Some(_) => match cases.get(&canonical_id).map(String::as_str) {
                Some("passed") => (Execution::Passed, String::new()),
                Some("skipped") => (Execution::Skipped, "JUnit で skipped".into()),
                Some(status) => (Execution::Failed, format!("JUnit の状態は {status}")),
                None => (
                    Execution::NotSelected,
                    "JUnit 入力に testcase がない".into(),
                ),
            },
        };
        out.push(Evidence {
            req: hit.req.clone(),
            input: hit.input.clone(),
            output: hit.output.clone(),
            obs: hit.obs.clone(),
            oracle: hit.oracle.clone(),
            ctx: normalize_ctx(hit.ctx.clone()),
            source: EvidenceSource::Test {
                canonical_id,
                test: hit.test.clone(),
                file: hit.file.clone(),
                line: hit.line,
            },
            execution,
            detail,
        });
    }

    for row in &ledger.suite_map.rows {
        let suite = ledger::str_field(&row.value, "suite").unwrap_or("");
        let case = ledger::str_field(&row.value, "case").unwrap_or("");
        let harness = harness_suite_name(suite);
        let ctx = row.value.get("ctx").map(json_ctx).unwrap_or_default();
        let Some(covers) = row.value.get("covers").and_then(Json::as_arr) else {
            continue;
        };
        for cover in covers {
            let (execution, detail) = sst_execution(sst, &harness, case);
            out.push(Evidence {
                req: ledger::str_field(cover, "req").unwrap_or("").into(),
                input: ledger::str_field(cover, "in").unwrap_or("").into(),
                output: ledger::str_field(cover, "out").unwrap_or("").into(),
                obs: ledger::str_field(cover, "obs").unwrap_or("").into(),
                oracle: ledger::str_field(cover, "oracle").unwrap_or("").into(),
                ctx: ctx.clone(),
                source: EvidenceSource::Suite {
                    suite: suite.into(),
                    case: case.into(),
                    harness: harness.clone(),
                },
                execution,
                detail,
            });
        }
    }
    out
}

fn evaluate(ledger: &Ledger, evidence: &[Evidence]) -> Vec<RequirementResult> {
    let mut by_req: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, item) in evidence.iter().enumerate() {
        by_req.entry(item.req.as_str()).or_default().push(i);
    }
    let mut results = Vec::new();
    for row in &ledger.requirements.rows {
        let req = &row.value;
        let id = ledger::str_field(req, "id").unwrap_or("");
        let normativity = ledger::str_field(req, "normativity").unwrap_or("");
        let mut cells = Vec::new();
        for cell in cells_for(req) {
            let ids = by_req
                .get(id)
                .into_iter()
                .flatten()
                .copied()
                .filter(|i| ctx_matches_cell(&cell, &evidence[*i].ctx))
                .collect::<Vec<_>>();
            let state = derive_state(
                normativity,
                &ids.iter().map(|i| &evidence[*i]).collect::<Vec<_>>(),
            );
            cells.push(CellResult {
                cell,
                state,
                evidence: ids,
            });
        }
        let mut state_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
        for cell in &cells {
            *state_counts.entry(cell.state).or_default() += 1;
        }
        let verified = !cells.is_empty() && cells.iter().all(|cell| cell.state == VERIFIED);
        results.push(RequirementResult {
            id: id.into(),
            kind: ledger::str_field(req, "kind").unwrap_or("").into(),
            normativity: normativity.into(),
            lifecycle: ledger::str_field(req, "lifecycle").unwrap_or("").into(),
            summary: ledger::str_field(req, "summary").unwrap_or("").into(),
            verified,
            state_counts,
            cells,
        });
    }
    results
}

fn derive_state(normativity: &str, evidence: &[&Evidence]) -> &'static str {
    if evidence.is_empty() {
        return NO_EVIDENCE;
    }
    if !evidence.iter().any(|e| e.execution.has_run_data()) {
        return STATIC_ONLY;
    }
    if !evidence.iter().any(|e| e.execution.effective()) {
        return NOT_RUN;
    }
    let failed = evidence.iter().any(|e| e.execution == Execution::Failed);
    if matches!(normativity, "implementation-defined" | "unspecified") {
        return if failed { CHOICE_BROKEN } else { CHOICE_PINNED };
    }
    if failed {
        return FAILING_LINKED;
    }
    let qualified = evidence.iter().any(|e| {
        e.execution == Execution::Passed
            && e.input == "exhaustive"
            && e.output == "full"
            && e.obs == "direct"
            && matches!(e.oracle.as_str(), "spec" | "hardware" | "tool")
    });
    if qualified {
        VERIFIED
    } else {
        POSITIVE_EVIDENCE
    }
}

fn execution_counts(evidence: &[Evidence]) -> BTreeMap<(&'static str, &'static str), usize> {
    let mut out = BTreeMap::new();
    for item in evidence {
        let source = match item.source {
            EvidenceSource::Test { .. } => "test",
            EvidenceSource::Suite { .. } => "suite",
        };
        *out.entry((source, item.execution.as_str())).or_default() += 1;
    }
    out
}

fn collect_failing(
    requirements: &[RequirementResult],
    evidence: &[Evidence],
) -> Vec<FailingLinked> {
    let mut out = Vec::new();
    for req in requirements {
        for cell in &req.cells {
            if !matches!(cell.state, FAILING_LINKED | CHOICE_BROKEN) {
                continue;
            }
            for i in &cell.evidence {
                let item = &evidence[*i];
                if item.execution == Execution::Failed {
                    out.push(FailingLinked {
                        req: req.id.clone(),
                        cell: render_cell(&cell.cell),
                        state: cell.state,
                        evidence: item.clone(),
                    });
                }
            }
        }
    }
    out
}

fn cells_for(req: &Json) -> Vec<BTreeMap<String, String>> {
    let mut dimensions = Vec::new();
    if let Some(app) = req.get("applicability") {
        for key in ledger::applicability_keys() {
            let Some(values) = app.get(key).and_then(Json::as_arr) else {
                continue;
            };
            let values = values.iter().map(json_scalar).collect::<Vec<_>>();
            dimensions.push(((*key).to_string(), values));
        }
    }
    let mut cells = vec![BTreeMap::new()];
    for (key, values) in dimensions {
        let mut next = Vec::new();
        for cell in &cells {
            for value in &values {
                let mut cell = cell.clone();
                cell.insert(key.clone(), value.clone());
                next.push(cell);
            }
        }
        cells = next;
    }
    cells
}

fn ctx_matches_cell(cell: &BTreeMap<String, String>, ctx: &[(String, Vec<String>)]) -> bool {
    ctx.iter().all(|(key, values)| {
        cell.get(key)
            .is_none_or(|want| values.iter().any(|value| value == want))
    })
}

fn normalize_ctx(ctx: Vec<(String, Vec<String>)>) -> Vec<(String, Vec<String>)> {
    ctx.into_iter()
        .map(|(key, values)| {
            (
                key,
                values
                    .into_iter()
                    .map(|value| value.trim().to_string())
                    .collect(),
            )
        })
        .collect()
}

fn json_ctx(v: &Json) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for key in ledger::applicability_keys() {
        let Some(values) = v.get(key).and_then(Json::as_arr) else {
            continue;
        };
        out.push(((*key).to_string(), values.iter().map(json_scalar).collect()));
    }
    out
}

fn json_scalar(v: &Json) -> String {
    match v {
        Json::Str(s) => s.clone(),
        Json::Num(n) if n.fract() == 0.0 => format!("{}", *n as i64),
        Json::Num(n) => n.to_string(),
        Json::Bool(b) => b.to_string(),
        Json::Null | Json::Arr(_) | Json::Obj(_) => json::write_line(v),
    }
}

fn harness_suite_name(suite: &str) -> String {
    suite
        .strip_prefix("TEST-SINGLESTEP-")
        .filter(|suffix| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()))
        .map_or_else(
            || suite.to_ascii_lowercase(),
            |suffix| format!("sst{suffix}"),
        )
}

fn sst_execution(sst: Option<&SstInput>, harness: &str, case: &str) -> (Execution, String) {
    let Some(sst) = sst else {
        return (Execution::NoData, String::new());
    };
    if !sst.data.accepted_suites.contains(harness) {
        if sst.data.rejected_suites.contains(harness) {
            return (
                Execution::RejectedPartial,
                "full=false の実行なので証拠として受理しない".into(),
            );
        }
        return (Execution::NoData, String::new());
    }
    let key = (harness.to_string(), case.to_string());
    let file = sst.data.files.get(&key);
    let failures = sst.data.failures.get(&key);
    if let Some(file) = file {
        let base = format!(
            "{} file {}: total={} parsed={} executed={} skipped={} diffs={} moo={}",
            harness,
            case,
            file.total,
            file.parsed,
            file.executed,
            file.skipped,
            file.diffs,
            file.moo
        );
        if file.diffs != 0 || failures.is_some_and(|items| !items.is_empty()) {
            let cases = failures
                .map(|items| describe_failures(items))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "case レコードなし".into());
            return (Execution::Failed, format!("{base}; failing cases: {cases}"));
        }
        if file.executed != 0 {
            return (Execution::Passed, base);
        }
        if file.skipped != 0 {
            return (Execution::Skipped, base);
        }
        return (Execution::MissingData, base);
    }
    if let Some(items) = failures.filter(|items| !items.is_empty()) {
        return (
            Execution::Failed,
            format!(
                "{harness} file {case}: file レコードなし、failing cases: {}",
                describe_failures(items)
            ),
        );
    }
    (
        Execution::MissingData,
        format!("{harness} file {case}: 受理実行に file レコードがない"),
    )
}

fn describe_failures(items: &[SstFailure]) -> String {
    items
        .iter()
        .take(3)
        .map(|item| {
            if let Some(first) = item.diffs.first() {
                format!("{} ({first})", item.id)
            } else {
                item.id.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn parse_sst(text: &str) -> Result<(SstData, Vec<String>), String> {
    let mut warnings = Vec::new();
    let mut runs = Vec::new();
    let mut current_run: BTreeMap<String, usize> = BTreeMap::new();
    let mut files = Vec::new();
    let mut failures = Vec::new();
    for (line_no, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let row = json::parse(line).map_err(|e| format!("{}: JSON: {e}", line_no + 1))?;
        let at = format!("{} 行目", line_no + 1);
        match ledger::str_field(&row, "kind") {
            Some("run") => {
                let suite = ledger::str_field(&row, "suite").unwrap_or("").to_string();
                if suite.is_empty() {
                    return Err(format!("{at}: run に suite がない"));
                }
                let full = matches!(row.get("full"), Some(Json::Bool(true)));
                let seq = runs.len();
                runs.push(SstRun {
                    suite: suite.clone(),
                    full,
                });
                current_run.insert(suite, seq);
            }
            Some("file") => {
                let suite = ledger::str_field(&row, "suite").unwrap_or("").to_string();
                let file = ledger::str_field(&row, "file").unwrap_or("").to_string();
                let Some(run) = current_run.get(&suite).copied() else {
                    warnings.push(format!("{at}: run レコードより前の file を無視する"));
                    continue;
                };
                files.push(SstFile {
                    suite,
                    file,
                    run,
                    total: num_field(&row, "total"),
                    parsed: num_field(&row, "parsed"),
                    executed: num_field(&row, "executed"),
                    skipped: num_field(&row, "skipped"),
                    diffs: num_field(&row, "diffs"),
                    moo: ledger::str_field(&row, "moo").unwrap_or("").into(),
                });
            }
            Some("case") => {
                let suite = ledger::str_field(&row, "suite").unwrap_or("").to_string();
                let file = ledger::str_field(&row, "file").unwrap_or("").to_string();
                let Some(run) = current_run.get(&suite).copied() else {
                    warnings.push(format!("{at}: run レコードより前の case を無視する"));
                    continue;
                };
                let diffs = row
                    .get("diffs")
                    .and_then(Json::as_arr)
                    .map(|items| items.iter().map(json_scalar).collect())
                    .unwrap_or_default();
                failures.push(SstFailure {
                    suite,
                    file,
                    run,
                    id: ledger::str_field(&row, "id").unwrap_or("").into(),
                    diffs,
                });
            }
            Some("tools") => {}
            Some(kind) => warnings.push(format!("{at}: 未定義の kind {kind:?} を無視する")),
            None => warnings.push(format!("{at}: kind がない行を無視する")),
        }
    }

    let mut latest_accepted: BTreeMap<String, usize> = BTreeMap::new();
    let mut data = SstData::default();
    for (seq, run) in runs.iter().enumerate() {
        data.runs_total += 1;
        if run.full {
            data.accepted_runs += 1;
            data.accepted_suites.insert(run.suite.clone());
            latest_accepted.insert(run.suite.clone(), seq);
        } else {
            data.rejected_runs += 1;
            data.rejected_suites.insert(run.suite.clone());
        }
    }
    for file in files {
        if latest_accepted.get(&file.suite) == Some(&file.run) {
            data.files
                .insert((file.suite.clone(), file.file.clone()), file);
        }
    }
    for failure in failures {
        if latest_accepted.get(&failure.suite) == Some(&failure.run) {
            data.failures
                .entry((failure.suite.clone(), failure.file.clone()))
                .or_insert_with(Vec::new)
                .push(failure);
        }
    }
    Ok((data, warnings))
}

fn num_field(v: &Json, key: &str) -> usize {
    v.get(key).and_then(Json::as_num).unwrap_or(0.0) as usize
}

fn canonical_test_id(root: &Path, hit: &CoverHit) -> Option<String> {
    let file = root.join(&hit.file);
    let manifest = file
        .ancestors()
        .skip(1)
        .find(|dir| dir.join("Cargo.toml").is_file())?;
    let package = package_name(&manifest.join("Cargo.toml"))?;
    let crate_root = manifest;
    let rel = file.strip_prefix(crate_root).ok()?;
    let parts: Vec<String> = rel
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    if parts.len() < 2 {
        return None;
    }
    let (target, module_parts): (String, &[String]) = match parts[0].as_str() {
        "src" => (package.replace('-', "_"), &parts[1..]),
        "tests" if parts[1].ends_with(".rs") => {
            (parts[1].trim_end_matches(".rs").to_string(), &[][..])
        }
        "tests" if parts.len() >= 3 => (parts[1].clone(), &parts[2..]),
        _ => return None,
    };
    let module = rust_module_path(module_parts);
    let mut id = format!("{package}::{target}::");
    if !module.is_empty() {
        id.push_str(&module);
        id.push_str("::");
    }
    id.push_str(&hit.test);
    Some(id)
}

fn rust_module_path(parts: &[String]) -> String {
    let mut out = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        if i + 1 == parts.len() {
            let stem = part.strip_suffix(".rs").unwrap_or(part);
            if !matches!(stem, "lib" | "main" | "mod") {
                out.push(stem);
            }
        } else {
            out.push(part.as_str());
        }
    }
    out.join("::")
}

fn package_name(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut in_package = false;
    for line in text.lines() {
        let line = line.trim();
        if line == "[package]" {
            in_package = true;
        } else if line.starts_with('[') {
            in_package = false;
        } else if in_package
            && let Some((key, value)) = line.split_once('=')
            && key.trim() == "name"
        {
            return Some(value.trim().trim_matches('"').to_string());
        }
    }
    None
}

fn report_jsonl(
    requirements: &[RequirementResult],
    evidence: &[Evidence],
    junit: Option<&JunitInput>,
    sst: Option<&SstInput>,
    warnings: &[String],
) -> String {
    let mut lines = vec![json::write_line(&obj(vec![(
        "schema",
        Json::Str("specreqs.report/1".into()),
    )]))];
    if let Some(junit) = junit {
        let mut row = vec![
            ("type", Json::Str("input".into())),
            ("kind", Json::Str("junit".into())),
            ("path", Json::Str(junit.path.display().to_string())),
            ("cases", num(junit.cases.len())),
        ];
        if let Some(mtime) = junit.mtime_secs {
            row.push(("mtime-secs", num(mtime as usize)));
        }
        lines.push(json::write_line(&obj(row)));
    }
    if let Some(sst) = sst {
        let mut row = vec![
            ("type", Json::Str("input".into())),
            ("kind", Json::Str("sst".into())),
            ("path", Json::Str(sst.path.display().to_string())),
            ("runs", num(sst.data.runs_total)),
            ("accepted-runs", num(sst.data.accepted_runs)),
            ("rejected-runs", num(sst.data.rejected_runs)),
        ];
        if let Some(mtime) = sst.mtime_secs {
            row.push(("mtime-secs", num(mtime as usize)));
        }
        lines.push(json::write_line(&obj(row)));
    }
    let execution_counts = execution_counts(evidence);
    lines.push(json::write_line(&obj(vec![
        ("type", Json::Str("execution-summary".into())),
        (
            "counts",
            Json::Arr(
                execution_counts
                    .iter()
                    .map(|((source, execution), count)| {
                        obj(vec![
                            ("source", Json::Str((*source).into())),
                            ("execution", Json::Str((*execution).into())),
                            ("count", num(*count)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])));
    for warning in warnings {
        lines.push(json::write_line(&obj(vec![
            ("type", Json::Str("warning".into())),
            ("message", Json::Str(warning.clone())),
        ])));
    }
    for req in requirements {
        lines.push(json::write_line(&requirement_json(req, evidence)));
    }
    format!("{}\n", lines.join("\n"))
}

fn requirement_json(req: &RequirementResult, evidence: &[Evidence]) -> Json {
    let counts = Json::Obj(
        req.state_counts
            .iter()
            .map(|(state, count)| ((*state).to_string(), num(*count)))
            .collect(),
    );
    obj(vec![
        ("type", Json::Str("requirement".into())),
        ("id", Json::Str(req.id.clone())),
        ("kind", Json::Str(req.kind.clone())),
        ("normativity", Json::Str(req.normativity.clone())),
        ("lifecycle", Json::Str(req.lifecycle.clone())),
        ("summary", Json::Str(req.summary.clone())),
        ("verified", Json::Bool(req.verified)),
        ("state-counts", counts),
        (
            "cells",
            Json::Arr(
                req.cells
                    .iter()
                    .map(|cell| {
                        obj(vec![
                            ("cell", Json::Str(render_cell(&cell.cell))),
                            ("state", Json::Str(cell.state.into())),
                            (
                                "evidence",
                                Json::Arr(
                                    cell.evidence
                                        .iter()
                                        .map(|i| evidence_json(&evidence[*i]))
                                        .collect(),
                                ),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

fn evidence_json(e: &Evidence) -> Json {
    let mut row = vec![
        (
            "source",
            Json::Str(
                match e.source {
                    EvidenceSource::Test { .. } => "test",
                    EvidenceSource::Suite { .. } => "suite",
                }
                .into(),
            ),
        ),
        ("in", Json::Str(e.input.clone())),
        ("out", Json::Str(e.output.clone())),
        ("obs", Json::Str(e.obs.clone())),
        ("oracle", Json::Str(e.oracle.clone())),
        ("ctx", ctx_json_value(&e.ctx)),
        ("execution", Json::Str(e.execution.as_str().into())),
    ];
    match &e.source {
        EvidenceSource::Test {
            canonical_id,
            test,
            file,
            line,
        } => {
            row.push(("id", Json::Str(canonical_id.clone())));
            row.push(("test", Json::Str(test.clone())));
            row.push(("file", Json::Str(file.clone())));
            row.push(("line", num(*line)));
        }
        EvidenceSource::Suite {
            suite,
            case,
            harness,
        } => {
            row.push(("suite", Json::Str(suite.clone())));
            row.push(("case", Json::Str(case.clone())));
            row.push(("harness", Json::Str(harness.clone())));
        }
    }
    if !e.detail.is_empty() {
        row.push(("detail", Json::Str(e.detail.clone())));
    }
    obj(row)
}

fn ctx_json_value(ctx: &[(String, Vec<String>)]) -> Json {
    Json::Obj(
        ctx.iter()
            .map(|(key, values)| {
                (
                    key.clone(),
                    Json::Arr(values.iter().cloned().map(Json::Str).collect()),
                )
            })
            .collect(),
    )
}

fn failing_jsonl(failing: &[FailingLinked]) -> String {
    let mut lines = vec![json::write_line(&obj(vec![(
        "schema",
        Json::Str("specreqs.failing-linked/1".into()),
    )]))];
    for item in failing {
        let mut row = vec![
            ("type", Json::Str("failing-linked".into())),
            ("req", Json::Str(item.req.clone())),
            ("cell", Json::Str(item.cell.clone())),
            ("state", Json::Str(item.state.into())),
            ("evidence", evidence_json(&item.evidence)),
        ];
        if item.state == CHOICE_BROKEN {
            row.push(("kind", Json::Str("choice-broken".into())));
        }
        lines.push(json::write_line(&obj(row)));
    }
    format!("{}\n", lines.join("\n"))
}

fn markdown(
    requirements: &[RequirementResult],
    evidence: &[Evidence],
    junit: Option<&JunitInput>,
    sst: Option<&SstInput>,
    failing: &[FailingLinked],
    warnings: &[String],
) -> String {
    let mut out = String::new();
    out.push_str("# x86 仕様要件の実行レポート\n\n");
    out.push_str(
        "このファイルは `devtool specreqs:report` により生成される。コミット対象ではない。\n\n",
    );
    out.push_str("## 入力\n\n");
    let mut input_rows = Vec::new();
    input_rows.push(vec![
        "JUnit".into(),
        junit.map_or("なし".into(), |j| j.path.display().to_string()),
        junit.map_or("—".into(), |j| j.cases.len().to_string()),
    ]);
    input_rows.push(vec![
        "SST".into(),
        sst.map_or("なし".into(), |s| s.path.display().to_string()),
        sst.map_or("—".into(), |s| {
            format!(
                "run {} / accepted {} / rejected {}",
                s.data.runs_total, s.data.accepted_runs, s.data.rejected_runs
            )
        }),
    ]);
    out.push_str(&md_table(&["入力", "path", "件数"], &input_rows));
    if !warnings.is_empty() {
        out.push_str("\n## 警告\n\n");
        for warning in warnings {
            out.push_str(&format!("- {}\n", md_escape(warning)));
        }
    }

    let mut all_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut cell_total = 0usize;
    for req in requirements {
        for (state, count) in &req.state_counts {
            *all_counts.entry(state).or_default() += count;
            cell_total += count;
        }
    }
    let verified_reqs = requirements.iter().filter(|req| req.verified).count();
    out.push_str("\n## 集計\n\n");
    out.push_str(&format!(
        "要件 {} 件、セル {} 件。要件 verified は {} 件（全セル verified の場合だけ）。failing-linked/choice-broken の証拠行は {} 件。\n\n",
        requirements.len(),
        cell_total,
        verified_reqs,
        failing.len()
    ));
    let count_rows = all_counts
        .iter()
        .map(|(state, count)| vec![(*state).into(), count.to_string()])
        .collect::<Vec<_>>();
    out.push_str(&md_table(&["セル状態", "件数"], &count_rows));
    let execution_rows = execution_counts(evidence)
        .iter()
        .map(|((source, execution), count)| {
            vec![(*source).into(), (*execution).into(), count.to_string()]
        })
        .collect::<Vec<_>>();
    out.push_str(&md_table(
        &["証拠リンク source", "実行状態", "件数"],
        &execution_rows,
    ));

    out.push_str("\n## failing-linked\n\n");
    if failing.is_empty() {
        out.push_str("なし。\n");
    } else {
        let rows = failing
            .iter()
            .map(|item| {
                vec![
                    format!("`{}`", item.req),
                    md_escape(&item.cell),
                    item.state.into(),
                    evidence_label(&item.evidence),
                    md_escape(&item.evidence.detail),
                ]
            })
            .collect::<Vec<_>>();
        out.push_str(&md_table(
            &["requirement", "cell", "状態", "証拠", "detail"],
            &rows,
        ));
    }

    out.push_str("\n## 要件の集計\n\n");
    let mut rows = Vec::new();
    for req in requirements {
        rows.push(vec![
            format!("`{}`", req.id),
            req.kind.clone(),
            req.lifecycle.clone(),
            if req.verified {
                "verified".into()
            } else {
                "—".into()
            },
            render_state_counts(req),
            md_escape(&req.summary),
        ]);
    }
    out.push_str(&md_table(
        &[
            "ID",
            "kind",
            "lifecycle",
            "要件 verified",
            "セル状態の内訳",
            "summary",
        ],
        &rows,
    ));

    out.push_str("\n## セル内訳と証拠\n\n");
    for req in requirements {
        out.push_str(&format!("### `{}` {}\n\n", req.id, md_escape(&req.summary)));
        for cell in &req.cells {
            out.push_str(&format!(
                "- `{}` — **{}**\n",
                render_cell(&cell.cell),
                cell.state
            ));
            for i in &cell.evidence {
                let item = &evidence[*i];
                out.push_str(&format!(
                    "  - `{}` {}（in={} out={} obs={} oracle={}）",
                    item.execution.as_str(),
                    evidence_label(item),
                    item.input,
                    item.output,
                    item.obs,
                    item.oracle
                ));
                if !item.ctx.is_empty() {
                    out.push_str(&format!(" ctx={}", render_ctx(&item.ctx)));
                }
                if !item.detail.is_empty() {
                    out.push_str(&format!(" — {}", md_escape(&item.detail)));
                }
                out.push('\n');
            }
        }
        out.push('\n');
    }
    out
}

fn render_state_counts(req: &RequirementResult) -> String {
    let total = req.cells.len();
    req.state_counts
        .iter()
        .map(|(state, count)| format!("{state} {count}/{total}"))
        .collect::<Vec<_>>()
        .join("<br>")
}

fn evidence_label(e: &Evidence) -> String {
    match &e.source {
        EvidenceSource::Test {
            canonical_id,
            file,
            line,
            ..
        } => format!("test `{canonical_id}` (`{file}:{line}`)"),
        EvidenceSource::Suite { suite, case, .. } => format!("suite `{suite}` case `{case}`"),
    }
}

fn render_ctx(ctx: &[(String, Vec<String>)]) -> String {
    ctx.iter()
        .map(|(key, values)| format!("{key}:{}", values.join(",")))
        .collect::<Vec<_>>()
        .join(";")
}

fn render_cell(cell: &BTreeMap<String, String>) -> String {
    if cell.is_empty() {
        return "unrestricted".into();
    }
    cell.iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(";")
}

fn write_junit_cases(out_dir: &Path, junit: &JunitInput) -> Result<PathBuf, String> {
    let out_path = out_dir.join("junit-cases.jsonl");
    let mut lines = vec![json::write_line(&obj(vec![(
        "schema",
        Json::Str("specreqs.junit-cases/1".into()),
    )]))];
    let mut input = vec![
        ("type", Json::Str("input".into())),
        ("path", Json::Str(junit.path.display().to_string())),
        ("cases", num(junit.cases.len())),
    ];
    if let Some(mtime) = junit.mtime_secs {
        input.push(("mtime-secs", num(mtime as usize)));
    }
    lines.push(json::write_line(&obj(input)));
    for case in &junit.cases {
        let mut row = vec![
            ("id", Json::Str(case.canonical_id.clone())),
            ("suite", Json::Str(case.suite.clone())),
            ("case", Json::Str(case.name.clone())),
            ("status", Json::Str(case.status.clone())),
        ];
        if let Some(time) = &case.time {
            row.push(("time", Json::Str(time.clone())));
        }
        lines.push(json::write_line(&obj(row)));
    }
    std::fs::write(&out_path, format!("{}\n", lines.join("\n")))
        .map_err(|e| format!("{}: {e}", out_path.display()))?;
    Ok(out_path)
}

fn input_age(path: &Path) -> Option<Duration> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    SystemTime::now().duration_since(modified).ok()
}

fn mtime_secs(path: &Path) -> Option<u64> {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()?
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs())
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Obj(
        fields
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    )
}

fn num(value: usize) -> Json {
    Json::Num(value as f64)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(execution: Execution, input: &str, oracle: &str) -> Evidence {
        Evidence {
            req: "REQ-X86-9999".into(),
            input: input.into(),
            output: "full".into(),
            obs: "direct".into(),
            oracle: oracle.into(),
            ctx: vec![],
            source: EvidenceSource::Suite {
                suite: "TEST-SINGLESTEP-8088".into(),
                case: "00".into(),
                harness: "sst8088".into(),
            },
            execution,
            detail: String::new(),
        }
    }

    #[test]
    fn derives_positive_and_verified() {
        let point = ev(Execution::Passed, "point", "spec");
        assert_eq!(derive_state("mandatory", &[&point]), POSITIVE_EVIDENCE);
        let exhaustive = ev(Execution::Passed, "exhaustive", "hardware");
        assert_eq!(derive_state("mandatory", &[&exhaustive]), VERIFIED);
        let impl_oracle = ev(Execution::Passed, "exhaustive", "implementation");
        assert_eq!(
            derive_state("mandatory", &[&impl_oracle]),
            POSITIVE_EVIDENCE
        );
    }

    #[test]
    fn failure_wins_over_pass() {
        let pass = ev(Execution::Passed, "point", "spec");
        let fail = ev(Execution::Failed, "point", "spec");
        assert_eq!(derive_state("mandatory", &[&pass, &fail]), FAILING_LINKED);
    }

    #[test]
    fn not_selected_with_pass_does_not_erase_positive_evidence() {
        let pass = ev(Execution::Passed, "point", "spec");
        let absent = ev(Execution::NotSelected, "point", "spec");
        assert_eq!(
            derive_state("mandatory", &[&pass, &absent]),
            POSITIVE_EVIDENCE
        );
        let only_absent = ev(Execution::NotSelected, "point", "spec");
        assert_eq!(derive_state("mandatory", &[&only_absent]), NOT_RUN);
    }

    #[test]
    fn ctx_intersects_only_cell_dimensions() {
        let mut cell = BTreeMap::new();
        cell.insert("widths".to_string(), "16".to_string());
        let ctx = vec![
            ("modes".to_string(), vec!["64".to_string()]),
            (
                "widths".to_string(),
                vec!["16".to_string(), "32".to_string()],
            ),
        ];
        assert!(ctx_matches_cell(&cell, &ctx));
        let disjoint = vec![("widths".to_string(), vec!["8".to_string()])];
        assert!(!ctx_matches_cell(&cell, &disjoint));
    }

    #[test]
    fn sst_uses_latest_full_run_and_rejects_partial() {
        let text = concat!(
            "{\"kind\":\"run\",\"suite\":\"sst8088\",\"max_per_file\":0,\"full\":true}\n",
            "{\"kind\":\"file\",\"suite\":\"sst8088\",\"file\":\"00\",\"moo\":\"2.0\",\"total\":10,\"parsed\":10,\"executed\":10,\"skipped\":0,\"diffs\":0}\n",
            "{\"kind\":\"run\",\"suite\":\"sst8088\",\"max_per_file\":1,\"full\":false}\n",
            "{\"kind\":\"file\",\"suite\":\"sst8088\",\"file\":\"00\",\"moo\":\"2.0\",\"total\":10,\"parsed\":1,\"executed\":1,\"skipped\":0,\"diffs\":1}\n",
        );
        let (data, warnings) = parse_sst(text).unwrap();
        assert!(warnings.is_empty());
        assert_eq!(data.accepted_runs, 1);
        assert_eq!(data.rejected_runs, 1);
        let file = data.files.get(&("sst8088".into(), "00".into())).unwrap();
        assert_eq!(file.executed, 10);
        assert_eq!(file.diffs, 0);
    }

    #[test]
    fn sst_file_record_becomes_pass_or_failure_evidence() {
        let pass_text = concat!(
            "{\"kind\":\"run\",\"suite\":\"sst8088\",\"max_per_file\":0,\"full\":true}\n",
            "{\"kind\":\"file\",\"suite\":\"sst8088\",\"file\":\"00\",\"moo\":\"1.0\",\"total\":10,\"parsed\":10,\"executed\":10,\"skipped\":0,\"diffs\":0}\n",
        );
        let (data, _) = parse_sst(pass_text).unwrap();
        let input = SstInput {
            path: PathBuf::from("test.jsonl"),
            mtime_secs: None,
            data,
        };
        assert_eq!(
            sst_execution(Some(&input), "sst8088", "00").0,
            Execution::Passed
        );

        let fail_text = concat!(
            "{\"kind\":\"run\",\"suite\":\"sst8088\",\"max_per_file\":0,\"full\":true}\n",
            "{\"kind\":\"case\",\"suite\":\"sst8088\",\"id\":\"00#2\",\"file\":\"00\",\"ordinal\":2,\"diffs\":[\"ax exp 1 got 2\"]}\n",
            "{\"kind\":\"file\",\"suite\":\"sst8088\",\"file\":\"00\",\"moo\":\"1.0\",\"total\":10,\"parsed\":10,\"executed\":10,\"skipped\":0,\"diffs\":1}\n",
        );
        let (data, _) = parse_sst(fail_text).unwrap();
        let input = SstInput {
            path: PathBuf::from("test.jsonl"),
            mtime_secs: None,
            data,
        };
        let (execution, detail) = sst_execution(Some(&input), "sst8088", "00");
        assert_eq!(execution, Execution::Failed);
        assert!(detail.contains("00#2"));
        assert!(detail.contains("ax exp 1 got 2"));
    }

    #[test]
    fn rust_module_names_match_target_layout() {
        assert_eq!(
            rust_module_path(&["decode_alu_tests.rs".into()]),
            "decode_alu_tests"
        );
        assert_eq!(
            rust_module_path(&["foo".into(), "bar.rs".into()]),
            "foo::bar"
        );
        assert_eq!(rust_module_path(&["foo".into(), "mod.rs".into()]), "foo");
        assert_eq!(rust_module_path(&["main.rs".into()]), "");
    }
}
