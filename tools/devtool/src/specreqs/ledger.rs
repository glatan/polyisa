// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 仕様要件台帳 JSONL の読み込みとスキーマ検査。

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::json::{self, Json};
use crate::refs::{self, RegisterEntry};

pub(crate) const REQUIREMENTS_SCHEMA: &str = "specreqs.requirements/1";
pub(crate) const IMPLEMENTATION_SCHEMA: &str = "specreqs.implementation/1";
pub(crate) const ENCODINGS_SCHEMA: &str = "specreqs.encodings/1";
pub(crate) const SUITE_MAP_SCHEMA: &str = "specreqs.suite-map/1";

const KINDS: &[&str] = &[
    "operation",
    "flag",
    "decode-form",
    "addressing",
    "prefix-mode",
    "composition",
    "feature-gate",
    "exception",
    "state",
    "memory",
    "abi",
    "timing",
];
const NORMATIVITIES: &[&str] = &[
    "mandatory",
    "optional",
    "implementation-defined",
    "unspecified",
];
const LIFECYCLES: &[&str] = &["provisional", "active", "superseded", "withdrawn"];
const IMPL_STATUSES: &[&str] = &["implemented", "partial", "missing", "unknown"];
const ENCODING_CLASSES: &[&str] = &[
    "pending",
    "requirementized",
    "out-of-scope",
    "vendor-specific",
    "not-applicable",
];
const DECODE_STATES: &[&str] = &["present", "absent", "conditional"];
const EVIDENCE_IN: &[&str] = &["point", "partition", "exhaustive", "sample"];
const EVIDENCE_OUT: &[&str] = &["full", "partial"];
const EVIDENCE_OBS: &[&str] = &["direct", "indirect"];
const EVIDENCE_ORACLE: &[&str] = &["spec", "hardware", "tool", "implementation"];
const APPLICABILITY_KEYS: &[&str] = &[
    "modes",
    "widths",
    "privilege",
    "vendor",
    "models",
    "extensions",
    "abi",
    "os",
];
const OBSERVABLES: &[&str] = &[
    "gpr",
    "memory",
    "pc",
    "rflags.cf",
    "rflags.of",
    "rflags.sf",
    "rflags.zf",
    "rflags.af",
    "rflags.pf",
    "rflags.df",
    "rflags.if",
    "rflags.tf",
    "rflags.nt",
    "rflags.iopl",
    "rflags.rf",
    "rflags.ac",
    "rflags.id",
    "rflags.vm",
    "rflags.vip",
    "rflags.vif",
    "x87.st",
    "x87.top",
    "x87.tag",
    "x87.status",
    "exception",
];

pub(crate) struct JsonlRow {
    pub(crate) line: usize,
    pub(crate) value: Json,
}

pub(crate) struct JsonlFile {
    pub(crate) path: PathBuf,
    pub(crate) rows: Vec<JsonlRow>,
}

pub(crate) struct Ledger {
    pub(crate) isa: String,
    pub(crate) dir: PathBuf,
    pub(crate) requirements: JsonlFile,
    pub(crate) implementation: JsonlFile,
    pub(crate) encodings: JsonlFile,
    pub(crate) suite_map: JsonlFile,
}

impl Ledger {
    pub(crate) fn requirement(&self, id: &str) -> Option<&Json> {
        self.requirements.rows.iter().find_map(|row| {
            if str_field(&row.value, "id") == Some(id) {
                Some(&row.value)
            } else {
                None
            }
        })
    }

    pub(crate) fn active_requirement(&self, id: &str) -> bool {
        self.requirement(id).and_then(|v| str_field(v, "lifecycle")) == Some("active")
    }

    pub(crate) fn live_requirement(&self, id: &str) -> bool {
        matches!(
            self.requirement(id).and_then(|v| str_field(v, "lifecycle")),
            Some("active" | "provisional")
        )
    }
}

pub(crate) fn load_validated(root: &Path, isa: &str) -> Result<(Ledger, Vec<String>), String> {
    let dir = root.join("docs/specreqs").join(isa);
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let requirements = load_jsonl(
        &dir.join("requirements.jsonl"),
        REQUIREMENTS_SCHEMA,
        &mut errors,
    );
    let implementation = load_jsonl(
        &dir.join("implementation.jsonl"),
        IMPLEMENTATION_SCHEMA,
        &mut errors,
    );
    let encodings = load_jsonl(&dir.join("encodings.jsonl"), ENCODINGS_SCHEMA, &mut errors);
    let suite_map = load_jsonl(&dir.join("suite-map.jsonl"), SUITE_MAP_SCHEMA, &mut errors);
    validate_scopes(&dir.join("scopes.md"), &mut errors);

    let (Some(requirements), Some(implementation), Some(encodings), Some(suite_map)) =
        (requirements, implementation, encodings, suite_map)
    else {
        return Err(errors.join("\n  "));
    };
    let ledger = Ledger {
        isa: isa.to_string(),
        dir,
        requirements,
        implementation,
        encodings,
        suite_map,
    };
    let register = refs::load_register(root).map_err(|e| format!("references.md: {e}"))?;
    validate_ledger(&ledger, &register, &mut errors, &mut warnings);
    if errors.is_empty() {
        Ok((ledger, warnings))
    } else {
        Err(errors.join("\n  "))
    }
}

fn load_jsonl(path: &Path, schema: &str, errors: &mut Vec<String>) -> Option<JsonlFile> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) => {
            errors.push(format!("{}: {e}", path.display()));
            return None;
        }
    };
    let mut lines = text.lines();
    let Some(first) = lines.next() else {
        errors.push(format!("{}: schema 行がない", path.display()));
        return None;
    };
    match json::parse(first) {
        Ok(v) if v.get("schema").and_then(Json::as_str) == Some(schema) && key_count(&v) == 1 => {}
        Ok(_) => errors.push(format!(
            "{}:1: schema は {schema:?} だけを持つオブジェクトであること",
            path.display()
        )),
        Err(e) => errors.push(format!("{}:1: schema 行の JSON: {e}", path.display())),
    }
    let mut rows = Vec::new();
    for (i, line) in text.lines().enumerate().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        match json::parse(line) {
            Ok(value @ Json::Obj(_)) => {
                if let Some(dup) = duplicate_key(&value) {
                    errors.push(format!(
                        "{}:{}: キー {dup:?} が重複している",
                        path.display(),
                        i + 1
                    ));
                }
                if has_empty_string(&value) {
                    errors.push(format!("{}:{}: 空文字列は禁止", path.display(), i + 1));
                }
                rows.push(JsonlRow { line: i + 1, value });
            }
            Ok(_) => errors.push(format!(
                "{}:{}: 行はオブジェクトであること",
                path.display(),
                i + 1
            )),
            Err(e) => errors.push(format!("{}:{}: JSON: {e}", path.display(), i + 1)),
        }
    }
    Some(JsonlFile {
        path: path.to_path_buf(),
        rows,
    })
}

fn validate_ledger(
    ledger: &Ledger,
    register: &BTreeMap<String, RegisterEntry>,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    validate_requirements(ledger, register, errors);
    validate_implementation(ledger, errors);
    validate_encodings(ledger, register, errors, warnings);
    validate_suite_map(ledger, register, errors);
}

fn validate_requirements(
    ledger: &Ledger,
    register: &BTreeMap<String, RegisterEntry>,
    errors: &mut Vec<String>,
) {
    const REQUIRED: &[&str] = &[
        "id",
        "kind",
        "normativity",
        "lifecycle",
        "summary",
        "event",
        "given",
        "then",
        "observables",
        "sources",
    ];
    const ALLOWED: &[&str] = &[
        "id",
        "kind",
        "normativity",
        "lifecycle",
        "summary",
        "applicability",
        "event",
        "given",
        "then",
        "observables",
        "sources",
        "superseded_by",
    ];
    let mut seen = BTreeMap::new();
    for row in &ledger.requirements.rows {
        let at = format!("{}:{}", row_path(&ledger.requirements), row.line);
        check_keys(&row.value, REQUIRED, ALLOWED, &at, errors);
        let Some(id) = req_string(&row.value, "id", &at, errors) else {
            continue;
        };
        if !valid_req_id(id, &ledger.isa) {
            errors.push(format!(
                "{at}: id は REQ-{}-<数字> の形であること",
                ledger.isa.to_uppercase()
            ));
            continue;
        }
        if seen.insert(id.to_string(), row.line).is_some() {
            errors.push(format!("{at}: id {id} が重複している"));
        }
        check_enum(&row.value, "kind", KINDS, &at, errors);
        check_enum(&row.value, "normativity", NORMATIVITIES, &at, errors);
        check_enum(&row.value, "lifecycle", LIFECYCLES, &at, errors);
        for key in ["summary", "event", "given", "then"] {
            req_string(&row.value, key, &at, errors);
        }
        if let Some(app) = row.value.get("applicability") {
            validate_applicability(app, &format!("{at}.applicability"), errors);
        }
        validate_string_set(&row.value, "observables", OBSERVABLES, &at, errors);
        validate_sources(&row.value, register, &at, errors);

        let lifecycle = str_field(&row.value, "lifecycle").unwrap_or("");
        let superseded_by = row.value.get("superseded_by");
        if lifecycle == "superseded" {
            match superseded_by.and_then(Json::as_str) {
                Some(target) if valid_req_id(target, &ledger.isa) => {}
                _ => errors.push(format!("{at}: superseded には superseded_by が必要")),
            }
        } else if superseded_by.is_some() {
            errors.push(format!(
                "{at}: superseded_by は lifecycle=superseded の行だけに書く"
            ));
        }
        if lifecycle == "active" {
            validate_vendor_confirmation(&row.value, register, &at, errors);
        }
    }
}

fn validate_implementation(ledger: &Ledger, errors: &mut Vec<String>) {
    const REQUIRED: &[&str] = &["req", "scope"];
    const ALLOWED: &[&str] = &["req", "scope", "status", "refs", "note", "partial_scope"];
    let mut seen = BTreeSet::new();
    for row in &ledger.implementation.rows {
        let at = format!("{}:{}", row_path(&ledger.implementation), row.line);
        check_keys(&row.value, REQUIRED, ALLOWED, &at, errors);
        let Some(req) = req_string(&row.value, "req", &at, errors) else {
            continue;
        };
        if !seen.insert(req.to_string()) {
            errors.push(format!("{at}: req {req} の行が重複している"));
        }
        if !ledger.active_requirement(req) {
            errors.push(format!(
                "{at}: implementation は lifecycle=active の要件だけを指す（{req}）"
            ));
        }
        check_enum(&row.value, "scope", &["in", "out"], &at, errors);
        let scope = str_field(&row.value, "scope").unwrap_or("");
        let status = str_field(&row.value, "status");
        if scope == "in" && status.is_none() {
            errors.push(format!("{at}: scope=in では status が必要"));
        }
        if let Some(status) = status {
            check_enum_value(status, IMPL_STATUSES, &format!("{at}.status"), errors);
        }
        if status == Some("partial") && row.value.get("partial_scope").is_none() {
            errors.push(format!("{at}: partial には partial_scope が必要"));
        }
        if status != Some("partial") && row.value.get("partial_scope").is_some() {
            errors.push(format!(
                "{at}: partial_scope は status=partial の行だけに書く"
            ));
        }
        if scope == "out"
            && row
                .value
                .get("note")
                .and_then(Json::as_str)
                .is_none_or(str::is_empty)
        {
            errors.push(format!("{at}: scope=out では理由を note に書く"));
        }
        if let Some(refs) = row.value.get("refs") {
            validate_nonempty_strings(refs, &format!("{at}.refs"), errors);
        }
        for key in ["note", "partial_scope"] {
            if let Some(v) = row.value.get(key) {
                nonempty_str(v, &format!("{at}.{key}"), errors);
            }
        }
    }
}

fn validate_encodings(
    ledger: &Ledger,
    register: &BTreeMap<String, RegisterEntry>,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    const REQUIRED: &[&str] = &["key", "class", "sources"];
    const ALLOWED: &[&str] = &[
        "key",
        "class",
        "reqs",
        "decode",
        "decode-note",
        "oracles",
        "sources",
    ];
    let mut keys = BTreeMap::new();
    let mut narrowed = 0usize;
    for row in &ledger.encodings.rows {
        let at = format!("{}:{}", row_path(&ledger.encodings), row.line);
        check_keys(&row.value, REQUIRED, ALLOWED, &at, errors);
        if let Some(key) = row.value.get("key") {
            validate_encoding_key(key, &format!("{at}.key"), errors);
            let canonical = canonical_json(key);
            if keys.insert(canonical, row.line).is_some() {
                errors.push(format!("{at}: encoding key が重複している"));
            }
        }
        check_enum(&row.value, "class", ENCODING_CLASSES, &at, errors);
        let class = str_field(&row.value, "class").unwrap_or("");
        if matches!(class, "out-of-scope" | "not-applicable") {
            narrowed += 1;
        }
        if let Some(decode) = row.value.get("decode") {
            check_enum_value_json(decode, DECODE_STATES, &format!("{at}.decode"), errors);
        }
        if let Some(note) = row.value.get("decode-note") {
            nonempty_str(note, &format!("{at}.decode-note"), errors);
        }
        let reqs = row.value.get("reqs");
        if class == "requirementized" && reqs.and_then(Json::as_arr).is_none_or(|a| a.is_empty()) {
            errors.push(format!(
                "{at}: requirementized には少なくとも一つの要件リンクが必要"
            ));
        }
        let mut has_decode_form = false;
        if let Some(reqs) = reqs {
            validate_nonempty_strings(reqs, &format!("{at}.reqs"), errors);
            if let Some(list) = reqs.as_arr() {
                for req in list.iter().filter_map(Json::as_str) {
                    match ledger.requirement(req) {
                        Some(reqv) if ledger.live_requirement(req) => {
                            if str_field(reqv, "kind") == Some("decode-form") {
                                has_decode_form = true;
                            }
                        }
                        _ => errors.push(format!(
                            "{at}: encodings は active/provisional の要件だけを指す（{req}）"
                        )),
                    }
                }
            }
        }
        if class == "requirementized" && !has_decode_form {
            errors.push(format!(
                "{at}: requirementized は decode-form 要件を少なくとも一つ指す"
            ));
        }
        if let Some(oracles) = row.value.get("oracles") {
            validate_oracles(oracles, &format!("{at}.oracles"), errors);
        }
        validate_sources(&row.value, register, &at, errors);
        if class == "not-applicable" && !has_positive_source(&row.value) {
            errors.push(format!(
                "{at}: not-applicable には positive な source が必要"
            ));
        }
    }
    let total = ledger.encodings.rows.len();
    if total > 0 && narrowed * 2 > total {
        warnings.push(format!(
            "{}: out-of-scope/not-applicable が転記行の過半（{narrowed}/{total}）",
            row_path(&ledger.encodings)
        ));
    }
}

fn validate_suite_map(
    ledger: &Ledger,
    register: &BTreeMap<String, RegisterEntry>,
    errors: &mut Vec<String>,
) {
    const REQUIRED: &[&str] = &["suite", "case", "covers", "ctx"];
    const ALLOWED: &[&str] = &["suite", "case", "covers", "ctx", "note"];
    let mut seen = BTreeSet::new();
    for row in &ledger.suite_map.rows {
        let at = format!("{}:{}", row_path(&ledger.suite_map), row.line);
        check_keys(&row.value, REQUIRED, ALLOWED, &at, errors);
        let suite = req_string(&row.value, "suite", &at, errors);
        let case = req_string(&row.value, "case", &at, errors);
        if let (Some(suite), Some(case)) = (suite, case) {
            if !suite.starts_with("TEST-") {
                errors.push(format!("{at}: suite は TEST- 接頭辞であること"));
            } else if !register
                .get(suite)
                .is_some_and(|entry| entry.uses.iter().any(|u| u == "T"))
            {
                errors.push(format!("{at}: suite {suite} は用途 T の登録が必要"));
            }
            if !seen.insert((suite.to_string(), case.to_string())) {
                errors.push(format!("{at}: suite/case が重複している"));
            }
        }
        if let Some(ctx) = row.value.get("ctx") {
            validate_applicability(ctx, &format!("{at}.ctx"), errors);
        }
        if let Some(note) = row.value.get("note") {
            nonempty_str(note, &format!("{at}.note"), errors);
        }
        let Some(covers) = row.value.get("covers").and_then(Json::as_arr) else {
            errors.push(format!("{at}: covers は配列であること"));
            continue;
        };
        if covers.is_empty() {
            errors.push(format!("{at}: covers は空にできない"));
        }
        for (n, cover) in covers.iter().enumerate() {
            let cat = format!("{at}.covers[{n}]");
            check_keys(
                cover,
                &["req", "in", "out", "obs", "oracle"],
                &["req", "in", "out", "obs", "oracle"],
                &cat,
                errors,
            );
            if let Some(req) = req_string(cover, "req", &cat, errors)
                && !ledger.live_requirement(req)
            {
                errors.push(format!("{cat}: active/provisional の要件ではない {req}"));
            }
            check_enum(cover, "in", EVIDENCE_IN, &cat, errors);
            check_enum(cover, "out", EVIDENCE_OUT, &cat, errors);
            check_enum(cover, "obs", EVIDENCE_OBS, &cat, errors);
            check_enum(cover, "oracle", EVIDENCE_ORACLE, &cat, errors);
        }
    }
}

pub(crate) fn validate_applicability(v: &Json, at: &str, errors: &mut Vec<String>) {
    let Some(keys) = v.keys() else {
        errors.push(format!("{at}: オブジェクトであること"));
        return;
    };
    for key in keys {
        if !APPLICABILITY_KEYS.contains(&key) {
            errors.push(format!("{at}: 未定義の適用条件キー {key:?}"));
        }
    }
    for key in APPLICABILITY_KEYS {
        let Some(values) = v.get(key) else {
            continue;
        };
        let Some(arr) = values.as_arr() else {
            errors.push(format!("{at}.{key}: 配列であること"));
            continue;
        };
        if arr.is_empty() {
            errors.push(format!("{at}.{key}: 空配列は無制限と区別できない"));
        }
        for value in arr {
            match *key {
                "modes" => validate_numeric_choice(
                    value,
                    &[16.0, 32.0, 64.0],
                    &format!("{at}.{key}"),
                    errors,
                ),
                "widths" => validate_numeric_choice(
                    value,
                    &[8.0, 16.0, 32.0, 64.0, 80.0],
                    &format!("{at}.{key}"),
                    errors,
                ),
                "privilege" => validate_string_choice(
                    value,
                    &["cpl0", "cpl3", "hosted-user"],
                    &format!("{at}.{key}"),
                    errors,
                ),
                "vendor" => {
                    validate_string_choice(value, &["intel", "amd"], &format!("{at}.{key}"), errors)
                }
                _ => {
                    if value.as_str().is_none_or(str::is_empty) {
                        errors.push(format!("{at}.{key}: 空でない文字列であること"));
                    }
                }
            }
        }
    }
}

fn validate_encoding_key(v: &Json, at: &str, errors: &mut Vec<String>) {
    const REQUIRED: &[&str] = &["space", "opcode"];
    const ALLOWED: &[&str] = &[
        "space",
        "opcode",
        "group",
        "layer",
        "mandatory-prefix",
        "w",
        "l",
        "modrm",
        "mode",
    ];
    check_keys(v, REQUIRED, ALLOWED, at, errors);
    if v.get("space")
        .and_then(Json::as_str)
        .is_none_or(str::is_empty)
    {
        errors.push(format!("{at}.space: 空でない文字列であること"));
    }
    match v.get("opcode").and_then(Json::as_str) {
        Some(op)
            if op.len() == 2
                && op
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) => {}
        _ => errors.push(format!("{at}.opcode: 2 桁の小文字 16 進文字列であること")),
    }
    if let Some(group) = v.get("group") {
        match group.as_num() {
            Some(n) if n.fract() == 0.0 && (0.0..=7.0).contains(&n) => {}
            _ => errors.push(format!("{at}.group: 0..7 の整数であること")),
        }
    }
    if let Some(layer) = v.get("layer") {
        check_enum_value_json(
            layer,
            &["legacy", "vex", "evex", "xop"],
            &format!("{at}.layer"),
            errors,
        );
    }
    if let Some(pfx) = v.get("mandatory-prefix") {
        check_enum_value_json(
            pfx,
            &["np", "66", "f2", "f3"],
            &format!("{at}.mandatory-prefix"),
            errors,
        );
    }
    for key in ["w", "l", "modrm", "mode"] {
        if let Some(value) = v.get(key) {
            nonempty_str(value, &format!("{at}.{key}"), errors);
        }
    }
}

fn validate_oracles(v: &Json, at: &str, errors: &mut Vec<String>) {
    let Some(items) = v.as_arr() else {
        errors.push(format!("{at}: 配列であること"));
        return;
    };
    for (i, item) in items.iter().enumerate() {
        let oat = format!("{at}[{i}]");
        check_keys(item, &["kind"], &["kind", "version"], &oat, errors);
        let kind = str_field(item, "kind").unwrap_or("");
        check_enum_value(
            kind,
            &["xed", "sde", "sst", "host"],
            &format!("{oat}.kind"),
            errors,
        );
        if matches!(kind, "xed" | "sde")
            && item
                .get("version")
                .and_then(Json::as_str)
                .is_none_or(str::is_empty)
        {
            errors.push(format!("{oat}: {kind} には version が必要"));
        }
    }
}

fn validate_sources(
    row: &Json,
    register: &BTreeMap<String, RegisterEntry>,
    at: &str,
    errors: &mut Vec<String>,
) {
    let Some(sources) = row.get("sources").and_then(Json::as_arr) else {
        errors.push(format!("{at}: sources は配列であること"));
        return;
    };
    if sources.is_empty() {
        errors.push(format!("{at}: sources は空にできない"));
    }
    for (i, source) in sources.iter().enumerate() {
        let sat = format!("{at}.sources[{i}]");
        check_keys(
            source,
            &["spec", "rev", "confirmed"],
            &["spec", "rev", "confirmed", "loc"],
            &sat,
            errors,
        );
        let Some(spec) = req_string(source, "spec", &sat, errors) else {
            continue;
        };
        let Some(entry) = register.get(spec) else {
            errors.push(format!("{sat}: references.md にない spec {spec}"));
            continue;
        };
        if !entry.uses.iter().any(|u| u == "R" || u == "F") {
            errors.push(format!("{sat}: {spec} には要件執筆の用途 R/F がない"));
        }
        if let Some(rev) = req_string(source, "rev", &sat, errors)
            && !rev_matches(&entry.rev, rev)
        {
            errors.push(format!("{sat}: rev {rev:?} は台帳の版表記と一致しない"));
        }
        check_enum(source, "confirmed", &["positive", "silent"], &sat, errors);
        let confirmed = str_field(source, "confirmed").unwrap_or("");
        let loc = source.get("loc");
        if confirmed == "positive" {
            let Some(loc) = loc else {
                errors.push(format!("{sat}: positive には loc が必要"));
                continue;
            };
            validate_loc(loc, &format!("{sat}.loc"), errors);
        } else if confirmed == "silent" && loc.is_some() {
            errors.push(format!("{sat}: silent には loc を書かない"));
        }
    }
}

fn validate_loc(v: &Json, at: &str, errors: &mut Vec<String>) {
    check_keys(
        v,
        &["vol", "page"],
        &["vol", "section", "table", "page", "pdf-page"],
        at,
        errors,
    );
    for key in ["vol", "page"] {
        if v.get(key).and_then(Json::as_str).is_none_or(str::is_empty) {
            errors.push(format!("{at}.{key}: 空でない文字列であること"));
        }
    }
    if v.get("section")
        .and_then(Json::as_str)
        .is_none_or(str::is_empty)
        && v.get("table")
            .and_then(Json::as_str)
            .is_none_or(str::is_empty)
    {
        errors.push(format!("{at}: section/table の少なくとも一方が必要"));
    }
    for key in ["section", "table", "pdf-page"] {
        if let Some(value) = v.get(key) {
            nonempty_str(value, &format!("{at}.{key}"), errors);
        }
    }
}

fn validate_vendor_confirmation(
    row: &Json,
    register: &BTreeMap<String, RegisterEntry>,
    at: &str,
    errors: &mut Vec<String>,
) {
    let mut intel = false;
    let mut amd = false;
    if let Some(sources) = row.get("sources").and_then(Json::as_arr) {
        for source in sources {
            let Some(spec) = source.get("spec").and_then(Json::as_str) else {
                continue;
            };
            if !matches!(
                source.get("confirmed").and_then(Json::as_str),
                Some("positive" | "silent")
            ) {
                continue;
            }
            let issuer = register
                .get(spec)
                .map(|entry| entry.issuer.as_str())
                .unwrap_or("");
            if issuer.contains("Intel") {
                intel = true;
            }
            if issuer.contains("AMD") || issuer.contains("Advanced Micro Devices") {
                amd = true;
            }
        }
    }
    let vendor_filter: Vec<&str> = row
        .get("applicability")
        .and_then(|a| a.get("vendor"))
        .and_then(Json::as_arr)
        .map(|a| a.iter().filter_map(Json::as_str).collect())
        .unwrap_or_default();
    let need_intel = vendor_filter.is_empty() || vendor_filter.contains(&"intel");
    let need_amd = vendor_filter.is_empty() || vendor_filter.contains(&"amd");
    if need_intel && !intel {
        errors.push(format!(
            "{at}: active には Intel 側の positive/silent 確認が必要"
        ));
    }
    if need_amd && !amd {
        errors.push(format!(
            "{at}: active には AMD 側の positive/silent 確認が必要"
        ));
    }
}

fn validate_scopes(path: &Path, errors: &mut Vec<String>) {
    let Ok(text) = std::fs::read_to_string(path) else {
        errors.push(format!("{}: scopes.md がない", path.display()));
        return;
    };
    let mut current: Option<(usize, Vec<&str>)> = None;
    let mut sections = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.starts_with("## ") {
            if let Some(section) = current.take() {
                sections.push(section);
            }
            if !line.starts_with("## scope:") {
                errors.push(format!(
                    "{}:{}: 2 次見出しは `## scope:<id>` の形であること",
                    path.display(),
                    i + 1
                ));
            }
            current = Some((i + 1, Vec::new()));
        } else if let Some((_, lines)) = &mut current {
            lines.push(line);
        }
    }
    if let Some(section) = current {
        sections.push(section);
    }
    for (line, lines) in sections {
        for label in ["宣言", "資料", "チェックリスト", "監査", "レビュー"] {
            let marker = format!("- {label}:");
            if !lines.iter().any(|l| l.trim_start().starts_with(&marker)) {
                errors.push(format!(
                    "{}:{}: scope に `{marker}` がない",
                    path.display(),
                    line
                ));
            }
        }
    }
}

fn valid_req_id(id: &str, isa: &str) -> bool {
    let prefix = format!("REQ-{}-", isa.to_uppercase());
    let Some(digits) = id.strip_prefix(&prefix) else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn rev_matches(ledger_rev: &str, source_rev: &str) -> bool {
    if ledger_rev == source_rev {
        return true;
    }
    ledger_rev.split('/').any(|part| {
        let part = part.trim();
        part == source_rev
            || part
                .split_once('（')
                .is_some_and(|(rev, _)| rev.trim() == source_rev)
    })
}

fn has_positive_source(row: &Json) -> bool {
    row.get("sources")
        .and_then(Json::as_arr)
        .is_some_and(|sources| {
            sources
                .iter()
                .any(|s| s.get("confirmed").and_then(Json::as_str) == Some("positive"))
        })
}

pub(crate) fn str_field<'a>(v: &'a Json, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Json::as_str)
}

pub(crate) fn canonical_json(v: &Json) -> String {
    match v {
        Json::Obj(kv) => {
            let mut sorted = kv.clone();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            let inner = sorted
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}:{}",
                        json::write_line(&Json::Str(k.clone())),
                        canonical_json(v)
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!("{{{inner}}}")
        }
        Json::Arr(items) => format!(
            "[{}]",
            items
                .iter()
                .map(canonical_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        _ => json::write_line(v),
    }
}

fn key_count(v: &Json) -> usize {
    v.keys().map_or(0, |keys| keys.len())
}

fn has_empty_string(v: &Json) -> bool {
    match v {
        Json::Str(s) => s.is_empty(),
        Json::Arr(items) => items.iter().any(has_empty_string),
        Json::Obj(kv) => kv
            .iter()
            .any(|(key, value)| key.is_empty() || has_empty_string(value)),
        _ => false,
    }
}

fn duplicate_key(v: &Json) -> Option<String> {
    match v {
        Json::Obj(kv) => {
            let mut seen = BTreeSet::new();
            for (key, value) in kv {
                if !seen.insert(key) {
                    return Some(key.clone());
                }
                if let Some(dup) = duplicate_key(value) {
                    return Some(dup);
                }
            }
            None
        }
        Json::Arr(items) => items.iter().find_map(duplicate_key),
        _ => None,
    }
}

fn check_keys(v: &Json, required: &[&str], allowed: &[&str], at: &str, errors: &mut Vec<String>) {
    let Some(keys) = v.keys() else {
        errors.push(format!("{at}: オブジェクトであること"));
        return;
    };
    for key in required {
        if !keys.contains(key) {
            errors.push(format!("{at}: 必須キー {key:?} がない"));
        }
    }
    for key in keys {
        if !allowed.contains(&key) {
            errors.push(format!("{at}: 追加キー {key:?} は禁止"));
        }
    }
}

fn req_string<'a>(v: &'a Json, key: &str, at: &str, errors: &mut Vec<String>) -> Option<&'a str> {
    match v.get(key).and_then(Json::as_str) {
        Some(s) if !s.is_empty() => Some(s),
        _ => {
            errors.push(format!("{at}.{key}: 空でない文字列であること"));
            None
        }
    }
}

fn nonempty_str(v: &Json, at: &str, errors: &mut Vec<String>) {
    if v.as_str().is_none_or(str::is_empty) {
        errors.push(format!("{at}: 空でない文字列であること"));
    }
}

fn validate_nonempty_strings(v: &Json, at: &str, errors: &mut Vec<String>) {
    let Some(items) = v.as_arr() else {
        errors.push(format!("{at}: 配列であること"));
        return;
    };
    for (i, item) in items.iter().enumerate() {
        if item.as_str().is_none_or(str::is_empty) {
            errors.push(format!("{at}[{i}]: 空でない文字列であること"));
        }
    }
}

fn validate_string_set(v: &Json, key: &str, allowed: &[&str], at: &str, errors: &mut Vec<String>) {
    let Some(items) = v.get(key).and_then(Json::as_arr) else {
        errors.push(format!("{at}.{key}: 配列であること"));
        return;
    };
    if items.is_empty() {
        errors.push(format!("{at}.{key}: 空配列は禁止"));
    }
    for item in items {
        match item.as_str() {
            Some(s) if allowed.contains(&s) => {}
            _ => errors.push(format!(
                "{at}.{key}: 未定義の観測点 {:?}",
                item.as_str().unwrap_or("<非文字列>")
            )),
        }
    }
}

fn check_enum(v: &Json, key: &str, allowed: &[&str], at: &str, errors: &mut Vec<String>) {
    if let Some(value) = v.get(key) {
        check_enum_value_json(value, allowed, &format!("{at}.{key}"), errors);
    }
}

fn check_enum_value_json(v: &Json, allowed: &[&str], at: &str, errors: &mut Vec<String>) {
    match v.as_str() {
        Some(s) => check_enum_value(s, allowed, at, errors),
        None => errors.push(format!("{at}: 文字列であること")),
    }
}

fn check_enum_value(value: &str, allowed: &[&str], at: &str, errors: &mut Vec<String>) {
    if !allowed.contains(&value) {
        errors.push(format!(
            "{at}: 未定義の値 {value:?}（許可: {}）",
            allowed.join("/")
        ));
    }
}

fn validate_numeric_choice(v: &Json, allowed: &[f64], at: &str, errors: &mut Vec<String>) {
    match v.as_num() {
        Some(n) if allowed.contains(&n) => {}
        _ => errors.push(format!(
            "{at}: 許可値は {}",
            allowed
                .iter()
                .map(|n| format!("{}", *n as u32))
                .collect::<Vec<_>>()
                .join("/")
        )),
    }
}

fn validate_string_choice(v: &Json, allowed: &[&str], at: &str, errors: &mut Vec<String>) {
    match v.as_str() {
        Some(s) if allowed.contains(&s) => {}
        _ => errors.push(format!("{at}: 許可値は {}", allowed.join("/"))),
    }
}

fn row_path(file: &JsonlFile) -> String {
    file.path.display().to_string()
}

pub(crate) fn evidence_vocab() -> (
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
) {
    (EVIDENCE_IN, EVIDENCE_OUT, EVIDENCE_OBS, EVIDENCE_ORACLE)
}

pub(crate) fn applicability_keys() -> &'static [&'static str] {
    APPLICABILITY_KEYS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revision_matching_supports_volume_entries() {
        let ledger = "Vol.1 Rev 3.25（2026-05）/ Vol.3 Rev 3.39（2026-10）";
        assert!(rev_matches(ledger, "Vol.1 Rev 3.25"));
        assert!(rev_matches(ledger, "Vol.3 Rev 3.39"));
        assert!(!rev_matches(ledger, "Vol.2 Rev 3.46"));
    }

    #[test]
    fn requirement_id_shape() {
        assert!(valid_req_id("REQ-X86-0001", "x86"));
        assert!(valid_req_id("REQ-X86-1", "x86"));
        assert!(valid_req_id("REQ-X86-999999999999999999", "x86"));
        assert!(!valid_req_id("REQ-X86-", "x86"));
        assert!(!valid_req_id("REQ-A64-0001", "x86"));
    }
}
