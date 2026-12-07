// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ネイティブ基準結果とエミュレーション実行結果の比較（`selftest:compare`）。
//!
//! テスト件数・成否を `(binary, test)` スキーマで照合し、クラッシュや中断に
//! よる「隠れた失敗」を検出する。
//!
//! - [`TestSet`] は挿入順序を保持する（`load_baseline_text` / `load_shard_dir` は
//!   後勝ちで初回位置を維持、`parse_cargo_test` は先勝ち）。
//! - [`compare_sets`] は `baseline` 側の挿入順（`extra` は `emulated` 側）で差分を返す。
//! - [`classify`] はテスト ID 部分（最初の `::` の後ろ）の先頭一致で oracle 分類を行う。

use std::collections::{HashMap, HashSet};
use std::path::Path;

use super::{basename, read_text};

/// oracle 分類の規則。テスト ID の前方一致で判定する。
/// 1: host CPU direct/self-reference（エミュレーション正しさの第一シグナル）
/// 2: 独立外部ツール oracle（qemu/sde/wasmtime/gdb 等）
/// 3: toolchain-dependent（実行時にコンパイラを起動）
/// 4: nested-emu（現行の規則表では該当なし）
const ORACLE_RULES: &[(&str, usize)] = &[
    ("heavy_diff_", 2),
    ("heavy_oracle_", 2),
    ("heavy_host_wasi", 3),
    ("heavy_program_", 3),
    ("heavy_conformance_", 3),
    ("heavy_jit_diff", 3),
];

fn oracle_class(tid: &str) -> usize {
    for (pat, cls) in ORACLE_RULES {
        if tid.starts_with(pat) {
            return *cls;
        }
    }
    1
}

fn cls_name(cls: usize) -> &'static str {
    match cls {
        1 => "direct",
        2 => "ext-oracle",
        3 => "toolchain",
        _ => "nested",
    }
}

/// 挿入順序付きのテスト結果集合。既存キーへの更新時は初回の挿入位置を保つ。
#[derive(Default)]
pub(crate) struct TestSet {
    order: Vec<String>,
    map: HashMap<String, &'static str>,
}

impl TestSet {
    /// 上書き登録（後勝ち）。
    fn assign(&mut self, key: String, status: &'static str) {
        if !self.map.contains_key(&key) {
            self.order.push(key.clone());
        }
        self.map.insert(key, status);
    }

    /// 初回登録のみ（先勝ち）。
    fn setdefault(&mut self, key: String, status: &'static str) {
        if !self.map.contains_key(&key) {
            self.order.push(key.clone());
            self.map.insert(key, status);
        }
    }

    fn get(&self, key: &str) -> Option<&'static str> {
        self.map.get(key).copied()
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    fn contains(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }
}

/// `test <tid> ... <status>` 行を解析する。
/// `status` の後ろに別出力が続いていても一致とする。
fn parse_test_line(line: &str) -> Option<(&str, &'static str)> {
    let rest = line.strip_prefix("test ")?;
    let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    let after_tid = &rest[end..];
    let after_dots = after_tid.strip_prefix(" ... ")?;
    let status = if after_dots.starts_with("ok") {
        "ok"
    } else if after_dots.starts_with("FAILED") {
        "FAILED"
    } else if after_dots.starts_with("ignored") {
        "ignored"
    } else {
        return None;
    };
    Some((&rest[..end], status))
}

/// `test result: (ok|FAILED). <p> passed; <f> failed; <i> ignored` を解析する。
/// 行中の任意位置に一致する。
fn parse_summary_in(line: &str) -> Option<(u64, u64, u64)> {
    let pos = line.find("test result: ")?;
    let rest = &line[pos + "test result: ".len()..];
    let rest = rest
        .strip_prefix("ok. ")
        .or_else(|| rest.strip_prefix("FAILED. "))?;
    let (p, rest) = take_number(rest)?;
    let rest = rest.strip_prefix(" passed; ")?;
    let (f, rest) = take_number(rest)?;
    let rest = rest.strip_prefix(" failed; ")?;
    let (i, rest) = take_number(rest)?;
    // `<n> ignored` まで一致することを確認する。
    if !rest.starts_with(" ignored") {
        return None;
    }
    Some((p, f, i))
}

fn take_number(s: &str) -> Option<(u64, &str)> {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    let n: u64 = s[..end].parse().ok()?;
    Some((n, &s[end..]))
}

/// `Running ... (<path>)` 行からバイナリパスを取り出す。
/// 最後の括弧組を使い、括弧内に空白を含む場合は一致としない。
fn parse_running_line(line: &str) -> Option<&str> {
    let pos = line.find("Running ")?;
    let rest = &line[pos..];
    let open = rest.rfind('(')?;
    let inner = &rest[open + 1..];
    let close = inner.rfind(')')?;
    let path = &inner[..close];
    if path.is_empty() || path.chars().any(|c: char| c.is_whitespace()) {
        return None;
    }
    Some(path)
}

/// ファイル名末尾の `-<hex16>`（小文字 16 進数 16 桁）を取り除く。
pub(crate) fn strip_hash_suffix(name: &str) -> &str {
    let b = name.as_bytes();
    if b.len() >= 17 && b[b.len() - 17] == b'-' {
        let hex = &b[b.len() - 16..];
        if hex
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
        {
            return &name[..b.len() - 17];
        }
    }
    name
}

/// ネイティブ基準ログを解析する。`Running` 行でバイナリを切り替え、
/// `（binary, test）` に名前空間化する（後勝ち）。
fn load_baseline_text(text: &str) -> TestSet {
    let mut out = TestSet::default();
    let mut cur = "?".to_string();
    for line in text.lines() {
        if let Some(path) = parse_running_line(line) {
            cur = strip_hash_suffix(basename(path)).to_string();
            continue;
        }
        if let Some((tid, status)) = parse_test_line(line) {
            out.assign(format!("{cur}::{tid}"), status);
        }
    }
    out
}

/// `cargo test` の生ログを解析する（単純比較モード用）。
/// テスト行は先勝ちで記録し、戻り値は `（tests, summaries）`。
fn parse_cargo_test(text: &str) -> (TestSet, Vec<(u64, u64, u64)>) {
    let mut tests = TestSet::default();
    let mut summaries = Vec::new();
    for line in text.lines() {
        if let Some((tid, status)) = parse_test_line(line) {
            tests.setdefault(tid.to_string(), status);
        }
        if let Some(s) = parse_summary_in(line) {
            summaries.push(s);
        }
    }
    (tests, summaries)
}

/// shard 出力ディレクトリを読み込む。戻り値は `（tests, incomplete, errors）`。
/// `incomplete` は中断したバイナリ、`errors` は出力なし／起動失敗のバイナリ
/// （いずれもハッシュ付きのファイル名）。
pub(crate) fn load_shard_dir(outdir: &Path) -> Result<(TestSet, Vec<String>, Vec<String>), String> {
    let mut entries: Vec<String> = Vec::new();
    let rd = std::fs::read_dir(outdir).map_err(|e| format!("{e}: {}", outdir.display()))?;
    for ent in rd {
        let ent = ent.map_err(|e| e.to_string())?;
        entries.push(ent.file_name().to_string_lossy().into_owned());
    }
    entries.sort();

    // 同一ファイル名の .rc が複数あるときは最新のものだけを採用する。
    // stem（hash 接尾辞を落とした名前）での重複排除はしない — 同一クレートの
    // lib テストと bin テストは共に `crate-hash` 形で stem が衝突し、
    // 片方（通常は lib 側数百件）が結果から消えるため。再ビルドで hash が
    // 変わった古い結果は extra（採点外）側に出るにとどまる。
    {
        let mut newest: HashMap<String, (String, std::time::SystemTime)> = HashMap::new();
        for rcf in &entries {
            let Some(stem) = rcf.strip_suffix(".rc") else {
                continue;
            };
            let mt = std::fs::metadata(outdir.join(rcf))
                .and_then(|m| m.modified())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            if let Some((_, old)) = newest.get(stem)
                && *old >= mt
            {
                continue;
            }
            newest.insert(stem.to_string(), (rcf.clone(), mt));
        }
        let keep: HashSet<&str> = newest.values().map(|(f, _)| f.as_str()).collect();
        entries.retain(|e| !e.ends_with(".rc") || keep.contains(e.as_str()));
    }

    let mut tests = TestSet::default();
    let mut incomplete = Vec::new();
    let mut errors = Vec::new();
    for rcf in entries {
        let Some(name) = rcf.strip_suffix(".rc") else {
            continue;
        };
        let log = outdir.join(format!("{name}.log"));
        if !log.exists() {
            errors.push(name.to_string());
            continue;
        }
        let raw = std::fs::read(&log).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&raw).replace('\0', "");
        let binname = strip_hash_suffix(name);
        let mut found = false;
        let mut has_summary = false;
        for line in text.lines() {
            if let Some((tid, status)) = parse_test_line(line) {
                tests.assign(format!("{binname}::{tid}"), status);
                found = true;
            }
            if parse_summary_in(line).is_some() {
                has_summary = true;
            }
        }
        if !has_summary {
            // 中断・クラッシュ。「隠れた失敗」として計上する。
            incomplete.push(name.to_string());
        } else if !found && !text.contains("0 passed; 0 failed") {
            // 0 テストのバイナリ（例: 空の unittest）は完走とみなす。
            // テスト行があるはずのバイナリで 1 行も無い場合だけエラーとする。
            errors.push(name.to_string());
        }
    }
    Ok((tests, incomplete, errors))
}

/// `（missing, extra, diff）` を計算する。
/// `missing` / `diff` は `base` 側、`extra` は `emu` 側の挿入順で返す。
pub(crate) fn compare_sets<'a>(
    base: &'a TestSet,
    emu: &'a TestSet,
) -> (Vec<&'a str>, Vec<&'a str>, Vec<&'a str>) {
    let mut missing = Vec::new();
    let mut diff = Vec::new();
    for key in &base.order {
        if !emu.contains(key) {
            missing.push(key.as_str());
        } else if base.get(key) != emu.get(key) {
            diff.push(key.as_str());
        }
    }
    let mut extra = Vec::new();
    for key in &emu.order {
        if !base.contains(key) {
            extra.push(key.as_str());
        }
    }
    (missing, extra, diff)
}

/// oracle 分類ごとにキーを分ける。
/// 最初の `::` の後ろ（テスト ID 部分）に対して前方一致を掛ける。
pub(crate) fn classify<'a>(keys: &[&'a str]) -> [Vec<&'a str>; 5] {
    let mut out: [Vec<&'a str>; 5] = Default::default();
    for k in keys {
        let tid = k.split_once("::").map_or(*k, |(_, t)| t);
        out[oracle_class(tid)].push(k);
    }
    out
}

fn report(name: &str, tests: &TestSet, summaries: &[(u64, u64, u64)]) {
    let tp: u64 = summaries.iter().map(|s| s.0).sum();
    let tf: u64 = summaries.iter().map(|s| s.1).sum();
    let ti: u64 = summaries.iter().map(|s| s.2).sum();
    println!(
        "[{name}] passed={tp} failed={tf} ignored={ti} ids={}",
        tests.len()
    );
}

/// shard 集約モード。成功基準は class1/class2 の不一致ゼロ・
/// incomplete ゼロ・missing ゼロ。
fn shards_mode(base_path: &str, outdir: &str) -> i32 {
    let base_text = match read_text(base_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("compare: {e}");
            return 2;
        }
    };
    let base_t = load_baseline_text(&base_text);
    let (emu_t, incomplete, errors) = match load_shard_dir(Path::new(outdir)) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("compare: {e}");
            return 2;
        }
    };
    println!(
        "[baseline] ids={}  [emulated] ids={} incomplete={} error={}",
        base_t.len(),
        emu_t.len(),
        incomplete.len(),
        errors.len()
    );
    let (missing, extra, diff) = compare_sets(&base_t, &emu_t);

    println!("== oracle 分類ごとの status 不一致 ==");
    let diff_cls = classify(&diff);
    for (cls, items) in diff_cls.iter().enumerate().skip(1) {
        println!("  class{cls}({}): {}", cls_name(cls), items.len());
        for k in items.iter().take(200) {
            println!(
                "    {k}: base={} emu={}",
                base_t.get(k).unwrap(),
                emu_t.get(k).unwrap()
            );
        }
    }

    println!(
        "missing(emu に無い): {} extra: {}",
        missing.len(),
        extra.len()
    );
    for k in missing.iter().take(300) {
        println!("  missing: {k}");
    }
    if !incomplete.is_empty() {
        println!(
            "incomplete(crash/中断で隠れた失敗の可能性): {}",
            incomplete.len()
        );
        for n in incomplete.iter().take(100) {
            println!("  {n}");
        }
    }
    if !errors.is_empty() {
        println!("error(出力なし/起動失敗): {}", errors.len());
        for n in errors.iter().take(100) {
            println!("  {n}");
        }
    }

    let critical = !diff_cls[1].is_empty() || !diff_cls[2].is_empty();
    let ok = !critical && incomplete.is_empty() && missing.is_empty();
    println!("symmetry(class1+2): {}", if ok { "OK" } else { "MISMATCH" });
    if ok { 0 } else { 1 }
}

/// 単純比較モード。baseline 1 つと emulated 任意個を比較する。
fn simple_mode(base_path: &str, emu_paths: &[String]) -> i32 {
    let base_text = match read_text(base_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("compare: {e}");
            return 2;
        }
    };
    let mut emu_texts = Vec::new();
    for path in emu_paths {
        match read_text(path) {
            Ok(t) => emu_texts.push(t),
            Err(e) => {
                eprintln!("compare: {e}");
                return 2;
            }
        }
    }
    compare_simple_text(&base_text, &emu_texts)
}

/// 単純比較の本体。テキストを直接受け取る（`summarize` からの再利用用）。
pub(super) fn compare_simple_text(base_text: &str, emu_texts: &[String]) -> i32 {
    let (base_t, base_s) = parse_cargo_test(base_text);
    report("baseline", &base_t, &base_s);
    let mut emu_tests = TestSet::default();
    let mut emu_summaries = Vec::new();
    for text in emu_texts {
        let (t, s) = parse_cargo_test(text);
        for key in &t.order {
            emu_tests.assign(key.clone(), t.get(key).unwrap());
        }
        emu_summaries.extend(s);
    }
    report("emulated", &emu_tests, &emu_summaries);
    let (missing, extra, diff) = compare_sets(&base_t, &emu_tests);
    println!(
        "missing(emu に無い): {} extra: {}",
        missing.len(),
        extra.len()
    );
    println!("status 不一致: {}", diff.len());
    for k in diff.iter().take(20) {
        println!(
            "  {k}: base={} emu={}",
            base_t.get(k).unwrap(),
            emu_tests.get(k).unwrap()
        );
    }
    for k in missing.iter().take(20) {
        println!("  missing: {k}");
    }
    let ok = missing.is_empty() && extra.is_empty() && diff.is_empty();
    println!("symmetry: {}", if ok { "OK" } else { "MISMATCH" });
    if ok { 0 } else { 1 }
}

const COMPARE_USAGE: &str = "\
使い方:
  devtool selftest:compare <baseline-log> <emulated-log>...        単純比較モード
  devtool selftest:compare --shards <baseline-log> <shard-outdir>  shard 集約モード";

/// `devtool selftest:compare` の入口。
pub(crate) fn cmd_compare(args: &[String]) -> i32 {
    if args.first().map(String::as_str) == Some("--shards") {
        if args.len() != 3 {
            eprintln!("{COMPARE_USAGE}");
            return 2;
        }
        return shards_mode(&args[1], &args[2]);
    }
    if args.len() < 2 {
        eprintln!("{COMPARE_USAGE}");
        return 2;
    }
    simple_mode(&args[0], &args[1..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_line_plain() {
        assert_eq!(
            parse_test_line("test foo::bar ... ok"),
            Some(("foo::bar", "ok"))
        );
        assert_eq!(parse_test_line("test x ... FAILED"), Some(("x", "FAILED")));
        assert_eq!(
            parse_test_line("test x ... ignored"),
            Some(("x", "ignored"))
        );
    }

    #[test]
    fn test_line_corrupted_prefix_does_not_match() {
        // 行崩壊（hi!test ...）は行頭が test でないので無視する。
        assert_eq!(parse_test_line("hi!test foo ... ok"), None);
        assert_eq!(parse_test_line("  test foo ... ok"), None);
    }

    #[test]
    fn test_line_summary_is_not_a_test() {
        assert_eq!(
            parse_test_line("test result: ok. 5 passed; 0 failed; 0 ignored"),
            None
        );
    }

    #[test]
    fn test_line_double_space_does_not_match() {
        // `"test "` の直後が空白なら一致しない。
        assert_eq!(parse_test_line("test  foo ... ok"), None);
    }

    #[test]
    fn test_line_trailing_garbage_is_allowed() {
        // status は行末に固定せず、後続文字があっても一致とする。
        assert_eq!(
            parse_test_line("test foo ... ok\ngarbage"),
            Some(("foo", "ok"))
        );
    }

    #[test]
    fn summary_parse() {
        assert_eq!(
            parse_summary_in("test result: ok. 12 passed; 3 failed; 1 ignored; 0 measured"),
            Some((12, 3, 1))
        );
        assert_eq!(
            parse_summary_in("test result: FAILED. 1 passed; 9 failed; 0 ignored"),
            Some((1, 9, 0))
        );
        assert_eq!(parse_summary_in("no summary here"), None);
    }

    #[test]
    fn running_line_parse() {
        let line = "     Running tests/heavy_diff_sde.rs (target/debug/deps/heavy_diff_sde-e1c19f27e4ab4754)";
        assert_eq!(
            parse_running_line(line),
            Some("target/debug/deps/heavy_diff_sde-e1c19f27e4ab4754")
        );
        assert_eq!(parse_running_line("compiling crate foo"), None);
    }

    #[test]
    fn hash_suffix_strip() {
        assert_eq!(
            strip_hash_suffix("heavy_diff_sde-e1c19f27e4ab4754"),
            "heavy_diff_sde"
        );
        // 大文字 hex は対象外のため剥がさない。
        assert_eq!(
            strip_hash_suffix("heavy_diff_sde-E1C19F27E4AB4754"),
            "heavy_diff_sde-E1C19F27E4AB4754"
        );
        assert_eq!(strip_hash_suffix("plain"), "plain");
        assert_eq!(strip_hash_suffix("short-e1c19f"), "short-e1c19f");
    }

    #[test]
    fn testset_assign_vs_setdefault() {
        let mut t = TestSet::default();
        t.assign("a".to_string(), "ok");
        t.assign("a".to_string(), "FAILED");
        assert_eq!(t.get("a").unwrap(), "FAILED");
        let mut s = TestSet::default();
        s.setdefault("a".to_string(), "ok");
        s.setdefault("a".to_string(), "FAILED");
        assert_eq!(s.get("a").unwrap(), "ok");
    }

    #[test]
    fn baseline_namespacing() {
        let text = "     Running tests/foo.rs (target/debug/deps/foo-0123456789abcdef)\n\
                    test a ... ok\n\
                    test b ... FAILED\n\
                       Running unittests src/lib.rs (target/debug/deps/bar-0123456789abcdef)\n\
                    test c ... ignored\n";
        let t = load_baseline_text(text);
        assert_eq!(t.get("foo::a").unwrap(), "ok");
        assert_eq!(t.get("foo::b").unwrap(), "FAILED");
        assert_eq!(t.get("bar::c").unwrap(), "ignored");
        assert_eq!(t.order, vec!["foo::a", "foo::b", "bar::c"]);
    }

    #[test]
    fn compare_sets_ordering() {
        let mut base = TestSet::default();
        base.assign("a".to_string(), "ok");
        base.assign("b".to_string(), "ok");
        base.assign("c".to_string(), "FAILED");
        let mut emu = TestSet::default();
        emu.assign("b".to_string(), "ok");
        emu.assign("c".to_string(), "ok");
        emu.assign("d".to_string(), "ok");
        let (missing, extra, diff) = compare_sets(&base, &emu);
        assert_eq!(missing, vec!["a"]);
        assert_eq!(extra, vec!["d"]);
        assert_eq!(diff, vec!["c"]);
    }

    #[test]
    fn classify_uses_test_id_prefix() {
        // バイナリ名ではなくテスト ID の前方一致で分類するため、
        // heavy_* バイナリ内でもプレフィックスを持たないテストは class1 になる。
        let keys = vec!["heavy_diff_sde::test_add", "heavy_jit_diff_x::y"];
        let cls = classify(&keys);
        assert_eq!(cls[1].len(), 2);
        let direct = vec!["heavy_prog::heavy_program_run"];
        let cls2 = classify(&direct);
        assert_eq!(cls2[3], vec!["heavy_prog::heavy_program_run"]);
    }
}
