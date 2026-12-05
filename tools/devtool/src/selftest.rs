// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! エミュレーション内セルフテストの結果比較と分割実行。
//!
//! `tools/selftest/compare.py` / `shard-run.sh` の Rust 移植。ネイティブ基準結果と
//! エミュレーション実行結果のテスト件数・成否を (binary, test) スキーマで
//! 比較し、クラッシュ/中断による「隠れた失敗」を検出する。
//!
//! python 版との動作対応の注意:
//! - 挿入順序は python dict の規則を再現する。`load_baseline`/shard は
//!   代入規則(後勝ち・位置は初回)、`parse_cargo_test` は setdefault 規則
//!   (先勝ち)である。
//! - python 版の diff 列挙は set 経由で順序が不定だったが、こちらは
//!   baseline の挿入順で出す。集合としては同じであり、verdict と
//!   分類集計は一致する。
//! - oracle 分類は python 版の規則を忠実に再現しており、テスト id の
//!   前方一致で見るためバイナリ名の heavy_* には乗らない(ほぼ全て
//!   class1 になる python 版の既知の振る舞いをそのまま引き継ぐ)。

use std::collections::HashMap;
use std::path::Path;

/// oracle 分類の規則。テスト id の前方一致。
/// 1: host CPU direct/self-reference(エミュレーション正しさの第一シグナル)
/// 2: 独立外部ツール oracle(qemu/sde/wasmtime/gdb 等)
/// 3: toolchain-dependent(実行時にコンパイラを起動)
/// 4: nested-emu(現行の規則表では class4 に乗るものはない)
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

/// 挿入順序つきのテスト結果集合。python dict の規則を再現する:
/// 既存キーへの代入は値だけを更新し位置は初回のまま。
#[derive(Default)]
pub(crate) struct TestSet {
    order: Vec<String>,
    map: HashMap<String, &'static str>,
}

impl TestSet {
    /// 代入規則(後勝ち)。
    fn assign(&mut self, key: String, status: &'static str) {
        if !self.map.contains_key(&key) {
            self.order.push(key.clone());
        }
        self.map.insert(key, status);
    }

    /// setdefault 規則(先勝ち)。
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

/// `test <tid> ... <status>` 行の解析。python の
/// `^test (\S+) \.\.\. (ok|FAILED|ignored)`(re.M)に対応する。
/// status は行末に固定されず、後ろに何が続いてもよい。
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

/// `test result: (ok|FAILED). <p> passed; <f> failed; <i> ignored` の解析。
/// python 版は行頭固定でなく文字列中の任意位置にマッチする。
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
    // python の正規表現は "(\d+) ignored" までを要求する。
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

/// `Running ... (<path>)` 行からバイナリパスを取り出す。python の
/// `re.search(r"Running .*\((\S+)\)", line)` に対応し、最後の
/// 括弧組を使う。括弧内に空白を含む場合はマッチしない。
fn parse_running_line(line: &str) -> Option<&str> {
    let pos = line.find("Running ")?;
    let rest = &line[pos..];
    let open = rest.rfind('(')?;
    let inner = &rest[open + 1..];
    // python の `(\S+)\)` は貪欲なので最後の `)` に揃う。
    let close = inner.rfind(')')?;
    let path = &inner[..close];
    if path.is_empty() || path.chars().any(|c: char| c.is_whitespace()) {
        return None;
    }
    Some(path)
}

/// ファイル名末尾の `-<hex16>` を落とす。python の
/// `re.sub(r"-[0-9a-f]{16}$", "", name)` に対応(小文字 hex のみ)。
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

pub(crate) fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// native baseline ログの解析。`Running` 行でバイナリが切り替わり、
/// (binary, test) に名前空間化する。代入規則(後勝ち)。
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

/// cargo test の生ログの解析(simple モード用)。テスト行は
/// setdefault 規則(先勝ち)。戻り値は (tests, summaries)。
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

/// shard 出力ディレクトリの読み込み。戻り値は
/// (tests, incomplete, errors)。incomplete は中断したバイナリ、
/// errors は出力なし/起動失敗のバイナリ(いずれもハッシュ付きの名)。
pub(crate) fn load_shard_dir(outdir: &Path) -> Result<(TestSet, Vec<String>, Vec<String>), String> {
    let mut entries: Vec<String> = Vec::new();
    let rd = std::fs::read_dir(outdir).map_err(|e| format!("{e}: {}", outdir.display()))?;
    for ent in rd {
        let ent = ent.map_err(|e| e.to_string())?;
        let name = ent.file_name().to_string_lossy().into_owned();
        entries.push(name);
    }
    entries.sort();

    // 同一ファイル名の rc が複数あるときは最新のものだけを採用する。
    // stem(hash 接尾辞を落とした名前)での dedupe はしない — 同一クレートの
    // lib テストと bin テストは共に `crate-hash` 形で stem が衝突し、
    // 片方(通常は lib 側数百件)が結果から消えるため。再ビルドで hash が
    // 変わった陳腐結果は extra(採点外)側に出るにとどまる。
    {
        let mut newest: std::collections::HashMap<String, (String, std::time::SystemTime)> =
            std::collections::HashMap::new();
        for rcf in &entries {
            if !rcf.ends_with(".rc") {
                continue;
            }
            let stem = rcf[..rcf.len() - 3].to_string();
            let mt = std::fs::metadata(outdir.join(rcf))
                .and_then(|m| m.modified())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            match newest.get(&stem) {
                Some((_, old)) if *old >= mt => {}
                _ => {
                    newest.insert(stem, (rcf.clone(), mt));
                }
            }
        }
        let keep: std::collections::HashSet<&str> =
            newest.values().map(|(f, _)| f.as_str()).collect();
        entries.retain(|e| !e.ends_with(".rc") || keep.contains(e.as_str()));
    }

    let mut tests = TestSet::default();
    let mut incomplete = Vec::new();
    let mut errors = Vec::new();
    for rcf in entries {
        if !rcf.ends_with(".rc") {
            continue;
        }
        let name = &rcf[..rcf.len() - 3];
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
            // 中断・crash。「隠れた失敗」として計上する。
            incomplete.push(name.to_string());
        } else if !found && !text.contains("0 passed; 0 failed") {
            // 0 テストのバイナリ(例: 空の unittest)は完走。テスト行が
            // あるはずのバイナリで無い場合だけエラーとする。
            errors.push(name.to_string());
        }
    }
    Ok((tests, incomplete, errors))
}

/// (missing, extra, diff) の計算。いずれも baseline 側の挿入順で返す
/// (extra だけは emulated 側の挿入順)。python 版は diff の列挙に
/// set を使い順序不定だったが、集合としては同じである。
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

/// oracle 分類ごとにキーを分ける。python 版と同じく最初の `::` の
/// 後ろ(テスト id 部分)に対して前方一致を掛ける。
pub(crate) fn classify<'a>(keys: &[&'a str]) -> [Vec<&'a str>; 5] {
    let mut out: [Vec<&'a str>; 5] = Default::default();
    for k in keys {
        let tid = match k.split_once("::") {
            Some((_, t)) => t,
            None => k,
        };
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

fn read_text(path: &str) -> Result<String, String> {
    let raw = std::fs::read(path).map_err(|e| format!("{e}: {path}"))?;
    Ok(String::from_utf8_lossy(&raw).into_owned())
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

/// 単純比較モード。baseline 1つと emulated 任意個を比較する。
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

/// 単純比較の芯。テキストを直接受け取る(summarize からの再利用用)。
fn compare_simple_text(base_text: &str, emu_texts: &[String]) -> i32 {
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

// --- selftest:run / selftest:summarize ---

const RUN_USAGE: &str = "使い方: devtool selftest:run <log-prefix> -- <command...>

指定コマンドをリリース版 polyisa-cli(JIT 既定有効)配下で実行し、
標準出力を <log-prefix>.log に、実行情報を <log-prefix>.meta に保存する。
x86-64 ホスト専用。

環境変数: POLYISA_CLI / EMU_TARGET_DIR / EMU_HOME / EMU_CARGO_HOME /
EMU_STEPS / EMU_EXTRA_ENV(スペース区切り KEY=VAL)";

/// `devtool selftest:run` の入口。`tools/selftest/run-emulated.sh` の移植。
pub(crate) fn cmd_run(args: &[String]) -> i32 {
    if std::env::consts::ARCH != "x86_64" {
        eprintln!(
            "エラー: エミュレーション内セルフテストは x86-64 ホスト専用(他アーキテクチャは JIT 未対応)"
        );
        return 2;
    }
    // <prefix> -- cmd... の分解。`--` は省略可(sh 版と同じ)。
    let mut pos = args;
    if pos.first().map(String::as_str) == Some("--") {
        pos = &pos[1..];
    }
    let Some(prefix) = pos.first() else {
        eprintln!("{RUN_USAGE}");
        return 2;
    };
    let mut rest = &pos[1..];
    if rest.first().map(String::as_str) == Some("--") {
        rest = &rest[1..];
    }
    if rest.is_empty() {
        eprintln!("{RUN_USAGE}");
        return 2;
    }

    let root = crate::workspace_root();
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let tc = std::env::var("RUSTUP_TOOLCHAIN_DIR")
        .unwrap_or_else(|_| format!("{home}/.rustup/toolchains/stable-x86_64-unknown-linux-gnu"));
    let cli = std::env::var("POLYISA_CLI")
        .map(PathBuf::from)
        .unwrap_or_else(|_| root.join("target/release/polyisa-cli"));
    let target_dir = std::env::var("EMU_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| root.join(".testdata/emu-target"));
    let emu_home = std::env::var("EMU_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| root.join(".testdata/emu-home"));
    let cargo_home = std::env::var("EMU_CARGO_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| root.join(".testdata/emu-cargo-home"));
    let steps = std::env::var("EMU_STEPS").unwrap_or_else(|_| "400000000000".to_string());

    if !cli.exists() {
        eprintln!(
            "エラー: {} が見つからない(cargo build --release -p polyisa-cli でビルドが必要)",
            cli.display()
        );
        return 2;
    }
    for d in [&target_dir, &emu_home, &cargo_home] {
        if let Err(e) = std::fs::create_dir_all(d) {
            eprintln!("selftest:run: {} を作れない: {e}", d.display());
            return 2;
        }
    }

    // meta/log の出力先は sh 版と同じくリポジトリルート基準に解決する
    // (devtool をサブディレクトリから起動しても出力位置が変わらない)。
    let prefix = {
        let p = PathBuf::from(prefix);
        if p.is_absolute() {
            p
        } else {
            crate::workspace_root().join(p)
        }
    };
    // meta ファイルは stdout にも流す(sh 版の tee と同じ)。
    // sh 版の文字列連結と同じにする(with_extension だと prefix 自体の
    // ドットを拡張子と誤認して潰す)。
    let meta_path = PathBuf::from(format!("{}.meta", prefix.display()));
    let log_path = PathBuf::from(format!("{}.log", prefix.display()));
    let mut meta = match std::fs::File::create(&meta_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("selftest:run: {} を作れない: {e}", meta_path.display());
            return 2;
        }
    };
    let log = match std::fs::File::create(&log_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("selftest:run: {} を作れない: {e}", log_path.display());
            return 2;
        }
    };
    let log_err = match log.try_clone() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("selftest:run: log の複製に失敗: {e}");
            return 2;
        }
    };

    use std::io::Write as _;
    let mut meta_line = |line: String| {
        println!("{line}");
        let _ = writeln!(meta, "{line}");
    };
    meta_line(format!("[run-emulated] cmd: {}", rest.join(" ")));
    meta_line(format!("[run-emulated] start: {}", now_iso()));

    let mut cmd = std::process::Command::new(&cli);
    cmd.arg("run")
        .arg("--cpu")
        .arg("x86:,+avx,+avx2,+bmi1,+bmi2,+f16c,+fma,+movbe")
        .arg("--env")
        .arg(format!("HOME={}", emu_home.display()))
        .arg("--env")
        .arg(format!("CARGO_HOME={}", cargo_home.display()))
        .arg("--env")
        .arg(format!("PATH={tc}/bin:/usr/bin:/bin"))
        .arg("--env")
        .arg("CARGO_NET_OFFLINE=true")
        // 入れ子エミュレーション(program 系テスト)が内側でも JIT を
        // 使うように伝播する。ゲスト環境は既定で空なので明示が必要。
        .arg("--env")
        .arg("POLYISA_JIT=1")
        .arg("--env")
        .arg(format!("CARGO_TARGET_DIR={}", target_dir.display()));
    // EMU_EXTRA_ENV はスペース区切り KEY=VAL(sh 版の SC2206 と同じ分割)。
    if let Ok(extra) = std::env::var("EMU_EXTRA_ENV") {
        for kv in extra.split_whitespace() {
            cmd.arg("--env").arg(kv);
        }
    }
    // JIT は cli がホスト側 env の POLYISA_JIT を見る。未設定なら有効化する。
    if std::env::var("POLYISA_JIT").map_or(true, |v| v != "0") {
        cmd.env("POLYISA_JIT", "1");
    }
    cmd.env("POLYISA_X86_STEPS", &steps)
        .args(rest)
        .current_dir(&root)
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log_err));

    let rc = match cmd.status() {
        Ok(st) => st.code().unwrap_or(128),
        Err(e) => {
            eprintln!("selftest:run: 起動失敗: {e}");
            meta_line("[run-emulated] exit=127 end: ".to_string() + &now_iso());
            return 127;
        }
    };
    meta_line(format!("[run-emulated] exit={rc} end: {}", now_iso()));
    rc
}

/// 簡易の ISO タイムスタンプ。sh 版の `date -Is` に合わせて date を
/// spawn し、失敗したときだけ epoch から UTC で自前組み立てに落ちる。
pub(crate) fn now_iso() -> String {
    // sh 版の `date -Is`(ローカルタイム)に合わせるため date を使う。
    // 失敗時は UTC で自前組み立てに落ちる。
    if let Ok(out) = std::process::Command::new("date").arg("-Is").output()
        && out.status.success()
        && let Ok(t) = String::from_utf8(out.stdout)
    {
        let t = t.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86400;
    let tod = secs % 86400;
    let (h, m, sec) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    // グレゴリオ暦の日付を epoch 日から求める(1970-01-01 = 0)。
    let mut y = 1970i64;
    let mut rest = days as i64;
    loop {
        let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let len = if leap { 366 } else { 365 };
        if rest < len {
            break;
        }
        rest -= len;
        y += 1;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let mdays = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut mo = 0usize;
    for (i, &ml) in mdays.iter().enumerate() {
        if rest < ml {
            mo = i + 1;
            break;
        }
        rest -= ml;
    }
    let d = rest + 1;
    // ローカルオフセットは扱わず UTC とする(比較・経過時間の用途に十分)。
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{sec:02}+00:00")
}

const SUMMARIZE_USAGE: &str = "使い方: devtool selftest:summarize <shard-outdir> [native-log]

shard 出力ディレクトリの .rc/.log を集計し、ネイティブ基準との対称性を
報告する。native-log の既定は .local/selftest/native-baseline-full.txt";

/// `devtool selftest:summarize` の入口。`tools/selftest/summarize.sh` の移植。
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
        // 行崩壊(hi!test ...)は行頭が test でないので無視する。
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
        // "test " の直後が空白なら python の \S+ も失敗する。
        assert_eq!(parse_test_line("test  foo ... ok"), None);
    }

    #[test]
    fn test_line_trailing_garbage_is_allowed() {
        // python は status を行末に固定していない。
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
        // 大文字 hex は python の [0-9a-f] に合わないので剥がさない。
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
        // python 版の再現: バイナリ名ではなくテスト id に掛けるため
        // heavy_* バイナリの中身は class1 に落ちる。
        let keys = vec!["heavy_diff_sde::test_add", "heavy_jit_diff_x::y"];
        let cls = classify(&keys);
        assert_eq!(cls[1].len(), 2);
        let direct = vec!["heavy_prog::heavy_program_run"];
        let cls2 = classify(&direct);
        assert_eq!(cls2[3], vec!["heavy_prog::heavy_program_run"]);
    }
}

// --- shard 実行(tools/selftest/shard-run.sh の移植) ---

use crate::json;
use std::path::PathBuf;

/// compiler-artifact の JSON 行からテスト実行可能ファイルの情報を読む。
/// 戻り値は (executable, crate-root)。対象外の行では None。
pub(crate) fn parse_artifact_line(line: &str) -> Option<(String, String)> {
    let v = json::parse(line).ok()?;
    if v.get("reason")?.as_str()? != "compiler-artifact" {
        return None;
    }
    let exe = v.get("executable")?;
    let exe = exe.as_str()?;
    let kinds = v.get("target")?.get("kind")?.as_arr()?;
    if kinds.iter().any(|k| k.as_str() == Some("bench")) {
        return None;
    }
    let mp = v.get("manifest_path")?.as_str()?;
    let root = mp.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    Some((exe.to_string(), root.to_string()))
}

/// `cargo test --workspace --no-run --message-format json` を走らせて
/// テストバイナリを列挙する。
fn enumerate_test_binaries(root: &Path) -> Result<Vec<(String, String)>, String> {
    enumerate_with_env(root, None, None)
}

/// RUSTFLAGS・CARGO_TARGET_DIR を上書きできる列挙。matrix のレベル別
/// ビルドツリーからの列挙に使う。
pub(crate) fn enumerate_with_env(
    root: &Path,
    rustflags: Option<&str>,
    target_dir: Option<&Path>,
) -> Result<Vec<(String, String)>, String> {
    let mut cmd = std::process::Command::new("cargo");
    cmd.args([
        "test",
        "--workspace",
        "--no-run",
        "--message-format",
        "json",
    ])
    .current_dir(root);
    if let Some(rf) = rustflags {
        cmd.env("RUSTFLAGS", rf);
    }
    if let Some(td) = target_dir {
        cmd.env("CARGO_TARGET_DIR", td);
    }
    let out = cmd.output().map_err(|e| format!("cargo の起動: {e}"))?;
    let mut out_pairs = Vec::new();
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(pair) = parse_artifact_line(line) {
            out_pairs.push(pair);
        }
    }
    Ok(out_pairs)
}

/// /proc/meminfo の MemTotal から許容並列数を計算する。
fn mem_cap_jobs(rss_per_job_gib: u64) -> u64 {
    let text = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let total_kib = text
        .lines()
        .find_map(|l| {
            l.strip_prefix("MemTotal:")
                .and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok())
        })
        .unwrap_or(8 * 1024 * 1024);
    let total_gib = total_kib / 1024 / 1024;
    total_gib.checked_div(rss_per_job_gib).unwrap_or(1).max(1)
}

/// shard 実行の設定。env は shell 版の既定を再現する。
#[derive(Clone)]
pub(crate) struct ShardEnv {
    pub(crate) cli: PathBuf,
    pub(crate) cpu: String,
    steps: String,
    timeout_secs: u64,
    toolchain_bin: String,
}

impl ShardEnv {
    pub(crate) fn from_env(root: &Path) -> Self {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let tc = std::env::var("RUSTUP_TOOLCHAIN_DIR").unwrap_or_else(|_| {
            format!("{home}/.rustup/toolchains/stable-x86_64-unknown-linux-gnu")
        });
        ShardEnv {
            cli: root.join("target/release/polyisa-cli"),
            cpu: "x86:,+avx,+avx2,+bmi1,+bmi2,+f16c,+fma,+movbe".to_string(),
            steps: std::env::var("EMU_STEPS").unwrap_or_else(|_| "400000000000".to_string()),
            timeout_secs: std::env::var("SHARD_TIMEOUT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(1800),
            toolchain_bin: format!("{tc}/bin"),
        }
    }
}

/// 1 バイナリを emu で実行し、outdir に .log/.rc を書く。
/// タイムアウトは watchdog スレッドで強制終了する。
fn run_one(bin: &str, cwd: &str, outdir: &Path, env: &ShardEnv) -> i32 {
    let name = basename(bin).to_string();
    let log_path = outdir.join(format!("{name}.log"));
    let log = match std::fs::File::create(&log_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("shard: {name}: ログを作れない: {e}");
            return 2;
        }
    };
    let log_err = match log.try_clone() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("shard: {name}: ログの複製に失敗: {e}");
            return 2;
        }
    };
    // pid 命名の temp dir 衝突を避けるためバイナリごとに TMPDIR を隔離する
    // (shell 版にはなかった改良 — 衝突失敗の実績がある)。
    let tmpdir = outdir.join(format!("tmp-{name}"));
    // emu では guest pid が決定的なので、前回実行の残滓(pid 命名の
    // temp path)が残っているとテストが AlreadyExists で fail する。
    // バイナリごとの隔離に加えて、使用前に空にする。
    let _ = std::fs::remove_dir_all(&tmpdir);
    let _ = std::fs::create_dir_all(&tmpdir);
    let mut cmd = std::process::Command::new(&env.cli);
    cmd.arg("run")
        .arg("--cpu")
        .arg(&env.cpu)
        .arg("--env")
        .arg("HOME=/tmp")
        .arg("--env")
        .arg(format!(
            "PATH={}:/usr/bin:/bin:/usr/sbin:/sbin",
            env.toolchain_bin
        ))
        .arg("--env")
        .arg(format!("TMPDIR={}", tmpdir.display()));
    // AVX-512 の cpu 指定では glibc の EVEX 文字列関数(strlen_evex 等)を
    // 無効化する。ifunc の選択は hwcaps マスクで回避でき、コンパイラ生成
    // コードだけを検証できる(マスク系命令の実装が追いつくまでの措置)。
    if env.cpu.contains("avx512") {
        cmd.arg("--env").arg(
            "GLIBC_TUNABLES=glibc.cpu.hwcaps=-AVX512F,-AVX512BW,-AVX512CD,-AVX512DQ,-AVX512VL",
        );
    }
    cmd.arg(bin)
        .current_dir(if cwd.is_empty() { "." } else { cwd })
        .env("POLYISA_X86_STEPS", &env.steps)
        .env("POLYISA_JIT", "1")
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log_err));
    // メモリ系ノブは opt-in でパススルーする。chain/fuzz の再現実験は
    // cache 不変条件に依存するため無条件には載せない(matrix 経由では
    // 呼び出し側の env に乗っていればそのまま伝わる)。
    for k in ["POLYISA_JIT_BLOCKCAP", "POLYISA_JIT_SECCAP"] {
        if let Ok(v) = std::env::var(k) {
            cmd.env(k, v);
        }
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("shard: {name}: 起動失敗: {e}");
            return 2;
        }
    };
    let start = std::time::Instant::now();
    let budget = std::time::Duration::from_secs(env.timeout_secs);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code().unwrap_or(128),
            Ok(None) => {
                if start.elapsed() > budget {
                    let _ = child.kill();
                    let _ = child.wait();
                    return 124;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => {
                eprintln!("shard: {name}: 待機失敗: {e}");
                return 2;
            }
        }
    }
}

const SHARD_USAGE: &str = "\
使い方: devtool selftest:shard <outdir> [jobs]

ホストでビルドしたテストバイナリをエミュレーション内で並列分割実行する。
<outdir>/<binary>.log / .rc を出力し、.rc が既にあるバイナリは再実行しない
(再開対応)。集計は devtool selftest:compare で行う。

環境変数: EMU_STEPS / SHARD_TIMEOUT / RSS_PER_JOB_GIB";

/// 列挙済みの entries を並列ワーカで emu 実行し outdir に .log/.rc を書く。
/// .rc 済みは飛ばす(再開対応)。matrix の emu 実行でも使う。
pub(crate) fn run_parallel_shard(
    outdir: &Path,
    jobs: u64,
    entries: &[(String, String)],
    env: &ShardEnv,
) -> i32 {
    // 再開対応: .rc 済みを除いた残りを実行する。
    let mut todo = Vec::new();
    for (bin, cwd) in entries {
        if !Path::new(bin).exists() {
            continue;
        }
        let name = basename(bin);
        if outdir.join(format!("{name}.rc")).exists() {
            continue;
        }
        todo.push((bin.clone(), cwd.clone()));
    }
    let total = todo.len();
    println!("shard: {total} 件を実行(済みは省略)");

    let queue = std::sync::Arc::new(std::sync::Mutex::new(
        todo.into_iter().collect::<std::collections::VecDeque<_>>(),
    ));
    let mut handles = Vec::new();
    for _ in 0..jobs.min(total as u64).max(1) {
        let queue = std::sync::Arc::clone(&queue);
        let env = std::sync::Arc::new((*env).clone());
        let outdir = outdir.to_path_buf();
        handles.push(std::thread::spawn(move || {
            loop {
                let item = {
                    let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                    q.pop_front()
                };
                let Some((bin, cwd)) = item else { break };
                let name = basename(&bin).to_string();
                let rc = run_one(&bin, &cwd, &outdir, &env);
                if let Err(e) =
                    std::fs::write(outdir.join(format!("{name}.rc")), format!("rc={rc}\n"))
                {
                    eprintln!("shard: {name}: .rc を書けない: {e}");
                }
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    let done = std::fs::read_dir(outdir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().ends_with(".rc"))
                .count()
        })
        .unwrap_or(0);
    println!("shard: completed {done} / {}", entries.len());
    0
}

/// `devtool selftest:shard` の入口。
pub(crate) fn cmd_shard(args: &[String]) -> i32 {
    // --enumerate-only: 列挙だけを行い実行しない(検証・調査用)。
    if args.first().map(String::as_str) == Some("--enumerate-only") {
        let root = crate::workspace_root();
        return match enumerate_test_binaries(&root) {
            Ok(v) => {
                for (bin, cwd) in v {
                    println!("{bin}\t{cwd}");
                }
                0
            }
            Err(e) => {
                eprintln!("shard: 列挙失敗: {e}");
                1
            }
        };
    }
    let Some(outdir) = args.first() else {
        eprintln!("{SHARD_USAGE}");
        return 2;
    };
    let mut jobs: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(4);
    if jobs == 0 {
        jobs = 4;
    }
    let root = crate::workspace_root();
    let outdir = PathBuf::from(outdir);
    if let Err(e) = std::fs::create_dir_all(&outdir) {
        eprintln!("shard: {outdir:?} を作れない: {e}");
        return 2;
    }
    // 実行時の cwd は crate root に変わるため、TMPDIR 等に使う outdir は
    // 絶対パスに正規化する(相対のままだと crate root からの解釈になる)。
    let outdir = match std::fs::canonicalize(&outdir) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("shard: {outdir:?} を正規化できない: {e}");
            return 2;
        }
    };

    let rss: u64 = std::env::var("RSS_PER_JOB_GIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);
    // 0 は上限なし(メモリを見ない)の意。
    if rss != 0 {
        let cap = mem_cap_jobs(rss);
        if jobs > cap {
            jobs = cap;
        }
    }
    println!("shard: jobs={jobs}");

    // riscv-tests のアーティファクトをホストで事前ビルドする。
    let prebuild = root.join("tools/selftest/prebuild-rv-tests.sh");
    if prebuild.exists() {
        let _ = std::process::Command::new(&prebuild)
            .current_dir(&root)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }

    let env = match std::sync::Arc::new(ShardEnv::from_env(&root)) {
        e if !e.cli.exists() => {
            eprintln!(
                "shard: {} がない(cargo build --release -p polyisa-cli)",
                e.cli.display()
            );
            return 2;
        }
        e => e,
    };

    println!("shard: バイナリを列挙中...");
    let entries = match enumerate_test_binaries(&root) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("shard: 列挙失敗: {e}");
            return 1;
        }
    };
    println!("shard: {} test executables(cargo json)", entries.len());

    run_parallel_shard(&outdir, jobs, &entries, &env)
}

#[cfg(test)]
mod shard_tests {
    use super::*;

    #[test]
    fn artifact_line_parse() {
        let line = r#"{"reason":"compiler-artifact","manifest_path":"/x/crates/bits/Cargo.toml","target":{"kind":["test"],"name":"heavy_diff_sde"},"executable":"/x/target/debug/deps/heavy_diff_sde-0123456789abcdef"}"#;
        assert_eq!(
            parse_artifact_line(line),
            Some((
                "/x/target/debug/deps/heavy_diff_sde-0123456789abcdef".to_string(),
                "/x/crates/bits".to_string()
            ))
        );
    }

    #[test]
    fn artifact_line_rejects() {
        // bench kind は除く。
        let bench = r#"{"reason":"compiler-artifact","manifest_path":"/x/Cargo.toml","target":{"kind":["bench"]},"executable":"/x/b"}"#;
        assert_eq!(parse_artifact_line(bench), None);
        // executable が null なら除く(lib 本体)。
        let lib = r#"{"reason":"compiler-artifact","manifest_path":"/x/Cargo.toml","target":{"kind":["lib"]},"executable":null}"#;
        assert_eq!(parse_artifact_line(lib), None);
        // 関係ない reason は除く。
        let fresh = r#"{"reason":"build-finished","success":true}"#;
        assert_eq!(parse_artifact_line(fresh), None);
    }

    #[test]
    fn artifact_line_broken_json() {
        assert_eq!(parse_artifact_line("not json at all"), None);
        assert_eq!(parse_artifact_line(""), None);
    }
}
