// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 開発作業のコマンド。成果物には含まれず、外部クレートに依存しない。
//!
//! タスクから呼ぶ薄い入口とし、各検査・生成ロジックはサブモジュールへ分離する。

#![forbid(unsafe_code)]

mod check;
mod coverage;
mod dump;
mod gaps;
mod json;
mod matrix;
mod refs;
mod selftest;
mod specreqs;
mod specs;
mod status;
mod testdata;

const USAGE: &str = "\
使い方: devtool <サブコマンド> [引数...]

サブコマンド:
  check                 外部依存・依存規則・cfg・台帳・課題一覧・spec・status・specreqs を検査する
  refs:check            参照資料台帳と出典注記を検査する
  doctor                外部ツールとインストール済み Rust ターゲットの版を表示する
  testdata:fetch        manifest.txt に従い外部テストデータを取得・確認する
  hooks:install         pre-commit フックを .git/hooks/pre-commit に配置する
  status [--dump]       docs/status.md を生成する（--dump で詳細を target/status/ へ出力）
  coverage              命令×テスト層の静的カバレッジを target/status/ へ出力する
  specreqs              仕様要件台帳を検査し traceability.md を再生成する
  specreqs:report [xml] [--sst jsonl] JUnit/SST 実行結果を要件へ連結し target/specreqs/ へ出力する
  specreqs:census       x86map を走査し encoding ごとの decode 有無を出力する
  isagen:dump <isa>     指定 ISA の isagen 生成コードを target/isagen/<isa>/ へ出力する
  test:plan [--filter]  不足ツール・データを報告する（--filter で nextest フィルタ式を出力）
  selftest:compare      ネイティブ基準結果とエミュレーション実行結果を比較する
  selftest:shard        テストバイナリをエミュレーション内で並列分割実行する
  selftest:run          指定コマンドをエミュレーション内で実行しログを保存する
  selftest:summarize    shard 出力を集計しネイティブ基準との対称性を報告する
  matrix:*              12 セル・マトリクスのドライバ（ref/build/run-host/run-emu/compare/cell/status）";

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    let code = match cmd.as_str() {
        "check" => cmd_check(),
        "refs:check" => cmd_refs_check(),
        "doctor" => cmd_doctor(),
        "testdata:fetch" => testdata::cmd_testdata_fetch(&workspace_root()),
        "hooks:install" => cmd_hooks_install(),
        "status" => cmd_status(args.next().as_deref()),
        "coverage" => cmd_coverage(),
        "specreqs" => cmd_specreqs(),
        "specreqs:report" => cmd_specreqs_report(args.collect()),
        "specreqs:census" => cmd_specreqs_census(),
        "test:plan" => cmd_test_plan(args.next().as_deref()),
        "isagen:dump" => cmd_isagen_dump(args.next()),
        "selftest:compare" => selftest::cmd_compare(&args.collect::<Vec<_>>()),
        "selftest:shard" => selftest::cmd_shard(&args.collect::<Vec<_>>()),
        "selftest:run" => selftest::cmd_run(&args.collect::<Vec<_>>()),
        "selftest:summarize" => selftest::cmd_summarize(&args.collect::<Vec<_>>()),
        "matrix:ref" => matrix::cmd_matrix_ref(&args.collect::<Vec<_>>()),
        "matrix:build" => matrix::cmd_matrix_build(&args.collect::<Vec<_>>()),
        "matrix:run-host" => matrix::cmd_matrix_run_host(&args.collect::<Vec<_>>()),
        "matrix:run-emu" => matrix::cmd_matrix_run_emu(&args.collect::<Vec<_>>()),
        "matrix:compare" => matrix::cmd_matrix_compare(&args.collect::<Vec<_>>()),
        "matrix:cell" => matrix::cmd_matrix_cell(&args.collect::<Vec<_>>()),
        "matrix:status" => matrix::cmd_matrix_status(),
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            0
        }
        _ => {
            eprintln!("不明なサブコマンド: {cmd}\n\n{USAGE}");
            2
        }
    };
    std::process::exit(code);
}

/// ワークスペースのルート（`docs/references.md` を持つ祖先）を探す。
pub(crate) fn workspace_root() -> std::path::PathBuf {
    let mut dir = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    loop {
        if dir.join("docs/references.md").exists() {
            return dir;
        }
        match dir.parent() {
            Some(p) => dir = p.to_path_buf(),
            None => return std::path::PathBuf::from("."),
        }
    }
}

/// `dir` 配下の `.rs` ファイルを再帰的に収集する。
pub(crate) fn collect_rs_recursive(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            collect_rs_recursive(&p, out);
        } else if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// `<parent>/<name>.rs` と `<parent>/<name>/**/*.rs` をすべて収集する。
pub(crate) fn module_rs_files(parent: &std::path::Path, name: &str) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    let root_file = parent.join(format!("{name}.rs"));
    if root_file.is_file() {
        files.push(root_file);
    }
    let sub_dir = parent.join(name);
    if sub_dir.is_dir() {
        collect_rs_recursive(&sub_dir, &mut files);
    }
    files.sort();
    files
}

fn cmd_status(arg: Option<&str>) -> i32 {
    let root = workspace_root();
    if arg == Some("--dump") {
        match status::write_dump(&root) {
            Ok(paths) => {
                for path in paths {
                    println!("{}", path.display());
                }
                0
            }
            Err(e) => {
                eprintln!("status --dump: {e}");
                1
            }
        }
    } else if let Some(other) = arg {
        eprintln!("status: 不明な引数 {other}");
        2
    } else {
        match status::write_status(&root) {
            Ok(path) => {
                println!("{}", path.display());
                0
            }
            Err(e) => {
                eprintln!("status: {e}");
                1
            }
        }
    }
}

fn cmd_coverage() -> i32 {
    let root = workspace_root();
    match coverage::write_coverage(&root) {
        Ok(paths) => {
            for path in paths {
                println!("{}", path.display());
            }
            0
        }
        Err(e) => {
            eprintln!("coverage: {e}");
            1
        }
    }
}

fn cmd_specreqs() -> i32 {
    let root = workspace_root();
    match specreqs::run_specreqs(&root) {
        Ok((paths, warnings)) => {
            for warning in warnings {
                eprintln!("specreqs: 警告: {warning}");
            }
            for path in paths {
                println!("{}", path.display());
            }
            0
        }
        Err(e) => {
            eprintln!("specreqs: {e}");
            1
        }
    }
}

fn cmd_specreqs_report(args: Vec<String>) -> i32 {
    let mut positional = Vec::new();
    let mut junit = None;
    let mut sst = None;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "--sst" {
            let Some(path) = iter.next() else {
                eprintln!("specreqs:report: --sst にはパスが必要");
                return 2;
            };
            sst = Some(path);
        } else if let Some(path) = arg.strip_prefix("--sst=") {
            sst = Some(path.to_string());
        } else if arg == "--junit" {
            let Some(path) = iter.next() else {
                eprintln!("specreqs:report: --junit にはパスが必要");
                return 2;
            };
            junit = Some(path);
        } else if let Some(path) = arg.strip_prefix("--junit=") {
            junit = Some(path.to_string());
        } else if arg.starts_with('-') {
            eprintln!("specreqs:report: 不明な引数 {arg}");
            return 2;
        } else {
            positional.push(arg);
        }
    }
    if positional.len() > 2 {
        eprintln!("specreqs:report: 位置引数は [xml] [sst.jsonl] まで");
        return 2;
    }
    if junit.is_none() {
        junit = positional.first().cloned();
    }
    if sst.is_none() {
        sst = positional.get(1).cloned();
    }

    let root = workspace_root();
    match specreqs::run_report(&root, junit.as_deref(), sst.as_deref()) {
        Ok((paths, warnings)) => {
            for warning in warnings {
                eprintln!("specreqs:report: 警告: {warning}");
            }
            for path in paths {
                println!("{}", path.display());
            }
            0
        }
        Err(e) => {
            eprintln!("specreqs:report: {e}");
            1
        }
    }
}

fn cmd_specreqs_census() -> i32 {
    let root = workspace_root();
    match specreqs::run_census(&root) {
        Ok(paths) => {
            for path in paths {
                println!("{}", path.display());
            }
            0
        }
        Err(e) => {
            eprintln!("specreqs:census: {e}");
            1
        }
    }
}

/// `task test:full` / `task test:layer` の前段。重いテストバイナリが
/// 必要とするツールとデータを `polyisa_testkit::reqs` の表で調べ、
/// 揃わないバイナリを「未実行」として stderr に出す。`--filter` を
/// 付けると、外す対象の nextest フィルタ式を stdout に出す
/// （不足がなければ `all()`）。
fn cmd_test_plan(arg: Option<&str>) -> i32 {
    let root = workspace_root();
    let missing = polyisa_testkit::reqs::unavailable(&root);
    for (binary, why) in &missing {
        eprintln!("未実行: {binary}（{why}）");
    }
    if arg == Some("--filter") {
        if missing.is_empty() {
            println!("all()");
        } else {
            let mut bins: Vec<&str> = missing.iter().map(|(b, _)| *b).collect();
            bins.sort_unstable();
            bins.dedup();
            let expr = bins
                .iter()
                .map(|b| format!("binary({b})"))
                .collect::<Vec<_>>()
                .join(" or ");
            println!("not ({expr})");
        }
    }
    0
}

fn cmd_isagen_dump(isa: Option<String>) -> i32 {
    let Some(isa) = isa else {
        eprintln!("使い方: devtool isagen:dump <isa>");
        return 2;
    };
    let root = workspace_root();
    match dump::cmd_isagen_dump(&root, &isa) {
        Ok(paths) => {
            for path in paths {
                println!("{}", path.display());
            }
            0
        }
        Err(e) => {
            eprintln!("isagen:dump: {e}");
            1
        }
    }
}

/// `task check` のうち devtool が担う規則の検査。
fn cmd_check() -> i32 {
    let root = workspace_root();
    let mut failed = false;
    if let Err(e) = check::check_no_external_crates(&root) {
        eprintln!("check: 外部依存の禁止:\n  {e}");
        failed = true;
    }
    if let Err(e) = check::check_dep_rules(&root) {
        eprintln!("check: 依存規則:\n  {e}");
        failed = true;
    }
    if let Err(e) = check::check_cfg_rules(&root) {
        eprintln!("check: cfg の規則:\n  {e}");
        failed = true;
    }
    if let Err(e) = refs::check_refs_full(&root) {
        eprintln!("check: 台帳の検査:\n  {e}");
        failed = true;
    }
    if let Err(e) = gaps::check_issues(&root) {
        eprintln!("check: 横断課題一覧:\n  {e}");
        failed = true;
    }
    if let Err(e) = specs::check_spec_table(&root) {
        eprintln!("check: spec の表:\n  {e}");
        failed = true;
    }
    if let Err(e) = status::check_status_fresh(&root) {
        eprintln!("check: 実装状況:\n  {e}");
        failed = true;
    }
    match specreqs::check_specreqs(&root) {
        Ok(warnings) => {
            for warning in warnings {
                eprintln!("check: 仕様要件台帳: 警告: {warning}");
            }
        }
        Err(e) => {
            eprintln!("check: 仕様要件台帳:\n  {e}");
            failed = true;
        }
    }
    if failed {
        1
    } else {
        println!("check: 問題なし");
        0
    }
}

/// `task refs:check` の実体。台帳の表の書式と参照整合を確かめる。
fn cmd_refs_check() -> i32 {
    let root = workspace_root();
    let count = match refs::check_refs_register(&root) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("refs:check:\n  {e}");
            return 1;
        }
    };
    match refs::check_refs_full(&root) {
        Ok(()) => {
            println!("refs:check: 問題なし（{count} 件）");
            0
        }
        Err(e) => {
            eprintln!("refs:check:\n  {e}");
            1
        }
    }
}

/// 外部ツールとターゲットの有無と版を表示する。失敗しても exit 0。
fn cmd_doctor() -> i32 {
    for tool in [
        "rustc",
        "cargo",
        "go-task",
        "task",
        "cargo-nextest",
        "curl",
        "git",
    ] {
        match std::process::Command::new(tool).arg("--version").output() {
            Ok(out) => {
                let v = String::from_utf8_lossy(&out.stdout);
                let v = v.lines().next().unwrap_or("").trim();
                println!("{tool}: {v}");
            }
            Err(_) => println!("{tool}: 未検出"),
        }
    }
    match std::process::Command::new("rustup")
        .arg("target")
        .arg("list")
        .arg("--installed")
        .output()
    {
        Ok(out) => {
            println!("ターゲット:");
            print!("{}", String::from_utf8_lossy(&out.stdout));
        }
        Err(_) => println!("ターゲット: rustup が見つからない"),
    }
    0
}

/// `.git/hooks/pre-commit` に `task check` を実行するフックを入れる。
fn cmd_hooks_install() -> i32 {
    let hook = workspace_root().join(".git/hooks/pre-commit");
    let body = "#!/bin/sh\n# polyisa: generated by `devtool hooks:install`. Do not use --no-verify.\nset -eu\nif command -v task >/dev/null 2>&1; then\n  task check\nelse\n  go-task check\nfi\n";
    match std::fs::write(&hook, body) {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mut p = std::fs::metadata(&hook)
                    .expect("hook metadata")
                    .permissions();
                p.set_mode(0o755);
                std::fs::set_permissions(&hook, p).expect("hook chmod");
            }
            println!("hooks:install: {} を書き出した", hook.display());
            0
        }
        Err(e) => {
            eprintln!("hooks:install: {e}");
            1
        }
    }
}
