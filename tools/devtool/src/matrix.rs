// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 12 セル・マトリクスのドライバ。
//!
//! セルは ISA レベル(v1..v4)×配置(A/B/C)の直積:
//! - A: host でビルド → polyisa で実行
//! - B: polyisa でビルド → host で実行
//! - C: polyisa でビルドも実行も
//!
//! 台帳 `.local/matrix/cells.tsv` は本ドライバが更新する成果物であり、
//! 人手で編集しない。リファレンスは `.local/matrix/refs/<level>/` に
//! shard 互換レイアウトで置き、生成時の HEAD sha を ref.meta に残す。

use std::path::{Path, PathBuf};

use crate::selftest;

const MATRIX_USAGE: &str = "使い方: devtool matrix:<サブコマンド> [引数...]

サブコマンド:
  matrix:ref <level>        host リファレンスを生成する(v1..v4)
  matrix:build <cell>       emu 内で workspace をビルドする(b-v1 等)
  matrix:run-host <cell>    emu ビルド産物を host で実行する
  matrix:run-emu <cell>     ref ツリーのバイナリを emu で実行する(a/c セル)
  matrix:compare <cell>     host 実行結果をリファレンスと比較する
  matrix:cell <cell>        セル pipeline を一通り実行する
  matrix:status             cells.tsv の内容を表示する";

/// ISA レベルの設定。emu の cpu 指定はテスト実行時に使う。
struct Level {
    name: &'static str,
    target_cpu: &'static str,
    emu_cpu: &'static str,
}

fn level_of(name: &str) -> Option<Level> {
    // v2/v3/v4 の feature 名は run_x86.rs の ISA_V2/V3/V4 に合わせる。
    let v2 = "+cx16,+lahf_lm,+popcnt,+sse3,+ssse3,+sse4_1,+sse4_2";
    let v3f = "+avx,+avx2,+bmi1,+bmi2,+f16c,+fma,+lzcnt,+movbe,+xsave";
    let v4f = "+avx512f,+avx512bw,+avx512cd,+avx512dq,+avx512vl";
    Some(match name {
        "v1" => Level {
            name: "v1",
            target_cpu: "x86-64",
            emu_cpu: "x86:",
        },
        "v2" => Level {
            name: "v2",
            target_cpu: "x86-64-v2",
            emu_cpu: Box::leak(format!("x86:,{v2}").into_boxed_str()),
        },
        "v3" => Level {
            name: "v3",
            target_cpu: "x86-64-v3",
            emu_cpu: Box::leak(format!("x86:,{v2},{v3f}").into_boxed_str()),
        },
        "v4" => Level {
            name: "v4",
            target_cpu: "x86-64-v4",
            emu_cpu: Box::leak(format!("x86:,{v2},{v3f},{v4f}").into_boxed_str()),
        },
        _ => return None,
    })
}

/// セル id(b-v1 等)を配置とレベルに分解する。
fn parse_cell(cell: &str) -> Option<(char, Level)> {
    let (kind, level) = cell.split_once('-')?;
    let k = kind.chars().next()?;
    if !matches!(k, 'a' | 'b' | 'c') || kind.len() != 1 {
        return None;
    }
    Some((k, level_of(level)?))
}

fn matrix_dir(root: &Path) -> PathBuf {
    root.join(".local/matrix")
}

/// レベル別の rustflags。emu 内・host 共通。
fn rustflags(lv: &Level) -> String {
    format!("-C target-cpu={}", lv.target_cpu)
}

/// HEAD の sha。取得できなければ unknown。
fn head_sha(root: &Path) -> String {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(root)
        .output();
    match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => "unknown".to_string(),
    }
}

/// 台帳の1行を更新する(なければ追記)。cell 列が主キー。
fn ledger_update(root: &Path, cell: &str, state: &str, cost_secs: u64, log: &str, note: &str) {
    let dir = matrix_dir(root);
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("cells.tsv");
    let sha = head_sha(root);
    let now = selftest::now_iso();
    let newrow = format!("{cell}\t{state}\t{now}\t{sha}\t{cost_secs}\t{log}\t{note}");
    let mut rows: Vec<String> = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with("cell\t"))
        .map(str::to_string)
        .collect();
    rows.retain(|l| l.split('\t').next() != Some(cell));
    rows.push(newrow);
    rows.sort();
    let mut out = String::from("cell\tstate\tupdated\tcli_sha\tcost_secs\tlog\tnote\n");
    for r in rows {
        out.push_str(&r);
        out.push('\n');
    }
    if let Err(e) = std::fs::write(&path, out) {
        eprintln!("matrix: 台帳を書けない: {e}");
    }
}

/// cargo の artifact json 行からテストバイナリを列挙する。
fn artifacts_from(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(selftest::parse_artifact_line)
        .collect()
}

/// 1 バイナリを host で実行し outdir に .log/.rc を書く。
fn run_binary_host(bin: &str, cwd: &Path, outdir: &Path) -> i32 {
    let name = selftest::basename(bin);
    let log_path = outdir.join(format!("{name}.log"));
    let log = match std::fs::File::create(&log_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("matrix: {name}: ログを作れない: {e}");
            return 2;
        }
    };
    let log_err = match log.try_clone() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("matrix: {name}: ログの複製に失敗: {e}");
            return 2;
        }
    };
    let tmpdir = outdir.join(format!("tmp-{name}"));
    let _ = std::fs::create_dir_all(&tmpdir);
    let st = std::process::Command::new(bin)
        .current_dir(cwd)
        .env("TMPDIR", &tmpdir)
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log_err))
        .status();
    let rc = match st {
        Ok(s) => s.code().unwrap_or(128),
        Err(e) => {
            eprintln!("matrix: {name}: 起動失敗: {e}");
            127
        }
    };
    let _ = std::fs::write(outdir.join(format!("{name}.rc")), format!("{rc}\n"));
    rc
}

/// バイナリ群を host で直列実行する。失敗しても残りを続ける。
fn run_binaries_host(bins: &[(String, String)], outdir: &Path) -> (u64, u64) {
    let _ = std::fs::create_dir_all(outdir);
    let mut done = 0u64;
    let mut failed = 0u64;
    for (bin, cwd) in bins {
        let cwd = if cwd.is_empty() {
            outdir.to_path_buf()
        } else {
            PathBuf::from(cwd)
        };
        let rc = run_binary_host(bin, &cwd, outdir);
        done += 1;
        if rc != 0 {
            failed += 1;
        }
    }
    (done, failed)
}

/// host リファレンスの生成。ビルドから実行まで行う。
pub(crate) fn cmd_matrix_ref(args: &[String]) -> i32 {
    let Some(level) = args.first().and_then(|l| level_of(l)) else {
        eprintln!("{MATRIX_USAGE}");
        return 2;
    };
    let root = crate::workspace_root();
    let mdir = matrix_dir(&root);
    let target = mdir.join(format!("target-ref-{}", level.name));
    let outdir = mdir.join(format!("refs/{}", level.name));
    let t0 = std::time::Instant::now();
    println!(
        "matrix: ref {}: host ビルド({})",
        level.name, level.target_cpu
    );
    let st = std::process::Command::new("cargo")
        .args([
            "test",
            "--workspace",
            "--no-run",
            "--message-format",
            "json",
        ])
        .current_dir(&root)
        .env("RUSTFLAGS", rustflags(&level))
        .env("CARGO_TARGET_DIR", &target)
        .output();
    let out = match st {
        Ok(o) => o,
        Err(e) => {
            eprintln!("matrix: cargo の起動: {e}");
            return 2;
        }
    };
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let build_log = mdir.join(format!("refs/{}/build.log", level.name));
    let _ = std::fs::create_dir_all(&outdir);
    let _ = std::fs::write(&build_log, &text);
    if !out.status.success() {
        eprintln!(
            "matrix: ref ビルド失敗(rc={:?})。{} を参照",
            out.status.code(),
            build_log.display()
        );
        return 1;
    }
    let bins = artifacts_from(&text);
    println!(
        "matrix: ref {}: {} バイナリを host 実行",
        level.name,
        bins.len()
    );
    let (done, failed) = run_binaries_host(&bins, &outdir);
    let cost = t0.elapsed().as_secs();
    let sha = head_sha(&root);
    let meta = format!(
        "level={}\nhead_sha={sha}\ngenerated={}\ntarget_cpu={}\nbinaries={done}\n",
        level.name,
        selftest::now_iso(),
        level.target_cpu
    );
    let _ = std::fs::write(outdir.join("ref.meta"), meta);
    ledger_update(
        &root,
        &format!("ref-{}", level.name),
        if failed == 0 {
            "generated"
        } else {
            "generated-with-failures"
        },
        cost,
        &outdir.display().to_string(),
        &format!("binaries={done} failed={failed}"),
    );
    println!(
        "matrix: ref {} 完了: {done} バイナリ(失敗 {failed})、{cost}s",
        level.name
    );
    0
}

/// emu 内ビルド。B/C セルの前半。
pub(crate) fn cmd_matrix_build(args: &[String]) -> i32 {
    let Some(cell) = args.first() else {
        eprintln!("{MATRIX_USAGE}");
        return 2;
    };
    let Some((kind, level)) = parse_cell(cell) else {
        eprintln!("matrix: セル id が不正: {cell}(b-v1 等)");
        return 2;
    };
    if kind == 'a' {
        eprintln!("matrix: セル A は host でビルドする(matrix:ref と同じ手順)");
        return 2;
    }
    let root = crate::workspace_root();
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let tc = std::env::var("RUSTUP_TOOLCHAIN_DIR")
        .unwrap_or_else(|_| format!("{home}/.rustup/toolchains/stable-x86_64-unknown-linux-gnu"));
    let cli = std::env::var("POLYISA_CLI")
        .map(PathBuf::from)
        .unwrap_or_else(|_| root.join("target/release/polyisa-cli"));
    if !cli.exists() {
        eprintln!(
            "matrix: {} がない(cargo build --release -p polyisa-cli)",
            cli.display()
        );
        return 2;
    }
    let mdir = matrix_dir(&root);
    let cdir = mdir.join(cell);
    let target = mdir.join(format!("target-emu-{cell}"));
    let emu_home = mdir.join(format!("emu-home-{cell}"));
    let cargo_home = mdir.join("emu-cargo-home");
    let tmpdir = cdir.join("tmp");
    for d in [&cdir, &target, &emu_home, &cargo_home, &tmpdir] {
        if let Err(e) = std::fs::create_dir_all(d) {
            eprintln!("matrix: {} を作れない: {e}", d.display());
            return 2;
        }
    }
    let log_path = cdir.join("build.log");
    let log = match std::fs::File::create(&log_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("matrix: ログを作れない: {e}");
            return 2;
        }
    };
    let log_err = match log.try_clone() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("matrix: ログの複製に失敗: {e}");
            return 2;
        }
    };
    let steps = std::env::var("EMU_STEPS").unwrap_or_else(|_| "4000000000000".to_string());
    // ビルドに使う cpu 指定は MATRIX_BUILD_CPU で上書きできる(切り分け用)。
    // 既定は v3 相当: toolchain(cargo/rustc)自体が cpu 分散で AVX/AVX2 を
    // 使うため、成果物レベルに関わらず v1/v2 相当の spec では toolchain が
    // 動かない。成果物の ISA レベルは RUSTFLAGS が保証するので emu spec は
    // これでよい。avx512 は decode 未実装なので v4 にはできない。
    let v3spec = level_of("v3").expect("v3 は常にある").emu_cpu;
    let emu_cpu = std::env::var("MATRIX_BUILD_CPU").unwrap_or_else(|_| v3spec.to_string());
    // ソースはスナップショットに固めてからビルドする。ライブツリーの
    // ままだと開発中の編集と競合して、中途半端な状態をコンパイルし
    // たり cargo の fingerprint が混乱したりする(実害を確認済み)。
    // target/.git/.local は重い・不要なので外す。
    let snap = mdir.join(format!("srcsnap-{cell}"));
    if snap.exists() {
        let _ = std::fs::remove_dir_all(&snap);
    }
    if let Err(e) = std::fs::create_dir_all(&snap) {
        eprintln!("matrix: スナップショットを作れない: {e}");
        return 2;
    }
    let cp = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "tar cf - --exclude=./target --exclude=./.git --exclude=./.local --exclude=./.testdata . | tar xf - -C {}",
            snap.display()
        ))
        .current_dir(&root)
        .output();
    match cp {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            eprintln!(
                "matrix: スナップショットの複製に失敗: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            return 2;
        }
        Err(e) => {
            eprintln!("matrix: スナップショットの複製に失敗: {e}");
            return 2;
        }
    }
    // .testdata は巨大(8GB+)で zoneinfo のハードリンクが tar を
    // 壊すため除外し、実体へのシンボリックリンクで参照する。
    // 読み取り用途(fixture 参照)はこれで足りる。
    let td_link = snap.join(".testdata");
    if !td_link.exists() {
        let _ = std::os::unix::fs::symlink(root.join(".testdata"), &td_link);
    } else if td_link.is_dir() && !td_link.is_symlink() {
        // 実ディレクトリとして部分的に存在する場合(過去の複製等)は、
        // 不足しているトップレベルエントリを実体への symlink で補完する。
        // 受入計測が fixture を snap 経由の相対パスで解決できることが前提。
        if let Ok(rd) = std::fs::read_dir(root.join(".testdata")) {
            for ent in rd.flatten() {
                let name = ent.file_name();
                let dst = td_link.join(&name);
                if !dst.exists() {
                    let _ = std::os::unix::fs::symlink(ent.path(), &dst);
                }
            }
        }
    }
    println!("matrix: {cell}: emu ビルド開始");
    let t0 = std::time::Instant::now();
    let mut cmd = std::process::Command::new(&cli);
    cmd.arg("run")
        .arg("--cpu")
        .arg(&emu_cpu)
        .arg("--env")
        .arg(format!("HOME={}", emu_home.display()))
        .arg("--env")
        .arg(format!("CARGO_HOME={}", cargo_home.display()))
        .arg("--env")
        .arg(format!("PATH={tc}/bin:/usr/bin:/bin"))
        .arg("--env")
        .arg("CARGO_NET_OFFLINE=true")
        .arg("--env")
        // ワンショットビルドでは増分コンパイルの利益がなく、無効化
        // セッションの再帰削除が emu 内で失敗してビルドが死ぬのを
        // 回避する(os error 2 での死亡を確認済み)
        .arg("CARGO_INCREMENTAL=0")
        .arg("--env")
        .arg(format!(
            "CARGO_BUILD_JOBS={}",
            std::env::var("MATRIX_CARGO_JOBS").unwrap_or_else(|_| "2".to_string())
        ))
        .arg("--env")
        .arg(format!("CARGO_TARGET_DIR={}", target.display()))
        .arg("--env")
        .arg(format!("TMPDIR={}", tmpdir.display()))
        .arg("--env")
        .arg(rustflags_env(&level))
        // emu は起動コマンドを PATH 解決しないので絶対パスで渡す。
        // cargo が起動する rustc 等は cargo 自身が toolchain を辿る。
        .arg(format!("{tc}/bin/cargo"))
        .args([
            "test",
            "--workspace",
            "--no-run",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--message-format",
            "json",
        ])
        .current_dir(&snap)
        .env("POLYISA_JIT", "1")
        .env("POLYISA_X86_STEPS", &steps)
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log_err));
    let rc = match cmd.status() {
        Ok(s) => s.code().unwrap_or(128),
        Err(e) => {
            eprintln!("matrix: emu の起動失敗: {e}");
            return 2;
        }
    };
    let cost = t0.elapsed().as_secs();
    ledger_update(
        &root,
        cell,
        if rc == 0 { "build-ok" } else { "build-fail" },
        cost,
        &log_path.display().to_string(),
        &format!("rc={rc}"),
    );
    println!("matrix: {cell}: emu ビルド rc={rc}、{cost}s");
    if rc == 0 { 0 } else { 1 }
}

/// RUSTFLAGS の env 文字列。値に空白を含むので `--env` 1要素で渡す。
fn rustflags_env(level: &Level) -> String {
    format!("RUSTFLAGS={}", rustflags(level))
}

/// emu ビルド産物の host 実行。
/// emu 実行(A/C セル): ref ビルドツリーのバイナリを polyisa 内で並列実行する。
/// タイムアウト付き・再開対応は selftest の shard 機構そのまま。
pub(crate) fn cmd_matrix_run_emu(args: &[String]) -> i32 {
    let Some(cell) = args.first() else {
        eprintln!("{MATRIX_USAGE}");
        return 2;
    };
    let Some((kind, level)) = parse_cell(cell) else {
        eprintln!("matrix: セル id が不正: {cell}");
        return 2;
    };
    if kind != 'a' && kind != 'c' {
        eprintln!("matrix: run-emu は a/c セル用(b は run-host)");
        return 2;
    }
    let root = crate::workspace_root();
    let mdir = matrix_dir(&root);
    // a: ref ツリー(host ビルド済み)。c: emu ビルドツリー(b セルの成果物)。
    let target = if kind == 'c' {
        mdir.join(format!("target-emu-b-{}", level.name))
    } else {
        mdir.join(format!("target-ref-{}", level.name))
    };
    if !target.exists() {
        eprintln!(
            "matrix: {} がない(matrix:ref {} を先に)",
            target.display(),
            level.name
        );
        return 2;
    }
    let cdir = mdir.join(cell);
    let outdir = cdir.join("emu-logs");
    if let Err(e) = std::fs::create_dir_all(&outdir) {
        eprintln!("matrix: {} を作れない: {e}", outdir.display());
        return 2;
    }
    println!("matrix: {cell}: バイナリを列挙中");
    // c セルは b の emu ビルド成果物を測るのが意味論。cargo 再列挙は
    // host 側の unit hash を計算するため emu ビルドの artifact と一致せず、
    // 古い試行の残骸や host 再ビルドを計測してしまう(実害を確認済み)。
    // build.log に記録された真の成果物列を駆動源にする。
    let entries = if cell.starts_with('c') {
        let blog = matrix_dir(&root)
            .join(format!("b-{}", level.name))
            .join("build.log");
        let text = match std::fs::read_to_string(&blog) {
            Ok(t) => t,
            Err(e) => {
                eprintln!(
                    "matrix: {} を読めない: {e}(matrix:build を先に)",
                    blog.display()
                );
                return 2;
            }
        };
        artifacts_from(&text)
    } else {
        match selftest::enumerate_with_env(&root, Some(&rustflags(&level)), Some(&target)) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("matrix: 列挙失敗: {e}");
                return 1;
            }
        }
    };
    if entries.is_empty() {
        eprintln!("matrix: 列挙が空 — ref ビルドが未完の可能性");
        return 1;
    }
    let mut env = selftest::ShardEnv::from_env(&root);
    // テストバイナリは対象レベルの spec で実行するのがセルの意味論。
    // (ビルド時と違い toolchain の cpu 分散は絡まない。std の動的分散は
    // v1 レベルの cpuid に従って退避するはずで、それ自体が検証対象。)
    // MATRIX_RUN_CPU で上書きできる。
    env.cpu = level.emu_cpu.to_string();
    if let Ok(cpu) = std::env::var("MATRIX_RUN_CPU") {
        env.cpu = cpu;
    }
    let jobs: u64 = std::env::var("MATRIX_JOBS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6);
    println!(
        "matrix: {cell}: {} バイナリを emu 実行(jobs={jobs})",
        entries.len()
    );
    let t0 = std::time::Instant::now();
    let rc = selftest::run_parallel_shard(&outdir, jobs, &entries, &env);
    let cost = t0.elapsed().as_secs();
    ledger_update(
        &root,
        cell,
        if rc == 0 {
            "emu-run-done"
        } else {
            "emu-run-error"
        },
        cost,
        &outdir.display().to_string(),
        &format!("binaries={}", entries.len()),
    );
    println!("matrix: {cell}: emu 実行終了、{cost}s");
    rc
}

pub(crate) fn cmd_matrix_run_host(args: &[String]) -> i32 {
    let Some(cell) = args.first() else {
        eprintln!("{MATRIX_USAGE}");
        return 2;
    };
    if parse_cell(cell).is_none() {
        eprintln!("matrix: セル id が不正: {cell}");
        return 2;
    }
    let root = crate::workspace_root();
    let cdir = matrix_dir(&root).join(cell);
    let build_log = cdir.join("build.log");
    let text = match std::fs::read_to_string(&build_log) {
        Ok(t) => t,
        Err(e) => {
            eprintln!(
                "matrix: {} を読めない: {e}(matrix:build を先に)",
                build_log.display()
            );
            return 2;
        }
    };
    let bins = artifacts_from(&text);
    if bins.is_empty() {
        eprintln!("matrix: build.log に artifact がない(ビルド未完の可能性)");
        return 1;
    }
    let outdir = cdir.join("host-logs");
    println!("matrix: {cell}: {} バイナリを host 実行", bins.len());
    let t0 = std::time::Instant::now();
    let (done, failed) = run_binaries_host(&bins, &outdir);
    let cost = t0.elapsed().as_secs();
    ledger_update(
        &root,
        cell,
        if failed == 0 {
            "host-run-ok"
        } else {
            "host-run-failures"
        },
        cost,
        &outdir.display().to_string(),
        &format!("binaries={done} failed={failed}"),
    );
    println!("matrix: {cell}: host 実行 {done} バイナリ(失敗 {failed})、{cost}s");
    0
}

/// host 実行結果とリファレンスの比較。
pub(crate) fn cmd_matrix_compare(args: &[String]) -> i32 {
    let Some(cell) = args.first() else {
        eprintln!("{MATRIX_USAGE}");
        return 2;
    };
    let Some((kind, level)) = parse_cell(cell) else {
        eprintln!("matrix: セル id が不正: {cell}");
        return 2;
    };
    let root = crate::workspace_root();
    let mdir = matrix_dir(&root);
    let refdir = mdir.join(format!("refs/{}", level.name));
    // ref の鮮度警告: HEAD と生成時 sha の差異を検出する。
    if let Ok(meta) = std::fs::read_to_string(refdir.join("ref.meta")) {
        let refsha = meta
            .lines()
            .find_map(|l| l.strip_prefix("head_sha="))
            .unwrap_or("");
        let now = head_sha(&root);
        if !refsha.is_empty() && refsha != now {
            eprintln!(
                "警告: ref {} は {refsha} 生成で HEAD({now}) と異なる — 古い可能性",
                level.name
            );
        }
    }
    let (base, b_inc, b_err) = match selftest::load_shard_dir(&refdir) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("matrix: リファレンスを読めない: {e}");
            return 2;
        }
    };
    let sub = if kind == 'b' { "host-logs" } else { "emu-logs" };
    let run_dir = mdir.join(format!("{cell}/{sub}"));
    let (emu, e_inc, e_err) = match selftest::load_shard_dir(&run_dir) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("matrix: 実行結果を読めない: {e}(matrix:run-host を先に)");
            return 2;
        }
    };
    let (missing, extra, diff) = selftest::compare_sets(&base, &emu);
    println!(
        "matrix: {cell}: 比較 missing={} extra={} diff={}",
        missing.len(),
        extra.len(),
        diff.len()
    );
    // 不完走バイナリ(timeout/crash)由来の missing/diff は emu バグと
    // 確定できないので分別する。テスト鍵は `<binary stem>::<test>` 形。
    let inc_stems: std::collections::HashSet<String> = e_inc
        .iter()
        .map(|n| selftest::strip_hash_suffix(n).to_string())
        .collect();
    let stem_of = |k: &str| k.split("::").next().unwrap_or(k).to_string();
    let real_missing: Vec<&&str> = missing
        .iter()
        .filter(|k| !inc_stems.contains(&stem_of(k)))
        .collect();
    let real_diff: Vec<&&str> = diff
        .iter()
        .filter(|k| !inc_stems.contains(&stem_of(k)))
        .collect();
    let inc_missing = missing.len() - real_missing.len();
    let inc_diff = diff.len() - real_diff.len();
    if inc_missing != 0 || inc_diff != 0 {
        println!("  不完走由来(採点外): missing={inc_missing} diff={inc_diff}");
    }
    println!(
        "  実質: missing={} extra={} diff={}",
        real_missing.len(),
        extra.len(),
        real_diff.len()
    );
    for k in real_missing.iter().take(10) {
        println!("  missing: {k}");
    }
    for k in real_diff.iter().take(10) {
        println!("  diff: {k}");
    }
    if !e_inc.is_empty() {
        println!("  完走しなかったバイナリ: {}", e_inc.len());
        for n in e_inc.iter().take(5) {
            println!("    incomplete: {n}");
        }
    }
    if !e_err.is_empty() {
        println!("  結果を読めなかったバイナリ: {}", e_err.len());
    }
    let _ = (b_inc, b_err);
    // タイムアウト(rc=124)での中断は emu の速度由来のインフラ制約で、
    // 死亡やクラッシュによる中断とは区別する。後者だけを緑の条件に数える。
    let mut timeouts = Vec::new();
    let mut crashes = Vec::new();
    for n in &e_inc {
        let rc = std::fs::read_to_string(run_dir.join(format!("{n}.rc")))
            .ok()
            .and_then(|t| t.trim().trim_start_matches("rc=").parse::<i32>().ok());
        if rc == Some(124) {
            timeouts.push(n.clone());
        } else {
            crashes.push(n.clone());
        }
    }
    if !timeouts.is_empty() {
        println!("  タイムアウト中断(インフラ制約): {}", timeouts.len());
        for n in timeouts.iter().take(5) {
            println!("    timeout: {n}");
        }
    }
    if !crashes.is_empty() {
        println!("  中断(タイムアウト以外 — 要調査): {}", crashes.len());
        for n in crashes.iter().take(5) {
            println!("    crash: {n}");
        }
    }
    let bad = !missing.is_empty() || !diff.is_empty() || !crashes.is_empty();
    let ok = !bad;
    ledger_update(
        &root,
        cell,
        if ok { "green" } else { "red" },
        0,
        &run_dir.display().to_string(),
        &format!(
            "missing={} diff={} crash={} timeout={}",
            missing.len(),
            diff.len(),
            crashes.len(),
            timeouts.len()
        ),
    );
    if ok {
        println!("matrix: {cell}: 緑 — リファレンスと一致");
        0
    } else {
        1
    }
}

/// セルの pipeline 実行。B: build → run-host → compare。
pub(crate) fn cmd_matrix_cell(args: &[String]) -> i32 {
    let Some(cell) = args.first() else {
        eprintln!("{MATRIX_USAGE}");
        return 2;
    };
    let Some((kind, _)) = parse_cell(cell) else {
        eprintln!("matrix: セル id が不正: {cell}");
        return 2;
    };
    let one = vec![cell.clone()];
    match kind {
        'b' => {
            let rc = cmd_matrix_build(&one);
            if rc != 0 {
                return rc;
            }
            let rc = cmd_matrix_run_host(&one);
            if rc != 0 {
                return rc;
            }
            cmd_matrix_compare(&one)
        }
        'a' => {
            let rc = cmd_matrix_run_emu(&one);
            if rc != 0 {
                return rc;
            }
            cmd_matrix_compare(&one)
        }
        'c' => {
            // ビルドは b セルと共有(同一条件の同一成果物)。先に b を
            // 完了させてあることを前提に run-emu → compare だけを回す。
            let target = matrix_dir(&crate::workspace_root()).join(format!(
                "target-emu-b-{}",
                parse_cell(cell).expect("検査済み").1.name
            ));
            if !target.exists() {
                eprintln!(
                    "matrix: c は b のビルドが先(matrix:build b-{} 等)",
                    parse_cell(cell).expect("検査済み").1.name
                );
                return 2;
            }
            let rc = cmd_matrix_run_emu(&one);
            if rc != 0 {
                return rc;
            }
            cmd_matrix_compare(&one)
        }
        _ => 2,
    }
}

/// 台帳の表示。
pub(crate) fn cmd_matrix_status() -> i32 {
    let root = crate::workspace_root();
    let path = matrix_dir(&root).join("cells.tsv");
    match std::fs::read_to_string(&path) {
        Ok(t) => {
            print!("{t}");
            0
        }
        Err(_) => {
            println!("matrix: 台帳はまだない");
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cell_valid() {
        let (k, lv) = parse_cell("b-v1").unwrap();
        assert_eq!(k, 'b');
        assert_eq!(lv.name, "v1");
        assert!(parse_cell("a-v4").is_some());
        assert!(parse_cell("c-v3").is_some());
    }

    #[test]
    fn parse_cell_invalid() {
        assert!(parse_cell("x-v1").is_none());
        assert!(parse_cell("b-v9").is_none());
        assert!(parse_cell("bv1").is_none());
        assert!(parse_cell("bb-v1").is_none());
    }

    #[test]
    fn levels_have_target_cpu() {
        for (name, tc) in [
            ("v1", "x86-64"),
            ("v2", "x86-64-v2"),
            ("v3", "x86-64-v3"),
            ("v4", "x86-64-v4"),
        ] {
            let lv = level_of(name).unwrap();
            assert_eq!(lv.target_cpu, tc);
            assert!(rustflags(&lv).contains(tc));
            assert!(lv.emu_cpu.starts_with("x86:"));
        }
    }

    #[test]
    fn v3_cpu_includes_v2_features() {
        // 累積水準: v3 の emu cpu 指定は v2 の機能を含む。
        let lv = level_of("v3").unwrap();
        for f in ["sse4_1", "popcnt", "avx2", "fma"] {
            assert!(lv.emu_cpu.contains(f), "{} に {f} がない", lv.emu_cpu);
        }
    }

    #[test]
    fn artifacts_parse() {
        // compiler-artifact 形式の行からバイナリを拾う。
        let line = r#"{"reason":"compiler-artifact","executable":"/t/foo-abc","target":{"kind":["lib"]},"manifest_path":"/w/crates/x/Cargo.toml"}"#;
        let got = artifacts_from(line);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "/t/foo-abc");
        assert_eq!(got[0].1, "/w/crates/x");
        // bench kind は除外、artifact 以外の行は無視。
        let bench = r#"{"reason":"compiler-artifact","executable":"/t/b","target":{"kind":["bench"]},"manifest_path":"/w/x/Cargo.toml"}"#;
        assert!(artifacts_from(bench).is_empty());
        assert!(artifacts_from("noise").is_empty());
    }

    #[test]
    fn ledger_roundtrip() {
        // 台帳は cell 列を主キーに更新・ソートされる。
        let dir = std::env::temp_dir().join(format!("matrix-test-{}", std::process::id()));
        let root = dir.join("root");
        std::fs::create_dir_all(root.join("docs")).unwrap();
        std::fs::write(root.join("docs/references.md"), "").unwrap();
        ledger_update(&root, "b-v1", "build-ok", 10, "/log", "n1");
        ledger_update(&root, "b-v1", "green", 20, "/log2", "n2");
        ledger_update(&root, "a-v1", "green", 5, "/log3", "n3");
        let text = std::fs::read_to_string(matrix_dir(&root).join("cells.tsv")).unwrap();
        let rows: Vec<&str> = text.lines().filter(|l| !l.starts_with("cell\t")).collect();
        assert_eq!(rows.len(), 2, "b-v1 は更新で1行のはず: {text}");
        assert!(rows.iter().any(|r| r.starts_with("a-v1\tgreen")));
        assert!(
            rows.iter()
                .any(|r| r.starts_with("b-v1\tgreen\t") && r.contains("/log2"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
