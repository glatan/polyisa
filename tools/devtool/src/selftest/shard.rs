// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! テストバイナリの列挙と並列分割実行（`selftest:shard`）。
//!
//! `cargo test --workspace --no-run --message-format json` でテストバイナリを
//! 列挙し、各バイナリを隔離された `TMPDIR`・タイムアウト付きで並列実行する。
//! `.rc` ファイルが既に存在するバイナリは再実行を省略する（再開対応）。

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::json;

use super::{basename, open_log_pair, toolchain_dir};

/// `compiler-artifact` の JSON 行からテスト実行可能ファイルの情報を読む。
/// 戻り値は `（executable, crate-root）`。対象外の行では `None`。
pub(crate) fn parse_artifact_line(line: &str) -> Option<(String, String)> {
    let v = json::parse(line).ok()?;
    if v.get("reason")?.as_str()? != "compiler-artifact" {
        return None;
    }
    let exe = v.get("executable")?.as_str()?;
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

/// `RUSTFLAGS`・`CARGO_TARGET_DIR` を上書きできるテストバイナリ列挙。
/// `matrix` のレベル別ビルドツリーからの列挙に使う。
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
    let out = cmd
        .output()
        .map_err(|e| format!("cargo の起動に失敗: {e}"))?;
    let mut out_pairs = Vec::new();
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(pair) = parse_artifact_line(line) {
            out_pairs.push(pair);
        }
    }
    Ok(out_pairs)
}

/// `/proc/meminfo` の `MemTotal` から許容並列数を計算する。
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

/// shard 実行の設定。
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
        let tc = toolchain_dir();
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

/// 1 バイナリを emu で実行し、`outdir` に `.log` を書く（`.rc` は呼び出し元が書く）。
/// タイムアウト超過時は子プロセスを強制終了して終了コード 124 を返す。
fn run_one(bin: &str, cwd: &str, outdir: &Path, env: &ShardEnv) -> i32 {
    let name = basename(bin).to_string();
    let log_path = outdir.join(format!("{name}.log"));
    let (log, log_err) = match open_log_pair(&log_path) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("shard: {name}: {e}");
            return 2;
        }
    };
    // PID 命名の temp dir 衝突を避けるため、バイナリごとに TMPDIR を隔離する。
    // emu では guest PID が決定的なので、前回実行の残滓が残っていると
    // テストが AlreadyExists で失敗するため、使用前に空にする。
    let tmpdir = outdir.join(format!("tmp-{name}"));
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
    // AVX-512 の cpu 指定では glibc の EVEX 文字列関数（strlen_evex 等）を
    // 無効化する。ifunc の選択は hwcaps マスクで回避でき、コンパイラ生成
    // コードだけを検証できる。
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
    // キャッシュ不変条件に依存するため無条件には載せない（matrix 経由では
    // 呼び出し側の env に乗っていればそのまま伝わる）。
    for k in ["POLYISA_JIT_BLOCKCAP", "POLYISA_JIT_SECCAP"] {
        if let Ok(v) = std::env::var(k) {
            cmd.env(k, v);
        }
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("shard: {name}: 起動に失敗: {e}");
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
                eprintln!("shard: {name}: 待機に失敗: {e}");
                return 2;
            }
        }
    }
}

const SHARD_USAGE: &str = "\
使い方: devtool selftest:shard <outdir> [jobs]

ホストでビルドしたテストバイナリをエミュレーション内で並列分割実行する。
<outdir>/<binary>.log / .rc を出力し、.rc が既にあるバイナリは再実行しない
（再開対応）。集計は devtool selftest:compare で行う。

環境変数: EMU_STEPS / SHARD_TIMEOUT / RSS_PER_JOB_GIB";

/// 列挙済みの `entries` を並列ワーカーで emu 実行し、`outdir` に `.log`/`.rc` を書く。
/// `.rc` 済みは飛ばす（再開対応）。`matrix` の emu 実行でも使う。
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
    println!("shard: {total} 件を実行（済みは省略）");

    let queue = Arc::new(Mutex::new(todo.into_iter().collect::<VecDeque<_>>()));
    let mut handles = Vec::new();
    for _ in 0..jobs.min(total as u64).max(1) {
        let queue = Arc::clone(&queue);
        let env = Arc::new(env.clone());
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
                    eprintln!("shard: {name}: .rc を書き込めない: {e}");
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
    // --enumerate-only: 列挙だけを行い実行しない（検証・調査用）。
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
                eprintln!("shard: 列挙に失敗: {e}");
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
        eprintln!("shard: {} を作成できない: {e}", outdir.display());
        return 2;
    }
    // 実行時の cwd は crate root に変わるため、TMPDIR 等に使う outdir は
    // 絶対パスに正規化する（相対のままだと crate root からの解釈になる）。
    let outdir = match std::fs::canonicalize(&outdir) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("shard: {} を正規化できない: {e}", outdir.display());
            return 2;
        }
    };

    let rss: u64 = std::env::var("RSS_PER_JOB_GIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);
    // 0 は上限なし（メモリを見ない）の意。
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

    let env = ShardEnv::from_env(&root);
    if !env.cli.exists() {
        eprintln!(
            "shard: {} が見つからない（cargo build --release -p polyisa-cli でビルドが必要）",
            env.cli.display()
        );
        return 2;
    }

    println!("shard: バイナリを列挙中...");
    let entries = match enumerate_test_binaries(&root) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("shard: 列挙に失敗: {e}");
            return 1;
        }
    };
    println!("shard: {} test executables(cargo json)", entries.len());

    run_parallel_shard(&outdir, jobs, &entries, &env)
}

#[cfg(test)]
mod tests {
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
        // executable が null なら除く（lib 本体）。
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
