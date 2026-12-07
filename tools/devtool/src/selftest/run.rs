// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 単発コマンドのエミュレーション実行（`selftest:run`）。
//!
//! 指定コマンドをリリース版 `polyisa-cli`（JIT 既定有効）配下で実行し、
//! 標準出力・標準エラーを `<log-prefix>.log` に、実行情報を `<log-prefix>.meta` に保存する。

use std::io::Write as _;
use std::path::PathBuf;

use super::{now_iso, open_log_pair, toolchain_dir};

const RUN_USAGE: &str = "使い方: devtool selftest:run <log-prefix> -- <command...>

指定コマンドをリリース版 polyisa-cli（JIT 既定有効）配下で実行し、
標準出力を <log-prefix>.log に、実行情報を <log-prefix>.meta に保存する。
x86-64 ホスト専用。

環境変数: POLYISA_CLI / EMU_TARGET_DIR / EMU_HOME / EMU_CARGO_HOME /
EMU_STEPS / EMU_EXTRA_ENV（空白区切りの KEY=VAL）";

/// `devtool selftest:run` の入口。
pub(crate) fn cmd_run(args: &[String]) -> i32 {
    if std::env::consts::ARCH != "x86_64" {
        eprintln!(
            "エラー: エミュレーション内セルフテストは x86-64 ホスト専用（他アーキテクチャは JIT 未対応）"
        );
        return 2;
    }
    // `<prefix> -- <command...>` を分解する（`--` は省略可）。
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
    let tc = toolchain_dir();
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
            "エラー: {} が見つからない（cargo build --release -p polyisa-cli でビルドが必要）",
            cli.display()
        );
        return 2;
    }
    for d in [&target_dir, &emu_home, &cargo_home] {
        if let Err(e) = std::fs::create_dir_all(d) {
            eprintln!("selftest:run: {} を作成できない: {e}", d.display());
            return 2;
        }
    }

    // meta/log の出力先はリポジトリルート基準に解決する
    // （devtool をサブディレクトリから起動しても出力位置が変わらない）。
    let prefix = {
        let p = PathBuf::from(prefix);
        if p.is_absolute() { p } else { root.join(p) }
    };
    // 文字列連結で拡張子を付ける（with_extension だと prefix 自体のドットを誤認する）。
    let meta_path = PathBuf::from(format!("{}.meta", prefix.display()));
    let log_path = PathBuf::from(format!("{}.log", prefix.display()));
    let mut meta = match std::fs::File::create(&meta_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("selftest:run: {} を作成できない: {e}", meta_path.display());
            return 2;
        }
    };
    let (log, log_err) = match open_log_pair(&log_path) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("selftest:run: {e}");
            return 2;
        }
    };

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
        // 入れ子エミュレーション（program 系テスト）が内側でも JIT を
        // 使うように伝播する。ゲスト環境は既定で空なので明示が必要。
        .arg("--env")
        .arg("POLYISA_JIT=1")
        .arg("--env")
        .arg(format!("CARGO_TARGET_DIR={}", target_dir.display()));
    // EMU_EXTRA_ENV は空白区切りの KEY=VAL として渡す。
    if let Ok(extra) = std::env::var("EMU_EXTRA_ENV") {
        for kv in extra.split_whitespace() {
            cmd.arg("--env").arg(kv);
        }
    }
    // JIT は CLI がホスト側 env の POLYISA_JIT を見る。未設定なら有効化する。
    if std::env::var("POLYISA_JIT").as_deref() != Ok("0") {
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
            eprintln!("selftest:run: 起動に失敗: {e}");
            meta_line(format!("[run-emulated] exit=127 end: {}", now_iso()));
            return 127;
        }
    };
    meta_line(format!("[run-emulated] exit={rc} end: {}", now_iso()));
    rc
}
