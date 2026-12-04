// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! `polyisa` コマンドの入口。機構は各クレートが持つ。

#![forbid(unsafe_code)]

/// `cpus` の 1 行を組み立てる。`MODEL_TIMING` に行があるモデルは
/// 忠実度・エンジン・表名を添え、`approx_uncalibrated` は
/// 「未較正」を付ける（cpu-models.md の `timing` 句）。
fn cpus_line(family: &str, name: &str, timing: &[(&str, &str, &str, &str)]) -> String {
    match timing.iter().find(|r| r.0 == name) {
        Some((_, fidelity, engine, table)) => {
            let uncal = if *fidelity == "approx_uncalibrated" {
                " （未較正）"
            } else {
                ""
            };
            format!("{family}:{name} {fidelity} {engine} {table}{uncal}")
        }
        None => format!("{family}:{name}"),
    }
}

/// `run` の使い方。引数が足りないときに出す。
const RUN_USAGE: &str = "\
使い方: polyisa run [オプション] <バイナリ> [引数...]

オプション:
  --cpu <ファミリ>:<モデル>[,+機能,-機能]  CPU モデルと機能の指定
  --root <パス>                            ゲストルートディレクトリ
  --os <linux|semihost>                    OS パーソナリティ（既定: linux）
  --env KEY=VALUE                          ゲストへ渡す環境変数（複数指定可）
  --env-host                               ホストの環境変数を引き継ぐ
  -g, --gdb <ポート>                       GDB リモート接続ポート（rv64 ELF のみ）";

/// トップレベルのヘルプ。
const HELP_TEXT: &str = "\
使い方: polyisa <サブコマンド> [引数...]

サブコマンド:
  run     ELF / a.out / Wasm バイナリを実行する
  cpus    利用可能な CPU モデル一覧を表示する
  disasm  16 進数の命令語を逆アセンブルする（RISC-V）";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match polyisa_cli::parse_command(&args) {
        polyisa_cli::Command::Run => {
            // `run [--cpu <ファミリ>:<モデル>[,+機能,-機能]] [--root <dir>] [--os <linux|semihost>] [-g <port>] <elf> [args...]`。
            // オプションはゲストの引数と混ざらないよう elf の前に置く。
            let mut rest = &args[1..];
            let mut cpu = None;
            let mut root = None;
            let mut os = None;
            let mut gdb = None;
            let mut env_host = false;
            let mut env_extra: Vec<String> = Vec::new();
            loop {
                if let Some(v) = rest.first().and_then(|a| a.strip_prefix("--cpu=")) {
                    cpu = Some(v.to_string());
                    rest = &rest[1..];
                } else if rest.first().map(String::as_str) == Some("--cpu") {
                    let Some(v) = rest.get(1) else {
                        eprintln!("{RUN_USAGE}");
                        std::process::exit(2);
                    };
                    cpu = Some(v.clone());
                    rest = &rest[2..];
                } else if let Some(v) = rest.first().and_then(|a| a.strip_prefix("--root=")) {
                    root = Some(v.to_string());
                    rest = &rest[1..];
                } else if let Some(v) = rest.first().and_then(|a| a.strip_prefix("--env=")) {
                    if !v.contains('=') {
                        eprintln!("--env は KEY=VALUE 形式で指定: {v}");
                        std::process::exit(2);
                    }
                    env_extra.push(v.to_string());
                    rest = &rest[1..];
                } else if rest.first().map(String::as_str) == Some("--env") {
                    let Some(v) = rest.get(1) else {
                        eprintln!("{RUN_USAGE}");
                        std::process::exit(2);
                    };
                    if !v.contains('=') {
                        eprintln!("--env は KEY=VALUE 形式で指定: {v}");
                        std::process::exit(2);
                    }
                    env_extra.push(v.clone());
                    rest = &rest[2..];
                } else if rest.first().map(String::as_str) == Some("--env-host") {
                    env_host = true;
                    rest = &rest[1..];
                } else if let Some(v) = rest.first().and_then(|a| a.strip_prefix("--os=")) {
                    os = Some(v.to_string());
                    rest = &rest[1..];
                } else if rest.first().map(String::as_str) == Some("--os") {
                    let Some(v) = rest.get(1) else {
                        eprintln!("{RUN_USAGE}");
                        std::process::exit(2);
                    };
                    os = Some(v.clone());
                    rest = &rest[2..];
                } else if rest.first().map(String::as_str) == Some("--root") {
                    let Some(v) = rest.get(1) else {
                        eprintln!("{RUN_USAGE}");
                        std::process::exit(2);
                    };
                    root = Some(v.clone());
                    rest = &rest[2..];
                } else if let Some(v) = rest
                    .first()
                    .and_then(|a| a.strip_prefix("--gdb=").or_else(|| a.strip_prefix("-g=")))
                {
                    let Ok(p) = v.parse::<u16>() else {
                        eprintln!("-g/--gdb のポート番号が不正（0〜65535）: {v}");
                        std::process::exit(2);
                    };
                    gdb = Some(p);
                    rest = &rest[1..];
                } else if matches!(rest.first().map(String::as_str), Some("-g" | "--gdb")) {
                    let Some(v) = rest.get(1) else {
                        eprintln!("{RUN_USAGE}");
                        std::process::exit(2);
                    };
                    let Ok(p) = v.parse::<u16>() else {
                        eprintln!("-g/--gdb のポート番号が不正（0〜65535）: {v}");
                        std::process::exit(2);
                    };
                    gdb = Some(p);
                    rest = &rest[2..];
                } else {
                    break;
                }
            }
            let Some(path) = rest.first() else {
                eprintln!("{RUN_USAGE}");
                std::process::exit(2);
            };
            // ゲストの初期環境変数。`--env-host` はホストの環境を基底にし、
            // `--env KEY=VALUE` がそれに重なる（後勝ち）。
            let mut envp: Vec<String> = if env_host {
                std::env::vars().map(|(k, v)| format!("{k}={v}")).collect()
            } else {
                Vec::new()
            };
            for extra in &env_extra {
                let key = extra.split('=').next().unwrap_or("");
                envp.retain(|e| e.split('=').next() != Some(key));
                envp.push(extra.clone());
            }
            let result = match gdb {
                Some(port) => polyisa_cli::run_path_gdb(
                    path,
                    &rest[1..],
                    cpu.as_deref(),
                    root.as_deref(),
                    os.as_deref(),
                    port,
                ),
                None => polyisa_cli::run_path_opts_env(
                    path,
                    &rest[1..],
                    &envp,
                    cpu.as_deref(),
                    root.as_deref(),
                    os.as_deref(),
                ),
            };
            match result {
                Ok(code) => std::process::exit(code as i32),
                Err(msg) => {
                    eprintln!("{msg}");
                    std::process::exit(1);
                }
            }
        }
        polyisa_cli::Command::Cpus => {
            #[cfg(feature = "guest-x86")]
            for &m in polyisa_guest_x86::MODELS {
                println!("{}", cpus_line("x86", m, polyisa_guest_x86::MODEL_TIMING));
            }
            #[cfg(feature = "guest-riscv")]
            for &m in polyisa_guest_riscv::MODELS {
                println!(
                    "{}",
                    cpus_line("riscv", m, polyisa_guest_riscv::MODEL_TIMING)
                );
            }
            #[cfg(feature = "guest-mips")]
            for &m in polyisa_guest_mips::MODELS {
                println!("{}", cpus_line("mips", m, polyisa_guest_mips::MODEL_TIMING));
            }
            #[cfg(feature = "guest-arm")]
            for &m in polyisa_guest_arm::MODELS {
                println!("{}", cpus_line("arm", m, polyisa_guest_arm::MODEL_TIMING));
            }
            #[cfg(feature = "guest-aarch64")]
            for &m in polyisa_guest_aarch64::MODELS {
                println!(
                    "{}",
                    cpus_line("aarch64", m, polyisa_guest_aarch64::MODEL_TIMING)
                );
            }
            #[cfg(feature = "guest-power")]
            for &m in polyisa_guest_power::MODELS {
                println!(
                    "{}",
                    cpus_line("power", m, polyisa_guest_power::MODEL_TIMING)
                );
            }
            #[cfg(feature = "guest-s390")]
            for &m in polyisa_guest_s390::MODELS {
                println!("{}", cpus_line("s390", m, polyisa_guest_s390::MODEL_TIMING));
            }
            #[cfg(feature = "guest-sparc")]
            for &m in polyisa_guest_sparc::MODELS {
                println!(
                    "{}",
                    cpus_line("sparc", m, polyisa_guest_sparc::MODEL_TIMING)
                );
            }
            #[cfg(feature = "guest-alpha")]
            for &m in polyisa_guest_alpha::MODELS {
                println!(
                    "{}",
                    cpus_line("alpha", m, polyisa_guest_alpha::MODEL_TIMING)
                );
            }
            #[cfg(feature = "guest-parisc")]
            for &m in polyisa_guest_parisc::MODELS {
                println!(
                    "{}",
                    cpus_line("parisc", m, polyisa_guest_parisc::MODEL_TIMING)
                );
            }
            #[cfg(feature = "guest-superh")]
            for &m in polyisa_guest_superh::MODELS {
                println!(
                    "{}",
                    cpus_line("superh", m, polyisa_guest_superh::MODEL_TIMING)
                );
            }
            #[cfg(feature = "guest-ia64")]
            for &m in polyisa_guest_ia64::MODELS {
                println!("{}", cpus_line("ia64", m, polyisa_guest_ia64::MODEL_TIMING));
            }
            #[cfg(feature = "guest-hexagon")]
            for &m in polyisa_guest_hexagon::MODELS {
                println!(
                    "{}",
                    cpus_line("hexagon", m, polyisa_guest_hexagon::MODEL_TIMING)
                );
            }
            #[cfg(feature = "guest-loongarch")]
            for &m in polyisa_guest_loongarch::MODELS {
                println!(
                    "{}",
                    cpus_line("loongarch", m, polyisa_guest_loongarch::MODEL_TIMING)
                );
            }
            #[cfg(feature = "guest-openrisc")]
            for &m in polyisa_guest_openrisc::MODELS {
                println!(
                    "{}",
                    cpus_line("openrisc", m, polyisa_guest_openrisc::MODEL_TIMING)
                );
            }
            #[cfg(feature = "guest-vax")]
            for &m in polyisa_guest_vax::MODELS {
                println!("{}", cpus_line("vax", m, polyisa_guest_vax::MODEL_TIMING));
            }
        }
        polyisa_cli::Command::Disasm => {
            #[cfg(feature = "guest-riscv")]
            {
                let Some(word) = args.get(1).and_then(|s| polyisa_cli::parse_hex_word(s)) else {
                    eprintln!("使い方: polyisa disasm <16進命令語>");
                    std::process::exit(2);
                };
                match polyisa_cli::disassemble_riscv(word) {
                    Some(s) => println!("{s}"),
                    None => {
                        eprintln!("未知の命令: {word:#x}");
                        std::process::exit(1);
                    }
                }
            }
            #[cfg(not(feature = "guest-riscv"))]
            {
                eprintln!("このビルドでは riscv ゲストが無効のため disasm を実行できない");
                std::process::exit(1);
            }
        }
        polyisa_cli::Command::Help => match args.first().map(String::as_str) {
            None | Some("-h" | "--help" | "help") => {
                println!("{HELP_TEXT}");
            }
            Some(other) => {
                eprintln!("不明なサブコマンド: {other}\n\n{HELP_TEXT}");
                std::process::exit(2);
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::cpus_line;

    #[test]
    fn cpus_line_marks_uncalibrated() {
        let timing = [
            ("u74", "approx_uncalibrated", "inorder", "sifive_u74"),
            ("e8", "approx", "ooo", "tbl"),
        ];
        assert_eq!(
            cpus_line("riscv", "u74", &timing),
            "riscv:u74 approx_uncalibrated inorder sifive_u74 （未較正）"
        );
        assert_eq!(cpus_line("riscv", "e8", &timing), "riscv:e8 approx ooo tbl");
        // `timing` 宣言のないモデルは名前だけ。
        assert_eq!(cpus_line("riscv", "other", &timing), "riscv:other");
    }
}
