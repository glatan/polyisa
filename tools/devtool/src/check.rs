// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 外部依存禁止・クレート依存規則・ホスト分離（`cfg` 規則）の検査。

use std::path::{Path, PathBuf};

/// `Cargo.lock` にワークスペース外のパッケージがないことを確かめる。
/// `Cargo.lock` がまだない（依存なしの）状態は成功とする。
pub(crate) fn check_no_external_crates(root: &Path) -> Result<(), String> {
    let lock = root.join("Cargo.lock");
    if !lock.exists() {
        return Ok(());
    }
    let text = std::fs::read_to_string(lock).map_err(|e| e.to_string())?;
    let workspace = workspace_package_names(root)?;
    let mut external = Vec::new();
    for block in text.split("[[package]]").skip(1) {
        let Some(name) = block.lines().find_map(|l| l.strip_prefix("name = ")) else {
            continue;
        };
        let name = name.trim().trim_matches('"');
        if !workspace.iter().any(|w| w == name) {
            external.push(name.to_string());
        }
    }
    if external.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Cargo.lock にワークスペース外のパッケージがある: {}",
            external.join(", ")
        ))
    }
}

/// クレート間の依存規則を検査する。許可表は `docs/architecture/workspace.md` の「依存規則」による。
pub(crate) fn check_dep_rules(root: &Path) -> Result<(), String> {
    let violations = dep_violations(root);
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations.join("\n  "))
    }
}

/// ホスト依存の分離を検査する。`crates/` では `host` と `jit` だけが
/// `cfg(target_*)` と `std::os::` の OS 固有モジュールを使える。
pub(crate) fn check_cfg_rules(root: &Path) -> Result<(), String> {
    let violations = cfg_violations(root);
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations.join("\n  "))
    }
}

/// 依存してよい相手の表。`docs/architecture/workspace.md` の「依存規則」による。
fn allowed_deps(pkg: &str) -> Option<&'static [&'static str]> {
    Some(match pkg {
        "polyisa-bits" => &[],
        "polyisa-softfloat" => &["polyisa-bits"],
        "polyisa-decimal" => &["polyisa-bits"],
        "polyisa-diag" => &[],
        "polyisa-isadl" => &[],
        "polyisa-isagen" => &["polyisa-isadl"],
        "polyisa-mem" => &["polyisa-bits"],
        "polyisa-sem" => &["polyisa-bits", "polyisa-mem"],
        "polyisa-guest" => &["polyisa-bits", "polyisa-sem", "polyisa-timing"],
        "polyisa-timing" => &["polyisa-bits"],
        "polyisa-engine" => &[
            "polyisa-bits",
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-timing",
            "polyisa-softfloat",
            "polyisa-ir",
        ],
        "polyisa-ir" => &["polyisa-sem", "polyisa-guest", "polyisa-mem"],
        "polyisa-jit" => &[
            "polyisa-ir",
            "polyisa-host",
            "polyisa-engine",
            "polyisa-mem",
            "polyisa-sem",
        ],
        "polyisa-loader" => &["polyisa-bits", "polyisa-mem"],
        "polyisa-kernel" => &[
            "polyisa-mem",
            "polyisa-engine",
            "polyisa-guest",
            "polyisa-timing",
            "polyisa-host",
        ],
        "polyisa-os-linux" => &[
            "polyisa-kernel",
            "polyisa-loader",
            "polyisa-engine",
            "polyisa-guest",
            "polyisa-guest-aarch64",
            "polyisa-guest-alpha",
            "polyisa-guest-arm",
            "polyisa-guest-hexagon",
            "polyisa-guest-ia64",
            "polyisa-guest-loongarch",
            "polyisa-guest-m68k",
            "polyisa-guest-mips",
            "polyisa-guest-openrisc",
            "polyisa-guest-parisc",
            "polyisa-guest-power",
            "polyisa-guest-riscv",
            "polyisa-guest-s390",
            "polyisa-guest-sparc",
            "polyisa-guest-superh",
            "polyisa-guest-x86",
            "polyisa-host",
            "polyisa-mem",
            "polyisa-sem",
        ],
        "polyisa-os-v7" => &[
            "polyisa-kernel",
            "polyisa-loader",
            "polyisa-engine",
            "polyisa-host",
            "polyisa-mem",
            "polyisa-guest-pdp11",
        ],
        "polyisa-os-bsd" => &[
            "polyisa-kernel",
            "polyisa-loader",
            "polyisa-engine",
            "polyisa-host",
            "polyisa-mem",
            "polyisa-guest-vax",
        ],
        "polyisa-os-semihost" => &[
            "polyisa-engine",
            "polyisa-sem",
            "polyisa-mem",
            "polyisa-guest-aarch64",
            "polyisa-guest-arm",
        ],
        "polyisa-os-wasi" => &[
            "polyisa-kernel",
            "polyisa-engine",
            "polyisa-guest",
            "polyisa-guest-wasm",
            "polyisa-host",
        ],
        "polyisa-host" => &[],
        "polyisa-trace" => &["polyisa-engine", "polyisa-guest"],
        "polyisa-gdbstub" => &["polyisa-engine", "polyisa-guest"],
        "polyisa-cli" => &[
            "polyisa-engine",
            "polyisa-gdbstub",
            "polyisa-guest",
            "polyisa-guest-aarch64",
            "polyisa-guest-alpha",
            "polyisa-guest-arm",
            "polyisa-guest-hexagon",
            "polyisa-guest-ia64",
            "polyisa-guest-loongarch",
            "polyisa-guest-m68k",
            "polyisa-guest-mips",
            "polyisa-guest-openrisc",
            "polyisa-guest-parisc",
            "polyisa-guest-pdp11",
            "polyisa-guest-power",
            "polyisa-guest-riscv",
            "polyisa-guest-s390",
            "polyisa-guest-sparc",
            "polyisa-guest-superh",
            "polyisa-guest-vax",
            "polyisa-guest-wasm",
            "polyisa-guest-x86",
            "polyisa-host",
            "polyisa-ir",
            "polyisa-isadl",
            "polyisa-jit",
            "polyisa-kernel",
            "polyisa-loader",
            "polyisa-mem",
            "polyisa-os-bsd",
            "polyisa-os-linux",
            "polyisa-os-semihost",
            "polyisa-os-v7",
            "polyisa-os-wasi",
            "polyisa-sem",
            "polyisa-softfloat",
            "polyisa-trace",
        ],
        "polyisa-testkit" => &["polyisa-bits"],
        "polyisa-devtool" => &[
            "polyisa-testkit",
            "polyisa-isadl",
            "polyisa-isagen",
            "polyisa-trace",
        ],
        "polyisa-guest-aarch64" => &[
            "polyisa-bits",
            "polyisa-softfloat",
            "polyisa-decimal",
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-timing",
        ],
        "polyisa-guest-arm" => &[
            "polyisa-bits",
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-engine",
            "polyisa-os-linux",
        ],
        "polyisa-guest-riscv" => &[
            "polyisa-bits",
            "polyisa-softfloat",
            "polyisa-decimal",
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-timing",
        ],
        "polyisa-guest-sparc" => &[
            "polyisa-bits",
            "polyisa-softfloat",
            "polyisa-decimal",
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-timing",
        ],
        "polyisa-guest-superh" => &["polyisa-mem", "polyisa-sem", "polyisa-guest"],
        "polyisa-guest-loongarch" => &[
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-softfloat",
            "polyisa-engine",
        ],
        "polyisa-guest-openrisc" => &[
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-softfloat",
            "polyisa-engine",
        ],
        "polyisa-guest-alpha" => &["polyisa-mem", "polyisa-sem", "polyisa-guest"],
        "polyisa-guest-parisc" => &[
            "polyisa-softfloat",
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-engine",
        ],
        "polyisa-guest-pdp11" => &[
            "polyisa-softfloat",
            "polyisa-decimal",
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-engine",
            "polyisa-timing",
        ],
        "polyisa-guest-mips" => &[
            "polyisa-bits",
            "polyisa-softfloat",
            "polyisa-decimal",
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-timing",
        ],
        "polyisa-guest-power" => &[
            "polyisa-bits",
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-timing",
        ],
        "polyisa-guest-x86" => &[
            "polyisa-bits",
            "polyisa-softfloat",
            "polyisa-decimal",
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-timing",
        ],
        "polyisa-guest-wasm" => &[
            "polyisa-bits",
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-timing",
        ],
        "polyisa-guest-hexagon" => &[
            "polyisa-bits",
            "polyisa-softfloat",
            "polyisa-decimal",
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-engine",
            "polyisa-timing",
        ],
        "polyisa-guest-ia64" => &[
            "polyisa-bits",
            "polyisa-softfloat",
            "polyisa-decimal",
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-engine",
            "polyisa-timing",
        ],
        "polyisa-guest-m68k" => &[
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-timing",
        ],
        "polyisa-guest-s390" => &[
            "polyisa-bits",
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-timing",
        ],
        "polyisa-guest-vax" => &[
            "polyisa-bits",
            "polyisa-softfloat",
            "polyisa-decimal",
            "polyisa-mem",
            "polyisa-sem",
            "polyisa-guest",
            "polyisa-engine",
            "polyisa-timing",
        ],
        _ => return None,
    })
}

/// `[build-dependencies]` で依存してよい相手の表。
///
/// ゲスト ISA クレートは `build.rs` から ISADL のモデル型を直接使い、
/// `isagen` の生成器を呼ぶ。依存規則のある ISA 非依存クレートには
/// 現在 build-dependency を認めない。
fn allowed_build_deps(pkg: &str) -> Option<&'static [&'static str]> {
    if pkg.starts_with("polyisa-guest-") {
        return Some(&["polyisa-isadl", "polyisa-isagen"]);
    }
    if allowed_deps(pkg).is_some() {
        return Some(&[]);
    }
    None
}

/// 各メンバーの `Cargo.toml` を読み、許可表にない依存を列挙する。
fn dep_violations(root: &Path) -> Vec<String> {
    let members = workspace_members(root);
    let mut out = Vec::new();
    for (dir, pkg) in &members {
        let text = match std::fs::read_to_string(root.join(format!("{dir}/Cargo.toml"))) {
            Ok(t) => t,
            Err(_) => continue,
        };
        let Some(allowed) = allowed_deps(pkg) else {
            continue;
        };
        for (section, dep) in workspace_dep_entries(&text) {
            let violation = match section {
                "dependencies" => !allowed.contains(&dep.as_str()),
                "build-dependencies" => allowed_build_deps(pkg)
                    .is_some_and(|build_allowed| !build_allowed.contains(&dep.as_str())),
                _ => false,
            };
            if violation {
                out.push(format!("{pkg} -> {dep}（{section}）"));
            }
        }
    }
    out
}

/// `crates/` の Rust ソースからホスト分離の違反を集める。
/// `host` と `jit` 以外での `cfg(target_*)` と `std::os::` の使用を違反とする。
fn cfg_violations(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let crates = root.join("crates");
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&crates) {
        for e in rd.flatten() {
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                dirs.push(e.path());
            }
        }
    }
    dirs.sort();
    for dir in dirs {
        let name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
        // `host` と JIT のホストバックエンド（`jit`）は例外。
        if name == "host" || name == "jit" {
            continue;
        }
        let mut files = Vec::new();
        collect_rs(&dir, &mut files);
        files.sort();
        for f in files {
            let text = match std::fs::read_to_string(&f) {
                Ok(t) => t,
                Err(_) => continue,
            };
            for (i, line) in text.lines().enumerate() {
                // コメント行は検査の対象外にする。
                let code = line.split("//").next().unwrap_or("");
                if code.contains("cfg(target_os")
                    || code.contains("cfg(target_arch")
                    || code.contains("cfg(target_endian")
                    || code.contains("cfg(target_pointer_width")
                    || code.contains("std::os::")
                {
                    let rel = f.strip_prefix(root).unwrap_or(&f).display().to_string();
                    out.push(format!("{}:{}: {}", rel, i + 1, code.trim()));
                }
            }
        }
    }
    out
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_rs(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// ルートの `Cargo.toml` から `(dir, package)` を集める。
fn workspace_members(root: &Path) -> Vec<(String, String)> {
    let Ok(root_text) = std::fs::read_to_string(root.join("Cargo.toml")) else {
        return Vec::new();
    };
    let mut members = Vec::new();
    let mut in_members = false;
    for line in root_text.lines() {
        let t = line.trim();
        if t.starts_with("members") {
            in_members = true;
            for part in t.split('"').skip(1).step_by(2) {
                members.push(part.to_string());
            }
            if t.contains(']') {
                in_members = false;
            }
            continue;
        }
        if in_members {
            for part in t.split('"').skip(1).step_by(2) {
                members.push(part.to_string());
            }
            if t.contains(']') {
                in_members = false;
            }
        }
    }
    let mut out = Vec::new();
    for m in members {
        let Ok(text) = std::fs::read_to_string(root.join(format!("{m}/Cargo.toml"))) else {
            continue;
        };
        if let Some(pkg) = package_name_of(&text) {
            out.push((m, pkg));
        }
    }
    out
}

/// `[package] name = "..."` を読む。
fn package_name_of(text: &str) -> Option<String> {
    let mut in_package = false;
    for line in text.lines() {
        let t = line.trim();
        if t == "[package]" {
            in_package = true;
            continue;
        }
        if t.starts_with('[') {
            in_package = false;
            continue;
        }
        if in_package
            && let Some(v) = t.strip_prefix("name")
            && let Some(q1) = v.find('"')
            && let Some(q2) = v[q1 + 1..].find('"')
        {
            return Some(v[q1 + 1..q1 + 1 + q2].to_string());
        }
    }
    None
}

/// `[dependencies]` と `[build-dependencies]` の `polyisa-*` を節名付きで集める。
fn workspace_dep_entries(manifest: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let mut section = None;
    for line in manifest.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            section = match t {
                "[dependencies]" => Some("dependencies"),
                "[build-dependencies]" => Some("build-dependencies"),
                _ => None,
            };
            continue;
        }
        let Some(section_name) = section else {
            continue;
        };
        let t = t.split('#').next().unwrap_or("").trim();
        if let Some(name) = t.split(['=', ' ']).next()
            && name.starts_with("polyisa-")
        {
            out.push((section_name, name.to_string()));
        }
    }
    out
}

/// ワークスペースのメンバーのパッケージ名を `cargo metadata` なしで集める。
/// devtool 自体が外部クレート禁止のため、各 `Cargo.toml` を直接読む。
fn workspace_package_names(root: &Path) -> Result<Vec<String>, String> {
    if !root.join("Cargo.toml").exists() {
        return Err("Cargo.toml が見つからない".to_string());
    }
    Ok(workspace_members(root)
        .into_iter()
        .map(|(_, pkg)| pkg)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dep_rules_hold() {
        let root = crate::workspace_root();
        assert!(check_dep_rules(&root).is_ok());
    }

    #[test]
    fn cfg_rules_hold() {
        let root = crate::workspace_root();
        assert!(check_cfg_rules(&root).is_ok());
    }

    #[test]
    fn dep_names_parsed() {
        let manifest = "[dependencies]\npolyisa-bits = { path = \"../bits\" }\nserde = \"1\"\n\n[build-dependencies]\npolyisa-isagen = { path = \"../isagen\" }\n";
        assert_eq!(
            workspace_dep_entries(manifest),
            vec![
                ("dependencies", "polyisa-bits".to_string()),
                ("build-dependencies", "polyisa-isagen".to_string()),
            ]
        );
        assert_eq!(allowed_deps("polyisa-mem"), Some(&["polyisa-bits"][..]));
        assert_eq!(allowed_deps("no-such-crate"), None);
        assert_eq!(
            allowed_build_deps("polyisa-guest-riscv"),
            Some(&["polyisa-isadl", "polyisa-isagen"][..])
        );
        assert_eq!(allowed_build_deps("polyisa-mem"), Some(&[][..]));
    }
}
