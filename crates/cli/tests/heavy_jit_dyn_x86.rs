// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! J2: musl dynamic を JIT（POLYISA_JIT=1）で実行する回帰試験。
//! 機械語 backend の複数命令ブロックで dynamic バイナリが壊れる
//! 退行（ld.so の bloom filter の誤判定）を防ぐ。層7・program。

use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.pop();
    p.join(".testdata/x86-musl")
}

#[test]
fn musl_dynamic_applets_run_under_jit() {
    let root = root();
    assert!(
        root.join("lib/ld-musl-x86_64.so.1").is_file(),
        "Alpine 3.21 の musl-1.2.5 を {} に展開する",
        root.display()
    );
    let root_s = root.to_str().expect("utf-8 path");
    let cli = env!("CARGO_BIN_EXE_polyisa-cli");
    // (argv, 期待する stdout)。終了コードはいずれも 0。
    let pinned: &[(&[&str], &[u8])] = &[
        (&["echo", "jit-dyn-ok"], b"jit-dyn-ok\n"),
        (&["basename", "/a/b/c"], b"c\n"),
        (&["seq", "1", "3"], b"1\n2\n3\n"),
    ];
    for (args, expect) in pinned {
        let out = Command::new(cli)
            .arg("run")
            .arg("--root")
            .arg(root_s)
            .arg("/bin/busybox")
            .args(*args)
            .env("POLYISA_JIT", "1")
            .output()
            .unwrap_or_else(|e| panic!("{}: spawn: {e}", args.join(" ")));
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}: stderr={}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.stdout.as_slice(),
            *expect,
            "{}: stdout={}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        );
    }
}
