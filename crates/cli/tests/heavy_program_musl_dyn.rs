// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! D2: musl dynamic（Alpine 3.21 の busybox 1.37.0・musl 1.2.5）を
//! `--root` 相当のゲストルートで実行する。PT_INTERP の ld-musl が
//! libc.musl を file-backed mmap で配置し、再配置と TLS 初期化を
//! 経てアプレットが走ることを見る。
//! バイナリはリポジトリに含めない。ファイルが無いときは失敗する。

use std::path::PathBuf;

fn root() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.pop();
    p.join(".testdata/x86-musl")
}

#[test]
fn musl_dynamic_applets_match_host_semantics() {
    let root = root();
    assert!(
        root.join("lib/ld-musl-x86_64.so.1").is_file(),
        "Alpine 3.21 の musl-1.2.5 を {} に展開する",
        root.display()
    );
    assert!(
        root.join("bin/busybox").is_file(),
        "Alpine 3.21 の busybox 1.37.0（dynamic）を {} に展開する",
        root.display()
    );
    let root_s = root.to_str().expect("utf-8 path");
    // (argv, 期待する stdout)。終了コードはいずれも 0。
    let pinned: &[(&[&str], &[u8])] = &[
        (&["echo", "musl-dyn-ok"], b"musl-dyn-ok\n"),
        (&["basename", "/a/b/c"], b"c\n"),
        (&["uname", "-m"], b"x86_64\n"),
        (&["seq", "1", "3"], b"1\n2\n3\n"),
        (&["dirname", "/a/b/c"], b"/a/b\n"),
    ];
    for (args, expect) in pinned {
        let argv: Vec<String> = std::iter::once("/bin/busybox".to_string())
            .chain(args.iter().map(|s| (*s).to_string()))
            .collect();
        let (code, out) =
            polyisa_cli::run_x86::run_elf_x86_64_root_captured("/bin/busybox", &argv, Some(root_s))
                .unwrap_or_else(|e| panic!("{}: {e}", args.join(" ")));
        assert_eq!(code, 0, "{}", args.join(" "));
        assert_eq!(out.as_slice(), *expect, "{}", args.join(" "));
    }
}
