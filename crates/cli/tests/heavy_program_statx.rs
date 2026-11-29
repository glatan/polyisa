// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! statx の fd 解決のテスト。AT_EMPTY_PATH で fd そのものを stat
//! する形（Rust std の fs::copy が使う）と dirfd 相対パスの形を
//! 検証する。
//!
//! バイナリは .testdata/statx/ に置く。生成手順は
//! .testdata/statx/BUILD.md に記す。リポジトリには含めない。

use std::path::PathBuf;

#[test]
fn statx_fd_resolution() {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.pop();
    let path = p.join(".testdata/statx/statx_test");
    assert!(path.is_file(), "{} を置く", path.display());
    let argv: Vec<String> = vec!["statx_test".to_string()];
    let (code, out) =
        polyisa_cli::run_x86::run_elf_x86_64_captured(path.to_str().expect("utf-8"), &argv)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    // fd 解決が欠けると EMPTY-PATH-FAIL / DIRFD-REL-FAIL で落ちる。
    assert_eq!(
        String::from_utf8_lossy(&out),
        "EMPTY-PATH-OK\nDIRFD-REL-OK\nABS-OK\nSTATX-TEST-DONE\n",
        "code={code}"
    );
    assert_eq!(code, 0);
}
