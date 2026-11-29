// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! POSIX バイトレンジロック（F_SETLKW）の blocking と close/exit 由来の
//! 解放を検証するテスト。
//!
//! バイナリは .testdata/posix-lock/ に置く。生成手順は
//! .testdata/posix-lock/BUILD.md に記す。リポジトリには含めない。

use std::path::PathBuf;

fn binary(name: &str) -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.pop();
    p.join(".testdata/posix-lock").join(name)
}

fn run(path: &std::path::Path) -> (u64, Vec<u8>) {
    assert!(path.is_file(), "{} を置く", path.display());
    let argv: Vec<String> = vec![path.file_name().unwrap().to_str().unwrap().to_string()];
    polyisa_cli::run_x86::run_elf_x86_64_captured(path.to_str().expect("utf-8"), &argv)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn fcntl_setlkw_blocks_until_unlock() {
    let path = binary("posix_lock_test");
    let (code, out) = run(&path);
    // 子は親の unlock まで待つ。競合が即座に失敗する近似に戻ると
    // CHILD-ACQUIRED が出ず fcntl エラーで落ちるので順序で検出できる。
    assert_eq!(
        String::from_utf8_lossy(&out),
        "PARENT-LOCKED\nCHILD-WAITING\nPARENT-RELEASING\nCHILD-ACQUIRED\nLOCKTEST-DONE\n",
        "code={code}"
    );
    assert_eq!(code, 0);
}

#[test]
fn fcntl_lock_released_on_exit_close() {
    let path = binary("posix_lock_exit_test");
    let (code, out) = run(&path);
    // 親は unlock せず exit する。close 由来の解放で子が起床する。
    assert_eq!(
        String::from_utf8_lossy(&out),
        "HOLDER-LOCKED\nWAITER-WAITING\nHOLDER-EXITING\nWAITER-ACQUIRED\n",
        "code={code}"
    );
    assert_eq!(code, 0);
}
