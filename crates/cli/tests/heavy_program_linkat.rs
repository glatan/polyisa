// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! linkat の AT_FDCWD 解釈のテスト。dirfd はゲストでは int で渡る
//! ため上位ビットの拡張が揺れる。32 ビット比較で判定しないと
//! AT_FDCWD のつもりが実 fd 扱いになり ENOENT になる。cargo の
//! artifact hardlink fast-path がこの経路を使う。
//!
//! バイナリは .testdata/linkat/ に置く。生成手順は
//! .testdata/linkat/BUILD.md に記す。リポジトリには含めない。

use std::path::PathBuf;

#[test]
fn linkat_at_fdcwd() {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.pop();
    let path = p.join(".testdata/linkat/linkat_test");
    assert!(path.is_file(), "{} を置く", path.display());
    let argv: Vec<String> = vec!["linkat_test".to_string()];
    let (code, out) =
        polyisa_cli::run_x86::run_elf_x86_64_captured(path.to_str().expect("utf-8"), &argv)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    // 判定を誤ると LINKAT errno=2 になる。
    assert_eq!(
        String::from_utf8_lossy(&out),
        "LINK-ABS-OK\nLINKAT-OK\nLINKDEEP-DONE\n",
        "code={code}"
    );
    assert_eq!(code, 0);
}
