// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 台帳の BIN-DISTRO（BusyBox 1.35.0、静的、x86_64、musl）を用いた結合テストである。
//!
//! BusyBox アプレットを x86_64 ゲスト上で実行し、終了コードや標準出力を
//! ホスト側 BusyBox と比較する（`core_proc_net`・`text_stream`・`fs_ops`・
//! `archive_mime`、`--list` のうち `df` は対象外）。
//! バイナリはリポジトリに含めず、未配置時は失敗する。

mod archive_mime;
mod core_proc_net;
mod fs_ops;
mod harness;
mod text_stream;
