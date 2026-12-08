// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! IA-64 実行ループおよび命令セットの結合テストである（IA2〜IA9）。
//!
//! CpuState・バンドル復号・実行ループ・整数/マルチメディア/述語演算・
//! メモリ/ALAT/アトミック・分岐/フレーム・RSE・浮動小数点をサブモジュールで検証する。
//! 出典は SPEC-IA64-SDM Rev 2.3（2010-05）である。
//! Ref: SPEC-IA64-SDM (Rev 2.3).

mod branch_frame;
mod bundle_decode;
mod exec_loop;
mod floating_point;
mod harness;
mod integer_mm_pred;
mod memory_alat;
mod rse_stack;
