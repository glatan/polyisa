// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PDP-11 実行ループおよび命令セットの結合テストである（PD2〜PD12）。
//!
//! 命令復号・オペランド指定子・実行ループ・整数算術・シフト・サブルーチン・
//! 特権・EIS/FIS・FP11・CIS/十進・MMU/I-D 分離をサブモジュールで検証する。

mod cis_decimal;
mod decode_specifier;
mod eis_fis;
mod exec_trap;
mod fp11;
mod harness;
mod integer_shift_cc;
mod mmu_id_space;
mod subroutine_priv;
