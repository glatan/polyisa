// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC の命令語単位のデコードおよび裸実行環境テストである。
//! 出典は SPEC-PARISC-11・SPEC-PARISC-20 である。
//! Ref: SPEC-PARISC-11, SPEC-PARISC-20.

mod branch_control;
mod decode;
mod fp;
mod harness;
mod max_simd;
mod memory;
mod shift_bit_bcd;
