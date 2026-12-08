// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC の命令単位テストである。裸実行環境で CPU 状態・遅延スロット・V9・FPU・VIS を検査する。
//! 出典は SPEC-SPARC-V8 (Version 8, 1992) である。
//! Ref: SPEC-SPARC-V8 (Version 8).

mod fp_vis;
mod harness;
mod v8_alu_mem_trap;
mod v8_branch_window;
mod v9_core;
