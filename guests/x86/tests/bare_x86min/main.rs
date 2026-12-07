// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 最小の命令単位のテストである。裸実行環境で CPU 状態を検査する。
//! 出典は SPEC-X86-INTEL-SDM Combined v093 である。
//! Ref: SPEC-X86-INTEL-SDM (v093).

mod addressing;
mod alu_arith;
mod alu_cmp_test;
mod alu_logic;
mod control_stack_string;
mod harness;
mod mov_extend;
mod shift_bit;
mod sse_x87;
mod system_cpuid;
