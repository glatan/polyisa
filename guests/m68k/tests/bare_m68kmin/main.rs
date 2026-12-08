// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! m68k 最小命令単位の実行テストである（B2〜D2）。
//!
//! EA 評価・MOVE/整数算術・論理/シフト/ビット操作・分岐/スタック/MOVEM・
//! 乗除算/BCD・特権/例外配送・68010/68020 拡張をサブモジュールで検証する。
//! 出典は SPEC-M68K-PRM（M68000PM/AD Rev 1）である。
//! Ref: SPEC-M68K-PRM (Rev 1).

mod branch_stack_movem;
mod ea_decode;
mod harness;
mod logic_shift_bit;
mod mc68020_ext;
mod move_arith;
mod mul_div_bcd;
mod system_trap_exc;
