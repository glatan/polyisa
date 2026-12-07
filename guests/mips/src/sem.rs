// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS（MIPS I〜IV・MIPS32/MIPS64・R6）の命令意味論。`Backend` トレイトに対してジェネリックに記述する。
//!
//! 遅延スロットは pc/npc の組で表す。分岐・ジャンプは npc だけを書き換え、
//! 遅延スロットの1命令を実行してから `commit` で pc を進める。
//! 語のロードとストアはエンディアンを引数に取る。引数なしの `lw` と `sw` はビッグエンディアン。
//!
//! 出典は SPEC-MIPS-IV Rev 3.2 (1995-09) である。
//! Ref: SPEC-MIPS-IV (Rev 3.2).

mod alu32;
mod alu64;
mod branch_sys;
mod fpu;
mod mem;
mod state;

pub use alu32::*;
pub use alu64::*;
pub use branch_sys::*;
pub use fpu::*;
pub use mem::*;
pub use state::{
    Gpr, div_zero_writes_zero_ref, hi_ref, hwr_ref, is64_ref, lo_ref, npc_ref, nullify_ref, pc_ref,
};
