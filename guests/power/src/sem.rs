// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Power（ppc64・ユーザーモード）の意味論。`polyisa_sem` のバックエンド
//! 上に命令ごとの作用を書く。
//!
//! XO フィールドの細かい振り分けは `x31`・`x19`・`x63` 等の入口が
//! 行う（ARM 試作と同じ粗分類＋意味論振り分け）。出典は
//! SPEC-POWER-ISA（Power ISA v3.1C）である。
// Ref: SPEC-POWER-ISA (v3.1C), SPEC-POWER-ABI (ELFv2 r1.5).

mod branch_imm;
mod dfp_fmt;
mod dfp_ops;
mod fixed_point;
mod fp;
mod load_store;
mod state;
mod vmx;
mod vsx;

pub use branch_imm::*;
pub use fixed_point::*;
pub use fp::*;
pub use load_store::*;
pub use state::{Gpr, Vsr, cr_ref, ctr_ref, fpscr_ref, lr_ref, pvr_ref, sp_ref, tb_ref, xer_ref};
pub use vmx::*;
pub use vsx::*;
