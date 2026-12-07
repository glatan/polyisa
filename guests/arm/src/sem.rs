// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A32（ARM 状態）の命令意味論。バックエンドに対して総称的に書く。
//!
//! デコードで粗分類した領域ごとのエントリを持ち、固定ビットで命令を
//! さらに振り分ける。条件実行は実行ループが済ませるので、ここに来る
//! 命令は常に実行される（cond 失敗は実行ループが pc を進める）。
//!
//! - r15 の読み値は「命令アドレス+8」、書き込みは分岐（`Ctrl::Jump`）。
//! - CPSR は N(31) Z(30) C(29) V(28) Q(27) GE(19:16) を保持する。
//! - データアクセスのエンディアンは現在 LE 固定。
//!
//! 出典の版は SPEC-ARM-ARM-A（Arm ARM A32）である。

mod dp;
mod media;
mod mem_branch;
mod state;
mod vfp;

pub use dp::{dp_imm, dp_reg, dp_sreg, mul, mull};
pub use media::media;
pub use mem_branch::{b_bl, blx_imm, bx, cp2, els, excl, ldm_stm, ls, swp, uncond_hint};
pub use state::{Gpr, cpsr_ref, fpscr_ref, tpidruro_ref, tpidrurw_ref, vfp_ref};
pub use vfp::{cp_dp, cp_ls};
