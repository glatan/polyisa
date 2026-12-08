// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A64 の命令意味論。バックエンドに対して総称的に書く。
//!
//! デコード済みのオペランドは Rust の値で受け、実行時の値は `B::V` で扱う。
//! 出典の版は SPEC-ARM-ARM-A (Armv9-A ARM ARM 2024-09) である。
//!
//! - レジスタ番号 31 は命令形式で SP と ZR に分かれる。読み書きの helper が
//!   `use_sp` で切り替える。
//! - W（32 ビット）形式は読み出しを W32 に切り詰め、書き込みは W64 へ
//!   ゼロ拡張する。
//! - NZCV は `CpuState::nzcv` の下位 4 ビットに N<<3|Z<<2|C<<1|V で保持する。

mod branch_sys;
mod dp_imm;
mod dp_reg;
mod mem;
mod simd_fp;
mod state;

pub use branch_sys::{
    b_, b_cond, bl, blr, br, brk, cbz, hvc_smc, mrs, msr, ret, svc, sys_op, sysl, tbz,
};
pub use dp_imm::{add_imm, adr, bitfield, decode_bit_masks, extr, log_imm, movk, movn, movz};
pub use dp_reg::{add_ext, add_sh, ccmp, csel, dp1, dp2, log_sh, madd, maddl, mulh};
pub use mem::{ldxr, ls_imm9, ls_lit, ls_pair, ls_regoff, ls_unsigned, prfm, stxr};
pub use simd_fp::{
    fccmp, fcmp, fcsel, fma, fmov_imm, fmov_to_g, fmov_to_v, fp1, fp1_cvt, fp2int, fp3, int2fp,
    mod_imm, vdup_gpr, vext_gpr, vins_gpr, vls_imm9, vls_pair, vls_unsigned,
};
pub use state::{
    Gpr, fpcr_ref, fpsr_ref, nzcv_ref, pc_ref, read, read_w, sp_ref, tpidr_ref, write, write_w,
};
