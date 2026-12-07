// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! LoongArch の命令意味論。段階19。
//!
//! 対象は LA32/LA64 のユーザモード全語彙（整数・load/store・
//! LL/SC・AM*・分岐・FPU・カウンタ・CPUCFG）と、CSRRD/CSRWR/
//! CSRXCHG・ERTN 等の特権入口。LSX/LASX/LBT は LA13 の範囲。
//! Ref: SPEC-LOONGARCH-RM §2（基本命令）, §3（FP 命令）,
//! §4（CSR・例外・特権命令）。

mod alu;
mod branch_sys;
mod fp;
mod lsx;
mod mem;
mod state;

pub use state::{
    TRAP_BND, TRAP_BRK_BASE, TRAP_DBG_BASE, TRAP_ILL, TRAP_SYS, cnt_ref, cpucfg_array, csr_array,
    fcc_ref, fcsr_array, fr_array, fr_ref, gr_array, pc_ref, r_ref, vr_array,
};

use polyisa_sem::Backend;

use crate::{Insn, extract_ops};

/// 1 命令の意味論を実行する。`word` は命令語、`pc` は命令番地、
/// `la64` は LA64 モデルで動いているか。戻り値 `Ok(true)` は
/// 実行済み（PC の進めは実行ループ側）。全 `Insn` 変種を網羅する
/// （match の網羅性で検査）。特権・近似系は を参照。
// Ref: SPEC-LOONGARCH-RM §2, §3, §4.
pub fn exec<B: Backend>(
    b: &mut B,
    insn: Insn,
    word: u32,
    pc: u64,
    la64: bool,
) -> Result<bool, B::Exit> {
    let _ = la64;
    let ops = extract_ops(insn, u128::from(word));
    if alu::try_exec_alu(b, insn, &ops, pc)?
        || mem::try_exec_mem(b, insn, &ops)?
        || branch_sys::try_exec_branch_sys(b, insn, &ops, pc)?
        || fp::try_exec_fp(b, insn, &ops)?
        || lsx::try_exec_lsx(b, insn, &ops)?
    {
        return Ok(true);
    }
    unreachable!("unhandled loongarch insn: {insn:?}")
}
