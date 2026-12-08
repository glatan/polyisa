// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SuperH の命令意味論。
//!
//! 段階18-6（SH4 行）で実行ループが必要とする最小集合から、整数の
//! 全基本語彙を実装した:
//! - 転送: `mov` の全 16 ビット形式（レジスタ・即値・間接・前後
//!   インクリメント・インデックス・disp4・GBR・PC 相対）と
//!   SH-2A の disp12 系・`movi20`/`movi20s`・`movu.*`・`movua.l`・
//!   `movml`/`movmu`、`mova`/`movt`/`movrt`/`swap`/`xtrct`/
//!   `ext[us]`/`nott`
//! - 算術: `add`/`addc`/`addv`/`sub`/`subc`/`subv`/`neg`/`negc`/
//!   `cmp` 系/`dt`、`muls`/`mulu`/`mul.l`/`dmuls`/`dmulu`/
//!   `mac.w`/`mac.l`/`clrmac`、`div0s`/`div0u`/`div1`、
//!   SH-2A の `divs`/`divu`/`mulr`/`clips`/`clipu`
//! - 論理・ビット: `and`/`or`/`xor`/`not`/`tst`/`tas.b` と SH-2A の
//!   `bclr`/`bst`/`bld`/`band`/`bor`/`bxor`/`b*not`（レジスタ・
//!   メモリ両形式）
//! - シフト: `shl/shr` 系、`rot` 系、動的 `shad`/`shld`
//! - 分岐: `bra`/`bsr`/`braf`/`bsrf`/`bf`/`bt`/`bf.s`/`bt.s`/
//!   `jmp`/`jsr`/`rts` と SH-2A の非遅延 `rts/n`/`rtv/n`/`jsr/n`。
//!   遅延スロット自体の実行は `run_superh` 側（分岐は `Ctrl::Jump`
//!   として報告するだけ）
//! - 制御: `ldc`/`stc`/`lds`/`sts`（SR/GBR/VBR/SSR/SPC/SGR/DBR/
//!   TBR/R_BANK と MACH/MACL/PR/FPSCR/FPUL）、`clrt`/`sett`/
//!   `clrs`/`sets`
//! - トラップ・同期: `trapa`、SH-4A の `movli`/`movco`、J-core の
//!   `cas.l`
//! - `sleep`/`rte`/`ldtlb`/`resbank` は特権例外として Trap。
//!   `pref`/`ocb*`/`icbi`/`prefi`/`synco` はキャッシュ系で、
//!   このモデルでは no-op。`movca` は 32B アラインのストア。
//! - FP: `fmov.s` 系（間接・前後インクリメント・R0 インデックス・
//!   SH-2A disp12）、`fmov`、単/倍精度（FPSCR.PR）の `fadd`/`fsub`/
//!   `fmul`/`fdiv`/`fcmp`/`fmac`/`fneg`/`fabs`/`fsqrt`/`fldi`、
//!   FPUL との `fsts`/`flds`/`float`/`ftrc`。FPSCR.SZ の対転送、
//!   FPSCR.FR の FR/XF 切替、FSCA/FSRRA/FIPR/FTRV/FRCHG/FPCHG/
//!   FSCHG/FCNVDS/FCNVSD も実装済み。特殊関数は数値近似
//!
//! 遅延スロットの扱い: SH の遅延分岐は `bra`/`bsr`/`jmp`/`jsr`/
//! `rts`/`braf`/`bsrf`/`bf.s`/`bt.s` で、スロット（`pc+2`）は常に
//! 実行される（annul は無い）。`bf`/`bt` は遅延スロットを持たない。
//! 遅延スロット中の分岐は slot-illegal で、`run_superh` が `Insn`
//! を見て `Unimplemented` に畳む。
//! Ref: SPEC-SUPERH-SH2, SPEC-SUPERH-SH3, SPEC-SUPERH-SH4,
//! SPEC-SUPERH-SH2A, SPEC-SUPERH-SH4A, SPEC-SUPERH-JCORE.

mod arith;
mod branch_sys;
mod fp;
mod logic_shift;
mod mov;
mod state;

pub use state::{
    FPSCR_DN, FPSCR_FR, FPSCR_PR, FPSCR_RM, FPSCR_SZ, R, SR_BL, SR_FD, SR_IMASK, SR_M, SR_MD, SR_Q,
    SR_RB, SR_RC, SR_S, SR_T, TRAP_ILL, TRAP_PRIV, dbr_ref, fpscr_ref, fpul_ref, fr_ref, gbr_ref,
    mach_ref, macl_ref, pc_ref, pr_ref, rbank_ref, sgr_ref, spc_ref, sr_ref, ssr_ref, tbr_ref,
    vbr_ref, xf_ref,
};

use polyisa_mem::Endian;
use polyisa_sem::Backend;

use super::{Insn, extract_ops};

/// 命令 1 個の実行。`word` は 16 ビット命令ならその語、
/// SH-2A の 32 ビット命令なら先頭パーセルを上位に置いた 32 ビット語。
/// `Ok(true)` = 実行した、`Ok(false)` = 未実装（呼び出し側の
/// `handle_unimpl` 経路へ）。`pc` は命令番地。
/// `endian` はデータアクセスのエンディアン。
pub fn exec<B: Backend>(
    b: &mut B,
    insn: Insn,
    word: u32,
    pc: u64,
    endian: Endian,
) -> Result<bool, B::Exit> {
    let ops = extract_ops(insn, u128::from(word));
    match insn {
        Insn::MovImm
        | Insn::MovReg
        | Insn::MovWPcl
        | Insn::MovLPcl
        | Insn::MovBLd
        | Insn::MovWLd
        | Insn::MovLLd
        | Insn::MovBLdp
        | Insn::MovWLdp
        | Insn::MovLLdp
        | Insn::MovBSt
        | Insn::MovWSt
        | Insn::MovLSt
        | Insn::MovBStp
        | Insn::MovWStp
        | Insn::MovLStp
        | Insn::MovBIdxLd
        | Insn::MovWIdxLd
        | Insn::MovLIdxLd
        | Insn::MovBIdxSt
        | Insn::MovWIdxSt
        | Insn::MovLIdxSt
        | Insn::MovBR0St
        | Insn::MovWR0St
        | Insn::MovBR0Ld
        | Insn::MovWR0Ld
        | Insn::MovLStD
        | Insn::MovLLdD
        | Insn::MovBGbrSt
        | Insn::MovWGbrSt
        | Insn::MovLGbrSt
        | Insn::MovBGbrLd
        | Insn::MovWGbrLd
        | Insn::MovLGbrLd
        | Insn::Mova
        | Insn::Movt
        | Insn::Movrt
        | Insn::Nott
        | Insn::SwapB
        | Insn::SwapW
        | Insn::Xtrct
        | Insn::ExtuB
        | Insn::ExtuW
        | Insn::ExtsB
        | Insn::ExtsW
        | Insn::MovBR0Stp
        | Insn::MovWR0Stp
        | Insn::MovLR0Stp
        | Insn::MovBR0Ldp
        | Insn::MovWR0Ldp
        | Insn::MovLR0Ldp
        | Insn::MovBD12St
        | Insn::MovWD12St
        | Insn::MovLD12St
        | Insn::MovBD12Ld
        | Insn::MovWD12Ld
        | Insn::MovLD12Ld
        | Insn::MovuBD12
        | Insn::MovuWD12
        | Insn::MovuaL
        | Insn::MovuaLPost
        | Insn::Movi20
        | Insn::Movi20s
        | Insn::MovmlSt
        | Insn::MovmlLd
        | Insn::MovmuSt
        | Insn::MovmuLd => mov::exec_mov(b, insn, &ops, pc, endian)?,

        Insn::AddImm
        | Insn::Add
        | Insn::Addc
        | Insn::Addv
        | Insn::Sub
        | Insn::Subc
        | Insn::Subv
        | Insn::Neg
        | Insn::Negc
        | Insn::CmpEqImm
        | Insn::CmpEq
        | Insn::CmpHs
        | Insn::CmpGe
        | Insn::CmpHi
        | Insn::CmpGt
        | Insn::CmpPl
        | Insn::CmpPz
        | Insn::CmpStr
        | Insn::Div0s
        | Insn::Div0u
        | Insn::Div1
        | Insn::Dt
        | Insn::MulsW
        | Insn::MuluW
        | Insn::MulL
        | Insn::Dmuls
        | Insn::Dmulu
        | Insn::MacW
        | Insn::MacL
        | Insn::Clrmac
        | Insn::Mulr
        | Insn::Divs
        | Insn::Divu
        | Insn::ClipsB
        | Insn::ClipsW
        | Insn::ClipuB
        | Insn::ClipuW => arith::exec_arith(b, insn, &ops, endian)?,

        Insn::And
        | Insn::AndImm
        | Insn::AndBImm
        | Insn::OrBImm
        | Insn::XorBImm
        | Insn::TstBImm
        | Insn::Not
        | Insn::Or
        | Insn::OrImm
        | Insn::Xor
        | Insn::XorImm
        | Insn::TasB
        | Insn::Tst
        | Insn::TstImm
        | Insn::BclrReg
        | Insn::BsetReg
        | Insn::BstReg
        | Insn::BldReg
        | Insn::BclrD12
        | Insn::BsetD12
        | Insn::BstD12
        | Insn::BldD12
        | Insn::BandD12
        | Insn::BorD12
        | Insn::BxorD12
        | Insn::BldnotD12
        | Insn::BandnotD12
        | Insn::BornotD12
        | Insn::Shal
        | Insn::Shll
        | Insn::Shar
        | Insn::Shlr
        | Insn::Shll2
        | Insn::Shll8
        | Insn::Shll16
        | Insn::Shlr2
        | Insn::Shlr8
        | Insn::Shlr16
        | Insn::Rotl
        | Insn::Rotr
        | Insn::Rotcl
        | Insn::Rotcr
        | Insn::Shad
        | Insn::Shld => logic_shift::exec_logic_shift(b, insn, &ops, endian)?,

        Insn::Bra
        | Insn::Bsr
        | Insn::Braf
        | Insn::Bsrf
        | Insn::Bf
        | Insn::Bfs
        | Insn::Bt
        | Insn::Bts
        | Insn::Jmp
        | Insn::Jsr
        | Insn::Rts
        | Insn::Rtsn
        | Insn::Rtvn
        | Insn::JsrnMem
        | Insn::JsrnTbr
        | Insn::Trapa
        | Insn::Nop
        | Insn::Clrt
        | Insn::Sett
        | Insn::Clrs
        | Insn::Sets
        | Insn::Rte
        | Insn::Sleep
        | Insn::Ldtlb
        | Insn::Resbank
        | Insn::StcSr
        | Insn::StcGbr
        | Insn::StcVbr
        | Insn::StcSsr
        | Insn::StcSpc
        | Insn::StcSgr
        | Insn::StcDbr
        | Insn::StcTbr
        | Insn::StcRbank
        | Insn::StsMach
        | Insn::StsMacl
        | Insn::StsPr
        | Insn::StsFpscr
        | Insn::StsFpul
        | Insn::LdcSr
        | Insn::LdcGbr
        | Insn::LdcVbr
        | Insn::LdcSsr
        | Insn::LdcSpc
        | Insn::LdcSgr
        | Insn::LdcDbr
        | Insn::LdcTbr
        | Insn::LdcRbank
        | Insn::LdsMach
        | Insn::LdsMacl
        | Insn::LdsPr
        | Insn::LdsFpscr
        | Insn::LdsFpul
        | Insn::StcmSr
        | Insn::StcmGbr
        | Insn::StcmVbr
        | Insn::StcmSsr
        | Insn::StcmSpc
        | Insn::StcmSgr
        | Insn::StcmDbr
        | Insn::StcmRbank
        | Insn::StsmMach
        | Insn::StsmMacl
        | Insn::StsmPr
        | Insn::StsmFpscr
        | Insn::StsmFpul
        | Insn::LdcmSr
        | Insn::LdcmGbr
        | Insn::LdcmVbr
        | Insn::LdcmSsr
        | Insn::LdcmSpc
        | Insn::LdcmSgr
        | Insn::LdcmDbr
        | Insn::LdcmRbank
        | Insn::LdsmMach
        | Insn::LdsmMacl
        | Insn::LdsmPr
        | Insn::LdsmFpscr
        | Insn::LdsmFpul
        | Insn::Pref
        | Insn::Ocbi
        | Insn::Ocbp
        | Insn::Ocbwb
        | Insn::Icbi
        | Insn::Prefi
        | Insn::Synco
        | Insn::Movca
        | Insn::Movli
        | Insn::Movco
        | Insn::CasL
        | Insn::Ldbank
        | Insn::Stbank => branch_sys::exec_branch_sys(b, insn, &ops, pc, endian)?,

        Insn::FmovSLd
        | Insn::FmovSLdp
        | Insn::FmovSIdxLd
        | Insn::FmovSSt
        | Insn::FmovSStp
        | Insn::FmovSIdxSt
        | Insn::FmovSD12Ld
        | Insn::FmovSD12St
        | Insn::FmovReg
        | Insn::Fadd
        | Insn::Fsub
        | Insn::Fmul
        | Insn::Fdiv
        | Insn::Fmac
        | Insn::FcmpEq
        | Insn::FcmpGt
        | Insn::Fsts
        | Insn::Flds
        | Insn::Float
        | Insn::Ftrc
        | Insn::Fldi0
        | Insn::Fldi1
        | Insn::Fneg
        | Insn::Fabs
        | Insn::Fsqrt
        | Insn::Fschg
        | Insn::Fpchg
        | Insn::Frchg
        | Insn::Fcnvsd
        | Insn::Fcnvds
        | Insn::Fsca
        | Insn::Fsrra
        | Insn::Fipr
        | Insn::Ftrv => fp::exec_fp(b, insn, &ops, endian)?,
    }
    Ok(true)
}
