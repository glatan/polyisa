// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 従来経路ディスパッチの統括と 64 ビットモード下の 32 ビット書き込みゼロ拡張である。

use polyisa_guest_x86::Insn;
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_sem::Backend;

use super::legacy_alu::dispatch_alu;
use super::legacy_cmp_bit::dispatch_cmp_bit;
use super::legacy_ctrl_sys::dispatch_ctrl_sys;
use super::legacy_mov::dispatch_mov;
use super::legacy_simd_x87::dispatch_simd_x87;

pub(super) struct LegacyCtx {
    pub(super) eip: u32,
    pub(super) word: u128,
    pub(super) nbytes: u64,
    pub(super) off: u64,
    pub(super) is64: bool,
    pub(super) rex: u8,
    pub(super) has66: bool,
    pub(super) has_f2: bool,
    pub(super) rep: bool,
    pub(super) seg: Option<u64>,
    pub(super) rex_w: bool,
}

impl LegacyCtx {
    #[inline]
    pub(super) fn imm32(&self) -> u32 {
        (self.word as u32).swap_bytes()
    }

    #[inline]
    pub(super) fn disp8(&self) -> i8 {
        (self.word & 0xff) as u8 as i8
    }

    #[inline]
    pub(super) fn disp32(&self) -> i32 {
        self.imm32() as i32
    }

    #[inline]
    pub(super) fn modrm(&self) -> u8 {
        ((self.word >> ((self.nbytes - 2 - self.off) * 8)) & 0xff) as u8
    }

    #[inline]
    pub(super) fn reg(&self) -> Gpr {
        Gpr(((self.modrm() >> 3) & 7) | (((self.rex >> 2) & 1) << 3))
    }

    #[inline]
    pub(super) fn rm(&self) -> Gpr {
        Gpr((self.modrm() & 7) | ((self.rex & 1) << 3))
    }

    #[inline]
    pub(super) fn modrm0f(&self) -> u8 {
        ((self.word >> ((self.nbytes - 3 - self.off) * 8)) & 0xff) as u8
    }

    #[inline]
    pub(super) fn xmm_reg(&self) -> polyisa_guest_x86::sem::Xmm {
        polyisa_guest_x86::sem::Xmm((self.modrm0f() >> 3) & 7)
    }

    #[inline]
    pub(super) fn xmm_reg_r(&self) -> polyisa_guest_x86::sem::Xmm {
        polyisa_guest_x86::sem::Xmm(((self.modrm0f() >> 3) & 7) | (((self.rex >> 2) & 1) << 3))
    }

    #[inline]
    pub(super) fn xmm_rm_b(&self) -> polyisa_guest_x86::sem::Xmm {
        polyisa_guest_x86::sem::Xmm((self.modrm0f() & 7) | ((self.rex & 1) << 3))
    }

    #[inline]
    pub(super) fn rm0f(&self) -> Gpr {
        Gpr((self.modrm0f() & 7) | ((self.rex & 1) << 3))
    }

    #[inline]
    pub(super) fn sib0f(&self) -> u8 {
        ((self.word >> ((self.nbytes - 4 - self.off) * 8)) & 0xff) as u8
    }

    #[inline]
    pub(super) fn sib0f_shift(&self) -> u32 {
        ((self.sib0f() >> 6) & 3) as u32
    }

    #[inline]
    pub(super) fn sib0f_idx_raw(&self) -> u8 {
        (self.sib0f() >> 3) & 7
    }

    #[inline]
    pub(super) fn sib0f_idx(&self) -> Gpr {
        Gpr(self.sib0f_idx_raw() | (((self.rex >> 1) & 1) << 3))
    }

    #[inline]
    pub(super) fn sib0f_base(&self) -> Gpr {
        Gpr((self.sib0f() & 7) | ((self.rex & 1) << 3))
    }

    #[inline]
    pub(super) fn sib0f_no_index(&self) -> bool {
        self.sib0f_idx_raw() == 4 && (self.rex >> 1) & 1 == 0
    }

    #[inline]
    pub(super) fn reg0f_as_gpr(&self) -> Gpr {
        Gpr(((self.modrm0f() >> 3) & 7) | (((self.rex >> 2) & 1) << 3))
    }

    #[inline]
    pub(super) fn push_r(&self) -> Gpr {
        Gpr(((self.word as u8) & 7) | ((self.rex & 1) << 3))
    }

    #[inline]
    pub(super) fn sib(&self) -> u8 {
        ((self.word >> ((self.nbytes - 3 - self.off) * 8)) & 0xff) as u8
    }

    #[inline]
    pub(super) fn sib_shift(&self) -> u32 {
        ((self.sib() >> 6) & 3) as u32
    }

    #[inline]
    pub(super) fn sib_idx_raw(&self) -> u8 {
        (self.sib() >> 3) & 7
    }

    #[inline]
    pub(super) fn sib_idx(&self) -> Gpr {
        Gpr(self.sib_idx_raw() | (((self.rex >> 1) & 1) << 3))
    }

    #[inline]
    pub(super) fn sib_base(&self) -> Gpr {
        Gpr((self.sib() & 7) | ((self.rex & 1) << 3))
    }

    #[inline]
    pub(super) fn no_index(&self) -> bool {
        self.sib_idx_raw() == 4 && (self.rex >> 1) & 1 == 0
    }
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub(super) fn dispatch<B: Backend>(
    b: &mut B,
    insn: Insn,
    eip: u32,
    word: u128,
    nbytes: u64,
    off: u64,
    is64: bool,
    rex: u8,
    has66: bool,
    has_f2: bool,
    rep: bool,
    seg: Option<u64>,
) -> Result<(), B::Exit> {
    let rex_w = rex & 8 != 0;
    let ctx = LegacyCtx {
        eip,
        word,
        nbytes,
        off,
        is64,
        rex,
        has66,
        has_f2,
        rep,
        seg,
        rex_w,
    };
    let reg = || ctx.reg();
    let rm = || ctx.rm();
    let rm0f = || ctx.rm0f();
    let reg0f_as_gpr = || ctx.reg0f_as_gpr();
    let r: Result<(), B::Exit> = dispatch_alu(b, insn, &ctx)
        .or_else(|| dispatch_cmp_bit(b, insn, &ctx))
        .or_else(|| dispatch_mov(b, insn, &ctx))
        .or_else(|| dispatch_ctrl_sys(b, insn, &ctx))
        .or_else(|| dispatch_simd_x87(b, insn, &ctx))
        .unwrap_or_else(|| {
            // オペコード表経路の命令は dispatch_map が処理する。ここに来たのは
            // 経路選択の誤り。
            sem::nop(b)
        });
    if is64 && !rex_w {
        // 64ビットでの32ビット書き込みは上位をゼロ拡張する。
        // REX.W の64ビット書き込みは full64 のため消さない。
        // PUSH/POP は REX.W なしでも64ビットが既定のため消さない（0x5B 等）。
        let dst: Option<Gpr> = match insn {
            Insn::IncEax
            | Insn::DecEax
            | Insn::AddEax
            | Insn::SubEax
            | Insn::AndEax
            | Insn::OrEax
            | Insn::XorImm
            | Insn::EnCwde => Some(Gpr(0)),
            Insn::IncEcx | Insn::DecEcx => Some(Gpr(1)),
            Insn::IncEdx | Insn::DecEdx | Insn::EnCdq => Some(Gpr(2)),
            Insn::IncEbx | Insn::DecEbx => Some(Gpr(3)),
            Insn::IncEsp | Insn::DecEsp => Some(Gpr(4)),
            Insn::IncEbp | Insn::DecEbp => Some(Gpr(5)),
            Insn::IncEsi | Insn::DecEsi => Some(Gpr(6)),
            Insn::IncEdi | Insn::DecEdi => Some(Gpr(7)),
            Insn::AddRm32
            | Insn::AdcRm32
            | Insn::SbbRm32
            | Insn::SubRm32
            | Insn::AndRm32
            | Insn::OrRm32
            | Insn::XorRm32
            | Insn::MovMr32
            | Insn::MovRmImm
            | Insn::SubRm32Imm
            | Insn::AddRm32Imm
            | Insn::OrRm32Imm
            | Insn::AdcRm32Imm
            | Insn::SbbRm32Imm
            | Insn::AndRm32Imm
            | Insn::XorRm32Imm
            | Insn::CmpRm32Imm
            | Insn::AndRmImm8
            | Insn::AddRmImm8
            | Insn::OrRmImm8
            | Insn::AdcRmImm8
            | Insn::SbbRmImm8
            | Insn::SubRmImm8
            | Insn::XorRmImm8
            | Insn::CmpRmImm8
            | Insn::ShrRm32Imm8
            | Insn::ShrRm321
            | Insn::ShlRm32Imm8
            | Insn::ShlRm321
            | Insn::SarRm321
            | Insn::SarRm32Imm8
            | Insn::RorRm32Imm8
            | Insn::RolRm32Imm8
            | Insn::SarRm32Cl
            | Insn::ShlRm32Cl
            | Insn::RolRm32Cl
            | Insn::ShrRm32Cl
            | Insn::NotRm32
            | Insn::NegRm32
            | Insn::IncRm
            | Insn::DecRm => Some(rm()),
            Insn::MovRm32
            | Insn::Movsxd
            | Insn::MovsxdMemnd
            | Insn::MovsxdMem8
            | Insn::MovsxdMem32
            | Insn::MovsxdRip
            | Insn::MovsxdSib
            | Insn::MovsxdSibd
            | Insn::MovsxdSibd32
            | Insn::ImulRImm
            | Insn::ImulRImm8
            | Insn::ImulRImm8Mem8
            | Insn::ImulRImm8Mem32
            | Insn::ImulRImm8Rip
            | Insn::ImulRImmRip => Some(reg()),
            Insn::Cmovb
            | Insn::Cmovne
            | Insn::Cmove
            | Insn::Cmovns
            | Insn::Cmovbe
            | Insn::CmovbeMemnd
            | Insn::Cmova
            | Insn::Cmovae
            | Insn::CmovaeMem8
            | Insn::Cmovo
            | Insn::Cmovno
            | Insn::Cmovs
            | Insn::Cmovp
            | Insn::Cmovnp
            | Insn::Cmovl
            | Insn::Cmovge
            | Insn::Cmovle
            | Insn::Cmovg
            | Insn::MovzxR32M16Mem32
            | Insn::MovzxR32M16Memnd
            | Insn::MovzxR32M16Sib
            | Insn::MovzxR32M16Sibabs
            | Insn::MovzxR32M16Sibd
            | Insn::MovzxR32M16Sibd32
            | Insn::MovsxR32M8Mem32
            | Insn::MovsxR32M8Sibd32
            | Insn::MovzxR32M16Rip
            | Insn::MovzxR32M8Rip
            | Insn::MovzxR32M8Memnd
            | Insn::MovzxR32M8Mem8
            | Insn::MovzxR32M8Mem32
            | Insn::MovzxR32M8Sib
            | Insn::MovzxR32M8Sibd
            | Insn::MovzxR32M8Sibd32
            | Insn::MovzxR32R8
            | Insn::MovzxR32R16
            | Insn::MovzxR32M16Mem8
            | Insn::MovsxR32R16
            | Insn::MovsxR32R8
            | Insn::MovsxR32M16Mem8
            | Insn::MovsxR32M16Sibd32
            | Insn::MovsxR32M8Mem8
            | Insn::MovsxR32M8Memnd
            | Insn::MovsxR32M8Rip
            | Insn::MovsxR32M8Sib
            | Insn::MovsxR32M8Sibd
            | Insn::ImulRRm
            | Insn::ImulRMemnd
            | Insn::ImulRMem8
            | Insn::ImulRMem32
            | Insn::ImulRSibd
            | Insn::ImulRSibabs
            | Insn::ImulRRip
            | Insn::BsfRRm
            | Insn::BsfRMemnd
            | Insn::BsfRMem8
            | Insn::BsfRMem32
            | Insn::BsfRRip
            | Insn::BsrRRm
            | Insn::BsrRMemnd
            | Insn::BsrRMem8
            | Insn::BsrRMem32
            | Insn::BsrRRip
            | Insn::Cvttsd2siM64Sib => Some(reg0f_as_gpr()),
            Insn::Pmovmskb => Some(reg0f_as_gpr()),
            // BTS の宛先は rm 側（reg0f はビット番号）。上位は rm の
            // 32 ビット書き戻しで消える。
            Insn::BtsR32Rm => Some(rm0f()),
            Insn::AddRRip
            | Insn::AddRMemnd
            | Insn::AddRMem8
            | Insn::AddRMem32
            | Insn::AddRSib
            | Insn::AddRSibabs
            | Insn::SubRMemnd
            | Insn::SubRMem8
            | Insn::SubRMem32
            | Insn::SubRRip
            | Insn::XorRMemnd
            | Insn::XorRMem8
            | Insn::XorRMem32
            | Insn::XorRSib
            | Insn::XorRSibd
            | Insn::XorRSibd32
            | Insn::XorRRip
            | Insn::AndRMemnd
            | Insn::AndRMem8
            | Insn::AndRMem32
            | Insn::AndRSib
            | Insn::AndRSibd32
            | Insn::AndRRip
            | Insn::AdcRMemnd
            | Insn::AdcRMem8
            | Insn::AdcRMem32
            | Insn::AdcRSibd
            | Insn::AdcRSibabs
            | Insn::AdcRRip
            | Insn::SbbRMemnd
            | Insn::SbbRMem8
            | Insn::SbbRMem32
            | Insn::SbbRRip
            | Insn::OrRRip
            | Insn::OrRMemnd
            | Insn::OrRMem8
            | Insn::OrRMem32
            | Insn::OrRSibabs
            | Insn::MovEaxMem8
            | Insn::MovEaxMemnd
            | Insn::MovEaxMem32
            | Insn::MovEaxAbs
            | Insn::MovEaxSib
            | Insn::MovEaxSibd
            | Insn::MovEaxSibd32
            | Insn::MovEaxSibabs
            | Insn::XchgRRm
            | Insn::XchgRMemnd
            | Insn::XchgRMem8
            | Insn::XchgRMem32
            | Insn::XchgRRip => Some(reg()),
            Insn::MovR32Imm => Some(Gpr((((word >> 32) & 7) as u8) | ((rex & 1) << 3))),
            Insn::XchgRcxAx
            | Insn::XchgRdxAx
            | Insn::XchgRbxAx
            | Insn::XchgRspAx
            | Insn::XchgRbpAx
            | Insn::XchgRsiAx
            | Insn::XchgRdiAx => Some(Gpr(((word as u8) & 7) | ((rex & 1) << 3))),
            Insn::LeaM8
            | Insn::LeaM32
            | Insn::LeaMnd
            | Insn::LeaAbs
            | Insn::LeaSib
            | Insn::LeaSibd
            | Insn::LeaSibd32
            | Insn::LeaSibabs => Some(reg()),
            _ => None,
        };
        if let Some(d) = dst {
            // MOVSXD は REX.W 時に符号拡張の上位を保持するため clear_hi しない。
            // 32ビット時は下位書込みのゼロ拡張として clear_hi する。
            let skip = (rex_w
                && matches!(
                    insn,
                    Insn::Movsxd
                        | Insn::MovsxdMemnd
                        | Insn::MovsxdMem8
                        | Insn::MovsxdMem32
                        | Insn::MovsxdRip
                        | Insn::MovsxdSib
                        | Insn::MovsxdSibd
                        | Insn::MovsxdSibd32
                ))
                || (rex_w
                    && matches!(
                        insn,
                        Insn::RolRm32Cl
                            | Insn::ImulRSibabs
                            | Insn::OrRSibabs
                            | Insn::MovsxR32M8Sibd32
                            | Insn::ImulRImmRip
                            | Insn::CmovbeMemnd
                            | Insn::CmovaeMem8
                            | Insn::MovsxR32R16
                            | Insn::Cvttsd2siM64Sib
                    ))
                || (has66
                    && matches!(
                        insn,
                        Insn::XorRm32 | Insn::RolRm32Imm8 | Insn::MovEaxMem8 | Insn::AndRSibd32
                    ));
            if !skip {
                sem::clear_hi(b, d);
            }
        }
        // 32ビット DIV/MUL/IMUL/IDIV のみゼロ拡張する。64ビット DIV (REX.W) は full64 のため消さない。
        if !rex_w
            && matches!(
                insn,
                Insn::MulRm32
                    | Insn::MulRm32Sib
                    | Insn::ImulRm32
                    | Insn::DivRm32
                    | Insn::IdivRm32
                    | Insn::DivRm32Mem8
                    | Insn::DivRm32Sib
                    | Insn::DivRm32Sibd
            )
        {
            sem::clear_hi(b, Gpr(0));
            sem::clear_hi(b, Gpr(2));
        }
        // 32ビット XCHG は dst と RAX の両方をゼロ拡張する。64ビット XCHG (REX.W) は full64.
        if !rex_w
            && matches!(
                insn,
                Insn::XchgRRm
                    | Insn::XchgRMemnd
                    | Insn::XchgRMem8
                    | Insn::XchgRMem32
                    | Insn::XchgRRip
                    | Insn::XchgRcxAx
                    | Insn::XchgRdxAx
                    | Insn::XchgRbxAx
                    | Insn::XchgRspAx
                    | Insn::XchgRbpAx
                    | Insn::XchgRsiAx
                    | Insn::XchgRdiAx
            )
        {
            sem::clear_hi(b, Gpr(0));
        }
    }
    r
}
