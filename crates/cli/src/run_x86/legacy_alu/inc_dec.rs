// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 従来経路の INC・DEC・NOT・NEG 命令ディスパッチである。

use polyisa_guest_x86::Insn;
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_sem::Backend;

use super::super::legacy_dispatch::LegacyCtx;

pub(super) fn dispatch_inc_dec<B: Backend>(
    b: &mut B,
    insn: Insn,
    ctx: &LegacyCtx,
) -> Option<Result<(), B::Exit>> {
    let LegacyCtx {
        eip,
        nbytes,
        is64,
        rex,
        has66,
        seg,
        rex_w,
        ..
    } = *ctx;
    let imm32 = || ctx.imm32();
    let disp8 = || ctx.disp8();
    let disp32 = || ctx.disp32();
    let modrm = || ctx.modrm();
    let rm = || ctx.rm();
    let sib_shift = || ctx.sib_shift();
    let sib_idx = || ctx.sib_idx();
    let sib_base = || ctx.sib_base();
    let no_index = || ctx.no_index();
    let r: Result<(), B::Exit> = match insn {
        Insn::IncEax => sem::inc_r32(b, Gpr(0)),
        Insn::IncEcx => sem::inc_r32(b, Gpr(1)),
        Insn::IncEdx => sem::inc_r32(b, Gpr(2)),
        Insn::IncEbx => sem::inc_r32(b, Gpr(3)),
        Insn::IncEsp => sem::inc_r32(b, Gpr(4)),
        Insn::IncEbp => sem::inc_r32(b, Gpr(5)),
        Insn::IncEsi => sem::inc_r32(b, Gpr(6)),
        Insn::IncEdi => sem::inc_r32(b, Gpr(7)),
        Insn::DecEax => sem::dec_r32(b, Gpr(0)),
        Insn::DecEcx => sem::dec_r32(b, Gpr(1)),
        Insn::DecEdx => sem::dec_r32(b, Gpr(2)),
        Insn::DecEbx => sem::dec_r32(b, Gpr(3)),
        Insn::DecEsp => sem::dec_r32(b, Gpr(4)),
        Insn::DecEbp => sem::dec_r32(b, Gpr(5)),
        Insn::DecEsi => sem::dec_r32(b, Gpr(6)),
        Insn::DecEdi => sem::dec_r32(b, Gpr(7)),
        Insn::IncRm => {
            // FF /0 reg-direct。rm() が対象。
            if rex_w {
                sem::inc_r64(b, rm())
            } else {
                sem::inc_r32(b, rm())
            }
        }
        Insn::IncRmMemnd => {
            // FF /0 mod=00 [base]。CF 以外の 5 旗を更新する。
            sem::inc_r32_memnd(b, rm())
        }
        Insn::IncRmSib => {
            // FF /0 SIB mod=00 [base+index*scale]。sed 0x4ca2c7 対応。CF は残す。
            if no_index() {
                sem::inc_r32_memnd(b, sib_base())
            } else {
                sem::inc_r32_sib(b, sib_base(), sib_idx(), sib_shift())
            }
        }
        Insn::IncRmSibd => {
            // FF /0 SIB mod=01 [base+index*scale+disp8]。CF 以外の 5 旗を更新する。
            if no_index() {
                sem::inc_r32_mem8(b, sib_base(), disp8())
            } else {
                sem::inc_r32_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8())
            }
        }
        Insn::IncRmSibd32 => {
            // FF /0 SIB mod=10 [base+index*scale+disp32]。basename 0x4899d0 対応。
            // 66 付きは16ビット。gzip 0x484ac0 の incw 0x484(%rax,%rsi,4)。
            if has66 {
                if no_index() {
                    sem::inc_r16_mem32(b, sib_base(), disp32())
                } else {
                    sem::inc_r16_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp32())
                }
            } else if no_index() {
                sem::inc_r32_mem32(b, sib_base(), disp32())
            } else {
                sem::inc_r32_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp32())
            }
        }
        Insn::DecRm => {
            // FF /1 reg-direct。
            if rex_w {
                sem::dec_r64(b, rm())
            } else {
                sem::dec_r32(b, rm())
            }
        }
        Insn::DecRmSib => {
            // FF /1 SIB mod=00 [base+index*scale]。xxd 0x4b2bee 対応。CF は残す。
            if no_index() {
                sem::dec_r32_memnd(b, sib_base())
            } else {
                sem::dec_r32_sib(b, sib_base(), sib_idx(), sib_shift())
            }
        }
        Insn::DecRmSibd => {
            // FF /1 SIB mod=01 [base+index*scale+disp8]。CF 以外の 5 旗を更新する。
            if no_index() {
                sem::dec_r32_mem8(b, sib_base(), disp8())
            } else {
                sem::dec_r32_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8())
            }
        }
        Insn::DecRmSibd32 => {
            // FF /1 SIB mod=10 [base+index*scale+disp32]。CF は残す。
            if no_index() {
                sem::dec_r32_mem32(b, sib_base(), disp32())
            } else {
                sem::dec_r32_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp32())
            }
        }
        Insn::IncRmMem32 => {
            // FF /0 mod=10 [base+disp32]。uname 0x4b3c4a 対応。
            // 66 付きは16ビット。gzip 0x484a42 の incw 0x13a8(%rdx)。
            if has66 {
                sem::inc_r16_mem32(b, rm(), disp32())
            } else {
                sem::inc_r32_mem32(b, rm(), disp32())
            }
        }
        Insn::DecRmMem32 => {
            // FF /1 mod=10 [base+disp32]。gzip 0x484714 の decl 0x2af4(%rbx)。CF は残す。
            sem::dec_r32_mem32(b, rm(), disp32())
        }
        Insn::IncRmMem8 => {
            // FF /0 mod=01 [base+disp8] (SIBなし)。CF 以外の 5 旗を更新する。
            sem::inc_r32_mem8(b, rm(), disp8())
        }
        Insn::IncRmRip => {
            // FF /0 mod=00 rm=101。64ビットは [RIP+disp32]、32ビットは [disp32]。
            if is64 {
                sem::inc_r32_rip(b, eip as u64 + nbytes, disp32())
            } else {
                let a = seg.map_or(imm32(), |s| (s as u32).wrapping_add(imm32()));
                sem::inc_r32_abs(b, a)
            }
        }
        Insn::DecRmMem8 => {
            // FF /1 mod=01 [base+disp8] (SIBなし)。CF 以外の 5 旗を更新する。
            sem::dec_r32_mem8(b, rm(), disp8())
        }
        Insn::DecRmRip => {
            // FF /1 mod=00 rm=101。64ビットは [RIP+disp32]、32ビットは [disp32]。
            if is64 {
                sem::dec_r32_rip(b, eip as u64 + nbytes, disp32())
            } else {
                let a = seg.map_or(imm32(), |s| (s as u32).wrapping_add(imm32()));
                sem::dec_r32_abs(b, a)
            }
        }
        Insn::DecR8 => {
            // FE /1 mod=11。dc 0x40efa1 の dec %dl。CF は残す。
            let rm_f = modrm() & 7;
            let (rd, high) = if rex != 0 {
                (Gpr(rm_f | ((rex & 1) << 3)), false)
            } else if rm_f < 4 {
                (Gpr(rm_f), false)
            } else {
                (Gpr(rm_f - 4), true)
            };
            sem::dec_r8(b, rd, high)
        }
        Insn::DecM8Memnd => {
            // FE /1 mod=00 [base]。dc 0x40abca の dec byte [rcx]。CF は残す。
            sem::dec_m8_memnd(b, rm())
        }
        Insn::IncR8 => {
            let rm_f = modrm() & 7;
            let (rd, high) = if rex != 0 {
                (Gpr(rm_f | ((rex & 1) << 3)), false)
            } else if rm_f < 4 {
                (Gpr(rm_f), false)
            } else {
                (Gpr(rm_f - 4), true)
            };
            sem::inc_r8(b, rd, high)
        }
        Insn::IncM8Rip => {
            // FE /0 mod=00 rm=101。64ビットは RIP 相対、i386 は絶対番地。
            if is64 {
                sem::inc_m8_rip(b, eip as u64 + nbytes, disp32())
            } else {
                sem::inc_m8_abs(b, disp32() as u32)
            }
        }
        Insn::NotRm32 => {
            if rex_w {
                sem::not_rm64(b, rm())
            } else {
                sem::not_rm32(b, rm())
            }
        }
        Insn::NegRm32 => {
            if rex_w {
                sem::neg_rm64(b, rm())
            } else {
                sem::neg_rm32(b, rm())
            }
        }
        _ => return None,
    };
    Some(r)
}
