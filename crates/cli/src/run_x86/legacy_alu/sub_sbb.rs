// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 従来経路の SUB・SBB 命令ディスパッチである。

use polyisa_guest_x86::Insn;
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_sem::Backend;

use super::super::legacy_dispatch::LegacyCtx;

pub(super) fn dispatch_sub_sbb<B: Backend>(
    b: &mut B,
    insn: Insn,
    ctx: &LegacyCtx,
) -> Option<Result<(), B::Exit>> {
    let LegacyCtx {
        eip,
        word,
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
    let reg = || ctx.reg();
    let rm = || ctx.rm();
    let sib_shift = || ctx.sib_shift();
    let sib_idx = || ctx.sib_idx();
    let sib_base = || ctx.sib_base();
    let no_index = || ctx.no_index();
    let r: Result<(), B::Exit> = match insn {
        Insn::SubMRSibd => {
            // 29 /r SIB mod=01 [base+index*scale+disp8]。wc 0x49e1db 対応。
            if no_index() {
                if rex_w {
                    sem::sub_m64_r64_mem8(b, sib_base(), disp8(), reg())
                } else {
                    sem::sub_m32_r32_mem8(b, sib_base(), disp8(), reg())
                }
            } else if rex_w {
                sem::sub_m64_r64_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8(), reg())
            } else {
                sem::sub_m32_r32_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8(), reg())
            }
        }
        Insn::SubM32R32Mem8 => {
            // 29 /r mod=01 [base+disp8]。src は reg フィールド。
            if has66 {
                sem::sub_m16_r16_mem8(b, rm(), disp8(), reg())
            } else if rex_w {
                sem::sub_m64_r64_mem8(b, rm(), disp8(), reg())
            } else {
                sem::sub_m32_r32_mem8(b, rm(), disp8(), reg())
            }
        }
        Insn::SbbM32R32Mem8 => {
            // 19 /r mod=01 [base+disp8]。src は reg フィールド。i386 musl の 64bit 演算で使う。
            sem::sbb_m32_r32_mem8(b, rm(), disp8(), reg())
        }
        Insn::SbbM32R32Sibd => {
            if no_index() {
                sem::sbb_m32_r32_mem8(b, sib_base(), disp8(), reg())
            } else {
                sem::sbb_m32_r32_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8(), reg())
            }
        }
        Insn::SubM32Imm8Sibd32 => {
            // 83 /5 SIB mod=10 (8B)。disp32 は word 下位9–40ビット、imm8 は下位。
            let d32 = (((word >> 8) & 0xffff_ffff) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8 as i8;
            if no_index() {
                sem::sub_rm32_imm8_mem32(b, sib_base(), d32, imm)
            } else {
                sem::sub_m32_imm8_sibd32(b, sib_base(), sib_idx(), sib_shift(), d32, imm)
            }
        }
        Insn::SubM32R32Mem32 => {
            // 29 /r mod=10 [base+disp32]。gzip 0x48473b の subl %eax, 0x2af8(%rbx)。
            if rex_w {
                sem::sub_m64_r64_mem32(b, rm(), disp32(), reg())
            } else {
                sem::sub_m32_r32_mem32(b, rm(), disp32(), reg())
            }
        }
        Insn::SubM32R32Sibd32 => {
            // 29 /r SIB mod=10 [base+index*scale+disp32]。i386 deluser 0x804fce9 対応。
            if no_index() {
                if rex_w {
                    sem::sub_m64_r64_mem32(b, sib_base(), disp32(), reg())
                } else {
                    sem::sub_m32_r32_mem32(b, sib_base(), disp32(), reg())
                }
            } else if rex_w {
                sem::sub_m64_r64_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp32(), reg())
            } else {
                sem::sub_m32_r32_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp32(), reg())
            }
        }
        Insn::SbbRm32 => {
            if rex_w {
                sem::sbb_rm64(b, rm(), reg())
            } else {
                sem::sbb_rm32(b, rm(), reg())
            }
        }
        Insn::SubM8R8 => {
            // 28 /r mod=11 reg-direct。dst は rm、src は reg.
            let reg_f = (modrm() >> 3) & 7;
            let rm_f = modrm() & 7;
            let (src, src_high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            let (dst, dst_high) = if rex != 0 {
                (Gpr(rm_f | ((rex & 1) << 3)), false)
            } else if rm_f < 4 {
                (Gpr(rm_f), false)
            } else {
                (Gpr(rm_f - 4), true)
            };
            sem::sub_m8_r8(b, dst, dst_high, src, src_high)
        }
        Insn::SubM8R8Sib => {
            // 28 /r SIB mod=00。dc 0x40abb4 の sub [rdi+rax], cl。
            let reg_f = (modrm() >> 3) & 7;
            let (src, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            if no_index() {
                sem::sub_m8_r8_memnd(b, sib_base(), src, high)
            } else {
                sem::sub_m8_r8_sib(b, sib_base(), sib_idx(), sib_shift(), src, high)
            }
        }
        Insn::SubEax => {
            if rex_w {
                sem::sub_rm64_imm(b, Gpr(0), imm32())
            } else {
                sem::sub_eax(b, imm32())
            }
        }
        Insn::SbbRmImm8 => {
            if rex_w {
                sem::sbb_rm64_imm8(b, rm(), disp8())
            } else {
                sem::sbb_rm32_imm8(b, rm(), disp8())
            }
        }
        Insn::SubRmImm8 => {
            if rex_w {
                sem::sub_rm64_imm8(b, rm(), disp8())
            } else {
                sem::sub_rm32_imm8(b, rm(), disp8())
            }
        }
        Insn::SubRmImm8Mem8 => {
            // 83 /5 mod=01 [base+disp8],imm8 (32b)。disp は (word>>8) 下位8、imm は最下位8.
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::sub_rm64_imm8_mem8(b, rm(), d8, imm)
            } else {
                sem::sub_rm32_imm8_mem8(b, rm(), d8, imm)
            }
        }
        Insn::SubRmImm8Memnd => {
            // 83 /5 mod=00 [base],imm8 (24b)。imm は最下位8.
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::sub_rm64_imm8_memnd(b, rm(), imm)
            } else {
                sem::sub_rm32_imm8_memnd(b, rm(), imm)
            }
        }
        Insn::SubRmImm8Mem32 => {
            // 83 /5 mod=10 [base+disp32],imm8 (56b)。disp は (word>>8) 下位32 LE、imm は最下位8.
            let disp = ((word >> 8) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::sub_rm64_imm8_mem32(b, rm(), disp, imm)
            } else {
                sem::sub_rm32_imm8_mem32(b, rm(), disp, imm)
            }
        }
        Insn::SbbRmImm8Sibd => {
            // 83 /3 SIB mod=01。fsck 0x4d272f の sbbl $-1, 0x14(%rsp)。
            let sib_v = ((word >> 16) & 0xff) as u8;
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8 as i8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                if rex_w {
                    sem::sbb_rm64_imm8_mem8(b, base, d8, imm)
                } else {
                    sem::sbb_rm32_imm8_mem8(b, base, d8, imm)
                }
            } else if rex_w {
                sem::sbb_rm64_imm8_sibd(b, base, idx, shift, d8, imm)
            } else {
                sem::sbb_rm32_imm8_sibd(b, base, idx, shift, d8, imm)
            }
        }
        Insn::SubRmImm8Sibd => {
            // 83 /5 SIB mod=01 [base+disp8],imm8 (40b)。seq 0x4d0bfa の subl $0x1c, 0x58(%rsp)。
            let sib_v = ((word >> 16) & 0xff) as u8;
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8 as i8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                if has66 {
                    sem::sub_m16_imm8_mem8(b, base, d8, imm)
                } else if rex_w {
                    sem::sub_rm64_imm8_mem8(b, base, d8, imm)
                } else {
                    sem::sub_rm32_imm8_mem8(b, base, d8, imm)
                }
            } else if has66 {
                sem::sub_m16_imm8_sibd(b, base, idx, shift, d8, imm)
            } else if rex_w {
                sem::sub_rm64_imm8_sibd(b, base, idx, shift, d8, imm)
            } else {
                sem::sub_rm32_imm8_sibd(b, base, idx, shift, d8, imm)
            }
        }
        Insn::SubRm32Imm => {
            if rex_w {
                sem::sub_rm64_imm(b, rm(), imm32())
            } else {
                sem::sub_rm32_imm(b, rm(), imm32())
            }
        }
        Insn::SubRm64Imm => sem::sub_rm64_imm(b, rm(), imm32()),
        Insn::SbbRm32Imm => {
            if rex_w {
                sem::sbb_rm64_imm(b, rm(), imm32())
            } else {
                sem::sbb_rm32_imm(b, rm(), imm32())
            }
        }
        Insn::SbbRMemnd => {
            if rex_w {
                sem::sbb_r64_memnd(b, reg(), rm())
            } else {
                sem::sbb_r32_memnd(b, reg(), rm())
            }
        }
        Insn::SbbRMem8 => {
            if rex_w {
                sem::sbb_r64_mem8(b, reg(), rm(), disp8())
            } else {
                sem::sbb_r32_mem8(b, reg(), rm(), disp8())
            }
        }
        Insn::SbbRMem32 => {
            if rex_w {
                sem::sbb_r64_mem32(b, reg(), rm(), disp32())
            } else {
                sem::sbb_r32_mem32(b, reg(), rm(), disp32())
            }
        }
        Insn::SbbRRip => {
            if rex_w {
                sem::sbb_r64_rip(b, reg(), eip as u64 + nbytes, disp32())
            } else if is64 {
                sem::sbb_r32_rip(b, reg(), eip as u64 + nbytes, disp32())
            } else {
                sem::sbb_r32_abs(b, reg(), imm32())
            }
        }
        Insn::SubRMemnd => {
            if rex_w {
                sem::sub_r64_memnd(b, reg(), rm())
            } else {
                sem::sub_r32_memnd(b, reg(), rm())
            }
        }
        Insn::SubRMem8 => {
            if rex_w {
                sem::sub_r64_mem8(b, reg(), rm(), disp8())
            } else {
                sem::sub_r32_mem8(b, reg(), rm(), disp8())
            }
        }
        Insn::SubRSib => {
            // 2B /r SIB mod=00 [base+index*scale]。basename 0x4898fc 対応. no_index は [base].
            if no_index() {
                if rex_w {
                    sem::sub_r64_memnd(b, reg(), sib_base())
                } else {
                    sem::sub_r32_memnd(b, reg(), sib_base())
                }
            } else if rex_w {
                sem::sub_r64_sib(b, reg(), sib_base(), sib_idx(), sib_shift())
            } else {
                sem::sub_r32_sib(b, reg(), sib_base(), sib_idx(), sib_shift())
            }
        }
        Insn::SubRSibd => {
            // 2B SIB mod=01 [base+index*scale+disp8] (32b)。no_index は base+disp8 のみ。
            // disp は最下位8。dst は reg フィールド。
            let d8 = (word & 0xff) as u8 as i8;
            if no_index() {
                if rex_w {
                    sem::sub_r64_sibd(b, reg(), sib_base(), d8)
                } else {
                    sem::sub_r32_sibd(b, reg(), sib_base(), d8)
                }
            } else if rex_w {
                sem::sub_r64_sibd_indexed(b, reg(), sib_base(), sib_idx(), sib_shift(), d8)
            } else {
                sem::sub_r32_sibd_indexed(b, reg(), sib_base(), sib_idx(), sib_shift(), d8)
            }
        }
        Insn::SubRSibd32 => {
            // 2B SIB mod=10。iostat 0x448b8e の subq 0xc0(%rsp,%r13,1), %rbp。
            if no_index() {
                if rex_w {
                    sem::sub_r64_mem32(b, reg(), sib_base(), disp32())
                } else {
                    sem::sub_r32_mem32(b, reg(), sib_base(), disp32())
                }
            } else if rex_w {
                sem::sub_r64_sibd32(b, reg(), sib_base(), sib_idx(), sib_shift(), disp32())
            } else {
                sem::sub_r32_sibd32(b, reg(), sib_base(), sib_idx(), sib_shift(), disp32())
            }
        }
        Insn::SubRMem32 => {
            if rex_w {
                sem::sub_r64_mem32(b, reg(), rm(), disp32())
            } else {
                sem::sub_r32_mem32(b, reg(), rm(), disp32())
            }
        }
        Insn::SubRRip => {
            if rex_w {
                sem::sub_r64_rip(b, reg(), eip as u64 + nbytes, disp32())
            } else if is64 {
                sem::sub_r32_rip(b, reg(), eip as u64 + nbytes, disp32())
            } else {
                sem::sub_r32_abs(b, reg(), imm32())
            }
        }
        Insn::SubRSibabs => {
            // 2B /r mod=00 SIB 直接番地 (7B)。ADD と同型。
            let disp = disp32();
            let disp_le = imm32();
            if no_index() {
                match seg {
                    Some(base) if rex_w => sem::sub_r64_fs_abs(b, reg(), base, disp),
                    Some(base) => sem::sub_r32_fs_abs(b, reg(), base, disp),
                    None if rex_w => sem::sub_r64_abs(b, reg(), disp_le),
                    None => sem::sub_r32_abs(b, reg(), disp_le),
                }
            } else if rex_w {
                sem::sub_r64_sibabs(b, reg(), sib_idx(), sib_shift(), disp)
            } else {
                sem::sub_r32_sibabs(b, reg(), sib_idx(), sib_shift(), disp)
            }
        }
        Insn::SubRm32 => {
            if rex_w {
                sem::sub_rm64(b, rm(), reg())
            } else {
                sem::sub_rm32(b, rm(), reg())
            }
        }
        Insn::SubRmImm8Rip => {
            // 83 2D + disp32 + imm8 (56ビット)。disp は (word>>8) 下位32 LE、imm は最下位。
            let disp_le = ((word >> 8) as u32).swap_bytes();
            let disp = disp_le as i32;
            let imm = (word & 0xff) as u8 as i8;
            if is64 {
                sem::sub_rm32_imm8_rip(b, eip as u64 + nbytes, disp, imm)
            } else {
                sem::sub_rm32_imm8_abs(b, disp_le, imm)
            }
        }
        _ => return None,
    };
    Some(r)
}
