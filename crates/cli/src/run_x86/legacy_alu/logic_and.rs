// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 従来経路の AND 命令ディスパッチである。

use polyisa_guest_x86::Insn;
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_sem::Backend;

use super::super::legacy_dispatch::LegacyCtx;

pub(super) fn dispatch_logic_and<B: Backend>(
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
        Insn::AndRSib => {
            // 23 /r SIB mod=00 [base+index*scale]。md5sum 0x9fd9e9 の and (%esp),%ebx.
            if no_index() {
                if rex_w {
                    sem::and_r64_memnd(b, reg(), sib_base())
                } else {
                    sem::and_r32_memnd(b, reg(), sib_base())
                }
            } else if rex_w {
                sem::and_r64_sib(b, reg(), sib_base(), sib_idx(), sib_shift())
            } else {
                sem::and_r32_sib(b, reg(), sib_base(), sib_idx(), sib_shift())
            }
        }
        Insn::AndR8M8Mem32 => {
            // 22 /r mod=10 [base+disp32]。dst は reg フィールド。
            let reg_f = (modrm() >> 3) & 7;
            let (dst, dst_high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            sem::and_r8_m8_mem32(b, dst, dst_high, rm(), disp32())
        }
        Insn::AndM8R8 => {
            // 20 /r mod=11 reg-direct。dst は rm、src は reg.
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
            sem::and_m8_r8(b, dst, dst_high, src, src_high)
        }
        Insn::AndM8R8Mem8 => {
            // 20 /r mod=01 [base+disp8], r8。nologin 0x45a07d の and %al,-0x1(%rdi)。
            let reg_f = (modrm() >> 3) & 7;
            let (src, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            sem::and_m8_r8_mem8(b, rm(), disp8(), src, high)
        }
        Insn::AndRm8Imm => {
            let rm_f = modrm() & 7;
            let (dst, high) = if rex != 0 {
                (Gpr(rm_f | ((rex & 1) << 3)), false)
            } else if rm_f < 4 {
                (Gpr(rm_f), false)
            } else {
                (Gpr(rm_f - 4), true)
            };
            sem::and_rm8_imm(b, dst, (word & 0xff) as u8, high)
        }
        Insn::AndRm8ImmMem32 => {
            // 80 /4 mod=10 [base+disp32],imm8 (56b)。disp は (word>>8) 下位32 LE、imm は最下位8.
            let disp = ((word >> 8) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8;
            sem::and_rm8_imm_mem32(b, rm(), disp, imm)
        }
        Insn::AndRm8ImmMem8 => {
            // 80 /4 mod=01 [base+disp8],imm8 (32b)。grep 0x442d1d 対応。
            // disp8 は (word>>8) 下位8、imm は最下位8.
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8;
            sem::and_rm8_imm_mem8(b, rm(), d8, imm)
        }
        Insn::AndRm8ImmSibd => {
            // 80 /4 SIB mod=01 [base+index*scale+disp8],imm8 (40b)。grep 0x434710 対応。
            // SIB は (word>>16) 下位8、disp8 は (word>>8) 下位8、imm は最下位8.
            let sib_v = ((word >> 16) & 0xff) as u8;
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                sem::and_rm8_imm_mem8(b, base, d8, imm)
            } else {
                sem::and_rm8_imm_sibd(b, base, idx, shift, d8, imm)
            }
        }
        Insn::AndRm8ImmSibd32 => {
            // 80 /4 SIB mod=10 [base+index*scale+disp32],imm8 (64b)。nologin 0x454247 対応。
            let sib_v = ((word >> 40) & 0xff) as u8;
            let disp = (((word >> 8) as u32).swap_bytes()) as i32;
            let imm = (word & 0xff) as u8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                sem::and_rm8_imm_mem32(b, base, disp, imm)
            } else {
                sem::and_rm8_imm_sibd32(b, base, idx, shift, disp, imm)
            }
        }
        Insn::AndEax => {
            if rex_w {
                sem::and_rm64_imm(b, Gpr(0), imm32())
            } else {
                sem::and_eax(b, imm32())
            }
        }
        Insn::AndAxImm16 => {
            // 66 25 + imm16 (24b、66 接頭辞は剥がし済み)。imm は最下位16 LE.
            sem::and_ax_imm16(b, ((word & 0xffff) as u16).swap_bytes())
        }
        Insn::AndRm16Imm => {
            // 66 81 /4 mod=11 + imm16 (32b、66 接頭辞は剥がし済み)。imm は最下位16 LE.
            sem::and_rm16_imm(b, rm(), ((word & 0xffff) as u16).swap_bytes())
        }
        Insn::AndRm16ImmMemnd => {
            // 66 81 /4 mod=00 [base],imm16。mim 0x458c3a の andw $0xfb00,(%rbx)。
            sem::and_rm16_imm_memnd(b, rm(), ((word & 0xffff) as u16).swap_bytes())
        }
        Insn::AndRmImm8 => {
            if rex_w {
                sem::and_rm64_imm8(b, rm(), disp8())
            } else {
                sem::and_rm32_imm8(b, rm(), disp8())
            }
        }
        Insn::AndRmImm8Mem8 => {
            // 83 /4 mod=01 [base+disp8],imm8 (32b)。
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::and_rm64_imm8_mem8(b, rm(), d8, imm)
            } else {
                sem::and_rm32_imm8_mem8(b, rm(), d8, imm)
            }
        }
        Insn::AndRmImm8Memnd => {
            // 83 /4 mod=00 [base],imm8 (24b)。
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::and_rm64_imm8_memnd(b, rm(), imm)
            } else {
                sem::and_rm32_imm8_memnd(b, rm(), imm)
            }
        }
        Insn::AndRmImm8Sibd => {
            // 83 /4 SIB mod=01 [base+disp8],imm8 (40b)。no_index は base のみ、索引ありは SIB スケール。
            // SIB は (word>>16) 下位8、disp は (word>>8) 下位8、imm は最下位8.
            let sib_v = ((word >> 16) & 0xff) as u8;
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8 as i8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                if has66 {
                    sem::and_m16_imm8_mem8(b, base, d8, imm)
                } else if rex_w {
                    sem::and_rm64_imm8_mem8(b, base, d8, imm)
                } else {
                    sem::and_rm32_imm8_mem8(b, base, d8, imm)
                }
            } else if has66 {
                sem::and_m16_imm8_sibd(b, base, idx, shift, d8, imm)
            } else if rex_w {
                sem::and_rm64_imm8_sibd(b, base, idx, shift, d8, imm)
            } else {
                sem::and_rm32_imm8_sibd(b, base, idx, shift, d8, imm)
            }
        }
        Insn::AndRmImm8Sib => {
            // 83 /4 SIB mod=00 [base],imm8 (32b)。no_index は base のみ、索引ありは SIB スケール。
            // SIB は (word>>8) 下位8、imm は最下位8。base は SIB 下位3 + REX.B。
            let sib_v = ((word >> 8) & 0xff) as u8;
            let imm = (word & 0xff) as u8 as i8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                if rex_w {
                    sem::and_rm64_imm8_memnd(b, base, imm)
                } else {
                    sem::and_rm32_imm8_memnd(b, base, imm)
                }
            } else if rex_w {
                sem::and_rm64_imm8_sib(b, base, idx, shift, imm)
            } else {
                sem::and_rm32_imm8_sib(b, base, idx, shift, imm)
            }
        }
        Insn::AndRmImm8Mem32 => {
            // 83 /4 mod=10 [base+disp32],imm8 (56b)。
            let disp = ((word >> 8) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::and_rm64_imm8_mem32(b, rm(), disp, imm)
            } else {
                sem::and_rm32_imm8_mem32(b, rm(), disp, imm)
            }
        }
        Insn::AndRm32ImmSibd => {
            // 81 /4 SIB mod=01。script 0x47b0b7 の andl $0xfffffe00, 0x14(%rsp)。
            let disp = ((word >> 32) & 0xff) as u8 as i8;
            let imm = ((word & 0xffff_ffff) as u32).swap_bytes();
            if no_index() {
                if rex_w {
                    sem::and_rm64_imm_mem8(b, sib_base(), disp, imm)
                } else {
                    sem::and_rm32_imm_mem8(b, sib_base(), disp, imm)
                }
            } else if rex_w {
                sem::and_rm64_imm_sibd(b, sib_base(), sib_idx(), sib_shift(), disp, imm)
            } else {
                sem::and_rm32_imm_sibd(b, sib_base(), sib_idx(), sib_shift(), disp, imm)
            }
        }
        Insn::AndRm32ImmMem32 => {
            // 81 /4 mod=10 [base+disp32],imm32 (10B)。i386 script 0x80baad6 対応。
            // disp は (word>>32) 下位32 LE、imm は最下位32 LE.
            let disp = ((word >> 32) as u32).swap_bytes() as i32;
            let imm = (word as u32).swap_bytes();
            if rex_w {
                sem::and_rm64_imm_mem32(b, rm(), disp, imm)
            } else {
                sem::and_rm32_imm_mem32(b, rm(), disp, imm)
            }
        }
        Insn::AndRm32ImmMem8 => {
            // 81 /4 mod=01 [base+disp8],imm32。echo/id 0x4c08a2 対応。
            let d8 = ((word >> 32) & 0xff) as u8 as i8;
            let imm = ((word & 0xffff_ffff) as u32).swap_bytes();
            if rex_w {
                sem::and_rm64_imm_mem8(b, rm(), d8, imm)
            } else {
                sem::and_rm32_imm_mem8(b, rm(), d8, imm)
            }
        }
        Insn::AndRm32ImmMemnd => {
            // 81 /4 mod=00 [base],imm32。vi 0x40511c の andl $0xfffffaff, (%rbx)。
            if rex_w {
                sem::and_rm64_imm_memnd(b, rm(), imm32())
            } else {
                sem::and_rm32_imm_memnd(b, rm(), imm32())
            }
        }
        Insn::AndRm32Imm => {
            if rex_w {
                sem::and_rm64_imm(b, rm(), imm32())
            } else {
                sem::and_rm32_imm(b, rm(), imm32())
            }
        }
        Insn::AndRm32Rip => {
            // 81 25 + disp32 + imm32 (80b)。disp は (word>>32) 下位32 LE、imm は最下位32.
            let disp = ((word >> 32) as u32).swap_bytes() as i32;
            if is64 {
                sem::and_rm32_rip(b, eip as u64 + nbytes, disp, imm32())
            } else {
                sem::and_rm32_abs(b, ((word >> 32) as u32).swap_bytes(), imm32())
            }
        }
        Insn::AndRMemnd => {
            if rex_w {
                sem::and_r64_memnd(b, reg(), rm())
            } else {
                sem::and_r32_memnd(b, reg(), rm())
            }
        }
        Insn::AndRMem8 => {
            if rex_w {
                sem::and_r64_mem8(b, reg(), rm(), disp8())
            } else {
                sem::and_r32_mem8(b, reg(), rm(), disp8())
            }
        }
        Insn::AndRSibd => {
            // 23 /r SIB mod=01。seq 0x4d0d34 の andl 0x3c(%rsp), %edi。
            if no_index() {
                if rex_w {
                    sem::and_r64_mem8(b, reg(), sib_base(), disp8())
                } else {
                    sem::and_r32_mem8(b, reg(), sib_base(), disp8())
                }
            } else if rex_w {
                sem::and_r64_sibd(b, reg(), sib_base(), sib_idx(), sib_shift(), disp8())
            } else {
                sem::and_r32_sibd(b, reg(), sib_base(), sib_idx(), sib_shift(), disp8())
            }
        }
        Insn::AndRMem32 => {
            if rex_w {
                sem::and_r64_mem32(b, reg(), rm(), disp32())
            } else {
                sem::and_r32_mem32(b, reg(), rm(), disp32())
            }
        }
        Insn::AndRSibd32 => {
            // 23 /r SIB mod=10。gunzip 0x48a957 の and ax, [r12+r12+disp32]。
            if no_index() {
                if has66 && !rex_w {
                    sem::and_r16_mem32(b, reg(), sib_base(), disp32())
                } else if rex_w {
                    sem::and_r64_mem32(b, reg(), sib_base(), disp32())
                } else {
                    sem::and_r32_mem32(b, reg(), sib_base(), disp32())
                }
            } else if has66 && !rex_w {
                sem::and_r16_sibd32(b, reg(), sib_base(), sib_idx(), sib_shift(), disp32())
            } else if rex_w {
                sem::and_r64_sibd32(b, reg(), sib_base(), sib_idx(), sib_shift(), disp32())
            } else {
                sem::and_r32_sibd32(b, reg(), sib_base(), sib_idx(), sib_shift(), disp32())
            }
        }
        Insn::AndRRip => {
            if rex_w {
                sem::and_r64_rip(b, reg(), eip as u64 + nbytes, disp32())
            } else if is64 {
                sem::and_r32_rip(b, reg(), eip as u64 + nbytes, disp32())
            } else {
                sem::and_r32_abs(b, reg(), imm32())
            }
        }
        Insn::AndRm32 => {
            if rex_w {
                sem::and_rm64(b, rm(), reg())
            } else {
                sem::and_rm32(b, rm(), reg())
            }
        }
        Insn::AndM32R32Memnd => {
            // 21 /r mod=00 [base]。chat 0x4d3473 の andq %rax, (%rdi)。
            if rex_w {
                sem::and_m64_r64_memnd(b, rm(), reg())
            } else {
                sem::and_m32_r32_memnd(b, rm(), reg())
            }
        }
        Insn::AndM32R32Sib => {
            // 21 /r SIB mod=00 [base+index*scale]。bzip2 0x47f93d の andl %ecx, (%r12,%rdx,4)。
            if no_index() {
                if rex_w {
                    sem::and_m64_r64_memnd(b, sib_base(), reg())
                } else {
                    sem::and_m32_r32_memnd(b, sib_base(), reg())
                }
            } else if rex_w {
                sem::and_m64_r64_sib(b, sib_base(), sib_idx(), sib_shift(), reg())
            } else {
                sem::and_m32_r32_sib(b, sib_base(), sib_idx(), sib_shift(), reg())
            }
        }
        Insn::AndM32R32Sibd => {
            // 21 /r SIB mod=01 [base+index*scale+disp8]。i386 nologin 0x80968e5 対応。
            if no_index() {
                if rex_w {
                    sem::and_m64_r64_mem8(b, sib_base(), disp8(), reg())
                } else {
                    sem::and_m32_r32_mem8(b, sib_base(), disp8(), reg())
                }
            } else if rex_w {
                sem::and_m64_r64_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8(), reg())
            } else {
                sem::and_m32_r32_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8(), reg())
            }
        }
        Insn::AndM32R32Mem8 => {
            // 21 /r mod=01 [base+disp8]。
            if rex_w {
                sem::and_m64_r64_mem8(b, rm(), disp8(), reg())
            } else {
                sem::and_m32_r32_mem8(b, rm(), disp8(), reg())
            }
        }
        Insn::AndRmImm8Rip => {
            // 83 25 + disp32 + imm8 (56ビット)。disp は (word>>8) 下位32 LE、imm は最下位。
            let disp_le = ((word >> 8) as u32).swap_bytes();
            let disp = disp_le as i32;
            let imm = (word & 0xff) as u8 as i8;
            if is64 {
                sem::and_rm32_imm8_rip(b, eip as u64 + nbytes, disp, imm)
            } else {
                sem::and_rm32_imm8_abs(b, disp_le, imm)
            }
        }
        _ => return None,
    };
    Some(r)
}
