// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 従来経路の XOR 命令ディスパッチである。

use polyisa_guest_x86::Insn;
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_sem::Backend;

use super::super::legacy_dispatch::LegacyCtx;

pub(super) fn dispatch_logic_xor<B: Backend>(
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
        Insn::XorR8M8Memnd => {
            // 32 /r mod=00 [base],r8 load。cksum 0x5c7fc7 対応. dst は reg フィールド。
            // REX なしの reg 4-7 は上位8ビット (AH/CH/DH/BH)。
            let reg_f = (modrm() >> 3) & 7;
            let (dst, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            sem::xor_r8_m8_memnd(b, dst, high, rm())
        }
        Insn::XorM8R8 => {
            // 30 /r mod=11 reg-direct。dst は rm、src は reg.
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
            sem::xor_m8_r8(b, dst, dst_high, src, src_high)
        }
        Insn::XorM8R8Sib => {
            // 30 /r SIB mod=00。sha3sum 0x4b4edd の xorb %r9b, (%rdi,%rdx,1)。
            let reg_f = (modrm() >> 3) & 7;
            let (src, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            if no_index() {
                sem::xor_m8_r8_memnd(b, sib_base(), src, high)
            } else {
                sem::xor_m8_r8_sib(b, sib_base(), sib_idx(), sib_shift(), src, high)
            }
        }
        Insn::XorRm8Imm => {
            // 80 /6 reg-direct。REXありは低8ビット、なしの4-7は上位8ビット。
            let rm_f = modrm() & 7;
            let (dst, high) = if rex != 0 {
                (Gpr(rm_f | ((rex & 1) << 3)), false)
            } else if rm_f < 4 {
                (Gpr(rm_f), false)
            } else {
                (Gpr(rm_f - 4), true)
            };
            sem::xor_rm8_imm(b, dst, (word & 0xff) as u8, high)
        }
        Insn::XorRm8ImmSibd => {
            // 80 74 SIB disp8 imm8 (40b)。iostat 0x448a1f の xorb $1, 0x1b(%rsp)。
            let sib_v = ((word >> 16) & 0xff) as u8;
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                sem::xor_rm8_imm_mem8(b, base, d8, imm)
            } else {
                sem::xor_rm8_imm_sibd(b, base, idx, shift, d8, imm)
            }
        }
        Insn::XorRm8ImmMemnd => {
            // 80 /6 mod=00 [base],imm8 (24b)。nmeter 0x44a570 の xorb $1, (%rax)。
            let imm = (word & 0xff) as u8;
            sem::xor_rm8_imm_memnd(b, rm(), imm)
        }
        Insn::XorRm8ImmMem32 => {
            // 80 /6 mod=10 [base+disp32],imm8 (7B)。i386 iostat 0x808b743 対応。
            // disp32 は word 下位9–40ビット LE、imm8 は最下位8.
            let d32 = (((word >> 8) & 0xffff_ffff) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8;
            sem::xor_rm8_imm_mem32(b, rm(), d32, imm)
        }
        Insn::XorRm8ImmSib => {
            // 80 /6 SIB mod=00。sha3sum 0x4b4f14 の xorb $6, (%rdi,%rax,1)。
            let imm = (word & 0xff) as u8;
            if no_index() {
                sem::xor_rm8_imm_memnd(b, sib_base(), imm)
            } else {
                sem::xor_rm8_imm_sib(b, sib_base(), sib_idx(), sib_shift(), imm)
            }
        }
        Insn::XorImm => {
            if rex_w {
                sem::xor_rm64_imm(b, Gpr(0), imm32())
            } else {
                sem::xor_imm(b, imm32())
            }
        }
        Insn::XorRmImm8 => {
            if rex_w {
                sem::xor_rm64_imm8(b, rm(), disp8())
            } else {
                sem::xor_rm32_imm8(b, rm(), disp8())
            }
        }
        Insn::XorRmImm8Mem8 => {
            // 83 /6 mod=01 [base+disp8],imm8 (32b)。disp は (word>>8) 下位8、imm は最下位8.
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::xor_rm64_imm8_mem8(b, rm(), d8, imm)
            } else {
                sem::xor_rm32_imm8_mem8(b, rm(), d8, imm)
            }
        }
        Insn::XorRmImm8Sibd => {
            // 83 /6 SIB mod=01。sort 0x4d3045 の xorq $0x7, 0x10(%rsp)。
            let sib_v = ((word >> 16) & 0xff) as u8;
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8 as i8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                if rex_w {
                    sem::xor_rm64_imm8_mem8(b, base, d8, imm)
                } else {
                    sem::xor_rm32_imm8_mem8(b, base, d8, imm)
                }
            } else if rex_w {
                sem::xor_rm64_imm8_sibd(b, base, idx, shift, d8, imm)
            } else {
                sem::xor_rm32_imm8_sibd(b, base, idx, shift, d8, imm)
            }
        }
        Insn::XorRmImm8Memnd => {
            // 83 /6 mod=00 [base],imm8 (24b)。imm は最下位8.
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::xor_rm64_imm8_memnd(b, rm(), imm)
            } else {
                sem::xor_rm32_imm8_memnd(b, rm(), imm)
            }
        }
        Insn::XorRmImm8Mem32 => {
            // 83 /6 mod=10 [base+disp32],imm8 (56b)。disp は (word>>8) 下位32 LE、imm は最下位8.
            let disp = ((word >> 8) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::xor_rm64_imm8_mem32(b, rm(), disp, imm)
            } else {
                sem::xor_rm32_imm8_mem32(b, rm(), disp, imm)
            }
        }
        Insn::XorRm32ImmSibd => {
            // 81 /6 SIB mod=01。mim 0x45a165 の xorl $0x100,0x4(%rsp)。
            let disp = ((word >> 32) & 0xff) as u8 as i8;
            let imm = ((word & 0xffff_ffff) as u32).swap_bytes();
            if no_index() {
                if rex_w {
                    sem::xor_rm64_imm_mem8(b, sib_base(), disp, imm)
                } else {
                    sem::xor_rm32_imm_mem8(b, sib_base(), disp, imm)
                }
            } else if rex_w {
                sem::xor_rm64_imm_sibd(b, sib_base(), sib_idx(), sib_shift(), disp, imm)
            } else {
                sem::xor_rm32_imm_sibd(b, sib_base(), sib_idx(), sib_shift(), disp, imm)
            }
        }
        Insn::XorRm32Imm => {
            if rex_w {
                sem::xor_rm64_imm(b, rm(), imm32())
            } else {
                sem::xor_rm32_imm(b, rm(), imm32())
            }
        }
        Insn::XorRMemnd => {
            if rex_w {
                sem::xor_r64_memnd(b, reg(), rm())
            } else {
                sem::xor_r32_memnd(b, reg(), rm())
            }
        }
        Insn::XorRMem8 => {
            if rex_w {
                sem::xor_r64_mem8(b, reg(), rm(), disp8())
            } else {
                sem::xor_r32_mem8(b, reg(), rm(), disp8())
            }
        }
        Insn::XorRMem32 => {
            if rex_w {
                sem::xor_r64_mem32(b, reg(), rm(), disp32())
            } else {
                sem::xor_r32_mem32(b, reg(), rm(), disp32())
            }
        }
        Insn::XorRSib => {
            // 33 /r SIB mod=00 [base+index*scale]。no_index は [base].
            if no_index() {
                if rex_w {
                    sem::xor_r64_memnd(b, reg(), sib_base())
                } else {
                    sem::xor_r32_memnd(b, reg(), sib_base())
                }
            } else if rex_w {
                sem::xor_r64_sib(b, reg(), sib_base(), sib_idx(), sib_shift())
            } else {
                sem::xor_r32_sib(b, reg(), sib_base(), sib_idx(), sib_shift())
            }
        }
        Insn::XorRSibd => {
            if no_index() {
                if rex_w {
                    sem::xor_r64_mem8(b, reg(), sib_base(), disp8())
                } else {
                    sem::xor_r32_mem8(b, reg(), sib_base(), disp8())
                }
            } else if rex_w {
                sem::xor_r64_sibd(b, reg(), sib_base(), sib_idx(), sib_shift(), disp8())
            } else {
                sem::xor_r32_sibd(b, reg(), sib_base(), sib_idx(), sib_shift(), disp8())
            }
        }
        Insn::XorRSibd32 => {
            if no_index() {
                if rex_w {
                    sem::xor_r64_mem32(b, reg(), sib_base(), disp32())
                } else {
                    sem::xor_r32_mem32(b, reg(), sib_base(), disp32())
                }
            } else if rex_w {
                sem::xor_r64_sibd32(b, reg(), sib_base(), sib_idx(), sib_shift(), disp32())
            } else {
                sem::xor_r32_sibd32(b, reg(), sib_base(), sib_idx(), sib_shift(), disp32())
            }
        }
        Insn::XorRRip => {
            if rex_w {
                sem::xor_r64_rip(b, reg(), eip as u64 + nbytes, disp32())
            } else if is64 {
                sem::xor_r32_rip(b, reg(), eip as u64 + nbytes, disp32())
            } else {
                sem::xor_r32_abs(b, reg(), imm32())
            }
        }
        Insn::XorM32R32Memnd => {
            // 31 /r mod=00 [base]。sha3sum 0x4b45b5 の xorq %rcx, (%rdx)。
            if rex_w {
                sem::xor_m64_r64_memnd(b, rm(), reg())
            } else {
                sem::xor_m32_r32_memnd(b, rm(), reg())
            }
        }
        Insn::XorM32R32Mem8 => {
            // 31 /r mod=01 [base+disp8]。sha3sum 0x4b45b8 の xorq %rcx, 0x28(%rdx)。
            if rex_w {
                sem::xor_m64_r64_mem8(b, rm(), disp8(), reg())
            } else {
                sem::xor_m32_r32_mem8(b, rm(), disp8(), reg())
            }
        }
        Insn::XorM32R32Sibd => {
            // 31 /r SIB mod=01。gunzip 0x48a1c3 の xor DWORD PTR [rsp+disp8], ecx。
            if no_index() {
                if rex_w {
                    sem::xor_m64_r64_mem8(b, sib_base(), disp8(), reg())
                } else {
                    sem::xor_m32_r32_mem8(b, sib_base(), disp8(), reg())
                }
            } else if rex_w {
                sem::xor_m64_r64_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8(), reg())
            } else {
                sem::xor_m32_r32_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8(), reg())
            }
        }
        Insn::XorM32R32Mem32 => {
            // 31 /r mod=10 [base+disp32]。sha3sum 0x4b45c4 の xorq %rcx, 0xa0(%rdx)。
            if rex_w {
                sem::xor_m64_r64_mem32(b, rm(), disp32(), reg())
            } else {
                sem::xor_m32_r32_mem32(b, rm(), disp32(), reg())
            }
        }
        Insn::XorRm32 => {
            if has66 && !rex_w {
                sem::xor_rm16(b, rm(), reg())
            } else if rex_w {
                sem::xor_rm64(b, rm(), reg())
            } else {
                sem::xor_rm32(b, rm(), reg())
            }
        }
        _ => return None,
    };
    Some(r)
}
