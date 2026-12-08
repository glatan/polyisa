// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 従来経路の ADD・ADC 命令ディスパッチである。

use polyisa_guest_x86::Insn;
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_sem::Backend;

use super::super::legacy_dispatch::LegacyCtx;

pub(super) fn dispatch_add_adc<B: Backend>(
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
    let reg = || ctx.reg();
    let rm = || ctx.rm();
    let sib_shift = || ctx.sib_shift();
    let sib_idx = || ctx.sib_idx();
    let sib_base = || ctx.sib_base();
    let no_index = || ctx.no_index();
    let r: Result<(), B::Exit> = match insn {
        Insn::AddEax => {
            if rex_w {
                sem::add_rm64_imm(b, Gpr(0), imm32())
            } else {
                sem::add_eax(b, imm32())
            }
        }
        Insn::AddRm32 => {
            if rex_w {
                sem::add_rm64(b, rm(), reg())
            } else {
                sem::add_rm32(b, rm(), reg())
            }
        }
        Insn::AddM32R32Memnd => {
            if rex_w {
                sem::add_m64_r64_memnd(b, rm(), reg())
            } else {
                sem::add_m32_r32_memnd(b, rm(), reg())
            }
        }
        Insn::AddM32R32Mem8 => {
            if rex_w {
                sem::add_m64_r64_mem8(b, rm(), disp8(), reg())
            } else {
                sem::add_m32_r32_mem8(b, rm(), disp8(), reg())
            }
        }
        Insn::AddM32R32Sibabs => {
            // 01 /r SIB mod=00 base=101。echo 0x4c08d1 対応。
            if no_index() {
                if rex_w {
                    sem::add_m64_r64_abs(b, disp32(), reg())
                } else {
                    sem::add_m32_r32_abs(b, disp32() as u32, reg())
                }
            } else if rex_w {
                sem::add_m64_r64_sibabs(b, sib_idx(), sib_shift(), disp32(), reg())
            } else {
                sem::add_m32_r32_sibabs(b, sib_idx(), sib_shift(), disp32(), reg())
            }
        }
        Insn::AddM32R32Sib => {
            // 01 /r SIB mod=00 [base+index*scale]。sort 0x4d2c0d の addq %r15, (%rbx,%r12,8)。
            if no_index() {
                if rex_w {
                    sem::add_m64_r64_memnd(b, sib_base(), reg())
                } else {
                    sem::add_m32_r32_memnd(b, sib_base(), reg())
                }
            } else if rex_w {
                sem::add_m64_r64_sib(b, sib_base(), sib_idx(), sib_shift(), reg())
            } else {
                sem::add_m32_r32_sib(b, sib_base(), sib_idx(), sib_shift(), reg())
            }
        }
        Insn::AddM32R32Sibd32 => {
            // 01 /r SIB mod=10 [base+index*scale+disp32]。basename 0x48995c 対応。
            // 66 付きは16ビット。gzip 0x484a11 の addw %cx, 0x1364(%rdx,%r8,4)。
            if has66 {
                if no_index() {
                    sem::add_m16_r16_mem32(b, sib_base(), disp32(), reg())
                } else {
                    sem::add_m16_r16_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp32(), reg())
                }
            } else if no_index() {
                if rex_w {
                    sem::add_m64_r64_mem32(b, sib_base(), disp32(), reg())
                } else {
                    sem::add_m32_r32_mem32(b, sib_base(), disp32(), reg())
                }
            } else if rex_w {
                sem::add_m64_r64_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp32(), reg())
            } else {
                sem::add_m32_r32_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp32(), reg())
            }
        }
        Insn::AddM32R32Sibd => {
            // 01 /r SIB mod=01 [base+index*scale+disp8] (32b)。src は reg フィールド。
            // SIB は (word>>8) 下位8、disp は最下位8.
            let sib_v = ((word >> 8) & 0xff) as u8;
            let d8 = (word & 0xff) as u8 as i8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx = Gpr(((sib_v >> 3) & 7) | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if no_index() {
                // no_index: base のみ + disp8.
                sem::add_m32_r32_mem8(b, base, d8, reg())
            } else {
                sem::add_m32_r32_sibd(b, base, idx, shift, d8, reg())
            }
        }
        Insn::AdcM32R32Mem8 => {
            // 11 /r mod=01 [base+disp8]。src は reg フィールド。i386 musl の 64bit 演算で使う。
            sem::adc_m32_r32_mem8(b, rm(), disp8(), reg())
        }
        Insn::AdcM32Imm8Mem8 => {
            // 83 /2 mod=01 [base+disp8],imm8 (4B)。disp は word 下位から2番目、imm は下位。
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8 as i8;
            sem::adc_m32_imm8_mem8(b, rm(), d8, imm)
        }
        Insn::AdcM32Imm8Sibd => {
            // 83 /2 SIB mod=01 [base+index*scale+disp8],imm8 (5B)。i386 strings 0x806359d 対応。
            // SIB は (word>>16) 下位8、disp は (word>>8) 下位8、imm は最下位8.
            let sib_v = ((word >> 16) & 0xff) as u8;
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8 as i8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                sem::adc_m32_imm8_mem8(b, base, d8, imm)
            } else {
                sem::adc_m32_imm8_sibd(b, base, idx, shift, d8, imm)
            }
        }
        Insn::AdcAlImm => sem::adc_al_imm(b, (word & 0xff) as u8),
        Insn::AdcM32R32Sibd => {
            // 11 /r SIB mod=01。no_index は base+disp8 のみ。
            if no_index() {
                sem::adc_m32_r32_mem8(b, sib_base(), disp8(), reg())
            } else {
                sem::adc_m32_r32_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8(), reg())
            }
        }
        Insn::AdcM32R32Sibd32 => {
            // 11 /r SIB mod=10 [base+index*scale+disp32]。i386 iostat 0x808b68d 対応。
            if no_index() {
                if rex_w {
                    sem::adc_m64_r64_mem32(b, sib_base(), disp32(), reg())
                } else {
                    sem::adc_m32_r32_mem32(b, sib_base(), disp32(), reg())
                }
            } else if rex_w {
                sem::adc_m64_r64_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp32(), reg())
            } else {
                sem::adc_m32_r32_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp32(), reg())
            }
        }
        Insn::AdcM32R32Mem32 => {
            // 11 /r mod=10 [base+disp32]。
            if rex_w {
                sem::adc_m64_r64_mem32(b, rm(), disp32(), reg())
            } else {
                sem::adc_m32_r32_mem32(b, rm(), disp32(), reg())
            }
        }
        Insn::AdcRSibd => {
            // 13 /r SIB mod=01 [base+index*scale+disp8]。i386 musl の 64bit 演算（free 0x804bfce）。
            if no_index() {
                if rex_w {
                    sem::adc_r64_mem8(b, reg(), sib_base(), disp8())
                } else {
                    sem::adc_r32_mem8(b, reg(), sib_base(), disp8())
                }
            } else if rex_w {
                sem::adc_r64_sibd(b, reg(), sib_base(), sib_idx(), sib_shift(), disp8())
            } else {
                sem::adc_r32_sibd(b, reg(), sib_base(), sib_idx(), sib_shift(), disp8())
            }
        }
        Insn::AdcRSibabs => {
            // 13 /r SIB mod=00 base=101 [index*scale+disp32]。i386 sha512sum 0x80effe5 対応。
            if no_index() {
                if rex_w {
                    sem::adc_r64_abs(b, reg(), disp32() as u32)
                } else {
                    sem::adc_r32_abs(b, reg(), disp32() as u32)
                }
            } else if rex_w {
                sem::adc_r64_sibabs(b, reg(), sib_idx(), sib_shift(), disp32())
            } else {
                sem::adc_r32_sibabs(b, reg(), sib_idx(), sib_shift(), disp32())
            }
        }
        Insn::AddM32R32Mem32 => {
            if rex_w {
                sem::add_m64_r64_mem32(b, rm(), disp32(), reg())
            } else {
                sem::add_m32_r32_mem32(b, rm(), disp32(), reg())
            }
        }
        Insn::AddM32R32Rip => {
            if rex_w {
                sem::add_m64_r64_rip(b, eip as u64 + nbytes, disp32(), reg())
            } else if is64 {
                sem::add_m32_r32_rip(b, eip as u64 + nbytes, disp32(), reg())
            } else {
                sem::add_m32_r32_abs(b, imm32(), reg())
            }
        }
        Insn::AdcRm32 => {
            if rex_w {
                sem::adc_rm64(b, rm(), reg())
            } else {
                sem::adc_rm32(b, rm(), reg())
            }
        }
        Insn::AddRm8ImmSib => {
            // 80 /0 SIB mod=00。sha3sum 0x4b4f20 の addb $-128, (%rdi,%rax,1)。
            let imm = (word & 0xff) as u8;
            if no_index() {
                sem::add_rm8_imm_memnd(b, sib_base(), imm)
            } else {
                sem::add_rm8_imm_sib(b, sib_base(), sib_idx(), sib_shift(), imm)
            }
        }
        Insn::AddRm8ImmSibd => {
            // 80 /0 SIB mod=01 + disp8 + imm8 (5B)。i386 sha3sum 0x80f0868 対応。
            // SIB は (word>>16) 下位8、disp は (word>>8) 下位8、imm は最下位8.
            let sib_v = ((word >> 16) & 0xff) as u8;
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                sem::add_rm8_imm_mem8(b, base, d8, imm)
            } else {
                sem::add_rm8_imm_sibd(b, base, idx, shift, d8, imm)
            }
        }
        Insn::AddRm16Imm => {
            // 66 81 /0 mod=11 + imm16 (32b、66 接頭辞は剥がし済み)。imm は最下位16 LE.
            sem::add_rm16_imm(b, rm(), ((word & 0xffff) as u16).swap_bytes())
        }
        Insn::AddRmImm8 => {
            if rex_w {
                sem::add_rm64_imm8(b, rm(), disp8())
            } else {
                sem::add_rm32_imm8(b, rm(), disp8())
            }
        }
        Insn::AddRmImm8Mem8 => {
            // 83 /0 mod=01 [base+disp8],imm8 (32b)。disp は (word>>8) 下位8、imm は最下位8.
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::add_rm64_imm8_mem8(b, rm(), d8, imm)
            } else {
                sem::add_rm32_imm8_mem8(b, rm(), d8, imm)
            }
        }
        Insn::AddRmImm8Memnd => {
            // 83 /0 mod=00 [base],imm8 (24b)。imm は最下位8.
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::add_rm64_imm8_memnd(b, rm(), imm)
            } else {
                sem::add_rm32_imm8_memnd(b, rm(), imm)
            }
        }
        Insn::AddRmImm8Mem32 => {
            // 83 /0 mod=10 [base+disp32],imm8 (56b)。disp は (word>>8) 下位32 LE、imm は最下位8.
            let disp = ((word >> 8) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::add_rm64_imm8_mem32(b, rm(), disp, imm)
            } else {
                sem::add_rm32_imm8_mem32(b, rm(), disp, imm)
            }
        }
        Insn::AddRm32Imm8Rip => {
            // 83 05 + disp32 + imm8 (56b)。RIP 相対。
            let disp = ((word >> 8) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::add_rm64_imm8_rip(b, eip as u64 + nbytes, disp, imm)
            } else if is64 {
                sem::add_rm32_imm8_rip(b, eip as u64 + nbytes, disp, imm)
            } else {
                sem::add_rm32_imm8_abs(b, ((word >> 8) as u32).swap_bytes(), imm)
            }
        }
        Insn::AdcRmImm8 => {
            if rex_w {
                sem::adc_rm64_imm8(b, rm(), disp8())
            } else {
                sem::adc_rm32_imm8(b, rm(), disp8())
            }
        }
        Insn::AddRmImm8Sibd => {
            // 83 /0 SIB mod=01 [base+disp8],imm8 (40b)。test 0x5b1d4e 対応。
            // SIB は (word>>16) 下位8、disp は (word>>8) 下位8、imm は最下位8.
            // REX.W で64bit、REX.X/B で索引/ベース拡張。no_index は base+disp8 のみ。
            let sib_v = ((word >> 16) & 0xff) as u8;
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8 as i8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                if rex_w {
                    sem::add_rm64_imm8_mem8(b, base, d8, imm)
                } else {
                    sem::add_rm32_imm8_mem8(b, base, d8, imm)
                }
            } else if rex_w {
                sem::add_rm64_imm8_sibd(b, base, idx, shift, d8, imm)
            } else {
                sem::add_rm32_imm8_sibd(b, base, idx, shift, d8, imm)
            }
        }
        Insn::AddM16ImmSib => {
            // 66 83 /0 SIB mod=00 [base+index*scale],imm8 (32b)。
            // SIB は (word>>8) 下位8、imm は最下位8.
            let sib_v = ((word >> 8) & 0xff) as u8;
            let imm = (word & 0xff) as u8 as i8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx = Gpr(((sib_v >> 3) & 7) | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            sem::add_m16_imm_sib(b, base, idx, shift, imm)
        }
        Insn::AddRm32Imm => {
            if rex_w {
                sem::add_rm64_imm(b, rm(), imm32())
            } else {
                sem::add_rm32_imm(b, rm(), imm32())
            }
        }
        Insn::AddRm32ImmSib => {
            // 81 /0 SIB mod=00 [base+index*scale],imm32。i386 musl の _start 対応。
            let imm = ((word & 0xffff_ffff) as u32).swap_bytes();
            if no_index() {
                if rex_w {
                    sem::add_rm64_imm_disp8(b, sib_base(), 0, imm)
                } else {
                    sem::add_rm32_imm_disp8(b, sib_base(), 0, imm)
                }
            } else if rex_w {
                sem::add_rm64_imm_sibd(b, sib_base(), sib_idx(), sib_shift(), 0, imm)
            } else {
                sem::add_rm32_imm_sibd(b, sib_base(), sib_idx(), sib_shift(), 0, imm)
            }
        }
        Insn::AddRm32ImmSibd => {
            // 81 /0 SIB mod=01 [base+disp8],imm32。bzip2 0x480dcd の addq $0x102, 0x28(%rsp)。
            let disp = ((word >> 32) & 0xff) as u8 as i8;
            let imm = ((word & 0xffff_ffff) as u32).swap_bytes();
            if no_index() {
                if rex_w {
                    sem::add_rm64_imm_disp8(b, sib_base(), disp, imm)
                } else {
                    sem::add_rm32_imm_disp8(b, sib_base(), disp, imm)
                }
            } else if rex_w {
                sem::add_rm64_imm_sibd(b, sib_base(), sib_idx(), sib_shift(), disp, imm)
            } else {
                sem::add_rm32_imm_sibd(b, sib_base(), sib_idx(), sib_shift(), disp, imm)
            }
        }
        Insn::AddRm32ImmMem8 => {
            // 81 /0 mod=01 [base+disp8],imm32。tar -tf 0x48e5e8 の addq $0x200, 0x50(%rbx)。
            let d8 = ((word >> 32) & 0xff) as u8 as i8;
            let imm = ((word & 0xffff_ffff) as u32).swap_bytes();
            if rex_w {
                sem::add_rm64_imm_disp8(b, rm(), d8, imm)
            } else {
                sem::add_rm32_imm_disp8(b, rm(), d8, imm)
            }
        }
        Insn::AddRm64Imm => sem::add_rm64_imm(b, rm(), imm32()),
        Insn::AddRm32ImmMem32 => {
            // 81 /0 mod=10 [base+disp32],imm32 (10B)。i386 script 0x80baae0 対応。
            let disp = ((word >> 32) as u32).swap_bytes() as i32;
            let imm = (word as u32).swap_bytes();
            if rex_w {
                sem::add_rm64_imm_mem32(b, rm(), disp, imm)
            } else {
                sem::add_rm32_imm_mem32(b, rm(), disp, imm)
            }
        }
        Insn::AdcRm32Imm => {
            if rex_w {
                sem::adc_rm64_imm(b, rm(), imm32())
            } else {
                sem::adc_rm32_imm(b, rm(), imm32())
            }
        }
        Insn::AddRm32Rip => {
            let disp = ((word >> 32) as u32).swap_bytes() as i32;
            if is64 {
                sem::add_rm32_rip(b, eip as u64 + nbytes, disp, imm32())
            } else {
                sem::add_rm32_abs(b, ((word >> 32) as u32).swap_bytes(), imm32())
            }
        }
        Insn::AddRRip => {
            if rex_w {
                sem::add_r64_rip(b, reg(), eip as u64 + nbytes, disp32())
            } else if is64 {
                sem::add_r32_rip(b, reg(), eip as u64 + nbytes, disp32())
            } else {
                sem::add_r32_abs(b, reg(), imm32())
            }
        }
        Insn::AddRMemnd => {
            if has66 {
                // 66 03 /r mod=00。gzip 0x4847b9 の addw (%rcx), %ax。
                sem::add_r16_memnd(b, reg(), rm())
            } else if rex_w {
                sem::add_r64_memnd(b, reg(), rm())
            } else {
                sem::add_r32_memnd(b, reg(), rm())
            }
        }
        Insn::AddRMem8 => {
            if has66 {
                // 66 03 /r mod=01 (3B)。i386 gzip 0x80c381f 対応。
                sem::add_r16_mem8(b, reg(), rm(), disp8())
            } else if rex_w {
                sem::add_r64_mem8(b, reg(), rm(), disp8())
            } else {
                sem::add_r32_mem8(b, reg(), rm(), disp8())
            }
        }
        Insn::AddRSibd32 => {
            // 03 /r SIB mod=10。id 0x4d31d6 対応。
            if no_index() {
                if rex_w {
                    sem::add_r64_mem32(b, reg(), sib_base(), disp32())
                } else {
                    sem::add_r32_mem32(b, reg(), sib_base(), disp32())
                }
            } else if rex_w {
                sem::add_r64_sibd32(b, reg(), sib_base(), sib_idx(), sib_shift(), disp32())
            } else {
                sem::add_r32_sibd32(b, reg(), sib_base(), sib_idx(), sib_shift(), disp32())
            }
        }
        Insn::AddRSibd => {
            // 03 SIB mod=01 [base+index*scale+disp8] (32b)。sha1sum 0x5cab68 対応。
            // no_index は base+disp8 のみ。SIB は (word>>8) 下位8、disp は最下位8.
            // base は SIB 下位3 + REX.B。dst は reg フィールド。
            let sib_v = ((word >> 8) & 0xff) as u8;
            let d8 = (word & 0xff) as u8 as i8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                if rex_w {
                    sem::add_r64_sibd(b, reg(), base, d8)
                } else {
                    sem::add_r32_sibd(b, reg(), base, d8)
                }
            } else if rex_w {
                sem::add_r64_sibd_indexed(b, reg(), base, idx, shift, d8)
            } else {
                sem::add_r32_sibd_indexed(b, reg(), base, idx, shift, d8)
            }
        }
        Insn::AddRMem32 => {
            if rex_w {
                sem::add_r64_mem32(b, reg(), rm(), disp32())
            } else {
                sem::add_r32_mem32(b, reg(), rm(), disp32())
            }
        }
        Insn::AddRSib => {
            // 03 /r SIB mod=00 [base+index*scale]。md5sum 0x5ca46d 対応. no_index は [base].
            if no_index() {
                if rex_w {
                    sem::add_r64_memnd(b, reg(), sib_base())
                } else {
                    sem::add_r32_memnd(b, reg(), sib_base())
                }
            } else if rex_w {
                sem::add_r64_sib(b, reg(), sib_base(), sib_idx(), sib_shift())
            } else {
                sem::add_r32_sib(b, reg(), sib_base(), sib_idx(), sib_shift())
            }
        }
        Insn::AdcRMemnd => {
            if rex_w {
                sem::adc_r64_memnd(b, reg(), rm())
            } else {
                sem::adc_r32_memnd(b, reg(), rm())
            }
        }
        Insn::AdcRMem8 => {
            if rex_w {
                sem::adc_r64_mem8(b, reg(), rm(), disp8())
            } else {
                sem::adc_r32_mem8(b, reg(), rm(), disp8())
            }
        }
        Insn::AdcRMem32 => {
            if rex_w {
                sem::adc_r64_mem32(b, reg(), rm(), disp32())
            } else {
                sem::adc_r32_mem32(b, reg(), rm(), disp32())
            }
        }
        Insn::AdcRRip => {
            if rex_w {
                sem::adc_r64_rip(b, reg(), eip as u64 + nbytes, disp32())
            } else if is64 {
                sem::adc_r32_rip(b, reg(), eip as u64 + nbytes, disp32())
            } else {
                sem::adc_r32_abs(b, reg(), imm32())
            }
        }
        Insn::AddRSibabs => {
            // 03 /r mod=00 SIB 直接番地 (7B)。disp32 は最下位32 LE。
            // no_index は [disp32]、索引ありは [idx*scale+disp32].
            // FS 上書きの有無でベースを切り替える（索引あり+FS は未対応のため FS を無視する）。
            let disp = disp32();
            let disp_le = imm32();
            if no_index() {
                match seg {
                    Some(base) if rex_w => sem::add_r64_fs_abs(b, reg(), base, disp),
                    Some(base) => sem::add_r32_fs_abs(b, reg(), base, disp),
                    None if rex_w => sem::add_r64_abs(b, reg(), disp_le),
                    None => sem::add_r32_abs(b, reg(), disp_le),
                }
            } else if rex_w {
                sem::add_r64_sibabs(b, reg(), sib_idx(), sib_shift(), disp)
            } else {
                sem::add_r32_sibabs(b, reg(), sib_idx(), sib_shift(), disp)
            }
        }
        _ => return None,
    };
    Some(r)
}
