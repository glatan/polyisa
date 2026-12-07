// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 従来経路の比較・乗除算・シフト・ビット操作命令ディスパッチである。

use polyisa_guest_x86::Insn;
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_sem::Backend;

#[allow(clippy::too_many_lines, unused_variables)]
pub(super) fn dispatch_cmp_bit<B: Backend>(
    b: &mut B,
    insn: Insn,
    ctx: &super::legacy_dispatch::LegacyCtx,
) -> Option<Result<(), B::Exit>> {
    let super::legacy_dispatch::LegacyCtx {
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
    } = *ctx;
    let imm32 = || ctx.imm32();
    let disp8 = || ctx.disp8();
    let disp32 = || ctx.disp32();
    let modrm = || ctx.modrm();
    let reg = || ctx.reg();
    let rm = || ctx.rm();
    let modrm0f = || ctx.modrm0f();
    let xmm_reg = || ctx.xmm_reg();
    let xmm_reg_r = || ctx.xmm_reg_r();
    let xmm_rm_b = || ctx.xmm_rm_b();
    let rm0f = || ctx.rm0f();
    let sib0f_shift = || ctx.sib0f_shift();
    let sib0f_idx = || ctx.sib0f_idx();
    let sib0f_base = || ctx.sib0f_base();
    let sib0f_no_index = || ctx.sib0f_no_index();
    let reg0f_as_gpr = || ctx.reg0f_as_gpr();
    let push_r = || ctx.push_r();
    let sib_shift = || ctx.sib_shift();
    let sib_idx = || ctx.sib_idx();
    let sib_base = || ctx.sib_base();
    let no_index = || ctx.no_index();
    let _ = (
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
        &imm32,
        &disp8,
        &disp32,
        &modrm,
        &reg,
        &rm,
        &modrm0f,
        &xmm_reg,
        &xmm_reg_r,
        &xmm_rm_b,
        &rm0f,
        &sib0f_shift,
        &sib0f_idx,
        &sib0f_base,
        &sib0f_no_index,
        &reg0f_as_gpr,
        &push_r,
        &sib_shift,
        &sib_idx,
        &sib_base,
        &no_index,
    );
    let r: Result<(), B::Exit> = match insn {
        Insn::CmpM32R32Sibabs => {
            // 39 /r SIB mod=00 base=101。id 0x4bfd44 対応。
            if no_index() {
                if rex_w {
                    sem::cmp_rm64_abs(b, disp32(), reg())
                } else {
                    sem::cmp_rm32_abs(b, disp32() as u32, reg())
                }
            } else if rex_w {
                sem::cmp_m64_r64_sibabs(b, sib_idx(), sib_shift(), disp32(), reg())
            } else {
                sem::cmp_m32_r32_sibabs(b, sib_idx(), sib_shift(), disp32(), reg())
            }
        }
        Insn::CmpM8R8 => {
            // 38 /r mod=11 reg-direct。dst は rm、src は reg.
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
            sem::cmp_m8_r8(b, dst, dst_high, src, src_high)
        }
        Insn::CmpM8R8Rip => {
            // 38 /r mod=00 rm=101 [RIP+disp32], r8。grep 0x4aec6d 対応。
            // disp は下位32 LE。src は reg フィールド。REX があると高位バイトは使わない。
            let reg_f = (modrm() >> 3) & 7;
            let (src, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            let disp = (word as u32).swap_bytes() as i32;
            if is64 {
                sem::cmp_m8_r8_rip(b, eip as u64 + nbytes, disp, src, high)
            } else {
                sem::cmp_m8_r8_abs(b, (word as u32).swap_bytes(), src, high)
            }
        }
        Insn::CmpM8R8Memnd => {
            // 38 /r mod=00 [base],r8。src は reg フィールド。
            let reg_f = (modrm() >> 3) & 7;
            let (src, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            sem::cmp_m8_r8_memnd(b, rm(), src, high)
        }
        Insn::CmpM8R8Mem8 => {
            let reg_f = (modrm() >> 3) & 7;
            let (src, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            sem::cmp_m8_r8_mem8(b, rm(), disp8(), src, high)
        }
        Insn::CmpM8R8Mem32 => {
            let reg_f = (modrm() >> 3) & 7;
            let (src, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            sem::cmp_m8_r8_mem32(b, rm(), disp32(), src, high)
        }
        Insn::CmpM8R8Sib => {
            // 38 /r SIB mod=00 [base+index*scale],r8。
            let reg_f = (modrm() >> 3) & 7;
            let (src, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            if no_index() {
                sem::cmp_m8_r8_memnd(b, sib_base(), src, high)
            } else {
                sem::cmp_m8_r8_sib(b, sib_base(), sib_idx(), sib_shift(), src, high)
            }
        }
        Insn::CmpM8R8Sibd => {
            let reg_f = (modrm() >> 3) & 7;
            let (src, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            if no_index() {
                sem::cmp_m8_r8_mem8(b, sib_base(), disp8(), src, high)
            } else {
                sem::cmp_m8_r8_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8(), src, high)
            }
        }
        Insn::CmpM8R8Sibd32 => {
            let reg_f = (modrm() >> 3) & 7;
            let (src, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            if no_index() {
                sem::cmp_m8_r8_mem32(b, sib_base(), disp32(), src, high)
            } else {
                sem::cmp_m8_r8_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp32(), src, high)
            }
        }
        Insn::CmpR8M8 => {
            // 3A /r mod=11 reg-direct。dst は reg、src は rm.
            let reg_f = (modrm() >> 3) & 7;
            let rm_f = modrm() & 7;
            let (dst, dst_high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            let (src, src_high) = if rex != 0 {
                (Gpr(rm_f | ((rex & 1) << 3)), false)
            } else if rm_f < 4 {
                (Gpr(rm_f), false)
            } else {
                (Gpr(rm_f - 4), true)
            };
            sem::cmp_r8_m8(b, dst, dst_high, src, src_high)
        }
        Insn::CmpR8M8Memnd => {
            let reg_f = (modrm() >> 3) & 7;
            let (dst, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            sem::cmp_r8_m8_memnd(b, dst, high, rm())
        }
        Insn::CmpR8M8Mem8 => {
            let reg_f = (modrm() >> 3) & 7;
            let (dst, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            sem::cmp_r8_m8_mem8(b, dst, high, rm(), disp8())
        }
        Insn::CmpR8M8Mem32 => {
            let reg_f = (modrm() >> 3) & 7;
            let (dst, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            sem::cmp_r8_m8_mem32(b, dst, high, rm(), disp32())
        }
        Insn::CmpR8M8Sib => {
            let reg_f = (modrm() >> 3) & 7;
            let (dst, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            if no_index() {
                sem::cmp_r8_m8_memnd(b, dst, high, sib_base())
            } else {
                sem::cmp_r8_m8_sib(b, dst, high, sib_base(), sib_idx(), sib_shift())
            }
        }
        Insn::CmpR8M8Sibd => {
            let reg_f = (modrm() >> 3) & 7;
            let (dst, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            if no_index() {
                sem::cmp_r8_m8_mem8(b, dst, high, sib_base(), disp8())
            } else {
                sem::cmp_r8_m8_sibd(b, dst, high, sib_base(), sib_idx(), sib_shift(), disp8())
            }
        }
        Insn::CmpR8M8Sibd32 => {
            let reg_f = (modrm() >> 3) & 7;
            let (dst, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            if no_index() {
                sem::cmp_r8_m8_mem32(b, dst, high, sib_base(), disp32())
            } else {
                sem::cmp_r8_m8_sibd32(b, dst, high, sib_base(), sib_idx(), sib_shift(), disp32())
            }
        }
        Insn::TestR8R8 => {
            // 84 /r mod=11 reg-direct。dst は rm、src は reg (TEST は書換なし).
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
            sem::test_r8_r8(b, dst, dst_high, src, src_high)
        }
        Insn::TestM8R8Memnd => {
            // 84 /r mod=00 [base],r8。src は reg フィールド。
            let reg_f = (modrm() >> 3) & 7;
            let (src, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            sem::test_m8_r8_memnd(b, rm(), src, high)
        }
        Insn::TestM8R8Mem8 => {
            // 84 /r mod=01 [base+disp8],r8.
            let reg_f = (modrm() >> 3) & 7;
            let (src, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            sem::test_m8_r8_mem8(b, rm(), disp8(), src, high)
        }
        Insn::TestM8R8Sibd => {
            // 84 /r SIB mod=01 [base+index*scale+disp8], r8。taskset 0x47c686。
            // SIB は (word>>8) 下位8、disp8 は最下位8。
            let reg_f = (modrm() >> 3) & 7;
            let (src, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            let sib_v = ((word >> 8) & 0xff) as u8;
            let d8 = (word & 0xff) as u8 as i8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                sem::test_m8_r8_mem8(b, base, d8, src, high)
            } else {
                sem::test_m8_r8_sibd(b, base, idx, shift, d8, src, high)
            }
        }
        Insn::TestM8R8Mem32 => {
            // 84 /r mod=10 [base+disp32],r8.
            let reg_f = (modrm() >> 3) & 7;
            let (src, high) = if rex != 0 {
                (Gpr(reg_f | ((rex >> 2) & 1) << 3), false)
            } else if reg_f < 4 {
                (Gpr(reg_f), false)
            } else {
                (Gpr(reg_f - 4), true)
            };
            sem::test_m8_r8_mem32(b, rm(), disp32(), src, high)
        }
        Insn::CmpEax => {
            if rex_w {
                sem::cmp_rm64_imm(b, Gpr(0), imm32())
            } else {
                sem::cmp_eax(b, imm32())
            }
        }
        Insn::CmpAlImm => sem::cmp_al_imm(b, (word & 0xff) as u8),
        Insn::TestRm32 => {
            if has66 {
                // 66 85: 16ビット TEST。reg-direct のみ対応。
                if modrm() >> 6 == 3 {
                    sem::test_rm16(b, rm(), reg())
                } else {
                    let md = modrm() >> 6;
                    if md == 1 {
                        sem::test_m16_r16_mem8(b, rm(), disp8(), reg())
                    } else if md == 2 {
                        sem::test_m16_r16_mem32(b, rm(), disp32(), reg())
                    } else {
                        sem::test_m16_r16_memnd(b, rm(), reg())
                    }
                }
            } else if rex_w {
                sem::test_rm64(b, rm(), reg())
            } else {
                sem::test_rm32(b, rm(), reg())
            }
        }
        Insn::TestRMem8 => {
            // 85 /r mod=01 [base+disp8]。dst は reg フィールド。
            let d8 = disp8();
            if rex_w {
                sem::test_r64_m64_mem8(b, reg(), rm(), d8)
            } else {
                sem::test_r32_m32_mem8(b, reg(), rm(), d8)
            }
        }
        Insn::TestRMem32 => {
            // 85 /r mod=10 [base+disp32]。hush 0x45e8d9 対応。
            let d32 = disp32();
            if rex_w {
                sem::test_r64_m64_mem32(b, reg(), rm(), d32)
            } else {
                sem::test_r32_m32_mem32(b, reg(), rm(), d32)
            }
        }
        Insn::TestRm32Memnd => {
            // 85 /r mod=00 [base]。find 0x5d17f7 対応。dst は reg フィールド。
            // REX.W の64bit比較は32bitで代用する（試作）。
            sem::test_r32_m32_memnd(b, reg(), rm())
        }
        Insn::TestRSib => {
            // 85 /r SIB mod=00 [base+index*scale]。awk 0x4a1c82 対応。dst は reg.
            if no_index() {
                if rex_w {
                    sem::test_r64_m64_memnd(b, reg(), sib_base())
                } else {
                    sem::test_r32_m32_memnd(b, reg(), sib_base())
                }
            } else if rex_w {
                sem::test_r64_m64_sib(b, reg(), sib_base(), sib_idx(), sib_shift())
            } else {
                sem::test_r32_m32_sib(b, reg(), sib_base(), sib_idx(), sib_shift())
            }
        }
        Insn::TestRSibabs => {
            // 85 /r SIB mod=00 base=5。[index*scale+disp32]。lsattr 0x49f5e5 対応。
            if no_index() {
                if rex_w {
                    sem::test_r64_abs(b, disp32(), reg())
                } else {
                    sem::test_r32_abs(b, disp32(), reg())
                }
            } else if rex_w {
                sem::test_r64_m64_sibabs(b, reg(), sib_idx(), sib_shift(), disp32())
            } else {
                sem::test_r32_m32_sibabs(b, reg(), sib_idx(), sib_shift(), disp32())
            }
        }
        Insn::TestRSibd => {
            // 85 /r SIB mod=01 [base+index*scale+disp8] (32b)。dst は reg フィールド。
            // disp は最下位8。no_index は base+disp8 のみ。
            let d8 = (word & 0xff) as u8 as i8;
            if no_index() {
                if rex_w {
                    sem::test_r64_m64_mem8(b, reg(), sib_base(), d8)
                } else {
                    sem::test_r32_m32_mem8(b, reg(), sib_base(), d8)
                }
            } else if rex_w {
                sem::test_r64_m64_sibd(b, reg(), sib_base(), sib_idx(), sib_shift(), d8)
            } else {
                sem::test_r32_m32_sibd(b, reg(), sib_base(), sib_idx(), sib_shift(), d8)
            }
        }
        Insn::TestRSibd32 => {
            // 85 /r SIB mod=10 [base+index*scale+disp32] (56b)。grep 0x43d250 対応。
            // disp32 は末尾32 LE (swap 済み)。no_index は base+disp32 のみ。
            let disp = disp32();
            if no_index() {
                if rex_w {
                    sem::test_r64_m64_mem32(b, reg(), sib_base(), disp)
                } else {
                    sem::test_r32_m32_mem32(b, reg(), sib_base(), disp)
                }
            } else if rex_w {
                sem::test_r64_m64_sibd32(b, reg(), sib_base(), sib_idx(), sib_shift(), disp)
            } else {
                sem::test_r32_m32_sibd32(b, reg(), sib_base(), sib_idx(), sib_shift(), disp)
            }
        }
        Insn::TestRm32Imm => {
            if rex_w {
                sem::test_rm64_imm(b, rm(), imm32())
            } else {
                sem::test_rm32_imm(b, rm(), imm32())
            }
        }
        Insn::TestRm16Imm => {
            // 66 F7 /0 mod=11。gunzip 0x48b06a の test r14w, imm16。imm は最下位16 LE。
            let imm = ((word & 0xffff) as u16).swap_bytes();
            sem::test_rm16_imm(b, rm(), imm)
        }
        Insn::TestRm32ImmMem8 => {
            // F7 /0 mod=01 [base+disp8],imm32。echo 0x4bfb84 対応。
            let d8 = ((word >> 32) & 0xff) as u8 as i8;
            let imm = ((word & 0xffff_ffff) as u32).swap_bytes();
            if rex_w {
                sem::test_rm64_imm_mem8(b, rm(), d8, imm)
            } else {
                sem::test_rm32_imm_mem8(b, rm(), d8, imm)
            }
        }
        Insn::TestRm32ImmSib => {
            // F7 /0 SIB mod=00 + imm32 (7B)。i386 ls 0x80d11e0 対応。
            // SIB は (word>>32) 下位8、imm は最下位32 LE.
            let sib_v = ((word >> 32) & 0xff) as u8;
            let imm = (word as u32).swap_bytes();
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                if rex_w {
                    sem::test_rm64_imm_memnd(b, base, imm)
                } else {
                    sem::test_rm32_imm_memnd(b, base, imm)
                }
            } else if rex_w {
                sem::test_rm64_imm_sib(b, base, idx, shift, imm)
            } else {
                sem::test_rm32_imm_sib(b, base, idx, shift, imm)
            }
        }
        Insn::TestRm32ImmSibd => {
            // F7 /0 SIB mod=01 + disp8 + imm32 (8B)。i386 musl 0x80fe3a9 対応。
            // SIB は (word>>40) 下位8、disp は (word>>32) 下位8、imm は最下位32 LE.
            let sib_v = ((word >> 40) & 0xff) as u8;
            let d8 = ((word >> 32) & 0xff) as u8 as i8;
            let imm = (word as u32).swap_bytes();
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                if rex_w {
                    sem::test_rm64_imm_mem8(b, base, d8, imm)
                } else {
                    sem::test_rm32_imm_mem8(b, base, d8, imm)
                }
            } else if rex_w {
                sem::test_rm64_imm_sibd(b, base, idx, shift, d8, imm)
            } else {
                sem::test_rm32_imm_sibd(b, base, idx, shift, d8, imm)
            }
        }
        Insn::TestRm32ImmMemnd => {
            // F7 /0 mod=00 [base],imm32 (48b)。tac 0x5b0ca8 対応. imm は最下位32 LE.
            if rex_w {
                sem::test_rm64_imm_memnd(b, rm(), imm32())
            } else {
                sem::test_rm32_imm_memnd(b, rm(), imm32())
            }
        }
        Insn::TestM16ImmMemnd => {
            // 66 F7 /0 mod=00 [base],imm16 (66剥離後4B)。imm は最下位16 LE.
            let imm = ((word & 0xffff) as u16).swap_bytes();
            sem::test_m16_imm_memnd(b, rm(), imm)
        }
        Insn::TestM16ImmMem8 => {
            // 66 F7 /0 mod=01 [base+disp8],imm16 (66剥離後5B)。hexdump 0x5c8822 対応。
            // disp は (word>>16) 下位8、imm は最下位16 LE.
            let d8 = ((word >> 16) & 0xff) as u8 as i8;
            let imm = ((word & 0xffff) as u16).swap_bytes();
            sem::test_m16_imm_mem8(b, rm(), d8, imm)
        }
        Insn::TestRm32ImmRip => {
            // F7 05 + disp32 + imm32 (10B)。ls 0x4963b6 対応。
            // disp は (word>>32) 下位32 LE、imm は最下位32 LE.
            let disp = ((word >> 32) as u32).swap_bytes() as i32;
            let imm = (word as u32).swap_bytes();
            if rex_w {
                sem::test_rm64_imm_rip(b, eip as u64 + nbytes, disp, imm)
            } else if is64 {
                sem::test_rm32_imm_rip(b, eip as u64 + nbytes, disp, imm)
            } else {
                sem::test_rm32_imm_abs(b, ((word >> 32) as u32).swap_bytes(), imm)
            }
        }
        Insn::TestM16ImmRip => {
            // 66 F7 05 + disp32 + imm16 (66剥離後8B)。
            // disp は (word>>16) 下位32 LE、imm は最下位16 LE.
            let disp = ((word >> 16) as u32).swap_bytes() as i32;
            let imm = ((word & 0xffff) as u16).swap_bytes();
            if is64 {
                sem::test_m16_imm_rip(b, eip as u64 + nbytes, disp, imm)
            } else {
                sem::test_m16_imm_abs(b, ((word >> 16) as u32).swap_bytes(), imm)
            }
        }
        Insn::TestRm8Imm => {
            // 8ビット ModRM: REXありは低8ビット、なしの4-7は上位8ビット。
            let rm_f = modrm() & 7;
            let (dst, high) = if rex != 0 {
                (Gpr(rm_f | ((rex & 1) << 3)), false)
            } else if rm_f < 4 {
                (Gpr(rm_f), false)
            } else {
                (Gpr(rm_f - 4), true)
            };
            sem::test_rm8_imm(b, dst, (word & 0xff) as u8, high)
        }
        Insn::CmpRm8Imm => {
            let rm_f = modrm() & 7;
            let (dst, high) = if rex != 0 {
                (Gpr(rm_f | ((rex & 1) << 3)), false)
            } else if rm_f < 4 {
                (Gpr(rm_f), false)
            } else {
                (Gpr(rm_f - 4), true)
            };
            sem::cmp_rm8_imm(b, dst, (word & 0xff) as u8, high)
        }
        Insn::CmpRm8ImmSibd => {
            // 80 7C SIB disp8 imm8 (40b)。SIB は (word>>16) 下位8、disp は (word>>8) 下位8、imm は最下位8.
            let sib_v = ((word >> 16) & 0xff) as u8;
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                // no_index: [base+disp8] として mem8 相当を呼ぶ。
                sem::cmp_rm8_imm_mem8(b, base, d8, imm)
            } else {
                sem::cmp_rm8_imm_sibd(b, base, idx, shift, d8, imm)
            }
        }
        Insn::CmpRm8ImmSibd32 => {
            // 80 BC SIB disp32 imm8 (64b)。stat 0x429875 対応。
            // SIB は (word>>40) 下位8、disp32 は (word>>8) 下位32 LE、imm は最下位8.
            let sib_v = ((word >> 40) & 0xff) as u8;
            let disp = (((word >> 8) as u32).swap_bytes()) as i32;
            let imm = (word & 0xff) as u8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                sem::cmp_rm8_imm_mem32(b, base, disp, imm)
            } else {
                sem::cmp_rm8_imm_sibd32(b, base, idx, shift, disp, imm)
            }
        }
        Insn::CmpRm8ImmMem8 => {
            // 80 /7 mod=01 [base+disp8],imm8 (32b)。disp は (word>>8) 下位8、imm は最下位8.
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8;
            sem::cmp_rm8_imm_mem8(b, rm(), d8, imm)
        }
        Insn::CmpRm8ImmMemnd => {
            // 80 /7 mod=00 [base],imm8 (24b)。imm は最下位8.
            let imm = (word & 0xff) as u8;
            sem::cmp_rm8_imm_memnd(b, rm(), imm)
        }
        Insn::CmpRm8ImmSib => {
            // 80 /7 SIB mod=00 [base+index*scale],imm8 (32b)。grep 0x43e0e4 対応。
            // SIB は (word>>8) 下位8、imm は最下位8。no_index は [base]。
            // REX.X/B で索引/ベース拡張。
            let sib_v = ((word >> 8) & 0xff) as u8;
            let imm = (word & 0xff) as u8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                sem::cmp_rm8_imm_memnd(b, base, imm)
            } else {
                sem::cmp_rm8_imm_sib_idx(b, base, idx, shift, imm)
            }
        }
        Insn::ShrRm8Imm8 => {
            // C0 /5 mod=11 reg-direct。dst は rm フィールド。
            // REX なしの rm 4-7 は上位8ビット (AH/CH/DH/BH)。
            let rm_f = modrm() & 7;
            let (dst, high) = if rex != 0 {
                (Gpr(rm_f | ((rex & 1) << 3)), false)
            } else if rm_f < 4 {
                (Gpr(rm_f), false)
            } else {
                (Gpr(rm_f - 4), true)
            };
            sem::shr_rm8_imm8(b, dst, high, word as u8)
        }
        Insn::ShrRm81 => {
            // D0 /5 mod=11 reg-direct。dst は rm フィールド、count=1.
            // REX.B で R8-R15 の下位8ビット。sed 0x5bdd7d (41 D0 ED) 対応。
            let rm_f = modrm() & 7;
            let (dst, high) = if rex != 0 {
                (Gpr(rm_f | ((rex & 1) << 3)), false)
            } else if rm_f < 4 {
                (Gpr(rm_f), false)
            } else {
                (Gpr(rm_f - 4), true)
            };
            sem::shr_rm8_imm8(b, dst, high, 1)
        }
        Insn::CmpRm8ImmMem32 => {
            // 80 /7 mod=10 [base+disp32],imm8 (56b)。disp は (word>>8) 下位32 LE、imm は最下位8.
            let disp = ((word >> 8) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8;
            sem::cmp_rm8_imm_mem32(b, rm(), disp, imm)
        }
        Insn::TestM8ImmRip => {
            let disp = ((word >> 8) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8;
            if is64 {
                sem::test_m8_imm_rip(b, eip as u64 + nbytes, disp, imm)
            } else {
                sem::test_m8_imm_abs(b, ((word >> 8) as u32).swap_bytes(), imm)
            }
        }
        Insn::TestM8ImmMemnd => {
            // F6 /0 mod=00 [base],imm8 (24b)。imm は最下位8.
            let imm = (word & 0xff) as u8;
            sem::test_m8_imm_memnd(b, rm(), imm)
        }
        Insn::TestM8ImmMem8 => {
            // F6 /0 mod=01 [base+disp8],imm8 (32b)。
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8;
            sem::test_m8_imm_mem8(b, rm(), d8, imm)
        }
        Insn::TestM8ImmMem32 => {
            // F6 /0 mod=10 [base+disp32],imm8 (56b)。
            let disp = ((word >> 8) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8;
            sem::test_m8_imm_mem32(b, rm(), disp, imm)
        }
        Insn::TestM8ImmSibd32 => {
            // F6 /0 SIB mod=10。ping 0x4c4288 の test BYTE PTR [rsp+disp32], imm8。
            let disp = ((word >> 8) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8;
            if no_index() {
                sem::test_m8_imm_mem32(b, sib_base(), disp, imm)
            } else {
                sem::test_m8_imm_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp, imm)
            }
        }
        Insn::TestM8ImmSibd => {
            // F6 /0 SIB mod=01 [base+index*scale+disp8],imm8 (40b)。
            // disp8 は (word>>8) 下位8、imm は最下位8.
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8;
            if no_index() {
                sem::test_m8_imm_mem8(b, sib_base(), d8, imm)
            } else {
                sem::test_m8_imm_sibd(b, sib_base(), sib_idx(), sib_shift(), d8, imm)
            }
        }
        Insn::TestM8ImmSib => {
            // F6 /0 SIB mod=00 [base+index*scale],imm8 (32b)。ls -l 0x40e342 対応。
            // SIB は (word>>8) 下位8、imm は最下位8。REX.X/B で索引/ベース拡張。
            let sib_v = ((word >> 8) & 0xff) as u8;
            let imm = (word & 0xff) as u8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                sem::test_m8_imm_memnd(b, base, imm)
            } else {
                sem::test_m8_imm_sib(b, base, idx, shift, imm)
            }
        }
        Insn::CmpRm8ImmRip => {
            // 80 3D + disp32 + imm8 (56b)。disp は (word>>8) 下位32 LE、imm は最下位8.
            let disp = ((word >> 8) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8;
            if is64 {
                sem::cmp_rm8_imm_rip(b, eip as u64 + nbytes, disp, imm)
            } else {
                sem::cmp_rm8_imm_abs(b, ((word >> 8) as u32).swap_bytes(), imm)
            }
        }
        Insn::TestAlImm => sem::test_al_imm(b, (word & 0xff) as u8),
        Insn::TestEaxImm => {
            if rex_w {
                sem::test_rm64_imm(b, Gpr(0), imm32())
            } else {
                sem::test_eax_imm(b, imm32())
            }
        }
        Insn::TestAxImm16 => {
            // 66 A9 + imm16 (24b、66 接頭辞は剥がし済み)。imm は最下位16 LE。
            sem::test_ax_imm16(b, ((word & 0xffff) as u16).swap_bytes())
        }
        Insn::CmpAxImm16 => {
            // 66 3D + imm16 (24b、66 接頭辞は剥がし済み)。imm は最下位16 LE.
            sem::cmp_ax_imm16(b, ((word & 0xffff) as u16).swap_bytes())
        }
        Insn::CmpRm16Imm => {
            // 66 81 /7 mod=11 + imm16 (32b、66 接頭辞は剥がし済み)。basename 0x4bfaa8 対応。
            sem::cmp_rm16_imm(b, rm(), ((word & 0xffff) as u16).swap_bytes())
        }
        Insn::ShlRm32Imm8 => {
            if rex_w {
                sem::shl_rm64_imm8(b, rm(), word as u8)
            } else {
                sem::shl_rm32_imm8(b, rm(), word as u8)
            }
        }
        Insn::ShlM32Imm8Mem8 => {
            // C1 /4 mod=01 [base+disp8],imm8。bzip2 0x480237 の shll $8, 0x70(%rdi)。
            let rm_f = ((word >> 16) & 7) as u8;
            let base = Gpr(rm_f | ((rex & 1) << 3));
            let disp = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8;
            if rex_w {
                sem::shl_m64_imm8_mem8(b, base, disp, imm)
            } else {
                sem::shl_m32_imm8_mem8(b, base, disp, imm)
            }
        }
        Insn::ShrRm32Imm8 => {
            if has66 {
                sem::shr_rm16_imm8(b, rm(), word as u8)
            } else if rex_w {
                sem::shr_rm64_imm8(b, rm(), word as u8)
            } else {
                sem::shr_rm32_imm8(b, rm(), word as u8)
            }
        }
        Insn::ShrRm321 => {
            if rex_w {
                sem::shr_rm64_imm8(b, rm(), 1)
            } else {
                sem::shr_rm32_imm8(b, rm(), 1)
            }
        }
        Insn::ShlRm321 => {
            if rex_w {
                sem::shl_rm64_imm8(b, rm(), 1)
            } else {
                sem::shl_rm32_imm8(b, rm(), 1)
            }
        }
        Insn::ShlM81Mem32 => {
            // D0 /4 mod=10 [base+disp32]。gzip 0x484b2e の shlb 0x2af1(%rax)。
            let rm_f = ((word >> 32) & 7) as u8;
            let base = Gpr(rm_f | ((rex & 1) << 3));
            sem::shl_m8_1_mem32(b, base, disp32())
        }
        Insn::RolRm321 => {
            if rex_w {
                sem::rol_rm64_imm8(b, rm(), 1)
            } else {
                sem::rol_rm32_imm8(b, rm(), 1)
            }
        }
        Insn::RorRm321 => {
            // D1 /1。sha512sum 0x4b47c4 の rorq %rcx。
            if rex_w {
                sem::ror_rm64_imm8(b, rm(), 1)
            } else {
                sem::ror_rm32_imm8(b, rm(), 1)
            }
        }
        Insn::SarRm321 => {
            if rex_w {
                sem::sar_rm64_imm8(b, rm(), 1)
            } else {
                sem::sar_rm32_imm8(b, rm(), 1)
            }
        }
        Insn::RorRm32Imm8 => {
            if rex_w {
                sem::ror_rm64_imm8(b, rm(), word as u8)
            } else {
                sem::ror_rm32_imm8(b, rm(), word as u8)
            }
        }
        Insn::RolRm32Imm8 => {
            if has66 {
                sem::rol_rm16_imm8(b, rm(), word as u8)
            } else if rex_w {
                sem::rol_rm64_imm8(b, rm(), word as u8)
            } else {
                sem::rol_rm32_imm8(b, rm(), word as u8)
            }
        }
        Insn::SarRm32Imm8 => {
            if rex_w {
                sem::sar_rm64_imm8(b, rm(), word as u8)
            } else {
                sem::sar_rm32_imm8(b, rm(), word as u8)
            }
        }
        Insn::SarRm32Cl => {
            if rex_w {
                sem::sar_rm64_cl(b, rm())
            } else {
                sem::sar_rm32_cl(b, rm())
            }
        }
        Insn::RolRm32Cl => {
            // D3 /0 mod=11。sha3sum 0x4b45f6 の rolq %cl, %r12。
            if rex_w {
                sem::rol_rm64_cl(b, rm())
            } else {
                sem::rol_rm32_cl(b, rm())
            }
        }
        Insn::ShlRm32Cl => {
            if rex_w {
                sem::shl_rm64_cl(b, rm())
            } else {
                sem::shl_rm32_cl(b, rm())
            }
        }
        Insn::ShrRm32Cl => {
            if rex_w {
                sem::shr_rm64_cl(b, rm())
            } else {
                sem::shr_rm32_cl(b, rm())
            }
        }
        Insn::CmpRmImm8Sibabs => {
            // 83 /7 SIB mod=00 base=101。id 0x4c0a78 対応。
            let sib_v = ((word >> 40) & 0xff) as u8;
            let disp = ((word >> 8) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8 as i8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                if rex_w {
                    sem::cmp_rm64_imm8_abs(b, disp, imm)
                } else {
                    sem::cmp_rm32_imm8_abs(b, disp as u32, imm)
                }
            } else if rex_w {
                sem::cmp_rm64_imm8_sibabs(b, idx, shift, disp, imm)
            } else {
                sem::cmp_rm32_imm8_sibabs(b, idx, shift, disp, imm)
            }
        }
        Insn::CmpRmImm8Sibd32 => {
            // 83 /7 SIB mod=10 [base+index*scale+disp32],imm8。true 0x4bed16 対応。
            let sib_v = ((word >> 40) & 0xff) as u8;
            let disp = ((word >> 8) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8 as i8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if has66 {
                // 66 83 /7。gzip 0x485212 の cmpw $0, 0x1366(%r12,%rcx,4)。
                if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                    sem::cmp_m16_imm8_mem32(b, base, disp, imm)
                } else {
                    sem::cmp_m16_imm8_sibd32(b, base, idx, shift, disp, imm)
                }
            } else if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                if rex_w {
                    sem::cmp_rm64_imm8_mem32(b, base, disp, imm)
                } else {
                    sem::cmp_rm32_imm8_mem32(b, base, disp, imm)
                }
            } else if rex_w {
                sem::cmp_rm64_imm8_sibd32(b, base, idx, shift, disp, imm)
            } else {
                sem::cmp_rm32_imm8_sibd32(b, base, idx, shift, disp, imm)
            }
        }
        Insn::CmpRmImm8Sibd => {
            // 83 /7 SIB mod=01 [base+index*scale+disp8],imm8 (40b)。seq 10 の停止点 0x45bbd8 対応。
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
                if has66 && !rex_w {
                    sem::cmp_m16_imm8_mem8(b, base, d8, imm)
                } else if rex_w {
                    sem::cmp_rm64_imm8_mem8(b, base, d8, imm)
                } else {
                    sem::cmp_rm32_imm8_mem8(b, base, d8, imm)
                }
            } else if has66 && !rex_w {
                sem::cmp_m16_imm8_sibd(b, base, idx, shift, d8, imm)
            } else if rex_w {
                sem::cmp_rm64_imm8_sibd(b, base, idx, shift, d8, imm)
            } else {
                sem::cmp_rm32_imm8_sibd(b, base, idx, shift, d8, imm)
            }
        }
        Insn::CmpRmImm8Mem32 => {
            // 83 /7 mod=10 [base+disp32],imm8 (56b)。
            let disp = ((word >> 8) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::cmp_rm64_imm8_mem32(b, rm(), disp, imm)
            } else {
                sem::cmp_rm32_imm8_mem32(b, rm(), disp, imm)
            }
        }
        Insn::CmpRmImm8 => {
            if has66 {
                sem::cmp_rm16_imm8(b, rm(), disp8())
            } else if rex_w {
                sem::cmp_rm64_imm8(b, rm(), disp8())
            } else {
                sem::cmp_rm32_imm8(b, rm(), disp8())
            }
        }
        Insn::CmpRmImm8m8 => {
            // mod=01 m8 形：disp8 は下から2バイト目、imm8 は最下位。
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let i8 = (word & 0xff) as u8 as i8;
            if has66 {
                // 66 83 /7。ping 0x42e7b3 の cmpw $0xa, 0x4(%rbx)。
                sem::cmp_m16_imm8_mem8(b, rm(), d8, i8)
            } else if rex_w {
                sem::cmp_rm64_imm8m8(b, rm(), d8, i8)
            } else {
                sem::cmp_rm32_imm8m8(b, rm(), d8, i8)
            }
        }
        Insn::CmpRmImm8Memnd => {
            // mod=00 m8 形：imm8 は最下位。
            let i8 = (word & 0xff) as u8 as i8;
            if has66 {
                // 66 83 /7。ping 0x4be1f1 の cmpw $2, (%rdi)。
                sem::cmp_m16_imm8_memnd(b, rm(), i8)
            } else {
                sem::cmp_rm32_imm8_memnd(b, rm(), i8)
            }
        }
        Insn::CmpRmImm8Sib => {
            // 83 /7 SIB mod=00 [base],imm8 (32b)。no_index は base のみ、索引ありは SIB スケール。
            // SIB は (word>>8) 下位8、imm は最下位8。base は SIB 下位3 + REX.B。
            let sib_v = ((word >> 8) & 0xff) as u8;
            let imm = (word & 0xff) as u8 as i8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if has66 {
                // 66 83 /7。gzip 0x4846ab の cmpw $0, (%rdi,%rax,4)。
                if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                    sem::cmp_m16_imm8_memnd(b, base, imm)
                } else {
                    sem::cmp_m16_imm8_sib(b, base, idx, shift, imm)
                }
            } else if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                if rex_w {
                    sem::cmp_rm64_imm8_memnd(b, base, imm)
                } else {
                    sem::cmp_rm32_imm8_memnd(b, base, imm)
                }
            } else if rex_w {
                sem::cmp_rm64_imm8_sib(b, base, idx, shift, imm)
            } else {
                sem::cmp_rm32_imm8_sib(b, base, idx, shift, imm)
            }
        }
        Insn::CmpRm32ImmRip => {
            // 81 3D + disp32 + imm32 (80b)。udhcpd 0x445747 対応。
            let disp = ((word >> 32) as u32).swap_bytes() as i32;
            if is64 {
                sem::cmp_rm32_imm_rip(b, eip as u64 + nbytes, disp, imm32())
            } else {
                sem::cmp_rm32_imm_abs(b, ((word >> 32) as u32).swap_bytes(), imm32())
            }
        }
        Insn::CmpRm16ImmMem8 => {
            // 66 81 /7 mod=01 [base+disp8],imm16。blkid 0x47d6bf 対応。
            let d8 = ((word >> 16) & 0xff) as u8 as i8;
            let imm = ((word & 0xffff) as u16).swap_bytes();
            sem::cmp_rm16_imm_mem8(b, rm(), d8, imm)
        }
        Insn::CmpRm32Imm => sem::cmp_rm32_imm(b, rm(), imm32()),
        Insn::CmpRm64Imm => sem::cmp_rm64_imm(b, rm(), imm32()),
        Insn::CmpRm32ImmMemnd => {
            // 81 /7 mod=00 [base],imm32 (48b)。imm は下位32 LE.
            let imm = ((word & 0xffff_ffff) as u32).swap_bytes();
            if rex_w {
                sem::cmp_rm64_imm_memnd(b, rm(), imm)
            } else {
                sem::cmp_rm32_imm_memnd(b, rm(), imm)
            }
        }
        Insn::CmpRm32ImmSib => {
            // 81 /7 SIB mod=00。awk 0x4a205a の cmpl $0x25072000, DWORD PTR [r12]。
            let imm = ((word & 0xffff_ffff) as u32).swap_bytes();
            if no_index() {
                if rex_w {
                    sem::cmp_rm64_imm_memnd(b, sib_base(), imm)
                } else {
                    sem::cmp_rm32_imm_memnd(b, sib_base(), imm)
                }
            } else if rex_w {
                sem::cmp_rm64_imm_sib(b, sib_base(), sib_idx(), sib_shift(), imm)
            } else {
                sem::cmp_rm32_imm_sib(b, sib_base(), sib_idx(), sib_shift(), imm)
            }
        }
        Insn::CmpRm32ImmSibd => {
            // 81 /7 SIB mod=01。nc 0x4c68d6 の cmpl $0xff, 0xc(%rsp)。
            let disp = ((word >> 32) & 0xff) as u8 as i8;
            let imm = ((word & 0xffff_ffff) as u32).swap_bytes();
            if no_index() {
                sem::cmp_rm32_imm_mem8(b, sib_base(), disp, imm)
            } else {
                sem::cmp_rm32_imm_sibd(b, sib_base(), sib_idx(), sib_shift(), disp, imm)
            }
        }
        Insn::CmpRm32ImmSibd32 => {
            // 81 /7 SIB mod=10 [base+index*scale+disp32],imm32 (11B)。i386 musl 対応。
            let disp = ((word >> 32) as u32).swap_bytes() as i32;
            let imm = ((word & 0xffff_ffff) as u32).swap_bytes();
            if no_index() {
                sem::cmp_rm32_imm_mem32(b, sib_base(), disp, imm)
            } else {
                sem::cmp_rm32_imm_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp, imm)
            }
        }
        Insn::CmpRm32ImmMem8 => {
            // 81 /7 mod=01 [base+disp8],imm32 (56b)。disp は (word>>32) 下位8、imm は下位32 LE.
            let d8 = ((word >> 32) & 0xff) as u8 as i8;
            let imm = ((word & 0xffff_ffff) as u32).swap_bytes();
            // REX.W の64bit比較は未対応のため32bitで比較する（試作）。
            sem::cmp_rm32_imm_mem8(b, rm(), d8, imm)
        }
        Insn::CmpRm32ImmMem32 => {
            // 81 /7 mod=10 [base+disp32],imm32 (80b)。disp は (word>>32) 上位32 LE、imm は下位32 LE.
            // word組立は opcode上位詰めのため disp は上位32、imm は下位32.
            let disp = ((word >> 32) as u32).swap_bytes() as i32;
            let imm = ((word & 0xffff_ffff) as u32).swap_bytes();
            sem::cmp_rm32_imm_mem32(b, rm(), disp, imm)
        }
        Insn::CmpRSibabs => {
            // 3B /r mod=00 SIB 直接番地 (7B)。ADD/SUB と同型。
            let disp = disp32();
            let disp_le = imm32();
            if no_index() {
                match seg {
                    Some(base) if rex_w => sem::cmp_r64_fs_abs(b, reg(), base, disp),
                    Some(base) => sem::cmp_r32_fs_abs(b, reg(), base, disp),
                    None if rex_w => sem::cmp_r64_abs(b, reg(), disp_le),
                    None => sem::cmp_r32_abs(b, reg(), disp_le),
                }
            } else if rex_w {
                sem::cmp_r64_sibabs(b, reg(), sib_idx(), sib_shift(), disp)
            } else {
                sem::cmp_r32_sibabs(b, reg(), sib_idx(), sib_shift(), disp)
            }
        }
        Insn::EnCwde => {
            if rex_w {
                sem::cdqe(b)
            } else {
                sem::cwde(b)
            }
        }
        Insn::EnCdq => {
            // CDQ/CQO (0x99)。od 0x5acde6 対応。REX.W で64ビット。
            if rex_w { sem::cqo(b) } else { sem::cdq(b) }
        }
        Insn::CmpRm32 => {
            // 66 39 /r は cmpw。fgrep 0x401227 の 66 39 D6。
            if has66 {
                sem::cmp_rm16(b, rm(), reg())
            } else if rex_w {
                sem::cmp_rm64(b, rm(), reg())
            } else {
                sem::cmp_rm32(b, rm(), reg())
            }
        }
        Insn::CmpRSib => {
            // 3B /r SIB mod=00 [base+index*scale] (24b)。mv 0x5ab8fb 対応. no_index は [base].
            // dst は reg フィールド。
            if no_index() {
                if rex_w {
                    sem::cmp_r64_memnd(b, reg(), sib_base())
                } else {
                    sem::cmp_r32_memnd(b, reg(), sib_base())
                }
            } else if rex_w {
                sem::cmp_r64_sib(b, reg(), sib_base(), sib_idx(), sib_shift())
            } else {
                sem::cmp_r32_sib(b, reg(), sib_base(), sib_idx(), sib_shift())
            }
        }
        Insn::CmpRSibd => {
            // 3B /r SIB mod=01 [base+index*scale+disp8] (32b)。dst は reg フィールド。
            // disp は最下位8。no_index は base+disp8 のみ。
            let d8 = (word & 0xff) as u8 as i8;
            if no_index() {
                if rex_w {
                    sem::cmp_r64_mem8(b, reg(), sib_base(), d8)
                } else {
                    sem::cmp_r32_mem8(b, reg(), sib_base(), d8)
                }
            } else if rex_w {
                sem::cmp_r64_sibd(b, reg(), sib_base(), sib_idx(), sib_shift(), d8)
            } else {
                sem::cmp_r32_sibd(b, reg(), sib_base(), sib_idx(), sib_shift(), d8)
            }
        }
        Insn::CmpRSibd32 => {
            if no_index() {
                if rex_w {
                    sem::cmp_r64_mem32(b, reg(), sib_base(), disp32())
                } else {
                    sem::cmp_r32_mem32(b, reg(), sib_base(), disp32())
                }
            } else if rex_w {
                sem::cmp_r64_sibd32(b, reg(), sib_base(), sib_idx(), sib_shift(), disp32())
            } else {
                sem::cmp_r32_sibd32(b, reg(), sib_base(), sib_idx(), sib_shift(), disp32())
            }
        }
        Insn::CmpRmMem32 => {
            if rex_w {
                sem::cmp_rm64_mem32(b, rm(), disp32(), reg())
            } else {
                sem::cmp_rm32_mem32(b, rm(), disp32(), reg())
            }
        }
        Insn::CmpRmRip => {
            if rex_w {
                sem::cmp_rm64_rip(b, eip as u64 + nbytes, disp32(), reg())
            } else if is64 {
                sem::cmp_rm32_rip(b, eip as u64 + nbytes, disp32(), reg())
            } else {
                sem::cmp_rm32_abs(b, imm32(), reg())
            }
        }
        Insn::CmpRmMem8 => {
            if rex_w {
                sem::cmp_rm64_mem8(b, rm(), disp8(), reg())
            } else {
                sem::cmp_rm32_mem8(b, rm(), disp8(), reg())
            }
        }
        Insn::CmpM32R32Sibd32 => {
            // 39 /r SIB mod=10 [base+index*scale+disp32]。true 0x4bed0c 対応。
            if no_index() {
                if rex_w {
                    sem::cmp_rm64_mem32(b, sib_base(), disp32(), reg())
                } else {
                    sem::cmp_rm32_mem32(b, sib_base(), disp32(), reg())
                }
            } else if rex_w {
                sem::cmp_m64_r64_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp32(), reg())
            } else {
                sem::cmp_m32_r32_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp32(), reg())
            }
        }
        Insn::CmpM32R32Sibd => {
            // 39 /r SIB mod=01 [base+index*scale+disp8] (32b)。no_index は base+disp8 のみ。
            // SIB は (word>>8) 下位8、disp は最下位8。dst はメモリ、src は reg.
            let d8 = (word & 0xff) as u8 as i8;
            if no_index() {
                if rex_w {
                    sem::cmp_rm64_mem8(b, sib_base(), d8, reg())
                } else {
                    sem::cmp_rm32_mem8(b, sib_base(), d8, reg())
                }
            } else if rex_w {
                sem::cmp_m64_r64_sibd(b, sib_base(), sib_idx(), sib_shift(), d8, reg())
            } else {
                sem::cmp_m32_r32_sibd(b, sib_base(), sib_idx(), sib_shift(), d8, reg())
            }
        }
        Insn::CmpM32R32Sib => {
            // 39 /r SIB mod=00 [base+index*scale]。paste 0x5ad26b 対応. no_index は [base].
            // 66 付きは16ビット。gzip 0x4845a8 の cmpw %r12w, (%rdi,%r13,4)。
            if has66 {
                if no_index() {
                    sem::cmp_m16_r16_memnd(b, sib_base(), reg())
                } else {
                    sem::cmp_m16_r16_sib(b, sib_base(), sib_idx(), sib_shift(), reg())
                }
            } else if no_index() {
                if rex_w {
                    sem::cmp_rm64_memnd(b, sib_base(), reg())
                } else {
                    sem::cmp_rm32_memnd(b, sib_base(), reg())
                }
            } else if rex_w {
                sem::cmp_m64_r64_sib(b, sib_base(), sib_idx(), sib_shift(), reg())
            } else {
                sem::cmp_m32_r32_sib(b, sib_base(), sib_idx(), sib_shift(), reg())
            }
        }
        Insn::CmpRmMemnd => {
            if has66 {
                // 66 39 /r mod=00。gzip 0x4845d8 の cmpw %r8w, (%r11)。
                sem::cmp_m16_r16_memnd(b, rm(), reg())
            } else if rex_w {
                sem::cmp_rm64_memnd(b, rm(), reg())
            } else {
                sem::cmp_rm32_memnd(b, rm(), reg())
            }
        }
        Insn::CmpRMemnd => {
            if rex_w {
                sem::cmp_r64_memnd(b, reg(), rm())
            } else {
                sem::cmp_r32_memnd(b, reg(), rm())
            }
        }
        Insn::CmpRMem8 => {
            if rex_w {
                sem::cmp_r64_mem8(b, reg(), rm(), disp8())
            } else {
                sem::cmp_r32_mem8(b, reg(), rm(), disp8())
            }
        }
        Insn::CmpRMem32 => {
            if rex_w {
                sem::cmp_r64_mem32(b, reg(), rm(), disp32())
            } else {
                sem::cmp_r32_mem32(b, reg(), rm(), disp32())
            }
        }
        Insn::CmpRRip => {
            if rex_w {
                sem::cmp_r64_rip(b, reg(), eip as u64 + nbytes, disp32())
            } else if is64 {
                sem::cmp_r32_rip(b, reg(), eip as u64 + nbytes, disp32())
            } else {
                sem::cmp_r32_abs(b, reg(), imm32())
            }
        }
        Insn::MulRm32 => {
            if rex_w {
                sem::mul_rm64(b, rm())
            } else {
                sem::mul_rm32(b, rm())
            }
        }
        Insn::MulRm32Sib => {
            // F7 /4 SIB mod=00 [base+index*scale] (3B)。i386 musl の mull (%esp)。base=5 は fetch が 7B にする。
            if no_index() {
                if rex_w {
                    sem::mul_rm64_memnd(b, sib_base())
                } else {
                    sem::mul_rm32_memnd(b, sib_base())
                }
            } else if rex_w {
                sem::mul_rm64_sib(b, sib_base(), sib_idx(), sib_shift())
            } else {
                sem::mul_rm32_sib(b, sib_base(), sib_idx(), sib_shift())
            }
        }
        Insn::MulRm32Rip => {
            // F7 25 + disp32。64bit は RIP 相対、i386 は絶対番地。i386 makemime 0x8103307 対応。
            if rex_w {
                sem::mul_rm64_rip(b, eip as u64 + nbytes, disp32())
            } else if is64 {
                sem::mul_rm32_rip(b, eip as u64 + nbytes, disp32())
            } else {
                sem::mul_rm32_abs(b, imm32())
            }
        }
        Insn::ImulRmMem8 => {
            // F7 /5 mod=01 [base+disp8]。
            if rex_w {
                sem::imul_rm64_mem8(b, rm(), disp8())
            } else {
                sem::imul_rm32_mem8(b, rm(), disp8())
            }
        }
        Insn::ImulRmSibd => {
            // F7 /5 SIB mod=01。i386 musl の imul [esp+disp]。
            if no_index() {
                if rex_w {
                    sem::imul_rm64_mem8(b, sib_base(), disp8())
                } else {
                    sem::imul_rm32_mem8(b, sib_base(), disp8())
                }
            } else if rex_w {
                sem::imul_rm64_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8())
            } else {
                sem::imul_rm32_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8())
            }
        }
        Insn::ImulRm32 => {
            // F7 /5 reg-direct。REX.W で64bit符号付き積を RDX:RAX に置く。
            if rex_w {
                sem::imul_rm64(b, rm())
            } else {
                sem::imul_rm32(b, rm())
            }
        }
        Insn::DivRm32 => {
            if rex_w {
                sem::div_rm64(b, eip, rm())
            } else {
                sem::div_rm32(b, eip, rm())
            }
        }
        Insn::DivRm8 => {
            // F6 /6 mod=11。lzcat 0x48b6ef の div dl。AX を 8 ビットで割り、商は AL、剰余は AH。
            sem::div_rm8(b, eip, rm())
        }
        Insn::DivRm32Mem8 => sem::div_rm32_mem8(b, eip, rm(), disp8()),
        Insn::DivRm32Sib => {
            // F7 /6 SIB mod=00 [base+index*scale]。xxd 0x473876 対応。no_index は [base].
            if no_index() {
                sem::div_rm32_memnd(b, eip, sib_base())
            } else {
                sem::div_rm32_sib(b, eip, sib_base(), sib_idx(), sib_shift())
            }
        }
        Insn::DivRm32Sibd => {
            // F7 /6 SIB mod=01 [base+index*scale+disp8]。no_index は [base+disp8].
            if no_index() {
                sem::div_rm32_mem8(b, eip, sib_base(), disp8())
            } else {
                sem::div_rm32_sibd(b, eip, sib_base(), sib_idx(), sib_shift(), disp8())
            }
        }
        Insn::IdivRm32 => sem::idiv_rm32(b, eip, rm()),
        Insn::BtR32Imm => {
            // BT r32,imm8 (0F BA /4 ib reg-direct、4B)。imm は最下位8.
            let imm = (word & 0xff) as u8;
            sem::bt_r32_imm(b, rm0f(), imm)
        }
        Insn::BtM32Imm => {
            // BT m32,imm8 mod=00 [base] (0F BA /4 + ModRM + imm8、4B)。imm は最下位8.
            let imm = (word & 0xff) as u8;
            sem::bt_m32_imm(b, rm0f(), imm)
        }
        Insn::BtM32ImmSibd => {
            // BT m32,imm8 SIB mod=01 [base+disp8] (0F BA /4 + ModRM + SIB + disp8 + imm8、6B)。
            // SIB は (word>>16) 下位8、disp は (word>>8) 下位8、imm は最下位8.
            // no_index は [base+disp8].
            let sib_v = ((word >> 16) & 0xff) as u8;
            let d8 = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                sem::bt_m32_imm_mem8(b, base, d8, imm)
            } else {
                sem::bt_m32_imm_sibd(b, base, idx, shift, d8, imm)
            }
        }
        Insn::BtM32ImmSib => {
            // BT m32,imm8 SIB mod=00 (0F BA /4 + ModRM + SIB + imm8、5B)。
            // SIB は (word>>8) 下位8、imm は最下位8。index=4 かつ REX.X=0 は [base]。
            let sib_v = ((word >> 8) & 0xff) as u8;
            let imm = (word & 0xff) as u8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                sem::bt_m32_imm(b, base, imm)
            } else {
                sem::bt_m32_imm_sib(b, base, idx, shift, imm)
            }
        }
        Insn::BtsR32Imm => {
            // BTS r32/r64,imm8 (0F BA /5 ib reg-direct、4B)。imm は最下位8。REX.W で64ビット。
            let imm = (word & 0xff) as u8;
            if rex_w {
                sem::bts_r64_imm(b, rm0f(), imm)
            } else {
                sem::bts_r32_imm(b, rm0f(), imm)
            }
        }
        Insn::ShldR32Cl => {
            // SHLD r/m32,r32,CL (0F A5 /r mod=11)。REX.W で64ビット。
            // 2バイトオペコードのため rm0f/reg0f で抽出する。
            if rex_w {
                sem::shld_r64_cl(b, rm0f(), reg0f_as_gpr())
            } else {
                sem::shld_r32_cl(b, rm0f(), reg0f_as_gpr())
            }
        }
        Insn::ShrdR32Cl => {
            // SHRD r/m32,r32,CL (0F AD /r mod=11)。seq 10 の停止点 0x4c4425 対応。REX.W で64ビット。
            // 2バイトオペコードのため rm0f/reg0f で抽出する。
            if rex_w {
                sem::shrd_r64_cl(b, rm0f(), reg0f_as_gpr())
            } else {
                sem::shrd_r32_cl(b, rm0f(), reg0f_as_gpr())
            }
        }
        Insn::ShrdR32Imm8 => {
            // SHRD r/m32,r32,imm8 (0F AC /r ib mod=11)。REX.W で64ビット。
            let n = (word & 0xff) as u8;
            if rex_w {
                sem::shrd_r64_imm8(b, rm0f(), reg0f_as_gpr(), n)
            } else {
                sem::shrd_r32_imm8(b, rm0f(), reg0f_as_gpr(), n)
            }
        }
        Insn::ShldR32Imm8 => {
            // SHLD r/m32,r32,imm8 (0F A4 /r ib mod=11)。REX.W で64ビット。
            let n = (word & 0xff) as u8;
            if rex_w {
                sem::shld_r64_imm8(b, rm0f(), reg0f_as_gpr(), n)
            } else {
                sem::shld_r32_imm8(b, rm0f(), reg0f_as_gpr(), n)
            }
        }
        Insn::BtR32Rm => {
            // BT r/m32,r32 (0F A3 /r mod=11)。dst は rm、src は reg (REX.B/R で拡張)。
            // REX.W で64ビット。hexdump 0x5c8dd9 (49 0F A3 D6) 対応。
            // 2バイトオペコードのため rm0f/reg0f で抽出する。
            if rex_w {
                sem::bt_r64_rm(b, rm0f(), reg0f_as_gpr())
            } else {
                sem::bt_r32_rm(b, rm0f(), reg0f_as_gpr())
            }
        }
        Insn::BtsR32Rm => {
            // BTS r/m32,r32 (0F AB /r mod=11)。dst は rm、src は reg (REX.B/R で拡張)。
            if rex_w {
                sem::bts_r64_rm(b, rm0f(), reg0f_as_gpr())
            } else {
                sem::bts_r32_rm(b, rm0f(), reg0f_as_gpr())
            }
        }
        Insn::ImulRImm => {
            if rex_w {
                sem::imul_r64_imm(b, reg(), rm(), imm32())
            } else {
                sem::imul_r32_imm(b, reg(), rm(), imm32())
            }
        }
        Insn::ImulRImmSib => {
            // 69 /r SIB mod=00 + imm32。dd 0x4067c3 の imulq $0xf4240, (%rsp), %rcx。
            if no_index() {
                if rex_w {
                    sem::imul_r64_imm_memnd(b, reg(), sib_base(), imm32())
                } else {
                    sem::imul_r32_imm_memnd(b, reg(), sib_base(), imm32())
                }
            } else if rex_w {
                sem::imul_r64_imm_sib(b, reg(), sib_base(), sib_idx(), sib_shift(), imm32())
            } else {
                sem::imul_r32_imm_sib(b, reg(), sib_base(), sib_idx(), sib_shift(), imm32())
            }
        }
        Insn::ImulRImmMem8 => {
            // 69 /r mod=01 [base+disp8], imm32。ifplugd 0x4264b0。フラグは変えない。
            let disp = ((word >> 32) & 0xff) as u8 as i8;
            if rex_w {
                sem::imul_r64_imm_mem8(b, reg(), rm(), disp, imm32())
            } else {
                sem::imul_r32_imm_mem8(b, reg(), rm(), disp, imm32())
            }
        }
        Insn::ImulRImmSibd => {
            // 69 /r SIB mod=01 + imm32。disp は imm32 の直前。mktemp 0x4d85cf。
            let disp = ((word >> 32) & 0xff) as u8 as i8;
            let base = sib_base();
            if rex_w {
                sem::imul_r64_imm_sibd(b, reg(), base, disp, imm32())
            } else {
                sem::imul_r32_imm_sibd(b, reg(), base, disp, imm32())
            }
        }
        Insn::ImulRImm8Sib => {
            // 6B /r SIB mod=00 + imm8。mpstat 0x449c01 の imul $0x48, (%rsp), %rbp。フラグは変えない。
            let imm = (word & 0xff) as u8 as i8;
            let base = sib_base();
            if rex_w {
                sem::imul_r64_imm8_memnd(b, reg(), base, imm)
            } else {
                sem::imul_r32_imm8_memnd(b, reg(), base, imm)
            }
        }
        Insn::ImulRImm8Sibd => {
            // 6B /r SIB mod=01 + imm8。disp は imm8 の直前。iostat 0x44897d。フラグは変えない。
            let disp = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8 as i8;
            let base = sib_base();
            if rex_w {
                sem::imul_r64_imm8_sibd(b, reg(), base, disp, imm)
            } else {
                sem::imul_r32_imm8_sibd(b, reg(), base, disp, imm)
            }
        }
        Insn::ImulRImm8Mem8 => {
            // 6B /r mod=01 [base+disp8] + imm8。nmeter 0x44a5eb。フラグは変えない。
            let disp = ((word >> 8) & 0xff) as u8 as i8;
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::imul_r64_imm8_mem8(b, reg(), rm(), disp, imm)
            } else {
                sem::imul_r32_imm8_mem8(b, reg(), rm(), disp, imm)
            }
        }
        Insn::ImulRImm8 => {
            if rex_w {
                sem::imul_r64_imm8(b, reg(), rm(), disp8())
            } else {
                sem::imul_r32_imm8(b, reg(), rm(), disp8())
            }
        }
        Insn::ImulRImm8Mem32 => {
            // 6B /r mod=10 [base+disp32] + imm8 (7B)。i386 iostat 0x808b648。フラグは変えない。
            let d32 = (((word >> 8) & 0xffff_ffff) as u32).swap_bytes() as i32;
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::imul_r64_imm8_mem32(b, reg(), rm(), d32, imm)
            } else {
                sem::imul_r32_imm8_mem32(b, reg(), rm(), d32, imm)
            }
        }
        Insn::ImulRRm => {
            // 0F AF /r reg-direct (dst=reg0f, src=rm0f).
            if rex_w {
                sem::imul_r64(b, reg0f_as_gpr(), rm0f())
            } else {
                sem::imul_r32(b, reg0f_as_gpr(), rm0f())
            }
        }
        Insn::ImulRMemnd => {
            if rex_w {
                sem::imul_r64_memnd(b, reg0f_as_gpr(), rm0f())
            } else {
                sem::imul_r32_memnd(b, reg0f_as_gpr(), rm0f())
            }
        }
        Insn::ImulRMem8 => {
            if rex_w {
                sem::imul_r64_mem8(b, reg0f_as_gpr(), rm0f(), disp8())
            } else {
                sem::imul_r32_mem8(b, reg0f_as_gpr(), rm0f(), disp8())
            }
        }
        Insn::ImulRMem32 => {
            if rex_w {
                sem::imul_r64_mem32(b, reg0f_as_gpr(), rm0f(), disp32())
            } else {
                sem::imul_r32_mem32(b, reg0f_as_gpr(), rm0f(), disp32())
            }
        }
        Insn::ImulRSibd => {
            // 0F AF SIB mod=01 [base+index*scale+disp8] (40b)。hexdump 0x5c8ca2 対応。
            // no_index は base+disp8 のみ。SIB は (word>>8) 下位8、disp は最下位8.
            // base は SIB 下位3 + REX.B。dst は reg0f フィールド。
            let sib_v = ((word >> 8) & 0xff) as u8;
            let d8 = (word & 0xff) as u8 as i8;
            let shift = ((sib_v >> 6) & 3) as u32;
            let idx_raw = (sib_v >> 3) & 7;
            let idx = Gpr(idx_raw | (((rex >> 1) & 1) << 3));
            let base = Gpr((sib_v & 7) | ((rex & 1) << 3));
            if idx_raw == 4 && (rex >> 1) & 1 == 0 {
                if rex_w {
                    sem::imul_r64_sibd(b, reg0f_as_gpr(), base, d8)
                } else {
                    sem::imul_r32_sibd(b, reg0f_as_gpr(), base, d8)
                }
            } else if rex_w {
                sem::imul_r64_sibd_indexed(b, reg0f_as_gpr(), base, idx, shift, d8)
            } else {
                sem::imul_r32_sibd_indexed(b, reg0f_as_gpr(), base, idx, shift, d8)
            }
        }
        Insn::ImulRSibabs => {
            // 0F AF SIB mod=00 base=101。awk 0x4d6114 の imul eax, [rdx*4+disp32]。
            if sib0f_no_index() {
                if rex_w {
                    sem::imul_r64_dispabs(b, reg0f_as_gpr(), disp32())
                } else {
                    sem::imul_r32_dispabs(b, reg0f_as_gpr(), disp32())
                }
            } else if rex_w {
                sem::imul_r64_sibabs(b, reg0f_as_gpr(), sib0f_idx(), sib0f_shift(), disp32())
            } else {
                sem::imul_r32_sibabs(b, reg0f_as_gpr(), sib0f_idx(), sib0f_shift(), disp32())
            }
        }
        Insn::ImulRRip => {
            if rex_w {
                sem::imul_r64_rip(b, reg0f_as_gpr(), eip as u64 + nbytes, disp32())
            } else if is64 {
                sem::imul_r32_rip(b, reg0f_as_gpr(), eip as u64 + nbytes, disp32())
            } else {
                sem::imul_r32_abs(b, reg0f_as_gpr(), imm32())
            }
        }
        Insn::BsfRRm => {
            if rex_w {
                sem::bsf_r64(b, reg0f_as_gpr(), rm0f())
            } else {
                sem::bsf_r32(b, reg0f_as_gpr(), rm0f())
            }
        }
        Insn::BsfRMemnd => {
            if rex_w {
                sem::bsf_r64_memnd(b, reg0f_as_gpr(), rm0f())
            } else {
                sem::bsf_r32_memnd(b, reg0f_as_gpr(), rm0f())
            }
        }
        Insn::BsfRMem8 => {
            if rex_w {
                sem::bsf_r64_mem8(b, reg0f_as_gpr(), rm0f(), disp8())
            } else {
                sem::bsf_r32_mem8(b, reg0f_as_gpr(), rm0f(), disp8())
            }
        }
        Insn::BsfRMem32 => {
            if rex_w {
                sem::bsf_r64_mem32(b, reg0f_as_gpr(), rm0f(), disp32())
            } else {
                sem::bsf_r32_mem32(b, reg0f_as_gpr(), rm0f(), disp32())
            }
        }
        Insn::BsfRRip => {
            if rex_w {
                sem::bsf_r64_rip(b, reg0f_as_gpr(), eip as u64 + nbytes, disp32())
            } else if is64 {
                sem::bsf_r32_rip(b, reg0f_as_gpr(), eip as u64 + nbytes, disp32())
            } else {
                // 32ビット絶対番地は未対応 (BSF は RIP 想定のため)。
                sem::bsf_r32_memnd(b, reg0f_as_gpr(), rm0f())
            }
        }
        Insn::BsrRRm => {
            if rex_w {
                sem::bsr_r64(b, reg0f_as_gpr(), rm0f())
            } else {
                sem::bsr_r32(b, reg0f_as_gpr(), rm0f())
            }
        }
        Insn::BsrRMemnd => {
            if rex_w {
                sem::bsr_r64_memnd(b, reg0f_as_gpr(), rm0f())
            } else {
                sem::bsr_r32_memnd(b, reg0f_as_gpr(), rm0f())
            }
        }
        Insn::BsrRMem8 => {
            if rex_w {
                sem::bsr_r64_mem8(b, reg0f_as_gpr(), rm0f(), disp8())
            } else {
                sem::bsr_r32_mem8(b, reg0f_as_gpr(), rm0f(), disp8())
            }
        }
        Insn::BsrRMem32 => {
            if rex_w {
                sem::bsr_r64_mem32(b, reg0f_as_gpr(), rm0f(), disp32())
            } else {
                sem::bsr_r32_mem32(b, reg0f_as_gpr(), rm0f(), disp32())
            }
        }
        Insn::BsrRRip => {
            if rex_w {
                sem::bsr_r64_rip(b, reg0f_as_gpr(), eip as u64 + nbytes, disp32())
            } else if is64 {
                sem::bsr_r32_rip(b, reg0f_as_gpr(), eip as u64 + nbytes, disp32())
            } else {
                sem::bsr_r32_memnd(b, reg0f_as_gpr(), rm0f())
            }
        }
        Insn::Bswap => {
            // BSWAP r32/r64 (0F C8+rd)。rd は opcode 下位3 + REX.B。REX.W で64bit.
            let rd = Gpr(((word as u8) & 7) | ((rex & 1) << 3));
            if rex_w {
                sem::bswap_r64(b, rd)
            } else {
                sem::bswap_r32(b, rd)
            }
        }
        Insn::ImulRImmRip => {
            // 69 /r id + disp32 + imm32 (80b)。disp は (word>>32) 下位32 LE、imm は下位32 LE。
            // nslookup 0x42bb05 の imul eax, [rip+disp32], 0x3e8。
            let disp = ((word >> 32) as u32).swap_bytes() as i32;
            let imm = ((word & 0xffff_ffff) as u32).swap_bytes();
            if rex_w {
                sem::imul_r64_imm_rip(b, reg(), eip as u64 + nbytes, disp, imm)
            } else if is64 {
                sem::imul_r32_imm_rip(b, reg(), eip as u64 + nbytes, disp, imm)
            } else {
                sem::imul_r32_imm_abs(b, reg(), disp as u32, imm)
            }
        }
        Insn::ImulRImm8Rip => {
            // 6B /r ib + disp32 + imm8 (56b)。disp は (word>>8) 下位32 LE、imm は最下位8.
            let disp_le = ((word >> 8) as u32).swap_bytes();
            let disp = disp_le as i32;
            let imm = (word & 0xff) as u8 as i8;
            if rex_w {
                sem::imul_r64_imm8_rip(b, reg(), eip as u64 + nbytes, disp, imm)
            } else if is64 {
                sem::imul_r32_imm8_rip(b, reg(), eip as u64 + nbytes, disp, imm)
            } else {
                sem::imul_r32_imm8_abs(b, reg(), disp_le, imm)
            }
        }
        Insn::CmpRmImm8Rip => {
            // 83 3D + disp32 + imm8: word = [83][3D][disp0..3][imm] (56ビット)。
            // disp32 は (word>>8) の下位32を LE 復元する. imm は最下位。
            let disp_le = ((word >> 8) as u32).swap_bytes();
            let disp = disp_le as i32;
            let imm = (word & 0xff) as u8 as i8;
            if has66 {
                // 66 83: 16ビット CMP (64ビット RIP相対のみ).
                sem::cmp_rm16_imm8_rip(b, eip as u64 + nbytes, disp, imm)
            } else if is64 {
                sem::cmp_rm32_imm8_rip(b, eip as u64 + nbytes, disp, imm)
            } else {
                sem::cmp_rm32_imm8_abs(b, disp_le, imm)
            }
        }
        _ => return None,
    };
    Some(r)
}
