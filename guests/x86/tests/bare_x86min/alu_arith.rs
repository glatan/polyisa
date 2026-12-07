// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 最小命令単位テスト（整数算術・乗除算・フラグ更新命令）である。

use crate::harness::{eax, env};
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::Backend as _;

#[test]
fn inc_dec_wraps() {
    let mut env = env();
    env.backend.set(Gpr::eax().state(), 0xffff_ffff);
    env.step(sem::inc_eax).unwrap();
    assert_eq!(eax(&mut env), 0);
    env.step(sem::dec_eax).unwrap();
    assert_eq!(eax(&mut env), 0xffff_ffff);
}

#[test]
fn add_mov_imm() {
    let mut env = env();
    env.step(|b| sem::mov_r32_imm(b, Gpr(0), 0x1234_5678))
        .unwrap();
    assert_eq!(eax(&mut env), 0x1234_5678);
    env.step(|b| sem::add_eax(b, 1)).unwrap();
    assert_eq!(eax(&mut env), 0x1234_5679);
    // 32ビットで包む。
    env.step(|b| sem::mov_r32_imm(b, Gpr(0), 0xffff_ffff))
        .unwrap();
    env.step(|b| sem::add_eax(b, 1)).unwrap();
    assert_eq!(eax(&mut env), 0);
}

#[test]
fn sub_wraps_and_sets_flags() {
    let mut env = env();
    // 5 - 5 = 0：ZF=1、CF=0。
    env.backend.set(Gpr(0).state(), 5);
    env.step(|b| sem::sub_eax(b, 5)).unwrap();
    assert_eq!(eax(&mut env), 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    // 5 - 6：0xffffffff、CF=1。
    env.backend.set(Gpr(0).state(), 5);
    env.step(|b| sem::sub_eax(b, 6)).unwrap();
    assert_eq!(eax(&mut env), 0xffff_ffff);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
}

#[test]
fn flags_add_overflow() {
    let mut env = env();
    // 0x7fffffff + 1 = 0x80000000：OF=SF=AF=PF=1、CF=ZF=0。
    env.backend.set(Gpr(0).state(), 0x7FFF_FFFF);
    env.step(|b| sem::add_eax(b, 1)).unwrap();
    assert_eq!(eax(&mut env), 0x8000_0000);
    assert_eq!(env.backend.get(sem::eflags_ref()), 0x894);
    // 0xffffffff + 1 = 0：CF=ZF=AF=PF=1、SF=OF=0。
    env.backend.set(Gpr(0).state(), 0xFFFF_FFFF);
    env.step(|b| sem::add_eax(b, 1)).unwrap();
    assert_eq!(eax(&mut env), 0);
    assert_eq!(env.backend.get(sem::eflags_ref()), 0x55);
    // 0 - 1 = 0xffffffff：CF=PF=AF=SF=1、ZF=OF=0。
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::sub_eax(b, 1)).unwrap();
    assert_eq!(eax(&mut env), 0xFFFF_FFFF);
    assert_eq!(env.backend.get(sem::eflags_ref()), 0x95);
}

#[test]
fn flags_inc_dec_preserve_cf() {
    let mut env = env();
    // SUB で CF=1 にしてから INC。EAX=0xffffffff→0。
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::sub_eax(b, 1)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
    env.step(|b| sem::inc_r32(b, Gpr(0))).unwrap();
    assert_eq!(eax(&mut env), 0);
    // ZF=PF=AF=1、CF=1（保存）、SF=OF=0。
    assert_eq!(env.backend.get(sem::eflags_ref()), 0x55);
    // DEC で CF 保存：EAX=1→0、CF=1 のまま ZF=1。
    env.backend.set(Gpr(0).state(), 1);
    env.step(|b| sem::dec_r32(b, Gpr(0))).unwrap();
    assert_eq!(eax(&mut env), 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn inc_dec_all_regs() {
    let mut env = env();
    // ECX/EDX/EBX/ESP/EBP/ESI/EDI を回す。DEC 0 は 0xffffffff に包む。
    for (r, start) in [
        (1u8, 10u32),
        (2, 20),
        (3, 30),
        (4, 0x100),
        (5, 50),
        (6, 60),
        (7, 70),
    ] {
        env.backend.set(Gpr(r).state(), start);
        env.step(|b| sem::inc_r32(b, Gpr(r))).unwrap();
        assert_eq!(env.backend.get(Gpr(r).state()), start.wrapping_add(1));
        env.step(|b| sem::dec_r32(b, Gpr(r))).unwrap();
        env.step(|b| sem::dec_r32(b, Gpr(r))).unwrap();
        assert_eq!(env.backend.get(Gpr(r).state()), start.wrapping_sub(1));
    }
    env.backend.set(Gpr(2).state(), 0);
    env.step(|b| sem::dec_r32(b, Gpr(2))).unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0xffff_ffff);
}

#[test]
fn mul_widens_to_edx_eax() {
    // 0xffffffff * 2 = 0x1_fffffffe。EAX=下位、EDX=上位。
    let mut env = env();
    env.backend.set(Gpr(0).state(), 0xffff_ffff);
    env.backend.set(Gpr(1).state(), 2);
    env.step(|b| sem::mul_rm32(b, Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 0xffff_fffe);
    assert_eq!(env.backend.get(Gpr(2).state()), 1);
}

#[test]
fn imul_rm64_signed_widens() {
    // IMUL RDX:RAX = RAX * RDI (REX.W F7 /5)。ls -l 0x4a479e 対応。
    // RAX=7、RDI=6 -> RAX=42、RDX=0。符号付きでも正は同じ。
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(0), 7);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(7), 6);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::imul_rm64(b, Gpr(7))).unwrap();
    env.step(|b| {
        let lo = sem::read64(b, Gpr(0));
        assert_eq!(lo, 42);
        let hi = sem::read64(b, Gpr(2));
        assert_eq!(hi, 0);
        Ok(())
    })
    .unwrap();
}

#[test]
fn div_quotient_remainder() {
    let mut env = env();
    // DIV: EDX:EAX=17 / ECX=5 → EAX=3、EDX=2。
    env.backend.set(Gpr(2).state(), 0);
    env.backend.set(Gpr(0).state(), 17);
    env.backend.set(Gpr(1).state(), 5);
    env.step(|b| sem::div_rm32(b, 0x1000, Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 3);
    assert_eq!(env.backend.get(Gpr(2).state()), 2);
}

#[test]
fn div_rm32_mem8_quotient_remainder() {
    // DIV: EDX:EAX=17 / [RDI+4]=5 → EAX=3、EDX=2。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x104), &5u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(7).state(), 0x100);
    env.backend.set(Gpr(2).state(), 0);
    env.backend.set(Gpr(0).state(), 17);
    env.step(|b| sem::div_rm32_mem8(b, 0x1000, Gpr(7), 0x04))
        .unwrap();
    assert_eq!(eax(&mut env), 3);
    assert_eq!(env.backend.get(Gpr(2).state()), 2);
}

#[test]
fn div_rm32_sibd_quotient_remainder() {
    // DIV SIB: EDX:EAX=17 / [RSP+ECX*1+0x0C]=5 → EAX=3、EDX=2。ECX=0.
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x10C), &5u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x100);
    env.backend.set(Gpr(1).state(), 0);
    env.backend.set(Gpr(2).state(), 0);
    env.backend.set(Gpr(0).state(), 17);
    env.step(|b| sem::div_rm32_sibd(b, 0x1000, Gpr(4), Gpr(1), 0, 0x0C))
        .unwrap();
    assert_eq!(eax(&mut env), 3);
    assert_eq!(env.backend.get(Gpr(2).state()), 2);
}

#[test]
fn div_by_zero_traps() {
    use polyisa_engine::interp::InterpExit;
    use polyisa_sem::ExceptionKind;
    let mut env = env();
    env.backend.set(Gpr(2).state(), 0);
    env.backend.set(Gpr(0).state(), 17);
    env.backend.set(Gpr(1).state(), 0);
    let r = env.step(|b| sem::div_rm32(b, 0x1000, Gpr(1)));
    assert!(matches!(
        r,
        Err(InterpExit::Exception(e)) if e.kind == ExceptionKind::DivZero && e.addr == Some(0x1000)
    ));
}

#[test]
fn idiv_signed() {
    // IDIV: EDX:EAX=-7 / ECX=2 -> EAX=-3, EDX=-1.
    let mut env = env();
    env.backend.set(Gpr(2).state(), 0xffff_ffff);
    env.backend.set(Gpr(0).state(), 0xffff_fff9);
    env.backend.set(Gpr(1).state(), 2);
    env.step(|b| sem::idiv_rm32(b, 0x1000, Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 0xffff_fffd);
    assert_eq!(env.backend.get(Gpr(2).state()), 0xffff_ffff);
}

#[test]
fn idiv_overflow_traps() {
    use polyisa_engine::interp::InterpExit;
    use polyisa_sem::ExceptionKind;
    // INT_MIN / -1 は商が収まらないため DivZero。
    let mut env = env();
    env.backend.set(Gpr(2).state(), 0xffff_ffff);
    env.backend.set(Gpr(0).state(), 0x8000_0000);
    env.backend.set(Gpr(1).state(), 0xffff_ffff);
    let r = env.step(|b| sem::idiv_rm32(b, 0x1000, Gpr(1)));
    assert!(matches!(
        r,
        Err(InterpExit::Exception(e)) if e.kind == ExceptionKind::DivZero && e.addr == Some(0x1000)
    ));
}

#[test]
fn r64_add_flags() {
    // 0xffffffffffffffff + 1 = 0：CF=ZF=AF=PF=1、SF=OF=0。
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(0), 0xFFFF_FFFF_FFFF_FFFF);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(1), 1);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::add_rm64(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0);
    assert_eq!(env.backend.get(sem::hi_ref(Gpr(0))), 0);
    assert_eq!(env.backend.get(sem::eflags_ref()), 0x55);
    // 0x7fffffffffffffff + 1：SF=OF=1。
    env.step(|b| {
        sem::write64(b, Gpr(0), 0x7FFF_FFFF_FFFF_FFFF);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::add_rm64(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(env.backend.get(sem::hi_ref(Gpr(0))), 0x8000_0000);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x880, 0x880);
}

#[test]
fn arith_imm8_matrix() {
    // 算術 imm8 群：各演算の意味と旗を確認する。
    let mut env = env();
    // ADD 0x10 + 0x20 = 0x30：CF=OF=SF=ZF=0、PF=1（低8ビット 0x30 は偶パリティ）。
    env.backend.set(Gpr(0).state(), 0x10);
    env.step(|b| sem::add_rm32_imm8(b, Gpr(0), 0x20)).unwrap();
    assert_eq!(eax(&mut env), 0x30);
    assert_eq!(env.backend.get(sem::eflags_ref()), 0x4);
    // SUB 3 - 5 = -2：SF=1、CF=1。
    env.backend.set(Gpr(0).state(), 3);
    env.step(|b| sem::sub_rm32_imm8(b, Gpr(0), 5)).unwrap();
    assert_eq!(eax(&mut env), 0xFFFF_FFFE);
    let f = env.backend.get(sem::eflags_ref());
    assert_eq!(f & 0x81, 0x81);
    // CMP 5,5：ZF=1、CF=0。EAX 不変。
    env.backend.set(Gpr(0).state(), 5);
    env.step(|b| sem::cmp_rm32_imm8(b, Gpr(0), 5)).unwrap();
    assert_eq!(eax(&mut env), 5);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    // OR 0x0f | sext(0xf0) = 0xffffffff：SF=1、PF=1。
    env.backend.set(Gpr(0).state(), 0x0f);
    env.step(|b| sem::or_rm32_imm8(b, Gpr(0), 0xF0u8 as i8))
        .unwrap();
    assert_eq!(eax(&mut env), 0xFFFF_FFFF);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x84, 0x84);
    // XOR 0xffffffff ^ sext(0xff) = 0：ZF=1、CF=OF=0。
    env.backend.set(Gpr(0).state(), 0xFFFF_FFFF);
    env.step(|b| sem::xor_rm32_imm8(b, Gpr(0), 0xFFu8 as i8))
        .unwrap();
    assert_eq!(eax(&mut env), 0);
    let g = env.backend.get(sem::eflags_ref());
    assert_eq!(g & 0x40, 0x40);
    assert_eq!(g & 0x801, 0);
    // ADC：CF=1 の状態で 1 + sext(0xff) + CF = 1（繰り上がりあり）。
    env.backend.set(Gpr(0).state(), 1);
    env.step(|b| sem::sub_rm32_imm8(b, Gpr(1), 1)).unwrap();
    env.backend.set(Gpr(1).state(), 2);
    env.step(|b| sem::cmp_rm32_imm8(b, Gpr(1), 3)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
    env.backend.set(Gpr(0).state(), 1);
    env.step(|b| sem::adc_rm32_imm8(b, Gpr(0), 0xFFu8 as i8))
        .unwrap();
    assert_eq!(eax(&mut env), 1);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
    // SBB：CF=1 の状態で 5 - 1 - CF = 3。
    env.backend.set(Gpr(0).state(), 5);
    env.step(|b| sem::sbb_rm32_imm8(b, Gpr(0), 1)).unwrap();
    assert_eq!(eax(&mut env), 3);
}

#[test]
fn arith_imm8_64bit() {
    // 64ビット版：ADD/SUB の 64bit 演算と旗。
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(0), 0xFFFF_FFFF_FFFF_FFFF);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::add_rm64_imm8(b, Gpr(0), 1)).unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0);
    assert_eq!(env.backend.get(sem::hi_ref(Gpr(0))), 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
    // CMP r64,imm8：-1 vs 0 → SF=1。
    env.step(|b| {
        sem::write64(b, Gpr(0), 0xFFFF_FFFF_FFFF_FFFF);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::cmp_rm64_imm8(b, Gpr(0), 0)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x80, 0x80);
}

#[test]
fn sub_imm32_sets_flags() {
    // SUB ESP,imm32：0x2000 - 0x20 = 0x1fe0、CF=0。
    let mut env = env();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.step(|b| sem::sub_rm32_imm(b, Gpr(4), 0x20)).unwrap();
    assert_eq!(env.backend.get(Gpr(4).state()), 0x1FE0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0);
    // 借り：0 - 1 = 0xffffffff、CF=1。
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::sub_rm32_imm(b, Gpr(0), 1)).unwrap();
    assert_eq!(eax(&mut env), 0xFFFF_FFFF);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
}

#[test]
fn add_rip_roundtrip() {
    // ADD RAX,[RIP]: [0x1500]=5, RAX=10 -> 15。
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(0).state(), 10);
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[5u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    // next_rip=0x1007, disp=0x1500-0x1007=0x4F9 で 0x1500 を指す。
    env.step(|b| sem::add_r64_rip(b, Gpr(0), 0x1007, 0x4F9))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 15);
}

#[test]
fn arith_imm32_matrix() {
    // ADD r/m32,imm32: 0x10 + 0x20 = 0x30.
    let mut env = env();
    env.backend.set(Gpr(0).state(), 0x10);
    env.step(|b| sem::add_rm32_imm(b, Gpr(0), 0x20)).unwrap();
    assert_eq!(eax(&mut env), 0x30);
    // OR/AND/XOR.
    env.backend.set(Gpr(0).state(), 0x0F);
    env.step(|b| sem::or_rm32_imm(b, Gpr(0), 0xF0)).unwrap();
    assert_eq!(eax(&mut env), 0xFF);
    env.backend.set(Gpr(0).state(), 0xFF);
    env.step(|b| sem::and_rm32_imm(b, Gpr(0), 0x0F)).unwrap();
    assert_eq!(eax(&mut env), 0x0F);
    env.backend.set(Gpr(0).state(), 0xFF);
    env.step(|b| sem::xor_rm32_imm(b, Gpr(0), 0xFF)).unwrap();
    assert_eq!(eax(&mut env), 0);
    // ADD r/m64,imm32 (REX.W): 0xFFFF_FFFF_FFFF_FFFF + 1 = 0, CF=1.
    env.step(|b| {
        sem::write64(b, Gpr(0), 0xFFFF_FFFF_FFFF_FFFF);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::add_rm64_imm(b, Gpr(0), 1)).unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
}

#[test]
fn sub_m8_r8_sets_flags() {
    // SUB CL,DL: ECX=0x05、EDX=0x03 -> CL=0x02、ZF=0、CF=0。
    let mut env = env();
    env.backend.set(Gpr(1).state(), 0x05);
    env.backend.set(Gpr(2).state(), 0x03);
    env.step(|b| sem::sub_m8_r8(b, Gpr(1), false, Gpr(2), false))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()) & 0xFF, 0x02);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0);
    // 同値引き：ZF=1、CF=0。
    env.step(|b| sem::sub_m8_r8(b, Gpr(1), false, Gpr(1), false))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()) & 0xFF, 0x00);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn add_m16_imm_sib_adds() {
    // ADD [RCX+RDX*2],1: RCX=0x100、RDX=0、[0x100]=0x10 -> 0x11。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100), &0x10u16.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(1).state(), 0x100);
    env.backend.set(Gpr(2).state(), 0);
    env.step(|b| sem::add_m16_imm_sib(b, Gpr(1), Gpr(2), 1, 1))
        .unwrap();
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x100),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(back), 0x11);
}

#[test]
fn add_m32_r32_sibd_adds() {
    // ADD [RSP+0x18],EBP: [0x18]=10、EBP=5 -> [0x18]=15。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x18), &0x0Au32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0);
    env.backend.set(Gpr(5).state(), 5);
    env.step(|b| sem::add_m32_r32_sibd(b, Gpr(4), Gpr(4), 0, 0x18, Gpr(5)))
        .unwrap();
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x18),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 15);
}

#[test]
fn sub_m64_r64_mem8_subs() {
    // SUB [RBP-0x60],R13: [0x1A0]=10、R13=3 -> [0x1A0]=7。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1A0), &0x0Au64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(5).state(), 0x200);
    env.backend.set(sem::hi_ref(Gpr(5)), 0);
    env.backend.set(Gpr(13).state(), 3);
    env.step(|b| sem::sub_m64_r64_mem8(b, Gpr(5), -0x60, Gpr(13)))
        .unwrap();
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x1A0),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 7);
}

#[test]
fn sub_r32_sibd_subs() {
    // SUB EAX,[ESP+8]: EAX=10、[8]=3 -> EAX=7。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(8), &0x03u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(0).state(), 10);
    env.step(|b| sem::sub_r32_sibd(b, Gpr(0), Gpr(4), 8))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 7);
}

#[test]
fn sub_r32_sibd_indexed_subs() {
    // SUB ECX,[RAX+RSI*4+0x50] (2B 4C B0 50 相当): head の停止点 2B 44 B0 50 に対応。
    // RAX=0x2000、RSI=0x10、[0x2090]=3、ECX=10 -> ECX=7.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x2090), &0x03u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(1).state(), 10);
    env.step(|b| sem::sub_r32_sibd_indexed(b, Gpr(1), Gpr(0), Gpr(6), 2, 0x50))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 7);
}

#[test]
fn add_r32_sibd_indexed_adds() {
    // ADD ECX,[RAX+RSI*4+0x50] (03 4C B0 50 相当): sha1sum 0x5cab68 対応。
    // RAX=0x2000、RSI=0x10、[0x2090]=3、ECX=10 -> ECX=13.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x2090), &0x03u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(1).state(), 10);
    env.step(|b| sem::add_r32_sibd_indexed(b, Gpr(1), Gpr(0), Gpr(6), 2, 0x50))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 13);
}

#[test]
fn xadd_r32_memnd_exchanges() {
    // XADD EAX,[EBX]: EAX=5、[0]=3 -> EAX=3、[0]=8。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0), &0x03u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(0).state(), 5);
    env.step(|b| sem::xadd_r32_memnd(b, Gpr(0), Gpr(3)))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 8);
}

#[test]
fn xadd_r32_rip_exchanges() {
    // XADD EAX,[RIP+disp]: EAX=5、[0x1500]=3 -> EAX=3、[0x1500]=8。
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &0x03u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(0).state(), 5);
    env.step(|b| sem::xadd_r32_rip(b, Gpr(0), 0x1007, 0x4F9))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x1500),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 8);
}

#[test]
fn div_rm64_rdi() {
    // DIV RDI (64-bit): RDX:RAX=17 / RDI=5 -> RAX=3, RDX=2.
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(0), 17);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(2), 0);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(7), 5);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::div_rm64(b, 0x1000, Gpr(7))).unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
}

#[test]
fn adc_sbb_rm32_carry() {
    // ADC: CF=1, 1+2+1=4.
    let mut env = env();
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(Gpr(1).state(), 2);
    env.backend.set(sem::eflags_ref(), 0x1);
    env.step(|b| sem::adc_rm32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 4);
    // SBB: CF=1, 5-2-1=2.
    env.backend.set(Gpr(0).state(), 5);
    env.backend.set(sem::eflags_ref(), 0x1);
    env.step(|b| sem::sbb_rm32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 2);
}

#[test]
fn imul_r_imm_basic() {
    // IMUL R8,RDI,0x88: RDI=2 -> R8=0x110.
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(6), 2);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::imul_r64_imm(b, Gpr(8), Gpr(6), 0x88))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(8).state()), 0x110);
}

#[test]
fn sub_imm8_rip_subs() {
    // SUBL $1,[RIP]: [0x1500]=10 - 1 = 9. head の停止点 0x417b1b に対応。
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &10u32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::sub_rm32_imm8_rip(b, 0x1007, 0x4F9, 1))
        .unwrap();
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x1500),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 9);
}

#[test]
fn imul_r64_imm8_rip_basic() {
    // IMUL RDX,[RIP+disp],0x38: [0x1500]=2 -> RDX=112.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[2u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::imul_r64_imm8_rip(b, Gpr(2), 0x1008, 0x4F8, 0x38))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 112);
}

#[test]
fn imul_r32_imm8_rip_basic() {
    // IMUL EDX,[RIP+disp],0x38 (32bit): [0x1500]=2 -> EDX=112.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[2u8, 0, 0, 0])
        .unwrap();
    env.backend.set(Gpr(2).state(), 0);
    env.step(|b| sem::imul_r32_imm8_rip(b, Gpr(2), 0x1007, 0x4F9, 0x38))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 112);
}

#[test]
fn add_r_memnd_basic() {
    // ADD EDX,[RBX] (mod=00): [0x1500]=0x40, EDX=0x10 -> 0x50.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x1500);
    env.backend.set(Gpr(2).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[0x40u8, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::add_r32_memnd(b, Gpr(2), Gpr(3))).unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x50);
}

#[test]
fn add_r64_memnd_basic() {
    // ADD RDX,[RBX] (REX.W, mod=00): [0x1500]=0x40, RDX=0x10 -> 0x50.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x1500);
    env.step(|b| {
        sem::write64(b, Gpr(2), 0x10);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[0x40u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::add_r64_memnd(b, Gpr(2), Gpr(3))).unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x50);
}

#[test]
fn add_r32_fs_abs_roundtrip() {
    // ADD EDX,FS:[0x10]: FS=0x1000, [0x1010]=0x40, EDX=0x10 -> 0x50.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1010), &[0x40u8, 0, 0, 0])
        .unwrap();
    env.backend.set(Gpr(2).state(), 0x10);
    env.step(|b| sem::add_r32_fs_abs(b, Gpr(2), 0x1000, 0x10))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x50);
}

#[test]
fn add_r64_fs_abs_roundtrip() {
    // ADD RDX,FS:[0x10] (REX.W): [0x1010]=0x40, RDX=0x10 -> 0x50.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1010), &[0x40u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(2), 0x10);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::add_r64_fs_abs(b, Gpr(2), 0x1000, 0x10))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x50);
}

#[test]
fn add_r64_abs_roundtrip() {
    // ADD RDX,[0x1500] (REX.W abs): [0x1500]=0x40, RDX=0x10 -> 0x50.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[0x40u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(2), 0x10);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::add_r64_abs(b, Gpr(2), 0x1500)).unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x50);
}

#[test]
fn add_r32_sibabs_indexed() {
    // ADD EDX,[RSI*2+0x20] (索引あり): RSI=0x10 -> [0x40]=0x40, EDX=0x10 -> 0x50.
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(Gpr(2).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x40), &[0x40u8, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::add_r32_sibabs(b, Gpr(2), Gpr(6), 1, 0x20))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x50);
}

#[test]
fn add_r64_sibabs_indexed() {
    // ADD RDX,[RSI*2+0x20] (REX.W, 索引あり).
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x10);
    env.step(|b| {
        sem::write64(b, Gpr(2), 0x10);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x40), &[0x40u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::add_r64_sibabs(b, Gpr(2), Gpr(6), 1, 0x20))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x50);
}

#[test]
fn neg_rm64_negates() {
    // NEG RAX (REX.W): RAX=160 -> -160.
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(0), 160);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::neg_rm64(b, Gpr(0))).unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(0));
        assert_eq!(v, 0xFFFF_FFFF_FFFF_FF60);
        Ok(())
    })
    .unwrap();
}

#[test]
fn add_rm32_imm8_mem8_basic() {
    // ADD [RDI+0x0c],1 (83 /0 mod=01): [0x150C]=0x10 -> 0x11.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(7).state(), 0x1500);
    env.backend
        .mem
        .write(VirtAddr(0x150C), &[0x10u8, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::add_rm32_imm8_mem8(b, Gpr(7), 0x0C, 1))
        .unwrap();
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x150C),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0x11);
}

#[test]
fn add_r64_mem8_basic() {
    // ADD RAX,[RBP-0x50] (REX.W mod=01): RAX=0x10, [0x14B0]=0x20 -> 0x30.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x1500);
    env.step(|b| {
        sem::write64(b, Gpr(0), 0x10);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x14B0), &[0x20u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::add_r64_mem8(b, Gpr(0), Gpr(5), -0x50))
        .unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(0));
        assert_eq!(v, 0x30);
        Ok(())
    })
    .unwrap();
}

#[test]
fn sub_r64_mem8_basic() {
    // SUB R9,[RBP-0x38] (2B mod=01, REX.W): R9=0x30, [0x14C8]=0x10 -> 0x20.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x1500);
    env.step(|b| {
        sem::write64(b, Gpr(9), 0x30);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x14C8), &[0x10u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::sub_r64_mem8(b, Gpr(9), Gpr(5), -0x38))
        .unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(9));
        assert_eq!(v, 0x20);
        Ok(())
    })
    .unwrap();
}

#[test]
fn sub_rm32_imm8_mem8_basic() {
    // SUB [RDI+0x04],1 (83 /5 mod=01): [0x1504]=0x03 -> 0x02.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(7).state(), 0x1500);
    env.backend
        .mem
        .write(VirtAddr(0x1504), &[0x03u8, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::sub_rm32_imm8_mem8(b, Gpr(7), 0x04, 1))
        .unwrap();
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x1504),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0x02);
}

#[test]
fn sub_r64_fs_abs_basic() {
    // SUB RAX,FS:[0x28] (REX.W SIB-abs FS): RAX=0x30, [FS:0x28]=0x10 -> 0x20.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1028), &[0x10u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(0), 0x30);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::sub_r64_fs_abs(b, Gpr(0), 0x1000, 0x28))
        .unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(0));
        assert_eq!(v, 0x20);
        Ok(())
    })
    .unwrap();
}

#[test]
fn add_rm16_imm_adds() {
    // ADD SI,0x3FF (66 81 /0): ESI=0x12340000 -> ESI=0x123403FF、CF=0.
    // seq の停止点 0x4c4677 に対応。上位16ビットは保持。
    let mut env = env();
    env.backend.set(Gpr(6).state(), 0x1234_0000);
    env.step(|b| sem::add_rm16_imm(b, Gpr(6), 0x03FF)).unwrap();
    assert_eq!(env.backend.get(Gpr(6).state()), 0x1234_03FF);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0);
    // 桁上がり: SI=0xFFFF + 1 -> SI=0、CF=1、ZF=1.
    env.backend.set(Gpr(6).state(), 0x0000_FFFF);
    env.step(|b| sem::add_rm16_imm(b, Gpr(6), 1)).unwrap();
    assert_eq!(env.backend.get(Gpr(6).state()), 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn imul_r64_basic() {
    // IMUL RAX,RDX (REX.W): RAX=3, RDX=7 -> 21.
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(0), 3);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(2), 7);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::imul_r64(b, Gpr(0), Gpr(2))).unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(0));
        assert_eq!(v, 21);
        Ok(())
    })
    .unwrap();
}

#[test]
fn add_m64_r64_mem32_basic() {
    // ADD [RBP-0x188],RDX (REX.W mod=10): [0x1320]=0x10, RDX=0x20 -> 0x30.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x14A8);
    env.step(|b| {
        sem::write64(b, Gpr(2), 0x20);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1320), &[0x10u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::add_m64_r64_mem32(b, Gpr(5), -0x188, Gpr(2)))
        .unwrap();
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x1320),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 0x30);
}

#[test]
fn add_r64_sibd32_no_index_adds() {
    // ADD RDI,[RSP-32]。id 0x4d31d6 と同形。RSP=0x2020、[0x2000]=5、RDI=2 -> 7。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(4).state(), 0x2020);
    env.backend.set(Gpr(7).state(), 2);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &5u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(1).state(), 0);
    env.step(|b| sem::add_r64_sibd32(b, Gpr(7), Gpr(4), Gpr(1), 0, -32))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(7).state()), 7);
}

#[test]
fn add_m32_r32_sibabs_adds() {
    // ADD [0x2000+RBP*8],R10D。echo 0x4c08d1 と同形。
    // RBP=1、[0x2008]=3、R10D=4 -> 7。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(5).state(), 1);
    env.backend.set(Gpr(10).state(), 4);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &3u32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::add_m32_r32_sibabs(b, Gpr(5), 3, 0x2000, Gpr(10)))
        .unwrap();
    let mut got = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2008),
            &mut got,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(got), 7);
}

#[test]
fn inc_r32_mem32_keeps_cf() {
    // INC [RBP-8] (FF /0 mod=10)。CF=1 を残し、メモリを 1 増やす。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x2010);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &7u32.to_le_bytes())
        .unwrap();
    env.backend.set(sem::eflags_ref(), 1);
    env.step(|b| sem::inc_r32_mem32(b, Gpr(5), -8)).unwrap();
    let mut got = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2008),
            &mut got,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(got), 8);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 1, 1);
}

#[test]
fn imul_r64_imm8_basic() {
    // IMUL RSI,RSI,0x38 (REX.W 6B mod=11): RSI=2 -> 0x70.
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(6), 2);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::imul_r64_imm8(b, Gpr(6), Gpr(6), 0x38))
        .unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(6));
        assert_eq!(v, 0x70);
        Ok(())
    })
    .unwrap();
}

#[test]
fn inc_r64_wraps_and_preserves_cf() {
    // INC RAX (REX.W FF /0): RAX=0xFFFF_FFFF_FFFF_FFFF -> 0, CF=1 のまま。
    let mut env = env();
    env.backend.set(sem::eflags_ref(), 0x1);
    env.step(|b| {
        sem::write64(b, Gpr(0), 0xFFFF_FFFF_FFFF_FFFF);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::inc_r64(b, Gpr(0))).unwrap();
    env.step(|b| {
        assert_eq!(sem::read64(b, Gpr(0)), 0);
        Ok(())
    })
    .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0x1);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn add_rm64_imm8_sibd_no_index() {
    // ADDQ $8,0x08(%rsp) (48 83 44 24 08 08 は REX.W 剥がし済み 83 44 24 08 08)。
    // test 0x5b1d4e 対応。RSP=0x2000、[0x2008]=0 -> 8。no_index は mem8 経路。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0u64.to_le_bytes())
        .unwrap();
    env.step(|b| sem::add_rm64_imm8_mem8(b, Gpr(4), 0x08, 0x08))
        .unwrap();
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x2008),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 8);
    // 索引あり: ADDQ $1,[RBX+R12+0x08]、[0x2018]=0 -> 1.
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(12).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x2018), &0u64.to_le_bytes())
        .unwrap();
    env.step(|b| sem::add_rm64_imm8_sibd(b, Gpr(3), Gpr(12), 0, 0x08, 0x01))
        .unwrap();
    env.backend
        .mem
        .read(
            VirtAddr(0x2018),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 1);
}

#[test]
fn add_r32_sib_indexed() {
    // ADD ECX,[RDI+RBX*4] (03 /r SIB mod=00): [0x2040]=5、ECX=3 -> ECX=8.
    // md5sum 0x5ca46d 対応。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend.set(Gpr(3).state(), 0x10);
    env.backend.set(Gpr(1).state(), 3);
    env.backend
        .mem
        .write(VirtAddr(0x2040), &5u32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::add_r32_sib(b, Gpr(1), Gpr(7), Gpr(3), 2))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 8);
}

#[test]
fn inc_r32_sibd_indexed() {
    // INCL -4(%rdi,%rdx,4) (FF 44 97 FC): RDI=0x2000、RDX=0x10、[0x203C]=0xFE -> 0xFF.
    // CF は保存される。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend.set(Gpr(2).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x203C), &0xFEu32.to_le_bytes())
        .unwrap();
    env.backend.set(sem::eflags_ref(), 1);
    env.step(|b| sem::inc_r32_sibd(b, Gpr(7), Gpr(2), 2, -4))
        .unwrap();
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x203C),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0xFF);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
}

#[test]
fn inc_r32_mem8_no_index() {
    // INCL 0x10(%rsp) (FF 44 24 10): no_index 経路。RSP=0x2000、[0x2010]=0 -> 1.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0u32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::inc_r32_mem8(b, Gpr(4), 0x10)).unwrap();
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2010),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 1);
}

#[test]
fn inc_r32_rip_basic() {
    // INCL 0xb4bde(%rip) (FF 05 DE 4B 0B 00): sed 0x5bdcc0 対応。[0x2000]=0 -> 1.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0u32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::inc_r32_rip(b, 0x1FF7, 9)).unwrap();
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 1);
}

#[test]
fn dec_r32_rip_basic() {
    // DECL 0xca8a7(%rip) (FF 0D A7 A8 0C 00): du -s 0x5a7fe7 対応。[0x2000]=1 -> 0.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &1u32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::dec_r32_rip(b, 0x1FF7, 9)).unwrap();
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0);
}

#[test]
fn dec_r32_mem8_no_index() {
    // DECL 0x0C(%rsp) (FF 4C 24 0C): no_index 経路。RSP=0x2000、[0x200C]=1 -> 0.
    // CF は保存される。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x200C), &1u32.to_le_bytes())
        .unwrap();
    env.backend.set(sem::eflags_ref(), 1);
    env.step(|b| sem::dec_r32_mem8(b, Gpr(4), 0x0C)).unwrap();
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x200C),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn dec_r32_sibd_indexed() {
    // DECL -4(%rdi,%rdx,4) (FF 4C 97 FC 相当): RDI=0x2000、RDX=0x10、[0x203C]=1 -> 0.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend.set(Gpr(2).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x203C), &1u32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::dec_r32_sibd(b, Gpr(7), Gpr(2), 2, -4))
        .unwrap();
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x203C),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0);
}

#[test]
fn imul_r32_sibd_multiplies() {
    // IMUL EBP,[R12+0x14] (41 0F AF 6C 24 14 相当): hexdump 0x5c8ca2 対応。
    // R12=0x2000、[0x2014]=6、EBP=7 -> EBP=42.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(12).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2014), &0x06u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(5).state(), 7);
    env.step(|b| sem::imul_r32_sibd(b, Gpr(5), Gpr(12), 0x14))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(5).state()), 42);
}

#[test]
fn imul_r32_sibd_indexed_multiplies() {
    // IMUL EAX,[RAX+RSI*4+0x50]: RAX=0x2000、RSI=0x10、[0x2090]=3、EAX=10 -> EAX=30.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x2090), &0x03u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    // dst は別レジスタにするため ECX を使う: ECX=10 -> 30.
    env.backend.set(Gpr(1).state(), 10);
    env.step(|b| sem::imul_r32_sibd_indexed(b, Gpr(1), Gpr(0), Gpr(6), 2, 0x50))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 30);
}
