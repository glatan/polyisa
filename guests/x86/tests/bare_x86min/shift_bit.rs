// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 最小命令単位テスト（シフト・ローテート・ビット操作・BSWAP 命令）である。

use crate::harness::{eax, env};
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_mem::VirtAddr;
use polyisa_sem::Backend as _;

// Covers: REQ-X86-0139 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0140 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0148 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0149 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0150 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn flags_shift() {
    let mut env = env();
    // 0x40000000 << 1：CF=0、OF=1、SF=PF=1。
    env.backend.set(sem::eflags_ref(), 0);
    env.backend.set(Gpr(0).state(), 0x4000_0000);
    env.step(|b| sem::shl_eax(b, 1)).unwrap();
    assert_eq!(eax(&mut env), 0x8000_0000);
    assert_eq!(env.backend.get(sem::eflags_ref()), 0x884);
    // 0x80000001 >> 1：CF=1、OF=1（旧最上位）、SF=0、PF=1。
    env.backend.set(sem::eflags_ref(), 0);
    env.backend.set(Gpr(0).state(), 0x8000_0001);
    env.step(|b| sem::shr_rm32_imm8(b, Gpr(0), 1)).unwrap();
    assert_eq!(eax(&mut env), 0x4000_0000);
    assert_eq!(env.backend.get(sem::eflags_ref()), 0x805);
    // カウント 0 は結果も旗も変えない。
    env.backend.set(Gpr(0).state(), 5);
    env.backend.set(sem::eflags_ref(), 0x1234);
    env.step(|b| sem::shl_eax(b, 32)).unwrap();
    assert_eq!(eax(&mut env), 5);
    assert_eq!(env.backend.get(sem::eflags_ref()), 0x1234);
}

#[test]
fn shifts_mask_count() {
    let mut env = env();
    // 1 << 31 = 0x80000000。
    env.backend.set(Gpr(0).state(), 1);
    env.step(|b| sem::shl_eax(b, 31)).unwrap();
    assert_eq!(eax(&mut env), 0x8000_0000);
    // 0x80000000 >> 1 = 0x40000000（論理）。
    env.step(|b| sem::shr_rm32_imm8(b, Gpr(0), 1)).unwrap();
    assert_eq!(eax(&mut env), 0x4000_0000);
    // カウントは下位5ビット：33 は 1 と同じ。
    env.backend.set(Gpr(0).state(), 1);
    env.step(|b| sem::shl_eax(b, 33)).unwrap();
    assert_eq!(eax(&mut env), 2);
}

#[test]
fn shr_rm32_imm8_generic() {
    // SHR EDX,8: 0xFF00 >> 8 = 0x00FF.
    let mut env = env();
    env.backend.set(Gpr(2).state(), 0xFF00);
    env.step(|b| sem::shr_rm32_imm8(b, Gpr(2), 8)).unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0xFF);
}

#[test]
fn bt_r32_imm_sets_cf() {
    // BT EBX,0x1E: EBX=0x40000000 (bit30) -> CF=1。
    let mut env = env();
    env.backend.set(Gpr(3).state(), 0x4000_0000);
    env.step(|b| sem::bt_r32_imm(b, Gpr(3), 0x1E)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0x1);
    // BT EBX,0x1D: bit29=0 -> CF=0。
    env.step(|b| sem::bt_r32_imm(b, Gpr(3), 0x1D)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0x0);
}

#[test]
fn bts_r64_rm_sets_cf_and_bit() {
    // BTS RDX,RSI: RDX=0、RSI=5 -> CF=0、RDX=0x20。
    let mut env = env();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(2), 0);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(6), 5);
        Ok(())
    })
    .unwrap();
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::bts_r64_rm(b, Gpr(2), Gpr(6))).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0x0);
    env.step(|b| {
        let v = polyisa_guest_x86::sem::read64(b, Gpr(2));
        assert_eq!(v, 0x20);
        Ok(())
    })
    .unwrap();
    // bit5=1 -> CF=1。
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::bts_r64_rm(b, Gpr(2), Gpr(6))).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0x1);
}

#[test]
fn bt_m32_imm_sets_cf() {
    // BT [0x100],0x0C: [0x100]=0x1000 (bit12) -> CF=1。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100), &0x1000u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(7).state(), 0x100);
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::bt_m32_imm(b, Gpr(7), 0x0C)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0x1);
    // bit11=0 -> CF=0。
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::bt_m32_imm(b, Gpr(7), 0x0B)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0x0);
}

#[test]
fn bt_m32_imm_sibd_sets_cf() {
    // BT [RSP+0x18],0x10: [0x218]=0x10000 (bit16) -> CF=1。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x218), &0x10000u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x200);
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::bt_m32_imm_mem8(b, Gpr(4), 0x18, 0x10))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0x1);
}

// Covers: REQ-X86-0146 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn shld_r64_cl_shifts() {
    // SHLD RAX,R9,CL: RAX=0x1、R9=0x8000000000000000、CL=1 -> RAX=0x3.
    let mut env = env();
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(sem::hi_ref(Gpr(0)), 0);
    env.step(|b| {
        sem::write64(b, Gpr(9), 0x8000_0000_0000_0000);
        Ok(())
    })
    .unwrap();
    env.backend.set(Gpr(1).state(), 1);
    env.step(|b| sem::shld_r64_cl(b, Gpr(0), Gpr(9))).unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
}

// Covers: REQ-X86-0147 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn shrd_r64_cl_shifts() {
    // SHRD RAX,R8,CL: RAX=2、R8=1、CL=1 -> RAX=0x8000000000000001.
    // seq 10 の停止点 0x4c4425 (4C 0F AD C0) に対応。
    let mut env = env();
    env.backend.set(Gpr(0).state(), 2);
    env.backend.set(sem::hi_ref(Gpr(0)), 0);
    env.step(|b| {
        sem::write64(b, Gpr(8), 1);
        Ok(())
    })
    .unwrap();
    env.backend.set(Gpr(1).state(), 1);
    env.step(|b| sem::shrd_r64_cl(b, Gpr(0), Gpr(8))).unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 1);
    env.step(|b| {
        let v = sem::read64(b, Gpr(0));
        assert_eq!(v, 0x8000_0000_0000_0001);
        Ok(())
    })
    .unwrap();
}

#[test]
fn bt_r32_rm_sets_cf() {
    // BT EAX,ECX (0F A3 /r mod=11): EAX=0b101、ECX=2 -> CF=1 (bit2)。
    // ECX=1 -> CF=0 (bit1)。他旗は不変。
    // wc の停止点 0x5b380d に対応。
    let mut env = env();
    env.backend.set(Gpr(0).state(), 0b101);
    env.backend.set(Gpr(1).state(), 2);
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::bt_r32_rm(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    env.backend.set(Gpr(1).state(), 1);
    env.step(|b| sem::bt_r32_rm(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn sar_rm64_imm8_arith() {
    // SAR RCX,2 (64-bit): 0xF0 >>a 2 = 0x3C (sign 0).
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(1), 0xF0);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::sar_rm64_imm8(b, Gpr(1), 2)).unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0x3C);
    // SAR negative: 0xFFFF_FFFF_FFFF_FFF0 >>a 4 = 0xFFFF_FFFF_FFFF_FFFF? Actually -16 >>4 = -1.
    env.step(|b| {
        sem::write64(b, Gpr(1), 0xFFFF_FFFF_FFFF_FFF0);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::sar_rm64_imm8(b, Gpr(1), 4)).unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0xFFFF_FFFF);
}

// Covers: REQ-X86-0137 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0141 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn sar_rm_cl_basic_and_mask() {
    // SAR EDX,CL: EDX=0xF0, CL=2 -> 0x3C。
    let mut env = env();
    env.backend.set(Gpr(2).state(), 0xF0);
    env.backend.set(Gpr(1).state(), 2);
    env.step(|b| sem::sar_rm32_cl(b, Gpr(2))).unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x3C);
    // CL=33 -> 下位5ビットで1として扱う: 0xF0>>a1=0x78。
    env.backend.set(Gpr(2).state(), 0xF0);
    env.backend.set(Gpr(1).state(), 33);
    env.step(|b| sem::sar_rm32_cl(b, Gpr(2))).unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x78);
}

// Covers: REQ-X86-0137 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0141 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn sar_rm64_cl_basic_and_mask() {
    // SAR RDX,CL (64-bit): RDX=0xF0, CL=2 -> 0x3C。
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(2), 0xF0);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(1), 2);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::sar_rm64_cl(b, Gpr(2))).unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x3C);
    // CL=65 -> 下位6ビットで1として扱う。
    env.step(|b| {
        sem::write64(b, Gpr(2), 0xF0);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(1), 65);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::sar_rm64_cl(b, Gpr(2))).unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x78);
}

// Covers: REQ-X86-0143 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0153 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn ror_rm32_basic() {
    // ROR EAX,8: 0x12345678 -> 0x78123456.
    let mut env = env();
    env.backend.set(Gpr(0).state(), 0x1234_5678);
    env.step(|b| sem::ror_rm32_imm8(b, Gpr(0), 8)).unwrap();
    assert_eq!(eax(&mut env), 0x7812_3456);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 1, 0);
}

// Covers: REQ-X86-0142 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0152 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn rol_rm32_by1_basic() {
    // ROL EDX,1 (D1 C2): 0x80000001 -> 0x00000003、CF=1.
    // D1 /0 は rol_rm32_imm8(_,1) と等価のため sem 直結で被せる。
    let mut env = env();
    env.backend.set(Gpr(2).state(), 0x8000_0001);
    env.step(|b| sem::rol_rm32_imm8(b, Gpr(2), 1)).unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x0000_0003);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
}

#[test]
fn shl_rm32_basic() {
    // SHL EBX,0x20 (32 &31=0) -> 変化なし。
    let mut env = env();
    env.backend.set(Gpr(3).state(), 0x1234);
    env.step(|b| sem::shl_rm32_imm8(b, Gpr(3), 0x20)).unwrap();
    assert_eq!(env.backend.get(Gpr(3).state()), 0x1234);
}

#[test]
fn bsf_r64_basic() {
    // BSF RAX,RAX: RAX=0x10 -> 4.
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(0), 0x10);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::bsf_r64(b, Gpr(0), Gpr(0))).unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(0));
        assert_eq!(v, 4);
        Ok(())
    })
    .unwrap();
}

#[test]
fn shr_rm16_imm8_shifts_ax() {
    // SHR $6,%ax (66 C1 E8 06)。echo/id 0x4bff55 対応。
    // AX=0x0020、上位は 0x11110000 のまま。結果 0、CF=1、ZF=1。
    let mut env = env();
    env.backend.set(Gpr(0).state(), 0x1111_0020u32);
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::shr_rm16_imm8(b, Gpr(0), 6)).unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0x1111_0000u32);
    let flags = env.backend.get(sem::eflags_ref());
    assert_eq!(flags & 1, 1);
    assert_eq!(flags & 0x40, 0x40);
}

// Covers: REQ-X86-0139 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn shl_rm32_cl_basic() {
    // SHL EAX,CL: EAX=1, CL=3 -> 8.
    let mut env = env();
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(Gpr(1).state(), 3);
    env.step(|b| sem::shl_rm32_cl(b, Gpr(0))).unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 8);
}

#[test]
fn bsr_r32_basic() {
    // BSR EAX,EAX: EAX=0x10 -> 4.
    let mut env = env();
    env.backend.set(Gpr(0).state(), 0x10);
    env.step(|b| sem::bsr_r32(b, Gpr(0), Gpr(0))).unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 4);
}

#[test]
fn shr_rm8_imm8_shifts() {
    // SHR AL,5 (C0 E8 05): AL=0xFF -> AL=0x07、CF=1 (bit4)。
    // head の停止点 0x4c9097 に対応。
    let mut env = env();
    env.backend.set(Gpr(0).state(), 0xFF);
    env.step(|b| sem::shr_rm8_imm8(b, Gpr(0), false, 5))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFF, 0x07);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
}

#[test]
fn shr_rm8_1_shifts() {
    // SHR R13B,1 (41 D0 ED は REX.B 剥がし済み D0 ED): R13B=0x03 -> 0x01、CF=1。
    // sed の停止点 0x5bdd7d に対応。意味論は shr_rm8_imm8 の count=1 共用。
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(13), 0x03);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::shr_rm8_imm8(b, Gpr(13), false, 1))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(13).state()) & 0xFF, 0x01);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
}

#[test]
fn bts_r32_imm_sets_bit_and_cf() {
    // BTS EBX,0x1E: EBX=0x40000000 (bit30=1) -> CF=1, EBX|=1<<30 (変化なし).
    // EBX=0 -> CF=0, EBX=1<<30.
    let mut env = env();
    env.backend.set(Gpr(3).state(), 0x4000_0000);
    env.step(|b| sem::bts_r32_imm(b, Gpr(3), 0x1E)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
    assert_eq!(env.backend.get(Gpr(3).state()), 0x4000_0000);
    env.backend.set(Gpr(3).state(), 0);
    env.step(|b| sem::bts_r32_imm(b, Gpr(3), 0x1E)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0);
    assert_eq!(env.backend.get(Gpr(3).state()), 0x4000_0000);
}

#[test]
fn bts_r64_imm_sets_bit_and_cf() {
    // BTS RDX,0x34 (REX.W): RDX=0 -> CF=0, RDX=1<<52.
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(2), 0);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::bts_r64_imm(b, Gpr(2), 0x34)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0);
    env.step(|b| {
        let v = sem::read64(b, Gpr(2));
        assert_eq!(v, 1u64 << 52);
        Ok(())
    })
    .unwrap();
}

#[test]
fn bswap_r32_reverses_bytes() {
    // BSWAP ECX (0F C9): ECX=0x12345678 -> 0x78563412。旗は不変。
    let mut env = env();
    env.backend.set(Gpr(1).state(), 0x1234_5678);
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::bswap_r32(b, Gpr(1))).unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0x7856_3412);
    assert_eq!(env.backend.get(sem::eflags_ref()), 0x40);
}

#[test]
fn bswap_r64_reverses_bytes() {
    // BSWAP RCX (REX.W 0F C9): RCX=0x0102030405060708 -> 0x0807060504030201.
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(1), 0x0102_0304_0506_0708);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::bswap_r64(b, Gpr(1))).unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(1));
        assert_eq!(v, 0x0807_0605_0403_0201);
        Ok(())
    })
    .unwrap();
}

#[test]
fn bt_r64_rm_sets_cf_bit32() {
    // BT R14,RDX (49 0F A3 D6 相当): hexdump 0x5c8dd9 対応。
    // R14=0x800100003E00、RDX=0x20 (bit32) -> CF=1。RDX=0 -> CF=0。他旗は不変。
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(14), 0x8001_0000_3E00);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(2), 0x20);
        Ok(())
    })
    .unwrap();
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::bt_r64_rm(b, Gpr(14), Gpr(2))).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    env.step(|b| {
        sem::write64(b, Gpr(2), 0);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::bt_r64_rm(b, Gpr(14), Gpr(2))).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0);
}

// Covers: REQ-X86-0138 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32,64
// Covers: REQ-X86-0146 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32,64
#[test]
fn shld_count_mask_32_and_64() {
    let mut env = env();
    // 32 ビットでは CL=33 が 1 になる。dst=1、src=0x80000000 -> 3。
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(Gpr(3).state(), 0x8000_0000u32);
    env.backend.set(Gpr(1).state(), 33);
    env.step(|b| sem::shld_r32_cl(b, Gpr(0), Gpr(3))).unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
    // 64 ビットでは CL=65 が 1 になる。
    env.step(|b| {
        sem::write64(b, Gpr(0), 1);
        sem::write64(b, Gpr(3), 0x8000_0000_0000_0000);
        sem::write64(b, Gpr(1), 65);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::shld_r64_cl(b, Gpr(0), Gpr(3))).unwrap();
    env.step(|b| {
        assert_eq!(sem::read64(b, Gpr(0)), 3);
        Ok(())
    })
    .unwrap();
}
