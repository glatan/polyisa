// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 最小命令単位テスト（比較・TEST・SETcc 命令）である。

use crate::harness::{eax, env};
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::Backend as _;

#[test]
fn cmp_sets_zf_cf() {
    let mut env = env();
    // EAX=5 と 5：ZF=1、CF=0。
    env.backend.set(Gpr(0).state(), 5);
    env.step(|b| sem::cmp_eax(b, 5)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0);
    // EAX=5 と 6：ZF=0、CF=1（符号なしで借り）。
    env.step(|b| sem::cmp_eax(b, 6)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
}

#[test]
fn test_eax_sets_zf() {
    let mut env = env();
    // EAX=0：ZF=1、CF=0。
    env.backend.set(Gpr(0).state(), 0);
    env.step(sem::test_eax).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    // EAX=1：ZF=0、CF=0、EAX 不変。
    env.backend.set(Gpr(0).state(), 1);
    env.step(sem::test_eax).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0);
    assert_eq!(eax(&mut env), 1);
}

#[test]
fn cmp_mem_imm8_roundtrip() {
    // CMP [base+disp8],imm8：メモリ値を読んで ZF/CF を更新する。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.mem.write(VirtAddr(0x110), &[5u8]).unwrap();
    env.step(|b| sem::cmp_rm32_imm8m8(b, Gpr(3), 0x10, 5))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    env.step(|b| sem::cmp_rm32_imm8m8(b, Gpr(3), 0x10, 6))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0x1);
}

#[test]
fn cmp_imm32_sets_flags() {
    // CMP RDX,0x80 (64ビット)：0x80-0x80=0 -> ZF=1。
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(2), 0x80);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::cmp_rm64_imm(b, Gpr(2), 0x80)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    // CMP EAX,1：0-1 -> CF=1。
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::cmp_rm32_imm(b, Gpr(0), 1)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0x1);
}

#[test]
fn test_rm32_generic() {
    // TEST EDX,EDX: EDX=0 -> ZF=1.
    let mut env = env();
    env.backend.set(Gpr(2).state(), 0);
    env.step(|b| sem::test_rm32(b, Gpr(2), Gpr(2))).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_memnd_imm8_sets_zf() {
    // CMP [base],imm8: [0x100]=5, imm=5 -> ZF=1.
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.mem.write(VirtAddr(0x100), &[5u8]).unwrap();
    env.step(|b| sem::cmp_rm32_imm8_memnd(b, Gpr(3), 5))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn test_imm32_sets_zf() {
    // TEST EAX,0xFF: EAX=0xF0 & 0xFF = 0xF0, ZF=0.
    let mut env = env();
    env.backend.set(Gpr(0).state(), 0xF0);
    env.step(|b| sem::test_rm32_imm(b, Gpr(0), 0xFF)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    // EAX=0, imm=0xFF -> 0, ZF=1.
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::test_rm32_imm(b, Gpr(0), 0xFF)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn test_rm8_imm_r9b() {
    // TEST R9B,0x10: R9B=0x10 -> ZF=0.
    use polyisa_guest_x86::sem::Gpr;
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(9), 0x10);
        Ok(())
    })
    .unwrap();
    // REX.B=1 (0x41) で R9B を指す. rex=0x41.
    env.step(|b| sem::test_rm8_imm(b, Gpr(9), 0x10, false))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    env.step(|b| {
        sem::write64(b, Gpr(9), 0x00);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::test_rm8_imm(b, Gpr(9), 0x10, false))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn test_al_imm_sets_zf() {
    // TEST AL,1: AL=1 -> ZF=0; AL=0 -> ZF=1.
    let mut env = env();
    env.backend.set(Gpr(0).state(), 1);
    env.step(|b| sem::test_al_imm(b, 1)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::test_al_imm(b, 1)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn test_m8_rip_sets_zf() {
    // TEST [RIP],imm8: [0x1500]=0x02 & 0x02 -> ZF=0.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.mem.write(VirtAddr(0x1500), &[0x02u8]).unwrap();
    env.step(|b| sem::test_m8_imm_rip(b, 0x1007, 0x4F9, 0x02))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
}

#[test]
fn test_m16_imm_memnd_sets_zf() {
    // TESTW [RBX],0x0202: [0]=0x0202 & 0x0202 = 0x0202 -> ZF=0。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0), &0x0202u16.to_le_bytes())
        .unwrap();
    env.step(|b| sem::test_m16_imm_memnd(b, Gpr(3), 0x0202))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0);
    // [0]=0x0100 & 0x0202 = 0 -> ZF=1。
    env.backend
        .mem
        .write(VirtAddr(0), &0x0100u16.to_le_bytes())
        .unwrap();
    env.step(|b| sem::test_m16_imm_memnd(b, Gpr(3), 0x0202))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_rm32_imm8_mem8_sets_flags() {
    // CMP [RSP+0x14],0: [0x14]=0 -> ZF=1。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x14), &0u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0);
    env.step(|b| sem::cmp_rm32_imm8_mem8(b, Gpr(4), 0x14, 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_rm8_imm_mem32_sets_flags() {
    // CMPB [RBP-0x4B0],0x20: [0x50]=0x20 -> ZF=1。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.mem.write(VirtAddr(0x50), &[0x20]).unwrap();
    env.backend.set(Gpr(5).state(), 0x500);
    env.step(|b| sem::cmp_rm8_imm_mem32(b, Gpr(5), -0x4B0, 0x20))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_rm32_imm8_mem32_sets_flags() {
    // CMP [RBP-0x428],0: [0xD8]=0 -> ZF=1。seq の停止点 0x47768a に対応。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0xD8), &0u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(5).state(), 0x500);
    env.step(|b| sem::cmp_rm32_imm8_mem32(b, Gpr(5), -0x428, 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn sete_m8_mem32_writes() {
    // SETE [RBP-0x4F5]: ZF=1 -> [0xB]=1。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x500);
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::sete_m8_mem32(b, Gpr(5), -0x4F5)).unwrap();
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x0B),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 1);
}

#[test]
fn setle_m8_mem32_writes() {
    // SETLE [RBP-0x28D]: ZF=1 -> 1。grep 0x43e091 対応。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x500);
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::setle_m8_mem32(b, Gpr(5), -0x28D))
        .unwrap();
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x273),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 1);
}

#[test]
fn sete_m8_mem8_writes() {
    // SETE [RBP-0x69]: ZF=1 -> 1。grep 0x442245 対応。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x500);
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::sete_m8_mem8(b, Gpr(5), -0x69)).unwrap();
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x497),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 1);
}

#[test]
fn setne_m8_mem32_writes() {
    // SETNE [RBP-0x240]: ZF=0 -> 1。grep 0x43ddc1 対応。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x2000);
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::setne_m8_mem32(b, Gpr(5), -0x240))
        .unwrap();
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x1DC0),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 1);
}

#[test]
fn setne_m8_sibd_writes() {
    // SETNE [RAX+RSI*8+0x06]: ZF=0 -> 1。ls -l 0x42a294 対応。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::setne_m8_sibd(b, Gpr(0), Gpr(6), 3, 0x06))
        .unwrap();
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x2086),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 1);
}

#[test]
fn cmp_rm32_imm_memnd_sets_flags() {
    // CMP [RBX],0x2100: [0]=0x2100 -> ZF=1。dst は書かない。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0), &0x2100u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(3).state(), 0);
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::cmp_rm32_imm_memnd(b, Gpr(3), 0x2100))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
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
    assert_eq!(u32::from_le_bytes(back), 0x2100);
}

#[test]
fn cmp_rm32_imm_mem32_sets_flags() {
    // CMP [RBP-0x100],0x66695A54: ls -l 0x429bda 対応。等しければ ZF=1.
    let mut env = env();
    env.map_rw(0, 2).unwrap();
    env.backend.set(Gpr(5).state(), 0x100);
    env.backend
        .mem
        .write(VirtAddr(0), &0x66695A54u32.to_le_bytes())
        .unwrap();
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::cmp_rm32_imm_mem32(b, Gpr(5), -0x100, 0x66695A54))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn test_r64_m64_mem8_sets_zf() {
    // TEST R15,[RAX+4]: R15=0xFF、[4]=0xFF -> ZF=0。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(4), &0xFFu64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.backend.set(sem::hi_ref(Gpr(0)), 0);
    env.backend.set(Gpr(15).state(), 0xFF);
    env.step(|b| sem::test_r64_m64_mem8(b, Gpr(15), Gpr(0), 4))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    // [4]=0 -> ZF=1。
    env.backend
        .mem
        .write(VirtAddr(4), &0u64.to_le_bytes())
        .unwrap();
    env.step(|b| sem::test_r64_m64_mem8(b, Gpr(15), Gpr(0), 4))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_rm64_imm8_memnd_sets_flags() {
    // CMP [RBX],0: [0]=5 -> ZF=0。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0), &0x05u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(3).state(), 0);
    env.backend.set(sem::hi_ref(Gpr(3)), 0);
    env.step(|b| sem::cmp_rm64_imm8_memnd(b, Gpr(3), 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    // [0]=0 -> ZF=1。
    env.backend
        .mem
        .write(VirtAddr(0), &0u64.to_le_bytes())
        .unwrap();
    env.step(|b| sem::cmp_rm64_imm8_memnd(b, Gpr(3), 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_r64_sib_sets_flags() {
    // CMP RAX,[RDI+RAX]: RAX=0x10、RDI=0、[0x10]=0x10 -> ZF=1。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x10), &0x10u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(0).state(), 0x10);
    env.backend.set(sem::hi_ref(Gpr(0)), 0);
    env.backend.set(Gpr(7).state(), 0);
    env.backend.set(sem::hi_ref(Gpr(7)), 0);
    env.step(|b| sem::cmp_r64_sib(b, Gpr(0), Gpr(7), Gpr(0), 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn test_m16_imm_rip_sets_zf() {
    // TESTW [RIP],0x0202: [0x1500]=0x0202 & 0x0202 -> ZF=0。
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &0x0202u16.to_le_bytes())
        .unwrap();
    env.step(|b| sem::test_m16_imm_rip(b, 0x1007, 0x4F9, 0x0202))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    // [0x1500]=0x0100 & 0x0202 = 0 -> ZF=1。
    env.backend
        .mem
        .write(VirtAddr(0x1500), &0x0100u16.to_le_bytes())
        .unwrap();
    env.step(|b| sem::test_m16_imm_rip(b, 0x1007, 0x4F9, 0x0202))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_rm8_imm_sets_flags() {
    // CMP AL,1: AL=1 -> ZF=1.
    let mut env = env();
    env.backend.set(Gpr(0).state(), 1);
    env.step(|b| sem::cmp_rm8_imm(b, Gpr(0), 1, false)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    // CMP [base+idx+disp],imm8 SIBd.
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.mem.write(VirtAddr(0x120), &[5u8]).unwrap();
    env.step(|b| sem::cmp_rm8_imm_sibd(b, Gpr(3), Gpr(6), 0, 0x10, 5))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_rm8_imm_sibd32_sets_flags() {
    // CMP [RBP+RAX-0x110],0x00 (80 BC 05 F0 FE FF FF 00): stat 0x429875 対応。
    // [0x1F0]=0x00 -> ZF=1。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0x100);
    env.backend.mem.write(VirtAddr(0x1F0), &[0u8]).unwrap();
    env.step(|b| sem::cmp_rm8_imm_sibd32(b, Gpr(5), Gpr(0), 0, -0x110, 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_rm8_imm_sib_idx_sets_flags() {
    // CMP [RBX+RDX],0x00 (80 3C 13 00): grep 0x43e0e4 対応。
    // RBX=0x2000、RDX=0x10、[0x2010]=0x00 -> ZF=1。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(2).state(), 0x10);
    env.backend.mem.write(VirtAddr(0x2010), &[0u8]).unwrap();
    env.step(|b| sem::cmp_rm8_imm_sib_idx(b, Gpr(3), Gpr(2), 0, 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_rm_mem32_sets_zf() {
    // CMP [RBP+disp32],ESI (mod=10): [0x120]=5, ESI=5 -> ZF=1.
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x100);
    env.backend.set(Gpr(6).state(), 5);
    env.backend
        .mem
        .write(VirtAddr(0x120), &[5u8, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::cmp_rm32_mem32(b, Gpr(5), 0x20, Gpr(6)))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_rm64_mem32_sets_zf() {
    // CMP [RBP+disp32],R13 (mod=10, REX.W): [0x120]=7, R13=7 -> ZF=1.
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x100);
    env.step(|b| {
        sem::write64(b, Gpr(13), 7);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x120), &[7u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::cmp_rm64_mem32(b, Gpr(5), 0x20, Gpr(13)))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_rm8_imm_mem8_sets_flags() {
    // CMPB $0,0x69(%RDI) (mod=01): [0x169]=0 -> ZF=1; [0x169]=1 -> ZF=0.
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(7).state(), 0x100);
    env.backend.mem.write(VirtAddr(0x169), &[0u8]).unwrap();
    env.step(|b| sem::cmp_rm8_imm_mem8(b, Gpr(7), 0x69, 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    env.backend.mem.write(VirtAddr(0x169), &[1u8]).unwrap();
    env.step(|b| sem::cmp_rm8_imm_mem8(b, Gpr(7), 0x69, 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
}

#[test]
fn cmp_rm_mem8_sets_zf() {
    // CMP [RDI+8],ECX (mod=01): [0x1508]=0x10, ECX=0x10 -> ZF=1.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(7).state(), 0x1500);
    env.backend.set(Gpr(1).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x1508), &[0x10u8, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::cmp_rm32_mem8(b, Gpr(7), 0x08, Gpr(1)))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_rm_memnd_sets_zf() {
    // CMP [RBX],EDX (mod=00): [0x1500]=0x10, EDX=0x10 -> ZF=1.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x1500);
    env.backend.set(Gpr(2).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[0x10u8, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::cmp_rm32_memnd(b, Gpr(3), Gpr(2)))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_rm8_imm_rip_sets_zf() {
    // CMPB $0,[RIP+disp]: [0x1500]=0 -> ZF=1; [0x1500]=1 -> ZF=0.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.mem.write(VirtAddr(0x1500), &[0u8]).unwrap();
    env.step(|b| sem::cmp_rm8_imm_rip(b, 0x1007, 0x4F9, 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    env.backend.mem.write(VirtAddr(0x1500), &[1u8]).unwrap();
    env.step(|b| sem::cmp_rm8_imm_rip(b, 0x1007, 0x4F9, 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
}

#[test]
fn sete_sets_on_zf() {
    // SETE R13B (REX.B): ZF=1 -> 1、ZF=0 -> 0.
    let mut env = env();
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::sete_r8(b, Gpr(13), false)).unwrap();
    assert_eq!(env.backend.get(Gpr(13).state()), 1);
    env.backend.set(sem::eflags_ref(), 0x0);
    env.step(|b| sem::sete_r8(b, Gpr(13), false)).unwrap();
    assert_eq!(env.backend.get(Gpr(13).state()), 0);
}

#[test]
fn cmp_r_memnd_basic() {
    // CMP R13,[R14] (3B mod=00, REX.W): R13=0x10, [R14]=0x10 -> ZF=1.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(14).state(), 0x1500);
    env.step(|b| {
        sem::write64(b, Gpr(13), 0x10);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[0x10u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::cmp_r64_memnd(b, Gpr(13), Gpr(14)))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_rm64_rip_basic() {
    // CMP [RIP+disp],RAX (REX.W): [0x1500]=0x10, RAX=0x10 -> ZF=1.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(0), 0x10);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[0x10u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::cmp_rm64_rip(b, 0x1007, 0x4F9, Gpr(0)))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn test_r8_r8_sets_zf() {
    // TEST DIL,DIL (REX): DIL=0 -> ZF=1; DIL=1 -> ZF=0.
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(7), 0);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::test_r8_r8(b, Gpr(7), false, Gpr(7), false))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    env.step(|b| {
        sem::write64(b, Gpr(7), 1);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::test_r8_r8(b, Gpr(7), false, Gpr(7), false))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
}

#[test]
fn cmp_ax_imm16_sets_flags() {
    // CMP AX,0x0800 (66 3D): AX=0 -> CF=1、ZF=0。AX=0x0800 -> ZF=1.
    // seq の停止点 0x476e5b に対応。
    let mut env = env();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::cmp_ax_imm16(b, 0x0800)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
    env.backend.set(Gpr(0).state(), 0x0800);
    env.step(|b| sem::cmp_ax_imm16(b, 0x0800)).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn test_rm64_imm_mem8_sets_zf() {
    // TESTQ $0xfffff000,0x20(%rbp)。echo 0x4bfb84 と同形。
    // [0x2020]=0x20 はマスクと重ならないので ZF=1。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2020), &0x20u64.to_le_bytes())
        .unwrap();
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::test_rm64_imm_mem8(b, Gpr(5), 0x20, 0xFFFF_F000))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_m32_r32_sibabs_sets_zf() {
    // CMP [0x2000+RDX*8],EBP。id 0x4bfd44 と同形。[0x2008]=7、EBP=7 -> ZF=1。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(2).state(), 1);
    env.backend.set(Gpr(5).state(), 7);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &7u32.to_le_bytes())
        .unwrap();
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::cmp_m32_r32_sibabs(b, Gpr(2), 3, 0x2000, Gpr(5)))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_rm64_imm8_sibabs_sets_zf() {
    // CMPQ $0,[0x2000+RAX*8]。id 0x4c0a78 と同形。[0x2008]=0 -> ZF=1。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(0).state(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0u64.to_le_bytes())
        .unwrap();
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::cmp_rm64_imm8_sibabs(b, Gpr(0), 3, 0x2000, 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_r64_fs_abs_basic() {
    // CMP RDI,FS:[0x10] (REX.W SIB-abs FS): RDI=0x10, [FS:0x10]=0x10 -> ZF=1.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1010), &[0x10u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(7), 0x10);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::cmp_r64_fs_abs(b, Gpr(7), 0x1000, 0x10))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn test_m8_imm_mem8_sets_zf() {
    // TESTB $0x2,[RBX+0x04]: [0x1504]=0x02 -> ZF=0? AND=0x02 -> ZF=0. Use 0x00 for ZF=1? Actually 0x02&0x02=0x02 ZF=0.
    // Use [0x1504]=0x00 -> ZF=1.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x1500);
    env.backend.mem.write(VirtAddr(0x1504), &[0x00u8]).unwrap();
    env.step(|b| sem::test_m8_imm_mem8(b, Gpr(3), 0x04, 0x02))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_al_imm_sets_cf() {
    // CMP AL,2: AL=1 -> CF=1 (borrow).
    let mut env = env();
    env.backend.set(Gpr(0).state(), 1);
    env.step(|b| sem::cmp_al_imm(b, 2)).unwrap();
    // CF is bit0.
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0x1);
}

#[test]
fn cmp_rm8_imm_memnd_sets_flags() {
    // CMPB $0x2D,[RDI] (80 /7 mod=00): [0x1500]=0x2D -> ZF=1.
    // [0x1500]=0x2E -> ZF=0.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(7).state(), 0x1500);
    env.backend.mem.write(VirtAddr(0x1500), &[0x2Du8]).unwrap();
    env.step(|b| sem::cmp_rm8_imm_memnd(b, Gpr(7), 0x2D))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    env.backend.mem.write(VirtAddr(0x1500), &[0x2Eu8]).unwrap();
    env.step(|b| sem::cmp_rm8_imm_memnd(b, Gpr(7), 0x2D))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
}

#[test]
fn cmp_m8_r8_sibd_sets_flags() {
    // CMP [RDI+RAX-1],DL (38 54 07 FF): [0x15FF]=DL -> ZF=1.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(7).state(), 0x1500);
    env.backend.set(Gpr(0).state(), 0x100);
    env.backend.set(Gpr(2).state(), 0x77);
    env.backend.mem.write(VirtAddr(0x15FF), &[0x77u8]).unwrap();
    env.step(|b| sem::cmp_m8_r8_sibd(b, Gpr(7), Gpr(0), 0, -1, Gpr(2), false))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    // [0x15FF]=0x78 -> ZF=0.
    env.backend.mem.write(VirtAddr(0x15FF), &[0x78u8]).unwrap();
    env.step(|b| sem::cmp_m8_r8_sibd(b, Gpr(7), Gpr(0), 0, -1, Gpr(2), false))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
}

#[test]
fn test_r32_m32_sibd_sets_flags() {
    // TEST EAX,[RSP+0x1C] (85 44 24 1C): EAX=0xFF、[mem]=0x0F -> ZF=0.
    // wc の停止点 0x5b3696 に対応。no_index は mem8 経路。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0xFF);
    env.backend
        .mem
        .write(VirtAddr(0x201C), &0x0Fu32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::test_r32_m32_mem8(b, Gpr(0), Gpr(4), 0x1C))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    // [mem]=0 -> ZF=1.
    env.backend
        .mem
        .write(VirtAddr(0x201C), &0u32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::test_r32_m32_mem8(b, Gpr(0), Gpr(4), 0x1C))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    // 索引あり: TEST EAX,[EBX+ECX*2+0x10]、[0x2120]=0xFF & EAX=0xFF -> ZF=0.
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(1).state(), 0x88);
    env.backend
        .mem
        .write(VirtAddr(0x2120), &0xFFu32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::test_r32_m32_sibd(b, Gpr(0), Gpr(3), Gpr(1), 1, 0x10))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
}

#[test]
fn test_r64_m64_sibd32_sets_flags() {
    // TEST RDX,[R13+R10+0xA8] (4B 85 94 15 A8 00 00 00 は REX 剥がし済み 85 94 15 A8..)。
    // grep 0x43d250 対応。RDX=0xFF、[mem]=0x0F -> ZF=0。[mem]=0 -> ZF=1.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(13), 0x2000);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(10), 0x10);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(2), 0xFF);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x20B8), &0x0Fu64.to_le_bytes())
        .unwrap();
    env.step(|b| sem::test_r64_m64_sibd32(b, Gpr(2), Gpr(13), Gpr(10), 0, 0xA8))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    env.backend
        .mem
        .write(VirtAddr(0x20B8), &0u64.to_le_bytes())
        .unwrap();
    env.step(|b| sem::test_r64_m64_sibd32(b, Gpr(2), Gpr(13), Gpr(10), 0, 0xA8))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn test_r32_m32_memnd_sets_flags() {
    // TEST EAX,(RDI) (85 07): find 0x5d17f7 対応。EAX=0xFF、[mem]=0x0F -> ZF=0.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0xFF);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x0Fu32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::test_r32_m32_memnd(b, Gpr(0), Gpr(7)))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    // [mem]=0 -> ZF=1.
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0u32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::test_r32_m32_memnd(b, Gpr(0), Gpr(7)))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_r32_sibd_indexed_sets_flags() {
    // CMP EAX,[EBX+ECX*2+0x10] (3B 44 8B 10): [0x2120]=10、EAX=10 -> ZF=1.
    // RSP+disp8 の no_index 経路は dispatch で cmp_r32_mem8 に流れるため sem 直結で被せる。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(1).state(), 0x88);
    env.backend
        .mem
        .write(VirtAddr(0x2120), &10u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(0).state(), 10);
    env.step(|b| sem::cmp_r32_sibd(b, Gpr(0), Gpr(3), Gpr(1), 1, 0x10))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    env.backend.set(Gpr(0).state(), 11);
    env.step(|b| sem::cmp_r32_sibd(b, Gpr(0), Gpr(3), Gpr(1), 1, 0x10))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
}

#[test]
fn cmp_r64_sibd32_indexed_sets_flags() {
    // CMP RBX,[R12+RAX*8+0x98]: [0x2118]=7、RBX=7 -> ZF=1。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2118), &7u64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(12), 0x2000);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x10);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(3), 7);
        Ok(())
    })
    .unwrap();
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::cmp_r64_sibd32(b, Gpr(3), Gpr(12), Gpr(0), 3, 0x98))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_m32_r32_sibd_indexed_sets_flags() {
    // CMP [R8+RCX*4-8],EAX (41 39 44 88 F8): head のループ停止点に対応。
    // R8=0x2000、RCX=0x10、[0x2038]=10、EAX=10 -> ZF=1.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(8), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend.set(Gpr(1).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x2038), &10u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(0).state(), 10);
    env.step(|b| sem::cmp_m32_r32_sibd(b, Gpr(8), Gpr(1), 2, -8, Gpr(0)))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    env.backend.set(Gpr(0).state(), 11);
    env.step(|b| sem::cmp_m32_r32_sibd(b, Gpr(8), Gpr(1), 2, -8, Gpr(0)))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
}

#[test]
fn cmp_m64_r64_sibd32_indexed_sets_flags() {
    // CMP [R8+RCX*4+0x88],RAX (48 39 84 88 88 00 00 00)。true の SIB+disp32 と同形。
    // R8=0x2000、RCX=0x10、[0x20C8]=7、RAX=7 -> ZF=1。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(8), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend.set(Gpr(1).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x20C8), &7u64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(0), 7);
        Ok(())
    })
    .unwrap();
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::cmp_m64_r64_sibd32(b, Gpr(8), Gpr(1), 2, 0x88, Gpr(0)))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    env.step(|b| {
        sem::write64(b, Gpr(0), 8);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::cmp_m64_r64_sibd32(b, Gpr(8), Gpr(1), 2, 0x88, Gpr(0)))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
}

#[test]
fn cmp_rm64_imm8_sibd32_indexed_sets_flags() {
    // CMPQ $0, [R8+RCX*4+0xD8]。true の 83 /7 SIB+disp32 と同形。
    // R8=0x2000、RCX=0x10、[0x2118]=0 -> ZF=1。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(8), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend.set(Gpr(1).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x2118), &0u64.to_le_bytes())
        .unwrap();
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::cmp_rm64_imm8_sibd32(b, Gpr(8), Gpr(1), 2, 0xD8, 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    env.backend
        .mem
        .write(VirtAddr(0x2118), &1u64.to_le_bytes())
        .unwrap();
    env.step(|b| sem::cmp_rm64_imm8_sibd32(b, Gpr(8), Gpr(1), 2, 0xD8, 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
}

#[test]
fn cmp_rm64_imm8_sibd_indexed() {
    // CMPQ $0,-0x8(%rcx,%rax,8) (48 83 7C C1 F8 00 は REX 剥がし済み)。
    // seq 10 の停止点 0x45bbd8 対応。RCX=0x2000、RAX=0x10、[0x2078]=0 -> ZF=1.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(1).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x2078), &0u64.to_le_bytes())
        .unwrap();
    env.step(|b| sem::cmp_rm64_imm8_sibd(b, Gpr(1), Gpr(0), 3, -8, 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_m32_r32_sib_indexed() {
    // CMP [RBX+RSI*2],EAX (39 /r SIB mod=00): [0x2020]=7、EAX=7 -> ZF=1.
    // paste 0x5ad26b 対応 (no_index [RSP] は dispatch で memnd 経路).
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(Gpr(0).state(), 7);
    env.backend
        .mem
        .write(VirtAddr(0x2020), &7u32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::cmp_m32_r32_sib(b, Gpr(3), Gpr(6), 1, Gpr(0)))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn test_rm32_imm_memnd_sets_zf() {
    // TESTL $0xFF,(%rbx) (F7 03 ...): [0x2000]=0x0F -> ZF=0、[0x2000]=0 -> ZF=1.
    // tac 0x5b0ca8 対応。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x0Fu32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::test_rm32_imm_memnd(b, Gpr(3), 0xFF))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0u32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::test_rm32_imm_memnd(b, Gpr(3), 0xFF))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn cmp_r32_sib_no_index() {
    // CMP EAX,[RSP] (3B 04 24): [0x2000]=5、EAX=5 -> ZF=1.
    // mv 0x5ab8fb 対応 (no_index は memnd 経路).
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 5);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &5u32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::cmp_r32_memnd(b, Gpr(0), Gpr(4))).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    // 索引あり: CMP EAX,[RBX+RSI]、[0x2010]=5 & EAX=5 -> ZF=1.
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x2010), &5u32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::cmp_r32_sib(b, Gpr(0), Gpr(3), Gpr(6), 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn test_rm16_sets_zf() {
    // TEST DX,DX (66 85 /r): DX=0 -> ZF=1. DX=1 -> ZF=0.
    let mut env = env();
    env.backend.set(Gpr(2).state(), 0);
    env.step(|b| sem::test_rm16(b, Gpr(2), Gpr(2))).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    env.backend.set(Gpr(2).state(), 1);
    env.step(|b| sem::test_rm16(b, Gpr(2), Gpr(2))).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
}

#[test]
fn test_m8_imm_sibd_basic() {
    // TESTB $0x80,[R12+1] (F6 44 24 01 80): [0x1501]=0x80 -> ZF=0. [0x1501]=0x00 -> ZF=1.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(12), 0x1500);
        Ok(())
    })
    .unwrap();
    env.backend.mem.write(VirtAddr(0x1501), &[0x80u8]).unwrap();
    env.step(|b| sem::test_m8_imm_sibd(b, Gpr(12), Gpr(4), 0, 1, 0x80))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    env.backend.mem.write(VirtAddr(0x1501), &[0x00u8]).unwrap();
    env.step(|b| sem::test_m8_imm_sibd(b, Gpr(12), Gpr(4), 0, 1, 0x80))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn test_m8_imm_sib_basic() {
    // TESTB $0x04,[R12] (41 F6 04 24 04): REX.B 剥がし済み。ls -l 0x40e342 対応。
    // [0x1500]=0x04 -> ZF=0。[0x1500]=0x00 -> ZF=1.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(12), 0x1500);
        Ok(())
    })
    .unwrap();
    env.backend.mem.write(VirtAddr(0x1500), &[0x04u8]).unwrap();
    env.step(|b| sem::test_m8_imm_sib(b, Gpr(12), Gpr(4), 0, 0x04))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    env.backend.mem.write(VirtAddr(0x1500), &[0x00u8]).unwrap();
    env.step(|b| sem::test_m8_imm_sib(b, Gpr(12), Gpr(4), 0, 0x04))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn test_m16_imm_mem8_updates_flags() {
    // TESTW $0x402,[R13+0x8] (66 41 F7 45 08 02 04 相当): hexdump 0x5c8822 対応。
    // [0x2008]=0x0402 -> ZF=0。[0x2008]=0x0101 -> ZF=1。CF=OF=0.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x0402u16.to_le_bytes())
        .unwrap();
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::test_m16_imm_mem8(b, Gpr(5), 0x08, 0x0402))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x0101u16.to_le_bytes())
        .unwrap();
    env.step(|b| sem::test_m16_imm_mem8(b, Gpr(5), 0x08, 0x0402))
        .unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x801, 0);
}

#[test]
fn sete_m8_sibd_writes() {
    // SETE [RAX+RSI*8+0x06]: ZF=1 -> 1。df 0x5a797e 対応。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::sete_m8_sibd(b, Gpr(0), Gpr(6), 3, 0x06))
        .unwrap();
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x2086),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 1);
}
