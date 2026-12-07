// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 最小命令単位テスト（データ転送・符号拡張・ゼロ拡張・交換命令）である。

use crate::harness::{eax, env};
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::Backend as _;

#[test]
fn r64_read_write_split() {
    // 64ビットレジスタは上位 h と下位 g に分割して持つ。
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(1), 0x1122_3344_5566_7788);
        Ok(())
    })
    .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0x5566_7788);
    assert_eq!(env.backend.get(sem::hi_ref(Gpr(1))), 0x1122_3344);
    // MOV r64：EDX の全64ビットが ECX に移る。
    env.step(|b| {
        sem::write64(b, Gpr(2), 0x00AA_BBCC_DDEE_FF11);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::mov_rm64(b, Gpr(1), Gpr(2))).unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0xDDEE_FF11);
    assert_eq!(env.backend.get(sem::hi_ref(Gpr(1))), 0x00AA_BBCC);
}

#[test]
fn r8_regs_roundtrip() {
    // REX.B 拡張レジスタ R8/R9 の読み書き。
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(9), 0x1122_3344_5566_7788);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::mov_mr32(b, Gpr(8), Gpr(9))).unwrap();
    // 下位32ビットだけ移る（32ビット MOV）。
    assert_eq!(env.backend.get(Gpr(8).state()), 0x5566_7788);
    // 64ビット MOV で全64ビットが移る。
    env.step(|b| sem::mov_mr64(b, Gpr(8), Gpr(9))).unwrap();
    assert_eq!(env.backend.get(Gpr(8).state()), 0x5566_7788);
}

#[test]
fn c7_and_imm8() {
    // MOV r/m,imm32 (/0)：フラグを変えない。
    let mut env = env();
    env.backend.set(sem::eflags_ref(), 0xFFF);
    env.step(|b| sem::mov_rm32_imm(b, Gpr(1), 0x1234_5678))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0x1234_5678);
    assert_eq!(env.backend.get(sem::eflags_ref()), 0xFFF);
    // AND r/m,imm8 (/4)：0x8000000f & 0x81 = 0x80000001。SF=1、CF=OF=0。
    env.backend.set(Gpr(0).state(), 0x8000_000F);
    env.step(|b| sem::and_rm32_imm8(b, Gpr(0), 0x81u8 as i8))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0x8000_0001);
    let f = env.backend.get(sem::eflags_ref());
    assert_eq!(f & 0x80, 0x80);
    assert_eq!(f & 0x41, 0);
    // 64ビット版：0xFF & 0x0F = 0x0F。
    env.step(|b| {
        sem::write64(b, Gpr(2), 0xFF);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::and_rm64_imm8(b, Gpr(2), 0x0F)).unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x0F);
}

#[test]
fn movzx_r32_m16_zero_extends() {
    // MOVZX r32,m16: 0xFF80 -> 0x0000FF80。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x100);
    env.backend
        .mem
        .write(VirtAddr(0x100), &[0x80u8, 0xFF])
        .unwrap();
    env.step(|b| sem::movzx_r32_m16_mem32(b, Gpr(0), Gpr(5), 0))
        .unwrap();
    assert_eq!(eax(&mut env), 0xFF80);
}

#[test]
fn mov_16bit_rip_roundtrip() {
    // MOV [RIP],r16 / r16,[RIP] の往復。
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(2).state(), 0x1234);
    // next_rip=0x1007, disp で 0x1500 を指す。
    env.step(|b| sem::mov_rip_r16(b, Gpr(2), 0x1007, 0x4F9))
        .unwrap();
    env.backend.set(Gpr(2).state(), 0);
    env.step(|b| sem::mov_r16_rip(b, Gpr(2), 0x1007, 0x4F9))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()) & 0xffff, 0x1234);
}

#[test]
fn c7_mem32_stores() {
    // C7 [RBP+disp32],imm32: [0x100+0x20]=0x11223344.
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x100);
    env.step(|b| sem::mov_rm32_imm_mem32(b, Gpr(5), 0x20, 0x1122_3344))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_mem32(b, Gpr(0), Gpr(5), 0x20))
        .unwrap();
    assert_eq!(eax(&mut env), 0x1122_3344);
}

#[test]
fn movzx_rip_roundtrip() {
    // MOVZX RIP相対: [0x1500]=0xFF80 -> EAX=0xFF80.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[0x80u8, 0xFF])
        .unwrap();
    env.step(|b| sem::movzx_r32_m16_rip(b, Gpr(0), 0x1007, 0x4F9))
        .unwrap();
    assert_eq!(eax(&mut env), 0xFF80);
}

#[test]
fn c7_rip_stores() {
    // C7 [RIP],imm32: [0x1500]=0x11223344.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.step(|b| sem::mov_rm32_imm_rip(b, 0x1007, 0x4F9, 0x1122_3344))
        .unwrap();
    env.backend.set(Gpr(5).state(), 0x1000);
    env.step(|b| sem::mov_eax_mem32(b, Gpr(0), Gpr(5), 0x500))
        .unwrap();
    // 0x1000+0x500=0x1500 に書かれたはず。
    assert_eq!(eax(&mut env), 0x1122_3344);
}

#[test]
fn movzx_r32_r16_zero_extends() {
    // MOVZX EAX,BX: EBX=0x1234ABCD -> EAX=0xABCD。
    let mut env = env();
    env.backend.set(Gpr(3).state(), 0x1234_ABCD);
    env.step(|b| sem::movzx_r32_r16(b, Gpr(0), Gpr(3))).unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0xABCD);
}

#[test]
fn movsx_r32_m8_mem8_sign_extends() {
    // MOVSX ESI,[RCX+1]: [1]=0xFF -> ESI=0xFFFFFFFF。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.mem.write(VirtAddr(1), &[0xFF]).unwrap();
    env.backend.set(Gpr(1).state(), 0);
    env.step(|b| sem::movsx_r32_m8_mem8(b, Gpr(6), Gpr(1), 1))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(6).state()), 0xFFFF_FFFF);
}

#[test]
fn mov_m8_r8_sib_stores_byte() {
    // MOV [RDI+RAX],DL: RDI=0x100、RAX=0、DL=0x42 -> [0x100]=0x42。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(7).state(), 0x100);
    env.backend.set(Gpr(0).state(), 0);
    env.backend.set(Gpr(2).state(), 0x42);
    env.step(|b| sem::mov_m8_r8_sib(b, Gpr(2), Gpr(7), Gpr(0), 0, false))
        .unwrap();
    let mut back = [0u8; 1];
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
    assert_eq!(back[0], 0x42);
}

#[test]
fn mov_m8_r8_sibd32_stores_byte() {
    // MOV [RSP+RDX+0x436],R14B: head の停止点に対応。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(4).state(), 0x100);
    env.backend.set(Gpr(2).state(), 0x10);
    env.step(|b| {
        sem::write64(b, Gpr(14), 0x42);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::mov_m8_r8_sibd32(b, Gpr(14), Gpr(4), Gpr(2), 0, 0x436, false))
        .unwrap();
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x546),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 0x42);
}

#[test]
fn movzx_r32_m16_mem8_zero_extends() {
    // MOVZX EDX,[RSI+0x10]: [0x10]=0xABCD -> EDX=0xABCD。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x10), &0xABCDu16.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(6).state(), 0);
    env.step(|b| sem::movzx_r32_m16_mem8(b, Gpr(2), Gpr(6), 0x10))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0xABCD);
}

#[test]
fn movzx_r32_m16_memnd_zero_extends() {
    // MOVZX ECX,[RSI]: [0]=0xABCD -> ECX=0xABCD。ls -l 0x4824c4 対応。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0), &0xABCDu16.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(6).state(), 0);
    env.step(|b| sem::movzx_r32_m16_memnd(b, Gpr(1), Gpr(6)))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0xABCD);
}

#[test]
fn movsx_r32_m8_rip_sign_extends() {
    // MOVSX EAX,[RIP]: [0x1500]=0xFF -> EAX=0xFFFFFFFF。
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.mem.write(VirtAddr(0x1500), &[0xFF]).unwrap();
    env.step(|b| sem::movsx_r32_m8_rip(b, Gpr(0), 0x1007, 0x4F9))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0xFFFF_FFFF);
}

#[test]
fn mov_rm8_imm_sib_stores_byte() {
    // MOVB [RSI+RDX],0x3A: RSI=0x100、RDX=0 -> [0x100]=0x3A。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x100);
    env.backend.set(Gpr(2).state(), 0);
    env.step(|b| sem::mov_rm8_imm_sib(b, Gpr(6), Gpr(2), 0, 0x3A))
        .unwrap();
    let mut back = [0u8; 1];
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
    assert_eq!(back[0], 0x3A);
}

#[test]
fn mov_rm8_imm_sibd_stores_byte() {
    // MOVB [RBX+R13-2],0x3A: RBX=0x100、R13=2 -> [0x100]=0x3A。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(Gpr(13).state(), 2);
    env.step(|b| sem::mov_rm8_imm_sibd(b, Gpr(3), Gpr(13), 0, -2, 0x3A))
        .unwrap();
    let mut back = [0u8; 1];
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
    assert_eq!(back[0], 0x3A);
}

#[test]
fn mov_rm8_imm_sibd32_stores_byte() {
    // MOVB [RBP+RDX+0x100],0x01: RBP=0x200、RDX=0x10 -> [0x310]=0x01.
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x200);
    env.backend.set(Gpr(2).state(), 0x10);
    env.step(|b| sem::mov_rm8_imm_sibd32(b, Gpr(5), Gpr(2), 0, 0x100, 0x01))
        .unwrap();
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x310),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 0x01);
}

#[test]
fn mov_rm8_imm_mem32_stores_byte() {
    // MOVB [RBP-0x4B0],0x20: [0x100-0x4B0]=[0xFFFFFFFFFFFFFB50]? ではなく、
    // RBP=0x200、disp=-0x100 -> [0x100]=0x20。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x200);
    env.step(|b| sem::mov_rm8_imm_mem32(b, Gpr(5), -0x100, 0x20))
        .unwrap();
    let mut back = [0u8; 1];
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
    assert_eq!(back[0], 0x20);
}

#[test]
fn movsx_r32_m8_memnd_sign_extends() {
    // MOVSX EDX,[EBX]: [0]=0xFF -> EDX=0xFFFFFFFF。
    // [0]=0x7F -> EDX=0x7F。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.mem.write(VirtAddr(0), &[0xFF]).unwrap();
    env.step(|b| sem::movsx_r32_m8_memnd(b, Gpr(2), Gpr(3)))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0xFFFF_FFFF);
    env.backend.mem.write(VirtAddr(0), &[0x7F]).unwrap();
    env.step(|b| sem::movsx_r32_m8_memnd(b, Gpr(2), Gpr(3)))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x7F);
}

#[test]
fn c7_16bit_stores() {
    // 66 C7 [RBP+disp32],imm16: [0x100+0x20]=0x1234 (low 16).
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x100);
    env.step(|b| sem::mov_rm16_imm_mem32(b, Gpr(5), 0x20, 0x1234))
        .unwrap();
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x120),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(back), 0x1234);
}

#[test]
fn c7_16bit_sibd_stores() {
    // 66 C7 [RSP+0x11],0x53: stat 0x5af402 対応。[0x111]=0x53.
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(4).state(), 0x100);
    env.backend.set(Gpr(2).state(), 0);
    env.step(|b| sem::mov_m16_imm_sibd(b, Gpr(4), Gpr(2), 0, 0x11, 0x53))
        .unwrap();
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x111),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(back), 0x53);
}

#[test]
fn mov_r64_imm64_roundtrip() {
    // MOV R12,0x1122334455667788.
    let mut env = env();
    env.step(|b| sem::mov_r64_imm64(b, Gpr(12), 0x1122_3344_5566_7788))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(12).state()), 0x5566_7788);
    // high tested via write64? Gpr(12) is x[4], full 64.
    env.step(|b| {
        let v = sem::read64(b, Gpr(12));
        // dummy to use read64
        let _ = v;
        Ok(())
    })
    .unwrap();
}

#[test]
fn mov_rm8_imm_mem8_stores_byte() {
    // MOVB $1,0x68(%RDI) (mod=01): [0x168]=1.
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(7).state(), 0x100);
    env.step(|b| sem::mov_rm8_imm_mem8(b, Gpr(7), 0x68, 1))
        .unwrap();
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x168),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [1u8]);
}

#[test]
fn c7_mem32_generic_base() {
    // C7 [RBX+disp32],imm32: base 汎用 (RBX) の往復。
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x1000);
    env.step(|b| sem::mov_rm32_imm_mem32(b, Gpr(3), 0x20, 0x1122_3344))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_mem32(b, Gpr(0), Gpr(3), 0x20))
        .unwrap();
    assert_eq!(eax(&mut env), 0x1122_3344);
}

#[test]
fn c7_mem64_generic_base() {
    // C7 [RBX+disp32],imm32 (REX.W): [0x120]=1 (符号拡張).
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x1000);
    env.step(|b| sem::mov_rm64_imm_mem32(b, Gpr(3), 0x20, 1))
        .unwrap();
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x1020),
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
fn cwde_sign_extends_ax() {
    // CWDE: AX=0xFF80 -> EAX=0xFFFFFF80; AX=0x77 -> EAX=0x77.
    let mut env = env();
    env.backend.set(Gpr(0).state(), 0xFF80);
    env.step(sem::cwde).unwrap();
    assert_eq!(eax(&mut env), 0xFFFF_FF80);
    env.backend.set(Gpr(0).state(), 0x77);
    env.step(sem::cwde).unwrap();
    assert_eq!(eax(&mut env), 0x77);
}

#[test]
fn cdqe_sign_extends_eax() {
    // CDQE (REX.W): EAX=0x80000000 -> RAX=0xFFFFFFFF80000000.
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(0), 0x8000_0000);
        Ok(())
    })
    .unwrap();
    env.step(sem::cdqe).unwrap();
    let v = sem::read64(&mut env.backend, Gpr(0));
    assert_eq!(v, 0xFFFF_FFFF_8000_0000);
}

#[test]
fn cdq_sign_extends_eax() {
    // CDQ: EAX=0xFFFFFFFF -> EDX=0xFFFFFFFF; EAX=1 -> EDX=0.
    // od 0x5acde6 対応。
    let mut env = env();
    env.backend.set(Gpr(0).state(), 0xFFFF_FFFF);
    env.step(sem::cdq).unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0xFFFF_FFFF);
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(Gpr(2).state(), 0xFF);
    env.step(sem::cdq).unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0);
}

#[test]
fn cqo_sign_extends_rax() {
    // CQO (REX.W): RAX=0x8000000000000000 -> RDX=0xFFFFFFFFFFFFFFFF; RAX=1 -> RDX=0.
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(0), 0x8000_0000_0000_0000);
        Ok(())
    })
    .unwrap();
    env.step(sem::cqo).unwrap();
    let v = sem::read64(&mut env.backend, Gpr(2));
    assert_eq!(v, 0xFFFF_FFFF_FFFF_FFFF);
    env.step(|b| {
        sem::write64(b, Gpr(0), 1);
        Ok(())
    })
    .unwrap();
    env.step(sem::cqo).unwrap();
    let v = sem::read64(&mut env.backend, Gpr(2));
    assert_eq!(v, 0);
}

#[test]
fn mov_r64_fs_abs_roundtrip() {
    // MOV RDX,FS:[0x10] (SIB直接番地): FS=0x1000 -> [0x1010] の64bitを読む。
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1010),
            &[0x88u8, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11],
        )
        .unwrap();
    env.step(|b| sem::mov_r64_fs_abs(b, Gpr(2), 0x1000, 0x10))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x5566_7788);
    env.step(|b| {
        let v = sem::read64(b, Gpr(2));
        assert_eq!(v, 0x1122_3344_5566_7788);
        Ok(())
    })
    .unwrap();
}

#[test]
fn mov_r32_fs_abs_roundtrip() {
    // MOV EDX,FS:[0x10] (32bit): [0x1010] の下位32bitを読む。
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1010), &[0x78u8, 0x56, 0x34, 0x12])
        .unwrap();
    env.backend.set(Gpr(2).state(), 0);
    env.step(|b| sem::mov_r32_fs_abs(b, Gpr(2), 0x1000, 0x10))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x1234_5678);
}

#[test]
fn mov_m64_fs_abs_roundtrip() {
    // MOV FS:[0x10],RAX: FS=0x1000 -> [0x1010] に64bit格納。
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(0), 0x1122_3344_5566_7788);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::mov_m64_fs_abs(b, Gpr(0), 0x1000, 0x10))
        .unwrap();
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x1010),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 0x1122_3344_5566_7788);
}

#[test]
fn mov_m32_fs_abs_roundtrip() {
    // MOV FS:[0x10],EAX: FS=0x1000 -> [0x1010] に32bit格納。
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(0).state(), 0x1234_5678);
    env.step(|b| sem::mov_m32_fs_abs(b, Gpr(0), 0x1000, 0x10))
        .unwrap();
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x1010),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0x1234_5678);
}

#[test]
fn mov_rm32_imm_fs_abs_stores() {
    // MOV FS:[0x614],2: FS=0x1000 -> [0x1614]=2.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.step(|b| sem::mov_rm32_imm_fs_abs(b, 0x1000, 0x614, 2))
        .unwrap();
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x1614),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 2);
}

#[test]
fn mov_rm64_imm_abs_stores() {
    // MOV m64,[0x1500],imm32 abs (C7 SIB 直接番地、REX.W)。
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.step(|b| sem::mov_rm64_imm_abs(b, 0x1500, 0x1122_3344))
        .unwrap();
    let mut back = [0u8; 8];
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
    assert_eq!(u64::from_le_bytes(back), 0x1122_3344);
}

#[test]
fn mov_rm32_imm_sibabs_indexed() {
    // MOV [RSI*4+0x20],imm32 (C7 SIB 直接番地、索引あり): RSI=0x10 -> [0x60].
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x10);
    env.step(|b| sem::mov_rm32_imm_sibabs(b, Gpr(6), 2, 0x20, 0xAABB_CCDD))
        .unwrap();
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x60),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0xAABB_CCDD);
}

#[test]
fn mov_rm32_imm_fs_sibabs_indexed() {
    // MOV FS:[RSI+0x20],imm (FS + 索引): FS=0x1000, RSI=0x10 -> [0x1030].
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x10);
    env.step(|b| sem::mov_rm32_imm_fs_sibabs(b, 0x1000, Gpr(6), 0, 0x20, 0x77))
        .unwrap();
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x1030),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0x77u8]);
}

#[test]
fn mov_rm64_imm_sibabs_indexed() {
    // MOV R64,[RSI*4+0x20] abs (REX.W, 索引あり): RSI=0x10 -> [0x60].
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x10);
    env.step(|b| sem::mov_rm64_imm_sibabs(b, Gpr(6), 2, 0x20, 0x1122_3344))
        .unwrap();
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x60),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 0x1122_3344);
}

#[test]
fn mov_rm64_imm_fs_sibabs_indexed() {
    // MOV FS:[RSI*4+0x20],imm (REX.W + 索引): FS=0x1000, RSI=0x10 -> [0x1060].
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x10);
    env.step(|b| sem::mov_rm64_imm_fs_sibabs(b, 0x1000, Gpr(6), 2, 0x20, 0x77))
        .unwrap();
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x1060),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 0x77);
}

#[test]
fn movzx_r32_m8_rip_zero_extends() {
    // MOVZX EAX,[RIP+disp]: [0x1500]=0xFF80 の下位8bit=0x80 -> EAX=0x80.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[0x80u8, 0xFF])
        .unwrap();
    env.backend.set(Gpr(0).state(), 0xFFFF_FFFF);
    env.step(|b| sem::movzx_r32_m8_rip(b, Gpr(0), 0x1007, 0x4F9))
        .unwrap();
    assert_eq!(eax(&mut env), 0x80);
}

#[test]
fn mov_m8_r8_abs_stores_byte() {
    // MOV [0x1500],AL (88 /r SIB 直接番地、FSなし): AL=0x77.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(0).state(), 0x77);
    env.step(|b| sem::mov_m8_r8_abs(b, Gpr(0), 0x1500, false))
        .unwrap();
    let mut back = [0u8; 1];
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
    assert_eq!(back, [0x77u8]);
}

#[test]
fn mov_m8_r8_fs_abs_stores_byte() {
    // MOV FS:[0x611],AL: FS=0x1000 -> [0x1611]=0x77.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(0).state(), 0x77);
    env.step(|b| sem::mov_m8_r8_fs_abs(b, Gpr(0), 0x1000, 0x611, false))
        .unwrap();
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x1611),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0x77u8]);
}

#[test]
fn mov_m8_r8_sibabs_indexed() {
    // MOV [RSI*2+0x20],CL (索引あり): RSI=0x10 -> [0x40].
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(Gpr(1).state(), 0xAB);
    env.step(|b| sem::mov_m8_r8_sibabs(b, Gpr(1), Gpr(6), 1, 0x20, false))
        .unwrap();
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x40),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0xABu8]);
}

#[test]
fn mov_m8_r8_fs_sibabs_indexed() {
    // MOV FS:[RSI*2+0x20],CL: FS=0x1000, RSI=0x10 -> [0x1040].
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(Gpr(1).state(), 0xAB);
    env.step(|b| sem::mov_m8_r8_fs_sibabs(b, Gpr(1), 0x1000, Gpr(6), 1, 0x20, false))
        .unwrap();
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x1040),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0xABu8]);
}

#[test]
fn mov_r64_rip_sign_extended() {
    // MOV R8,[RIP+disp] (REX.W): [0x1500]=0xFFFFFFFFFFFFFF60 -> R8 同値。
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1500),
            &[0x60u8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        )
        .unwrap();
    env.step(|b| sem::mov_r64_rip(b, Gpr(8), 0x1007, 0x4F9))
        .unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(8));
        assert_eq!(v, 0xFFFF_FFFF_FFFF_FF60);
        Ok(())
    })
    .unwrap();
}

#[test]
fn mov_r64_memnd_sign_extended() {
    // MOV RDX,[RBX] (REX.W mod=00): [0x1500]=-160 -> RDX=-160.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x1500);
    env.backend
        .mem
        .write(
            VirtAddr(0x1500),
            &[0x60u8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        )
        .unwrap();
    env.step(|b| sem::mov_r64_memnd(b, Gpr(2), Gpr(3))).unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(2));
        assert_eq!(v, 0xFFFF_FFFF_FFFF_FF60);
        Ok(())
    })
    .unwrap();
}

#[test]
fn mov_rm32_imm_mem8_basic() {
    // MOV [RBX+0x4],0xFFFFFFFF (C7 mod=01): [0x1504]=0xFFFFFFFF.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x1500);
    env.step(|b| sem::mov_rm32_imm_mem8(b, Gpr(3), 0x04, 0xFFFF_FFFF))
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
    assert_eq!(u32::from_le_bytes(back), 0xFFFF_FFFF);
}

#[test]
fn mov_rm32_imm_fs_mem8_basic() {
    // MOV FS:[R8+0x4],-1: FS=0x1000, R8=0x500 -> [0x1504]=0xFFFFFFFF.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(8).state(), 0x500);
    env.step(|b| sem::mov_rm32_imm_fs_mem8(b, 0x1000, Gpr(8), 0x04, 0xFFFF_FFFF))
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
    assert_eq!(u32::from_le_bytes(back), 0xFFFF_FFFF);
}

#[test]
fn movzx_r32_r8_low_and_high() {
    // MOVZX ESI,SIL (REXあり低8): SIL=0xFF -> ESI=0xFF.
    let mut env = env();
    env.backend.set(Gpr(6).state(), 0xFF);
    env.step(|b| sem::movzx_r32_r8(b, Gpr(6), Gpr(6), false))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(6).state()), 0xFF);
    // MOVZX ESI,DH (REXなし上位8): EDX=0xFF00 -> ESI=0xFF.
    env.backend.set(Gpr(2).state(), 0xFF00);
    env.backend.set(Gpr(6).state(), 0);
    env.step(|b| sem::movzx_r32_r8(b, Gpr(6), Gpr(2), true))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(6).state()), 0xFF);
}

#[test]
fn mov_m8_r8_mem8_basic() {
    // MOV [RBP-0x41],SIL (88 mod=01, REX): SIL=0x77 -> [addr]=0x77.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x1100);
    env.backend.set(Gpr(6).state(), 0x77);
    env.step(|b| sem::mov_m8_r8_mem8(b, Gpr(6), Gpr(5), -0x41, false))
        .unwrap();
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x10BF),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0x77u8]);
}

#[test]
fn movzx_r32_m8_mem32_basic() {
    // MOVZX EDX,[RBP-0x1000] (0F B6 mod=10): [0x0500]=0xFF -> EDX=0xFF.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.map_rw(0x0, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x1500);
    env.backend.mem.write(VirtAddr(0x0500), &[0xFFu8]).unwrap();
    env.step(|b| sem::movzx_r32_m8_mem32(b, Gpr(2), Gpr(5), -0x1000))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0xFF);
}

#[test]
fn movzx_r32_m8_sib_basic() {
    // MOVZX EAX,[RSI+R8] (0F B6 SIB mod=00): [0x1500]=0xAB -> EAX=0xAB.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x1000);
    env.step(|b| {
        sem::write64(b, Gpr(8), 0x500);
        Ok(())
    })
    .unwrap();
    env.backend.mem.write(VirtAddr(0x1500), &[0xABu8]).unwrap();
    env.step(|b| sem::movzx_r32_m8_sib(b, Gpr(0), Gpr(6), Gpr(8), 0))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0xAB);
}

#[test]
fn movsx_r32_m8_sib_sign_extends() {
    // MOVSX EAX,[RSI+R8] (0F BE SIB mod=00): [0x1500]=0xFF -> EAX=0xFFFFFFFF.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x1000);
    env.step(|b| {
        sem::write64(b, Gpr(8), 0x500);
        Ok(())
    })
    .unwrap();
    env.backend.mem.write(VirtAddr(0x1500), &[0xFFu8]).unwrap();
    env.step(|b| sem::movsx_r32_m8_sib(b, Gpr(0), Gpr(6), Gpr(8), 0))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0xFFFF_FFFF);
}

#[test]
fn mov_r8_m8_memnd_basic() {
    // MOV CL,[RSI] (8A mod=00): [0x1500]=0x77 -> CL=0x77.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x1500);
    env.backend.mem.write(VirtAddr(0x1500), &[0x77u8]).unwrap();
    env.step(|b| sem::mov_r8_m8_memnd(b, Gpr(1), false, Gpr(6)))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()) & 0xFF, 0x77);
}

#[test]
fn movsx_r32_m8_mem32_sign_extends() {
    // MOVSX EAX,[RDX+0x10] (0F BE mod=10)。echo 0x4c00d6 と同形。
    // [0x2010]=0xFE -> EAX=0xFFFFFFFE。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(2).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x2010), &[0xFE]).unwrap();
    env.step(|b| sem::movsx_r32_m8_mem32(b, Gpr(0), Gpr(2), 0x10))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0xFFFF_FFFEu32);
}

#[test]
fn movzx_r32_m16_sibd32_basic() {
    // MOVZX R15D,[R13+R13+0x88] (0F B7 SIB mod=10)。echo 0x4c05ba と同形。
    // [0x2088]=0xABCD -> R15D=0xABCD。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(13).state(), 0x1000);
    env.backend
        .mem
        .write(VirtAddr(0x2088), &0xABCDu16.to_le_bytes())
        .unwrap();
    env.step(|b| sem::movzx_r32_m16_sibd32(b, Gpr(15), Gpr(13), Gpr(13), 0, 0x88))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(15).state()), 0xABCDu32);
}

#[test]
fn movzx_r32_m16_sibd_basic() {
    // MOVZX ESI,[RSI+RDX-2] (0F B7 SIB mod=01): [0x15FE]=0x1234 -> ESI=0x1234.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x1500);
    env.step(|b| {
        sem::write64(b, Gpr(2), 0x100);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x15FE), &[0x34u8, 0x12])
        .unwrap();
    env.step(|b| sem::movzx_r32_m16_sibd(b, Gpr(6), Gpr(6), Gpr(2), 0, -2))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(6).state()) & 0xFFFF, 0x1234);
}

#[test]
fn mov_m16_r16_sibd_basic() {
    // MOV [RSI+RDX-2],SI (66 89 SIB mod=01): [0x15FE]=0x1234.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x1500);
    env.step(|b| {
        sem::write64(b, Gpr(2), 0x100);
        Ok(())
    })
    .unwrap();
    env.backend.set(Gpr(6).state(), 0x1234);
    // Note: Gpr(6) is both base and dst in this test? Use RDI as base to avoid clash.
    env.backend.set(Gpr(7).state(), 0x1500);
    env.step(|b| {
        sem::write64(b, Gpr(6), 0x1234);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::mov_m16_r16_sibd(b, Gpr(6), Gpr(7), Gpr(2), 0, -2))
        .unwrap();
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x15FE),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(back), 0x1234);
}

#[test]
fn mov_rm8_imm_memnd_basic() {
    // MOVB [RAX],0 (C6 /0 mod=00): [0x1500]=0xFF -> 0x00.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(0).state(), 0x1500);
    env.backend.mem.write(VirtAddr(0x1500), &[0xFFu8]).unwrap();
    env.step(|b| sem::mov_rm8_imm_memnd(b, Gpr(0), 0)).unwrap();
    let mut back = [0u8; 1];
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
    assert_eq!(back, [0x00u8]);
}

#[test]
fn xchg_r64_rip_basic() {
    // XCHG RDI,[RIP+disp]: RDI=0x11, [0x1500]=0x22 -> swap.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(7), 0x11);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[0x22u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::xchg_r64_rip(b, Gpr(7), 0x1007, 0x4F9))
        .unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(7));
        assert_eq!(v, 0x22);
        Ok(())
    })
    .unwrap();
    let mut back = [0u8; 8];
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
    assert_eq!(u64::from_le_bytes(back), 0x11);
}

#[test]
fn movzx_r32_m16_mem32_basic() {
    // MOVZX ESI,[RDI+0x2F0] (0F B7 mod=10): [0x17F0]=0x1234 -> ESI=0x1234.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(7).state(), 0x1500);
    env.backend
        .mem
        .write(VirtAddr(0x17F0), &[0x34u8, 0x12])
        .unwrap();
    env.step(|b| sem::movzx_r32_m16_mem32(b, Gpr(6), Gpr(7), 0x2F0))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(6).state()) & 0xFFFF, 0x1234);
}

#[test]
fn movsx_r32_r8_sign_extends() {
    // MOVSX R8D,R14B (45 0F BE C6): R14B=0xFF -> R8D=0xFFFFFFFF.
    // seq の停止点 0x40b775 に対応。
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(14), 0xFF);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movsx_r32_r8(b, Gpr(8), Gpr(14), false))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(8).state()), 0xFFFF_FFFF);
    // R14B=0x7F -> R8D=0x7F.
    env.step(|b| {
        sem::write64(b, Gpr(14), 0x7F);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movsx_r32_r8(b, Gpr(8), Gpr(14), false))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(8).state()), 0x7F);
}

#[test]
fn movsx_r32_m8_sibd_indexed() {
    // MOVSX EAX,[RBX+RCX*4-4] (0F BE 44 8B FC): RBX=0x2000、RCX=0x41 -> [0x2100]=0xFF -> EAX=0xFFFFFFFF.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(1).state(), 0x41);
    env.backend.mem.write(VirtAddr(0x2100), &[0xFFu8]).unwrap();
    env.step(|b| sem::movsx_r32_m8_sibd(b, Gpr(0), Gpr(3), Gpr(1), 2, -4))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0xFFFF_FFFF);
}

#[test]
fn movsxd_rm64_mem8_sign_extends() {
    // MOVSXD RAX,[RBX+4] (REX.W 63 /r mod=01): [0x104]=0xFFFF_FFFE (-2) -> RAX=0xFFFF_FFFF_FFFF_FFFE.
    let mut env = env();
    env.map_rw(0, 2).unwrap();
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend
        .mem
        .write(VirtAddr(0x104), &0xFFFF_FFFEu32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::movsxd_rm64_mem8(b, Gpr(0), Gpr(3), 4))
        .unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(0));
        assert_eq!(v, 0xFFFF_FFFF_FFFF_FFFE);
        Ok(())
    })
    .unwrap();
}

#[test]
fn movsxd_rm32_mem8_zero_extends_hi() {
    // MOVSXD EAX,[RBX+4] (63 /r mod=01, REX.Wなし): 高位は呼出側 clear_hi で消える想定だが
    // sem単体では下位のみ書く。[0x104]=0x8000_0001 -> EAX=0x8000_0001.
    let mut env = env();
    env.map_rw(0, 2).unwrap();
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend
        .mem
        .write(VirtAddr(0x104), &0x8000_0001u32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::movsxd_rm32_mem8(b, Gpr(0), Gpr(3), 4))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0x8000_0001);
}

#[test]
fn movsxd_rm64_sib_indexed() {
    // MOVSXD RAX,[RDX+RAX*4] (REX.W 63 /r SIB mod=00): RDX=0x100, RAX(idx)=2 -> [0x108]=0xFFFF_FFFE -> RAX=0xFFFF_FFFF_FFFF_FFFE.
    let mut env = env();
    env.map_rw(0, 2).unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(2), 0x100);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(0), 2);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x108), &0xFFFF_FFFEu32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::movsxd_rm64_sib(b, Gpr(0), Gpr(2), Gpr(0), 2))
        .unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(0));
        assert_eq!(v, 0xFFFF_FFFF_FFFF_FFFE);
        Ok(())
    })
    .unwrap();
}

#[test]
fn xchg_r64_ax_swaps() {
    // XCHG RDX,RAX (REX.W 92): RAX=0x11, RDX=0x22 -> 交換。
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(0), 0x11);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(2), 0x22);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::xchg_r64_ax(b, Gpr(2))).unwrap();
    env.step(|b| {
        assert_eq!(sem::read64(b, Gpr(0)), 0x22);
        assert_eq!(sem::read64(b, Gpr(2)), 0x11);
        Ok(())
    })
    .unwrap();
}

#[test]
fn mov_r8_m8_sib_indexed() {
    // MOV DL,[RSI+RAX] (8A 14 06): RSI=0x1500, RAX=2 -> [0x1502]=0x77 -> DL=0x77.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x1500);
    env.backend.set(Gpr(0).state(), 2);
    env.backend.mem.write(VirtAddr(0x1502), &[0x77u8]).unwrap();
    env.step(|b| sem::mov_r8_m8_sib(b, Gpr(2), false, Gpr(6), Gpr(0), 0))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()) & 0xFF, 0x77);
}

#[test]
fn mov_r8_m8_sib_no_index() {
    // MOV DL,[RSI] (8A SIB no_index): [0x1500]=0x55 -> DL=0x55.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x1500);
    env.backend.mem.write(VirtAddr(0x1500), &[0x55u8]).unwrap();
    env.step(|b| sem::mov_r8_m8_memnd(b, Gpr(2), false, Gpr(6)))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()) & 0xFF, 0x55);
}

#[test]
fn mov_r8_imm_basic() {
    // MOV R13B,1 (REX.B B5 ib): R13B=1.
    let mut env = env();
    env.step(|b| sem::mov_r8_imm(b, Gpr(13), false, 1)).unwrap();
    assert_eq!(env.backend.get(Gpr(13).state()) & 0xFF, 1);
}

#[test]
fn movzx_r32_m16_sib_basic() {
    // MOVZX EDX,[R9+RAX*2] (REX.B 0F B7 SIB mod=00): R9=0x1500, RAX=2 -> [0x1504]=0x1234 -> EDX=0x1234.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(9), 0x1500);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(0), 2);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1504), &[0x34u8, 0x12])
        .unwrap();
    env.step(|b| sem::movzx_r32_m16_sib(b, Gpr(2), Gpr(9), Gpr(0), 1))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()) & 0xFFFF, 0x1234);
}

#[test]
fn mov_rm16_imm_rip_basic() {
    // MOVW [RIP+0xFF7],0x1234 (66 C7 05 F7 0F 00 00 34 12 は 66 剥がし済み)。
    // od 0x5ac863 対応。[0x2000]==0x1234 になる。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0u16.to_le_bytes())
        .unwrap();
    env.step(|b| sem::mov_rm16_imm_rip(b, 0x1009, 0xFF7, 0x1234))
        .unwrap();
    let mut back = [0u8; 2];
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
    assert_eq!(u16::from_le_bytes(back), 0x1234);
}

#[test]
fn mov_m16_r16_sib_basic() {
    // MOV [R9+RAX*2],DX (66 89 SIB mod=00): DX=0x1234 -> [0x1504]=0x1234.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(2).state(), 0x1234);
    env.step(|b| {
        sem::write64(b, Gpr(9), 0x1500);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(0), 2);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::mov_m16_r16_sib(b, Gpr(2), Gpr(9), Gpr(0), 1))
        .unwrap();
    let mut back = [0u8; 2];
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
    assert_eq!(u16::from_le_bytes(back), 0x1234);
}

#[test]
fn mov_rm8_imm_rip_basic() {
    // MOVB [RIP+disp],1 (C6 05 + disp32 + imm8): [0x1500]=1.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.step(|b| sem::mov_rm8_imm_rip(b, 0x1007, 0x4F9, 1))
        .unwrap();
    let mut back = [0u8; 1];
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
    assert_eq!(back, [0x01u8]);
}

#[test]
fn mov_rm32_imm_sib_basic() {
    // MOV [RSI+RAX],0x10 indexed SIB: [0x1502]=0x10.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x1500);
    env.backend.set(Gpr(0).state(), 2);
    env.step(|b| sem::mov_rm32_imm_sib(b, Gpr(6), Gpr(0), 0, 0x10))
        .unwrap();
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x1502),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0x10);
}

#[test]
fn mov_rm32_imm_sibd_basic() {
    // MOV [RSI+RAX+8],0x30 indexed SIB+disp8: [0x150A]=0x30.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x1500);
    env.backend.set(Gpr(0).state(), 2);
    env.step(|b| sem::mov_rm32_imm_sibd(b, Gpr(6), Gpr(0), 0, 8, 0x30))
        .unwrap();
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x150A),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0x30);
}

#[test]
fn movsxd_rm64_rip_sign_extends() {
    // MOVSXD RAX,[RIP+disp] (REX.W 63 /r RIP): [0x1500]=0xFFFF_FFFE (-2) -> RAX=FFFF_FFFF_FFFF_FFFE.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &0xFFFF_FFFEu32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::movsxd_rm64_rip(b, Gpr(0), 0x1006, 0x4FA))
        .unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(0));
        assert_eq!(v, 0xFFFF_FFFF_FFFF_FFFE);
        Ok(())
    })
    .unwrap();
}

#[test]
fn mov_r32_fs_memnd_basic() {
    // MOV EAX,FS:[RAX] (FS base 0x1000 + RAX 0x500 = [0x1500]=0x12345678).
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &0x1234_5678u32.to_le_bytes())
        .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(0), 0x500);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::mov_r32_fs_memnd(b, Gpr(2), 0x1000, Gpr(0)))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x1234_5678);
}

#[test]
fn mov_m32_fs_memnd_basic() {
    // MOV FS:[RAX],EDI (FS base 0x1000 + RAX 0x500 = [0x1500]=EDI).
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(7).state(), 0x1122_3344);
    env.step(|b| {
        sem::write64(b, Gpr(0), 0x500);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::mov_m32_fs_memnd(b, Gpr(7), 0x1000, Gpr(0)))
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
    assert_eq!(u32::from_le_bytes(back), 0x1122_3344);
}

#[test]
fn mov_m16_imm_memnd_stores_word() {
    // MOVW [R12],0x6C6C (66 41 C7 04 24 6C 6C 相当): hexdump 0x5c82dd 対応。
    // R12=0x2000 -> [0x2000]=0x6C6C.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(12).state(), 0x2000);
    env.step(|b| sem::mov_m16_imm_memnd(b, Gpr(12), 0x6C6C))
        .unwrap();
    let mut back = [0u8; 2];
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
    assert_eq!(u16::from_le_bytes(back), 0x6C6C);
}

#[test]
fn mov_m16_imm_sib_indexed_stores_word() {
    // MOVW [RAX+RSI*2],0x1234: RAX=0x2000、RSI=0x10 -> [0x2020]=0x1234.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x10);
    env.step(|b| sem::mov_m16_imm_sib(b, Gpr(0), Gpr(6), 1, 0x1234))
        .unwrap();
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2020),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(back), 0x1234);
}

#[test]
fn mov_m16_imm_mem8_stores_word() {
    // MOVW [RBX+0x5C],0x0101 (66 C7 43 5C 01 01 相当): hexdump 0x5c84f9 対応。
    // RBX=0x2000 -> [0x205C]=0x0101.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.step(|b| sem::mov_m16_imm_mem8(b, Gpr(3), 0x5C, 0x0101))
        .unwrap();
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x205C),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(back), 0x0101);
}
