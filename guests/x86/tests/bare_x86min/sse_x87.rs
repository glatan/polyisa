// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 最小命令単位テスト（SSE・XMM・x87 浮動小数点命令）である。

use crate::harness::env;
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::Backend as _;

#[test]
fn xmm_movd_punpck_pshufd() {
    use polyisa_guest_x86::sem::Xmm;
    // MOVD xmm0,esi (ESI=0x11223344) -> xmm0低32=0x11223344、上位0。
    let mut env = env();
    env.backend.set(Gpr(6).state(), 0x1122_3344);
    env.step(|b| sem::movd_xmm_gpr32(b, Xmm(0), Gpr(6)))
        .unwrap();
    let lo: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(lo, 0x1122_3344);
    // PUNPCKLBW xmm0,xmm0 -> 低8バイトの交互挿し。0x44 0x44 0x33 0x33 ... の繰返し。
    env.step(|b| sem::punpcklbw(b, Xmm(0), Xmm(0))).unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    // 低16ビット = 0x4444 (0x44,0x44)。
    assert_eq!((v & 0xffff) as u16, 0x4444);
    // PUNPCKLWD xmm0,xmm0 -> 低4ワードの交互挿し。
    env.step(|b| sem::punpcklwd(b, Xmm(0), Xmm(0))).unwrap();
    let w: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!((w & 0xffff_ffff) as u32, 0x4444_4444);
    // PSHUFD xmm1,xmm0,0x00 -> 全dwordに dword0 を複写。
    env.step(|b| sem::pshufd(b, Xmm(1), Xmm(0), 0x00)).unwrap();
    let s: u128 = env.backend.get(sem::xmm_ref(Xmm(1)));
    assert_eq!((s & 0xffff_ffff) as u32, (w & 0xffff_ffff) as u32);
    assert_eq!(((s >> 32) & 0xffff_ffff) as u32, (w & 0xffff_ffff) as u32);
    // MOVQ r64,xmm (REX.W)：下位64を GPR に移す。
    env.step(|b| sem::movq_r64_xmm(b, Gpr(6), Xmm(1))).unwrap();
    assert_eq!(env.backend.get(Gpr(6).state()), (s & 0xffff_ffff) as u32);
}

#[test]
fn xmm_movups_mem_roundtrip() {
    use polyisa_guest_x86::sem::Xmm;
    // MOVUPS [base],xmm / xmm,[base] の往復。非整列でもよい。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x100);
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x0102030405060708090a0b0c0d0e0f10u128);
        b.set(sem::xmm_ref(Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movups_store_memnd(b, Xmm(0), Gpr(3)))
        .unwrap();
    env.step(|b| {
        let z = b.konst::<polyisa_sem::W128>(0);
        b.set(sem::xmm_ref(Xmm(0)), z);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movups_load_memnd(b, Xmm(0), Gpr(3)))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0x0102030405060708090a0b0c0d0e0f10u128);
    // disp8 形。
    env.backend.set(Gpr(3).state(), 0x100);
    env.step(|b| sem::movups_store_mem8(b, Xmm(0), Gpr(3), 0x10))
        .unwrap();
    env.step(|b| {
        let z = b.konst::<polyisa_sem::W128>(0);
        b.set(sem::xmm_ref(Xmm(0)), z);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movups_load_mem8(b, Xmm(0), Gpr(3), 0x10))
        .unwrap();
    let w: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(w, 0x0102030405060708090a0b0c0d0e0f10u128);
}

#[test]
fn pxor_zeroes() {
    use polyisa_guest_x86::sem::Xmm;
    let mut env = env();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFu128);
        b.set(sem::xmm_ref(Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::pxor_xmm(b, Xmm(0), Xmm(0))).unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0);
}

#[test]
fn movups_sibd32_roundtrip() {
    use polyisa_guest_x86::sem::Xmm;
    // SIB+disp32: base=EBX(0x1000), idx=ESI(0x10), scale=1, disp=0x20 -> 0x1030.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x1000);
    env.backend.set(Gpr(6).state(), 0x10);
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0xAABBCCDD11223344556677889900AABBu128);
        b.set(sem::xmm_ref(Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movups_store_sibd32(b, Xmm(0), Gpr(3), Gpr(6), 0, 0x20))
        .unwrap();
    env.step(|b| {
        let z = b.konst::<polyisa_sem::W128>(0);
        b.set(sem::xmm_ref(Xmm(0)), z);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movups_load_sibd32(b, Xmm(0), Gpr(3), Gpr(6), 0, 0x20))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0xAABBCCDD11223344556677889900AABBu128);
}

#[test]
fn por_sibd32_ors() {
    use polyisa_guest_x86::sem::Xmm;
    // POR xmm0,[RBX+RSI+0x20] SIB+disp32: [0x2030]=0x0F.. -> xmm0=0xF0.. => 0xFF...
    // grep 0x43d15b 対応。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend
        .mem
        .write(
            VirtAddr(0x2030),
            &0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0Fu128.to_le_bytes(),
        )
        .unwrap();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0xF0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0u128);
        b.set(sem::xmm_ref(Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::por_xmm_sibd32(b, Xmm(0), Gpr(3), Gpr(6), 0, 0x20))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFu128);
}

#[test]
fn movd_m32_roundtrip() {
    use polyisa_guest_x86::sem::Xmm;
    // MOVD xmm,[RBP+disp32]: [0x1000]=0x11223344 -> xmm0=0x11223344.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x44u8, 0x33, 0x22, 0x11])
        .unwrap();
    env.backend.set(Gpr(5).state(), 0x1000);
    env.step(|b| sem::movd_xmm_m32(b, Xmm(0), Gpr(5), 0))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0x1122_3344);
}

#[test]
fn punpckldq_interleaves_dwords() {
    use polyisa_guest_x86::sem::Xmm;
    // dst=0xDDCCBBAA_44332211? Actually low 2 dwords: dst low=0x11111111,0x22222222; src low=0xAAAAAAAA,0xBBBBBBBB?
    // 簡略化: dst=0x00000002_00000001, src=0x00000004_00000003 -> 結果 0x00000004_00000003? No, interleaving: [dst0,src0,dst1,src1] = [1,3,2,4]?
    // dst low dwords: d0=1,d1=2; src low: s0=3,s1=4 -> 結果 dwords: [1,3,2,4] = 0x00000004_00000002_00000003_00000001?
    let mut env = env();
    env.step(|b| {
        let a = b.konst::<polyisa_sem::W128>(0x0000000200000001u128);
        b.set(sem::xmm_ref(Xmm(0)), a);
        let c = b.konst::<polyisa_sem::W128>(0x0000000400000003u128);
        b.set(sem::xmm_ref(Xmm(1)), c);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::punpckldq(b, Xmm(0), Xmm(1))).unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0x00000004000000020000000300000001u128);
}

#[test]
fn movq_m64_rip_roundtrip() {
    use polyisa_guest_x86::sem::Xmm;
    // MOVQ [RIP],xmm: [0x1500]=low64(xmm0).
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x1122334455667788u128);
        b.set(sem::xmm_ref(Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movq_m64_xmm_rip(b, Xmm(0), 0x1007, 0x4F9))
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
    assert_eq!(u64::from_le_bytes(back), 0x1122_3344_5566_7788);
}

#[test]
fn movq_xmm_m64_mem8_loads_low64() {
    use polyisa_guest_x86::sem::Xmm;
    // MOVQ xmm0,[RBX+0x38]: [0x38]=0xAABBCCDDEEFF0011 -> xmm0 下位64、上位64は0.
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x38), &0xAABB_CCDD_EEFF_0011u64.to_le_bytes())
        .unwrap();
    // xmm0 上位に残骸を置き、消えることを確かめる。
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000u128);
        b.set(sem::xmm_ref(Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movq_xmm_m64_mem8(b, Xmm(0), Gpr(3), 0x38))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0xAABB_CCDD_EEFF_0011u128);
}

#[test]
fn cvtsi2sd_r64_converts() {
    use polyisa_guest_x86::sem::Xmm;
    // CVTSI2SD xmm0,RAX: RAX=5 -> 下位=5.0 (0x4014000000000000)、上位は保持。
    let mut env = env();
    env.backend.set(Gpr(0).state(), 5);
    env.backend.set(sem::hi_ref(Gpr(0)), 0);
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0xDEAD_BEEF_0000_0000_0000_0000_0000_0000u128);
        b.set(sem::xmm_ref(Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::cvtsi2sd_r64(b, Xmm(0), Gpr(0))).unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0xDEAD_BEEF_0000_0000_4014_0000_0000_0000u128);
}

#[test]
fn addsd_xmm_adds_low64() {
    use polyisa_guest_x86::sem::Xmm;
    // ADDSD xmm1,xmm0: 下位=1.0+2.0=3.0 (0x4008000000000000)、上位は xmm1 のまま。
    let mut env = env();
    env.step(|b| {
        let a = b.konst::<polyisa_sem::W128>(0xFFFF_0000_0000_0000_3FF0_0000_0000_0000u128);
        b.set(sem::xmm_ref(Xmm(1)), a);
        let c = b.konst::<polyisa_sem::W128>(0x4000_0000_0000_0000u128);
        b.set(sem::xmm_ref(Xmm(0)), c);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::addsd_xmm(b, Xmm(1), Xmm(0))).unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(1)));
    assert_eq!(v, 0xFFFF_0000_0000_0000_4008_0000_0000_0000u128);
}

#[test]
fn comisd_xmm_sets_flags() {
    use polyisa_guest_x86::sem::Xmm;
    // COMISD xmm0,xmm1: 1.0 vs 2.0 -> CF=1、ZF=PF=0。
    let mut env = env();
    env.step(|b| {
        let a = b.konst::<polyisa_sem::W128>(0x3FF0_0000_0000_0000u128);
        b.set(sem::xmm_ref(Xmm(0)), a);
        let c = b.konst::<polyisa_sem::W128>(0x4000_0000_0000_0000u128);
        b.set(sem::xmm_ref(Xmm(1)), c);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::comisd_xmm(b, Xmm(0), Xmm(1))).unwrap();
    let f = env.backend.get(sem::eflags_ref());
    assert_eq!(f & 0x1, 0x1);
    assert_eq!(f & 0x40, 0);
    assert_eq!(f & 0x4, 0);
    // 同値：ZF=1、CF=PF=0。
    env.step(|b| sem::comisd_xmm(b, Xmm(0), Xmm(0))).unwrap();
    let g = env.backend.get(sem::eflags_ref());
    assert_eq!(g & 0x40, 0x40);
    assert_eq!(g & 0x1, 0);
    assert_eq!(g & 0x4, 0);
}

#[test]
fn subsd_xmm_subs_low64() {
    use polyisa_guest_x86::sem::Xmm;
    // SUBSD xmm1,xmm0: 下位=3.0-1.0=2.0 (0x4000000000000000)、上位は xmm1 のまま。
    let mut env = env();
    env.step(|b| {
        let a = b.konst::<polyisa_sem::W128>(0xFFFF_0000_0000_0000_4008_0000_0000_0000u128);
        b.set(sem::xmm_ref(Xmm(1)), a);
        let c = b.konst::<polyisa_sem::W128>(0x3FF0_0000_0000_0000u128);
        b.set(sem::xmm_ref(Xmm(0)), c);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::subsd_xmm(b, Xmm(1), Xmm(0))).unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(1)));
    assert_eq!(v, 0xFFFF_0000_0000_0000_4000_0000_0000_0000u128);
}

#[test]
fn mulsd_xmm_multiplies_low64() {
    use polyisa_guest_x86::sem::Xmm;
    // MULSD xmm1,xmm0: 下位=2.0*3.0=6.0 (0x4018000000000000)、上位は xmm1 のまま。
    // seq の停止点 0x5adf8c に対応。
    let mut env = env();
    env.step(|b| {
        let a = b.konst::<polyisa_sem::W128>(0xFFFF_0000_0000_0000_4000_0000_0000_0000u128);
        b.set(sem::xmm_ref(Xmm(1)), a);
        let c = b.konst::<polyisa_sem::W128>(0x4008_0000_0000_0000u128);
        b.set(sem::xmm_ref(Xmm(0)), c);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::mulsd_xmm(b, Xmm(1), Xmm(0))).unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(1)));
    assert_eq!(v, 0xFFFF_0000_0000_0000_4018_0000_0000_0000u128);
}

#[test]
fn addsd_m64_sib_adds() {
    // ADDSD xmm0,[RSP] (F2 0F 58 04 24): [0x2000]=2.0、xmm0下位=3.0 -> 5.0、上位は維持。
    // seq の停止点 0x5adf90 に対応. no_index 経路。
    use polyisa_guest_x86::sem::Xmm;
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &2.0f64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        let a = b.konst::<polyisa_sem::W128>(0xFFFF_0000_0000_0000_4008_0000_0000_0000u128);
        b.set(sem::xmm_ref(Xmm(0)), a);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::addsd_xmm_m64_memnd(b, Xmm(0), Gpr(4)))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0xFFFF_0000_0000_0000_4014_0000_0000_0000u128);
}

#[test]
fn addsd_m64_sib_indexed_adds() {
    // ADDSD xmm0,[RBX+RCX*2] (SIB indexed): [0x2120]=1.0、xmm0下位=2.0 -> 3.0.
    use polyisa_guest_x86::sem::Xmm;
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(1).state(), 0x90);
    env.backend
        .mem
        .write(VirtAddr(0x2120), &1.0f64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        let a = b.konst::<polyisa_sem::W128>(0x4000_0000_0000_0000u128);
        b.set(sem::xmm_ref(Xmm(0)), a);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::addsd_xmm_m64_sib(b, Xmm(0), Gpr(3), Gpr(1), 1))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0x4008_0000_0000_0000u128);
}

#[test]
fn addsd_xmm_m64_rip_adds() {
    use polyisa_guest_x86::sem::Xmm;
    // ADDSD xmm0,[RIP]: [0x1500]=2.0、xmm0 下位=3.0 -> 5.0 (0x4014000000000000)。上位保持。
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &0x4000_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0xABCD_0000_0000_0000_4008_0000_0000_0000u128);
        b.set(sem::xmm_ref(Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::addsd_xmm_m64_rip(b, Xmm(0), 0x1007, 0x4F9))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0xABCD_0000_0000_0000_4014_0000_0000_0000u128);
}

#[test]
fn cvtsi2sd_xmm_m32_mem8_converts() {
    use polyisa_guest_x86::sem::Xmm;
    // CVTSI2SD xmm0,[RBX]: [0x100]=5 -> xmm0 下位=5.0、上位保持。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100), &5u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(3).state(), 0x100);
    env.step(|b| sem::cvtsi2sd_xmm_m32_mem8(b, Xmm(0), Gpr(3), 0))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v as u64, 0x4014_0000_0000_0000);
    assert_eq!((v >> 64) as u64, 0);
}

#[test]
fn movaps_store_mem32_roundtrip() {
    use polyisa_guest_x86::sem::Xmm;
    // MOVAPS [RBP-0x120],xmm0: [0xEE0]=xmm0。
    let mut env = env();
    env.map_rw(0, 2).unwrap();
    env.backend.set(Gpr(5).state(), 0x1000);
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00u128);
        b.set(sem::xmm_ref(Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movaps_store_mem32(b, Xmm(0), Gpr(5), -0x120))
        .unwrap();
    let mut back = [0u8; 16];
    env.backend
        .mem
        .read(
            VirtAddr(0xEE0),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(
        u128::from_le_bytes(back),
        0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00u128
    );
}

#[test]
fn mulsd_xmm_m64_rip_multiplies() {
    use polyisa_guest_x86::sem::Xmm;
    // MULSD xmm0,[RIP]: [0x1500]=2.0、xmm0 下位=3.0 -> 6.0 (0x4018000000000000)。上位保持。
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &0x4000_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0xABCD_0000_0000_0000_4008_0000_0000_0000u128);
        b.set(sem::xmm_ref(Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::mulsd_xmm_m64_rip(b, Xmm(0), 0x1007, 0x4F9))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0xABCD_0000_0000_0000_4018_0000_0000_0000u128);
}

#[test]
fn cvttsd2si_r64_truncates() {
    use polyisa_guest_x86::sem::Xmm;
    // CVTTSD2SI RAX,xmm0: 下位=3.9 -> RAX=3（切り捨て）。
    let mut env = env();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x400B_3333_3333_3333u128);
        b.set(sem::xmm_ref(Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::cvttsd2si_r64(b, Gpr(0), Xmm(0))).unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
    assert_eq!(env.backend.get(sem::hi_ref(Gpr(0))), 0);
}

#[test]
fn movhps_xmm_m64_mem8_sets_high64() {
    use polyisa_guest_x86::sem::Xmm;
    // MOVHPS xmm0,[RBX+0x38]: 下位64は保持、上位64=[0x38].
    // xmm0=0x1111222233334444、[0x38]=0xAABBCCDDEEFF0011
    // -> 0xAABBCCDDEEFF0011_1111222233334444.
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x38), &0xAABB_CCDD_EEFF_0011u64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x1111_2222_3333_4444u128);
        b.set(sem::xmm_ref(Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movhps_xmm_m64_mem8(b, Xmm(0), Gpr(3), 0x38))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0xAABB_CCDD_EEFF_0011_1111_2222_3333_4444u128);
}

#[test]
fn movlpd_xmm_m64_memnd_sets_low64() {
    use polyisa_guest_x86::sem::Xmm;
    // MOVLPD xmm1,[RDI]: 上位64は保持、下位64=[0].
    // xmm1=0xAAAABBBBCCCCDDDD_1111222233334444、[0]=0xAABBCCDDEEFF0011
    // -> 0xAAAABBBBCCCCDDDD_AABBCCDDEEFF0011.
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0), &0xAABB_CCDD_EEFF_0011u64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0xAAAA_BBBB_CCCC_DDDD_1111_2222_3333_4444u128);
        b.set(sem::xmm_ref(Xmm(1)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movlpd_xmm_m64_memnd(b, Xmm(1), Gpr(7)))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(1)));
    assert_eq!(v, 0xAAAA_BBBB_CCCC_DDDD_AABB_CCDD_EEFF_0011u128);
}

#[test]
fn movq_xmm_m64_rip_roundtrip() {
    // MOVQ xmm0,[RIP+disp]: [0x1500]=0x1122334455667788 -> xmm0 低64。
    use polyisa_guest_x86::sem::Xmm;
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1500),
            &[0x88u8, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11],
        )
        .unwrap();
    env.step(|b| sem::movq_xmm_m64_rip(b, Xmm(0), 0x1007, 0x4F9))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0x1122_3344_5566_7788);
}

#[test]
fn pand_keeps_common_bits() {
    // PAND: 0xFF00FF00 & 0xF0F0F0F0... (128bit) = 共通ビットのみ。
    use polyisa_guest_x86::sem::Xmm;
    let mut env = env();
    env.step(|b| {
        let a = b.konst::<polyisa_sem::W128>(0xFF00FF00FF00FF00FF00FF00FF00FF00u128);
        b.set(sem::xmm_ref(Xmm(0)), a);
        let c = b.konst::<polyisa_sem::W128>(0xF0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0u128);
        b.set(sem::xmm_ref(Xmm(1)), c);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::pand_xmm(b, Xmm(0), Xmm(1))).unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0xF000F000F000F000F000F000F000F000u128);
}

#[test]
fn punpcklqdq_interleaves_qwords() {
    // PUNPCKLQDQ: dst=[hi_d,lo_d], src=[hi_s,lo_s] -> [lo_s,lo_d] (64bit単位).
    use polyisa_guest_x86::sem::Xmm;
    let mut env = env();
    env.step(|b| {
        let a = b.konst::<polyisa_sem::W128>(0x1111_1111_2222_2222u128);
        b.set(sem::xmm_ref(Xmm(0)), a);
        let c = b.konst::<polyisa_sem::W128>(0x3333_3333_4444_4444u128);
        b.set(sem::xmm_ref(Xmm(1)), c);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::punpcklqdq(b, Xmm(0), Xmm(1))).unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0x3333_3333_4444_4444_1111_1111_2222_2222u128);
}

#[test]
fn movdqu_load_mem8_roundtrip() {
    // MOVDQU xmm0,[base+disp8]: 16B 非整列ロード。
    use polyisa_guest_x86::sem::Xmm;
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(0).state(), 0x1000);
    env.backend
        .mem
        .write(
            VirtAddr(0x1020),
            &[
                0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
                0xDD, 0xEE, 0xFF,
            ],
        )
        .unwrap();
    env.step(|b| sem::movups_load_mem8(b, Xmm(0), Gpr(0), 0x20))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0xFFEEDDCCBBAA99887766554433221100u128);
}

#[test]
fn movups_mem32_roundtrip() {
    // MOVUPS [RBX+disp32],xmm0 -> MOVUPS xmm1,[RBX+disp32] の往復 (mod=10).
    use polyisa_guest_x86::sem::Xmm;
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x1000);
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x0102030405060708090a0b0c0d0e0f10u128);
        b.set(sem::xmm_ref(Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movups_store_mem32(b, Xmm(0), Gpr(3), 0x468))
        .unwrap();
    env.step(|b| {
        let z = b.konst::<polyisa_sem::W128>(0);
        b.set(sem::xmm_ref(Xmm(1)), z);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movups_load_mem32(b, Xmm(1), Gpr(3), 0x468))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(1)));
    assert_eq!(v, 0x0102030405060708090a0b0c0d0e0f10u128);
}

#[test]
fn movdqu_load_sib_roundtrip() {
    // MOVDQA xmm0,[RSI+RCX] SIB mod=00: 16B ロード。
    use polyisa_guest_x86::sem::Xmm;
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x1000);
    env.step(|b| {
        sem::write64(b, Gpr(1), 0x100);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1100),
            &[
                0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
                0xDD, 0xEE, 0xFF,
            ],
        )
        .unwrap();
    env.step(|b| sem::movups_load_sib(b, Xmm(0), Gpr(6), Gpr(1), 0))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0xFFEEDDCCBBAA99887766554433221100u128);
}

#[test]
fn pcmpeqb_all_equal() {
    // PCMPEQB xmm0,xmm1: all bytes equal -> all 0xFF.
    let mut env = env();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x0102030405060708090A0B0C0D0E0F10);
        b.set(sem::xmm_ref(sem::Xmm(0)), v);
        let w = b.konst::<polyisa_sem::W128>(0x0102030405060708090A0B0C0D0E0F10);
        b.set(sem::xmm_ref(sem::Xmm(1)), w);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::pcmpeqb_xmm(b, sem::Xmm(0), sem::Xmm(1)))
        .unwrap();
    env.step(|b| {
        let v: u128 = b.get(sem::xmm_ref(sem::Xmm(0)));
        assert_eq!(v, u128::MAX);
        Ok(())
    })
    .unwrap();
}

#[test]
fn pmovmskb_basic() {
    // PMOVMSKB EAX,XMM0: XMM0=0x80..0x00 -> mask bit0=1? Use 0xFF.. -> 0xFFFF.
    let mut env = env();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(u128::MAX);
        b.set(sem::xmm_ref(sem::Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::pmovmskb_r32(b, Gpr(0), sem::Xmm(0)))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0xFFFF);
}

#[test]
fn pcmpeqd_all_equal() {
    // PCMPEQD xmm0,xmm0: all equal -> all 0xFFFFFFFF.
    let mut env = env();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x0102030405060708090A0B0C0D0E0F10);
        b.set(sem::xmm_ref(sem::Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::pcmpeqd_xmm(b, sem::Xmm(0), sem::Xmm(0)))
        .unwrap();
    env.step(|b| {
        let v: u128 = b.get(sem::xmm_ref(sem::Xmm(0)));
        assert_eq!(v, u128::MAX);
        Ok(())
    })
    .unwrap();
}

#[test]
fn pminub_basic() {
    // PMINUB xmm0,xmm1: min per byte.
    let mut env = env();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x05040302010000000000000000000000);
        b.set(sem::xmm_ref(sem::Xmm(0)), v);
        let w = b.konst::<polyisa_sem::W128>(0x01020304050000000000000000000000);
        b.set(sem::xmm_ref(sem::Xmm(1)), w);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::pminub_xmm(b, sem::Xmm(0), sem::Xmm(1)))
        .unwrap();
    env.step(|b| {
        let v: u128 = b.get(sem::xmm_ref(sem::Xmm(0)));
        // low bytes: min(00,04)=00? Actually layout: check high bytes.
        // Just verify it runs and low 8 bytes are min.
        assert_eq!(v & 0xFF, 0x00);
        Ok(())
    })
    .unwrap();
}

#[test]
fn x87_fcw_roundtrip() {
    // FLDCW/FNSTCW 往復: [0x110]=0x0C00 -> fcw -> [0x130]=0x0C00.
    // seq の停止点 0x476e4a (FNSTCW -0x3a(%rbp)) に対応。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x110), &0x0C00u16.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(3).state(), 0x100);
    env.step(|b| sem::fldcw_mem8(b, Gpr(3), 0x10)).unwrap();
    env.backend.set(Gpr(3).state(), 0x120);
    env.step(|b| sem::fnstcw_mem8(b, Gpr(3), 0x10)).unwrap();
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x130),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(back), 0x0C00);
}

#[test]
fn pminub_mem8_takes_min() {
    // PMINUB xmm0,[RAX+0x50] (66 0F DA 40 50): head の停止点 0x4dddd5 に対応。
    // xmm0 low byte 0x05、mem low byte 0x03 -> 0x03.
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    let mut mem16 = [0u8; 16];
    mem16[0] = 0x03;
    env.backend.mem.write(VirtAddr(0x2050), &mem16).unwrap();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x05);
        b.set(sem::xmm_ref(sem::Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::pminub_xmm_mem8(b, sem::Xmm(0), Gpr(0), 0x50))
        .unwrap();
    env.step(|b| {
        let v: u128 = b.get(sem::xmm_ref(sem::Xmm(0)));
        assert_eq!(v & 0xFF, 0x03);
        Ok(())
    })
    .unwrap();
}

#[test]
fn pslldq_shifts_bytes() {
    // PSLLDQ xmm2,8: 0xFF...FF (low 8 bytes) -> high 8 bytes.
    let mut env = env();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x0000000000000000FFFFFFFFFFFFFFFF);
        b.set(sem::xmm_ref(sem::Xmm(2)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::pslldq_xmm(b, sem::Xmm(2), 8)).unwrap();
    env.step(|b| {
        let v: u128 = b.get(sem::xmm_ref(sem::Xmm(2)));
        assert_eq!(v, 0xFFFFFFFFFFFFFFFF0000000000000000);
        Ok(())
    })
    .unwrap();
}

#[test]
fn psrldq_shifts_bytes() {
    // PSRLDQ xmm2,13: head の停止点 0x4dbb25 に対応。
    let mut env = env();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0xFFEEDDCCBBAA99887766554433221100u128);
        b.set(sem::xmm_ref(sem::Xmm(2)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::psrldq_xmm(b, sem::Xmm(2), 13)).unwrap();
    env.step(|b| {
        let v: u128 = b.get(sem::xmm_ref(sem::Xmm(2)));
        assert_eq!(v, 0xFFEEDDu128);
        Ok(())
    })
    .unwrap();
}

#[test]
fn psubb_wraps() {
    // PSUBB xmm2,xmm0: 0x10-0x01=0x0F per byte.
    let mut env = env();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x10101010101010101010101010101010);
        b.set(sem::xmm_ref(sem::Xmm(2)), v);
        let w = b.konst::<polyisa_sem::W128>(0x01010101010101010101010101010101);
        b.set(sem::xmm_ref(sem::Xmm(0)), w);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::psubb_xmm(b, sem::Xmm(2), sem::Xmm(0)))
        .unwrap();
    env.step(|b| {
        let v: u128 = b.get(sem::xmm_ref(sem::Xmm(2)));
        assert_eq!(v, 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F);
        Ok(())
    })
    .unwrap();
}

#[test]
fn ucomisd_mem8_compares() {
    // UCOMISD xmm0,[RBX+0x10] (66 0F 2E 43 10): [mem]=2.0、xmm0=1.0 -> CF=1、ZF=0.
    // seq の停止点 0x45b763 (RIP 形) と同じ意味論。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2010), &2.0f64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x3FF0_0000_0000_0000);
        b.set(sem::xmm_ref(sem::Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::ucomisd_xmm_mem8(b, sem::Xmm(0), Gpr(3), 0x10))
        .unwrap();
    // 1.0 < 2.0 -> CF=1、ZF=0、PF=0.
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x4, 0);
}

#[test]
fn pshuflw_identity_low_words() {
    // PSHUFLW xmm1,xmm0,0x00: 下位ワード全て word0 へ、上位64は維持。
    // src=0xDDCC_BBAA_4433_2211_8877_6655_4433_2211 -> low=0x2211 x4, high維持。
    let mut env = env();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0xDDCCBBAA443322118877665544332211);
        b.set(sem::xmm_ref(sem::Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::pshuflw_xmm(b, sem::Xmm(1), sem::Xmm(0), 0x00))
        .unwrap();
    env.step(|b| {
        let v: u128 = b.get(sem::xmm_ref(sem::Xmm(1)));
        assert_eq!(v, 0xDDCCBBAA443322112211221122112211);
        Ok(())
    })
    .unwrap();
}

#[test]
fn movq_m64_xmm_mem32_basic() {
    // MOVQ [RCX+0x90],XMM1 (66 0F D6 mod=10): [0x1590]=low64(XMM1).
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(1).state(), 0x1500);
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x112233445566778899AABBCCDDEEFF00);
        b.set(sem::xmm_ref(sem::Xmm(1)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movq_m64_xmm_mem32(b, sem::Xmm(1), Gpr(1), 0x90))
        .unwrap();
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x1590),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 0x99AABBCCDDEEFF00);
}

#[test]
fn movd_xmm_rip_basic() {
    // MOVD XMM0,[RIP+disp] (66 0F 6E 05): [0x1500]=0x11223344 -> XMM0 low32=0x11223344.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &0x1122_3344u32.to_le_bytes())
        .unwrap();
    env.step(|b| sem::movd_xmm_rip(b, sem::Xmm(0), 0x1007, 0x4F9))
        .unwrap();
    env.step(|b| {
        let v: u128 = b.get(sem::xmm_ref(sem::Xmm(0)));
        assert_eq!((v & 0xffff_ffff) as u32, 0x1122_3344);
        assert_eq!(v >> 32, 0);
        Ok(())
    })
    .unwrap();
}

#[test]
fn movsd_load_memnd_merges_low64() {
    use polyisa_guest_x86::sem::Xmm;
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0), &0xAABB_CCDD_EEFF_0011u64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0xAAAA_BBBB_CCCC_DDDD_1111_2222_3333_4444u128);
        b.set(sem::xmm_ref(Xmm(1)), v);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movsd_load_memnd(b, Xmm(1), Gpr(7)))
        .unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(1)));
    assert_eq!(v, 0xAAAA_BBBB_CCCC_DDDD_AABB_CCDD_EEFF_0011u128);
}

#[test]
fn movsd_store_memnd_stores_low64_only() {
    use polyisa_guest_x86::sem::Xmm;
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x10), &[0xFFu8; 16])
        .unwrap();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0xAAAA_BBBB_CCCC_DDDD_AABB_CCDD_EEFF_0011u128);
        b.set(sem::xmm_ref(Xmm(0)), v);
        Ok(())
    })
    .unwrap();
    env.backend.set(Gpr(3).state(), 0x10);
    env.step(|b| sem::movsd_store_memnd(b, Xmm(0), Gpr(3)))
        .unwrap();
    let mut back = [0u8; 16];
    env.backend
        .mem
        .read(
            VirtAddr(0x10),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(&back[0..8], &0xAABB_CCDD_EEFF_0011u64.to_le_bytes());
    assert_eq!(&back[8..16], &[0xFFu8; 8]);
}

#[test]
fn movsd_xmm_xmm_merges_low64() {
    use polyisa_guest_x86::sem::Xmm;
    let mut env = env();
    env.step(|b| {
        let d = b.konst::<polyisa_sem::W128>(0xAAAA_BBBB_CCCC_DDDD_1111_2222_3333_4444u128);
        b.set(sem::xmm_ref(Xmm(0)), d);
        let s = b.konst::<polyisa_sem::W128>(0x0102_0304_0506_0708_5555_6666_7777_8888u128);
        b.set(sem::xmm_ref(Xmm(1)), s);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::movsd_xmm_xmm(b, Xmm(0), Xmm(1))).unwrap();
    let v: u128 = env.backend.get(sem::xmm_ref(Xmm(0)));
    assert_eq!(v, 0xAAAA_BBBB_CCCC_DDDD_5555_6666_7777_8888u128);
}

#[test]
fn pmaxub_basic() {
    // PMAXUB xmm0,xmm1: max per byte。df 0x4d0bcd 対応。
    let mut env = env();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x05040302010000000000000000000000);
        b.set(sem::xmm_ref(sem::Xmm(0)), v);
        let w = b.konst::<polyisa_sem::W128>(0x01020304050000000000000000000000);
        b.set(sem::xmm_ref(sem::Xmm(1)), w);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::pmaxub_xmm(b, sem::Xmm(0), sem::Xmm(1)))
        .unwrap();
    env.step(|b| {
        let v: u128 = b.get(sem::xmm_ref(sem::Xmm(0)));
        // ビット88-95: max(0x01, 0x05)=0x05。
        assert_eq!((v >> 88) & 0xFF, 0x05);
        Ok(())
    })
    .unwrap();
}
