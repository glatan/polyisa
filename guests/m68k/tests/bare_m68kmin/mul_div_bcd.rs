// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! m68k 乗除算（MULU/MULS/DIVU/DIVS）と BCD 演算（ABCD/SBCD/NBCD）のテストである（C11・C12）。

use super::harness::{DRD, env_with_code, env_with_data};
use polyisa_engine::interp::InterpExit;
use polyisa_guest_m68k::Insn;
use polyisa_guest_m68k::ea;
use polyisa_guest_m68k::sem::{self, A, D, Usp};
use polyisa_mem::VirtAddr;
use polyisa_sem::Backend as _;

/// C11: mulu/muls/divu/divs。
// Ref: SPEC-M68K-PRM (Rev 1) §MULU/MULS/DIVU/DIVS.
#[test]
fn mul_div() {
    // mulu d0,d1: 0xC2C0。0x0003 × 0x0004 = 12、上位 word は無視。
    let mut env = env_with_code(&[0xC2C0]);
    env.backend.set(D(0).state(), 0xDEAD_0003);
    env.backend.set(D(1).state(), 0x0000_0004);
    env.step(|b| sem::exec(b, Insn::Mulu, 0xC2C0, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(1).state()), 12);

    // muls d0,d1: 0xC3C0。-1 × -1 = 1。
    let mut env = env_with_code(&[0xC3C0]);
    env.backend.set(D(0).state(), 0x0000_FFFF);
    env.backend.set(D(1).state(), 0xFFFF_FFFF);
    env.step(|b| sem::exec(b, Insn::Muls, 0xC3C0, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(1).state()), 1);

    // muls で負: -2 × 3 = -6 = 0xFFFF_FFFA → N=1。
    let mut env = env_with_code(&[0xC3C0]);
    env.backend.set(D(0).state(), 0x0000_FFFE);
    env.backend.set(D(1).state(), 0x0000_0003);
    env.step(|b| sem::exec(b, Insn::Muls, 0xC3C0, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(1).state()), 0xFFFF_FFFA);
    assert_eq!(env.backend.get(sem::ccr_ref()) & 0x08, 0x08);

    // divu d0,d1: 0x82C0。0x1000_0000 ÷ 0x1000 = 0x10000 → ovf。
    // ovf 規約: V=1, N=1, Z=0, Dn 不変。
    let mut env = env_with_code(&[0x82C0]);
    env.backend.set(D(0).state(), 0x0000_1000);
    env.backend.set(D(1).state(), 0x1000_0000);
    env.backend.set(sem::ccr_ref(), 0x1F);
    env.step(|b| sem::exec(b, Insn::Divu, 0x82C0, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(1).state()), 0x1000_0000);
    assert_eq!(env.backend.get(sem::ccr_ref()), 0x1A);

    // divu 商が 16bit を超えると ovf（Dn 不変）。次は正常系:
    // 100 ÷ 3 = 33 r 1 → d1 = 0x0001_0021。
    let mut env = env_with_code(&[0x82C0]);
    env.backend.set(D(0).state(), 3);
    env.backend.set(D(1).state(), 100);
    env.step(|b| sem::exec(b, Insn::Divu, 0x82C0, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(1).state()), 0x0001_0021);

    // divu 0: 例外ベクタ 5。
    let mut env = env_with_code(&[0x82C0]);
    env.backend.set(D(0).state(), 0);
    env.backend.set(D(1).state(), 100);
    let r = env.step(|b| sem::exec(b, Insn::Divu, 0x82C0, 0x1000));
    assert!(r.is_err());

    // divs d0,d1: 0x83C0。-6 ÷ 3 = -2 r 0 → d1 = 0x0000_FFFE。
    let mut env = env_with_code(&[0x83C0]);
    env.backend.set(D(0).state(), 3);
    env.backend.set(D(1).state(), 0xFFFF_FFFA);
    env.step(|b| sem::exec(b, Insn::Divs, 0x83C0, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(1).state()), 0x0000_FFFE);

    // divs の ovf 境界: -32769 は商に収まらない → V=1 N=1。
    // -7 ÷ 3 = -2 r -1 → d1 = 0xFFFF_FFFE（剰余は負）。
    let mut env = env_with_code(&[0x83C0]);
    env.backend.set(D(0).state(), 3);
    env.backend.set(D(1).state(), 0xFFFF_FFF9); // -7
    env.step(|b| sem::exec(b, Insn::Divs, 0x83C0, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(1).state()), 0xFFFF_FFFE);

    // divs ovf: 0x0002_0000 ÷ 1 = 0x20000 → ovf。Dn 不変。
    let mut env = env_with_code(&[0x83C0]);
    env.backend.set(D(0).state(), 1);
    env.backend.set(D(1).state(), 0x0002_0000);
    env.step(|b| sem::exec(b, Insn::Divs, 0x83C0, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(1).state()), 0x0002_0000);

    // divu 0 はベクタ 5。
    let mut env = env_with_code(&[0x82C0]);
    env.backend.set(D(0).state(), 0);
    env.backend.set(D(1).state(), 0x1234);
    match env.step(|b| sem::exec(b, Insn::Divu, 0x82C0, 0x1000)) {
        Err(InterpExit::Exception(e)) => assert_eq!(e.code, 5),
        r => panic!("expected vector 5: {r:?}"),
    }
    // 例外時は Dn 不変。
    assert_eq!(env.backend.get(D(1).state()), 0x1234);

    // An 直宛 source は illegal（ベクタ 4）。
    let mut env = env_with_code(&[0x82C8]);
    match env.step(|b| sem::exec(b, Insn::Divu, 0x82C8, 0x1000)) {
        Err(InterpExit::Exception(e)) => assert_eq!(e.code, 4),
        r => panic!("expected illegal: {r:?}"),
    }

    // 語数: ea 拡張語のみ。
    assert_eq!(ea::insn_ext_words(Insn::Mulu, 0xC2C0), Some(0));
    assert_eq!(ea::insn_ext_words(Insn::Divu, 0x82F8), Some(1)); // abs.w
}

#[test]
fn bcd_arith() {
    // abcd d1,d0: 0xC001。09 + 12 = 21（補正あり）。
    let mut env = env_with_code(&[0xC001]);
    env.backend.set(D(0).state(), 0xBEEF_0009);
    env.backend.set(D(1).state(), 0x0000_0012);
    env.step(|b| sem::exec(b, Insn::AbcdR, 0xC001, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0xBEEF_0021);
    assert_eq!(env.backend.get(sem::ccr_ref()) & 0x1F, 0);

    // abcd で X 入力: 09 + 12 + 1 = 22。
    let mut env = env_with_code(&[0xC001]);
    env.backend.set(D(0).state(), 0x09);
    env.backend.set(D(1).state(), 0x12);
    env.backend.set(sem::ccr_ref(), 1 << sem::sr_bit::X);
    env.step(|b| sem::exec(b, Insn::AbcdR, 0xC001, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x22);

    // abcd 45 + 55 = 100 → 00 で C/X=1。
    let mut env = env_with_code(&[0xC001]);
    env.backend.set(D(0).state(), 0x45);
    env.backend.set(D(1).state(), 0x55);
    env.step(|b| sem::exec(b, Insn::AbcdR, 0xC001, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x00);
    assert_eq!(
        env.backend.get(sem::ccr_ref()) & 0x1F,
        (1 << sem::sr_bit::X) | (1 << sem::sr_bit::C)
    );

    // abcd の Z は累積: 旧 Z=1 かつ結果 0 → Z=1。
    let mut env = env_with_code(&[0xC001]);
    env.backend.set(D(0).state(), 0x45);
    env.backend.set(D(1).state(), 0x55);
    env.backend.set(sem::ccr_ref(), 1 << sem::sr_bit::Z);
    env.step(|b| sem::exec(b, Insn::AbcdR, 0xC001, 0x1000))
        .unwrap();
    assert_eq!(
        env.backend.get(sem::ccr_ref()) & 0x1F,
        (1 << sem::sr_bit::X) | (1 << sem::sr_bit::Z) | (1 << sem::sr_bit::C)
    );

    // abcd の V: 18+67=85（生和 bit7=0→結果 bit7=1 → V=1）。
    let mut env = env_with_code(&[0xC001]);
    env.backend.set(D(0).state(), 0x18);
    env.backend.set(D(1).state(), 0x67);
    env.step(|b| sem::exec(b, Insn::AbcdR, 0xC001, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x85);
    assert_eq!(
        env.backend.get(sem::ccr_ref()) & 0x1F,
        (1 << sem::sr_bit::V) | (1 << sem::sr_bit::N)
    );

    // sbcd d1,d0: 0x8001。00 - 01 = 99、borrow で X/C=1、N=1。
    let mut env = env_with_code(&[0x8001]);
    env.backend.set(D(0).state(), 0x00);
    env.backend.set(D(1).state(), 0x01);
    env.step(|b| sem::exec(b, Insn::SbcdR, 0x8001, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x99);
    assert_eq!(
        env.backend.get(sem::ccr_ref()) & 0x1F,
        (1 << sem::sr_bit::X) | (1 << sem::sr_bit::N) | (1 << sem::sr_bit::C)
    );

    // sbcd の実機固有ケース: 0x10 - 0x0F - 1(X) = 0xFA、X/C=1、N=1。
    // （下位ニブル借用のみで -0x60 補正は入らない）
    let mut env = env_with_code(&[0x8001]);
    env.backend.set(D(0).state(), 0x10);
    env.backend.set(D(1).state(), 0x0F);
    env.backend.set(sem::ccr_ref(), 1 << sem::sr_bit::X);
    env.step(|b| sem::exec(b, Insn::SbcdR, 0x8001, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0xFA);
    assert_eq!(
        env.backend.get(sem::ccr_ref()) & 0x1F,
        (1 << sem::sr_bit::X) | (1 << sem::sr_bit::N) | (1 << sem::sr_bit::C)
    );

    // sbcd 0xA3 - 0xBC = 0x81（両ニブル借用 → -0x66 相当）。
    let mut env = env_with_code(&[0x8001]);
    env.backend.set(D(0).state(), 0xA3);
    env.backend.set(D(1).state(), 0xBC);
    env.step(|b| sem::exec(b, Insn::SbcdR, 0x8001, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x81);

    // sbcd 同一値: 0x42 - 0x42 = 0x00（Z は累積: 旧 Z=0 → 0 のまま）。
    let mut env = env_with_code(&[0x8001]);
    env.backend.set(D(0).state(), 0x42);
    env.backend.set(D(1).state(), 0x42);
    env.step(|b| sem::exec(b, Insn::SbcdR, 0x8001, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x00);
    assert_eq!(env.backend.get(sem::ccr_ref()) & 0x1F, 0);

    // nbcd d0: 0x4800。0 - 0x00 - 1(X) = 0x99、X/C=1。
    let mut env = env_with_code(&[0x4800]);
    env.backend.set(D(0).state(), 0x00);
    env.backend.set(sem::ccr_ref(), 1 << sem::sr_bit::X);
    env.step(|b| sem::exec(b, Insn::Nbcd, 0x4800, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x99);
    assert_eq!(
        env.backend.get(sem::ccr_ref()) & 0x1F,
        (1 << sem::sr_bit::X) | (1 << sem::sr_bit::N) | (1 << sem::sr_bit::C)
    );

    // nbcd 0x80 → 0x20、V=1（生差 bit7=1 かつ結果 bit7=0）。
    let mut env = env_with_code(&[0x4800]);
    env.backend.set(D(0).state(), 0x80);
    env.step(|b| sem::exec(b, Insn::Nbcd, 0x4800, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x20);
    assert_eq!(
        env.backend.get(sem::ccr_ref()) & 0x1F,
        (1 << sem::sr_bit::X) | (1 << sem::sr_bit::V) | (1 << sem::sr_bit::C)
    );

    // nbcd 0x00 → 0x00。Z 累積: 旧 Z=1 → Z=1、C=0。
    let mut env = env_with_code(&[0x4800]);
    env.backend.set(D(0).state(), 0x00);
    env.backend.set(sem::ccr_ref(), 1 << sem::sr_bit::Z);
    env.step(|b| sem::exec(b, Insn::Nbcd, 0x4800, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x00);
    assert_eq!(env.backend.get(sem::ccr_ref()) & 0x1F, 1 << sem::sr_bit::Z);
}

#[test]
fn bcd_mem_predec() {
    // abcd -(a1),-(a2): 0xC409。src=(a1-1), dst=(a2-1)。結果を a2-1 へ。
    let mut env = env_with_data(&[0xC409], &[0x11, 0x25]);
    env.backend.set(A(1).state(), 0x4002);
    env.backend.set(A(2).state(), 0x4001);
    env.step(|b| sem::exec(b, Insn::AbcdM, 0xC409, 0x1000))
        .unwrap();
    // src=mem[0x4001]=0x25、dst=mem[0x4000]=0x11 → 0x11+0x25=0x36。
    let mut buf = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x4000), &mut buf, DRD)
        .unwrap();
    assert_eq!(buf[0], 0x36);
    assert_eq!(env.backend.get(A(1).state()), 0x4001);
    assert_eq!(env.backend.get(A(2).state()), 0x4000);

    // sbcd -(a1),-(a1): 0x8309。Ax==Ay の別名ケース。
    // src=(a1-1), dst=(a1-2)。結果を a1-2 へ。実機もこの順序。
    let mut env = env_with_data(&[0x8309], &[0x12, 0x34]);
    env.backend.set(A(1).state(), 0x4002);
    env.step(|b| sem::exec(b, Insn::SbcdM, 0x8309, 0x1000))
        .unwrap();
    // src = mem[0x4001] = 0x34、dst = mem[0x4000] = 0x12 → 0x12-0x34 = 0x78。
    // X/C=1、V=1（生差は負だが補正後は正）。
    let mut buf = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x4000), &mut buf, DRD)
        .unwrap();
    assert_eq!(buf[0], 0x78);
    assert_eq!(env.backend.get(A(1).state()), 0x4000);
    assert_eq!(
        env.backend.get(sem::ccr_ref()) & 0x1F,
        (1 << sem::sr_bit::X) | (1 << sem::sr_bit::V) | (1 << sem::sr_bit::C)
    );

    // abcd -(a7),-(a0): 0xC00F。A7 は byte でも -2。
    // ユーザモード（S=0）では A7 EA は USP を参照する。
    let mut env = env_with_data(&[0xC00F], &[0x15, 0x27]);
    env.backend.set(Usp.state(), 0x4002);
    env.backend.set(A(0).state(), 0x4002);
    env.step(|b| sem::exec(b, Insn::AbcdM, 0xC00F, 0x1000))
        .unwrap();
    // src = mem[a7-2 = 0x4000] = 0x15、dst = mem[a0-1 = 0x4001] = 0x27。
    // 0x15 + 0x27 = 0x42 → mem[0x4001]。
    let mut buf = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x4001), &mut buf, DRD)
        .unwrap();
    assert_eq!(buf[0], 0x42);
    assert_eq!(env.backend.get(Usp.state()), 0x4000);
    assert_eq!(env.backend.get(A(0).state()), 0x4001);

    // nbcd は An 直宛が illegal（ベクタ 4）。
    let mut env = env_with_code(&[0x4808]);
    match env.step(|b| sem::exec(b, Insn::Nbcd, 0x4808, 0x1000)) {
        Err(InterpExit::Exception(e)) => assert_eq!(e.code, 4),
        r => panic!("expected illegal: {r:?}"),
    }

    // nbcd -(a0): 0x4820。メモリ経路: 0 - 0x30 = 0x70。
    let mut env = env_with_data(&[0x4820], &[0x30]);
    env.backend.set(A(0).state(), 0x4001);
    env.step(|b| sem::exec(b, Insn::Nbcd, 0x4820, 0x1000))
        .unwrap();
    let mut buf = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x4000), &mut buf, DRD)
        .unwrap();
    // X/C=1、V=1（生差は負だが補正後は正）。
    assert_eq!(buf[0], 0x70);
    assert_eq!(env.backend.get(A(0).state()), 0x4000);
    assert_eq!(
        env.backend.get(sem::ccr_ref()) & 0x1F,
        (1 << sem::sr_bit::X) | (1 << sem::sr_bit::V) | (1 << sem::sr_bit::C)
    );

    // nbcd の PC 相対・即値宛も illegal。
    let mut env = env_with_code(&[0x483A]);
    match env.step(|b| sem::exec(b, Insn::Nbcd, 0x483A, 0x1000)) {
        Err(InterpExit::Exception(e)) => assert_eq!(e.code, 4),
        r => panic!("expected illegal: {r:?}"),
    }
    let mut env = env_with_code(&[0x483C]);
    match env.step(|b| sem::exec(b, Insn::Nbcd, 0x483C, 0x1000)) {
        Err(InterpExit::Exception(e)) => assert_eq!(e.code, 4),
        r => panic!("expected illegal: {r:?}"),
    }

    // 語数: abcd/sbcd は 0、nbcd は EA 拡張語数。
    assert_eq!(ea::insn_ext_words(Insn::AbcdR, 0xC001), Some(0));
    assert_eq!(ea::insn_ext_words(Insn::SbcdM, 0x8309), Some(0));
    assert_eq!(ea::insn_ext_words(Insn::Nbcd, 0x4800), Some(0));
    assert_eq!(ea::insn_ext_words(Insn::Nbcd, 0x4838), Some(1)); // abs.w
    assert_eq!(ea::insn_ext_words(Insn::Nbcd, 0x4839), Some(2)); // abs.l
}
