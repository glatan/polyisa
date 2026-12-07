// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! m68k 論理演算・即値 CCR/SR・シフト/ローテート・ビット操作のテストである（C3〜C5）。

use super::harness::{DRD, env_with_code, env_with_data};
use polyisa_engine::interp::InterpExit;
use polyisa_guest_m68k::Insn;
use polyisa_guest_m68k::ea;
use polyisa_guest_m68k::sem::{self, A, D};
use polyisa_mem::VirtAddr;
use polyisa_sem::Backend as _;

#[test]
fn or_w_ea_to_d() {
    // or.w (A2),D0: 1000 000 0 01 010 010 = 0x8052。
    let mut env = env_with_data(&[0x8052], &0x0FF0u16.to_be_bytes());
    env.backend.set(A(2).state(), 0x4000);
    env.backend.set(D(0).state(), 0x1234_F000);
    env.step(|b| sem::exec(b, Insn::Or, 0x8052, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x1234_FFF0);
    assert_eq!(env.backend.get(sem::ccr_ref()), 1 << sem::sr_bit::N);
}

#[test]
fn or_l_d_to_ea() {
    // or.l D1,(A2): 1000 001 1 10 010 010 = 0x8392。Dn→EA 方向。
    let mut env = env_with_data(&[0x8392], &0x1000u32.to_be_bytes());
    env.backend.set(A(2).state(), 0x4000);
    env.backend.set(D(1).state(), 0x0F0F_0001);
    env.step(|b| sem::exec(b, Insn::OrLDn, 0x8392, 0x1000))
        .unwrap();
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x4000), &mut buf, DRD)
        .unwrap();
    assert_eq!(u32::from_be_bytes(buf), 0x0F0F_1001);
}

#[test]
fn and_l_ea_to_d() {
    // and.l D1,D0: 1100 000 0 10 000 001 = 0xC081。
    let mut env = env_with_code(&[0xC081]);
    env.backend.set(D(0).state(), 0xFF00_FF00);
    env.backend.set(D(1).state(), 0x0FF0_0FF0);
    env.backend.set(sem::ccr_ref(), 0b11111);
    env.step(|b| sem::exec(b, Insn::And, 0xC081, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x0F00_0F00);
    // V/C=0・N=0・Z=0、X は保持。
    assert_eq!(env.backend.get(sem::ccr_ref()), 1 << sem::sr_bit::X);
}

#[test]
fn eor_w_d_to_d() {
    // eor.w D1,D0: 1011 001 1 01 000 000 = 0xB340。
    let mut env = env_with_code(&[0xB340]);
    env.backend.set(D(0).state(), 0xBEEF_00FF);
    env.backend.set(D(1).state(), 0x0FF0);
    env.step(|b| sem::exec(b, Insn::Eor, 0xB340, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0xBEEF_0F0F);
}

#[test]
fn not_w_and_clr_l() {
    // not.w D0: 0100 0110 01 000 000 = 0x4640。
    let mut env = env_with_code(&[0x4640]);
    env.backend.set(D(0).state(), 0xBEEF_00FF);
    env.step(|b| sem::exec(b, Insn::Not, 0x4640, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0xBEEF_FF00);
    assert_eq!(env.backend.get(sem::ccr_ref()), 1 << sem::sr_bit::N);
    // clr.l D0: 0100 0010 10 000 000 = 0x4280。
    let mut env = env_with_code(&[0x4280]);
    env.backend.set(D(0).state(), 0xDEAD_BEEF);
    env.step(|b| sem::exec(b, Insn::Clr, 0x4280, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0);
    assert_eq!(env.backend.get(sem::ccr_ref()), 1 << sem::sr_bit::Z);
}

#[test]
fn tst_b_d_flags_only() {
    // tst.b D0: 0100 1010 00 000 000 = 0x4A00。書き戻しなし。
    let mut env = env_with_code(&[0x4A00]);
    env.backend.set(D(0).state(), 0xBEEF_0180);
    env.step(|b| sem::exec(b, Insn::Tst, 0x4A00, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(sem::ccr_ref()), 1 << sem::sr_bit::N);
    assert_eq!(env.backend.get(D(0).state()), 0xBEEF_0180);
}

#[test]
fn tst_b_to_a_is_illegal() {
    // tst.b A0: 0100 1010 00 001 000 = 0x4A08。68000 では An 宛て illegal。
    let mut env = env_with_code(&[0x4A08]);
    let e = env
        .step(|b| sem::exec(b, Insn::Tst, 0x4A08, 0x1000))
        .expect_err("tst の An 宛ては illegal");
    match e {
        InterpExit::Exception(x) => assert_eq!(x.code, 4),
        other => panic!("unexpected exit: {other:?}"),
    }
}

#[test]
fn ori_andi_eori_normal() {
    // ori.w #0x00F0,D0: 0000 0000 01 000 000 = 0x0040。
    let mut env = env_with_code(&[0x0040, 0x00F0]);
    env.backend.set(D(0).state(), 0xBEEF_0F00);
    env.step(|b| sem::exec(b, Insn::Ori, 0x0040, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0xBEEF_0FF0);
    assert_eq!(ea::insn_ext_words(Insn::Ori, 0x0040), Some(1));
    // andi.b #0x0F,D0: 0000 0010 00 000 000 = 0x0200。
    let mut env = env_with_code(&[0x0200, 0x000F]);
    env.backend.set(D(0).state(), 0xBEEF_FFF8);
    env.step(|b| sem::exec(b, Insn::Andi, 0x0200, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0xBEEF_FF08);
    // eori.l #1,D0: 0000 1010 10 000 000 = 0x0A80。
    let mut env = env_with_code(&[0x0A80, 0x0000, 0x0001]);
    env.backend.set(D(0).state(), 0xDEAD_BEEF);
    env.step(|b| sem::exec(b, Insn::Eori, 0x0A80, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0xDEAD_BEEE);
    assert_eq!(ea::insn_ext_words(Insn::Eori, 0x0A80), Some(2));
}

#[test]
fn imm_to_ccr_masks_flag_bits() {
    // ori to ccr: 0x003C + 拡張語 0x0083。書けるのは旗5ビットのみ。
    let mut env = env_with_code(&[0x003C, 0x0083]);
    env.step(|b| sem::exec(b, Insn::Ori, 0x003C, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(sem::ccr_ref()), 0x03);
    // 拡張語は1語のみ（to CCR は2オペランド目を消費しない）。
    assert_eq!(ea::insn_ext_words(Insn::Ori, 0x003C), Some(1));
}

#[test]
fn imm_to_sr_supervisor() {
    // ori to sr: 0x007C + 拡張語 0x2000。スーパーバイザで S=1 のまま。
    let mut env = env_with_code(&[0x007C, 0x2000]);
    env.backend.set(sem::sr_ref(), 0x2000);
    env.step(|b| sem::exec(b, Insn::Ori, 0x007C, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(sem::sr_ref()), 0x2000);
    // ユーザーモードならベクタ 8（特権違反）。
    let mut env = env_with_code(&[0x007C, 0x2000]);
    env.backend.set(sem::sr_ref(), 0);
    let e = env
        .step(|b| sem::exec(b, Insn::Ori, 0x007C, 0x1000))
        .expect_err("to SR はスーパーバイザ必須");
    match e {
        InterpExit::Exception(x) => assert_eq!(x.code, 8),
        other => panic!("unexpected exit: {other:?}"),
    }
}

#[test]
fn decode_c3_spot() {
    assert_eq!(polyisa_guest_m68k::decode(0x8052, 16), Some(Insn::Or));
    assert_eq!(polyisa_guest_m68k::decode(0x8392, 16), Some(Insn::OrLDn));
    assert_eq!(polyisa_guest_m68k::decode(0xC081, 16), Some(Insn::And));
    assert_eq!(polyisa_guest_m68k::decode(0xB340, 16), Some(Insn::Eor));
    assert_eq!(polyisa_guest_m68k::decode(0x4640, 16), Some(Insn::Not));
    assert_eq!(polyisa_guest_m68k::decode(0x4A00, 16), Some(Insn::Tst));
    // or.b Dn→Dn の空間は sbcd（C12 で実装済み）。or.w Dn→An は未割当。
    assert_eq!(polyisa_guest_m68k::decode(0x8300, 16), Some(Insn::SbcdR));
    assert_eq!(polyisa_guest_m68k::decode(0x8308, 16), Some(Insn::SbcdM));
    assert_eq!(polyisa_guest_m68k::decode(0xC100, 16), Some(Insn::AbcdR));
    assert_eq!(polyisa_guest_m68k::decode(0xC108, 16), Some(Insn::AbcdM));
    assert_eq!(polyisa_guest_m68k::decode(0x4800, 16), Some(Insn::Nbcd));
    assert_eq!(polyisa_guest_m68k::decode(0x8348, 16), None);
    // and.w Dn→Dn/An の空間は exg（C9 で実装済み）。
    assert_eq!(polyisa_guest_m68k::decode(0xC340, 16), Some(Insn::ExgDd));
    assert_eq!(polyisa_guest_m68k::decode(0xC348, 16), Some(Insn::ExgAa));
    // tas・move to/from sr の空間（qsz=3）は未割当。
    assert_eq!(polyisa_guest_m68k::decode(0x4AC0, 16), None);
}

#[test]
fn or_d_to_pc_relative_is_illegal() {
    // or.w D1,2(PC): 1000 001 1 01 111 010 = 0x837A。宛先 PC 相対は illegal。
    let mut env = env_with_code(&[0x837A]);
    let e = env
        .step(|b| sem::exec(b, Insn::OrWDn, 0x837A, 0x1000))
        .expect_err("宛先 PC 相対は illegal");
    match e {
        InterpExit::Exception(x) => assert_eq!(x.code, 4),
        other => panic!("unexpected exit: {other:?}"),
    }
}

/// C4: レジスタシフトの基本（即値カウント・方向・旗）。
// Ref: SPEC-M68K-PRM (Rev 1) §ASx/LSx/ROXx/ROx.
#[test]
fn shift_reg_forms() {
    // asl.l #2, D0: 0xC000_0001 << 2 = 0x0000_0004。
    // 符号が 1→0 に変化するので V=1、最後に出たビット=1 で C=X=1。
    let mut env = env_with_code(&[0xE580]);
    env.backend.set(D(0).state(), 0xC000_0001);
    env.step(|b| sem::exec(b, Insn::Asl, 0xE580, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x0000_0004);
    assert_eq!(env.backend.get(sem::ccr_ref()) & 0x1F, 0b1_0_0_1_1);

    // lsr.b #4, D0: 0xA5 >> 4 = 0x0A。出たビットは bit3=0 → C=X=0。
    let mut env = env_with_code(&[0xE808]);
    env.backend.set(D(0).state(), 0xA5);
    env.step(|b| sem::exec(b, Insn::Lsr, 0xE808, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()) & 0xFF, 0x0A);
    assert_eq!(env.backend.get(sem::ccr_ref()) & 0x1F, 0);

    // lsl.l D1,D0 で D1=64 → mod 64 でカウント0。値不変・C=0・X 保持。
    let mut env = env_with_code(&[0xE3A8]);
    env.backend.set(D(0).state(), 0x8000_0001);
    env.backend.set(D(1).state(), 0x40);
    env.backend.set(sem::ccr_ref(), 1 << sem::sr_bit::X);
    env.step(|b| sem::exec(b, Insn::Lsl, 0xE3A8, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x8000_0001);
    assert_eq!(env.backend.get(sem::ccr_ref()) & 0x1F, 0b1_1_0_0_0);

    // roxr.w #1, D0: X=1 なら {X,D}={1,0x0001}→ 0x8000 + X=1。C=X=1。
    let mut env = env_with_code(&[0xE250]);
    env.backend.set(D(0).state(), 0x0001);
    env.backend.set(sem::ccr_ref(), 1 << sem::sr_bit::X);
    env.step(|b| sem::exec(b, Insn::Roxr, 0xE250, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()) & 0xFFFF, 0x8000);
    assert_eq!(env.backend.get(sem::ccr_ref()) & 0x1F, 0b1_1_0_0_1);
}

/// C4: メモリシフトは word・カウント1 固定、EA はメモリ alterable のみ。
// Ref: SPEC-M68K-PRM (Rev 1) §ASx.
#[test]
fn shift_mem_form() {
    // asr.w (a0): 0x8001 >>a 1 = 0xC000。N=1, C=X=1。
    let mut env = env_with_data(&[0xE0D0], &0x8001u16.to_be_bytes());
    env.backend.set(A(0).state(), 0x4000);
    env.step(|b| sem::exec(b, Insn::AsrM, 0xE0D0, 0x1000))
        .unwrap();
    let mut buf = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x4000), &mut buf, DRD)
        .unwrap();
    assert_eq!(u16::from_be_bytes(buf), 0xC000);
    assert_eq!(env.backend.get(sem::ccr_ref()) & 0x1F, 0b1_1_0_0_1);

    // EA が Dn 直のメモリシフト符号化は illegal。
    let mut env = env_with_code(&[0xE0C0]);
    let ex = env
        .step(|b| sem::exec(b, Insn::AsrM, 0xE0C0, 0x1000))
        .unwrap_err();
    match ex {
        InterpExit::Exception(x) => assert_eq!(x.code, 4),
        e => panic!("unexpected: {e:?}"),
    }
}

/// C5: ビット操作（reg/imm・Dn mod32・メモリ mod8・Z 旗・書き戻し）。
// Ref: SPEC-M68K-PRM (Rev 1) §BTST/BCHG/BCLR/BSET.
#[test]
fn bit_op_forms() {
    // btst #37, D0: imm 形は拡張語がビット番号。Dn 宛は mod 32 で bit5。
    // D0 = 0x20 → bit5=1 → Z=0。
    let mut env = env_with_code(&[0x0800, 0x0025]);
    env.backend.set(D(0).state(), 0x20);
    env.step(|b| sem::exec(b, Insn::BtstI, 0x0800, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(sem::ccr_ref()) & (1 << sem::sr_bit::Z), 0);

    // bset D1, D0: D1=7 → bit7 を立てる。D0=0 → 0x80、bit7 は 0→Z=1。
    let mut env = env_with_code(&[0x03C0]);
    env.backend.set(D(0).state(), 0);
    env.backend.set(D(1).state(), 7);
    env.step(|b| sem::exec(b, Insn::Bset, 0x03C0, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x80);
    assert_eq!(
        env.backend.get(sem::ccr_ref()) & (1 << sem::sr_bit::Z),
        1 << sem::sr_bit::Z
    );

    // bclr #9, (a0): メモリはバイト mod8 → bit1 をクリア。0x06 → 0x04。
    let mut env = env_with_data(&[0x0890, 0x0009], &[0x06]);
    env.backend.set(A(0).state(), 0x4000);
    env.step(|b| sem::exec(b, Insn::BclrI, 0x0890, 0x1000))
        .unwrap();
    let mut buf = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x4000), &mut buf, DRD)
        .unwrap();
    assert_eq!(buf[0], 0x04);
    // テスト時の bit1 は 1 だったので Z=0。
    assert_eq!(env.backend.get(sem::ccr_ref()) & (1 << sem::sr_bit::Z), 0);

    // bchg で非 alterable（PC 相対）は illegal。
    let mut env = env_with_code(&[0x087A, 0x0000]);
    let ex = env
        .step(|b| sem::exec(b, Insn::BchgI, 0x087A, 0x1000))
        .unwrap_err();
    match ex {
        InterpExit::Exception(x) => assert_eq!(x.code, 4),
        e => panic!("unexpected: {e:?}"),
    }
}

/// C5: デコード・拡張語数・旗保持のスポット検査。
#[test]
fn decode_c5_spot() {
    // btst Dn,<ea> = 0000 rrr 1 00 mmm rrr。
    assert_eq!(polyisa_guest_m68k::decode(0x0101, 16), Some(Insn::Btst));
    // emode=1 は MOVEP の空間（C10 で実装済み）。
    assert_eq!(polyisa_guest_m68k::decode(0x0148, 16), Some(Insn::MovepLm));
    // bchg/bclr/bset reg 形。
    assert_eq!(polyisa_guest_m68k::decode(0x0141, 16), Some(Insn::Bchg));
    assert_eq!(polyisa_guest_m68k::decode(0x0181, 16), Some(Insn::Bclr));
    assert_eq!(polyisa_guest_m68k::decode(0x01C1, 16), Some(Insn::Bset));
    // imm 形。
    assert_eq!(polyisa_guest_m68k::decode(0x0800, 16), Some(Insn::BtstI));
    assert_eq!(polyisa_guest_m68k::decode(0x08C0, 16), Some(Insn::BsetI));

    // 拡張語数: imm 形はビット番号語 + EA 語。
    assert_eq!(ea::insn_ext_words(Insn::BsetI, 0x08F9), Some(3)); // (xxx).L
    assert_eq!(ea::insn_ext_words(Insn::BtstI, 0x0800), Some(1)); // Dn
    assert_eq!(ea::insn_ext_words(Insn::Btst, 0x0101), Some(0));
    assert_eq!(ea::insn_ext_words(Insn::Btst, 0x013C), Some(1)); // #imm EA

    // btst は #imm EA も合法（即値のビットを読む）。
    let mut env = env_with_code(&[0x083C, 0x0004, 0x0010]);
    env.backend.set(sem::ccr_ref(), 0x1F); // XNVCZ 全部立てる
    env.step(|b| sem::exec(b, Insn::BtstI, 0x083C, 0x1000))
        .unwrap();
    // 0x10 の bit4=1 → Z=0、XNVC は保持（0x1F & !Z = 0x1B）。
    assert_eq!(env.backend.get(sem::ccr_ref()), 0x1B);

    // imm 形で An 直は illegal。
    let mut env = env_with_code(&[0x0848, 0x0000]);
    let ex = env
        .step(|b| sem::exec(b, Insn::BchgI, 0x0848, 0x1000))
        .unwrap_err();
    match ex {
        InterpExit::Exception(x) => assert_eq!(x.code, 4),
        e => panic!("unexpected: {e:?}"),
    }
}
