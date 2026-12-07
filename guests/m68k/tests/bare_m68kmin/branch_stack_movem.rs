// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! m68k 分岐・Scc/DBcc・LEA/PEA/LINK/UNLK・EXG/SWAP/EXT・MOVEM/MOVEP のテストである（C6〜C10）。

use super::harness::{DRD, env_with_code, env_with_data};
use polyisa_engine::interp::InterpExit;
use polyisa_guest_m68k::Insn;
use polyisa_guest_m68k::ea;
use polyisa_guest_m68k::sem::{self, A, D};
use polyisa_mem::VirtAddr;
use polyisa_sem::Backend as _;

/// C6: 分岐系。bra/bcc の変位・bsr/jsr の push・jmp/jsr の EA・
/// rts/rtr の pop と旗規約を見る。
// Ref: SPEC-M68K-PRM (Rev 1) §BRA/BSR/Bcc/JMP/JSR/RTS/RTR.
#[test]
fn branch_forms() {
    use polyisa_engine::interp::Ctrl;

    // bra byte disp: 0x6002 = bra +2 → pc+2+2。
    let mut env = env_with_code(&[0x6002]);
    env.step(|b| sem::exec(b, Insn::Bra, 0x6002, 0x1000))
        .unwrap();
    match env.backend.ctrl {
        Ctrl::Jump(t) => assert_eq!(t, 0x1004),
        c => panic!("unexpected ctrl: {c:?}"),
    }

    // bra word disp: 0x6000 + ext 0x0100 → pc+2+0x100。
    let mut env = env_with_code(&[0x6000, 0x0100]);
    env.step(|b| sem::exec(b, Insn::Bra, 0x6000, 0x1000))
        .unwrap();
    match env.backend.ctrl {
        Ctrl::Jump(t) => assert_eq!(t, 0x1102),
        c => panic!("unexpected ctrl: {c:?}"),
    }

    // beq byte disp -2（0x67FE）: Z=1 なら分岐、Z=0 なら素通り。
    let mut env = env_with_code(&[0x67FE]);
    env.backend.set(sem::ccr_ref(), 1 << sem::sr_bit::Z);
    env.step(|b| sem::exec(b, Insn::Bcc, 0x67FE, 0x1000))
        .unwrap();
    match env.backend.ctrl {
        Ctrl::Jump(t) => assert_eq!(t, 0x1000), // pc+2-2
        c => panic!("unexpected ctrl: {c:?}"),
    }
    let mut env = env_with_code(&[0x67FE]);
    env.step(|b| sem::exec(b, Insn::Bcc, 0x67FE, 0x1000))
        .unwrap();
    assert_eq!(env.backend.ctrl, Ctrl::Fallthrough);

    // bsr byte +2: 戻りアドレス pc+2 を push して分岐。
    let mut env = env_with_data(&[0x6102], &[]);
    env.backend.set(sem::Ssp.state(), 0x4004);
    env.backend.set(sem::sr_ref(), 1 << sem::sr_bit::S);
    env.step(|b| sem::exec(b, Insn::Bsr, 0x6102, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(sem::Ssp.state()), 0x4000);
    match env.backend.ctrl {
        Ctrl::Jump(t) => assert_eq!(t, 0x1004),
        c => panic!("unexpected ctrl: {c:?}"),
    }
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x4000), &mut buf, DRD)
        .unwrap();
    assert_eq!(u32::from_be_bytes(buf), 0x1002);
}

/// C6: jmp/jsr/rts/rtr。
#[test]
fn jump_return_forms() {
    use polyisa_engine::interp::Ctrl;

    // jmp (a0): 0x4ED0。a0=0x5000 へ飛ぶ。
    let mut env = env_with_code(&[0x4ED0]);
    env.backend.set(A(0).state(), 0x5000);
    env.step(|b| sem::exec(b, Insn::Jmp, 0x4ED0, 0x1000))
        .unwrap();
    match env.backend.ctrl {
        Ctrl::Jump(t) => assert_eq!(t, 0x5000),
        c => panic!("unexpected ctrl: {c:?}"),
    }

    // jmp の非制御 EA（postinc）は illegal。
    let mut env = env_with_code(&[0x4ED8]);
    let ex = env
        .step(|b| sem::exec(b, Insn::Jmp, 0x4ED8, 0x1000))
        .unwrap_err();
    match ex {
        InterpExit::Exception(x) => assert_eq!(x.code, 4),
        e => panic!("unexpected: {e:?}"),
    }

    // jsr (xxx).l: 0x4EB9 + abs.l。戻り値は pc+6。
    let mut env = env_with_data(&[0x4EB9, 0x0000, 0x6000], &[]);
    env.backend.set(sem::Ssp.state(), 0x4004);
    env.backend.set(sem::sr_ref(), 1 << sem::sr_bit::S);
    env.step(|b| sem::exec(b, Insn::Jsr, 0x4EB9, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(sem::Ssp.state()), 0x4000);
    match env.backend.ctrl {
        Ctrl::Jump(t) => assert_eq!(t, 0x6000),
        c => panic!("unexpected ctrl: {c:?}"),
    }
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x4000), &mut buf, DRD)
        .unwrap();
    assert_eq!(u32::from_be_bytes(buf), 0x1006);

    // rts: (SP)+ の long を pc へ。
    let mut env = env_with_data(&[0x4E75], &0x0000_7000u32.to_be_bytes());
    env.backend.set(sem::Ssp.state(), 0x4000);
    env.backend.set(sem::sr_ref(), 1 << sem::sr_bit::S);
    env.step(|b| sem::exec(b, Insn::Rts, 0x4E75, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(sem::Ssp.state()), 0x4004);
    match env.backend.ctrl {
        Ctrl::Jump(t) => assert_eq!(t, 0x7000),
        c => panic!("unexpected ctrl: {c:?}"),
    }

    // rtr: (SP)+ の word →CCR（5bit）、long →pc。
    let mut env = env_with_data(&[0x4E77], &[0x00, 0xFA, 0x00, 0x00, 0x70, 0x00]);
    env.backend.set(sem::Ssp.state(), 0x4000);
    env.backend.set(sem::sr_ref(), 1 << sem::sr_bit::S);
    env.step(|b| sem::exec(b, Insn::Rtr, 0x4E77, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(sem::ccr_ref()), 0x1A); // 0xFA & 0x1F
    assert_eq!(env.backend.get(sem::Ssp.state()), 0x4006);
    match env.backend.ctrl {
        Ctrl::Jump(t) => assert_eq!(t, 0x7000),
        c => panic!("unexpected ctrl: {c:?}"),
    }
}

/// C7: scc/dbcc。条件の真偽・Dn 下位ワードの減算・-1 停止を見る。
// Ref: SPEC-M68K-PRM (Rev 1) §Scc/DBcc.
#[test]
fn scc_dbcc_forms() {
    use polyisa_engine::interp::Ctrl;

    // seq D0（0x57C0: cc=7=EQ）: Z=1 なら 0xFF、Z=0 なら 0x00。
    let mut env = env_with_code(&[0x57C0]);
    env.backend.set(sem::ccr_ref(), 1 << sem::sr_bit::Z);
    env.step(|b| sem::exec(b, Insn::Scc, 0x57C0, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()) & 0xFF, 0xFF);
    let mut env = env_with_code(&[0x57C0]);
    env.step(|b| sem::exec(b, Insn::Scc, 0x57C0, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()) & 0xFF, 0x00);

    // st D0（0x50C0: cc=0=T）は常に 0xFF。
    let mut env = env_with_code(&[0x50C0]);
    env.step(|b| sem::exec(b, Insn::Scc, 0x50C0, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()) & 0xFF, 0xFF);

    // scc で非 alterable（#imm 宛）は illegal。
    let mut env = env_with_code(&[0x50FC]);
    let ex = env
        .step(|b| sem::exec(b, Insn::Scc, 0x50FC, 0x1000))
        .unwrap_err();
    match ex {
        InterpExit::Exception(x) => assert_eq!(x.code, 4),
        e => panic!("unexpected: {e:?}"),
    }

    // dbeq D0, disp（0x57C8 + 変位語）: Z=0 → lo-1、!=0xFFFF なら分岐。
    let mut env = env_with_code(&[0x57C8, 0x0010]);
    env.backend.set(D(0).state(), 0x0003);
    env.step(|b| sem::exec(b, Insn::Dbcc, 0x57C8, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x0002);
    match env.backend.ctrl {
        Ctrl::Jump(t) => assert_eq!(t, 0x1012), // pc+2+0x10
        c => panic!("unexpected ctrl: {c:?}"),
    }

    // Z=1（条件真）なら減算も分岐もしない。
    let mut env = env_with_code(&[0x57C8, 0x0010]);
    env.backend.set(D(0).state(), 0x0003);
    env.backend.set(sem::ccr_ref(), 1 << sem::sr_bit::Z);
    env.step(|b| sem::exec(b, Insn::Dbcc, 0x57C8, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x0003);
    assert_eq!(env.backend.ctrl, Ctrl::Fallthrough);

    // lo=0 → lo-1=0xFFFF になれば分岐しない（カウンタ終了）。
    let mut env = env_with_code(&[0x57C8, 0x0010]);
    env.backend.set(D(0).state(), 0xA500_0000);
    env.step(|b| sem::exec(b, Insn::Dbcc, 0x57C8, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0xA500_FFFF);
    assert_eq!(env.backend.ctrl, Ctrl::Fallthrough);
}

/// C7: 固定条件の両端と decode 排他。
#[test]
fn scc_dbcc_fixed_cc() {
    use polyisa_engine::interp::Ctrl;

    // sf D0（0x51C0: cc=1=F）は常に 0x00。
    let mut env = env_with_code(&[0x51C0]);
    env.backend.set(D(0).state(), 0xFF);
    env.step(|b| sem::exec(b, Insn::Scc, 0x51C0, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()) & 0xFF, 0x00);

    // dbt（0x50C8: cc=0=T）は減算も分岐もしない。
    let mut env = env_with_code(&[0x50C8, 0x0010]);
    env.backend.set(D(0).state(), 0x0003);
    env.step(|b| sem::exec(b, Insn::Dbcc, 0x50C8, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x0003);
    assert_eq!(env.backend.ctrl, Ctrl::Fallthrough);

    // scc をメモリ (a0) 宛に書く。
    let mut env = env_with_data(&[0x50D0], &[0x00]);
    env.backend.set(A(0).state(), 0x4000);
    env.step(|b| sem::exec(b, Insn::Scc, 0x50D0, 0x1000))
        .unwrap();
    let mut buf = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x4000), &mut buf, DRD)
        .unwrap();
    assert_eq!(buf[0], 0xFF);

    // decode 排他: emode=1 の語は scc ではなく dbcc。
    assert_eq!(polyisa_guest_m68k::decode(0x57C0, 16), Some(Insn::Scc));
    assert_eq!(polyisa_guest_m68k::decode(0x57C8, 16), Some(Insn::Dbcc));
    // qsz!=3 の語は addq/subq であって scc/dbcc ではない。
    assert_eq!(polyisa_guest_m68k::decode(0x5240, 16), Some(Insn::Addq));
}

/// C8: lea/pea/link/unlk。
// Ref: SPEC-M68K-PRM (Rev 1) §LEA/PEA/LINK/UNLK.
#[test]
fn lea_pea_link_unlk() {
    // lea (a0),a1: 0x43D0。アドレスそのものを a1 へ（旗不変）。
    let mut env = env_with_code(&[0x43D0]);
    env.backend.set(A(0).state(), 0x5000);
    env.backend.set(sem::ccr_ref(), 0x1F);
    env.step(|b| sem::exec(b, Insn::Lea, 0x43D0, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(A(1).state()), 0x5000);
    assert_eq!(env.backend.get(sem::ccr_ref()), 0x1F);

    // lea ($4000).w,a0: 0x41F8 + 拡張語。
    let mut env = env_with_code(&[0x41F8, 0x4000]);
    env.step(|b| sem::exec(b, Insn::Lea, 0x41F8, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(A(0).state()), 0x4000);

    // lea に非制御 EA（(a0)+）を与えると illegal。
    let mut env = env_with_code(&[0x43D8]);
    assert!(
        env.step(|b| sem::exec(b, Insn::Lea, 0x43D8, 0x1000))
            .is_err()
    );

    // pea (a0): 0x4850。a0 の値を long で push。
    let mut env = env_with_data(&[0x4850], &[]);
    env.backend.set(A(0).state(), 0x6000);
    env.backend.set(sem::Ssp.state(), 0x4004);
    env.backend.set(sem::sr_ref(), 1 << sem::sr_bit::S);
    env.step(|b| sem::exec(b, Insn::Pea, 0x4850, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(sem::Ssp.state()), 0x4000);
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x4000), &mut buf, DRD)
        .unwrap();
    assert_eq!(u32::from_be_bytes(buf), 0x6000);

    // link a1,#-4: 0x4E51 + 0xFFFC。
    // ssp=0x4008 → sp-=4 → mem[0x4004]=a1旧値、a1=0x4004、sp=0x4004-4=0x4000。
    let mut env = env_with_data(&[0x4E51, 0xFFFC], &[]);
    env.backend.set(A(1).state(), 0x1234_5678);
    env.backend.set(sem::Ssp.state(), 0x4008);
    env.backend.set(sem::sr_ref(), 1 << sem::sr_bit::S);
    env.step(|b| sem::exec(b, Insn::Link, 0x4E51, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(A(1).state()), 0x4004);
    assert_eq!(env.backend.get(sem::Ssp.state()), 0x4000);
    env.backend
        .mem
        .read(VirtAddr(0x4004), &mut buf, DRD)
        .unwrap();
    assert_eq!(u32::from_be_bytes(buf), 0x1234_5678);

    // unlk a1: 0x4E59。sp=a1=0x4000、pop → a1=mem値、sp=0x4004。
    let mut env = env_with_data(&[0x4E59], &[]);
    env.backend.set(A(1).state(), 0x4000);
    env.backend.set(sem::Ssp.state(), 0x4000);
    env.backend.set(sem::sr_ref(), 1 << sem::sr_bit::S);
    env.backend
        .mem
        .write(VirtAddr(0x4000), &0xABCD_1234u32.to_be_bytes())
        .unwrap();
    env.step(|b| sem::exec(b, Insn::Unlk, 0x4E59, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(A(1).state()), 0xABCD_1234);
    assert_eq!(env.backend.get(sem::Ssp.state()), 0x4004);

    // 語数: link は常に 1、lea/pea は EA 拡張語。
    assert_eq!(ea::insn_ext_words(Insn::Link, 0x4E51), Some(1));
    assert_eq!(ea::insn_ext_words(Insn::Unlk, 0x4E59), Some(0));
    assert_eq!(ea::insn_ext_words(Insn::Lea, 0x41F8), Some(1)); // abs.w
    assert_eq!(ea::insn_ext_words(Insn::Pea, 0x4850), Some(0)); // (a0)
}

/// C8: decode 排他と a7 辺の挙動。
#[test]
fn lea_pea_link_unlk_edge() {
    // decode 排他: 0x4ED0=jmp(a0) vs 0x4FD0=lea(a0),a7（bit8）。
    assert_eq!(polyisa_guest_m68k::decode(0x4ED0, 16), Some(Insn::Jmp));
    assert_eq!(polyisa_guest_m68k::decode(0x4FD0, 16), Some(Insn::Lea));
    assert_eq!(polyisa_guest_m68k::decode(0x4E50, 16), Some(Insn::Link));
    assert_eq!(polyisa_guest_m68k::decode(0x4E59, 16), Some(Insn::Unlk));
    assert_eq!(polyisa_guest_m68k::decode(0x4E71, 16), Some(Insn::Nop));
    // 0x4840 は swap（C9 で実装済み）— pea の emode=0 空間。
    assert_eq!(polyisa_guest_m68k::decode(0x4840, 16), Some(Insn::Swap));

    // link a7,#-4: sp は「push 後の sp + disp」。ssp=0x4008 →
    // mem[0x4004]=0x4008、a7=0x4004-4=0x4000。
    let mut env = env_with_data(&[0x4E57, 0xFFFC], &[]);
    env.backend.set(sem::Ssp.state(), 0x4008);
    env.backend.set(sem::sr_ref(), 1 << sem::sr_bit::S);
    env.step(|b| sem::exec(b, Insn::Link, 0x4E57, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(sem::Ssp.state()), 0x4000);
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x4004), &mut buf, DRD)
        .unwrap();
    assert_eq!(u32::from_be_bytes(buf), 0x4008);

    // unlk a7: sp=a7 のあと pop 値が a7 に残る（最後の書き込み優先）。
    let mut env = env_with_data(&[0x4E5F], &[]);
    env.backend.set(sem::Ssp.state(), 0x4000);
    env.backend.set(sem::sr_ref(), 1 << sem::sr_bit::S);
    env.backend
        .mem
        .write(VirtAddr(0x4000), &0xDEAD_BEEFu32.to_be_bytes())
        .unwrap();
    env.step(|b| sem::exec(b, Insn::Unlk, 0x4E5F, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(sem::Ssp.state()), 0xDEAD_BEEF);
}

/// C9: exg/swap/ext。
// Ref: SPEC-M68K-PRM (Rev 1) §EXG/SWAP/EXT.
#[test]
fn exg_swap_ext() {
    // exg d0,d1: 0xC141。32bit 交換、旗不変。
    let mut env = env_with_code(&[0xC141]);
    env.backend.set(D(0).state(), 0x1111_2222);
    env.backend.set(D(1).state(), 0x3333_4444);
    env.backend.set(sem::ccr_ref(), 0x1F);
    env.step(|b| sem::exec(b, Insn::ExgDd, 0xC141, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x3333_4444);
    assert_eq!(env.backend.get(D(1).state()), 0x1111_2222);
    assert_eq!(env.backend.get(sem::ccr_ref()), 0x1F);

    // exg a0,a1: 0xC149。
    let mut env = env_with_code(&[0xC149]);
    env.backend.set(A(0).state(), 0x1000);
    env.backend.set(A(1).state(), 0x2000);
    env.step(|b| sem::exec(b, Insn::ExgAa, 0xC149, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(A(0).state()), 0x2000);
    assert_eq!(env.backend.get(A(1).state()), 0x1000);

    // exg d0,a0: 0xC188（dreg=0、ereg=0）。
    let mut env = env_with_code(&[0xC188]);
    env.backend.set(D(0).state(), 0xAAAA);
    env.backend.set(A(0).state(), 0xBBBB);
    env.step(|b| sem::exec(b, Insn::ExgDa, 0xC188, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0xBBBB);
    assert_eq!(env.backend.get(A(0).state()), 0xAAAA);

    // swap d0: 0x4840。0x1234_5678 → 0x5678_1234、N=0 Z=0、X 保持。
    let mut env = env_with_code(&[0x4840]);
    env.backend.set(D(0).state(), 0x1234_5678);
    env.backend.set(sem::ccr_ref(), 0x1F);
    env.step(|b| sem::exec(b, Insn::Swap, 0x4840, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x5678_1234);
    // 0x1F & !0b1111 | N/Z → bit4(X) のみ残る。
    assert_eq!(env.backend.get(sem::ccr_ref()), 0x10);

    // swap で負数: 0x0000_8000 → 0x8000_0000 → N=1。
    let mut env = env_with_code(&[0x4840]);
    env.backend.set(D(0).state(), 0x0000_8000);
    env.step(|b| sem::exec(b, Insn::Swap, 0x4840, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x8000_0000);
    assert_eq!(env.backend.get(sem::ccr_ref()) & 0x08, 0x08);

    // ext.w d0: 0x4880。byte 0x80 → word 0xFF80、上位 word 保持、N=1。
    let mut env = env_with_code(&[0x4880]);
    env.backend.set(D(0).state(), 0xABCD_0080);
    env.step(|b| sem::exec(b, Insn::ExtW, 0x4880, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0xABCD_FF80);
    assert_eq!(env.backend.get(sem::ccr_ref()) & 0x08, 0x08);

    // ext.l d0: 0x48C0。word 0x7FFF → 0x0000_7FFF、N=0 Z=0。
    let mut env = env_with_code(&[0x48C0]);
    env.backend.set(D(0).state(), 0x1234_7FFF);
    env.step(|b| sem::exec(b, Insn::ExtL, 0x48C0, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x0000_7FFF);
    assert_eq!(env.backend.get(sem::ccr_ref()) & 0x0C, 0x00);

    // decode: exg の空間は and_*_dn と排他。
    assert_eq!(polyisa_guest_m68k::decode(0xC140, 16), Some(Insn::ExgDd));
    assert_eq!(polyisa_guest_m68k::decode(0xC148, 16), Some(Insn::ExgAa));
    assert_eq!(polyisa_guest_m68k::decode(0xC188, 16), Some(Insn::ExgDa));
    assert_eq!(polyisa_guest_m68k::decode(0x4840, 16), Some(Insn::Swap));
    assert_eq!(polyisa_guest_m68k::decode(0x4880, 16), Some(Insn::ExtW));
    assert_eq!(polyisa_guest_m68k::decode(0x48C0, 16), Some(Insn::ExtL));
    // and.l d0,d0 (0xC180) は emode=0 で残る。
    assert_eq!(polyisa_guest_m68k::decode(0xC180, 16), Some(Insn::AndLDn));
}

/// C10: movem/movep。
// Ref: SPEC-M68K-PRM (Rev 1) §MOVEM/MOVEP.
#[test]
fn movem_movep() {
    // movem.l <list>,(a0) = 0100 1000 11 010 000 = 0x48D0、mask 0x0003。
    let mut env = env_with_data(&[0x48D0, 0x0003], &[]);
    env.backend.set(D(0).state(), 0x1111_2222);
    env.backend.set(D(1).state(), 0x3333_4444);
    env.backend.set(A(0).state(), 0x4000);
    env.backend.set(sem::ccr_ref(), 0x1F);
    env.step(|b| sem::exec(b, Insn::MovrmL, 0x48D0, 0x1000))
        .unwrap();
    let mut buf = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x4000), &mut buf, DRD)
        .unwrap();
    assert_eq!(&buf[..4], &0x1111_2222u32.to_be_bytes());
    assert_eq!(&buf[4..8], &0x3333_4444u32.to_be_bytes());
    assert_eq!(env.backend.get(sem::ccr_ref()), 0x1F);

    // mrmem.w (a0),<list>: 0x4C90、mask 0x0001 → d0 = sext16(mem)。
    let mut env = env_with_data(&[0x4C90, 0x0001], &[]);
    env.backend.set(A(0).state(), 0x4000);
    env.backend
        .mem
        .write(VirtAddr(0x4000), &0x8000u16.to_be_bytes())
        .unwrap();
    env.step(|b| sem::exec(b, Insn::MrmemW, 0x4C90, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0xFFFF_8000);

    // movrm.w -(a7): 0x48A7? -(a7) = 0x48 27 系… 0100 1000 10 100 111 = 0x48A7。
    // mask 0x8001 → predec 反転: bit0=A7, bit15=D0 → A7(自身)とD0 を退避。
    let mut env = env_with_data(&[0x48A7, 0x8001], &[]);
    env.backend.set(D(0).state(), 0x0000_BEEF);
    env.backend.set(sem::Ssp.state(), 0x4004);
    env.backend.set(sem::sr_ref(), 1 << sem::sr_bit::S);
    env.step(|b| sem::exec(b, Insn::MovrmW, 0x48A7, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(sem::Ssp.state()), 0x4000);
    // 格納値は初期値のまま（predec でも減算前の An が書かれる）。
    let mut buf2 = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x4000), &mut buf2, DRD)
        .unwrap();
    assert_eq!(&buf2[..2], &0xBEEFu16.to_be_bytes()); // d0
    assert_eq!(&buf2[2..4], &0x4004u16.to_be_bytes()); // a7 初期値

    // mrmem.l (a0)+,<list>: 0x4CD8、mask 0x8000 → a7 = mem、
    // a0 += 4。
    let mut env = env_with_data(&[0x4CD8, 0x8000], &[]);
    env.backend.set(A(0).state(), 0x4000);
    env.backend.set(sem::sr_ref(), 1 << sem::sr_bit::S);
    env.backend
        .mem
        .write(VirtAddr(0x4000), &0x7777_6666u32.to_be_bytes())
        .unwrap();
    env.step(|b| sem::exec(b, Insn::MrmemL, 0x4CD8, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(sem::Ssp.state()), 0x7777_6666);
    assert_eq!(env.backend.get(A(0).state()), 0x4004);

    // movep.w (d16,a0),d0: 0x0108 + 変位 0x0000。
    // mem[0x4000]=0xAB, mem[0x4002]=0xCD → d0.w = 0xABCD（上位 word 保持）。
    let mut env = env_with_data(&[0x0108, 0x0000], &[0xAB, 0, 0xCD]);
    env.backend.set(A(0).state(), 0x4000);
    env.backend.set(D(0).state(), 0x1234_5678);
    env.step(|b| sem::exec(b, Insn::MovepWm, 0x0108, 0x1000))
        .unwrap();
    assert_eq!(env.backend.get(D(0).state()), 0x1234_ABCD);

    // movep.l d0→(d16,a0): 0x01C8 + 変位 0x0002 → mem[a0+2+{0,2,4,6}]。
    let mut env = env_with_data(&[0x01C8, 0x0002], &[]);
    env.backend.set(A(0).state(), 0x4000);
    env.backend.set(D(0).state(), 0x11_22_33_44);
    env.step(|b| sem::exec(b, Insn::MovepLr, 0x01C8, 0x1000))
        .unwrap();
    let mut buf3 = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x4002), &mut buf3, DRD)
        .unwrap();
    assert_eq!(buf3, [0x11, 0, 0x22, 0, 0x33, 0, 0x44, 0]);

    // 語数: movrm は EA 拡張語 + マスク1語。
    assert_eq!(ea::insn_ext_words(Insn::MovrmW, 0x48A0), Some(1)); // -(a0)
    assert_eq!(ea::insn_ext_words(Insn::MrmemL, 0x4CF8), Some(2)); // abs.w
    assert_eq!(ea::insn_ext_words(Insn::MovepWm, 0x0108), Some(1));
    // movrm.l <list>,($4000).w: 0x48F8、mask 0x0003、abs.w 拡張語。
    let mut env = env_with_data(&[0x48F8, 0x0003, 0x4000], &[]);
    env.backend.set(D(0).state(), 0xAAAA);
    env.backend.set(D(1).state(), 0xBBBB);
    env.step(|b| sem::exec(b, Insn::MovrmL, 0x48F8, 0x1000))
        .unwrap();
    let mut buf4 = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x4000), &mut buf4, DRD)
        .unwrap();
    assert_eq!(&buf4[..4], &0x0000_AAAAu32.to_be_bytes());
    assert_eq!(&buf4[4..8], &0x0000_BBBBu32.to_be_bytes());
    assert_eq!(ea::insn_ext_words(Insn::MovrmL, 0x48F8), Some(2));

    // movrm に (a0)+ は illegal。
    let mut env = env_with_data(&[0x48D8, 0x0001], &[]);
    assert!(
        env.step(|b| sem::exec(b, Insn::MovrmW, 0x48D8, 0x1000))
            .is_err()
    );
}
