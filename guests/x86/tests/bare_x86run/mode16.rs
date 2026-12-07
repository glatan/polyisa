// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 16 ビット実モードおよび 80186／80286 世代差の実行テストである（実効アドレス折返し・BCD・特権・分岐）。

use super::harness::{X64Exit, env16, run16m};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::VirtAddr;
use polyisa_sem::Backend as _;
#[test]
fn run16_mov_ax_bx() {
    // 89 D8 = mov ax,bx（既定 osize は 16）。
    let mut env = env16(&[0x89, 0xD8], 0x1000);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0xAAAA_0000);
        polyisa_guest_x86::sem::write64(b, Gpr(3), 0x1234_5678);
        Ok(())
    })
    .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(0).state()), 0xAAAA_5678);
}

#[test]
fn run16_mov_eax_p66() {
    // 8088 には 0x66 接頭辞はなく、0x76 (jbe) の別名として実行される。
    // ZF=1 なら +2 分岐が取られ IP は 0x1004 へ進む。
    let mut env = env16(&[0x66, 0x02, 0x90, 0x90], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x40);
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
}

#[test]
fn run16_ea16_ds_base() {
    // 8B 07 = mov ax,[bx]。DS=0x100 の基底 0x1000 に BX=0x10 で 0x1010 を読む。
    let mut env = env16(&[0x8B, 0x07], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(3), 0x100);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(3), 0x10);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1010), &0xBEEFu16.to_le_bytes())
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 0xBEEF);
}

#[test]
fn run16_ea16_bp_uses_ss() {
    // 8B 46 04 = mov ax,[bp+4]。BP 系の既定セグメントは SS。
    let mut env = env16(&[0x8B, 0x46, 0x04], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(2), 0x200);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(5), 0x20);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2024), &0xCAFEu16.to_le_bytes())
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 0xCAFE);
}

#[test]
fn run16_seg_override_cs() {
    // 2E 8B 07 = mov ax, cs:[bx]。CS=0x100 の基底 0x1000 に BX=0x10 で
    // 0x1010 を読む。実モードでは CS セレクタがフェッチ基底でもあるため
    // IP=0 から CS*16=0x1000 のコードを実行する。
    let mut env = env16(&[0x2E, 0x8B, 0x07], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(1), 0x100);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(3), 0x10);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1010), &0xD00Du16.to_le_bytes())
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x3 });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 0xD00D);
}

#[test]
fn run16_push_pop_ss() {
    // SS=0x200（基底 0x2000）、SP=0x20。mov ax,0x42; push ax; pop bx。
    // push は SP-2=0x1E に書く（実番地 0x201E）。
    let mut env = env16(&[0xB8, 0x42, 0x00, 0x50, 0x5B], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(2), 0x200);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x20);
        Ok(())
    })
    .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 3);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    assert_eq!(env.backend.get(Gpr(3).state()) & 0xFFFF, 0x42);
    assert_eq!(env.backend.get(Gpr(4).state()) & 0xFFFF, 0x20);
    let mut buf = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x201E), &mut buf, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u16::from_le_bytes(buf), 0x42);
}

#[test]
fn run16_push_sp_wrap() {
    // SP=0 から push は SP=0xFFFE に書き、ESP 上位は保持する。
    let mut env = env16(&[0xB8, 0x42, 0x00, 0x50], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(2), 0x000);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0xABCD_0000);
        Ok(())
    })
    .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 2);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(env.backend.get(Gpr(4).state()), 0xABCD_FFFE);
    let mut buf = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0xFFFE), &mut buf, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u16::from_le_bytes(buf), 0x42);
}

#[test]
fn run16_cs_base_fetch() {
    // CS=0x100 のときフェッチ番地は CS*16+IP。IP=0 → 0x1000。
    let mut env = env16(&[0xBB, 0x5A, 0x00], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(1), 0x100);
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x3 });
    assert_eq!(env.backend.get(Gpr(3).state()) & 0xFFFF, 0x5A);
}

#[test]
fn run16_movsb_ds_es() {
    // A4 = movsb。DS:SI から読み ES:DI に書く。
    // DS=0x100,ES=0x200、SI=5,DI=7 → 0x1005→0x2007。
    let mut env = env16(&[0xA4], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(3), 0x100);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(0), 0x200);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(6), 5);
        polyisa_guest_x86::sem::write64(b, Gpr(7), 7);
        Ok(())
    })
    .unwrap();
    env.backend.mem.write(VirtAddr(0x1005), &[0x77]).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1001 });
    let mut buf = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x2007), &mut buf, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(buf[0], 0x77);
    // SI,DI はともに +1。
    assert_eq!(env.backend.get(Gpr(6).state()) & 0xFFFF, 6);
    assert_eq!(env.backend.get(Gpr(7).state()) & 0xFFFF, 8);
}

#[test]
fn run16_p67_asize32() {
    // 0x67 は 8088 ではアドレスサイズ接頭辞ではなく 0x77 (ja) の別名。
    // CF=0 かつ ZF=0 なら +2 分岐が取られる。
    let mut env = env16(&[0x67, 0x02, 0x90, 0x90], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
}

#[test]
fn run16_ea16_word_wrap() {
    // 8B 07 = mov ax,[bx]。BX=0xFFFF, DS=0x100 → 下位は DS:0xFFFF（実番地
    // 0x1FFF）、上位はセグメント内折り返しで DS:0x0000（実番地 0x1000）。
    let mut env = env16(&[0x8B, 0x07], 0x4000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(3), 0x100);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(3), 0xFFFF);
        Ok(())
    })
    .unwrap();
    env.backend.mem.write(VirtAddr(0x10FFF), &[0xAA]).unwrap();
    env.backend.mem.write(VirtAddr(0x1000), &[0xBB]).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x4000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x4002 });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 0xBBAA);
}

#[test]
fn run16_rep_movsw_wrap() {
    // F3 A5 = rep movsw。SI=0xFFFF の読みは 0xFFFF+0x0000 に折り返す。
    let mut env = env16(&[0xF3, 0xA5], 0x4000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(3), 0x100); // DS
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(0), 0x200); // ES
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(1), 1); // CX
        polyisa_guest_x86::sem::write64(b, Gpr(6), 0xFFFF); // SI
        polyisa_guest_x86::sem::write64(b, Gpr(7), 4); // DI
        Ok(())
    })
    .unwrap();
    env.backend.mem.write(VirtAddr(0x10FFF), &[0xAA]).unwrap();
    env.backend.mem.write(VirtAddr(0x1000), &[0xBB]).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x4000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x4002 });
    let mut buf = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x2004), &mut buf, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u16::from_le_bytes(buf), 0xBBAA);
    assert_eq!(env.backend.get(Gpr(6).state()) & 0xFFFF, 0x0001);
    assert_eq!(env.backend.get(Gpr(7).state()) & 0xFFFF, 0x0006);
}

#[test]
fn run16_setmo_cl() {
    // D3 F6 = setmo si,cl（8088 /6 undocumented）。CL=0 なら結果・旗とも不変、
    // CL!=0 なら SI=0xFFFF で論理旗型（SZP 更新、CF/OF/AF=0）。
    let mut env = env16(&[0xD3, 0xF6], 0x1000);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(1), 0);
        polyisa_guest_x86::sem::write64(b, Gpr(6), 0x1234);
        Ok(())
    })
    .unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::eflags_ref(), 0x08D5);
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(6).state()) & 0xFFFF, 0x1234);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()),
        0x08D5
    );

    let mut env = env16(&[0xD3, 0xF6], 0x1000);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(1), 5);
        polyisa_guest_x86::sem::write64(b, Gpr(6), 0x1234);
        Ok(())
    })
    .unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::eflags_ref(), 0x08D5);
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(6).state()) & 0xFFFF, 0xFFFF);
    // SZP(0xFFFF)=SF|PF、CF/OF/AF=0。
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
        0x84
    );
}

#[test]
fn run16_daa_af_edges() {
    // DAA: AL=0x9E, AF=1, CF=0 → +6 のみ（第2補正なし）。8088 実測。
    let mut env = env16(&[0x27], 0x1000);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x9E);
        Ok(())
    })
    .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x10);
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1001 });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFF, 0xA4);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 0);

    // AL=0xFD, AF=0, CF=0 → +0x66（第2補正あり）。
    let mut env = env16(&[0x27], 0x1000);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0xFD);
        Ok(())
    })
    .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1001 });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFF, 0x63);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 1);
}

#[test]
fn run16_aaa_independent_ah() {
    // AAA: AX=0x72FF → AH+1 と AL+6 は独立（桁上げは伝搬しない）→ 0x7305。
    let mut env = env16(&[0x37], 0x1000);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x72FF);
        Ok(())
    })
    .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1001 });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 0x7305);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x11,
        0x11
    );
}

#[test]
fn run16_imul8_flags() {
    // F6 2F = imul byte [bx]。AL=0xEC（-20）* [bx]=0x06 → AX=0xFF88。
    // IMUL 旗: chk = AH - sext(AL) = 0xFF - 0xFF = 0 → Z=1,S=0,P=1、
    // CF=OF=0、AF = AL<0 && AH&0xF==0xF → 1（8088 実測）。
    let mut env = env16(&[0xF6, 0x2F], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(3), 0x200);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0xEC);
        polyisa_guest_x86::sem::write64(b, Gpr(3), 0x10);
        Ok(())
    })
    .unwrap();
    env.backend.mem.write(VirtAddr(0x2010), &[0x06]).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 0xFF88);
    // OF|SF|ZF|AF|PF|CF = 0|0|1|1|1|0
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
        0x54
    );
}

#[test]
fn run16_int3_ivt() {
    // CC = int3。FLAGS/CS/次の IP を SS:SP-6 へ積み IVT[3] (0x0C) へ飛ぶ。
    // 積まれる FLAGS は IF/TF クリア前の元値、IF/TF はクリアされる。
    let mut env = env16(&[0xCC], 0x1000);
    env.backend
        .mem
        .write(VirtAddr(0x0C), &[0x00, 0x04, 0x00, 0x03])
        .unwrap(); // IVT[3] = 0300:0400
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(2), 0x200); // SS=0x200 → base 0x2000
    env.backend.set(Gpr(4).state(), 0x1000); // SP
    env.backend
        .set(polyisa_guest_x86::sem::eflags_ref(), 0xF302);
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x0400 });
    assert_eq!(env.backend.get(Gpr(4).state()) & 0xFFFF, 0x0FFA);
    let mut stk = [0u8; 6];
    env.backend
        .mem
        .read(
            VirtAddr(0x2FFA),
            &mut stk,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(stk, [0x01, 0x10, 0x00, 0x00, 0x02, 0xF3]); // ip_next, cs, flags
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x300,
        0
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::sreg_ref(1)), 0x0300);
}

#[test]
fn run16_gdtr_idtr_roundtrip() {
    // 実モードは CPL0 相当なので LGDT/LIDT を実行できる。
    // 16 ビット addressing の mod=00/rm=110 は disp16 直参照。
    let prog = &[
        0x0F, 0x01, 0x16, 0x00, 0x21, // lgdt [0x2100]
        0x0F, 0x01, 0x06, 0x00, 0x22, // sgdt [0x2200]
        0x0F, 0x01, 0x1E, 0x00, 0x21, // lidt [0x2100]
        0x0F, 0x01, 0x0E, 0x08, 0x22, // sidt [0x2208]
    ];
    let mut env = env16(prog, 0x1000);
    env.backend
        .mem
        .write(VirtAddr(0x2100), &[0x34, 0x12, 0xBC, 0x9A, 0x78, 0x56])
        .unwrap();
    let out = run16m(&mut env, 0x1000, "i286", 4);
    assert!(matches!(out, Outcome::StepLimit { .. }), "{out:?}");
    let acc = polyisa_mem::Access::DATA_LE;
    let mut a = [0u8; 6];
    let mut b = [0u8; 6];
    env.backend.mem.read(VirtAddr(0x2200), &mut a, acc).unwrap();
    env.backend.mem.read(VirtAddr(0x2208), &mut b, acc).unwrap();
    assert_eq!(a, [0x34, 0x12, 0xBC, 0x9A, 0x78, 0x56], "sgdt");
    assert_eq!(b, [0x34, 0x12, 0xBC, 0x9A, 0x78, 0x56], "sidt");
}

#[test]
fn run16_sysret_ud_ivt() {
    // SYSRET は実モードでは #UD。VM を止めず IVT[6] へ配送し、
    // フォールト命令の IP を積む。
    let mut env = env16(&[0x0F, 0x07], 0x1000);
    env.backend
        .mem
        .write(VirtAddr(0x18), &[0x00, 0x04, 0x00, 0x03])
        .unwrap(); // IVT[6] = 0300:0400
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(2), 0x200);
    env.backend.set(Gpr(4).state(), 0x1000);
    let out = run16m(&mut env, 0x1000, "x86_64", 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x0400 });
    let mut stk = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x2FFA), &mut stk, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u16::from_le_bytes(stk), 0x1000, "faulting ip");
}

#[test]
fn run16_iret() {
    // CF = iret。スタックから IP、CS、FLAGS を戻す（POPF と同じ強制ビット）。
    let mut env = env16(&[0xCF], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(2), 0x200);
    env.backend.set(Gpr(4).state(), 0x1000);
    env.backend
        .mem
        .write(VirtAddr(0x3000), &[0x00, 0x05, 0x00, 0x03, 0xFF, 0xFF])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x0500 }); // ip=0x0500 (cs=0x300)
    assert_eq!(env.backend.get(Gpr(4).state()) & 0xFFFF, 0x1006);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0xFFFF,
        0xFFD7
    ); // 0xFFFF & 0x0FD5 | 0xF002
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::sreg_ref(1)), 0x0300);
}

#[test]
fn run16_callf_ptr() {
    // 9A = callf ptr16:16。CS、次の IP の順に積んで far 分岐。
    // CS=0x0100 とすると CS:IP = 0100:1000 → 物理 0x2000 にコードを置く。
    let mut env = env16(&[0x9A, 0x00, 0x10, 0x00, 0x02], 0x2000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(1), 0x0100);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(2), 0x200);
    env.backend.set(Gpr(4).state(), 0x1000);
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1000 }); // ip=0x1000 (cs=0x200)
    assert_eq!(env.backend.get(Gpr(4).state()) & 0xFFFF, 0x0FFC);
    let mut stk = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2FFC),
            &mut stk,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(stk, [0x05, 0x10, 0x00, 0x01]); // ip_next=0x1005, cs=0x0100
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::sreg_ref(1)), 0x0200);
}

#[test]
fn run16_alias_60_jo() {
    // 0x60 は 8088 では pusha ではなく 0x70 (jo) の別名。OF=1 で分岐。
    let mut env = env16(&[0x60, 0x02, 0x90, 0x90], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x800);
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
}

#[test]
fn run16_ff7_push_alias() {
    // FF /7 は 8088 では /6 push の別名。FF F8 = push ax。
    let mut env = env16(&[0xFF, 0xF8], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(2), 0x200);
    env.backend.set(Gpr(4).state(), 0x1000);
    env.backend.set(Gpr(0).state(), 0xBEEF);
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(4).state()) & 0xFFFF, 0x0FFE);
    let mut w = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2FFE),
            &mut w,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(w, [0xEF, 0xBE]);
}

#[test]
fn run16_esc_nop() {
    // 8088 には 8087 がないので ESC (D8-DF) は状態を変えずに進む。
    let mut env = env16(&[0xD8, 0xC0], 0x1000);
    env.backend.set(Gpr(0).state(), 0x1234);
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(0).state()), 0x1234);
}

#[test]
fn run16_div_entry_fault() {
    // F7 F8 = div ax。DX:AX / AX で DX=5,AX=1 → 入口比較 hi>=d で #DE。
    // 残るフラグは入口減算 hi-d = 5-1 の結果（SZP/A/C/O 全て 0）、
    // 商・剰余は書かれず、積まれる IP は次の命令（0x1002）。
    let mut env = env16(&[0xF7, 0xF8], 0x1000);
    env.backend
        .mem
        .write(VirtAddr(0), &[0x00, 0x04, 0x00, 0x03])
        .unwrap(); // IVT[0] = 0300:0400
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(2), 0x200);
    env.backend.set(Gpr(4).state(), 0x1000); // SP
    env.backend.set(Gpr(0).state(), 0x0001); // AX（除数）
    env.backend.set(Gpr(2).state(), 0x0005); // DX（被除数上位）
    env.backend
        .set(polyisa_guest_x86::sem::eflags_ref(), 0xFFFF);
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x0400 });
    assert_eq!(env.backend.get(Gpr(4).state()) & 0xFFFF, 0x0FFA);
    let mut stk = [0u8; 6];
    env.backend
        .mem
        .read(
            VirtAddr(0x2FFA),
            &mut stk,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    // ip_next=0x1002、cs=0、flags = (0xFFFF & ~0x8D5) | sub(5,1) = 0xF72A
    // （5-1=4 はパリティ奇で PF=0、SZP/A/C/O は全て 0）
    assert_eq!(stk, [0x02, 0x10, 0x00, 0x00, 0x2A, 0xF7]);
    // AX/DX はフォールトなので変更されない。
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 0x0001);
    assert_eq!(env.backend.get(Gpr(2).state()) & 0xFFFF, 0x0005);
}

#[test]
fn run16_idiv_rep_flips_quotient() {
    // F3 F6 FB = rep idiv bl。8088 の PREIDIV は内部 F1 を REP 接頭辞
    // で立てるため、通常と逆符号の商になる（実機 quirk）。
    // AX=0x000A, BL=0xFE(-2): |q|=5。rep なしなら -5 (0xFB)、
    // rep ありなら +5 (0x05)。剰余は被除数符号で 0。
    let mut env = env16(&[0xF3, 0xF6, 0xFB], 0x1000);
    env.backend.set(Gpr(0).state(), 0x000A); // AX
    env.backend.set(Gpr(3).state(), 0x00FE); // BL = -2
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 0x0005);
}

#[test]
fn run16_idiv_repne_flips_quotient() {
    // F2 (REPNE) も同じく F1 を立てる。
    let mut env = env16(&[0xF2, 0xF6, 0xFB], 0x1000);
    env.backend.set(Gpr(0).state(), 0x000A);
    env.backend.set(Gpr(3).state(), 0x00FE);
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 0x0005);
}

#[test]
fn run16_idiv_plain_quotient() {
    // 比較用に REP なし: 10 / -2 = -5、剰余 +0。
    let mut env = env16(&[0xF6, 0xFB], 0x1000);
    env.backend.set(Gpr(0).state(), 0x000A);
    env.backend.set(Gpr(3).state(), 0x00FE);
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 0x00FB);
}

#[test]
fn run16_aam0_fault() {
    // D4 00 = aam 0。除数 0 は #DE。AAM の CORD 被除数上位は 0 なので
    // 入口比較 0 - 0 のフラグ（ZF+PF）が残る。
    let mut env = env16(&[0xD4, 0x00], 0x1000);
    env.backend
        .mem
        .write(VirtAddr(0), &[0x00, 0x04, 0x00, 0x03])
        .unwrap(); // IVT[0] = 0300:0400
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(2), 0x200);
    env.backend.set(Gpr(4).state(), 0x1000);
    env.backend.set(Gpr(0).state(), 0x0037); // AX（残らない）
    env.backend
        .set(polyisa_guest_x86::sem::eflags_ref(), 0xFFFF);
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x0400 });
    let mut stk = [0u8; 6];
    env.backend
        .mem
        .read(
            VirtAddr(0x2FFA),
            &mut stk,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    // ip_next=0x1002、flags = (0xFFFF & ~0x8D5) | sub(0,0) = 0xF76E
    assert_eq!(stk, [0x02, 0x10, 0x00, 0x00, 0x6E, 0xF7]);
    // AX は書かれない。
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 0x0037);
}

#[test]
fn run16_xlat_offset_wrap() {
    // D7 = xlat。BX+AL が 0xFFFF を越えるとオフセットは 16 ビットに
    // 折り返す。BX=0xFFE7, AL=0xE0 → off=0x00C7、DS=0x100 → 0x10C7。
    let mut env = env16(&[0xD7], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(3), 0x100);
    env.backend.set(Gpr(3).state(), 0xFFE7); // BX
    env.backend.set(Gpr(0).state(), 0x00E0); // AX (AL=0xE0)
    env.backend.mem.write(VirtAddr(0x10C7), &[0x5A]).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1001 });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 0x005A);
}

#[test]
fn run16_generation_push_sp() {
    // PUSH SP: 8086/8088 はデクリメント後の SP、80186/80286 は元の値を積む。
    for (model, want) in [("i8088", 0x7FFEu32), ("i186", 0x8000), ("i286", 0x8000)] {
        let mut env = env16(&[0x54, 0x58], 0x1000); // push sp; pop ax
        env.backend.set(polyisa_guest_x86::sem::sreg_ref(2), 0);
        env.step(|b| {
            polyisa_guest_x86::sem::write64(b, Gpr(4), 0x8000);
            Ok(())
        })
        .unwrap();
        let out = run16m(&mut env, 0x1000, model, 2);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 }, "{model}");
        assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, want, "{model}");
    }
}

#[test]
fn run16_generation_div_fault_ip() {
    // 除算例外の積まれる IP: 8088/186 は次命令 (0x1002)、286 以降は命令先頭 (0x1000)。
    for (model, want_ip) in [("i8088", 0x1002u16), ("i286", 0x1000)] {
        let mut env = env16(&[0xF7, 0xF8], 0x1000); // div ax
        env.backend
            .mem
            .write(VirtAddr(0), &[0x00, 0x04, 0x00, 0x03])
            .unwrap(); // IVT[0] = 0300:0400
        env.backend.set(polyisa_guest_x86::sem::sreg_ref(2), 0x200);
        env.step(|b| {
            polyisa_guest_x86::sem::write64(b, Gpr(4), 0x1000);
            polyisa_guest_x86::sem::write64(b, Gpr(0), 0x0001);
            polyisa_guest_x86::sem::write64(b, Gpr(2), 0x0005);
            Ok(())
        })
        .unwrap();
        let out = run16m(&mut env, 0x1000, model, 1);
        assert_eq!(out, Outcome::StepLimit { pc: 0x0400 }, "{model}");
        let mut stk = [0u8; 6];
        env.backend
            .mem
            .read(VirtAddr(0x2FFA), &mut stk, polyisa_mem::Access::DATA_LE)
            .unwrap();
        assert_eq!(u16::from_le_bytes([stk[0], stk[1]]), want_ip, "{model}");
    }
}

#[test]
fn run16_generation_shift_mask() {
    // シフト回数: 8088 は CL=33 をそのまま反復（16 ビットから全ビット押し出し）、
    // 286 以降は 33 & 31 = 1 回。
    let prog = &[0xB1, 0x21, 0xB8, 0x01, 0x00, 0xD3, 0xE0]; // mov cl,33; mov ax,1; shl ax,cl
    for (model, want) in [("i8088", 0u32), ("i186", 2u32), ("i286", 2u32)] {
        let mut env = env16(prog, 0x1000);
        let out = run16m(&mut env, 0x1000, model, 3);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1007 }, "{model}");
        assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, want, "{model}");
    }
}

#[test]
fn run16_pop_cs() {
    // 0F = POP CS（8086/80186 のみ）。SS:SP から CS を得る。
    let mut env = env16(&[0x0F], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(2), 0);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x8000);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x8000), &[0x34, 0x12])
        .unwrap();
    let _ = run16m(&mut env, 0x1000, "i8088", 1);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::sreg_ref(1)), 0x1234);
    assert_eq!(env.backend.get(Gpr(4).state()) & 0xFFFF, 0x8002);
}

#[test]
fn run16_286_smsw_lmsw() {
    // 0F 01 E0 = SMSW AX、0F 01 F0 = LMSW AX。MSW 既定値は 0xFFF0 で、
    // PE=0 の LMSW は状態を変えない。
    let prog = &[0x0F, 0x01, 0xE0, 0x0F, 0x01, 0xF0];
    let mut env = env16(prog, 0x1000);
    let out = run16m(&mut env, 0x1000, "x86_64", 2);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 0xFFF0);
}

#[test]
fn run16_ins_outs() {
    // 6C = INSB（DX ポート → ES:DI）、6E = OUTSB（DS:SI → DX ポート）。
    let mut env = env16(&[0x6C, 0x6E], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(3), 0x100); // DS
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(0), 0x200); // ES
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(6), 0x40); // SI
        polyisa_guest_x86::sem::write64(b, Gpr(7), 0x50); // DI
        polyisa_guest_x86::sem::write64(b, Gpr(2), 0x3F8); // DX
        Ok(())
    })
    .unwrap();
    env.backend.ports[0x3F8] = 0xAB;
    env.backend.mem.write(VirtAddr(0x1040), &[0xCD]).unwrap();
    let out = run16m(&mut env, 0x1000, "i186", 2);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    // INSB: ES:2050 <- 0xAB、DI=0x51。
    let mut buf = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x2050), &mut buf, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(buf[0], 0xAB);
    // OUTSB: DS:1040=0xCD → port 0x3F8。
    assert_eq!(env.backend.ports[0x3F8], 0xCD);
    assert_eq!(env.backend.get(Gpr(6).state()) & 0xFFFF, 0x41);
}

#[test]
fn run16_bound_int5() {
    // BOUND AX, [0040]。AX=5 < lo=0x10 → 割り込み 5（積む IP は命令先頭）。
    let mut env = env16(&[0x62, 0x06, 0x40, 0x00], 0x1000);
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(3), 0); // DS
    env.backend.set(polyisa_guest_x86::sem::sreg_ref(2), 0); // SS
    env.backend
        .mem
        .write(VirtAddr(0x14), &[0x00, 0x04, 0x00, 0x03])
        .unwrap(); // IVT[5] = 0300:0400
    env.backend
        .mem
        .write(VirtAddr(0x40), &[0x10, 0x00, 0x20, 0x00])
        .unwrap(); // lo=0x10 hi=0x20
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 5); // AX
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x8000); // SP
        Ok(())
    })
    .unwrap();
    let out = run16m(&mut env, 0x1000, "i186", 1);
    assert_eq!(out, Outcome::StepLimit { pc: 0x0400 });
    // 積まれる IP は BOUND 命令の先頭 0x1000。
    let mut buf = [0u8; 6];
    env.backend
        .mem
        .read(VirtAddr(0x7FFA), &mut buf, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(&buf[0..2], &[0x00, 0x10]);
}

#[test]
fn run16_flags_top_bits() {
    // PUSHF: 8088 は bit12-15 が常に 1、286 以降は 0。
    for (model, want) in [("i8088", 0xF002u32), ("i286", 0x0002)] {
        let mut env = env16(&[0x9C, 0x58], 0x1000); // pushf; pop ax
        env.backend.set(polyisa_guest_x86::sem::sreg_ref(2), 0);
        env.backend
            .set(polyisa_guest_x86::sem::eflags_ref(), 0x0002);
        env.step(|b| {
            polyisa_guest_x86::sem::write64(b, Gpr(4), 0x8000);
            Ok(())
        })
        .unwrap();
        let out = run16m(&mut env, 0x1000, model, 2);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 }, "{model}");
        assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, want, "{model}");
    }
}
