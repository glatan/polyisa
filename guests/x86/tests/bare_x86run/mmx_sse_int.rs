// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MMX・3DNow!・SSE／SSE4a 整数 SIMD 命令の実行テストである（0F 38／0F 3A・文字列比較・パック演算）。

use super::harness::{ExitOne, X64Exit, bare_x86_env, run32};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;
#[test]
fn run_xmm_movd_punpck_pshufd() {
    // 66 0F 6E C6 (movd xmm0,esi); 66 0F 60 C0 (punpcklbw); 66 0F 61 C0 (punpcklwd);
    // 66 0F 70 C0 00 (pshufd); mov rdi,rax; mov rax,60; syscall -> exit(0)
    // ここでは XMM が動くことだけ確かめ、exit コードは固定する。
    // ESI=0x44 -> 全バイト 0x44 の xmm0 を作る。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x44);
    let prog: &[u8] = &[
        0x66, 0x0F, 0x6E, 0xC6, // movd xmm0,esi
        0x66, 0x0F, 0x60, 0xC0, // punpcklbw xmm0,xmm0
        0x66, 0x0F, 0x61, 0xC0, // punpcklwd xmm0,xmm0
        0x66, 0x0F, 0x70, 0xC0, 0x00, // pshufd xmm0,xmm0,0
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    // xmm0 の低32ビットが 0x44444444 であることを確かめる。
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!((v & 0xffff_ffff) as u32, 0x4444_4444);
}

#[test]
fn run_por_sibd32() {
    // run 経由で 66 0F EB 84 33 20 00 00 00 (POR xmm0,[RBX+RSI+0x20]) を回す。grep 0x43d15b 対応。
    // RBX=0x2000、RSI=0x10、[0x2020]=0x0F..、xmm0=0xF0.. -> xmm0=0xFF..、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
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
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            v,
        );
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0x66, 0x0F, 0xEB, 0x84, 0x33, 0x20, 0x00, 0x00, 0x00, // por xmm0,[rbx+rsi+0x20]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(v, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFu128);
}

#[test]
fn run_movq_xmm_m64_rip() {
    // run 経由で F3 0F 7E mod=00 [RIP+disp32] (MOVQ xmm0,[0x1500]) を回す。
    // [0x1500]=0x77 として xmm0 低64が 0x77 になることを確かめ、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[0x77u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let prog: &[u8] = &[
        0xF3, 0x0F, 0x7E, 0x05, 0xF8, 0x04, 0x00, 0x00, // movq xmm0,[rip+0x4f8] ([0x1500])
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(v & 0xffff_ffff_ffff_ffff, 0x77);
}

#[test]
fn run_pand_reg_direct() {
    // run 経由で 66 0F DB /r (PAND xmm0,xmm1) を回す。
    // movd で xmm0=0xFF / xmm1=0x0F を作り、PAND で xmm0=0x0F になることを確かめる。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0xFF);
    env.backend.set(Gpr(1).state(), 0x0F);
    let prog: &[u8] = &[
        0x66, 0x0F, 0x6E, 0xC6, // movd xmm0,esi (xmm0=0xFF)
        0x66, 0x0F, 0x6E, 0xC9, // movd xmm1,ecx (xmm1=0x0F)
        0x66, 0x0F, 0xDB, 0xC1, // pand xmm0,xmm1 (xmm0=0x0F)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(v & 0xffff_ffff, 0x0F);
}

#[test]
fn run_movdqa_load_xmm_rex() {
    // run 経由で REX.R 66 0F 6F CD (MOVDQA xmm9,xmm5) を回す。
    // movd で xmm5 下位=0xAABBCCDD を作り、転送で xmm9 が等しくなることを確かめる。
    // MOVDQA は MovdquLoadXmm を共用する。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(5).state(), 0xAABB_CCDD);
    let prog: &[u8] = &[
        0x66, 0x0F, 0x6E, 0xED, // movd xmm5,ebp (xmm5=0xAABBCCDD)
        0x66, 0x44, 0x0F, 0x6F, 0xCD, // movdqa xmm9,xmm5 (REX.R)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(9),
    ));
    assert_eq!(v, 0xAABB_CCDD);
    // xmm1 を汚していないこと。
    let w: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(1),
    ));
    assert_eq!(w, 0);
}

#[test]
fn run_paddb_reg_direct_rex() {
    // run 経由で REX.R 66 0F FC C1 (PADDB xmm8,xmm1) を回す。
    // movd で xmm8 下位=0x01 / xmm1 下位=0x02 を作り、PADDB で下位=0x03 になることを確かめる。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x01);
    env.backend.set(Gpr(1).state(), 0x02);
    let prog: &[u8] = &[
        0x66, 0x0F, 0x6E, 0xC6, // movd xmm0,esi (xmm0=0x01)
        0x66, 0x0F, 0x6E, 0xC9, // movd xmm1,ecx (xmm1=0x02)
        0x66, 0x44, 0x0F, 0x6F, 0xC0, // movdqa xmm8,xmm0 (REX.R)
        0x66, 0x44, 0x0F, 0xFC, 0xC1, // paddb xmm8,xmm1 (REX.R。xmm8 下位=0x03)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(8),
    ));
    assert_eq!(v, 0x03);
}

#[test]
fn run_pcmpgtb_reg_direct_rex() {
    // run 経由で REX.R 66 0F 64 C6 (PCMPGTB xmm8,xmm6) を回す。
    // movd で xmm8 下位=0x02 / xmm6 下位=0x01 を作り、PCMPGTB で下位=0xFF になることを確かめる。
    // 逆（0x01 vs 0x02）では下位=0x00。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x02);
    env.backend.set(Gpr(1).state(), 0x01);
    let prog: &[u8] = &[
        0x66, 0x0F, 0x6E, 0xC6, // movd xmm0,esi (xmm0=0x02)
        0x66, 0x0F, 0x6E, 0xC9, // movd xmm1,ecx (xmm1=0x01)
        0x66, 0x44, 0x0F, 0x6F, 0xC0, // movdqa xmm8,xmm0 (REX.R)
        0x66, 0x44, 0x0F, 0x6F, 0xC9, // movdqa xmm9,xmm1 (REX.R)
        0x66, 0x44, 0x0F, 0x64, 0xC1, // pcmpgtb xmm8,xmm1 (REX.R。xmm8 下位=0xFF)
        0x66, 0x44, 0x0F, 0x64, 0xC8, // pcmpgtb xmm9,xmm0 (REX.R。xmm9 下位=0x00)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(8),
    ));
    assert_eq!(v & 0xFF, 0xFF);
    let w: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(9),
    ));
    assert_eq!(w & 0xFF, 0x00);
}

#[test]
fn run_pandn_reg_direct_rex() {
    // run 経由で REX.R 66 0F DF C7 (PANDN xmm8,xmm7) を回す。
    // movd で xmm8 下位=0x0F / xmm7 下位=0x06 を作り、PANDN で下位=0x06 になることを確かめる。
    // (~0x0F)&0x06 = 0xF0&0x06 = 0x00? ではなく (~0x0F)&0xFF... 下位8ビットのみ見る:
    // (~0x0F)&0x06 = 0x00。別値にするため xmm8=0xF0、xmm7=0xFF -> (~0xF0)&0xFF=0x0F。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0xF0);
    env.backend.set(Gpr(7).state(), 0xFF);
    let prog: &[u8] = &[
        0x66, 0x0F, 0x6E, 0xC6, // movd xmm0,esi (xmm0=0xF0)
        0x66, 0x0F, 0x6E, 0xFF, // movd xmm7,edi (xmm7=0xFF)
        0x66, 0x44, 0x0F, 0x6F, 0xC0, // movdqa xmm8,xmm0 (REX.R)
        0x66, 0x44, 0x0F, 0xDF, 0xC7, // pandn xmm8,xmm7 (REX.R。下位=0x0F)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(8),
    ));
    assert_eq!(v & 0xFF, 0x0F);
}

#[test]
fn run_movdqu_load_sib() {
    // run 経由で 66 0F 6F 0C 0E (MOVDQA xmm1,[RSI+RCX]) を回す。
    // RSI=0x2000、RCX=0x100 -> [0x2100] 16B を xmm1 に載せて exit(0)。
    use polyisa_guest_x86::sem::Xmm;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(6).state(), 0x2000);
    env.backend.set(Gpr(1).state(), 0x100);
    env.backend
        .mem
        .write(
            VirtAddr(0x2100),
            &[
                0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
                0xDD, 0xEE, 0xFF,
            ],
        )
        .unwrap();
    let prog: &[u8] = &[
        0x66, 0x0F, 0x6F, 0x0C, 0x0E, // movdqa xmm1,[rsi+rcx]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(Xmm(1)));
    assert_eq!(v, 0xFFEEDDCCBBAA99887766554433221100u128);
}

#[test]
fn run_pminub_mem8() {
    // run 経由で 66 0F DA 40 50 (PMINUB xmm0,0x50(%rax)) を回す。head の停止点 0x4dddd5 に対応。
    // xmm0 low byte 0x05、[0x2050] low byte 0x03 -> 0x03 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    let mut mem16 = [0u8; 16];
    mem16[0] = 0x03;
    env.backend.mem.write(VirtAddr(0x2050), &mem16).unwrap();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x05);
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            v,
        );
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0x66, 0x0F, 0xDA, 0x40, 0x50, // pminub 0x50(%rax),%xmm0
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    env.step(|b| {
        let v: u128 = b.get(polyisa_guest_x86::sem::xmm_ref(
            polyisa_guest_x86::sem::Xmm(0),
        ));
        assert_eq!(v & 0xFF, 0x03);
        Ok(())
    })
    .unwrap();
}

#[test]
fn run_punpcklqdq_reg_direct() {
    // run 経由で 66 0F 6C /r (PUNPCKLQDQ xmm0,xmm0) を回す。
    // movd で xmm0 低32=0x11223344 を作り、PUNPCKLQDQ で [lo,lo] になることを確かめる。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x1122_3344);
    let prog: &[u8] = &[
        0x66, 0x0F, 0x6E, 0xC6, // movd xmm0,esi (xmm0=0x11223344)
        0x66, 0x0F, 0x6C, 0xC0, // punpcklqdq xmm0,xmm0
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(v, 0x0000_0000_1122_3344_0000_0000_1122_3344u128);
}

#[test]
fn run_movdqu_load_mem8() {
    // run 経由で F3 0F 6F mod=01 (MOVDQU xmm0,[rax+0x20]) を回す。
    // [0x1020] の16B を xmm0 にロードして exit(0)、xmm0 で検証する。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(
            VirtAddr(0x1020),
            &[0x78u8, 0x56, 0x34, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        )
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xC7, 0xC0, 0x00, 0x10, 0x00, 0x00, // mov rax,0x1000
        0xF3, 0x0F, 0x6F, 0x40, 0x20, // movdqu xmm0,[rax+0x20]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    // prog は 0x1000 に7+5=12B、データは 0x1020 で重ならない。
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(v & 0xffff_ffff, 0x12345678);
}

#[test]
fn run_movdqu_store_memnd() {
    // run 経由で F3 0F 7F mod=00 (MOVDQU [RDI],xmm0) を回す。
    // xmm0=16B を [0x2000] に格納して exit(0)、メモリで検証する。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(7).state(), 0x2000);
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x0102030405060708090a0b0c0d0e0f10u128);
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            v,
        );
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0xF3, 0x0F, 0x7F, 0x07, // movdqu [rdi],xmm0
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut buf = [0u8; 16];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut buf,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(
        buf,
        [
            0x10u8, 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03,
            0x02, 0x01
        ]
    );
}

#[test]
fn run_pslldq_dst_is_rm() {
    // run 経由で 66 0F 73 FA 03 (PSLLDQ xmm2,3) を回す。
    // 0F 73 /7 の dst は rm フィールド (xmm2)。reg=111 は拡張子のため xmm7 ではない。
    // movd xmm2,esi (esi=0x11223344) -> pslldq 3 -> xmm2=0x11223344000000.
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x1122_3344);
    let prog: &[u8] = &[
        0x66, 0x0F, 0x6E, 0xD6, // movd xmm2,esi (xmm2=0x11223344)
        0x66, 0x0F, 0x73, 0xFA, 0x03, // pslldq xmm2,3
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(2),
    ));
    assert_eq!(v, 0x0011_2233_4400_0000u128);
    // 誤って xmm7 をシフトしていないこと。
    let w: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(7),
    ));
    assert_eq!(w, 0);
}

#[test]
fn run_psrldq_dst_is_rm() {
    // run 経由で 66 0F 73 D8 0D (PSRLDQ xmm0,13) を回す。head の停止点に対応。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0x66, 0x0F, 0x6E, 0xC6, // movd xmm0,esi (esi=0 -> xmm0=0)
        0x66, 0x0F, 0x73, 0xD8, 0x0D, // psrldq xmm0,13
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
}

#[test]
fn run_movd_xmm_rip() {
    // run 経由で 66 0F 6E 05 + disp32 (MOVD xmm0,[RIP]) を回す。
    // [0x1500]=0x11223344 として xmm0 低32が一致することを確かめ、exit(0).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x1500), &0x1122_3344u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x66, 0x0F, 0x6E, 0x05, 0xF8, 0x04, 0x00, 0x00, // movd xmm0,[rip+0x4f8] ([0x1500])
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!((v & 0xffff_ffff) as u32, 0x1122_3344);
}

#[test]
fn run_movq_xmm_m64_mem8() {
    // run 経由で F3 0F 7E 43 38 (MOVQ xmm0,[rbx+0x38]) を回す。
    // [0x2038]=0xAABBCCDDEEFF0011 -> xmm0 下位64、上位64は0、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2038), &0xAABB_CCDD_EEFF_0011u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0xF3, 0x0F, 0x7E, 0x43, 0x38, // movq xmm0,[rbx+0x38]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(v, 0xAABB_CCDD_EEFF_0011u128);
}

#[test]
fn run_movq_xmm_r64_rexw() {
    // 66 REX.W 0F 6E C0 (movq xmm0,rax)。RAX=0x4045000000000000 -> xmm0低64。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x4045_0000_0000_0000);
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0x66, 0x48, 0x0F, 0x6E, 0xC0, // movq xmm0,rax (REX.W)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    // RAXを復元 (write64で汚したため再設定は不要、prog内で上書きされる前に実行される)。
    // 実際は prog先頭でxmm0<-RAXを読むため、事前のRAX値が使われる。
    // BareEnvのRAXはwrite64で設定済みのためそのまま実行する。
    // ただし env.stepで設定した後にprogを書いたため順序は正しい。
    let mut sys = X64Exit;
    // RAXを再設定 (prog書込みでレジスタは変わらないため不要だが明示する)。
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x4045_0000_0000_0000);
        Ok(())
    })
    .unwrap();
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!((v & 0xFFFF_FFFF_FFFF_FFFF) as u64, 0x4045_0000_0000_0000);
}

#[test]
fn run_pmaxub_reg_direct() {
    // run 経由で 66 0F DE D8 (PMAXUB xmm3,xmm0) を回す。df 0x4d0bcd 対応。
    // xmm3=0x01、xmm0=0x02 -> xmm3=0x02、eip は 0x1004 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x01);
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(3)),
            v,
        );
        let w = b.konst::<polyisa_sem::W128>(0x02);
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            w,
        );
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x66, 0x0F, 0xDE, 0xD8])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    env.step(|b| {
        let v: u128 = b.get(polyisa_guest_x86::sem::xmm_ref(
            polyisa_guest_x86::sem::Xmm(3),
        ));
        assert_eq!(v & 0xFF, 0x02);
        Ok(())
    })
    .unwrap();
}

#[test]
fn run_cvtpi2_memform_no_mmx_transition() {
    // 実機観測（host probe）: CVTPI2PS/CVTPI2PD の register form は
    // MMX 状態遷移（TOP=0・全 tag valid）を起こすが、memory form は
    // MM レジスタを読まないため遷移しない。fld1 で TOP=7・R7 valid
    // （ftw=0x3fff）にしたあとの遷移有無を確認する。
    // memory form: 遷移なし。
    let prog_mem: &[u8] = &[
        0xD9, 0xE8, // fld1
        0x0F, 0x2A, 0x05, 0x04, 0x20, 0x00, 0x00, // cvtpi2ps xmm0,[0x2004]
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    let (out, mut env) = run32(prog_mem, 10);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::top_ref()),
        7,
        "memory form は TOP を変えない"
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::ftw_ref()),
        0x3fff,
        "memory form は tag を変えない"
    );
    // register form: MMX 遷移で TOP=0・全 tag valid。
    let prog_reg: &[u8] = &[
        0xD9, 0xE8, // fld1
        0x0F, 0x2A, 0xC0, // cvtpi2ps xmm0,mm0
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    let (out, mut env) = run32(prog_reg, 10);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::top_ref()),
        0,
        "register form は MMX 遷移する"
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::ftw_ref()),
        0,
        "register form は全 tag valid にする"
    );
}

#[test]
fn run_sse_movd_paddd() {
    // movd xmm0,eax / movd xmm1,ebx / paddd xmm0,xmm1 / movd ebx,xmm0。
    let prog: &[u8] = &[
        0xB8, 0x44, 0x33, 0x22, 0x11, // mov eax,0x11223344
        0xBB, 0x01, 0x00, 0x00, 0x00, // mov ebx,1
        0x66, 0x0F, 0x6E, 0xC0, // movd xmm0,eax
        0x66, 0x0F, 0x6E, 0xCB, // movd xmm1,ebx
        0x66, 0x0F, 0xFE, 0xC1, // paddd xmm0,xmm1
        0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0x1122_3345));
}

#[test]
fn run_sse_pxor_pcmpeqb_pmovmskb() {
    // xmm0=xmm1=0 → pcmpeqb は全バイト 0xFF → pmovmskb = 0xFFFF。
    let prog: &[u8] = &[
        0x66, 0x0F, 0xEF, 0xC0, // pxor xmm0,xmm0
        0x66, 0x0F, 0xEF, 0xC9, // pxor xmm1,xmm1
        0x66, 0x0F, 0x74, 0xC1, // pcmpeqb xmm0,xmm1
        0x66, 0x0F, 0xD7, 0xD8, // pmovmskb ebx,xmm0
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0xFFFF));
}

#[test]
fn run_sse_movq_movss() {
    // movq xmm0,xmm1: 下位 64 コピー＋上位ゼロ。movss xmm0,xmm1（mod=3）は
    // 下位 32 のみ書き換え。
    let prog: &[u8] = &[
        0x0F, 0x10, 0x0D, 0x00, 0x14, 0x00, 0x00, // movups xmm1,[0x1400]
        0xF3, 0x0F, 0x7E, 0xC1, // movq xmm0,xmm1 → lo64=0x7766554433221100, hi=0
        0xF3, 0x0F, 0x10, 0xC1, // movss xmm0,xmm1 → lo32=0x33221100
        0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let (_o, mut env) = run32(prog, 0);
    let data: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
        0xFF,
    ];
    env.backend.mem.write(VirtAddr(0x1400), &data).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    let mut sys = ExitOne;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, false);
    assert_eq!(out, Outcome::Exit(0x3322_1100));
}

#[test]
fn run_sse_movdqa_movdqu() {
    // movdqa [src]→xmm0; movdqu xmm0→[dst]; movdqa xmm1←[dst] で転送往復。
    let prog: &[u8] = &[
        0x66, 0x0F, 0x6F, 0x05, 0x00, 0x14, 0x00, 0x00, // movdqa xmm0,[0x1400]
        0xF3, 0x0F, 0x7F, 0x05, 0x10, 0x14, 0x00, 0x00, // movdqu [0x1410],xmm0
        0x66, 0x0F, 0x6F, 0x0D, 0x10, 0x14, 0x00, 0x00, // movdqa xmm1,[0x1410]
        0x66, 0x0F, 0x7E, 0xCB, // movd ebx,xmm1
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let (_o, mut env) = run32(prog, 0);
    let data: [u8; 16] = [
        0x78, 0x56, 0x34, 0x12, 0xF0, 0xDE, 0xBC, 0x9A, 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    env.backend.mem.write(VirtAddr(0x1400), &data).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    let mut sys = ExitOne;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, false);
    assert_eq!(out, Outcome::Exit(0x1234_5678));
    let mut got = [0u8; 16];
    env.backend
        .mem
        .read(
            VirtAddr(0x1410),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got, data);
}

#[test]
fn run_0f38_pshufb() {
    // pshufb: 制御バイト MSB で 0、下位 4 ビットでバイト選択。
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0xF3, 0x0F, 0x6F, 0x0D, 0x50, 0x10, 0x00, 0x00, // movdqu xmm1,[0x1050]
        0x66, 0x0F, 0x38, 0x00, 0xC1, // pshufb xmm0,xmm1
        0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    prog.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    prog.extend_from_slice(&[0x80, 14, 13, 12, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    let (out, _) = run32(&prog, 100);
    // byte0 は MSB で 0、byte1..3 = a[14],a[13],a[12] = 0x0E,0x0D,0x0C。
    assert_eq!(out, Outcome::Exit(0x0C0D_0E00));
}

#[test]
fn run_0f38_phaddw_pabsd_pextrd() {
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0xF3, 0x0F, 0x6F, 0x0D, 0x50, 0x10, 0x00, 0x00, // movdqu xmm1,[0x1050]
        0x66, 0x0F, 0x38, 0x01, 0xC1, // phaddw xmm0,xmm1
        0x66, 0x0F, 0x3A, 0x16, 0xC3, 0x00, // pextrd ebx,xmm0,0
        0x66, 0x0F, 0x38, 0x1E, 0x0D, 0x60, 0x10, 0x00, 0x00, // pabsd xmm1,[0x1060]
        0x66, 0x0F, 0x3A, 0x16, 0xC9, 0x02, // pextrd ecx,xmm1,2
        0x01, 0xCB, // add ebx,ecx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    let mut d = Vec::new();
    for w in [1i16, 2, 3, 4, 5, 6, 7, 8] {
        d.extend_from_slice(&w.to_le_bytes());
    }
    for w in [10i16, 20, 30, 40, 50, 60, 70, 80] {
        d.extend_from_slice(&w.to_le_bytes());
    }
    for v in [-5i32, -10, -20, 7] {
        d.extend_from_slice(&v.to_le_bytes());
    }
    prog.extend_from_slice(&d);
    let (out, _) = run32(&prog, 100);
    // phaddw: [3,7,11,15,30,70,110,150] → ebx=3|7<<16=0x00070003。
    // pabsd: [5,10,20,7] → ecx=20 → ebx=0x00070017。
    assert_eq!(out, Outcome::Exit(0x0007_0017));
}

#[test]
fn run_0f38_pmovzx_pmovsx() {
    let mut prog = vec![
        0x66, 0x0F, 0x38, 0x30, 0x05, 0x40, 0x10, 0x00, 0x00, // pmovzxbw xmm0,[0x1040]
        0x66, 0x0F, 0x3A, 0x16, 0xC3, 0x00, // pextrd ebx,xmm0,0
        0x66, 0x0F, 0x38, 0x21, 0x0D, 0x48, 0x10, 0x00, 0x00, // pmovsxbd xmm1,[0x1048]
        0x66, 0x0F, 0x3A, 0x16, 0xC9, 0x01, // pextrd ecx,xmm1,1
        0x01, 0xCB, // add ebx,ecx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    prog.extend_from_slice(&[0x80, 0xFF, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
    prog.extend_from_slice(&[0xFF, 0xFE, 0x01, 0x80]);
    let (out, _) = run32(&prog, 100);
    // pmovzxbw: [0x80,0xFF,2,3,...] → dword0 = 0x00FF0080。
    // pmovsxbd: [0xFF,0xFE,1,0x80] → [-1,-2,1,-128] → ecx=0xFFFFFFFE=-2。
    // ebx = 0x00FF0080 + (-2) = 0x00FF007E。
    assert_eq!(out, Outcome::Exit(0x00FF_007E));
}

#[test]
fn run_0f38_ptest_jz() {
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0xF3, 0x0F, 0x6F, 0x0D, 0x50, 0x10, 0x00, 0x00, // movdqu xmm1,[0x1050]
        0x66, 0x0F, 0x38, 0x17, 0xC1, // ptest xmm0,xmm1
        0x74, 0x07, // jz +7
        0xBB, 0xEF, 0xBE, 0x00, 0x00, // mov ebx,0xBEEF
        0xEB, 0x05, // jmp +5
        0xBB, 0x55, 0x00, 0x00, 0x00, // mov ebx,0x55
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    prog.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    prog.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let (out, _) = run32(&prog, 100);
    // a & c == 0 → ZF=1 → jz で 0x55。
    assert_eq!(out, Outcome::Exit(0x55));
}

#[test]
fn run_0f38_pcmp64() {
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0xF3, 0x0F, 0x6F, 0x0D, 0x50, 0x10, 0x00, 0x00, // movdqu xmm1,[0x1050]
        0x66, 0x0F, 0x38, 0x29, 0xC1, // pcmpeqq xmm0,xmm1
        0x66, 0x0F, 0x3A, 0x16, 0xC3, 0x00, // pextrd ebx,xmm0,0
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0x66, 0x0F, 0x38, 0x37, 0xC8, // pcmpgtq xmm1,xmm0
        0x66, 0x0F, 0x3A, 0x16, 0xC9, 0x02, // pextrd ecx,xmm1,2
        0x01, 0xCB, // add ebx,ecx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    prog.extend_from_slice(&5u64.to_le_bytes());
    prog.extend_from_slice(&100u64.to_le_bytes());
    prog.extend_from_slice(&5u64.to_le_bytes());
    prog.extend_from_slice(&200u64.to_le_bytes());
    let (out, _) = run32(&prog, 100);
    // pcmpeqq: [~0, 0] → ebx=0xFFFFFFFF。pcmpgtq xmm1>[5,100]:
    // [5>5=0, 200>100=~0] → ecx=0xFFFFFFFF → 0xFFFFFFFE。
    assert_eq!(out, Outcome::Exit(0xFFFF_FFFE));
}

#[test]
fn run_0f38_pmulld_packusdw() {
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0xF3, 0x0F, 0x6F, 0x0D, 0x50, 0x10, 0x00, 0x00, // movdqu xmm1,[0x1050]
        0x66, 0x0F, 0x38, 0x40, 0xC1, // pmulld xmm0,xmm1
        0x66, 0x0F, 0x3A, 0x16, 0xC3, 0x01, // pextrd ebx,xmm0,1
        0xF3, 0x0F, 0x6F, 0x05, 0x60, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1060]
        0x66, 0x0F, 0x38, 0x2B, 0xC1, // packusdw xmm0,xmm1
        0x66, 0x0F, 0x3A, 0x16, 0xC0, 0x00, // pextrd eax,xmm0,0
        0x01, 0xC3, // add ebx,eax
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    for v in [3i32, -4, 5, 0x7FFF_FFFF] {
        prog.extend_from_slice(&v.to_le_bytes());
    }
    for v in [4i32, 5, -6, 2] {
        prog.extend_from_slice(&v.to_le_bytes());
    }
    for v in [70_000i32, -5, 65_535, 10] {
        prog.extend_from_slice(&v.to_le_bytes());
    }
    let (out, _) = run32(&prog, 100);
    // pmulld: [12,-20,-30,-2] → ebx=-20=0xFFFFFFEC。
    // packusdw: [0xFFFF,0,0xFFFF,10, sat(4)=4,sat(5)=5,sat(-6)=0,sat(2)=2]
    // → eax=0x0000FFFF → ebx=0xFFFFFFEC+0xFFFF=0x0000FFEB（ラップ）。
    assert_eq!(out, Outcome::Exit(0x0000_FFEB));
}

#[test]
fn run_0f3a_palignr() {
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0xF3, 0x0F, 0x6F, 0x0D, 0x50, 0x10, 0x00, 0x00, // movdqu xmm1,[0x1050]
        0x66, 0x0F, 0x3A, 0x0F, 0xC1, 0x04, // palignr xmm0,xmm1,4
        0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    prog.extend_from_slice(&[0xF0u8; 16]);
    prog.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    let (out, _) = run32(&prog, 100);
    // (F0..FF : 00..0F) >> 4 → [04..0F, F0..F3] → ebx=0x07060504。
    assert_eq!(out, Outcome::Exit(0x0706_0504));
}

#[test]
fn run_0f3a_pinsrb_pextrb() {
    let prog: &[u8] = &[
        0xB8, 0x5A, 0x00, 0x00, 0x00, // mov eax,0x5A
        0x66, 0x0F, 0x3A, 0x20, 0xC0, 0x03, // pinsrb xmm0,eax,3
        0x66, 0x0F, 0x3A, 0x14, 0xC3, 0x03, // pextrb ebx,xmm0,3
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0x5A));
}

#[test]
fn run_0f3a_blendpd_insertps() {
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0xF3, 0x0F, 0x6F, 0x0D, 0x50, 0x10, 0x00, 0x00, // movdqu xmm1,[0x1050]
        0x66, 0x0F, 0x3A, 0x0D, 0xC1, 0x01, // blendpd xmm0,xmm1,1
        0x66, 0x0F, 0x3A, 0x21, 0xC1, 0x31, // insertps xmm0,xmm1,0x31
        0x66, 0x0F, 0x3A, 0x16, 0xC3, 0x03, // pextrd ebx,xmm0,3
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    prog.extend_from_slice(&[
        0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x33, 0x33, 0x33, 0x33, 0x44, 0x44, 0x44,
        0x44,
    ]);
    prog.extend_from_slice(&[
        0x55, 0x55, 0x55, 0x55, 0x66, 0x66, 0x66, 0x66, 0x77, 0x77, 0x77, 0x77, 0x88, 0x88, 0x88,
        0x88,
    ]);
    let (out, _) = run32(&prog, 100);
    // blendpd imm=1: [xmm1 lo64, xmm0 hi64]。insertps 0x31: count_d=3,
    // count_s=0 → lane3 = xmm1 lane0 = 0x55555555、zmask=1 で lane0 を 0 に。
    assert_eq!(out, Outcome::Exit(0x5555_5555));
}

#[test]
fn run_0f38_psignb_pmaddubsw() {
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0xF3, 0x0F, 0x6F, 0x0D, 0x50, 0x10, 0x00, 0x00, // movdqu xmm1,[0x1050]
        0x66, 0x0F, 0x38, 0x08, 0xC1, // psignb xmm0,xmm1
        0x66, 0x0F, 0x3A, 0x14, 0xC3, 0x01, // pextrb ebx,xmm0,1
        0xF3, 0x0F, 0x6F, 0x05, 0x60, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1060]
        0x66, 0x0F, 0x38, 0x04, 0xC1, // pmaddubsw xmm0,xmm1
        0x66, 0x0F, 0x3A, 0x16, 0xC0, 0x00, // pextrd eax,xmm0,0
        0x01, 0xC3, // add ebx,eax
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    prog.extend_from_slice(&[5, 0xFD, 10, 0xF9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9]);
    prog.extend_from_slice(&[1, 0xFF, 0, 1, 0xFF, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    prog.extend_from_slice(&[2, 3, 6, 7, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    let (out, _) = run32(&prog, 100);
    // psignb: c[1]=-1 → -(-3)=3 → ebx=3。
    // pmaddubsw: lane0 = 2*1 + 3*(-1)?? いや ctrl[0]=1,ctrl[1]=0xFF=-1:
    // a=[2,3,6,7] c=[1,-1,0,1] → lane0 = 2*1+3*(-1) = -1 → s16 -1;
    // lane1 = 6*0 + 7*1 = 7 → eax = (-1 & 0xFFFF) | 7<<16 = 0x0007FFFF。
    // ebx = 3 + 0x0007FFFF = 0x00080002。
    assert_eq!(out, Outcome::Exit(0x0008_0002));
}

#[test]
fn run_mmx_movd_padd_movq() {
    // 0F 6E (movd mm,r32); 0F FC (paddb); 0F 7F (movq m64,mm);
    // 0F 74 (pcmpeqb); 0F 70 (pshufw); 0F 71 (psllw ib);
    // 0F D7 (pmovmskb); 0F C5 (pextrw); 0F 77 (emms)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB8, 0x44, 0x43, 0x42, 0x41, // mov eax,0x41424344
        0xBB, 0x0B, 0x0A, 0x09, 0x08, // mov ebx,0x08090A0B
        0xBF, 0x00, 0x20, 0x00, 0x00, // mov edi,0x2000
        0x0F, 0x6E, 0xC0, // movd mm0,eax
        0x0F, 0x6E, 0xCB, // movd mm1,ebx
        0x0F, 0xFC, 0xC1, // paddb mm0,mm1 -> 0x494B4D4F
        0x0F, 0x7F, 0x07, // movq [rdi],mm0
        0x0F, 0x74, 0xD2, // pcmpeqb mm2,mm2 -> 全 FF
        0x0F, 0x70, 0xD8, 0x1B, // pshufw mm3,mm0,0x1B -> 語反転
        0xBA, 0x01, 0x00, 0x01, 0x00, // mov edx,0x00010001
        0x0F, 0x6E, 0xE2, // movd mm4,edx
        0x0F, 0x71, 0xF4, 0x04, // psllw mm4,4 -> 0x0010x4
        0x0F, 0xD7, 0xC2, // pmovmskb eax,mm2 -> 0xFF
        0x89, 0x47, 0x08, // mov [rdi+8],eax
        0x0F, 0xC5, 0xC8, 0x01, // pextrw ecx,mm0,1 -> 0x494B
        0x89, 0x4F, 0x0C, // mov [rdi+12],ecx
        0x0F, 0x77, // emms
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    // paddb の結果と movq ストア。
    let st0: u64 = env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0));
    assert_eq!(st0, 0x0000_0000_494B_4D4F);
    let mut mem = [0u8; 16];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut mem,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(&mem[0..8], &[0x4F, 0x4D, 0x4B, 0x49, 0, 0, 0, 0]);
    assert_eq!(&mem[8..12], &0xFFu32.to_le_bytes());
    assert_eq!(&mem[12..16], &0x494Bu32.to_le_bytes());
    // pcmpeqb / pshufw / psllw の mm 状態。
    let st2: u64 = env.backend.get(polyisa_guest_x86::sem::st_sig_ref(2));
    let st3: u64 = env.backend.get(polyisa_guest_x86::sem::st_sig_ref(3));
    let st4: u64 = env.backend.get(polyisa_guest_x86::sem::st_sig_ref(4));
    assert_eq!(st2, 0xFFFF_FFFF_FFFF_FFFF);
    assert_eq!(st3, 0x4D4F_494B_0000_0000);
    assert_eq!(st4, 0x0000_0000_0010_0010);
}

#[test]
fn run_mmx_pack_sadbw_maskmovq() {
    // movq ロード、packuswb、psadbw、maskmovq、emms を通す。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    // [0x2150] packuswb 源語: 0x0001,0x00FF,0xFFFF(-1),0x0080
    env.backend
        .mem
        .write(
            VirtAddr(0x2150),
            &[0x01, 0x00, 0xFF, 0x00, 0xFF, 0xFF, 0x80, 0x00],
        )
        .unwrap();
    // [0x2158]: 0x0100,0x0000,0x7FFF,0x8000
    env.backend
        .mem
        .write(
            VirtAddr(0x2158),
            &[0x00, 0x01, 0x00, 0x00, 0xFF, 0x7F, 0x00, 0x80],
        )
        .unwrap();
    // [0x2160] psadbw 被演算子: 1..8
    env.backend
        .mem
        .write(VirtAddr(0x2160), &[1, 2, 3, 4, 5, 6, 7, 8])
        .unwrap();
    // [0x2170] maskmovq マスク: 偶数バイトのみ MSB=1
    env.backend
        .mem
        .write(VirtAddr(0x2170), &[0xFF, 0, 0xFF, 0, 0xFF, 0, 0xFF, 0])
        .unwrap();
    let prog: &[u8] = &[
        0xBF, 0x50, 0x21, 0x00, 0x00, // mov edi,0x2150
        0x0F, 0x6F, 0x07, // movq mm0,[rdi]
        0x0F, 0x6F, 0x4F, 0x08, // movq mm1,[rdi+8]
        0x0F, 0x67, 0xC1, // packuswb mm0,mm1
        0x0F, 0x6F, 0x5F, 0x10, // movq mm3,[rdi+0x10]
        0x0F, 0x6F, 0x67, 0x18, // movq mm4,[rdi+0x18] (0 埋め)
        0x0F, 0xF6, 0xDC, // psadbw mm3,mm4 -> 36
        0x0F, 0x6F, 0x57, 0x20, // movq mm2,[rdi+0x20] マスク
        0xBF, 0x40, 0x21, 0x00, 0x00, // mov edi,0x2140
        0x0F, 0xF7, 0xC2, // maskmovq mm0,mm2
        0x0F, 0x77, // emms
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    // packuswb: [1,255,0,128 | 255,0,255,0]
    let st0: u64 = env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0));
    assert_eq!(st0, 0x00FF_00FF_8000_FF01);
    // psadbw: |1|+...+|8| = 36
    let st3: u64 = env.backend.get(polyisa_guest_x86::sem::st_sig_ref(3));
    assert_eq!(st3, 36);
    // maskmovq: 偶数位置だけ書く。mm0 バイト = [1,255,0,128,255,0,255,0]
    let mut mem = [0xAAu8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x2140),
            &mut mem,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(mem, [1, 0, 0, 0, 255, 0, 255, 0]);
}

#[test]
fn run_a1_pshufb_mm() {
    // pshufb mm0,mm1: 逆順シャッフル → movq [0x2040],mm0 → mov ebx,[0x2040]。
    let mut prog = vec![
        0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movq mm0,[0x1040]
        0x0F, 0x6F, 0x0D, 0x48, 0x10, 0x00, 0x00, // movq mm1,[0x1048]
        0x0F, 0x38, 0x00, 0xC1, // pshufb mm0,mm1
        0x0F, 0x7F, 0x05, 0x40, 0x20, 0x00, 0x00, // movq [0x2040],mm0
        0x8B, 0x1D, 0x40, 0x20, 0x00, 0x00, // mov ebx,[0x2040]
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    // mm0 = [0,1,2,3,4,5,6,7]、制御 = [7,6,5,4,3,2,1,0] → 逆順。
    prog.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7]);
    prog.extend_from_slice(&[7, 6, 5, 4, 3, 2, 1, 0]);
    let (out, _) = run32(&prog, 100);
    // [7,6,5,4,...] → 下位 32 ビット = 0x04050607。
    assert_eq!(out, Outcome::Exit(0x0405_0607));
}

#[test]
fn run_a1_pcmpistri() {
    // pcmpistri xmm0,xmm1,0x00 (equal any, implicit len)。
    // xmm0="AB" (len2)、xmm1="ZB" (len2) → c[0]='Z'∉{A,B}=0、c[1]='B'∈=1
    // → IntRes=0b10 → ECX=1。
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0xF3, 0x0F, 0x6F, 0x0D, 0x50, 0x10, 0x00, 0x00, // movdqu xmm1,[0x1050]
        0x66, 0x0F, 0x3A, 0x63, 0xC1, 0x00, // pcmpistri xmm0,xmm1,0
        0x89, 0xCB, // mov ebx,ecx
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    let mut a = vec![b'A', b'B'];
    a.resize(16, 0);
    let mut c = vec![b'Z', b'B'];
    c.resize(16, 0);
    prog.extend_from_slice(&a);
    prog.extend_from_slice(&c);
    let (out, _) = run32(&prog, 100);
    assert_eq!(out, Outcome::Exit(1));
}

#[test]
fn run_a1_phminposuw() {
    // phminposuw xmm0,xmm1: [5,3,9,1,7,2,8,4] → min=1 at index 3
    // → lane0 = 1 | 3<<16。
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0x66, 0x0F, 0x38, 0x41, 0x05, 0x50, 0x10, 0x00, 0x00, // phminposuw xmm0,[0x1050]
        0x66, 0x0F, 0x3A, 0x16, 0xC3, 0x00, // pextrd ebx,xmm0,0
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    prog.extend_from_slice(&[0u8; 16]); // xmm0 の初期値（未使用）
    for w in [5u16, 3, 9, 1, 7, 2, 8, 4] {
        prog.extend_from_slice(&w.to_le_bytes());
    }
    prog.resize(0x50 + 16, 0x90);
    let (out, _) = run32(&prog, 100);
    assert_eq!(out, Outcome::Exit(0x0003_0001));
}

#[test]
fn run_a1_pcmpistri_equal_ordered() {
    // pcmpistri xmm0,xmm1,0x0C = equal ordered。SDM では第1被演算子
    // が needle、第2が haystack。needle=xmm0"BC"、haystack=xmm1"ABC"
    // → index 1 に一致 → ECX=1。
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0xF3, 0x0F, 0x6F, 0x0D, 0x50, 0x10, 0x00, 0x00, // movdqu xmm1,[0x1050]
        0x66, 0x0F, 0x3A, 0x63, 0xC1, 0x0C, // pcmpistri xmm0,xmm1,0x0C
        0x89, 0xCB, // mov ebx,ecx
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    let mut needle = vec![b'B', b'C'];
    needle.resize(16, 0);
    let mut haystack = vec![b'A', b'B', b'C'];
    haystack.resize(16, 0);
    prog.extend_from_slice(&needle);
    prog.extend_from_slice(&haystack);
    let (out, _) = run32(&prog, 100);
    assert_eq!(out, Outcome::Exit(1));
}

#[test]
fn run_a1_pcmpestri_explicit_len() {
    // pcmpestri xmm0,xmm1,0x0C: explicit length（EAX=needle、EDX=haystack、
    // 符号付き絶対値）。EAX=-2→2、EDX=3。needle"BC"がhaystack"ABC"の
    // index 1 に一致 → ECX=1。
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x50, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1050]
        0xF3, 0x0F, 0x6F, 0x0D, 0x60, 0x10, 0x00, 0x00, // movdqu xmm1,[0x1060]
        0xB8, 0xFE, 0xFF, 0xFF, 0xFF, // mov eax,-2
        0xBA, 0x03, 0x00, 0x00, 0x00, // mov edx,3
        0x66, 0x0F, 0x3A, 0x61, 0xC1, 0x0C, // pcmpestri xmm0,xmm1,0x0C
        0x89, 0xCB, // mov ebx,ecx
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    prog.resize(0x50, 0x90);
    // レジスタ内容は明示長に関係なく任意でよい（比較は長で制限される）。
    let mut needle = vec![b'B', b'C', b'X'];
    needle.resize(16, 0xAA);
    let mut haystack = vec![b'A', b'B', b'C'];
    haystack.resize(16, 0xBB);
    prog.extend_from_slice(&needle);
    prog.extend_from_slice(&haystack);
    let (out, _) = run32(&prog, 100);
    assert_eq!(out, Outcome::Exit(1));
}

#[test]
fn run_a1_mpsadbw_imm() {
    // mpsadbw xmm0,xmm1,0x07: c のブロック3、dst の窓開始 1。
    // c[12..16]=[10,20,30,40]、a[4..12]=[1,2,3,4,5,6,7,8]。
    // lane0 = |1-10|+...+|4-40| = 90、lane1 = |2-10|+...+|5-40| = 86。
    // pextrd は u16 2 レーンを返す → 90 | 86<<16。
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0xF3, 0x0F, 0x6F, 0x0D, 0x50, 0x10, 0x00, 0x00, // movdqu xmm1,[0x1050]
        0x66, 0x0F, 0x3A, 0x42, 0xC1, 0x07, // mpsadbw xmm0,xmm1,7
        0x66, 0x0F, 0x3A, 0x16, 0xC3, 0x00, // pextrd ebx,xmm0,0
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    let mut a = vec![0u8; 16];
    for (i, b) in a.iter_mut().enumerate().skip(4).take(8) {
        *b = (i - 3) as u8; // 1..8 at index 4..12
    }
    let mut c = vec![0u8; 16];
    for (i, b) in c.iter_mut().enumerate().skip(12) {
        *b = ((i - 11) * 10) as u8; // 10,20,30,40 at index 12..16
    }
    prog.extend_from_slice(&a);
    prog.extend_from_slice(&c);
    let (out, _) = run32(&prog, 100);
    assert_eq!(out, Outcome::Exit(90 | (86 << 16)));
}

#[test]
fn run_a1_pabs_mm() {
    // pabsd mm0,mm1: src の絶対値。dst≠src を確認。
    // mm1=[-3,5] → mm0=[3,5]。
    let mut prog = vec![
        0x0F, 0x6F, 0x0D, 0x40, 0x10, 0x00, 0x00, // movq mm1,[0x1040]
        0x0F, 0x38, 0x1E, 0xC1, // pabsd mm0,mm1
        0x0F, 0x7F, 0x05, 0x40, 0x20, 0x00, 0x00, // movq [0x2040],mm0
        0x8B, 0x1D, 0x40, 0x20, 0x00, 0x00, // mov ebx,[0x2040]
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    prog.extend_from_slice(&(-3i32).to_le_bytes());
    prog.extend_from_slice(&5i32.to_le_bytes());
    let (out, _) = run32(&prog, 100);
    assert_eq!(out, Outcome::Exit(3));
}

#[test]
fn run64_dnow() {
    // 3DNow!（0F 0F /r imm8）の実行。選択バイトは ModRM・SIB・変位の
    // 後ろに来る post-opcode 形式。結果は [0x2100] と [0x2200] に
    // 退避して 64 ビット値で確かめる。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_DNOW
        | polyisa_guest_x86::FEAT_DNOWEXT;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 3, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    // 入力データ（[0x2000] から）。
    let mut data = Vec::new();
    let mut qw = |v: u64| data.extend(v.to_le_bytes());
    qw(0x4080_0000_4040_0000); // +0x00: f32 [3.0, 4.0]
    qw(0x4000_0000_3F80_0000); // +0x08: f32 [1.0, 2.0]
    qw(0xFFFF_FFFD_0000_0005); // +0x10: s32 [5, -3]
    qw(0x0000_0007_0000_FFFE); // +0x18: s16 [-2, 7]（各 dword 下位）
    qw(0x4000_0000_4080_0000); // +0x20: f32 [4.0, 2.0]
    qw(0x4180_0000_4080_0000); // +0x28: f32 [4.0, 16.0]
    qw(0xC079_999A_409C_CCCD); // +0x30: f32 [4.9, -3.9]
    qw(0xC71C_4000_471C_4000); // +0x38: f32 [40000, -40000]
    qw(0x0807_0605_0403_0201); // +0x40: u8 [1..=8]
    qw(0x0101_0101_0101_0101); // +0x48: u8 全 1
    qw(0x8000_2000_C000_4000); // +0x50: s16 [0x4000,-16384,0x2000,-32768]
    qw(0x4000_4000_4000_4000); // +0x58: s16 全 0x4000
    env.backend.mem.write(VirtAddr(0x2000), &data).unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x48, 0xBB, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2100
        0x0F, 0x6F, 0x48, 0x08, // movq mm1,[rax+8] → [1.0,2.0]
        // パック f32 二項演算（mm2-5 = [3.0,4.0] を使い回す）。
        0x0F, 0x6F, 0x10, // movq mm2,[rax]
        0x0F, 0x0F, 0xD1, 0x9E, // pfadd mm2,mm1 → [4.0,6.0]
        0x0F, 0x7F, 0x13, // movq [rbx],mm2
        0x0F, 0x6F, 0x18, // movq mm3,[rax]
        0x0F, 0x0F, 0xD9, 0x9A, // pfsub mm3,mm1 → [2.0,2.0]
        0x0F, 0x7F, 0x5B, 0x08, // movq [rbx+8],mm3
        0x0F, 0x6F, 0x18, // movq mm3,[rax]
        0x0F, 0x0F, 0xD9, 0xAA, // pfsubr mm3,mm1 → [-2.0,-2.0]
        0x0F, 0x7F, 0x5B, 0x10, // movq [rbx+0x10],mm3
        0x0F, 0x6F, 0x20, // movq mm4,[rax]
        0x0F, 0x0F, 0xE1, 0xB4, // pfmul mm4,mm1 → [3.0,8.0]
        0x0F, 0x7F, 0x63, 0x18, // movq [rbx+0x18],mm4
        0x0F, 0x6F, 0x28, // movq mm5,[rax]
        0x0F, 0x0F, 0xE9, 0x94, // pfmin mm5,mm1 → [1.0,2.0]
        0x0F, 0x7F, 0x6B, 0x20, // movq [rbx+0x20],mm5
        0x0F, 0x6F, 0x28, // movq mm5,[rax]
        0x0F, 0x0F, 0xE9, 0xA4, // pfmax mm5,mm1 → [3.0,4.0]
        0x0F, 0x7F, 0x6B, 0x28, // movq [rbx+0x28],mm5
        // 比較（成立で全 1）。
        0x0F, 0x6F, 0x00, // movq mm0,[rax] → [3.0,4.0]
        0x0F, 0x0F, 0xC1, 0xA0, // pfcmpgt mm0,mm1 → 全 1
        0x0F, 0x7F, 0x43, 0x30, // movq [rbx+0x30],mm0
        0x0F, 0x6F, 0x30, // movq mm6,[rax]
        0x0F, 0x0F, 0xF6, 0xB0, // pfcmpeq mm6,mm6 → 全 1
        0x0F, 0x7F, 0x73, 0x38, // movq [rbx+0x38],mm6
        0x0F, 0x6F, 0x00, // movq mm0,[rax]
        0x0F, 0x0F, 0xC1, 0x90, // pfcmpge mm0,mm1 → 全 1
        0x0F, 0x7F, 0x43, 0x40, // movq [rbx+0x40],mm0
        // 横方向の累積。
        0x0F, 0x6F, 0x38, // movq mm7,[rax] → [3.0,4.0]
        0x0F, 0x0F, 0xF9, 0xAE, // pfacc mm7,mm1 → [3+4, 1+2] = [7.0,3.0]
        0x0F, 0x7F, 0x7B, 0x48, // movq [rbx+0x48],mm7
        0x0F, 0x6F, 0x38, // movq mm7,[rax]
        0x0F, 0x0F, 0xF9, 0x8A, // pfnacc mm7,mm1 → [3-4, 1-2] = [-1.0,-1.0]
        0x0F, 0x7F, 0x7B, 0x50, // movq [rbx+0x50],mm7
        0x0F, 0x6F, 0x38, // movq mm7,[rax]
        0x0F, 0x0F, 0xF9, 0x8E, // pfpnacc mm7,mm1 → [3-4, 1+2] = [-1.0,3.0]
        0x0F, 0x7F, 0x7B, 0x58, // movq [rbx+0x58],mm7
        // 逆数チェーン: x=[4.0,2.0]、近似は正確値で代用されるので
        // it1 の補正係数はちょうど 1.0、it2 は近似値そのものに戻る。
        0x0F, 0x6F, 0x50, 0x20, // movq mm2,[rax+0x20] → x=[4.0,2.0]
        0x0F, 0x0F, 0xDA, 0x96, // pfrcp mm3,mm2 → [0.25,0.5]
        0x0F, 0x7F, 0x5B, 0x60, // movq [rbx+0x60],mm3
        0x0F, 0x6F, 0xE3, // movq mm4,mm3
        0x0F, 0x0F, 0xE2, 0xA6, // pfrcpit1 mm4,mm2 → [1.0,1.0]
        0x0F, 0x7F, 0x63, 0x68, // movq [rbx+0x68],mm4
        0x0F, 0x0F, 0xDC, 0xB6, // pfrcpit2 mm3,mm4 → [0.25,0.5]
        0x0F, 0x7F, 0x5B, 0x70, // movq [rbx+0x70],mm3
        // 逆平方根チェーン: x=[4.0,16.0] → r0=[0.5,0.25]、
        // r0^2*x=[1.0,1.0] なので補正係数は 1.0。
        0x0F, 0x6F, 0x50, 0x28, // movq mm2,[rax+0x28] → x=[4.0,16.0]
        0x0F, 0x0F, 0xEA, 0x97, // pfrsqrt mm5,mm2 → [0.5,0.25]
        0x0F, 0x0F, 0xED, 0xB4, // pfmul mm5,mm5 → [0.25,0.0625]
        0x0F, 0x0F, 0xEA, 0xA7, // pfrsqit1 mm5,mm2 → [1.0,1.0]
        0x0F, 0x7F, 0x6B, 0x78, // movq [rbx+0x78],mm5
        // 後半は 0x2200 を退避先にする（disp8 は符号付きで +0x7F まで）。
        0x48, 0xBB, 0x00, 0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2200
        // 変換。
        0x0F, 0x0F, 0x70, 0x30, 0x1D, // pf2id mm6,[rax+0x30] → [4,-3]
        0x0F, 0x7F, 0x33, // movq [rbx],mm6
        0x0F, 0x0F, 0x78, 0x38, 0x1C, // pf2iw mm7,[rax+0x38] → [32767,-32768]
        0x0F, 0x7F, 0x7B, 0x08, // movq [rbx+8],mm7
        0x0F, 0x0F, 0x40, 0x10, 0x0D, // pi2fd mm0,[rax+0x10] → [5.0,-3.0]
        0x0F, 0x7F, 0x43, 0x10, // movq [rbx+0x10],mm0
        0x0F, 0x0F, 0x48, 0x18, 0x0C, // pi2fw mm1,[rax+0x18] → [-2.0,7.0]
        0x0F, 0x7F, 0x4B, 0x18, // movq [rbx+0x18],mm1
        // バイト平均・ワード乗算・レーン交換。
        0x0F, 0x6F, 0x70, 0x40, // movq mm6,[rax+0x40] → u8 [1..=8]
        0x0F, 0x6F, 0x78, 0x48, // movq mm7,[rax+0x48] → u8 全 1
        0x0F, 0x0F, 0xF7, 0xBF, // pavgusb mm6,mm7
        0x0F, 0x7F, 0x73, 0x20, // movq [rbx+0x20],mm6
        0x0F, 0x6F, 0x40, 0x50, // movq mm0,[rax+0x50]
        0x0F, 0x6F, 0x48, 0x58, // movq mm1,[rax+0x58]
        0x0F, 0x0F, 0xC1, 0xB7, // pmulhrw mm0,mm1
        0x0F, 0x7F, 0x43, 0x28, // movq [rbx+0x28],mm0
        0x0F, 0x0F, 0x50, 0x20, 0xBB, // pswapd mm2,[rax+0x20] → [2.0,4.0]
        0x0F, 0x7F, 0x53, 0x30, // movq [rbx+0x30],mm2
        0x0F, 0x0E, // femms（post-opcode ではない独立命令）
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall → exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        200,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0x80];
    env.backend.mem.read(VirtAddr(0x2100), &mut v, acc).unwrap();
    let q = |i: usize| u64::from_le_bytes(v[i..i + 8].try_into().unwrap());
    let f = |lo: u32, hi: u32| (u64::from(hi) << 32) | u64::from(lo);
    assert_eq!(q(0x00), f(0x4080_0000, 0x40C0_0000), "pfadd");
    assert_eq!(q(0x08), f(0x4000_0000, 0x4000_0000), "pfsub");
    assert_eq!(q(0x10), f(0xC000_0000, 0xC000_0000), "pfsubr");
    assert_eq!(q(0x18), f(0x4040_0000, 0x4100_0000), "pfmul");
    assert_eq!(q(0x20), f(0x3F80_0000, 0x4000_0000), "pfmin");
    assert_eq!(q(0x28), f(0x4040_0000, 0x4080_0000), "pfmax");
    assert_eq!(q(0x30), u64::MAX, "pfcmpgt");
    assert_eq!(q(0x38), u64::MAX, "pfcmpeq");
    assert_eq!(q(0x40), u64::MAX, "pfcmpge");
    assert_eq!(q(0x48), f(0x40E0_0000, 0x4040_0000), "pfacc");
    assert_eq!(q(0x50), f(0xBF80_0000, 0xBF80_0000), "pfnacc");
    assert_eq!(q(0x58), f(0xBF80_0000, 0x4040_0000), "pfpnacc");
    assert_eq!(q(0x60), f(0x3E80_0000, 0x3F00_0000), "pfrcp");
    assert_eq!(q(0x68), f(0x3F80_0000, 0x3F80_0000), "pfrcpit1");
    assert_eq!(q(0x70), f(0x3E80_0000, 0x3F00_0000), "pfrcpit2");
    assert_eq!(q(0x78), f(0x3F80_0000, 0x3F80_0000), "pfrsqit1");
    let mut v = [0u8; 0x38];
    env.backend.mem.read(VirtAddr(0x2200), &mut v, acc).unwrap();
    let q = |i: usize| u64::from_le_bytes(v[i..i + 8].try_into().unwrap());
    assert_eq!(q(0x00), 0xFFFF_FFFD_0000_0004, "pf2id");
    assert_eq!(q(0x08), 0xFFFF_8000_0000_7FFF, "pf2iw");
    assert_eq!(q(0x10), f(0x40A0_0000, 0xC040_0000), "pi2fd");
    assert_eq!(q(0x18), f(0xC000_0000, 0x40E0_0000), "pi2fw");
    assert_eq!(q(0x20), 0x0504_0403_0302_0201, "pavgusb");
    assert_eq!(q(0x28), 0xE000_0800_F000_1000, "pmulhrw");
    assert_eq!(q(0x30), f(0x4000_0000, 0x4080_0000), "pswapd");
}

#[test]
fn run64_sse4a() {
    // SSE4a（AMD 拡張）。EXTRQ は imm 形（66 0F 78 /0 ib ib）と
    // reg 形（66 0F 79 /r）、INSERTQ は F2 0F 78/79、
    // MOVNTSS/MOVNTSD は F3/F2 0F 2B。CLZERO/RDPRU/MONITORX/
    // MWAITX は 0F 01 /7 の mod=11 副エンコーディング。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_SSE4A
        | polyisa_guest_x86::FEAT_MWAITX
        | polyisa_guest_x86::FEAT_CLZERO
        | polyisa_guest_x86::FEAT_RDPRU;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 3, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    // 入力データ（[0x2000] から）。
    let mut data = Vec::new();
    let mut qw = |v: u64| data.extend(v.to_le_bytes());
    qw(0x0123_4567_89AB_CDEF); // +0x00: A.lo
    qw(0xAAAA_AAAA_AAAA_AAAA); // +0x08: A.hi
    qw(0x0000_0000_0000_0408); // +0x10: C1（EXTRQ 制御: len=8,idx=4）
    qw(0x0000_0000_0000_0000);
    qw(0x0000_0000_0000_00FF); // +0x20: S.lo（挿入ビット）
    qw(0x0000_0000_0000_0408); // +0x28: S.hi（INSERTQ 制御: b8=len8,b9=idx4）
    env.backend.mem.write(VirtAddr(0x2000), &data).unwrap();
    // CLZERO の対象領域を 0xFF で埋めておく。
    env.backend
        .mem
        .write(VirtAddr(0x2300), &[0xFFu8; 0x40])
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x48, 0xBB, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2100
        // EXTRQ imm 形: 66 0F 78 /0 ib ib。ib は（length, index）。
        0x66, 0x0F, 0x6F, 0x08, // movdqa xmm1,[rax] → A
        0x66, 0x0F, 0x78, 0xC1, 0x08, 0x04, // extrq xmm1, len=8, idx=4 → 0xDE
        0x66, 0x0F, 0x7F, 0x0B, // movdqa [rbx],xmm1
        // EXTRQ reg 形: 66 0F 79 /r。制御は r/m ソースの b[0]/b[1]。
        0x66, 0x0F, 0x6F, 0x18, // movdqa xmm3,[rax] → A
        0x66, 0x0F, 0x6F, 0x50, 0x10, // movdqa xmm2,[rax+0x10] → C1
        0x66, 0x0F, 0x79, 0xDA, // extrq xmm3,xmm2 → 0xDE
        0x66, 0x0F, 0x7F, 0x5B, 0x10, // movdqa [rbx+0x10],xmm3
        // INSERTQ imm 形: F2 0F 78 /r ib ib。
        0x66, 0x0F, 0x6F, 0x18, // movdqa xmm3,[rax] → A
        0x66, 0x0F, 0x6F, 0x50, 0x20, // movdqa xmm2,[rax+0x20] → S
        0xF2, 0x0F, 0x78, 0xDA, 0x08, 0x04, // insertq xmm3,xmm2,len=8,idx=4 → 0x89ABCFFF
        0x66, 0x0F, 0x7F, 0x5B, 0x20, // movdqa [rbx+0x20],xmm3
        // INSERTQ reg 形: F2 0F 79 /r。制御はソースの b[8]/b[9]。
        0x66, 0x0F, 0x6F, 0x28, // movdqa xmm5,[rax] → A
        0xF2, 0x0F, 0x79, 0xEA, // insertq xmm5,xmm2 → 0x89ABCFFF
        0x66, 0x0F, 0x7F, 0x6B, 0x30, // movdqa [rbx+0x30],xmm5
        // MOVNTSS/MOVNTSD（F3/F2 0F 2B、メモリ形のみ）。xmm2=S。
        0xF3, 0x0F, 0x2B, 0x53, 0x40, // movntss [rbx+0x40],xmm2 → 0xFF
        0xF2, 0x0F, 0x2B, 0x53, 0x48, // movntsd [rbx+0x48],xmm2 → 0xFF
        // CLZERO/RDPRU/MONITORX/MWAITX（0F 01 /7 mod=11）。
        0x48, 0xB8, 0x00, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2300
        0x0F, 0x01, 0xFC, // clzero → [0x2300..0x2340) = 0
        0x0F, 0x01, 0xFD, // rdpru → edx:eax=0
        0x89, 0x43, 0x50, // mov [rbx+0x50],eax
        0x89, 0x53, 0x54, // mov [rbx+0x54],edx
        0x0F, 0x01, 0xFA, // monitorx → nop
        0x0F, 0x01, 0xFB, // mwaitx → nop
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall → exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        100,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0x50];
    env.backend.mem.read(VirtAddr(0x2100), &mut v, acc).unwrap();
    let q = |i: usize| u64::from_le_bytes(v[i..i + 8].try_into().unwrap());
    assert_eq!(q(0x00), 0xDE, "extrq_i lo");
    assert_eq!(q(0x08), 0, "extrq_i hi");
    assert_eq!(q(0x10), 0xDE, "extrq_r lo");
    assert_eq!(q(0x18), 0, "extrq_r hi");
    assert_eq!(q(0x20), 0x0123_4567_89AB_CFFF, "insertq_i lo");
    assert_eq!(q(0x28), 0, "insertq_i hi");
    assert_eq!(q(0x30), 0x0123_4567_89AB_CFFF, "insertq_r lo");
    assert_eq!(q(0x38), 0, "insertq_r hi");
    assert_eq!(q(0x40) & 0xFFFF_FFFF, 0xFF, "movntss");
    assert_eq!(q(0x48), 0xFF, "movntsd");
    let mut v = [0xFFu8; 0x40];
    env.backend.mem.read(VirtAddr(0x2300), &mut v, acc).unwrap();
    assert_eq!(v, [0u8; 0x40], "clzero");
    // RDPRU は EDX:EAX=0 を書き戻す。
    let mut v = [0xFFu8; 8];
    env.backend.mem.read(VirtAddr(0x2150), &mut v, acc).unwrap();
    assert_eq!(v, [0u8; 8], "rdpru edx:eax");
}
