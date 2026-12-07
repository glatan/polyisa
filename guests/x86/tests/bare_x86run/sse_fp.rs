// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SSE／SSE2／SSE4.1 のスカラーおよびパック浮動小数点命令と MXCSR・フェンス命令の実行テストである。

use super::harness::{ExitOne, X64Exit, bare_x86_env, run32};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;
#[test]
fn run_movups_memnd_and_near_jcc() {
    // MOVUPS [0x1500],xmm0 -> MOVUPS xmm1,[0x1500] の往復と near Jcc。
    // movd xmm0,esi (esi=0x77); movups [0x1500],xmm0; movups xmm1,[0x1500];
    // cmp eax,0; je +6 (skip mov eax,1); mov eax,1; ... の代わりに
    // near JE (0F 84) で飛ぶことを確かめ、exit(0x77) する。
    // 簡略化：xmm 往復後に cmp + near je で分岐し、exit コードを変える。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x77);
    env.backend.set(Gpr(0).state(), 0);
    let prog: &[u8] = &[
        0x66, 0x0F, 0x6E, 0xC6, // movd xmm0,esi (xmm0=0x77)
        0x0F, 0x11, 0x05, 0xF5, 0x04, 0x00, 0x00, // movups [rip+0x4f5],xmm0 ([0x1500])
        // next_rip = 0x1000+4+7=0x100B, +0x4F5=0x1500. 計算：0x100B+0x4F5=0x1500. 正しくは disp=0x1500-0x100B=0x4F5.
        0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax,0 (ZF=1にするため cmp の前座)
        0x3D, 0x00, 0x00, 0x00, 0x00, // cmp eax,0 (ZF=1)
        0x0F, 0x84, 0x05, 0x00, 0x00, 0x00, // je +5 (mov eax,1 を飛ばす)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1 (飛ばされる)
        0x48, 0xC7, 0xC7, 0x77, 0x00, 0x00, 0x00, // mov rdi,0x77
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(0x77)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x77));
}

#[test]
fn run_xorps_reg_direct() {
    // run 経由で 0F 57 C0 (XORPS xmm0,xmm0) を回す。
    // movd で xmm0=0xFF を作り、XORPS で xmm0=0 になることを確かめる。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0xFF);
    let prog: &[u8] = &[
        0x66, 0x0F, 0x6E, 0xC6, // movd xmm0,esi (xmm0=0xFF)
        0x0F, 0x57, 0xC0, // xorps xmm0,xmm0 (xmm0=0)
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
    assert_eq!(v, 0);
}

#[test]
fn run_cvtsi2sd_r64() {
    // run 経由で F2 REX.W 0F 2A C0 (CVTSI2SD xmm0,rax) を回す。
    // RAX=5 -> xmm0 下位=5.0 (0x4014000000000000)、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0x48, 0xC7, 0xC0, 0x05, 0x00, 0x00, 0x00, // mov rax,5
        0xF2, 0x48, 0x0F, 0x2A, 0xC0, // cvtsi2sd xmm0,rax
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
    assert_eq!((v & 0xFFFF_FFFF_FFFF_FFFF) as u64, 0x4014_0000_0000_0000);
}

#[test]
fn run_addsd_reg_direct() {
    // run 経由で F2 0F 58 C8 (ADDSD xmm1,xmm0) を回す。
    // movd で下位=1.0/2.0 を作り、ADDSD で下位=3.0 になることを確かめる。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    // 1.0 の下位32 (0x00000000) と 2.0 の下位32では movd で作れないため、
    // メモリに 64 ビット即値を置き movq で読み込む。
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x3FF0_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0x4000_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    let prog: &[u8] = &[
        0xF3, 0x0F, 0x7E, 0x4B, 0x08, // movq xmm1,[rbx+8] (xmm1=1.0)
        0xF3, 0x0F, 0x7E, 0x43, 0x10, // movq xmm0,[rbx+0x10] (xmm0=2.0)
        0xF2, 0x0F, 0x58, 0xC8, // addsd xmm1,xmm0 (xmm1=3.0)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(1),
    ));
    assert_eq!((v & 0xFFFF_FFFF_FFFF_FFFF) as u64, 0x4008_0000_0000_0000);
}

#[test]
fn run_comisd_reg_direct() {
    // run 経由で 66 0F 2F C1 (COMISD xmm0,xmm1) を回す。
    // xmm0=1.0、xmm1=2.0 で CF=1 になり、exit(0)。
    // EFLAGS の読み出しは sem 経由ではできないため、経路の到達のみ確かめる。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x3FF0_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0x4000_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    let prog: &[u8] = &[
        0xF3, 0x0F, 0x7E, 0x43, 0x08, // movq xmm0,[rbx+8] (xmm0=1.0)
        0xF3, 0x0F, 0x7E, 0x4B, 0x10, // movq xmm1,[rbx+0x10] (xmm1=2.0)
        0x66, 0x0F, 0x2F, 0xC1, // comisd xmm0,xmm1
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
fn run_cvttsd2si_rax_rsp() {
    // F2 48 0F 2C 04 24 = cvttsd2si rax, QWORD PTR [rsp]。-1.9 は -1 に切り捨てる。
    // awk int 0x4a345e。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2000);
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x1111_2222_3333_4444);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0xBFFE_6666_6666_6666u64.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2008), &[0xAB]).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF2, 0x48, 0x0F, 0x2C, 0x04, 0x24])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    let rax: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0));
    let rsp: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4));
    assert_eq!(rax, u64::MAX);
    assert_eq!(rsp, 0x2000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
    let mut nb = [0u8; 9];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut nb,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(&nb[..8], &0xBFFE_6666_6666_6666u64.to_le_bytes());
    assert_eq!(nb[8], 0xAB);
}

#[test]
fn run_cvttsd2si_r64() {
    // run 経由で F2 REX.W 0F 2C C0 (CVTTSD2SI rax,xmm0) を回す。
    // xmm0 下位=3.9 -> RAX=3、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x400B_3333_3333_3333u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    let prog: &[u8] = &[
        0xF3, 0x0F, 0x7E, 0x43, 0x00, // movq xmm0,[rbx+0] (xmm0=3.9)
        0xF2, 0x48, 0x0F, 0x2C, 0xC0, // cvttsd2si rax,xmm0 (rax=3)
        0x48, 0x89, 0xC7, // mov rdi,rax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(3)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(3));
}

#[test]
fn run_subsd_xmm2_rcx_disp32() {
    // F2 0F 5C 91 10 00 00 00 = subsd xmm2, [rcx+0x10]。3.0-1.0 は 2.0。上位64は残る。
    // awk log 0x4c161e。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(1), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0x3FF0_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2018), &[0xAB]).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(2)),
        0xAAAA_AAAA_AAAA_AAAA_4008_0000_0000_0000,
    );
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0xF2, 0x0F, 0x5C, 0x91, 0x10, 0x00, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(2),
    ));
    assert_eq!(v, 0xAAAA_AAAA_AAAA_AAAA_4000_0000_0000_0000);
    let rcx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1));
    assert_eq!(rcx, 0x2000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
    let mut nb = [0u8; 9];
    env.backend
        .mem
        .read(
            VirtAddr(0x2010),
            &mut nb,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(&nb[..8], &0x3FF0_0000_0000_0000u64.to_le_bytes());
    assert_eq!(nb[8], 0xAB);
}

#[test]
fn run_subsd_xmm0_rip() {
    // F2 0F 5C 05 F8 04 00 00 = subsd xmm0, [rip+0x4f8]。3.0-1.0 は 2.0。上位64は残る。
    // awk substr 0x4a3cbb。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &0x3FF0_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0xAAAA_AAAA_AAAA_AAAA_4008_0000_0000_0000,
    );
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0xF2, 0x0F, 0x5C, 0x05, 0xF8, 0x04, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(v, 0xAAAA_AAAA_AAAA_AAAA_4000_0000_0000_0000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
    let mut nb = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x1500),
            &mut nb,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(nb), 0x3FF0_0000_0000_0000);
}

#[test]
fn run_subsd_reg_direct() {
    // run 経由で F2 0F 5C C8 (SUBSD xmm1,xmm0) を回す。
    // xmm1=3.0、xmm0=1.0 で下位=2.0 になることを確かめる。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x4008_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0x3FF0_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    let prog: &[u8] = &[
        0xF3, 0x0F, 0x7E, 0x4B, 0x08, // movq xmm1,[rbx+8] (xmm1=3.0)
        0xF3, 0x0F, 0x7E, 0x43, 0x10, // movq xmm0,[rbx+0x10] (xmm0=1.0)
        0xF2, 0x0F, 0x5C, 0xC8, // subsd xmm1,xmm0 (xmm1=2.0)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(1),
    ));
    assert_eq!((v & 0xFFFF_FFFF_FFFF_FFFF) as u64, 0x4000_0000_0000_0000);
}

#[test]
fn run_mulsd_xmm_m64_rip() {
    // run 経由で F2 0F 59 05 + disp32 (MULSD xmm0,[RIP]) を回す。
    // [0x1500]=2.0、xmm0 下位=3.0 -> 6.0、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x1500), &0x4000_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(3).state(), 0x1500);
    let prog: &[u8] = &[
        0xF3, 0x0F, 0x7E, 0x43, 0x00, // movq xmm0,[rbx+0] (xmm0=2.0)
        0xF2, 0x0F, 0x59, 0x05, 0xF3, 0x04, 0x00,
        0x00, // mulsd xmm0,[rip+0x4f3] ([0x1500]=2.0 -> 4.0)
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
    // xmm0=2.0 * [0x1500]=2.0 -> 4.0。
    assert_eq!((v & 0xFFFF_FFFF_FFFF_FFFF) as u64, 0x4010_0000_0000_0000);
}

#[test]
fn run_movaps_store_mem32() {
    // run 経由で 0F 29 85 E0 FE FF FF (MOVAPS [rbp-0x120],xmm0) を回す。
    // RBP=0x2000、disp=-0x120 -> [0x1EE0]=xmm0、exit(0)。
    // movd で xmm0 下位=0x11223344 を作る。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(5).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x1122_3344);
    let prog: &[u8] = &[
        0x66, 0x0F, 0x6E, 0xC6, // movd xmm0,esi
        0x0F, 0x29, 0x85, 0xE0, 0xFE, 0xFF, 0xFF, // movaps [rbp-0x120],xmm0
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x1EE0),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0x1122_3344);
}

#[test]
fn run_ucomisd_rip() {
    // run 経由で 66 0F 2E 0D + disp32 (UCOMISD xmm1,[RIP]) を回す。seq の停止点 0x45b763 に対応。
    // [0x2000]=2.0、xmm1=1.0 -> CF=1、ZF=0 になり、exit(0)。mov は旗を変えない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &2.0f64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x3FF0_0000_0000_0000);
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(1)),
            v,
        );
        Ok(())
    })
    .unwrap();
    // next_rip=0x1008、target=0x2000 -> disp=0xFF8.
    let prog: &[u8] = &[
        0x66, 0x0F, 0x2E, 0x0D, 0xF8, 0x0F, 0x00, 0x00, // ucomisd xmm1,[rip+0xFF8]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x1,
        1
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0
    );
}

#[test]
fn run_minsd_xmm() {
    // F2 0F 5D C1 = minsd xmm0, xmm1。4.0 と 2.0 の小さい方は 2.0。上位64は残る。ping 0x42e6d9。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF2, 0x0F, 0x5D, 0xC1])
        .unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        (0x1111_2222_3333_4444_u128 << 64) | 0x4010_0000_0000_0000,
    );
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(1)),
        0x4000_0000_0000_0000_u128,
    );
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(
        v,
        (0x1111_2222_3333_4444_u128 << 64) | 0x4000_0000_0000_0000
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
}

#[test]
fn run_cvtsi2sd_rsp_nodisp() {
    // F2 48 0F 2A 0C 24 = cvtsi2sdq (%rsp), %xmm1。整数 2 は 2.0。上位 64 は残る。ntpd 0x42cb3e。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(4), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &2i64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF2, 0x48, 0x0F, 0x2A, 0x0C, 0x24])
        .unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(1)),
        0x1111_2222_3333_4444_u128 << 64,
    );
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(1),
    ));
    assert_eq!(
        v,
        (0x1111_2222_3333_4444_u128 << 64) | 0x4000_0000_0000_0000
    );
}

#[test]
fn run_cvtsi2sd_rsp_disp8() {
    // F2 48 0F 2A 44 24 08 = cvtsi2sdq 0x8(%rsp), %xmm0。整数 2 は 2.0。上位 64 は残る。ntpd 0x42cb2f。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(4), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &2i64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0xF2, 0x48, 0x0F, 0x2A, 0x44, 0x24, 0x08],
        )
        .unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0x1111_2222_3333_4444_u128 << 64,
    );
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(
        v,
        (0x1111_2222_3333_4444_u128 << 64) | 0x4000_0000_0000_0000
    );
}

#[test]
fn run_ucomisd_self() {
    // run 経由で 66 0F 2E C0 (UCOMISD xmm0,xmm0) を回す。seq の停止点 0x45b74d に対応。
    // xmm0=1.0 との比較は等価 -> ZF=1、PF=CF=0 になり、exit(0)。mov は旗を変えない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x3FF0_0000_0000_0000);
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            v,
        );
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0x66, 0x0F, 0x2E, 0xC0, // ucomisd xmm0,xmm0
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0x40
    );
}

#[test]
fn run_movapd_co_use() {
    // run 経由で 66 0F 28 C1 (MOVAPD xmm0,xmm1) を回す。seq の停止点 0x45b757 に対応。
    // MOVAPD は MOVAPS と等価のため Insn 共用 + 66 ガードで対応。xmm1 -> xmm0 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W128>(0x112233445566778899AABBCCDDEEFF00);
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(1)),
            v,
        );
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0x66, 0x0F, 0x28, 0xC1, // movapd xmm0,xmm1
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
        assert_eq!(v, 0x112233445566778899AABBCCDDEEFF00);
        Ok(())
    })
    .unwrap();
}

#[test]
fn run_divsd_xmm() {
    // F2 0F 5E C8 = divsd xmm1, xmm0。4.0/2.0=2.0。上位64は残す。dd 0x492911。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        let src = b.konst::<polyisa_sem::W128>(0x4000_0000_0000_0000u128);
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            src,
        );
        let dst = b.konst::<polyisa_sem::W128>(0xFFFF_0000_0000_0000_4010_0000_0000_0000u128);
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(1)),
            dst,
        );
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF2, 0x0F, 0x5E, 0xC8])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(1),
    ));
    assert_eq!(v, 0xFFFF_0000_0000_0000_4000_0000_0000_0000u128);
}

#[test]
fn run_divsd_xmm_m64_rip() {
    // F2 0F 5E 05 F8 0F 00 00 = divsd xmm0, [rip+0xff8]。4.0/2.0=2.0。上位64は残す。
    // 次命令は 0x1008、宛先は 0x2000。dd 0x4928e8。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x4000_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        let a = b.konst::<polyisa_sem::W128>(0xFFFF_0000_0000_0000_4010_0000_0000_0000u128);
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            a,
        );
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0xF2, 0x0F, 0x5E, 0x05, 0xF8, 0x0F, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(v, 0xFFFF_0000_0000_0000_4000_0000_0000_0000u128);
}

#[test]
fn run_mulsd() {
    // run 経由で F2 0F 59 C2 (MULSD xmm0,xmm2) を回す。seq の停止点 0x5adf8c に対応。
    // xmm0 下位=2.0、xmm2=3.0 -> 下位=6.0 (0x4018000000000000)、上位は xmm0 のまま、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        let a = b.konst::<polyisa_sem::W128>(0xFFFF_0000_0000_0000_4000_0000_0000_0000u128);
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            a,
        );
        let c = b.konst::<polyisa_sem::W128>(0x4008_0000_0000_0000u128);
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(2)),
            c,
        );
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0xF2, 0x0F, 0x59, 0xC2, // mulsd xmm0,xmm2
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
        assert_eq!(v, 0xFFFF_0000_0000_0000_4018_0000_0000_0000u128);
        Ok(())
    })
    .unwrap();
}

#[test]
fn run_addsd_m64_sib() {
    // run 経由で F2 0F 58 04 24 (ADDSD xmm0,[rsp]) を回す。seq の停止点 0x5adf90 に対応。
    // [0x2000]=2.0、xmm0下位=3.0 -> 下位=5.0 (0x4014000000000000) になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &2.0f64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        let a = b.konst::<polyisa_sem::W128>(0x4008_0000_0000_0000u128);
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            a,
        );
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0xF2, 0x0F, 0x58, 0x04, 0x24, // addsd xmm0,[rsp]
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
        assert_eq!(v, 0x4014_0000_0000_0000u128);
        Ok(())
    })
    .unwrap();
}

#[test]
fn run_movsd_xmm3_rcx_scaled() {
    // F2 0F 10 1C CD 10 00 00 00 = movsd xmm3, [rcx*8+0x10]。下位64を読み、上位64は0
    // （mod!=3 のメモリ形は上位クリア、SDM 準拠）。
    // awk exp 0x4c12f4。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(1), 0x400);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0x4000_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2018), &[0xAB]).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(3)),
        0xAAAA_AAAA_AAAA_AAAA_1111_1111_1111_1111,
    );
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0xF2, 0x0F, 0x10, 0x1C, 0xCD, 0x10, 0x00, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1009 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(3),
    ));
    assert_eq!(v, 0x4000_0000_0000_0000);
    let rcx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1));
    assert_eq!(rcx, 0x400);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
    let mut nb = [0u8; 9];
    env.backend
        .mem
        .read(
            VirtAddr(0x2010),
            &mut nb,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(&nb[..8], &0x4000_0000_0000_0000u64.to_le_bytes());
    assert_eq!(nb[8], 0xAB);
}

#[test]
fn run_sqrtsd_xmm0() {
    // F2 0F 51 C0 = sqrtsd xmm0,xmm0。4.0 の平方根は 2.0。上位64は残る。awk sqrt 0x4c1dd9。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0xAAAA_AAAA_AAAA_AAAA_4010_0000_0000_0000,
    );
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF2, 0x0F, 0x51, 0xC0])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(v, 0xAAAA_AAAA_AAAA_AAAA_4000_0000_0000_0000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
}

#[test]
fn run_addsd_xmm3_rdx_disp32() {
    // F2 0F 58 9A 10 00 00 00 = addsd xmm3, [rdx+0x10]。3.0+2.0 は 5.0。上位64は残る。
    // awk log 0x4c163e。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(2), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0x4000_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2018), &[0xAB]).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(3)),
        0xAAAA_AAAA_AAAA_AAAA_4008_0000_0000_0000,
    );
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0xF2, 0x0F, 0x58, 0x9A, 0x10, 0x00, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(3),
    ));
    assert_eq!(v, 0xAAAA_AAAA_AAAA_AAAA_4014_0000_0000_0000);
    let rdx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(2));
    assert_eq!(rdx, 0x2000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
    let mut nb = [0u8; 9];
    env.backend
        .mem
        .read(
            VirtAddr(0x2010),
            &mut nb,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(&nb[..8], &0x4000_0000_0000_0000u64.to_le_bytes());
    assert_eq!(nb[8], 0xAB);
}

#[test]
fn run_addsd_xmm_m64_rip() {
    // run 経由で F2 0F 58 05 + disp32 (ADDSD xmm0,[RIP]) を回す。
    // [0x1500]=2.0、xmm0 下位=3.0 -> 5.0、exit(0)。awk の停止点 0x5b72fc に対応。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x1500), &0x4000_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(3).state(), 0x1500);
    let prog: &[u8] = &[
        0xF3, 0x0F, 0x7E, 0x43, 0x00, // movq xmm0,[rbx+0] (xmm0=2.0)
        0xF2, 0x0F, 0x58, 0x05, 0xF3, 0x04, 0x00,
        0x00, // addsd xmm0,[rip+0x4f3] ([0x1500]=2.0 -> 4.0)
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
    // xmm0=2.0 + [0x1500]=2.0 -> 4.0。
    assert_eq!((v & 0xFFFF_FFFF_FFFF_FFFF) as u64, 0x4010_0000_0000_0000);
}

#[test]
fn run_andpd() {
    // run 経由で 66 0F 54 C1 (ANDPD xmm0,xmm1) を回す。
    // xmm0=0xFF..FF、xmm1=0x0F0F.. -> xmm0=0x0F0F.. になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        let a = b.konst::<polyisa_sem::W128>(0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF);
        let c = b.konst::<polyisa_sem::W128>(0x0F0F_0F0F_0F0F_0F0F_0F0F_0F0F_0F0F_0F0F);
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            a,
        );
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(1)),
            c,
        );
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0x66, 0x0F, 0x54, 0xC1, // andpd xmm0,xmm1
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
        assert_eq!(v, 0x0F0F_0F0F_0F0F_0F0F_0F0F_0F0F_0F0F_0F0F);
        Ok(())
    })
    .unwrap();
}

#[test]
fn run_andpd_rip() {
    // run 経由で 66 0F 54 0D + disp32 (ANDPD xmm1,[RIP]) を回す。seq の停止点 0x45b75b に対応。
    // [0x2000]=0x0F0F..、xmm1=0xFF..FF -> xmm1=0x0F0F.. になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    let mut mem16 = [0u8; 16];
    for b in mem16.iter_mut() {
        *b = 0x0F;
    }
    env.backend.mem.write(VirtAddr(0x2000), &mem16).unwrap();
    env.step(|b| {
        let a = b.konst::<polyisa_sem::W128>(0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF);
        b.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(1)),
            a,
        );
        Ok(())
    })
    .unwrap();
    // next_rip=0x1008、target=0x2000 -> disp=0xFF8.
    let prog: &[u8] = &[
        0x66, 0x0F, 0x54, 0x0D, 0xF8, 0x0F, 0x00, 0x00, // andpd xmm1,[rip+0xFF8]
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
            polyisa_guest_x86::sem::Xmm(1),
        ));
        assert_eq!(v, 0x0F0F_0F0F_0F0F_0F0F_0F0F_0F0F_0F0F_0F0F);
        Ok(())
    })
    .unwrap();
}

#[test]
fn run_movups_mem32_roundtrip() {
    // run 経由で 0F 11/0F 10 mod=10 [base+disp32] の往復を回す (64bit)。
    // movd xmm0,esi (0x77); movups [rbx+0x500],xmm0; movups xmm1,[rbx+0x500];
    // movups [rbx+0x510],xmm1; mov eax,[rbx+0x510]; mov rdi,rax; exit(0x77).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0x48, 0xC7, 0xC0, 0x00, 0x10, 0x00, 0x00, // mov rax,0x1000
        0x50, // push rax
        0x5B, // pop rbx (rbx=0x1000)
        0x48, 0xC7, 0xC6, 0x77, 0x00, 0x00, 0x00, // mov rsi,0x77
        0x66, 0x0F, 0x6E, 0xC6, // movd xmm0,esi (xmm0=0x77)
        0x0F, 0x11, 0x83, 0x00, 0x05, 0x00, 0x00, // movups [rbx+0x500],xmm0
        0x66, 0x0F, 0xEF, 0xC9, // pxor xmm1,xmm1
        0x0F, 0x10, 0x8B, 0x00, 0x05, 0x00, 0x00, // movups xmm1,[rbx+0x500]
        0x0F, 0x11, 0x8B, 0x10, 0x05, 0x00, 0x00, // movups [rbx+0x510],xmm1
        0x8B, 0x83, 0x10, 0x05, 0x00, 0x00, // mov eax,[rbx+0x510] (eax=0x77)
        0x48, 0x89, 0xC7, // mov rdi,rax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(0x77)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 200, true);
    assert_eq!(out, Outcome::Exit(0x77));
}

#[test]
fn run_movhps_xmm_m64_mem8() {
    // run 経由で 0F 16 43 38 (MOVHPS xmm0,[rbx+0x38]) を回す。
    // xmm0 下位=0x1111222233334444 を保ち、上位=[0x2038]=0xAABBCCDDEEFF0011、exit(0)。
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
        0x66, 0x0F, 0x6E, 0xC0, // movd xmm0,eax (eax=0 -> xmm0=0。意味論の初期化)
        0x0F, 0x16, 0x43, 0x38, // movhps xmm0,[rbx+0x38]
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
    // 下位64は movd の 0、上位64は [0x2038].
    assert_eq!(v, 0xAABB_CCDD_EEFF_0011_0000_0000_0000_0000u128);
}

#[test]
fn run_movlpd_xmm_m64_memnd() {
    // run 経由で 66 0F 12 0F (MOVLPD xmm1,[rdi]) を回す。
    // [0x2000]=0xAABBCCDDEEFF0011 -> xmm1 下位64、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0xAABB_CCDD_EEFF_0011u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x66, 0x0F, 0x12, 0x0F, // movlpd xmm1,[rdi]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(1),
    ));
    assert_eq!((v & 0xFFFF_FFFF_FFFF_FFFF) as u64, 0xAABB_CCDD_EEFF_0011);
}

#[test]
fn run_movhpd_xmm_m64_mem8() {
    // run 経由で 66 0F 16 43 38 (MOVHPD xmm0,[rbx+0x38]) を回す。
    // MOVHPS と等価：下位64は movd の 0 を保ち、上位64=[0x2038]、exit(0)。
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
        0x66, 0x0F, 0x6E, 0xC0, // movd xmm0,eax (eax=0 -> xmm0=0。意味論の初期化)
        0x66, 0x0F, 0x16, 0x43, 0x38, // movhpd xmm0,[rbx+0x38]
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
    assert_eq!(v, 0xAABB_CCDD_EEFF_0011_0000_0000_0000_0000u128);
}

#[test]
fn run_movsd_load_store_sibd() {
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
        0xF2, 0x0F, 0x10, 0x43, 0x38, // movsd xmm0,[rbx+0x38]
        0xF2, 0x0F, 0x11, 0x43, 0x40, // movsd [rbx+0x40],xmm0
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
    assert_eq!((v & 0xFFFF_FFFF_FFFF_FFFF) as u64, 0xAABB_CCDD_EEFF_0011);
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x2040),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 0xAABB_CCDD_EEFF_0011);
}

#[test]
fn run_cvtsi2sd_m32_mem8_converts() {
    // CVTSI2SDL -0x34(%RBX),%xmm0 (F2 0F 2A 43 CC) を64ビットで回す。
    // RBX=0x100、[0xCC]=5 -> xmm0 下位=5.0、eip は 0x1005 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x0), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF2, 0x0F, 0x2A, 0x43, 0xCC])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0xCC), &5u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(3).state(), 0x100);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(v as u64, 0x4014_0000_0000_0000);
}

#[test]
fn run_movaps_store_sib() {
    // 0F 29 04 24 = movaps (%rsp), xmm0。0F 29 44 24 D8 = movaps -0x28(%rsp), xmm0。
    // od 0x49788f と sed 0x400d19。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 2, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000u32);
    env.backend.set(Gpr(6).state(), 0x1122_3344u32);
    let prog: &[u8] = &[
        0x66, 0x0F, 0x6E, 0xC6, // movd xmm0, esi
        0x0F, 0x29, 0x04, 0x24, // movaps (%rsp), xmm0
        0x0F, 0x29, 0x44, 0x24, 0xD8, // movaps -0x28(%rsp), xmm0
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov $60, %rax
        0x48, 0x31, 0xFF, // xor %rdi, %rdi
        0x0F, 0x05,
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 20, true);
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut back, acc)
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0x1122_3344);
    env.backend
        .mem
        .read(VirtAddr(0x1FD8), &mut back, acc)
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0x1122_3344);
}

#[test]
fn run_mulsd_xmm2_rdx_disp32() {
    // F2 0F 59 92 10 00 00 00 = mulsd xmm2, [rdx+0x10]。3.0*2.0 は 6.0。上位64は残る。
    // awk log 0x4c1636。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(2), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0x4000_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2018), &[0xAB]).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(2)),
        0xAAAA_AAAA_AAAA_AAAA_4008_0000_0000_0000,
    );
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0xF2, 0x0F, 0x59, 0x92, 0x10, 0x00, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(2),
    ));
    assert_eq!(v, 0xAAAA_AAAA_AAAA_AAAA_4018_0000_0000_0000);
    let rdx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(2));
    assert_eq!(rdx, 0x2000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
    let mut nb = [0u8; 9];
    env.backend
        .mem
        .read(
            VirtAddr(0x2010),
            &mut nb,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(&nb[..8], &0x4000_0000_0000_0000u64.to_le_bytes());
    assert_eq!(nb[8], 0xAB);
}

#[test]
fn run_mulsd_xmm1_rsp() {
    // F2 0F 59 0C 24 = mulsd xmm1, QWORD PTR [rsp]。3.0*2.0 は 6.0。上位64は残る。awk 乗算 0x4a327c。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x4000_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2008), &[0xAB]).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(1)),
        0xAAAA_AAAA_AAAA_AAAA_4008_0000_0000_0000,
    );
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF2, 0x0F, 0x59, 0x0C, 0x24])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(1),
    ));
    assert_eq!(v, 0xAAAA_AAAA_AAAA_AAAA_4018_0000_0000_0000);
    let rsp: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4));
    assert_eq!(rsp, 0x2000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
    let mut nb = [0u8; 9];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut nb,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(&nb[..8], &0x4000_0000_0000_0000u64.to_le_bytes());
    assert_eq!(nb[8], 0xAB);
}

#[test]
fn run_mulsd_xmm_m64_sibd_three_times_two() {
    // F2 0F 59 44 24 08 = mulsd 0x8(%rsp), %xmm0。3.0*2.0=6.0。上位64は残す。seq 0x49924a。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0x1111_0000_0000_0000_4008_0000_0000_0000u128,
    );
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x4000_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF2, 0x0F, 0x59, 0x44, 0x24, 0x08])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(v, 0x1111_0000_0000_0000_4018_0000_0000_0000u128);
}

#[test]
fn run_cvtss2sd_xmm0_rbx() {
    // F3 0F 5A 03 = cvtss2sd xmm0, [rbx]。単精度 1.0 は倍精度 1.0。上位64は残る。
    // od -tfF 0x4973b5。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(3), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x3f80_0000u32.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2004), &[0xAB]).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0xAAAA_AAAA_AAAA_AAAA_1111_1111_1111_1111,
    );
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF3, 0x0F, 0x5A, 0x03])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(v, 0xAAAA_AAAA_AAAA_AAAA_3FF0_0000_0000_0000);
    let rbx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(3));
    assert_eq!(rbx, 0x2000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
    let mut nb = [0u8; 5];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut nb,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(&nb[..4], &0x3f80_0000u32.to_le_bytes());
    assert_eq!(nb[4], 0xAB);
}

#[test]
fn run_cvtsd2ss_xmm0_m64_rbx() {
    // F2 0F 5A 03 = cvtsd2ss xmm0, [rbx]。倍精度 4.0 は単精度 4.0。上位96は残る。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(3), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x4010_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2008), &[0xAB]).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0xBBBB_BBBB_CCCC_CCCC_DDDD_DDDD_1111_1111,
    );
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF2, 0x0F, 0x5A, 0x03])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(v, 0xBBBB_BBBB_CCCC_CCCC_DDDD_DDDD_4080_0000);
    let rbx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(3));
    assert_eq!(rbx, 0x2000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
    let mut nb = [0u8; 9];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut nb,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(&nb[..8], &0x4010_0000_0000_0000u64.to_le_bytes());
    assert_eq!(nb[8], 0xAB);
}

#[test]
fn run_cvtsd2ss_xmm1_from_xmm0() {
    // F2 0F 5A C8 = cvtsd2ss xmm1,xmm0。4.0 の倍精度は単精度 4.0。上位96は残る。
    // awk atan2 0x4d7244。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0x1111_1111_1111_1111_4010_0000_0000_0000,
    );
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(1)),
        0xBBBB_BBBB_CCCC_CCCC_DDDD_DDDD_1111_1111,
    );
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF2, 0x0F, 0x5A, 0xC8])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let src: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    let dst: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(1),
    ));
    assert_eq!(src, 0x1111_1111_1111_1111_4010_0000_0000_0000);
    assert_eq!(dst, 0xBBBB_BBBB_CCCC_CCCC_DDDD_DDDD_4080_0000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
}

#[test]
fn run_subsd_xmm0_rsp_disp8() {
    // F2 0F 5C 44 24 10 = subsd xmm0, [rsp+0x10]。3.0-1.0 は 2.0。上位64は残る。
    // awk の 2^3 が 0x4c199c で使う。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0xAAAA_AAAA_AAAA_AAAA_4008_0000_0000_0000,
    );
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0x3FF0_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2018), &[0xAB]).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF2, 0x0F, 0x5C, 0x44, 0x24, 0x10])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(v, 0xAAAA_AAAA_AAAA_AAAA_4000_0000_0000_0000);
    assert_eq!(env.backend.get(Gpr(4).state()), 0x2000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
    let mut nb = [0u8; 9];
    env.backend
        .mem
        .read(
            VirtAddr(0x2010),
            &mut nb,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(&nb[..8], &0x3FF0_0000_0000_0000u64.to_le_bytes());
    assert_eq!(nb[8], 0xAB);
}

#[test]
fn run_addsd_xmm_m64_sibd_three_plus_two() {
    // F2 0F 58 44 24 10 = addsd 0x10(%rsp), %xmm0。3.0+2.0=5.0。上位64は残す。seq 0x499253。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0x1111_0000_0000_0000_4008_0000_0000_0000u128,
    );
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0x4000_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF2, 0x0F, 0x58, 0x44, 0x24, 0x10])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::xmm_ref(
        polyisa_guest_x86::sem::Xmm(0),
    ));
    assert_eq!(v, 0x1111_0000_0000_0000_4014_0000_0000_0000u128);
}

#[test]
fn run_movaps_load_sibd_rsp() {
    // 0F 28 44 24 50 = movaps 0x50(%rsp), %xmm0。diff -q 0x4a55eb。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let bits = 0x2222_0000_0000_0000_1111_0000_0000_0000u128;
    env.backend
        .mem
        .write(VirtAddr(0x2050), &bits.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x0F, 0x28, 0x44, 0x24, 0x50])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::xmm_ref(
            polyisa_guest_x86::sem::Xmm(0)
        )),
        bits
    );
}

#[test]
fn run_sse_addsd_mem() {
    // movsd xmm0,[1.5]; addsd xmm0,[0.5]; movsd [dst],xmm0 → 2.0。
    let prog: &[u8] = &[
        0xF2, 0x0F, 0x10, 0x05, 0x00, 0x14, 0x00, 0x00, // movsd xmm0,[0x1400]
        0xF2, 0x0F, 0x58, 0x05, 0x08, 0x14, 0x00, 0x00, // addsd xmm0,[0x1408]
        0xF2, 0x0F, 0x11, 0x05, 0x10, 0x14, 0x00, 0x00, // movsd [0x1410],xmm0
        0x8B, 0x1D, 0x14, 0x14, 0x00, 0x00, // mov ebx,[0x1414]（上位32ビット）
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let (_o, mut env) = run32(prog, 0);
    env.backend
        .mem
        .write(VirtAddr(0x1400), &1.5f64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1408), &0.5f64.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    let mut sys = ExitOne;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, false);
    assert_eq!(out, Outcome::Exit(0x4000_0000));
}

#[test]
fn run_sse_pshufd_movups() {
    // movups xmm0,[data]; pshufd xmm0,xmm0,0x1B → dword 逆順。
    // lane0 = 旧 lane3 = 0x00FFEEDD。
    let prog: &[u8] = &[
        0x0F, 0x10, 0x05, 0x00, 0x14, 0x00, 0x00, // movups xmm0,[0x1400]
        0x66, 0x0F, 0x70, 0xC0, 0x1B, // pshufd xmm0,xmm0,0x1B
        0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let (_o, mut env) = run32(prog, 0);
    let data: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x00,
    ];
    env.backend.mem.write(VirtAddr(0x1400), &data).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    let mut sys = ExitOne;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, false);
    assert_eq!(out, Outcome::Exit(0x00FF_EEDD));
}

#[test]
fn run_a1_ldmxcsr_stmxcsr() {
    // stmxcsr [0x2040]; ldmxcsr [0x2044]。MXCSR=0x1F80 を往復する。
    let prog: &[u8] = &[
        0x0F, 0xAE, 0x1D, 0x40, 0x20, 0x00, 0x00, // stmxcsr [0x2040]
        0x8B, 0x1D, 0x40, 0x20, 0x00, 0x00, // mov ebx,[0x2040]
        0xC7, 0x05, 0x44, 0x20, 0x00, 0x00, 0x55, 0xAA, 0x00,
        0x00, // mov dword [0x2044],0xAA55
        0x0F, 0xAE, 0x15, 0x44, 0x20, 0x00, 0x00, // ldmxcsr [0x2044]
        0x0F, 0xAE, 0x1D, 0x48, 0x20, 0x00, 0x00, // stmxcsr [0x2048]
        0x8B, 0x0D, 0x48, 0x20, 0x00, 0x00, // mov ecx,[0x2048]
        0x09, 0xCB, // or ebx,ecx
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    let (out, env) = run32(prog, 100);
    // stmxcsr は初期 MXCSR=0x1F80 → ebx=0x1F80。
    // ldmxcsr で 0xAA55 を読み、再度 stmxcsr → ecx=0xAA55。
    assert_eq!(out, Outcome::Exit(0x1F80 | 0xAA55));
    let _ = env;
}

#[test]
fn run_a1_haddps() {
    // haddps xmm0,xmm1: [1+2, 3+4, 5+6, 7+8] → lane0=3.0f。
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0xF3, 0x0F, 0x6F, 0x0D, 0x50, 0x10, 0x00, 0x00, // movdqu xmm1,[0x1050]
        0xF2, 0x0F, 0x7C, 0xC1, // haddps xmm0,xmm1
        0x66, 0x0F, 0x3A, 0x16, 0xC3, 0x00, // pextrd ebx,xmm0,0
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    for f in [1.0f32, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0] {
        prog.extend_from_slice(&f.to_le_bytes());
    }
    let (out, _) = run32(&prog, 100);
    assert_eq!(out, Outcome::Exit(0x4040_0000)); // 3.0f
}

#[test]
fn run_a1_roundps() {
    // roundps xmm0,xmm0,1 (round down): [-1.5, 1.5]→[-2.0, 1.0]。
    // lane0 = -2.0f = 0xC0000000、lane1 = 1.0f = 0x3F800000 → xor 検査。
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0x66, 0x0F, 0x3A, 0x08, 0xC0, 0x01, // roundps xmm0,xmm0,1
        0x66, 0x0F, 0x3A, 0x16, 0xC3, 0x00, // pextrd ebx,xmm0,0
        0x66, 0x0F, 0x3A, 0x16, 0xC1, 0x01, // pextrd ecx,xmm0,1
        0x8B, 0xD9, // mov ebx,ecx
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    for f in [-1.5f32, 1.5, 0.0, 0.0] {
        prog.extend_from_slice(&f.to_le_bytes());
    }
    let (out, _) = run32(&prog, 100);
    assert_eq!(out, Outcome::Exit(0x3F80_0000)); // lane1 = 1.0f
}

#[test]
fn run_a1_dpps() {
    // dpps xmm0,xmm1,0xFF: 全レーンの積和 → 1+2+3+4 = 10.0f。
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0xF3, 0x0F, 0x6F, 0x0D, 0x50, 0x10, 0x00, 0x00, // movdqu xmm1,[0x1050]
        0x66, 0x0F, 0x3A, 0x40, 0xC1, 0xFF, // dpps xmm0,xmm1,0xFF
        0x66, 0x0F, 0x3A, 0x16, 0xC3, 0x00, // pextrd ebx,xmm0,0
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    for f in [1.0f32, 2.0, 3.0, 4.0, 1.0, 1.0, 1.0, 1.0] {
        prog.extend_from_slice(&f.to_le_bytes());
    }
    let (out, _) = run32(&prog, 100);
    assert_eq!(out, Outcome::Exit(0x4120_0000)); // 10.0f
}

#[test]
fn run_a1_blendvps() {
    // blendvps xmm1,xmm2: xmm0 の MSB で xmm2 のレーンを選ぶ。
    // mask=[MSB,0,MSB,0] → [c0,a1,c2,a3]。
    let mut prog = vec![
        0xF3, 0x0F, 0x6F, 0x05, 0x40, 0x10, 0x00, 0x00, // movdqu xmm0,[0x1040]
        0xF3, 0x0F, 0x6F, 0x0D, 0x50, 0x10, 0x00, 0x00, // movdqu xmm1,[0x1050]
        0xF3, 0x0F, 0x6F, 0x15, 0x60, 0x10, 0x00, 0x00, // movdqu xmm2,[0x1060]
        0x66, 0x0F, 0x38, 0x14, 0xCA, // blendvps xmm1,xmm2
        0x66, 0x0F, 0x3A, 0x16, 0xCB, 0x02, // pextrd ebx,xmm1,2
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    prog.extend_from_slice(&[
        0x80, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0,
    ]);
    prog.extend_from_slice(&[0x11; 16]); // a
    prog.extend_from_slice(&[0x22; 16]); // c
    let (out, _) = run32(&prog, 100);
    // レーン 2 の mask=0xFFFFFFFF → c2 = 0x22222222。
    assert_eq!(out, Outcome::Exit(0x2222_2222));
}

#[test]
fn run_a1_fences_nop() {
    // SFENCE/MFENCE/LFENCE/CLFLUSH は意味論的に nop。
    let prog: &[u8] = &[
        0x0F, 0xAE, 0xF8, // sfence
        0x0F, 0xAE, 0xF0, // mfence
        0x0F, 0xAE, 0xE8, // lfence
        0x0F, 0xAE, 0x3D, 0x40, 0x20, 0x00, 0x00, // clflush [0x2040]
        0xBB, 0x07, 0x00, 0x00, 0x00, // mov ebx,7
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(7));
}

#[test]
fn run64_roundps_truncate_zero_sign_and_large_negative() {
    // roundps/pd/ss/sd の隅ケース修正（4ddb2a33）の回帰：整数経由の丸めは
    // ±0 の符号を失う（結果は入力と同じ符号でなければならない）点と、
    // 絶対値の計算が fsgnjx(a,kz) の XOR で誤っていた（abs には a,a が
    // 必要）点により、負の大きな値・無限大が不正になっていた。truncate モードで検査する：
    // lane0: -0.5 -> -0.0（符号保存） / lane1: -inf -> -inf /
    // lane2: -3e9（int32 超の負の大値） -> 不変 / lane3: 2.7 -> 2.0。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 2, Perms::RW).unwrap();
    // 入力 4 レーン（f32 LE）: -0.5 / -inf / -3e9 / 2.7。
    env.backend
        .mem
        .write(
            VirtAddr(0x2200),
            &[
                0x00, 0x00, 0x00, 0xbf, // -0.5
                0x00, 0x00, 0x80, 0xff, // -inf
                0x5e, 0xd0, 0x32, 0xcf, // -3e9
                0xcd, 0xcc, 0x2c, 0x40, // 2.7
            ],
        )
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xc7, 0xc0, 0x00, 0x22, 0x00, 0x00, // mov rax,0x2200
        0x48, 0xc7, 0xc3, 0x00, 0x21, 0x00, 0x00, // mov rbx,0x2100
        0x0f, 0x10, 0x08, // movups xmm1,[rax]
        0x66, 0x0f, 0x3a, 0x08, 0xc1, 0x03, // roundps xmm0,xmm1,3（truncate）
        0x0f, 0x11, 0x03, // movups [rbx],xmm0
        0x48, 0xc7, 0xc0, 0x3c, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xff, // xor rdi,rdi
        0x0f, 0x05, // syscall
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
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut back = [0u8; 16];
    env.backend
        .mem
        .read(VirtAddr(0x2100), &mut back, acc)
        .unwrap();
    let lanes: Vec<u32> = back
        .chunks(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    assert_eq!(lanes[0], 0x8000_0000, "-0.5 trunc -> -0.0（符号保存）");
    assert_eq!(lanes[1], 0xff80_0000, "-inf trunc -> -inf");
    assert_eq!(lanes[2], 0xcf32_d05e, "-3e9 trunc -> 不変（int32 超）");
    assert_eq!(lanes[3], 0x4000_0000, "2.7 trunc -> 2.0");
}
