// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 整数乗除算および符号拡張命令の実行テストである（MUL・IMUL・DIV・IDIV・CDQ・CQO）。

use crate::harness::{ExitOne, X64Exit, bare_x86_env, run32};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

// Covers: REQ-X86-0208 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
#[test]
fn run_div_exit_quotient() {
    // F7 F1 の fetch と div ディスパッチを run 経由で検証する。
    // EDX:EAX=17 / ECX=5 -> EAX=3 で exit(3)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax,0
        0x50, // push eax
        0x5A, // pop edx (edx=0)
        0xB8, 0x05, 0x00, 0x00, 0x00, // mov eax,5
        0x50, // push eax
        0x59, // pop ecx (ecx=5)
        0xB8, 0x11, 0x00, 0x00, 0x00, // mov eax,17
        0xF7, 0xF1, // div eax,ecx (eax=3, edx=2)
        0x50, // push eax
        0x5B, // pop ebx (ebx=3)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1 (exit)
        0xCD, 0x80, // int 0x80 -> exit(3)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(3));
}

// Covers: REQ-X86-0205 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn run_imul_rm64() {
    // run 経由で 48 F7 EF (IMUL RDI) を回す。ls -l 0x4a479e 対応。
    // RAX=7、RDI=6 -> RAX=42、RDX=0、eip は 0x1003 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 7);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(7), 6);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x48, 0xF7, 0xEF])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    env.step(|b| {
        let lo = polyisa_guest_x86::sem::read64(b, Gpr(0));
        assert_eq!(lo, 42);
        let hi = polyisa_guest_x86::sem::read64(b, Gpr(2));
        assert_eq!(hi, 0);
        Ok(())
    })
    .unwrap();
}

// Covers: REQ-X86-0207 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0214 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn run_imul_r64_imm_sib() {
    // 48 69 0C 24 40 42 0F 00 = imulq $0xf4240, (%rsp), %rcx。2*1000000=2000000。
    // dd 0x4067c3。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &2u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x48, 0x69, 0x0C, 0x24, 0x40, 0x42, 0x0F, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let lo = env.backend.get(Gpr(1).state()) as u64;
    let hi = env.backend.get(polyisa_guest_x86::sem::hi_ref(Gpr(1))) as u64;
    assert_eq!((hi << 32) | lo, 0x1E_8480);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 0);
}

// Covers: REQ-X86-0208 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
#[test]
fn run_div_dl() {
    // F6 F2 = div dl。AX=0x107、DL=5 なら商 0x34、剰余 3。上位とフラグと DL は残る。lzcat 0x48b6ef。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(0), 0x1111_2222_3333_0107);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(2), 0xAAAA_BBBB_CCCC_0005);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF6, 0xF2])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    let rax: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0));
    let rdx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(2));
    assert_eq!(rax, 0x1111_2222_3333_0334);
    assert_eq!(rdx, 0xAAAA_BBBB_CCCC_0005);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
}

// Covers: REQ-X86-0207 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
#[test]
fn run_imul_eax_rip_imm32() {
    // 69 05 F6 0F 00 00 05 00 00 00 = imul eax, [rip+0xff6], 5。3*5=15。上位は消える。nslookup 0x42bb05。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(0), 0x1111_0000_0000_0007);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &3u32.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2004), &[0xAB]).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x69, 0x05, 0xF6, 0x0F, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00],
        )
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x100A });
    let eax: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0));
    assert_eq!(eax, 15);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0);
    let mut nb = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x2004),
            &mut nb,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(nb[0], 0xAB);
}

#[test]
fn run_imul_eax_rdx_scale_disp32() {
    // 0F AF 04 95 00 20 00 00 = imul eax, [rdx*4+0x2000]。3*5=15。上位は消える。フラグは残る。awk 0x4d6114。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(0), 0x9ABC_0000_0000_0003);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(2), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2004), &5u32.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2008), &[0xAB]).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x0F, 0xAF, 0x04, 0x95, 0x00, 0x20, 0x00, 0x00],
        )
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let eax: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0));
    assert_eq!(eax, 15);
    let rdx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(2));
    assert_eq!(rdx, 1);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0);
    let mut nb = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x2008),
            &mut nb,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(nb[0], 0xAB);
}

#[test]
fn run_imul_r64_imm8_rsp_nodisp() {
    // 48 6B 2C 24 48 = imul $0x48, (%rsp), %rbp。2*72=144。フラグは残る。mpstat 0x449c01。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &2u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x48, 0x6B, 0x2C, 0x24, 0x48])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(5)),
        144
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0);
}

#[test]
fn run_imul_r64_imm8_rsp() {
    // 48 6B 44 24 28 58 = imul $0x58, 0x28(%rsp), %rax。2*88=176。フラグは残る。iostat 0x44897d。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2028), &2u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x48, 0x6B, 0x44, 0x24, 0x28, 0x58])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0)),
        176
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0);
}

#[test]
fn run_imul_r32_imm_mem8() {
    // 69 43 04 E8 03 00 00 = imul $0x3e8, 0x4(%rbx), %eax。2*1000=2000。旗は残す。ifplugd 0x4264b0。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(3), 0x2000);
    env.backend.set(Gpr(0).state(), 0);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2004), &2u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x69, 0x43, 0x04, 0xE8, 0x03, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    assert_eq!(env.backend.get(Gpr(0).state()), 2000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 0);
}

// Covers: REQ-X86-0207 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn run_imul_r64_imm_sibd() {
    // 48 69 44 24 08 01 00 01 00 = imulq $0x10001, 0x8(%rsp), %rax。3*0x10001=0x30003。
    // mktemp 0x4d85cf。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &3u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x48, 0x69, 0x44, 0x24, 0x08, 0x01, 0x00, 0x01, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1009 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0)),
        0x30003
    );
}

#[test]
fn run_imul_r64_imm8_rip() {
    // run 経由で REX.W 6B /r ib + disp32 (IMUL RDX,[RIP+disp],0x38) を回す。
    // [0x1500]=2 * 0x38 = 112=0x70 になり、exit(0x70)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[2u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0x6B, 0x15, 0xF8, 0x04, 0x00, 0x00,
        0x38, // imul rdx,[rip+0x4f8],0x38 ([0x1500]=2 -> 112)
        0x48, 0x89, 0xD7, // mov rdi,rdx
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(0x70)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x70));
}

// Covers: REQ-X86-0210 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn run_cdqe_sign_extend() {
    // run 経由で REX.W 98 (CDQE) を回す。
    // EAX=0x80000000 -> RAX=0xFFFFFFFF80000000 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB8, 0x00, 0x00, 0x00, 0x80, // mov eax,0x80000000
        0x48, 0x98, // cdqe (rax=0xffffffff80000000)
        0x48, 0x89, 0xC7, // mov rdi,rax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(0x80000000)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x8000_0000));
    let v = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(7));
    assert_eq!(v, 0xFFFF_FFFF_8000_0000);
}

// Covers: REQ-X86-0211 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn run_cdq_sign_extend() {
    // run 経由で 99 (CDQ) を回す。od 0x5acde6 対応。
    // EAX=0xFFFFFFFF -> EDX=0xFFFFFFFF になり、exit(0)。EDX は exit 系列で潰れない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 0xFFFF_FFFF);
    env.backend.set(polyisa_guest_x86::sem::hi_ref(Gpr(0)), 0);
    let prog: &[u8] = &[
        0x99, // cdq (edx=0xffffffff)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(2).state()), 0xFFFF_FFFF);
}

// Covers: REQ-X86-0211 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn run_cqo_sign_extend() {
    // run 経由で REX.W 99 (CQO) を回す。
    // RAX=0x8000000000000000 -> RDX=0xFFFFFFFFFFFFFFFF になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x8000_0000_0000_0000);
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0x48, 0x99, // cqo (rdx=0xffffffffffffffff)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(2));
    assert_eq!(v, 0xFFFF_FFFF_FFFF_FFFF);
}

// Covers: REQ-X86-0208 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn run_div_rm32_mem8_quotient_remainder() {
    // DIV EAX,[RDI+4] (F7 77 04) を32ビットで回す。
    // EDX:EAX=17、[0x104]=5 -> EAX=3、EDX=2、eip は 0x1003 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x0), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF7, 0x77, 0x04])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x104), &5u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(7).state(), 0x100);
    env.backend.set(Gpr(2).state(), 0);
    env.backend.set(Gpr(0).state(), 17);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
    assert_eq!(env.backend.get(Gpr(2).state()), 2);
}

#[test]
fn run_div_rm32_sib_quotient_remainder() {
    // F7 34 24 = divl (%rsp)。EDX:EAX=17、[rsp]=5 で EAX=3、EDX=2。xxd 0x473876。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &5u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x2000u32);
    env.backend.set(Gpr(2).state(), 0);
    env.backend.set(Gpr(0).state(), 17);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF7, 0x34, 0x24])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
    assert_eq!(env.backend.get(Gpr(2).state()), 2);
}

#[test]
fn run_div_rm32_sibd_quotient_remainder() {
    // DIV EAX,[RSP+0x0C] (F7 74 24 0C) をdispatch経由で回す。
    // EDX:EAX=17、[0x10C]=5 -> EAX=3、EDX=2、eip は 0x1004 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x0), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF7, 0x74, 0x24, 0x0C])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x10C), &5u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x100);
    env.backend.set(Gpr(2).state(), 0);
    env.backend.set(Gpr(0).state(), 17);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
    assert_eq!(env.backend.get(Gpr(2).state()), 2);
}

// Covers: REQ-X86-0206 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
#[test]
fn run_imul_r_sibd() {
    // run 経由で 41 0F AF 6C 24 14 (IMUL EBP,[R12+0x14]) を回す。hexdump 0x5c8ca2 対応。
    // R12=0x2000、[0x2014]=6、EBP=7 -> EBP=42、exit(42)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(12), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend.set(Gpr(5).state(), 7);
    env.backend
        .mem
        .write(VirtAddr(0x2014), &0x06u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x41, 0x0F, 0xAF, 0x6C, 0x24, 0x14, // imul ebp,[r12+0x14] (ebp=42)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x63, 0xFD, // movsxd rdi,ebp (rdi=42)
        0x0F, 0x05, // syscall -> exit(42)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(42));
}

// Covers: REQ-X86-0206 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0207 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
#[test]
fn run_imul_three_and_two() {
    // 69: imul eax,ebx,7 → 35。6B: imul eax,ebx,3 → 15。0F AF: eax*=ebx → 75。
    let prog: &[u8] = &[
        0xBB, 0x05, 0x00, 0x00, 0x00, // mov ebx,5
        0x69, 0xC3, 0x07, 0x00, 0x00, 0x00, // imul eax,ebx,7
        0x6B, 0xC3, 0x03, // imul eax,ebx,3
        0x0F, 0xAF, 0xC3, // imul eax,ebx
        0x89, 0xC3, // mov ebx,eax
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 → exit(75)
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(75));
}

// Covers: REQ-X86-0204 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0212 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:8
#[test]
fn run_mul_cl_r8() {
    // F6 E1 = mul cl。AL=20*CL=30 -> AX=600。上位非零で CF=OF=1。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0xABCD_0014);
        polyisa_guest_x86::sem::write64(b, Gpr(1), 30);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF6, 0xE1])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 600);
    assert_eq!(env.backend.get(Gpr(0).state()) >> 16, 0xABCD);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x801,
        0x801
    );
}

// Covers: REQ-X86-0205 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0213 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:8
#[test]
fn run_imul_cl_r8() {
    // F6 E9 = imul cl。AL=-2 * CL=3 -> AX=-6=0xFFFA。上位は符号拡張で CF=OF=0。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0xFE);
        polyisa_guest_x86::sem::write64(b, Gpr(1), 3);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF6, 0xE9])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 0xFFFA);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x801,
        0
    );
}

// Covers: REQ-X86-0204 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0212 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn run_mul_ecx_map() {
    // F7 E1 = mul ecx。0x10000*0x10000 -> EDX=1,EAX=0、CF=OF=1。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x1_0000);
        polyisa_guest_x86::sem::write64(b, Gpr(1), 0x1_0000);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF7, 0xE1])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(0).state()), 0);
    assert_eq!(env.backend.get(Gpr(2).state()), 1);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x801,
        0x801
    );
}

// Covers: REQ-X86-0204 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0212 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn run_mul_rcx_map() {
    // 48 F7 E1 = mul rcx。2^32*2^32 -> RDX=1,RAX=0、CF=OF=1。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x1_0000_0000);
        polyisa_guest_x86::sem::write64(b, Gpr(1), 0x1_0000_0000);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x48, 0xF7, 0xE1])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(env.backend.get(Gpr(0).state()), 0);
    assert_eq!(env.backend.get(Gpr(2).state()), 1);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x801,
        0x801
    );
}

// Covers: REQ-X86-0205 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0213 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn run_imul_rcx_neg() {
    // 48 F7 E9 = imul rcx。RAX=-2*3=-6。上位=全1 は符号拡張一致で CF=OF=0。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0xFFFF_FFFF_FFFF_FFFE);
        polyisa_guest_x86::sem::write64(b, Gpr(1), 3);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x48, 0xF7, 0xE9])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    env.step(|b| {
        assert_eq!(
            polyisa_guest_x86::sem::read64(b, Gpr(0)),
            0xFFFF_FFFF_FFFF_FFFA
        );
        assert_eq!(
            polyisa_guest_x86::sem::read64(b, Gpr(2)),
            0xFFFF_FFFF_FFFF_FFFF
        );
        Ok(())
    })
    .unwrap();
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x801,
        0
    );
}

// Covers: REQ-X86-0208 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
#[test]
fn run_div_cl_map() {
    // F6 F1 = div cl。AX=17/5 -> AL=3, AH=2。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 17);
        polyisa_guest_x86::sem::write64(b, Gpr(1), 5);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF6, 0xF1])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 0x0203);
}

// Covers: REQ-X86-0218 in=point out=full obs=indirect oracle=spec ctx=modes:64;widths:8
#[test]
fn run_div_cl_zero() {
    // F6 F1 で CL=0 は #DE。現段階では例外退出＝Unimplemented。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 17);
        polyisa_guest_x86::sem::write64(b, Gpr(1), 0);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF6, 0xF1])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(
        out,
        Outcome::Unimplemented {
            pc: 0x1000,
            word: 0xF1F6
        }
    );
}

// Covers: REQ-X86-0209 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn run_idiv_ecx_neg() {
    // F7 F9 = idiv ecx。EDX:EAX=-17 / 5 -> EAX=-3, EDX=-2。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0xFFFF_FFEF);
        polyisa_guest_x86::sem::write64(b, Gpr(1), 5);
        polyisa_guest_x86::sem::write64(b, Gpr(2), 0xFFFF_FFFF);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF7, 0xF9])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(0).state()), 0xFFFF_FFFD);
    assert_eq!(env.backend.get(Gpr(2).state()), 0xFFFF_FFFE);
}

// Covers: REQ-X86-0219 in=point out=full obs=indirect oracle=spec ctx=modes:64;widths:32
#[test]
fn run_idiv_ecx_overflow() {
    // F7 F9 で INT_MIN / -1 は商あふれ #DE。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x8000_0000);
        polyisa_guest_x86::sem::write64(b, Gpr(1), 0xFFFF_FFFF);
        polyisa_guest_x86::sem::write64(b, Gpr(2), 0xFFFF_FFFF);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF7, 0xF9])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(
        out,
        Outcome::Unimplemented {
            pc: 0x1000,
            word: 0xF9F7
        }
    );
}

// Covers: REQ-X86-0218 in=point out=full obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0220 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn run_div_zero_leaves_dividend_unwritten() {
    // F7 F1 で ECX=0 は #DE。商・剰余は書かれず EAX/EDX は実行前の値を保つ。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x1111_2222);
        polyisa_guest_x86::sem::write64(b, Gpr(1), 0);
        polyisa_guest_x86::sem::write64(b, Gpr(2), 0x3333_4444);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF7, 0xF1])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(
        out,
        Outcome::Unimplemented {
            pc: 0x1000,
            word: 0xF1F7
        }
    );
    assert_eq!(env.backend.get(Gpr(0).state()), 0x1111_2222);
    assert_eq!(env.backend.get(Gpr(2).state()), 0x3333_4444);
}

// Covers: REQ-X86-0219 in=point out=full obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0220 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn run_idiv64_overflow_leaves_dividend_unwritten() {
    // 48 F7 F9 で RDX:RAX=INT64_MIN / -1 は商あふれ #DE。RAX/RDX は実行前の値を保つ。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x8000_0000_0000_0000);
        polyisa_guest_x86::sem::write64(b, Gpr(1), 0xFFFF_FFFF_FFFF_FFFF);
        polyisa_guest_x86::sem::write64(b, Gpr(2), 0xFFFF_FFFF_FFFF_FFFF);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x48, 0xF7, 0xF9])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(
        out,
        Outcome::Unimplemented {
            pc: 0x1000,
            word: 0xF9F748
        }
    );
    env.step(|b| {
        assert_eq!(
            polyisa_guest_x86::sem::read64(b, Gpr(0)),
            0x8000_0000_0000_0000
        );
        assert_eq!(
            polyisa_guest_x86::sem::read64(b, Gpr(2)),
            0xFFFF_FFFF_FFFF_FFFF
        );
        Ok(())
    })
    .unwrap();
}

// Covers: REQ-X86-0216 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0217 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn run_cwde_cdq_preserve_flags() {
    // 98/99 はどのフラグも変えない。CF/OF/SF/ZF/AF/PF を立てた状態で実行し、
    // 両命令の後で全ビットが残ることを確かめる。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(0).state(), 0xFFFF_FFFF);
    env.backend
        .set(polyisa_guest_x86::sem::eflags_ref(), 0x8D5u32);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x98, 0x99])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
        0x8D5,
        "CF/OF/SF/ZF/AF/PF は保存される"
    );
}
