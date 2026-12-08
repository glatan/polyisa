// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 整数排他的論理和命令の実行テストである（XOR）。

use crate::harness::{X64Exit, bare_x86_env};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

// Covers: REQ-X86-0089 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0095 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0110 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_xor_r8_m8_memnd() {
    // run 経由で 32 06 (XOR AL,[RSI]) を回す。cksum 0x5c7fc7 対応。
    // RSI=0x2000、[0x2000]=0x0F、AL=0x0F -> AL=0、ZF=1、exit(0)。AL は exit 系列で潰れるため ZF で検証。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(6).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0x0F);
    env.backend.mem.write(VirtAddr(0x2000), &[0x0Fu8]).unwrap();
    let prog: &[u8] = &[
        0x32, 0x06, // xor al,[rsi]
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

// Covers: REQ-X86-0089 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0108 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_xor_m8_r8_reg_direct() {
    // run 経由で 30 C0 (XOR AL,AL) を回す。
    // EAX=0xFF -> AL=0、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0xFF);
    let prog: &[u8] = &[
        0x30, 0xC0, // xor al,al (al=0)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
}

// Covers: REQ-X86-0089 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0095 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0109 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_xor_rsp_disp8_ecx() {
    // 31 4C 24 08 = xor DWORD PTR [rsp+0x8], ecx。1^1 は 0 で ZF。ecx と rsp は残る。gunzip 0x48a1c3。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(4), 0x2000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(1), 0x9999_8888_0000_0001);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x0000_0001u32.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x200C), &[0xAB]).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x31, 0x4C, 0x24, 0x08])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let rsp: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4));
    let rcx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1));
    assert_eq!(rsp, 0x2000);
    assert_eq!(rcx, 0x9999_8888_0000_0001);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x44);
    let mut nb = [0u8; 5];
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
    assert_eq!(nb, [0x00, 0x00, 0x00, 0x00, 0xAB]);
}

// Covers: REQ-X86-0089 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0095 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0124 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_xor_rm8_imm_rax() {
    // 80 30 01 = xorb $1, (%rax)。1^1=0 で ZF。隣接バイトと rax は残る。nmeter 0x44a570。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(0), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &[0x01, 0xAB])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x80, 0x30, 0x01])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    let rax: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0));
    assert_eq!(rax, 0x2000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x44);
    let mut nb = [0u8; 2];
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
    assert_eq!(nb, [0x00, 0xAB]);
}

// Covers: REQ-X86-0089 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0095 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0109 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_xor_m64_rcx_rdx_disp32() {
    // 48 31 8A A0 00 00 00 = xorq %rcx, 0xa0(%rdx)。0xf0 と 0xff は 0x0f。rcx は残る。sha3sum 0x4b45c4。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(2), 0x2000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(1), 0xFF);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(
            VirtAddr(0x20a0),
            &[0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x11, 0xAB],
        )
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x48, 0x31, 0x8A, 0xA0, 0x00, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    let mut got = [0u8; 9];
    env.backend
        .mem
        .read(
            VirtAddr(0x20a0),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got, [0x0F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x11, 0xAB]);
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1)),
        0xFF
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x04);
}

// Covers: REQ-X86-0089 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0095 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0109 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_xor_m64_rcx_rdx_disp8() {
    // 48 31 4A 28 = xorq %rcx, 0x28(%rdx)。0xf0 と 0xff は 0x0f。rcx は残る。sha3sum 0x4b45b8。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(2), 0x2000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(1), 0xFF);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(
            VirtAddr(0x2028),
            &[0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x11, 0xAB],
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x48, 0x31, 0x4A, 0x28])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let mut got = [0u8; 9];
    env.backend
        .mem
        .read(
            VirtAddr(0x2028),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got, [0x0F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x11, 0xAB]);
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1)),
        0xFF
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x04);
}

// Covers: REQ-X86-0089 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0095 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0109 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_xor_m64_rcx_rdx() {
    // 48 31 0A = xorq %rcx, (%rdx)。0xf0 と 0xff は 0x0f。rcx は残る。sha3sum 0x4b45b5。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(2), 0x2000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(1), 0xFF);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(
            VirtAddr(0x2000),
            &[0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x11, 0xAB],
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x48, 0x31, 0x0A])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    let mut got = [0u8; 9];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got, [0x0F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x11, 0xAB]);
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1)),
        0xFF
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x04);
}

// Covers: REQ-X86-0089 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0095 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0108 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_xor_m8_r9_rdi_rdx() {
    // 44 30 0C 17 = xorb %r9b, (%rdi,%rdx,1)。0x07 と 0x06 は 0x01。r9 の上位は残る。sha3sum 0x4b4edd。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(7), 0x2000);
    env.backend.set(Gpr(2).state(), 0x10);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(9), 0x1234_0000_0000_0006);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2010), &[0x07, 0xAB])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x44, 0x30, 0x0C, 0x17])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let mut got = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2010),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got, [0x01, 0xAB]);
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(9)),
        0x1234_0000_0000_0006
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0);
}

// Covers: REQ-X86-0089 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0095 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0124 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_xor_rm8_imm_rdi_rax() {
    // 80 34 07 06 = xorb $6, (%rdi,%rax,1)。0x07 は 0x01。隣のバイトは残る。sha3sum 0x4b4f14。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(7), 0x2000);
    env.backend.set(Gpr(0).state(), 0x10);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2010), &[0x07, 0xAB])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x80, 0x34, 0x07, 0x06])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let mut got = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2010),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got, [0x01, 0xAB]);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0);
}

// Covers: REQ-X86-0089 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0095 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0109 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_xor_r13w_self() {
    // 66 45 31 ED = xor %r13w, %r13w。下位 16 ビットが 0 になり、ゼロとパリティが立つ。pgrep 0x44b572。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(13), 0x1234_0000_0000_ABCD);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x66, 0x45, 0x31, 0xED])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(13)),
        0x1234_0000_0000_0000
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x44);
}

// Covers: REQ-X86-0089 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0095 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0124 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_xor_rm8_imm_rsp() {
    // 80 74 24 1B 01 = xorb $1, 0x1b(%rsp)。0x03 は 0x02 になり、隣のバイトは残る。iostat 0x448a1f。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    env.backend
        .mem
        .write(VirtAddr(0x201b), &[0x03, 0xAB])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x80, 0x74, 0x24, 0x1B, 0x01])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    let mut got = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x201b),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got, [0x02, 0xAB]);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0);
}

// Covers: REQ-X86-0089 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0127 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_xor_rm32_imm_sibd_rsp() {
    // 81 74 24 04 00 01 00 00 は xorl $0x100,0x4(%rsp)。mim 0x45a165。
    // RSP=0x2000、[0x2004]=0 -> 0x100、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2004), &0u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0x81, 0x74, 0x24, 0x04, 0x00, 0x01, 0x00, 0x00, // xorl $0x100,0x4(%rsp)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2004),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0x100);
}

// Covers: REQ-X86-0089 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0095 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0130 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_xor_rm_imm8_sibd_rsp() {
    // 48 83 74 24 10 07 = xorq $0x7, 0x10(%rsp)。sort 0x4d3045。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0x0123_0000_0000_00FFu64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x48, 0x83, 0x74, 0x24, 0x10, 0x07])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    let mut got = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x2010),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(got), 0x0123_0000_0000_00F8);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 0);
}
