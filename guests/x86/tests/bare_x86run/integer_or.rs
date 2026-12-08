// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 整数論理和命令の実行テストである（OR）。

use crate::harness::{ExitOne, X64Exit, bare_x86_env};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0101 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_m32_r32_sibd32() {
    // run 経由で 09 94 B0 08 08 00 00 (OR [rax+rsi*4+0x808],edx) を回す。
    // RAX=0x2000、RSI=0、EDX=0x0F、[0x2808]=0xF0 -> 0xFF、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0);
    env.backend.set(Gpr(2).state(), 0x0F);
    env.backend
        .mem
        .write(VirtAddr(0x2808), &0xF0u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x09, 0x94, 0xB0, 0x08, 0x08, 0x00, 0x00, // or [rax+rsi*4+0x808],edx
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
            VirtAddr(0x2808),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0xFF);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0125 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_rm32_imm_memnd() {
    // run 経由で 81 0F 0C 24 00 00 (OR $0x240C,(%rdi)) を回す。
    // RDI=0x2000、[0x2000]=0x1000 -> 0x340C、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x1000u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x81, 0x0F, 0x0C, 0x24, 0x00, 0x00, // or $0x240c,(%rdi)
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
            VirtAddr(0x2000),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0x340C);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0112 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_al_imm() {
    // run 経由で 0C 80 (OR AL,0x80) を回す。
    // EAX=1 -> AL=0x81、exit(0x81)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 1);
    let prog: &[u8] = &[
        0x0C, 0x80, // or al,0x80
        0x48, 0x89, 0xC7, // mov rdi,rax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(0x81)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x81));
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0100 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_m8_r8_reg_direct() {
    // run 経由で 08 D0 (OR AL,DL) を回す。
    // EAX=0x01、EDX=0x02 -> AL=0x03、exit(3)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0x01);
    env.backend.set(Gpr(2).state(), 0x02);
    let prog: &[u8] = &[
        0x08, 0xD0, // or al,dl
        0x48, 0x89, 0xC7, // mov rdi,rax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(3)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(3));
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0122 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_rm8_imm_mem8() {
    // run 経由で 80 4B 44 02 (ORB $0x02,0x44(%rbx)) を回す。sed 0x5bde04 対応。
    // RBX=0x2000、[0x2044]=0x01 -> [0x2044]=0x03、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x2044), &[0x01u8]).unwrap();
    let prog: &[u8] = &[
        0x80, 0x4B, 0x44, 0x02, // orb $0x02,0x44(%rbx)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x2044),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0x03u8]);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0103 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_r_sib_no_index() {
    // run 経由で 0B 04 24 (ORL (%rsp),%eax) を回す。sed 0x5be0c9 対応。
    // RSP=0x2000、[0x2000]=0x0F、EAX=0xF0 -> EAX=0xFF。exit 系列で EAX が潰れるため [0x2100] に退避して検証。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0xF0);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x0Fu32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x0B, 0x04, 0x24, // orl (%rsp),%eax
        0x89, 0x05, 0xF7, 0x10, 0x00, 0x00, // mov [rip+0x10F7],eax -> [0x2100]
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
            VirtAddr(0x2100),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0xFF);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0128 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_rm_imm8_sibd_indexed() {
    // run 経由で 4A 83 4C 23 08 01 (ORQ $1,0x08(%rbx,%r12)) を回す。ls -l 対応。
    // RBX=0x2000、R12=0x10、[0x2018]=0 -> 1 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(12).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x2018), &0u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x4A, 0x83, 0x4C, 0x23, 0x08, 0x01, // orq $1,0x08(%rbx,%r12)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x2018),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 1);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0101 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_m32_r32_sib() {
    // run 経由で 41 09 3C B4 (ORL %edi,(%r12,%rsi,4)) を回す。head の停止点に対応。
    // R12=0x2000、RSI=0x10、[0x2040]=0x0F、EDI=0xF0 -> [0x2040]=0xFF になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(12), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(Gpr(7).state(), 0xF0);
    env.backend
        .mem
        .write(VirtAddr(0x2040), &0x0Fu32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x41, 0x09, 0x3C, 0xB4, // orl %edi,(%r12,%rsi,4)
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
            VirtAddr(0x2040),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0xFF);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0094 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0122 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_rm8_imm_sibd() {
    // run 経由で 80 4C 04 F8 00 (ORB $0,-8(%rsp)) を回す。seq の停止点 0x45b828 に対応。
    // RSP=0x2000、[0x1FF8]=0xF0 -> 0xF0 のまま、ZF=0 になり、exit(0)。mov は旗を変えない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x1FF8), &[0xF0u8]).unwrap();
    let prog: &[u8] = &[
        0x80, 0x4C, 0x04, 0xF8, 0x00, // orb $0,-8(%rsp)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x1FF8),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 0xF0);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0
    );
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0094 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0102 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_r8_m8_sibd() {
    // run 経由で 0A 44 24 0A (OR AL,[RSP+0x0A]) を回す。head の停止点 0x5a96cc に対応。
    // AL=0xF0、[0x200A]=0x0F -> AL=0xFF になり、exit(0)。mov は AL を変えない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0xF0);
    env.backend.mem.write(VirtAddr(0x200A), &[0x0Fu8]).unwrap();
    let prog: &[u8] = &[
        0x0A, 0x44, 0x24, 0x0A, // or al,[rsp+0x0A]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    // AL は exit 系列で潰れるため flags で確認: 0xFF -> ZF=0.
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0
    );
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0094 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0102 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_r8_m8_rip() {
    // run 経由で 0A 05 + disp32 (OR AL,[RIP]) を回す。find 0x5c44a7 対応。
    // next_rip=0x1006、disp=0xFFA -> [0x2000]=0x0F、AL=0xF0 -> AL=0xFF、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 0xF0);
    env.backend.mem.write(VirtAddr(0x2000), &[0x0Fu8]).unwrap();
    let prog: &[u8] = &[
        0x0A, 0x05, 0xFA, 0x0F, 0x00, 0x00, // or al,[rip+0xFFA]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    // AL は exit 系列で潰れるため flags で確認: 0xFF -> ZF=0.
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0
    );
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0102 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_r8_r8() {
    // run 経由で 0A C3 (OR AL,BL) を回す。
    // AL=0xF0、BL=0x0F -> AL=0xFF になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 0xF0);
    env.backend.set(Gpr(3).state(), 0x0F);
    let prog: &[u8] = &[
        0x0A, 0xC3, // or al,bl
        0x88, 0x05, 0xF8, 0x0F, 0x00, 0x00, // mov [rip+0xFF8],al -> [0x2000]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 0xFF);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0094 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0100 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_byte_rip_al() {
    // 08 05 0A 10 00 00 = or byte [rip+0x100a], al。0xF0|0x0F は 0xFF。hdparm 0x417721。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x1111_2222_3333_000F);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2010), &[0xF0, 0xAB])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x08, 0x05, 0x0A, 0x10, 0x00, 0x00])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    let mut nb = [0u8; 2];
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
    assert_eq!(nb, [0xFF, 0xAB]);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
        0x84
    );
    let rax: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0));
    assert_eq!(rax, 0x1111_2222_3333_000F);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0094 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0101 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_m64_r64_sibabs() {
    // F0 48 09 04 CD 00 20 00 00 = lock orq %rax, 0x2000(,%rcx,8)。dd 0x4cde65。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let code = [0xF0u8, 0x48, 0x09, 0x04, 0xCD, 0x00, 0x20, 0x00, 0x00];
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    for (rax, mem, flags, out) in [(0x0Fu64, 0xF0u64, 0x04u32, 0xFFu64), (0, 0, 0x44, 0)] {
        let mut env = bare_x86_env();
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(0).state(), rax as u32);
        env.backend.set(Gpr(1).state(), 1);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
        env.backend
            .mem
            .write(VirtAddr(0x2008), &mem.to_le_bytes())
            .unwrap();
        env.backend.mem.write(VirtAddr(0x1000), &code).unwrap();
        let mut sys = X64Exit;
        let got = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(got, Outcome::StepLimit { pc: 0x1009 });
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8C5,
            flags
        );
        let mut back = [0u8; 8];
        env.backend
            .mem
            .read(
                VirtAddr(0x2008),
                &mut back,
                polyisa_mem::Access {
                    endian: polyisa_mem::Endian::Le,
                    align: polyisa_mem::Align::Unaligned,
                    kind: polyisa_mem::AccessKind::DataRead,
                },
            )
            .unwrap();
        assert_eq!(u64::from_le_bytes(back), out);
    }
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0094 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0103 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_r64_sibd32() {
    // 48 0B 94 07 98 00 00 00 = orq 0x98(%rdi,%rax), %rdx。bzip2 0x480ec8。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let code = [0x48u8, 0x0B, 0x94, 0x07, 0x98, 0x00, 0x00, 0x00];
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    for (rdx, mem, flags, out) in [(0x0Fu32, 0xF0u64, 0x04u32, 0xFFu64), (0, 0, 0x44, 0)] {
        let mut env = bare_x86_env();
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(7).state(), 0x2000);
        env.backend.set(Gpr(0).state(), 1);
        env.backend.set(Gpr(2).state(), rdx);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
        env.backend
            .mem
            .write(VirtAddr(0x2099), &mem.to_le_bytes())
            .unwrap();
        env.backend.mem.write(VirtAddr(0x1000), &code).unwrap();
        let mut sys = X64Exit;
        let got = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(got, Outcome::StepLimit { pc: 0x1008 });
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8C5,
            flags
        );
        let lo = env.backend.get(Gpr(2).state()) as u64;
        let hi = env.backend.get(polyisa_guest_x86::sem::hi_ref(Gpr(2))) as u64;
        assert_eq!((hi << 32) | lo, out);
    }
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0094 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0102 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_al_rsp_disp32() {
    // 0A 84 24 10 00 00 00 = or al, [rsp+0x10]。0xF0|0x0F は 0xFF。上位は残る。
    // tar -tf 0x48e5f4。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x1111_2222_3333_00F0);
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend.mem.write(VirtAddr(0x2010), &[0x0F]).unwrap();
    env.backend.mem.write(VirtAddr(0x2011), &[0xAB]).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x0A, 0x84, 0x24, 0x10, 0x00, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    let rax: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0));
    assert_eq!(rax, 0x1111_2222_3333_00FF);
    let rsp: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4));
    assert_eq!(rsp, 0x2000);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
        0x84
    );
    let mut nb = [0u8; 2];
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
    assert_eq!(nb, [0x0F, 0xAB]);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0094 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0102 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_sil_rcx_disp8() {
    // 40 0A 71 FF = or sil, BYTE PTR [rcx-1]。0xf0|0x0f は 0xff。上位は残る。uudecode 0x49da3e。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(6), 0x1111_2222_3333_00F0);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(1), 0x2011);
    env.backend.mem.write(VirtAddr(0x2010), &[0x0F]).unwrap();
    env.backend.mem.write(VirtAddr(0x2011), &[0xAB]).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x40, 0x0A, 0x71, 0xFF])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let rsi: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(6));
    let rcx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1));
    assert_eq!(rsi, 0x1111_2222_3333_00FF);
    assert_eq!(rcx, 0x2011);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x84);
    let mut nb = [0u8; 2];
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
    assert_eq!(nb, [0x0F, 0xAB]);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0094 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0103 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_r11d_rdx_scale_disp32() {
    // 44 0B 1C 95 00 20 00 00 = or r11d, [rdx*4+0x2000]。1|2=3。上位は消える。cryptpw 0x4bb2e0。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(11), 0x1111_0000_0000_0001);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(2), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2004), &2u32.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2008), &[0xAB]).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x44, 0x0B, 0x1C, 0x95, 0x00, 0x20, 0x00, 0x00],
        )
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let r11: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(11));
    assert_eq!(r11, 3);
    let rdx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(2));
    assert_eq!(rdx, 1);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x04);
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

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0094 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0100 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_m8_al_rbx() {
    // 08 43 18 = orb %al, 0x18(%rbx)。0x03 と 0x01 は 0x03。AL は残る。powertop 0x44c15c。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(3), 0x2000);
    env.backend.set(Gpr(0).state(), 0xAB01);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2018), &[0x03, 0xAB])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x08, 0x43, 0x18])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    let mut got = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2018),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got, [0x03, 0xAB]);
    assert_eq!(env.backend.get(Gpr(0).state()), 0xAB01);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x04);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0094 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0125 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_rm32_imm_rsp() {
    // 81 4C 24 1C 80 08 00 00 = orl $0x880, 0x1c(%rsp)。0x0f は 0x88f。キャリーは消える。resize 0x490ea6。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x201c), &[0x0F, 0x00, 0x00, 0x00, 0xAB])
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x81, 0x4C, 0x24, 0x1C, 0x80, 0x08, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let mut got = [0u8; 5];
    env.backend
        .mem
        .read(
            VirtAddr(0x201c),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got, [0x8F, 0x08, 0x00, 0x00, 0xAB]);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0122 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_orb_mem32_disp32() {
    // run 経由で 80 /1 mod=10 [base+disp32],imm8 (ORB) を回す。
    // RBX=0x1000、[0x1356]=0x01 に ORB $0x80 で [0x1356]=0x81 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x1356), &[0x01u8]).unwrap();
    let prog: &[u8] = &[
        0xB8, 0x00, 0x10, 0x00, 0x00, // mov eax,0x1000
        0x50, // push eax
        0x5B, // pop ebx (ebx=0x1000)
        0x80, 0x8B, 0x56, 0x03, 0x00, 0x00, 0x80, // orb $0x80,0x356(%rbx)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1 (exit)
        0xBB, 0x00, 0x00, 0x00, 0x00, // mov ebx,0
        0xCD, 0x80, // int 0x80 -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x1356),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0x81u8]);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0122 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_rm8_imm_reg_direct() {
    // run 経由で 80 CD 08 (OR CH,8) を回す。
    // ECX=0x100 (CH=1) -> CH=9 -> ECX=0x900 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB9, 0x00, 0x01, 0x00, 0x00, // mov ecx,0x100
        0x80, 0xCD, 0x08, // or ch,8
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(1).state()), 0x900);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0125 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_rm32_imm_mem8_ors() {
    // ORL $0x400,[R13+0x00] (41 81 4D 00 00 04 00 00) を64ビットで回す。
    // R13=0x2000、[0x2000]=0 -> [0x2000]=0x400、eip は 0x1008 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x41, 0x81, 0x4D, 0x00, 0x00, 0x04, 0x00, 0x00],
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0u32.to_le_bytes())
        .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(13), 0x2000);
        Ok(())
    })
    .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0x400);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0101 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_m64_r64_sibd() {
    // 4C 09 4C C4 D8 = orq %r9, -0x28(%rsp,%rax,8)。0x10|7=0x17。sed 0x400d55。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2020), &0x10u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x2040u32);
    env.backend.set(Gpr(0).state(), 1u32);
    env.backend.set(Gpr(9).state(), 7u32);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x4C, 0x09, 0x4C, 0xC4, 0xD8])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    let mut got = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x2020),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Natural,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(got), 0x17);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0103 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_r32_sibd_r12() {
    // 41 0B 44 24 18 = orl 0x18(%r12), %eax。0x7|0x10=0x17。sed 0x4c9424。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2018), &0x10u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(12).state(), 0x2000u32);
    env.backend.set(Gpr(0).state(), 7u32);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x41, 0x0B, 0x44, 0x24, 0x18])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    assert_eq!(env.backend.get(Gpr(0).state()), 0x17u32);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0094 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0100 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_m8_r8_sibd() {
    // 08 44 24 2F = orb %al, 0x2f(%rsp)。0x10|0x07=0x17。sed 0x4a87dd。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x202F), &[0x10]).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000u32);
    env.backend.set(Gpr(0).state(), 0x07u32);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1u32);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x08, 0x44, 0x24, 0x2F])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let mut got = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x202F),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got[0], 0x17);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 0);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0094 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0125 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_rm32_imm_sib() {
    // 41 81 0C 24 00 04 00 00 = orl $0x400, (%r12)。0x10|0x400=0x410。awk 0x4a4354。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x10u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(12).state(), 0x2000u32);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1u32);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x41, 0x81, 0x0C, 0x24, 0x00, 0x04, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let mut got = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Natural,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(got), 0x410);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 0);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0094 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0128 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_rm32_imm8_sib() {
    // 41 83 0C 24 01 = orl $1, (%r12)。0x10|1=0x11。awk 0x4a1704。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x10u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(12).state(), 0x2000u32);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1u32);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x41, 0x83, 0x0C, 0x24, 0x01])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    let mut got = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Natural,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(got), 0x11);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 0);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0101 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_m32_r32_sib_no_index_r12() {
    // 41 09 04 24 = orl %eax, (%r12)。index=4 は基底だけ。seq 0x499151。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(12), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend.set(Gpr(0).state(), 0x2);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &1u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x41, 0x09, 0x04, 0x24])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 3);
}

// Covers: REQ-X86-0088 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0113 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_or_ax_imm16_keeps_high() {
    // 66 0D FE 3F = orw $0x3ffe, %ax。上位は残る。seq 0x4d74c9。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(0).state(), 0x1234_0001);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x66, 0x0D, 0xFE, 0x3F])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(env.backend.get(Gpr(0).state()), 0x1234_3FFF);
}
