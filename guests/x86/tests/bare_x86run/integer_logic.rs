// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 整数ビット論理演算命令の実行テストである（AND・OR・XOR）。

use super::harness::{ExitOne, X64Exit, bare_x86_env};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;
#[test]
fn run_and_imm8_rip() {
    // run 経由で 83 25 + disp32 + imm8 (ANDL [RIP],imm8) を回す。
    // [0x1500]=0xFFFFFFFF に AND $0xCF で [0x1500]=0xFFFFFFCF になり、exit(0)。
    // fetch長7BとRIP加算の経路検証も兼ねる。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[0xFFu8, 0xFF, 0xFF, 0xFF])
        .unwrap();
    let prog: &[u8] = &[
        0x83, 0x25, 0xF9, 0x04, 0x00, 0x00, 0xCF, // andl $0xcf,[rip+0x4f9] ([0x1500])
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
            VirtAddr(0x1500),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0xFFFF_FFCF);
}

#[test]
fn run_and_imm32_rip() {
    // run 経由で 81 25 + disp32 + imm32 (ANDL [RIP],imm32) を回す。
    // [0x1500]=0xFFFFFFFF に AND $0xFC3FFEF3 で [0x1500]=0xFC3FFEF3 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[0xFFu8, 0xFF, 0xFF, 0xFF])
        .unwrap();
    let prog: &[u8] = &[
        0x81, 0x25, 0xF6, 0x04, 0x00, 0x00, 0xF3, 0xFE, 0x3F,
        0xFC, // andl $0xfc3ffef3,[rip+0x4f6] ([0x1500])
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
            VirtAddr(0x1500),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0xFC3F_FEF3);
}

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

#[test]
fn run_and_r8_m8_mem32() {
    // run 経由で 22 85 40 FB FF FF (AND AL,-0x4C0(%rbp)) を回す。
    // RBP=0x500、AL=0xFF、[0x40]=0x0F -> AL=0x0F、exit(0x0F)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(5).state(), 0x500);
    env.backend.set(Gpr(0).state(), 0xFF);
    env.backend.mem.write(VirtAddr(0x40), &[0x0F]).unwrap();
    let prog: &[u8] = &[
        0x22, 0x85, 0x40, 0xFB, 0xFF, 0xFF, // and al,-0x4c0(%rbp)
        0x48, 0x89, 0xC7, // mov rdi,rax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(0x0F)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x0F));
}

#[test]
fn run_and_rm8_imm_mem8() {
    // run 経由で 80 67 38 90 (ANDB $0x90,0x38(%rdi)) を回す。grep 0x442d1d 対応。
    // RDI=0x2000、[0x2038]=0xFF -> [0x2038]=0x90、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x2038), &[0xFFu8]).unwrap();
    let prog: &[u8] = &[
        0x80, 0x67, 0x38, 0x90, // andb $0x90,0x38(%rdi)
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
            VirtAddr(0x2038),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0x90u8]);
}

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

#[test]
fn run_and_rm8_imm_sibd() {
    // run 経由で 80 64 0F 3A F3 (ANDB $0xF3,0x3A(%rdi,%rcx)) を回す。grep 0x434710 対応。
    // RDI=0x2000、RCX=0x40、[0x207A]=0xFF -> [0x207A]=0xF3、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend.set(Gpr(1).state(), 0x40);
    env.backend.mem.write(VirtAddr(0x207A), &[0xFFu8]).unwrap();
    let prog: &[u8] = &[
        0x80, 0x64, 0x0F, 0x3A, 0xF3, // andb $0xF3,0x3A(%rdi,%rcx)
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
            VirtAddr(0x207A),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0xF3u8]);
}

#[test]
fn run_and_m8_r8_rex() {
    // run 経由で 40 20 C6 (AND SIL,AL) を回す。REX 付き low8。
    // ESI=0xFF、EAX=0x0F -> SIL=0x0F で exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(6).state(), 0xFF);
    env.backend.set(Gpr(0).state(), 0x0F);
    let prog: &[u8] = &[
        0x40, 0x20, 0xC6, // and sil,al (REX)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(6).state()) & 0xFF, 0x0F);
}

#[test]
fn run_and_rm_imm8_sibd() {
    // run 経由で 48 83 64 24 10 00 (ANDQ $0,0x10(%rsp)) を回す。
    // [0x2010]=0xFF -> 0 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0xFFu64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0x83, 0x64, 0x24, 0x10, 0x00, // andq $0,0x10(%rsp)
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
            VirtAddr(0x2010),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 0);
}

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

#[test]
fn run_and_rm_imm8_sibd_indexed() {
    // run 経由で 83 64 97 FC 00 (ANDL $0,-4(%rdi,%rdx,4)) を回す。
    // RDI=0x2000、RDX=0x10、[0x203C]=0xFF -> 0 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend.set(Gpr(2).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x203C), &0xFFu32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x83, 0x64, 0x97, 0xFC, 0x00, // andl $0,-4(%rdi,%rdx,4)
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
            VirtAddr(0x203C),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0);
}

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

#[test]
fn run_and_rm_imm8_sib() {
    // run 経由で 83 24 24 00 (ANDL $0,(%rsp)) を回す。
    // [0x2000]=0xFF -> 0 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0xFFu32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x83, 0x24, 0x24, 0x00, // andl $0,(%rsp)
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
    assert_eq!(u32::from_le_bytes(back), 0);
}

#[test]
fn run_and_rm_imm8_sib_indexed_rexx() {
    // run 経由で 42 83 24 88 00 (ANDL $0,(%rax,%r9,4)) を回す。REX.X で R9 を指す。
    // RAX=0x2000、R9=0x10、[0x2040]=0xFF -> 0 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(9), 0x10);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2040), &0xFFu32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x42, 0x83, 0x24, 0x88, 0x00, // andl $0,(%rax,%r9,4)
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
    assert_eq!(u32::from_le_bytes(back), 0);
}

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

#[test]
fn run_and_rm8_imm_sibd32_rsp() {
    // 41 80 A4 24 B1 00 00 00 F7 は andb $0xf7,0xb1(%r12)。nologin 0x454247。
    // R12=0x2000、[0x20b1]=0xff -> 0xf7、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x20b1), &[0xFFu8]).unwrap();
    env.backend.set(Gpr(12).state(), 0x2000);
    let prog: &[u8] = &[
        0x41, 0x80, 0xA4, 0x24, 0xB1, 0x00, 0x00, 0x00, 0xF7, // andb $0xf7,0xb1(%r12)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x20b1),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 0xF7);
}

#[test]
fn run_and_m8_r8_mem8() {
    // 20 47 FF は and %al, -0x1(%rdi)。nologin 0x45a07d。
    // RDI=0x2001、[0x2000]=0xFF、AL=0x0F -> [0x2000]=0x0F、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x2000), &[0xFFu8]).unwrap();
    env.backend.set(Gpr(7).state(), 0x2001);
    env.backend.set(Gpr(0).state(), 0x0F);
    let prog: &[u8] = &[
        0x20, 0x47, 0xFF, // and %al, -0x1(%rdi)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall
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
    assert_eq!(back[0], 0x0F);
}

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

#[test]
fn run_and_m64_r64_memnd() {
    // 48 21 07 = andq %rax, (%rdi)。0xff & 0x0f = 0x0f。%rax は変わらない。chat 0x4d3473。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(7), 0x2000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(0), 0x0F);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0xFFu64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x48, 0x21, 0x07])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0)),
        0x0F
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8C5,
        0x04
    );
    let mut back = [0u8; 8];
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
    assert_eq!(u64::from_le_bytes(back), 0x0F);
}

#[test]
fn run_and_m32_r32_sib() {
    // 41 21 0C 94 = andl %ecx, (%r12,%rdx,4)。bzip2 0x47f93d。
    // 0xff & 0x0f = 0x0f。%ecx は変わらない。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(12), 0x2000);
    env.backend.set(Gpr(2).state(), 1);
    env.backend.set(Gpr(1).state(), 0x1111_000F);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    env.backend
        .mem
        .write(VirtAddr(0x2004), &[0xFF, 0x00, 0x00, 0x00])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x41, 0x21, 0x0C, 0x94])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(env.backend.get(Gpr(1).state()), 0x1111_000F);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8C5,
        0x04
    );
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
    assert_eq!(back, [0x0F, 0x00, 0x00, 0x00]);
}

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

#[test]
fn run_and_ax_r12_scale_disp32() {
    // 66 43 23 84 24 10 00 00 00 = and ax, [r12+r12+0x10]。0xff&0x0f は 0x0f。上位は残る。gunzip 0x48a957。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(12), 0x1000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(0), 0x1111_2222_FFFF_00FF);
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0x000Fu16.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2012), &[0xAB]).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x66, 0x43, 0x23, 0x84, 0x24, 0x10, 0x00, 0x00, 0x00],
        )
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1009 });
    let rax: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0));
    assert_eq!(rax, 0x1111_2222_FFFF_000F);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x04);
    let mut nb = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x2012),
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

#[test]
fn run_and_rm32_imm_rbx() {
    // 81 23 FF FA FF FF = andl $0xfffffaff, (%rbx)。0x500 は 0。rbx は残る。vi 0x40511c。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(3), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &[0x00, 0x05, 0x00, 0x00, 0xAB])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x81, 0x23, 0xFF, 0xFA, 0xFF, 0xFF])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    let mut got = [0u8; 5];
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
    assert_eq!(got, [0x00, 0x00, 0x00, 0x00, 0xAB]);
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(3)),
        0x2000
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x44);
}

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

#[test]
fn run_and_rm32_imm_rsp() {
    // 81 64 24 14 00 FE FF FF = andl $0xfffffe00, 0x14(%rsp)。全ビットは下位9を落とす。script 0x47b0b7。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2014), &[0xFF, 0xFF, 0xFF, 0xFF, 0xAB])
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x81, 0x64, 0x24, 0x14, 0x00, 0xFE, 0xFF, 0xFF],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let mut got = [0u8; 5];
    env.backend
        .mem
        .read(
            VirtAddr(0x2014),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got, [0x00, 0xFE, 0xFF, 0xFF, 0xAB]);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x84);
}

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

#[test]
fn run_and_rm16_imm_memnd() {
    // 66 81 23 00 FB は andw $0xfb00,(%rbx)。mim 0x458c3a。
    // RBX=0x2000、[0x2000]=0xffff -> 0xfb00、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0xffffu16.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    let prog: &[u8] = &[
        0x66, 0x81, 0x23, 0x00, 0xFB, // andw $0xfb00,(%rbx)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 2];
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
    assert_eq!(u16::from_le_bytes(back), 0xfb00);
}

#[test]
fn run_and_rm16_imm() {
    // run 経由で 66 81 E2 FF 08 (ANDW $0x08ff,%dx) を回す。seq の停止点 0x40b7f1 に対応。
    // EDX=0x1234FFFF -> EDX=0x123408FF になり、exit(0)。mov は EDX を変えない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(2).state(), 0x1234_FFFF);
    let prog: &[u8] = &[
        0x66, 0x81, 0xE2, 0xFF, 0x08, // andw $0x08ff,%dx
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(2).state()), 0x1234_08FF);
}

#[test]
fn run_and_ax_imm16() {
    // run 経由で 66 25 00 0C (ANDW $0x0c00,%ax) を回す。seq の停止点 0x476e57 に対応。
    // EAX=0x1234037F -> EAX=0x12340000。exit 系列で EAX が潰れるため [0x2000] に退避して検証。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 0x1234_037F);
    let prog: &[u8] = &[
        0x66, 0x25, 0x00, 0x0C, // andw $0x0c00,%ax
        0x89, 0x05, 0xF6, 0x0F, 0x00, 0x00, // mov %eax,0xFF6(%rip) -> [0x2000]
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
    assert_eq!(u32::from_le_bytes(back), 0x1234_0000);
}

#[test]
fn run_and_r13b_mem32_rexr() {
    // run 経由で 44 22 AD 44 FB FF FF (AND R13B,[RBP-0x4BC]) を回す。wc の停止点 0x40bf62 に対応。
    // REX.R で dst を拡張。RBP=0x2000、[0x1B44]=0xF0、R13B=0x0F -> R13B=0x00、ZF=1.
    // REX 追随者ゲートの回帰 (旧実装はゲートで弾いていた)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(5).state(), 0x2000);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(13), 0x0F);
        Ok(())
    })
    .unwrap();
    env.backend.mem.write(VirtAddr(0x1B44), &[0xF0u8]).unwrap();
    let prog: &[u8] = &[
        0x44, 0x22, 0xAD, 0x44, 0xFB, 0xFF, 0xFF, // and r13b,[rbp-0x4BC]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(13).state()) & 0xFF, 0x00);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0x40
    );
}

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

#[test]
fn run_andw_sibd_zeroes() {
    // ANDW $0x0,0x26(%RSP) (66 83 64 24 26 00) を64ビットで回す。
    // RSP=0x2000、[0x2026]=0xFFFF -> [0x2026]=0x0000、eip は 0x1006 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x66, 0x83, 0x64, 0x24, 0x26, 0x00])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2026), &0xFFFFu16.to_le_bytes())
        .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2000);
        Ok(())
    })
    .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2026),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(back), 0x0000);
}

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

#[test]
fn run_and_r_sibd_edi() {
    // 23 7C 24 3C = andl 0x3c(%rsp), %edi。seq 0x4d0d34。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(7).state(), 0xFFFF_1234);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x203C), &0x0000_00FFu32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x23, 0x7C, 0x24, 0x3C])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(env.backend.get(Gpr(7).state()), 0x34);
    let flags = env.backend.get(polyisa_guest_x86::sem::eflags_ref());
    assert_eq!(flags & 1, 0);
    assert_eq!(flags & 0x40, 0);
}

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
