// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 整数インクリメントおよびデクリメント命令の実行テストである（INC・DEC）。

use crate::harness::{X64Exit, bare_x86_env, run32};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

#[test]
fn run_inc_rm_sibd_indexed() {
    // run 経由で FF 44 97 FC (INCL -4(%rdi,%rdx,4)) を回す。
    // RDI=0x2000、RDX=0x10、[0x203C]=0xFE -> 0xFF になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend.set(Gpr(2).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x203C), &0xFEu32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0xFF, 0x44, 0x97, 0xFC, // incl -4(%rdi,%rdx,4)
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
    assert_eq!(u32::from_le_bytes(back), 0xFF);
}

#[test]
fn run_dec_rm_sibd_no_index() {
    // run 経由で FF 4C 24 0C (DECL 0x0C(%rsp)) を回す。head の停止点に対応。
    // RSP=0x2000、[0x200C]=1 -> 0 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x200C), &1u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0xFF, 0x4C, 0x24, 0x0C, // decl 0x0C(%rsp)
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
            VirtAddr(0x200C),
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
fn run_dec_rm_mem8_nosib() {
    // run 経由で FF 4B 2C (DECL 0x2C(%rbx)) を回す。head の停止点に対応。
    // RBX=0x2000、[0x202C]=1 -> 0 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x202C), &1u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0xFF, 0x4B, 0x2C, // decl 0x2C(%rbx)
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
            VirtAddr(0x202C),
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
fn run_inc_rm_mem8_nosib() {
    // run 経由で FF 43 2C (INCL 0x2C(%rbx)) を回す。
    // RBX=0x2000、[0x202C]=0 -> 1 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x202C), &0u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0xFF, 0x43, 0x2C, // incl 0x2C(%rbx)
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
            VirtAddr(0x202C),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 1);
}

#[test]
fn run_inc_m8_rip() {
    // run 経由で FE 05 FA 0F 00 00 (incb 0xFFA(%rip)) を回す。nologin 0x45972a 対応。
    // [0x2000]=0 -> 1 になり、exit(0)。RIP=0x1006 が next_rip.
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x2000), &[0u8]).unwrap();
    let prog: &[u8] = &[
        0xFE, 0x05, 0xFA, 0x0F, 0x00, 0x00, // incb 0xFFA(%rip) -> [0x2000]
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
    assert_eq!(back[0], 1);
}

#[test]
fn run_inc_rm_rip() {
    // run 経由で FF 05 FA 0F 00 00 (INCL 0xFFA(%rip)) を回す。sed 0x5bdcc0 対応。
    // [0x2000]=0 -> 1 になり、exit(0)。RIP=0x1006 が next_rip.
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0xFF, 0x05, 0xFA, 0x0F, 0x00, 0x00, // incl 0xFFA(%rip) -> [0x2000]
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
    assert_eq!(u32::from_le_bytes(back), 1);
}

#[test]
fn run_dec_rm_rip() {
    // run 経由で FF 0D FA 0F 00 00 (DECL 0xFFA(%rip)) を回す。du -s 0x5a7fe7 対応。
    // [0x2000]=1 -> 0 になり、exit(0)。RIP=0x1006 が next_rip.
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &1u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0xFF, 0x0D, 0xFA, 0x0F, 0x00, 0x00, // decl 0xFFA(%rip) -> [0x2000]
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
fn run_dec_byte_rcx() {
    // FE 09 = dec byte [rcx]。0x10 は 0x0F。CF は残る。dc 0x40abca。
    // Ref: SPEC-X86-INTEL-SDM (v093).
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
        .write(VirtAddr(0x2000), &[0x10, 0xAB])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xFE, 0x09])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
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
    assert_eq!(nb, [0x0F, 0xAB]);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
        0x15
    );
    let rcx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1));
    assert_eq!(rcx, 0x2000);
}

#[test]
fn run_inc_r16_sibd32() {
    // 66 FF 84 B0 84 04 00 00 = incw 0x484(%rax,%rsi,4)。gzip 0x484ac0。
    // 0x7fff は 0x8000 になり、CF は残し OF と SF が立つ。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 1);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x1);
    env.backend
        .mem
        .write(VirtAddr(0x2488), &[0xFF, 0x7F])
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x66, 0xFF, 0x84, 0xB0, 0x84, 0x04, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2488),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0x00, 0x80]);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
        0x895
    );
}

#[test]
fn run_dec_rm_mem32() {
    // FF 8B F4 2A 00 00 = decl 0x2af4(%rbx)。gzip 0x484714。CF は残す。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    for (mem, flags, outb) in [
        ([0x05, 0x00, 0x00, 0x00], 0x01u32, [0x04, 0x00, 0x00, 0x00]),
        ([0x01, 0x00, 0x00, 0x00], 0x45, [0x00, 0x00, 0x00, 0x00]),
    ] {
        let mut env = bare_x86_env();
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(3).state(), 0x2000);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
        env.backend.mem.write(VirtAddr(0x4AF4), &mem).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xFF, 0x8B, 0xF4, 0x2A, 0x00, 0x00])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
            flags
        );
        let mut back = [0u8; 4];
        env.backend
            .mem
            .read(
                VirtAddr(0x4AF4),
                &mut back,
                polyisa_mem::Access {
                    endian: polyisa_mem::Endian::Le,
                    align: polyisa_mem::Align::Unaligned,
                    kind: polyisa_mem::AccessKind::DataRead,
                },
            )
            .unwrap();
        assert_eq!(back, outb);
    }
}

#[test]
fn run_inc_r16_mem32() {
    // 66 FF 82 A8 13 00 00 = incw 0x13a8(%rdx)。gzip 0x484a42。
    // 0x7fff は 0x8000 になり、CF は残し OF と SF が立つ。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(2).state(), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x1);
    env.backend
        .mem
        .write(VirtAddr(0x33A8), &[0xFF, 0x7F])
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x66, 0xFF, 0x82, 0xA8, 0x13, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x33A8),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0x00, 0x80]);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
        0x895
    );
}

#[test]
fn run_dec_rm_sib_keeps_cf() {
    // FF 0C 24 = decl (%rsp)。10 が 9 になり、CF は残る。xxd 0x4b2bee。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &10u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x2000u32);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1u32);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xFF, 0x0C, 0x24])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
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
    assert_eq!(u32::from_le_bytes(got), 9);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 1);
}

#[test]
fn run_inc_rm_sibd32_keeps_cf() {
    // FF 84 94 90 02 00 00 = incl 0x290(%rsp,%rdx,4)。CF は残す。basename 0x4899d0。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2294), &7u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x2000u32);
    env.backend.set(Gpr(2).state(), 1u32);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1u32);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0xFF, 0x84, 0x94, 0x90, 0x02, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    let mut got = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2294),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Natural,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(got), 8);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 1);
}

#[test]
fn run_inc_rm_sib_keeps_cf() {
    // FF 04 91 = incl (%rcx,%rdx,4)。10 が 11 になり、CF は残る。sed 0x4ca2c7。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2004), &10u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(1).state(), 0x2000u32);
    env.backend.set(Gpr(2).state(), 1u32);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1u32);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xFF, 0x04, 0x91])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    let mut got = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2004),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Natural,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(got), 11);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 1);
}

#[test]
fn run_dec_r8_preserves_carry() {
    // FE CA = dec %dl。1 は 0 になり、キャリーは残る。dc 0x40efa1。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(2).state(), 0xAB01);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x3);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xFE, 0xCA])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(2).state()), 0xAB00);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x47);

    let mut env = bare_x86_env();
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(2).state(), 0x80);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x3);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xFE, 0xC2])
        .unwrap();
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(2).state()), 0x81);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 1);
}

#[test]
fn run_inc_dec_r32() {
    // 0x40-0x4F の INC/DEC r32（非64ビットモード）。
    let prog: &[u8] = &[
        0xB8, 0x05, 0x00, 0x00, 0x00, // mov eax,5
        0x40, // inc eax
        0x40, // inc eax
        0x48, // dec eax → 6
        0x89, 0xC3, // mov ebx,eax
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(6));
}
