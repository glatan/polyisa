// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 整数の NOT・NEG 命令の実行テストである。
//! 期待値は仕様の命令項から手で組み立てた。
//! Ref: SPEC-X86-INTEL-SDM (v093)、SPEC-X86-AMD-APM (Vol.3 Rev 3.39)。

use crate::harness::{X64Exit, bare_x86_env};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

// Covers: REQ-X86-0091 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0098 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0135 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_not_rm32_flags_untouched() {
    // F7 D3 = notl %ebx。0x0F0F0F0F は 0xF0F0F0F0 になる。
    // CF/PF/AF/ZF/SF/OF（0x8D5）を立てておき、実行後に全ビットが保たれることを見る。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(3).state(), 0x0F0F_0F0F);
    env.backend.set(sem::eflags_ref(), 0x8D5u32);
    let prog: &[u8] = &[
        0xF7, 0xD3, // not ebx
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        sem::read64(&mut env.backend, Gpr(3)) & 0xFFFF_FFFF,
        0xF0F0_F0F0
    );
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x8D5, 0x8D5);
}

// Covers: REQ-X86-0091 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0098 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0132 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_not_rm8_mem() {
    // F6 17 = notb (%rdi)。[0x2000]=0x0F は 0xF0 になり、上位バイトと旗は変わらない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &[0x0Fu8, 0x55])
        .unwrap();
    env.backend.set(sem::eflags_ref(), 0x8D5u32);
    let prog: &[u8] = &[
        0xF6, 0x17, // notb (%rdi)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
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
    assert_eq!(back, [0xF0, 0x55]);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x8D5, 0x8D5);
}

// Covers: REQ-X86-0092 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0097 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0136 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_neg_nonzero_sets_cf() {
    // 48 F7 DB = negq %rbx。被演算子が 0 以外なので CF=1。
    // 5 の 2 の補数は -5 で、ZF=0。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    sem::write64(&mut env.backend, Gpr(3), 5);
    env.backend.set(sem::eflags_ref(), 0u32);
    let prog: &[u8] = &[
        0x48, 0xF7, 0xDB, // neg rbx
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(sem::read64(&mut env.backend, Gpr(3)), (-5i64) as u64);
    let f: u32 = env.backend.get(sem::eflags_ref());
    assert_eq!(f & 0x1, 0x1, "CF は被演算子が 0 以外なので立つ");
    assert_eq!(f & 0x40, 0, "結果は 0 ではないので ZF は立たない");
    assert_eq!(f & 0x80, 0x80, "結果は負なので SF が立つ");
}

// Covers: REQ-X86-0092 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0097 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
#[test]
fn run_neg_zero_clears_cf() {
    // F7 DB = negl %ebx。被演算子が 0 なので CF=0、結果は 0 で ZF=1。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(3).state(), 0);
    env.backend.set(sem::eflags_ref(), 0x1u32);
    let prog: &[u8] = &[
        0xF7, 0xDB, // neg ebx
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(sem::read64(&mut env.backend, Gpr(3)) & 0xFFFF_FFFF, 0);
    let f: u32 = env.backend.get(sem::eflags_ref());
    assert_eq!(f & 0x1, 0, "CF は被演算子が 0 なのでクリアされる");
    assert_eq!(f & 0x40, 0x40, "結果は 0 なので ZF が立つ");
}

// Covers: REQ-X86-0092 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0097 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0133 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_neg_rm8_min() {
    // F6 DB = negb %bl。0x80 の 8 ビット 2 の補数は 0x80（OF が立つ最小値）。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(3).state(), 0x80);
    env.backend.set(sem::eflags_ref(), 0u32);
    let prog: &[u8] = &[
        0xF6, 0xDB, // neg bl
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(sem::read64(&mut env.backend, Gpr(3)) & 0xFF, 0x80);
    let f: u32 = env.backend.get(sem::eflags_ref());
    assert_eq!(f & 0x1, 0x1, "CF は被演算子が 0 以外なので立つ");
    assert_eq!(f & 0x800, 0x800, "最小幅値の否定は OF が立つ");
}
