// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 整数論理演算（AND/OR/XOR/TEST）のフラグ更新テストである。
//! CF/OF のクリアと SF/ZF/PF の結果反映、TEST の結果非破壊を確かめる。
//! 期待値は仕様の命令項から手で組み立てた。
//! Ref: SPEC-X86-INTEL-SDM (v093)、SPEC-X86-AMD-APM (Vol.3 Rev 3.39)。

use crate::harness::{X64Exit, bare_x86_env};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

const EXIT_TAIL: [u8; 16] = [
    0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
    0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
    0x0F, 0x05, // syscall -> exit(0)
];

// Covers: REQ-X86-0093 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn run_and_clears_cf_of() {
    // 83 E0 00 = andl $0, %eax。CF/OF は 0 にクリアされ、結果 0 で ZF=1。
    // 0 の下位バイトは偶数パリティ（1 が 0 個）なので PF=1、SF=0。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0xFFFF_FFFF);
    env.backend.set(sem::eflags_ref(), 0x801u32);
    let mut prog = vec![0x83, 0xE0, 0x00];
    prog.extend_from_slice(&EXIT_TAIL);
    env.backend.mem.write(VirtAddr(0x1000), &prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let f: u32 = env.backend.get(sem::eflags_ref());
    assert_eq!(f & 0x1, 0, "CF はクリアされる");
    assert_eq!(f & 0x800, 0, "OF はクリアされる");
    assert_eq!(f & 0x40, 0x40, "結果 0 で ZF");
    assert_eq!(f & 0x4, 0x4, "偶数パリティで PF");
    assert_eq!(f & 0x80, 0, "SF は 0");
}

// Covers: REQ-X86-0094 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn run_or_clears_cf_of() {
    // 83 C8 FF = orl $-1, %eax。EAX=0 -> 0xFFFFFFFF。CF/OF はクリア、SF=1、ZF=0。
    // 0xFF の下位バイトは 1 が 8 個で偶数パリティなので PF=1。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0);
    env.backend.set(sem::eflags_ref(), 0x801u32);
    let mut prog = vec![0x83, 0xC8, 0xFF];
    prog.extend_from_slice(&EXIT_TAIL);
    env.backend.mem.write(VirtAddr(0x1000), &prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let f: u32 = env.backend.get(sem::eflags_ref());
    assert_eq!(f & 0x1, 0, "CF はクリアされる");
    assert_eq!(f & 0x800, 0, "OF はクリアされる");
    assert_eq!(f & 0x80, 0x80, "最上位ビットで SF");
    assert_eq!(f & 0x40, 0, "結果は 0 ではない");
    assert_eq!(f & 0x4, 0x4, "偶数パリティで PF");
}

// Covers: REQ-X86-0095 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn run_xor_clears_cf_of() {
    // 31 C9 = xorl %ecx, %ecx。結果は 0 で ZF=1、CF/OF はクリア。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(1).state(), 0x1234_5678);
    env.backend.set(sem::eflags_ref(), 0x801u32);
    let mut prog = vec![0x31, 0xC9];
    prog.extend_from_slice(&EXIT_TAIL);
    env.backend.mem.write(VirtAddr(0x1000), &prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(sem::read64(&mut env.backend, Gpr(1)) & 0xFFFF_FFFF, 0);
    let f: u32 = env.backend.get(sem::eflags_ref());
    assert_eq!(f & 0x1, 0, "CF はクリアされる");
    assert_eq!(f & 0x800, 0, "OF はクリアされる");
    assert_eq!(f & 0x40, 0x40, "結果 0 で ZF");
}

// Covers: REQ-X86-0090 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0096 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn run_test_non_destructive_and_flags() {
    // 85 0B = testl %ecx,(%rbx)。両被演算子は変わらず、AND 結果だけが旗に出る。
    // ECX=0xF0、[0x2000]=0x0F -> AND は 0 で ZF=1、CF/OF はクリア。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(1).state(), 0xF0);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x0Fu32.to_le_bytes())
        .unwrap();
    env.backend.set(sem::eflags_ref(), 0x801u32);
    let mut prog = vec![0x85, 0x0B];
    prog.extend_from_slice(&EXIT_TAIL);
    env.backend.mem.write(VirtAddr(0x1000), &prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        sem::read64(&mut env.backend, Gpr(1)) & 0xFFFF_FFFF,
        0xF0,
        "レジスタ被演算子は変わらない"
    );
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
    assert_eq!(u32::from_le_bytes(back), 0x0F, "メモリ被演算子は変わらない");
    let f: u32 = env.backend.get(sem::eflags_ref());
    assert_eq!(f & 0x40, 0x40, "AND 結果 0 で ZF");
    assert_eq!(f & 0x1, 0, "CF はクリアされる");
    assert_eq!(f & 0x800, 0, "OF はクリアされる");
}
