// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! フラグ操作命令（CLC/STC/CMC・CLD/STD・CLI/STI・LAHF/SAHF）の実行テストである。

use super::harness::{X64Exit, bare_x86_env};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

fn env64(prog: &[u8]) -> BareEnv {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    env
}

fn run_one(prog: &[u8], flags: u32, rax: u64) -> (u32, u64) {
    let mut env = env64(prog);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), flags);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(0), rax);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(
        out,
        Outcome::StepLimit {
            pc: 0x1000 + prog.len() as u64
        }
    );
    (
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()),
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0)),
    )
}

const PRESERVED_IOPL_NT_AC_ID_BITS: u32 = 0x3000 | 0x4000 | 0x4_0000 | 0x20_0000;

// Covers: REQ-X86-0386 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0387 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0400 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_carry_flag_operations() {
    let base = PRESERVED_IOPL_NT_AC_ID_BITS
        | 0x2
        | 0x800
        | 0x400
        | 0x200
        | 0x100
        | 0x80
        | 0x40
        | 0x10
        | 0x4;
    assert_eq!(run_one(&[0xf9], base, 0).0, base | 1);
    assert_eq!(run_one(&[0xf8], base | 1, 0).0, base);
    assert_eq!(run_one(&[0xf5], base, 0).0, base | 1);
    assert_eq!(run_one(&[0xf5], base | 1, 0).0, base);
}

// Covers: REQ-X86-0388 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0389 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0401 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_direction_flag_operations() {
    let base =
        PRESERVED_IOPL_NT_AC_ID_BITS | 0x2 | 0x800 | 0x200 | 0x100 | 0x80 | 0x40 | 0x10 | 0x4 | 0x1;
    assert_eq!(run_one(&[0xfd], base, 0).0, base | 0x400);
    assert_eq!(run_one(&[0xfc], base | 0x400, 0).0, base);
}

// Covers: REQ-X86-0397 in=point out=full obs=direct oracle=spec ctx=modes:64;privilege:cpl3
// Covers: REQ-X86-0398 in=point out=full obs=direct oracle=spec ctx=modes:64;privilege:cpl3
#[test]
fn run_cli_sti_update_if_when_iopl_allows() {
    let base =
        PRESERVED_IOPL_NT_AC_ID_BITS | 0x2 | 0x800 | 0x400 | 0x100 | 0x80 | 0x40 | 0x10 | 0x4 | 0x1;
    assert_eq!(run_one(&[0xfa], base | 0x200, 0).0, base);
    assert_eq!(run_one(&[0xfb], base, 0).0, base | 0x200);
}

// Covers: REQ-X86-0390 in=point out=full obs=direct oracle=spec ctx=modes:64;extensions:lahf-sahf-64
// Covers: REQ-X86-0391 in=point out=full obs=direct oracle=spec ctx=modes:64;extensions:lahf-sahf-64
#[test]
fn run_lahf_loads_status_byte_with_fixed_bits() {
    let flags = 0x800 | 0x400 | 0x80 | 0x10 | 0x1 | 0x28;
    let rax = 0x1234_5678_9abc_def0;
    let (got_flags, got_rax) = run_one(&[0x9f], flags, rax);
    assert_eq!(got_flags, flags);
    assert_eq!(got_rax, (rax & !0xff00) | 0x9300);
}

// Covers: REQ-X86-0392 in=point out=full obs=direct oracle=spec ctx=modes:64;extensions:lahf-sahf-64
// Covers: REQ-X86-0393 in=point out=full obs=direct oracle=spec ctx=modes:64;extensions:lahf-sahf-64
#[test]
fn run_sahf_restores_af_and_forces_reserved_low_bits() {
    let flags = 0x800 | 0x400 | 0x28;
    let rax = 0x1234_5678_9abc_ff00;
    let (got_flags, got_rax) = run_one(&[0x9e], flags, rax);
    assert_eq!(got_flags, 0xc00 | 0xd7);
    assert_eq!(got_rax, rax);
}
