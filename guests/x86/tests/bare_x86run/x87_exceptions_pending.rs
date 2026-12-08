// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 FPU の空スタック・不正形式・ゼロ除算・演算前例外および保留例外の実行テストである。

use crate::harness::{X64Exit, bare_x86_env, x87_recalc_tag, x87_seed_valid, x87_tag};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

// Covers: REQ-X86-0082 in=point out=full obs=direct oracle=spec
// Covers: REQ-X86-0083 in=point out=full obs=direct oracle=spec
// Covers: REQ-X86-0084 in=point out=partial obs=direct oracle=spec
#[test]
fn x87_legacy_fadd_empty_source_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u16, u64, u16) {
        let mut env = bare_x86_env();
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.step(|b| polyisa_guest_x86::sem::fadd_st(b, 0)).unwrap();
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        )
    }
    let (fsw, top, sig, exp) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!((top, sig, exp), (0, 0xC000_0000_0000_0000, 0xffff));
    let (fsw, top, sig, exp) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!((top, sig, exp), (0, 0, 0));
}

#[test]
fn x87_legacy_fmulp_empty_source_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u16, u64, u16, u16) {
        let mut env = bare_x86_env();
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.step(|b| polyisa_guest_x86::sem::fmulp_st(b, 1))
            .unwrap();
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(1)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(1)),
            x87_tag(&mut env, 1),
        )
    }
    let (fsw, top, sig, exp, tag) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!((top, sig, exp, tag), (1, 0xC000_0000_0000_0000, 0xffff, 2));
    let (fsw, top, sig, exp, tag) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!((top, sig, exp, tag), (0, 0, 0, 3));
}

#[test]
fn x87_legacy_fsubp_empty_source_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u16, u64, u16, u16) {
        let mut env = bare_x86_env();
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.step(|b| polyisa_guest_x86::sem::fsubp_st(b, 1))
            .unwrap();
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(1)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(1)),
            x87_tag(&mut env, 1),
        )
    }
    let (fsw, top, sig, exp, tag) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!((top, sig, exp, tag), (1, 0xC000_0000_0000_0000, 0xffff, 2));
    let (fsw, top, sig, exp, tag) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!((top, sig, exp, tag), (0, 0, 0, 3));
}

#[test]
fn run_x87_fsin_empty_source_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u16, u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xFE])
            .unwrap(); // fsin
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        )
    }
    let (fsw, top, sig, exp) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!((top, sig, exp), (0, 0xC000_0000_0000_0000, 0xffff));
    let (fsw, top, sig, exp) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!((top, sig, exp), (0, 0, 0));
}

#[test]
fn run_x87_fsin_denormal_unmasked_underflow_response() {
    fn once(fcw: u16) -> (u16, u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xFE])
            .unwrap(); // fsin
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(0), 1);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), 0);
        x87_recalc_tag(&mut env, 0);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        )
    }
    let (fsw, sig, exp) = once(0x037F);
    assert_eq!(fsw & 0x33, 0x32);
    assert_eq!((sig, exp), (1, 0));
    let (fsw, sig, exp) = once(0x036F);
    assert_eq!(fsw & 0x8033, 0x8032);
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 0x5fc2));
}

#[test]
fn run_x87_trig_tiny_normal_input_preserves_linear_term() {
    fn once(opcode: u8) -> (u16, u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, opcode])
            .unwrap();
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0000);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), 1);
        x87_recalc_tag(&mut env, 0);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        )
    }
    let (fsw, sig, exp) = once(0xFE); // fsin
    assert_eq!(fsw & 0x3f, 0x20);
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 1));
    let (fsw, sig, exp) = once(0xFF); // fcos
    assert_eq!(fsw & 0x3f, 0x20);
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 0x3fff));
}

#[test]
fn run_x87_fptan_tiny_normal_input_preserves_linear_term() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0xF2])
        .unwrap(); // fptan
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0000);
    env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), 1);
    x87_recalc_tag(&mut env, 0);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_eq!(fsw & 0x3f, 0x20);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 7);
    assert_eq!(
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        ),
        (0x8000_0000_0000_0000, 1),
    );
    assert_eq!(
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(7)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(7)),
        ),
        (0x8000_0000_0000_0000, 0x3fff),
    );
}

#[test]
fn run_x87_f2xm1_tiny_result_unmasked_underflow_response() {
    fn once(fcw: u16) -> (u16, u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xF0])
            .unwrap(); // f2xm1
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0000);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), 1);
        x87_recalc_tag(&mut env, 0);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        )
    }
    let (fsw, sig, exp) = once(0x037F);
    assert_eq!(fsw & 0x30, 0x30);
    assert_ne!(sig, 0);
    assert_eq!(exp & 0x7fff, 0);
    let (fsw, sig, exp) = once(0x036F);
    assert_eq!(fsw & 0x8030, 0x8030);
    assert_ne!(sig & (1u64 << 63), 0);
    assert_ne!(exp & 0x7fff, 0);
}

#[test]
fn run_x87_fptan_denormal_masked_and_unmasked_underflow() {
    fn once(fcw: u16) -> (u16, u16, u64, u16, u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xF2])
            .unwrap(); // fptan
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(0), 1);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), 0);
        x87_recalc_tag(&mut env, 0);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(7)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(7)),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        )
    }
    let (fsw, top, one_sig, one_exp, tan_sig, tan_exp) = once(0x037F);
    assert_eq!(fsw & 0x33, 0x32);
    assert_eq!(top, 7);
    assert_eq!((one_sig, one_exp), (0x8000_0000_0000_0000, 0x3fff));
    assert_eq!((tan_sig, tan_exp), (1, 0));
    let (fsw, top, one_sig, one_exp, tan_sig, tan_exp) = once(0x036F);
    assert_eq!(fsw & 0x8033, 0x8032);
    assert_eq!(top, 7);
    assert_eq!((one_sig, one_exp), (0x8000_0000_0000_0000, 0x3fff));
    assert_eq!((tan_sig, tan_exp), (0x8000_0000_0000_0000, 0x5fc2));
}

#[test]
fn run_x87_fxtract_empty_source_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u16, u16, u16, u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xF4])
            .unwrap(); // fxtract
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            x87_tag(&mut env, 0),
            x87_tag(&mut env, 7),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(7)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(7)),
        )
    }
    let (fsw, top, tag0, tag7, sig7, exp7) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!((top, tag0, tag7), (7, 2, 2));
    assert_eq!((sig7, exp7), (0xC000_0000_0000_0000, 0xffff));
    let (fsw, top, tag0, tag7, sig7, exp7) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!((top, tag0, tag7), (0, 3, 3));
    assert_eq!((sig7, exp7), (0, 0));
}

#[test]
fn run_x87_fcmov_empty_source_false_condition() {
    fn once(fcw: u16) -> (u16, u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xDA, 0xC1])
            .unwrap(); // fcmovb st(1), st(0)
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0u32);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        x87_seed_valid(&mut env, 0, 0xC000_0000_0000_0000, 0x4000);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        )
    }
    // 条件が偽でも source operand は empty として検査され、masked では
    // destination が indefinite になる。
    let (fsw, sig, exp) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!((sig, exp), (0xC000_0000_0000_0000, 0xFFFF));
    let (fsw, sig, exp) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!((sig, exp), (0xC000_0000_0000_0000, 0x4000));
}

#[test]
fn run_x87_fchs_empty_operand_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xE0])
            .unwrap(); // fchs
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        )
    }
    let (fsw, sig, exp) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!((sig, exp), (0xC000_0000_0000_0000, 0xFFFF));
    let (fsw, sig, exp) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!((sig, exp), (0, 0));
}

// Covers: REQ-X86-0082 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0083 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0084 in=point out=partial obs=direct oracle=spec ctx=modes:64
#[test]
fn run_x87_fadd_empty_source_underflow_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xC1])
            .unwrap(); // fadd st(0),st(1)
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        x87_seed_valid(&mut env, 0, 0x8000_0000_0000_0000, 0x3FFF);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        )
    }
    // ST(1) は empty。masked underflow では ST(0) が extended indefinite になる。
    let (fsw, sig, exp) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!((sig, exp), (0xC000_0000_0000_0000, 0xFFFF));
    // unmasked では結果を commit せず、元の 1.0 が残る。
    let (fsw, sig, exp) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 0x3FFF));
}

#[test]
fn run_x87_fdiv_zero_sets_zero_divide_flag() {
    // 1.0 / +0.0 = +inf で ZE(bit2) が立つ。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0000);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x3FFF);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD8, 0xF1]) // fdiv st(0),st(1)
        .unwrap();
    x87_recalc_tag(&mut env, 0);
    x87_seed_valid(&mut env, 1, 0, 0);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        0x8000_0000_0000_0000
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x7FFF
    );
    assert_ne!(env.backend.get(polyisa_guest_x86::sem::fsw_ref()) & 4, 0);
}

#[test]
fn run_x87_fdiv_nan_and_invalid_priority() {
    fn once(sig0: u64, exp0: u16, sig1: u64, exp1: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(0), sig0);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), exp0);
        x87_recalc_tag(&mut env, 0);
        x87_seed_valid(&mut env, 1, sig1, exp1);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xF1]) // fdiv st(0),st(1)
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    let one = (0x8000_0000_0000_0000u64, 0x3FFFu16);
    let inf = (0x8000_0000_0000_0000u64, 0x7FFFu16);
    // inf/inf と 0/0 は infinity/zero の通常規則より invalid NaN が優先。
    assert_eq!(
        once(inf.0, inf.1, inf.0, inf.1),
        (0xC000_0000_0000_0000, 0xFFFF, 1),
        "inf/inf"
    );
    assert_eq!(once(0, 0, 0, 0), (0xC000_0000_0000_0000, 0xFFFF, 1), "0/0");
    // QNaN は payload と符号を保って伝播し、IE は立たない。
    let qnan = (0xC000_0000_0000_0123u64, 0xFFFFu16);
    assert_eq!(
        once(qnan.0, qnan.1, one.0, one.1),
        (qnan.0, qnan.1, 0),
        "QNaN propagation"
    );
    // SNaN は quiet 化して伝播し、IE を立てる。分母が zero でも
    // SNaN invalid が zero-divide より優先される。
    let snan = (0x8000_0000_0000_0123u64, 0x7FFFu16);
    assert_eq!(
        once(snan.0, snan.1, 0, 0),
        (0xC000_0000_0000_0123, 0x7FFF, 1),
        "SNaN over zero"
    );
}

#[test]
fn run_x87_preoperation_unmasked_exceptions_suppress_arithmetic_write() {
    fn div_once(fcw: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        x87_seed_valid(&mut env, 0, 0x8000_0000_0000_0000, 0x3FFF);
        x87_seed_valid(&mut env, 1, 0, 0);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xF1]) // fdiv st(0),st(1)
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    // masked zero-divide は infinity を書く。
    let (sig, exp, fsw) = div_once(0x037F);
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 0x7FFF));
    assert_ne!(fsw & 4, 0);
    assert_eq!(fsw & 0x8080, 0);
    // ZE mask を落とすと destination は 1.0 のまま。
    let (sig, exp, fsw) = div_once(0x037B);
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 0x3FFF));
    assert_eq!(fsw & 0x8084, 0x8084);

    fn mul_den_once(fcw: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        x87_seed_valid(&mut env, 0, 1, 0);
        x87_seed_valid(&mut env, 1, 0x8000_0000_0000_0000, 0x4000);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xC9]) // fmul st(0),st(1)
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    // masked denormal operand では tiny*2 を実行する。
    let (sig, exp, fsw) = mul_den_once(0x037F);
    assert_eq!((sig, exp), (2, 0));
    assert_ne!(fsw & 2, 0);
    assert_eq!(fsw & 0x8080, 0);
    // DE mask を落とすと pre-operation exception なので書き込まない。
    let (sig, exp, fsw) = mul_den_once(0x037D);
    assert_eq!((sig, exp), (1, 0));
    assert_eq!(fsw & 0x8082, 0x8082);
}

#[test]
fn run_x87_snan_invalid_has_priority_over_denormal_operand() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    // IE は masked、DE は unmasked。SNaN invalid が優先されるなら
    // DE で停止せず、quiet した NaN が書かれる。
    env.backend
        .set(polyisa_guest_x86::sem::fcw_ref(), 0x037Du16);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    x87_seed_valid(&mut env, 0, 0x8000_0000_0000_0001, 0x7FFF); // SNaN
    x87_seed_valid(&mut env, 1, 1, 0); // denormal
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD8, 0xC9]) // fmul st(0),st(1)
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        0xC000_0000_0000_0001
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x7FFF
    );
    let fsw = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_ne!(fsw & 1, 0);
    assert_eq!(fsw & 2, 0);
    assert_eq!(fsw & 0x8080, 0);
}

#[test]
fn run_x87_unsupported_format_invalid_masked_and_unmasked() {
    fn mul_once(fcw: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        // exponent が非零で integer bit 0 は unnormal / unsupported。
        x87_seed_valid(&mut env, 0, 0x7FFF_FFFF_FFFF_FFFF, 0x7FFE);
        x87_seed_valid(&mut env, 1, 0x8000_0000_0000_0000, 0x4000);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xC9]) // fmul st(0),st(1)
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    let (sig, exp, fsw) = mul_once(0x037F);
    assert_eq!((sig, exp), (0xC000_0000_0000_0000, 0xFFFF));
    assert_ne!(fsw & 1, 0);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!(fsw & 0x3F, 1);

    let (sig, exp, fsw) = mul_once(0x037E);
    assert_eq!((sig, exp), (0x7FFF_FFFF_FFFF_FFFF, 0x7FFE));
    assert_eq!(fsw & 0x8081, 0x8081);
}

#[test]
fn run_x87_fsqrt_unsupported_format_masked_and_unmasked() {
    fn once(fcw: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        x87_seed_valid(&mut env, 0, 0x4000_0000_0000_0000, 1);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xFA]) // fsqrt
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    let (sig, exp, fsw) = once(0x037F);
    assert_eq!((sig, exp), (0xC000_0000_0000_0000, 0xFFFF));
    assert_ne!(fsw & 1, 0);
    assert_eq!(fsw & 0x8080, 0);
    let (sig, exp, fsw) = once(0x037E);
    assert_eq!((sig, exp), (0x4000_0000_0000_0000, 1));
    assert_eq!(fsw & 0x8081, 0x8081);
}

#[test]
fn run_x87_frndint_unsupported_format_invalid() {
    fn once(fcw: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        x87_seed_valid(&mut env, 0, 0x4000_0000_0000_0000, 1);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xFC])
            .unwrap(); // frndint
        let mut sys = X64Exit;
        assert_eq!(
            run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true),
            Outcome::StepLimit { pc: 0x1002 }
        );
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    let (sig, exp, fsw) = once(0x037F);
    assert_eq!((sig, exp), (0xC000_0000_0000_0000, 0xFFFF));
    assert_ne!(fsw & 1, 0);
    let (sig, exp, fsw) = once(0x037E);
    assert_eq!((sig, exp), (0x4000_0000_0000_0000, 1));
    assert_eq!(fsw & 0x8081, 0x8081);
}

#[test]
fn run_x87_pseudo_denormal_uses_exponent_one() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend
        .set(polyisa_guest_x86::sem::fcw_ref(), 0x037Fu16);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    // exponent 0 / integer bit 1 の pseudo-denormal は、387 以降では
    // exponent 1 の denormal として扱う。2 倍すれば exponent 2 になる。
    x87_seed_valid(&mut env, 0, 0x8000_0000_0000_0000, 0);
    x87_seed_valid(&mut env, 1, 0x8000_0000_0000_0000, 0x4000);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD8, 0xC9]) // fmul st(0),st(1)
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        0x8000_0000_0000_0000
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)), 2);
    let fsw = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_ne!(fsw & 2, 0);
    assert_eq!(fsw & 0x10, 0);
}

#[test]
fn run_x87_fucomi_unsupported_format_is_invalid_even_when_unordered() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend
        .set(polyisa_guest_x86::sem::fcw_ref(), 0x037Fu16);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    x87_seed_valid(&mut env, 0, 0x4000_0000_0000_0000, 1);
    x87_seed_valid(&mut env, 1, 0x8000_0000_0000_0000, 0x3FFF);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDB, 0xE9]) // fucomi st(0),st(1)
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    let eflags = env.backend.get(polyisa_guest_x86::sem::eflags_ref());
    assert_eq!(eflags & 0x45, 0x45);
    let fsw = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_ne!(fsw & 1, 0);
}

#[test]
fn run_x87_fop_updates_only_for_unmasked_exception() {
    fn once(fcw: u16) -> (u16, u16, u64) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0000);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x3FFF);
        env.backend
            .set(polyisa_guest_x86::sem::fop_ref(), 0x0123u16);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xF1]) // fdiv st(0),st(1)
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        x87_seed_valid(&mut env, 1, 0, 0);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::fop_ref()),
            env.backend.get(polyisa_guest_x86::sem::fip_ref()),
        )
    }
    // masked では ZE は sticky に立つが FOP は残る。
    let (fsw, fop, fip) = once(0x037F);
    assert_ne!(fsw & 4, 0);
    assert_eq!(fop, 0x0123);
    assert_eq!(fip, 0x1000);
    // ZE(bit2) を unmask すると FOP は FDIV の 11bit opcode になる。
    let (fsw, fop, fip) = once(0x037B);
    assert_ne!(fsw & 4, 0);
    assert_eq!(fop, 0x00F1);
    assert_eq!(fip, 0x1000);
}

#[test]
fn run_x87_unmasked_exception_is_deferred_to_next_fp_insn() {
    // FCW=0 で IE を unmasked にする。sqrt(-1) 自体は完了し、
    // 次の fadd の先頭で #MF が起こる。BareEnv では OS 配送が
    // ないため VM 境界の Unimplemented として観測する。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0000);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0xBFFF);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0xFA, 0xD8, 0xC0])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 3, true);
    assert!(
        matches!(out, Outcome::Unimplemented { pc: 0x1002, .. }),
        "{out:?}"
    );
}

#[test]
fn run_x87_pending_exception_blocks_fnop_before_recording_it() {
    // FNOP は last-pointer 上の non-control だが no-wait 制御命令ではない。
    // 前の FSQRT が unmasked IE を残した場合、FNOP は実行前に #MF へ進み、
    // FIP は例外を起こした FSQRT を指したままである。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0000);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0xBFFF);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0xFA, 0xD9, 0xD0])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 3, true);
    assert!(
        matches!(out, Outcome::Unimplemented { pc: 0x1002, .. }),
        "{out:?}"
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fip_ref()), 0x1000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fop_ref()), 0x01FA);
}

#[test]
fn run_x87_pending_exception_blocks_transcendental_hook() {
    // FSIN は concrete hook で実行されるが、dispatch_map と同じく
    // 前の x87 命令で残った unmasked exception を先に #MF へ返す。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0000);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0xBFFF);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0xFA, 0xD9, 0xFE])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 3, true);
    assert!(
        matches!(out, Outcome::Unimplemented { pc: 0x1002, .. }),
        "{out:?}"
    );
}

#[test]
fn run_x87_fwait_checks_pending_exception() {
    fn once(fcw: u16) -> Outcome {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::fsw_ref(), 1);
        env.backend.mem.write(VirtAddr(0x1000), &[0x9B]).unwrap();
        let mut sys = X64Exit;
        run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true)
    }
    assert!(matches!(once(0), Outcome::Unimplemented { pc: 0x1000, .. }));
    assert_eq!(once(1), Outcome::StepLimit { pc: 0x1001 });
}

#[test]
fn run_x87_fnclex_is_not_blocked_by_pending_exception() {
    // IE が unmasked で残っていても FNCLEX は no-wait 命令なので
    // 実行でき、例外状態をクリアする。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0);
    env.backend.set(polyisa_guest_x86::sem::fsw_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDB, 0xE2])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fsw_ref()), 0);
}

#[test]
fn run_x87_pending_exception_blocks_mmx_and_emms() {
    // PADDB と EMMS はどちらも x87 例外の配送点である。IE pending が
    // unmasked のままなら、MMX 状態遷移を行わず #MF へ進む。
    for bytes in [&[0x0F, 0xFC, 0xC0][..], &[0x0F, 0x77][..]] {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0);
        env.backend.set(polyisa_guest_x86::sem::fsw_ref(), 1);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 5u16);
        env.backend.set(polyisa_guest_x86::sem::ftw_ref(), 0xaaaa);
        env.backend.mem.write(VirtAddr(0x1000), bytes).unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert!(
            matches!(out, Outcome::Unimplemented { pc: 0x1000, .. }),
            "{bytes:?}: {out:?}"
        );
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 5);
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::ftw_ref()), 0xaaaa);
    }
}

#[test]
fn run_x87_fsqrt_negative_sets_invalid_flag() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0000);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0xBFFF); // -1.0
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0xFA]) // fsqrt
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    let fsw = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_ne!(fsw & 1, 0, "IE");
    assert_eq!(fsw & 0x8080, 0, "masked exception does not set ES/B");
}
