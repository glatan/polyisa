// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 FPU の算術演算・丸め・精度制御・非正規化数・超越関数および例外処理の実行テストである。

use super::harness::{
    ExitOne, X64Exit, bare_x86_env, run32, x87_recalc_tag, x87_seed_valid, x87_tag,
};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;
#[test]
fn run_fmulp_st1_three_times_one() {
    // DE C9 = fmulp %st(1)。3 * 1 を ST(1) に残して ST(0) を捨てる。seq 0x4018c7。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x4000u16);
    env.backend.set(
        polyisa_guest_x86::sem::st_sig_ref(0),
        (1u64 << 63) | (1u64 << 62),
    );
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(1), 0x3fffu16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(1), 1u64 << 63);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDE, 0xC9])
        .unwrap();
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 1);
    assert_eq!(x87_tag(&mut env, 0), 3);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(1)),
        0x4000
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(1)),
        (1u64 << 63) | (1u64 << 62)
    );
}

#[test]
fn run_fmulp_st1_one_and_a_half_squared() {
    // 1.5 * 1.5 = 2.25。積が 2 以上なので指数が一つ増える。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    let one_and_half = (1u64 << 63) | (1u64 << 62);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x3fffu16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), one_and_half);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(1), 0x3fffu16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(1), one_and_half);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDE, 0xC9])
        .unwrap();
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 1);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(1)),
        0x4000
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(1)),
        (1u64 << 63) | (1u64 << 60)
    );
}

#[test]
fn run_fadd_st0_doubles_three() {
    // D8 C0 = fadd %st(0), %st(0)。3+3=6。seq 0x4d097d。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x4000u16);
    env.backend.set(
        polyisa_guest_x86::sem::st_sig_ref(0),
        (1u64 << 63) | (1u64 << 62),
    );
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD8, 0xC0])
        .unwrap();
    x87_recalc_tag(&mut env, 0);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 0);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x4001
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        (1u64 << 63) | (1u64 << 62)
    );
}

#[test]
fn run_fadd_st1_one_plus_three() {
    // D8 C1 = fadd %st(0), %st(1)。1+3=4。ST(1) はそのまま。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x3FFFu16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 1u64 << 63);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(1), 0x4000u16);
    env.backend.set(
        polyisa_guest_x86::sem::st_sig_ref(1),
        (1u64 << 63) | (1u64 << 62),
    );
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD8, 0xC1])
        .unwrap();
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 0);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x4001
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        1u64 << 63
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(1)),
        0x4000
    );
}

#[test]
fn run_fadd_st1_three_minus_one() {
    // D8 C1。3+(-1)=2。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x4000u16);
    env.backend.set(
        polyisa_guest_x86::sem::st_sig_ref(0),
        (1u64 << 63) | (1u64 << 62),
    );
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(1), 0xBFFFu16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(1), 1u64 << 63);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD8, 0xC1])
        .unwrap();
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x4000
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        1u64 << 63
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(1)),
        0xBFFF
    );
}

#[test]
fn run_fmul_m32_rip_three_times_two() {
    // D8 0D FA 0F 00 00 = fmuls 0xffa(%rip)。ST(0) の 3 に 2.0 を掛ける。seq 0x4d0bf4。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x4000u16);
    env.backend.set(
        polyisa_guest_x86::sem::st_sig_ref(0),
        (1u64 << 63) | (1u64 << 62),
    );
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x40000000u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD8, 0x0D, 0xFA, 0x0F, 0x00, 0x00])
        .unwrap();
    x87_recalc_tag(&mut env, 0);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 0);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x4001
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        (1u64 << 63) | (1u64 << 62)
    );
}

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

#[test]
fn run_x87_fdiv_honors_fcw_precision_control() {
    fn once(fcw: u16) -> u64 {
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
            .set(polyisa_guest_x86::sem::st_sig_ref(1), 0xC000_0000_0000_0000);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(1), 0x4000);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xF1]) // fdiv st(0),st(1)
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        x87_recalc_tag(&mut env, 1);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0))
    }
    // 1/3 を PC=24/53/64 ビットで丸める。下位はゼロへ揃う。
    assert_eq!(once(0x007F), 0xAAAA_AB00_0000_0000);
    assert_eq!(once(0x027F), 0xAAAA_AAAA_AAAA_A800);
    assert_eq!(once(0x037F), 0xAAAA_AAAA_AAAA_AAAB);
}

#[test]
fn run_x87_fadd_precision_control_rounds_exact_sum_once() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x027F);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    // exact sum を 64 bit へ丸めてから 53 bit へ落とすと、
    // direct rounding の 0x...2800 ではなく 0x...3000 になる入力。
    x87_seed_valid(&mut env, 0, 0x8642_8A71_535F_5175, 0x3FFF);
    x87_seed_valid(&mut env, 1, 0xED5E_8FF6_86A9_068A, 0x3FFF);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD8, 0xC1])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        0xB9D0_8D33_ED04_2800
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x4000
    );
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_ne!(fsw & (1 << 5), 0);
}

#[test]
fn run_x87_fdiv_precision_control_rounds_exact_quotient_once() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x027F);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    // exact quotient を 64 bit へ丸めてから 53 bit へ落とすと、
    // direct rounding の 0x...4800 ではなく 0x...4000 になる入力。
    x87_seed_valid(&mut env, 0, 0xFA97_EF3B_7DA6_A3ED, 0x3FFF);
    x87_seed_valid(&mut env, 1, 0x91B7_85B0_8F9E_4FF8, 0x3FFF);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD8, 0xF1])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        0xDC20_1131_64B7_4800
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x3FFF
    );
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_ne!(fsw & (1 << 5), 0);
}

#[test]
fn run_x87_precision_control_overflow_follows_rounding_mode() {
    fn once(fcw: u16) -> (u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(0), u64::MAX);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x7FFE);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(1), 0);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(1), 0);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xC1]) // fadd st(0),st(1)
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        x87_recalc_tag(&mut env, 1);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        )
    }
    // PC=24 への丸めで最大有限値から繰り上がる境界では、nearest は
    // overflow response の infinity になる。toward-zero は繰り上がらず、
    // 24 ビット精度へ切り捨てた最大有限値を保つ。
    assert_eq!(once(0x007f), (0x8000_0000_0000_0000, 0x7fff));
    assert_eq!(once(0x0c7f), (0xFFFF_FF00_0000_0000, 0x7ffe));
}

#[test]
fn run_x87_fprem1_half_ulp_quotient_rounds_to_one() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0xF5])
        .unwrap(); // fprem1
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    // ST(0)=0.75、ST(1)=1.0。商 0.75 は最近接整数 1 へ丸まり、
    // 剰余は符号反転した -0.25 になる。
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 0xC000_0000_0000_0000);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x3ffe);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(1), 0x8000_0000_0000_0000);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(1), 0x3fff);
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        ),
        (0x8000_0000_0000_0000, 0xbffd),
    );
}

#[test]
fn run_x87_fscale_huge_negative_scale_underflows_to_zero() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0xFD])
        .unwrap(); // fscale
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0000);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x3fff);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(1), 0x8000_0000_0000_0000);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(1), 0xc03f);
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_eq!(fsw & 0x30, 0x30);
    assert_eq!(
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        ),
        (0, 0),
    );
}

#[test]
fn run_x87_fscale_zero_with_infinite_scale_sign() {
    fn once(scale_exp: u16) -> (u16, u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xFD])
            .unwrap(); // fscale
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(0), 0);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), 0);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(1), 0x8000_0000_0000_0000);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(1), scale_exp);
        x87_recalc_tag(&mut env, 0);
        x87_recalc_tag(&mut env, 1);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        )
    }
    let (fsw, sig, exp) = once(0xffff);
    assert_eq!(fsw & 0x3f, 0);
    assert_eq!((sig, exp), (0, 0));
    let (fsw, sig, exp) = once(0x7fff);
    assert_eq!(fsw & 1, 1);
    assert_eq!((sig, exp), (0xC000_0000_0000_0000, 0xffff));
}

#[test]
fn run_x87_sub_denormal_magnitude_uses_normalized_exponent() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD8, 0xE1])
        .unwrap(); // fsub st(0),st(1)
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    // 両方 exponent 0 でも leading zero が違うため実効指数は異なる。
    // ST(0) は ST(1) より小さく、差は負でなければならない。
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x4000_0000_0000_0000);
    env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), 0);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(1), 0x8000_0000_0000_0000);
    env.backend.set(polyisa_guest_x86::sem::st_exp_ref(1), 0);
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    let exp: u16 = env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0));
    assert_eq!(exp & 0x8000, 0x8000);
    assert_ne!(env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)), 0);
}

#[test]
fn run_x87_add_zero_rounds_denormal_at_precision_control() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD8, 0xC1])
        .unwrap(); // fadd st(0),st(1)
    // PC=53、例外はすべて masked。
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x027F);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x56A9_29DF_DD94_549D);
    env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), 0);
    env.backend.set(polyisa_guest_x86::sem::st_sig_ref(1), 0);
    env.backend.set(polyisa_guest_x86::sem::st_exp_ref(1), 0);
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        ),
        (0x56A9_29DF_DD94_5800, 0),
    );
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_eq!(fsw & 0x32, 0x32);
}

#[test]
fn run_x87_add_opposite_signed_zero_sign_follows_rounding_mode() {
    fn once(fcw: u16) -> u16 {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xC1])
            .unwrap(); // fadd st(0),st(1)
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(0), 0);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), 0);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(1), 0);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(1), 0x8000);
        x87_recalc_tag(&mut env, 0);
        x87_recalc_tag(&mut env, 1);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0))
    }
    assert_eq!(once(0x037F) & 0x8000, 0);
    assert_eq!(once(0x077F) & 0x8000, 0x8000);
}

#[test]
fn run_x87_denormal_operand_sets_denormal_flag() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    // 指数 0・仮数非零は denormal。数値として加算し、
    // denormal-operand 例外も記録する。
    env.backend.set(polyisa_guest_x86::sem::st_sig_ref(0), 1);
    env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), 0);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(1), 0x8000_0000_0000_0000);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(1), 0x3FFF);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD8, 0xC1]) // fadd st(0),st(1)
        .unwrap();
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_ne!(fsw & (1 << 1), 0);
    assert_eq!(fsw & 0x8080, 0);
}

#[test]
fn run_x87_mul_sets_overflow_and_underflow_flags() {
    fn once(a_sig: u64, a_exp: u16, b_sig: u64, b_exp: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(0), a_sig);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(0), a_exp);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(1), b_sig);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(1), b_exp);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xC9]) // fmul st(0),st(1)
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        x87_recalc_tag(&mut env, 1);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    // 最大正規数に近い値へ 2.0 を掛けると overflow。最小正規数へ
    // 0.5 を掛けると exponent 0 の exact denormal になる。exact なので
    // masked underflow/precision は立たない。
    let (osig, oexp, ofsw) = once(0xFFFF_FFFF_FFFF_FFFF, 0x7FFE, 0x8000_0000_0000_0000, 0x4000);
    assert_eq!((osig, oexp), (0x8000_0000_0000_0000, 0x7FFF));
    assert_ne!(ofsw & (1 << 3), 0);
    assert_ne!(ofsw & (1 << 5), 0);
    let (usig, uexp, ufsw) = once(0x8000_0000_0000_0000, 0x0001, 0x8000_0000_0000_0000, 0x3FFE);
    assert_eq!((usig, uexp), (0x4000_0000_0000_0000, 0));
    assert_eq!(ufsw & ((1 << 4) | (1 << 5)), 0);
}

#[test]
fn run_x87_mul_denormal_operand_and_directed_overflow() {
    fn once(a_sig: u64, a_exp: u16, b_sig: u64, b_exp: u16, fcw: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(0), a_sig);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(0), a_exp);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(1), b_sig);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(1), b_exp);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xC9]) // fmul st(0),st(1)
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        x87_recalc_tag(&mut env, 1);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    // 最小 denormal × 2.0 は significand 2 の denormal。入力の
    // denormal 例外だけが立ち、UE/PE は立たない。
    let (sig, exp, fsw) = once(1, 0, 0x8000_0000_0000_0000, 0x4000, 0x037f);
    assert_eq!((sig, exp), (2, 0));
    assert_ne!(fsw & (1 << 1), 0);
    assert_eq!(fsw & ((1 << 4) | (1 << 5)), 0);

    // overflow の masked response は RC に従う。nearest/+inf では inf、
    // toward-zero と正数の toward -inf では最大有限値。
    let maxa = (0xFFFF_FFFF_FFFF_FFFF, 0x7FFE);
    let two = (0x8000_0000_0000_0000, 0x4000);
    let (_, exp_near, _) = once(maxa.0, maxa.1, two.0, two.1, 0x037f);
    assert_eq!(exp_near, 0x7fff);
    let (sig_tz, exp_tz, _) = once(maxa.0, maxa.1, two.0, two.1, 0x0f7f);
    assert_eq!((sig_tz, exp_tz), (u64::MAX, 0x7ffe));
    let (sig_down, exp_down, _) = once(maxa.0, maxa.1, two.0, two.1, 0x077f);
    assert_eq!((sig_down, exp_down), (u64::MAX, 0x7ffe));
    let (_, exp_up, _) = once(maxa.0, maxa.1, two.0, two.1, 0x0b7f);
    assert_eq!(exp_up, 0x7fff);

    // unmasked underflow では exact tiny でも UE を立て、register
    // destination には exponent +24576 の結果を置く。
    let (sig, exp, fsw) = once(0x8000_0000_0000_0000, 1, two.0, 0x3ffe, 0x036f);
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 0x6000));
    assert_ne!(fsw & (1 << 4), 0);
    assert_eq!(fsw & (1 << 5), 0);
    assert_ne!(fsw & 0x8080, 0);
    // unmasked overflow では exponent -24576 の結果を置く。
    let (sig, exp, fsw) = once(maxa.0, maxa.1, two.0, two.1, 0x0377);
    assert_eq!((sig, exp), (u64::MAX, 0x1fff));
    assert_ne!(fsw & (1 << 3), 0);
    assert_ne!(fsw & (1 << 5), 0);
    assert_ne!(fsw & 0x8080, 0);
}

#[test]
fn run_x87_div_denormal_operand_and_exact_underflow() {
    fn once(a_sig: u64, a_exp: u16, b_sig: u64, b_exp: u16, fcw: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(0), a_sig);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(0), a_exp);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(1), b_sig);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(1), b_exp);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xF1]) // fdiv st(0),st(1)
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        x87_recalc_tag(&mut env, 1);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    // 最小 denormal / 0.5 は significand 2 の denormal。DE だけが立つ。
    let (sig, exp, fsw) = once(1, 0, 0x8000_0000_0000_0000, 0x3ffe, 0x037f);
    assert_eq!((sig, exp), (2, 0));
    assert_ne!(fsw & (1 << 1), 0);
    assert_eq!(fsw & ((1 << 4) | (1 << 5)), 0);
    // 最小正規数 / 2 は exact denormal。tiny でも exact なので UE/PE は立たない。
    let (sig, exp, fsw) = once(
        0x8000_0000_0000_0000,
        1,
        0x8000_0000_0000_0000,
        0x4000,
        0x037f,
    );
    assert_eq!((sig, exp), (0x4000_0000_0000_0000, 0));
    assert_eq!(fsw & ((1 << 4) | (1 << 5)), 0);
    // UM=0 では exact tiny でも exponent +24576 の register response。
    let (sig, exp, fsw) = once(
        0x8000_0000_0000_0000,
        1,
        0x8000_0000_0000_0000,
        0x4000,
        0x036f,
    );
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 0x6000));
    assert_ne!(fsw & (1 << 4), 0);
    assert_eq!(fsw & (1 << 5), 0);
    assert_ne!(fsw & 0x8080, 0);
}

#[test]
fn run_x87_add_denormal_operands_as_values() {
    fn once(opc1: u8, a_sig: u64, a_exp: u16, b_sig: u64, b_exp: u16, fcw: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(0), a_sig);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(0), a_exp);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(1), b_sig);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(1), b_exp);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, opc1])
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        x87_recalc_tag(&mut env, 1);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    // 最小 denormal 同士の加算は significand 2 の exact denormal。
    // 旧実装は指数 0 をゼロと混同して一方をそのまま返した。
    let (sig, exp, fsw) = once(0xC1, 1, 0, 1, 0, 0x037f);
    assert_eq!((sig, exp), (2, 0));
    assert_ne!(fsw & (1 << 1), 0);
    assert_eq!(fsw & ((1 << 4) | (1 << 5)), 0);
    // 同じ符号なし零への cancellation は exact zero。denormal operand の
    // DE は立つが UE/PE は立たない。
    let (sig, exp, fsw) = once(0xE1, 1, 0, 1, 0, 0x037f);
    assert_eq!((sig, exp), (0, 0));
    assert_ne!(fsw & (1 << 1), 0);
    assert_eq!(fsw & ((1 << 4) | (1 << 5)), 0);
    // UM=0 では exact tiny でも UE を立て、register response の exponent は
    // 正規化結果の exponent +24576 になる。
    let (sig, exp, fsw) = once(0xC1, 1, 0, 1, 0, 0x036f);
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 0x5fc3));
    assert_ne!(fsw & (1 << 4), 0);
    assert_eq!(fsw & (1 << 5), 0);
    assert_ne!(fsw & 0x8080, 0);
}

#[test]
fn run_x87_frndint_rounds_tiny_denormal_by_fcw() {
    fn once(sig: u64, exp: u16, fcw: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(0), sig);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), exp);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xFC]) // frndint
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    // 最小 denormal は nearest では符号付き zero、ceil/floor では
    // 符号に応じて 1 または -1 へ丸まる。いずれも PE を立てる。
    let (sig, exp, fsw) = once(1, 0, 0x037f);
    assert_eq!((sig, exp), (0, 0));
    assert_ne!(fsw & (1 << 5), 0);
    let (sig, exp, fsw) = once(1, 0x8000, 0x037f);
    assert_eq!((sig, exp), (0, 0x8000));
    assert_ne!(fsw & (1 << 5), 0);
    let (sig, exp, fsw) = once(1, 0, 0x0b7f);
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 0x3fff));
    assert_ne!(fsw & (1 << 5), 0);
    let (sig, exp, fsw) = once(1, 0x8000, 0x077f);
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 0xbfff));
    assert_ne!(fsw & (1 << 5), 0);
}

#[test]
fn run_x87_fsqrt_uses_extended_precision_integer_sqrt() {
    fn once(sig: u64, exp: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037f);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(0), sig);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), exp);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xFA]) // fsqrt
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    // sqrt(2) を 64 ビット仮数へ最近接偶数丸めした値。host f64 を
    // 経由すると下位 11 ビットが落ちてこの値にならない。
    let (sig, exp, fsw) = once(0x8000_0000_0000_0000, 0x4000);
    assert_eq!((sig, exp), (0xB504_F333_F9DE_6484, 0x3fff));
    assert_ne!(fsw & (1 << 5), 0);
    // sqrt(4) は exact。PE は立たない。
    let (sig, exp, fsw) = once(0x8000_0000_0000_0000, 0x4001);
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 0x4000));
    assert_eq!(fsw & (1 << 5), 0);
    // 最小 denormal の平方根は sqrt(2) * 2^-8223。DE と PE が立つ。
    let (sig, exp, fsw) = once(1, 0);
    assert_eq!((sig, exp), (0xB504_F333_F9DE_6484, 0x1fe0));
    assert_ne!(fsw & (1 << 1), 0);
    assert_ne!(fsw & (1 << 5), 0);
    // -1 は invalid operation で x87 indefinite。
    let (sig, exp, fsw) = once(0x8000_0000_0000_0000, 0xbfff);
    assert_eq!((sig, exp), (0xC000_0000_0000_0000, 0xffff));
    assert_ne!(fsw & 1, 0);
}

#[test]
fn run_x87_fsqrt_precision_control_single_rounding() {
    // FCW.PC=53/24 のとき exact root から直接 target 精度へ丸める。
    // 正しく丸められる host f64/f32 sqrt と一致しなければならない。
    fn once(sig: u64, exp: u16, fcw: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(0), sig);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), exp);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xFA]) // fsqrt
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    // PC=53: FCW bits 8-9 = 10。
    let fcw53 = 0x027fu16;
    // sqrt(2.0) in 53 bits matches host f64 sqrt exactly。
    let expect53 = (1u64 << 63) | (((2.0f64).sqrt().to_bits() & 0x000f_ffff_ffff_ffff) << 11);
    let (sig, exp, fsw) = once(0x8000_0000_0000_0000, 0x4000, fcw53);
    assert_eq!((sig, exp), (expect53, 0x3fff));
    assert_ne!(fsw & (1 << 5), 0);
    // PC=24: bits 8-9 = 00。
    let fcw24 = 0x007fu16;
    let expect24 = (1u64 << 63) | (((f32::sqrt(2.0).to_bits() as u64) & 0x007f_ffff) << 40);
    let (sig, exp, fsw) = once(0x8000_0000_0000_0000, 0x4000, fcw24);
    assert_eq!((sig, exp), (expect24, 0x3fff));
    assert_ne!(fsw & (1 << 5), 0);
    // exact な入力 sqrt(4)=2 では PC=24 でも PE が立たない。
    let (sig, exp, fsw) = once(0x8000_0000_0000_0000, 0x4001, fcw24);
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 0x4000));
    assert_eq!(fsw & (1 << 5), 0);
}

#[test]
fn run_x87_fxtract_unsupported_and_zero_preoperation_response() {
    fn once(sig: u64, exp: u16, fcw: u16) -> (u64, u16, u64, u16, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        x87_seed_valid(&mut env, 0, sig, exp);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xF4]) // fxtract
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(7)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(7)),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    let un = (0x4000_0000_0000_0000u64, 1u16);
    // unsupported が masked なら、指数側と仮数側の両方が indefinite。
    let (s0, e0, s7, e7, top, fsw) = once(un.0, un.1, 0x037F);
    assert_eq!((s0, e0), (0xC000_0000_0000_0000, 0xFFFF));
    assert_eq!((s7, e7), (0xC000_0000_0000_0000, 0xFFFF));
    assert_eq!(top, 7);
    assert_ne!(fsw & 1, 0);
    // unmasked invalid では push も write もしない。
    let (s0, e0, s7, e7, top, fsw) = once(un.0, un.1, 0x037E);
    assert_eq!((s0, e0), un);
    assert_eq!((s7, e7), (0, 0));
    assert_eq!(top, 0);
    assert_eq!(fsw & 0x8081, 0x8081);
    // zero-divide も pre-operation exception なので、unmasked では非 commit。
    let (s0, e0, s7, e7, top, fsw) = once(0, 0, 0x037B);
    assert_eq!((s0, e0), (0, 0));
    assert_eq!((s7, e7), (0, 0));
    assert_eq!(top, 0);
    assert_eq!(fsw & 0x8084, 0x8084);
}

#[test]
fn run_x87_fprem_nan_unsupported_and_preoperation_priority() {
    fn once(sig0: u64, exp0: u16, sig1: u64, exp1: u16, fcw: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        x87_seed_valid(&mut env, 0, sig0, exp0);
        x87_seed_valid(&mut env, 1, sig1, exp1);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xF8]) // fprem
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
    // QNaN は符号と payload を保って伝播し、#IA にはならない。
    let (sig, exp, fsw) = once(0xC000_0000_0000_0005, 0xFFFF, one.0, one.1, 0x037F);
    assert_eq!((sig, exp), (0xC000_0000_0000_0005, 0xFFFF));
    assert_eq!(fsw & 1, 0);
    // SNaN invalid は denormal より優先される。DE unmasked でも停止せず、
    // quiet した payload を書く。
    let (sig, exp, fsw) = once(0x8000_0000_0000_0007, 0x7FFF, 1, 0, 0x037D);
    assert_eq!((sig, exp), (0xC000_0000_0000_0007, 0x7FFF));
    assert_ne!(fsw & 1, 0);
    assert_eq!(fsw & 2, 0);
    // unsupported format は masked なら indefinite、unmasked なら非 commit。
    let un = (0x4000_0000_0000_0000u64, 1u16);
    let (sig, exp, fsw) = once(un.0, un.1, one.0, one.1, 0x037F);
    assert_eq!((sig, exp), (0xC000_0000_0000_0000, 0xFFFF));
    assert_ne!(fsw & 1, 0);
    let (sig, exp, fsw) = once(un.0, un.1, one.0, one.1, 0x037E);
    assert_eq!((sig, exp), un);
    assert_eq!(fsw & 0x8081, 0x8081);
}

#[test]
fn run_x87_fprem_denormal_inputs_use_integer_remainder() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037f);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    // ST0=3*tiny, ST1=2*tiny。剰余は exact に tiny。
    env.backend.set(polyisa_guest_x86::sem::st_sig_ref(0), 3);
    env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), 0);
    env.backend.set(polyisa_guest_x86::sem::st_sig_ref(1), 2);
    env.backend.set(polyisa_guest_x86::sem::st_exp_ref(1), 0);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0xF8]) // fprem
        .unwrap();
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)), 1);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)), 0);
    let fsw = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_ne!(fsw & (1 << 1), 0, "DE");
    assert_ne!(fsw & (1 << 9), 0, "C1/Q0");
    assert_eq!(fsw & ((1 << 8) | (1 << 10) | (1 << 14)), 0, "C0/C2/C3");
}

#[test]
fn run_x87_fscale_denormal_and_exact_underflow() {
    fn once(a_sig: u64, a_exp: u16, scale_exp: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037f);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(0), a_sig);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(0), a_exp);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(1), 0x8000_0000_0000_0000);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(1), scale_exp);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xFD]) // fscale
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        x87_recalc_tag(&mut env, 1);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    // tiny * 2 は significand 2 の exact denormal。DE だけが立つ。
    let (sig, exp, fsw) = once(1, 0, 0x3fff);
    assert_eq!((sig, exp), (2, 0));
    assert_ne!(fsw & (1 << 1), 0);
    assert_eq!(fsw & ((1 << 4) | (1 << 5)), 0);
    // minnormal * 2^-1 は exact denormal。UE/PE は立たない。
    let (sig, exp, fsw) = once(0x8000_0000_0000_0000, 1, 0xbfff);
    assert_eq!((sig, exp), (0x4000_0000_0000_0000, 0));
    assert_eq!(fsw & ((1 << 4) | (1 << 5)), 0);
    // minnormal+1ulp * 2^-1 は round bit を落とすので UE/PE が立つ。
    // 偶数側へ丸めるため significand は exact 半分と同じになる。
    let (sig, exp, fsw) = once(0x8000_0000_0000_0001, 1, 0xbfff);
    assert_eq!((sig, exp), (0x4000_0000_0000_0000, 0));
    assert_ne!(fsw & (1 << 4), 0);
    assert_ne!(fsw & (1 << 5), 0);
    // ±0 を scale しても zero のままで、指数 0 を underflow と混同しない。
    let (sig, exp, fsw) = once(0, 0, 0x3fff);
    assert_eq!((sig, exp), (0, 0));
    assert_eq!(fsw & ((1 << 1) | (1 << 3) | (1 << 4) | (1 << 5)), 0);
}

#[test]
fn run_x87_fxtract_denormal_zero_and_inf() {
    fn once(sig: u64, exp: u16) -> (u64, u16, u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037f);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(0), sig);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), exp);
        // push 先 ST(7) を空にする。
        env.backend.set(polyisa_guest_x86::sem::ftw_ref(), 0xFFFC);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xF4]) // fxtract
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(7)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(7)),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    // 最小 denormal は significand 1.0、exponent -16445 へ正規化される。
    let (ms, me, es, ee, fsw) = once(1, 0);
    assert_eq!((ms, me), (0x8000_0000_0000_0000, 0x3fff));
    assert_eq!((es, ee), (0x807A_0000_0000_0000, 0xc00d));
    assert_ne!(fsw & (1 << 1), 0, "DE");
    // +0 は ZE。exponent は -inf、significand は符号を保った zero。
    let (ms, me, es, ee, fsw) = once(0, 0x8000);
    assert_eq!((ms, me), (0, 0x8000));
    assert_eq!((es, ee), (0x8000_0000_0000_0000, 0xffff));
    assert_ne!(fsw & (1 << 2), 0, "ZE");
    // +inf は exponent +inf、significand も +inf。
    let (ms, me, es, ee, _) = once(0x8000_0000_0000_0000, 0x7fff);
    assert_eq!((ms, me), (0x8000_0000_0000_0000, 0x7fff));
    assert_eq!((es, ee), (0x8000_0000_0000_0000, 0x7fff));
}

#[test]
fn run_x87_inexact_result_sets_precision_flag() {
    fn once(sig1: u64, exp1: u16) -> u16 {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        for slot in 0..2usize {
            env.backend.set(
                polyisa_guest_x86::sem::st_sig_ref(slot),
                if slot == 0 {
                    0x8000_0000_0000_0000
                } else {
                    sig1
                },
            );
            env.backend.set(
                polyisa_guest_x86::sem::st_exp_ref(slot),
                if slot == 0 { 0x3FFF } else { exp1 },
            );
            x87_recalc_tag(&mut env, slot);
        }
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xC1]) // fadd st(0),st(1)
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        env.backend.get(polyisa_guest_x86::sem::fsw_ref())
    }
    // 1.0+1.0 は正確、1.0+2^-64 は丸めが起きる。PE は masked
    // でも sticky に立つが ES/B は立たない。
    assert_eq!(once(0x8000_0000_0000_0000, 0x3FFF) & 0x20, 0);
    let inexact = once(0x8000_0000_0000_0000, 0x3FBF);
    assert_ne!(inexact & 0x20, 0);
    assert_eq!(inexact & 0x8080, 0);
}

#[test]
fn run_x87_fadd_nan_and_invalid_rules() {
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
            .write(VirtAddr(0x1000), &[0xD8, 0xC1]) // fadd st(0),st(1)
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
    // +inf + -inf は invalid。indefinite を返して IE を立てる。
    let (sig, exp, fsw) = once(inf.0, inf.1, inf.0, inf.1 | 0x8000);
    assert_eq!((sig, exp & 0x7fff), (0xC000_0000_0000_0000, 0x7FFF));
    assert_ne!(fsw & 1, 0);
    // QNaN が第二入力だけでも payload と符号を伝播する。
    let qnan = (0xC000_0000_0000_0123u64, 0xFFFFu16);
    assert_eq!(
        once(one.0, one.1, qnan.0, qnan.1),
        (qnan.0, qnan.1, 0),
        "QNaN propagation"
    );
    // SNaN は quiet 化し、IE を立てる。
    let snan = (0x8000_0000_0000_0123u64, 0x7FFFu16);
    assert_eq!(
        once(snan.0, snan.1, one.0, one.1),
        (0xC000_0000_0000_0123, 0x7FFF, 1),
        "SNaN quieting"
    );
}

#[test]
fn run_x87_fdiv_honors_fcw_rounding_mode() {
    fn once(fcw: u16) -> (u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        // ST0=1.0、ST1=3.0。1/3 の末尾は繰り上がる。
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0000);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x3FFF);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(1), 0xC000_0000_0000_0000);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(1), 0x4000);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xF1]) // fdiv st(0),st(1)
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        x87_recalc_tag(&mut env, 1);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        )
    }
    // RNE/+inf 方向は末尾 +1、truncate/-inf 方向は切り捨て。
    assert_eq!(once(0x037F), (0xAAAA_AAAA_AAAA_AAAB, 0x3FFD));
    assert_eq!(once(0x0B7F), (0xAAAA_AAAA_AAAA_AAAB, 0x3FFD));
    assert_eq!(once(0x0F7F), (0xAAAA_AAAA_AAAA_AAAA, 0x3FFD));
    assert_eq!(once(0x077F), (0xAAAA_AAAA_AAAA_AAAA, 0x3FFD));
}

#[test]
fn run_x87_fdiv_underflow_rounds_once_from_exact_quotient() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    // normalized quotient は 0xa376...2d5d で、bit0 が round bit、
    // remainder 由来の tail が sticky。biased exponent 0 へ落とす
    // 1 bit shift と一度に丸めると +1 される。
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 0xE569_8AF8_3A6D_540D);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x0001);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(1), 0xB3A4_2F67_8929_C300);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(1), 0x4000);
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD8, 0xF1])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        0x51BB_4E1B_FED3_96AF
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)), 0);
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_ne!(fsw & (1 << 4), 0);
    assert_ne!(fsw & (1 << 5), 0);
}

#[test]
fn run_x87_fadd_honors_fcw_rounding_mode() {
    fn once(fcw: u16) -> u64 {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        // 1.0 + 2^-64 は 1 と 1+2^-63 のちょうど中間。
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0000);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x3FFF);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(1), 0x8000_0000_0000_0000);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(1), 0x3FBF);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xC1]) // fadd st(0),st(1)
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        x87_recalc_tag(&mut env, 1);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0))
    }
    // tie-to-even と truncate は 1.0、+inf 方向は 1+2^-63。
    assert_eq!(once(0x037F), 0x8000_0000_0000_0000);
    assert_eq!(once(0x0F7F), 0x8000_0000_0000_0000);
    assert_eq!(once(0x0B7F), 0x8000_0000_0000_0001);
}

#[test]
fn run_x87_fmul_honors_fcw_rounding_mode() {
    fn once(fcw: u16) -> u64 {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        // 両側とも 1+2^-63。積は 1+2^-62+2^-126 で、
        // 末尾の 2^-126 が丸め対象になる。
        for slot in 0..2usize {
            env.backend.set(
                polyisa_guest_x86::sem::st_sig_ref(slot),
                0x8000_0000_0000_0001,
            );
            env.backend
                .set(polyisa_guest_x86::sem::st_exp_ref(slot), 0x3FFF);
            x87_recalc_tag(&mut env, slot);
        }
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xC9])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0))
    }
    // RNE/truncate は +2 ulp、+inf 方向だけ +3 ulp。
    assert_eq!(once(0x037F), 0x8000_0000_0000_0002);
    assert_eq!(once(0x0F7F), 0x8000_0000_0000_0002);
    assert_eq!(once(0x0B7F), 0x8000_0000_0000_0003);
}

#[test]
fn run_x87_fmul_underflow_rounds_once_from_exact_product() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    // exact product の正規化 significand は 0xd726...9753。指数は
    // biased=0 なので 1 bit 右へ落ちる。bit0 が round bit、その下の
    // 128 ビット積の tail が sticky になり、RNE では +1 されなければ
    // ならない。64 ビットへ先に丸めてから切り捨てると 1 少ない値になる。
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x87D1_BC9A_00E2_5CBA);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x2000);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(1), 0xCAC3_736C_E8CA_0815);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(1), 0x1FFF);
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD8, 0xC9])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        0x6B93_30D1_2DB7_4BAA
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)), 0);
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_ne!(fsw & (1 << 4), 0);
    assert_ne!(fsw & (1 << 5), 0);
}

#[test]
fn run_x87_fmul_invalid_masked_writes_indefinite_unmasked_suppresses_write() {
    fn once(fcw: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        x87_seed_valid(&mut env, 0, 0x8000_0000_0000_0000, 0x7FFF);
        x87_seed_valid(&mut env, 1, 0, 0);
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
    // masked invalid は indefinite を書く。
    let (sig, exp, fsw) = once(0x037F);
    assert_eq!((sig, exp), (0xC000_0000_0000_0000, 0xFFFF));
    assert_ne!(fsw & 1, 0);
    assert_eq!(fsw & 0x8080, 0);
    // unmasked invalid は destination を変えず、IE/ES/B だけを残す。
    let (sig, exp, fsw) = once(0x037E);
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 0x7FFF));
    assert_eq!(fsw & 0x8081, 0x8081);
}

#[test]
fn run_x87_fmulp_unmasked_invalid_suppresses_write_and_pop() {
    fn once(fcw: u16) -> (u64, u16, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        x87_seed_valid(&mut env, 0, 0x8000_0000_0000_0000, 0x7FFF);
        x87_seed_valid(&mut env, 1, 0, 0);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xDE, 0xC9]) // fmulp st(1),st(0)
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(1)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(1)),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    // masked では ST(1) へ indefinite を書いて pop するので、
    // 新しい ST(0) は物理 slot1 の indefinite になる。
    let (sig1, exp1, top, fsw) = once(0x037F);
    assert_eq!((sig1, exp1, top), (0xC000_0000_0000_0000, 0xFFFF, 1));
    assert_ne!(fsw & 1, 0);
    assert_eq!(fsw & 0x8080, 0);
    // unmasked では write も pop もしない。
    let (sig1, exp1, top, fsw) = once(0x037E);
    assert_eq!((sig1, exp1, top), (0, 0, 0));
    assert_eq!(fsw & 0x8081, 0x8081);
}

#[test]
fn run_x87_precision_control_counts_significant_bits_in_denormal() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    // PC=10 (53 bits)、RNE、例外 masked。
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x027F);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    // bit62 が最上位で bit10 を持つ denormal。PC=53 の extended
    // significand 基準では末尾 11 bit を落とすので bit10 は消える。
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x4000_0000_0000_0400);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x0000);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(1), 0x8000_0000_0000_0000);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(1), 0x3FFF);
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD8, 0xC9])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        0x4000_0000_0000_0000
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)), 0);
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_ne!(fsw & (1 << 5), 0);
}

#[test]
fn run_x87_fmul_precision_control_rounds_exact_product_once() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x027F);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    // exact product を 64 bit へ丸めてから 53 bit へ落とすと、
    // direct rounding の 0x...a800 ではなく 0x...a000 になる入力。
    x87_seed_valid(&mut env, 0, 0xDE6A_C5A2_8D31_3124, 0x3FFF);
    x87_seed_valid(&mut env, 1, 0xAB8B_9277_DA8E_4980, 0x3FFF);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD8, 0xC9])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        0x950A_953D_E9CD_A800
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x4000
    );
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_ne!(fsw & (1 << 5), 0);
}

#[test]
fn run_x87_fmul_propagates_infinity_and_nan_rules() {
    fn once(sig0: u64, exp0: u16, sig1: u64, exp1: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(0), sig0);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), exp0);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(1), sig1);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(1), exp1);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xC9]) // fmul st(0),st(1)
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        x87_recalc_tag(&mut env, 1);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    let two = (0x8000_0000_0000_0000, 0x4000);
    let inf = (0x8000_0000_0000_0000, 0x7FFF);
    assert_eq!(
        once(two.0, two.1, inf.0, inf.1),
        (inf.0, inf.1, 0),
        "+inf * 2"
    );
    assert_eq!(
        once(two.0, two.1, inf.0, inf.1 | 0x8000),
        (inf.0, 0xFFFF, 0),
        "-inf * 2"
    );
    assert_eq!(
        once(inf.0, inf.1, 0, 0),
        (0xC000_0000_0000_0000, 0xFFFF, 1),
        "inf * 0 is NaN and sets IE"
    );

    // QNaN は payload と符号を保って伝播する。
    let qnan = (0xC000_0000_0000_0123u64, 0x7FFFu16);
    assert_eq!(
        once(qnan.0, qnan.1, two.0, two.1),
        (qnan.0, qnan.1, 0),
        "QNaN payload propagation"
    );
    // SNaN は quiet bit を立てて伝播し、IE を立てる。
    let snan = (0x8000_0000_0000_0123u64, 0xFFFFu16);
    assert_eq!(
        once(snan.0, snan.1, two.0, two.1),
        (0xC000_0000_0000_0123, 0xFFFF, 1),
        "SNaN is quieted and sets IE"
    );
    // 同種の NaN 同士では significand の大きい方を選ぶ。
    let small_q = (0xC000_0000_0000_0100u64, 0x7FFFu16);
    let large_q = (0xC000_0000_0000_0200u64, 0xFFFFu16);
    assert_eq!(
        once(small_q.0, small_q.1, large_q.0, large_q.1),
        (large_q.0, large_q.1, 0),
        "larger QNaN significand wins"
    );
    // SNaN/QNaN の混在では、SNaN の方が大きくても QNaN 側を選ぶ。
    let big_s = (0xBFFF_FFFF_FFFF_FFFFu64, 0xFFFFu16);
    assert_eq!(
        once(big_s.0, big_s.1, small_q.0, small_q.1),
        (small_q.0, small_q.1, 1),
        "QNaN wins over SNaN"
    );
}

#[test]
fn run_frndint_honors_fcw_and_preserves_negative_zero() {
    fn once(sig: u64, exp: u16, fcw: u16) -> (u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), exp);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(0), sig);
        x87_recalc_tag(&mut env, 0);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xFC])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        )
    }
    // 1.5 は nearest では 2.0、truncate では 1.0。
    assert_eq!(
        once(0xC000_0000_0000_0000, 0x3FFF, 0x037F),
        (0x8000_0000_0000_0000, 0x4000)
    );
    assert_eq!(
        once(0xC000_0000_0000_0000, 0x3FFF, 0x0C7F),
        (0x8000_0000_0000_0000, 0x3FFF)
    );
    // -0.5 の nearest は -0。符号を落とさない。
    assert_eq!(once(0x8000_0000_0000_0000, 0xBFFE, 0x037F), (0, 0x8000));
}

#[test]
fn run_fsubp_st1_subtracts_and_pops() {
    // DE E9 = fsubp %st(1), %st。ST(1)-ST(0) を書いてポップする。seq 0x4d0c51。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let three = (1u64 << 63) | (1u64 << 62);
    let one = 1u64 << 63;
    let run = |st0_exp: u16, st0_sig: u64, st1_exp: u16, st1_sig: u64| {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(0), st0_exp);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(0), st0_sig);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(1), st1_exp);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(1), st1_sig);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xDE, 0xE9])
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        x87_recalc_tag(&mut env, 1);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 1);
        assert_eq!(x87_tag(&mut env, 0), 3);
        (
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(1)),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(1)),
        )
    };
    assert_eq!(run(0x3FFF, one, 0x4000, three), (0x4000, one));
    assert_eq!(run(0x4000, three, 0x3FFF, one), (0xC000, one));
    assert_eq!(run(0x4000, three, 0x4000, three), (0, 0));
}

#[test]
fn run_x87_fld_fadd_fstp() {
    // fld m64 [1.5]; fadd m32 [0.5]; fstp m64 [dst] → 2.0。
    let prog: &[u8] = &[
        0xDD, 0x05, 0x00, 0x14, 0x00, 0x00, // fld m64 [0x1400]
        0xD8, 0x05, 0x08, 0x14, 0x00, 0x00, // fadd m32 [0x1408]
        0xDD, 0x1D, 0x10, 0x14, 0x00, 0x00, // fstp m64 [0x1410]
        0x8B, 0x1D, 0x14, 0x14, 0x00, 0x00, // mov ebx,[0x1414]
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
        .write(VirtAddr(0x1408), &0.5f32.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    let mut sys = ExitOne;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, false);
    assert_eq!(out, Outcome::Exit(0x4000_0000));
}

#[test]
fn run_x87_fsqrt() {
    // fld m64 [4.0]; fsqrt; fstp m64 [dst] → 2.0。
    let prog: &[u8] = &[
        0xDD, 0x05, 0x00, 0x14, 0x00, 0x00, // fld m64 [0x1400]
        0xD9, 0xFA, // fsqrt
        0xDD, 0x1D, 0x08, 0x14, 0x00, 0x00, // fstp m64 [0x1408]
        0x8B, 0x1D, 0x0C, 0x14, 0x00, 0x00, // mov ebx,[0x140C]
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let (_o, mut env) = run32(prog, 0);
    env.backend
        .mem
        .write(VirtAddr(0x1400), &4.0f64.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    let mut sys = ExitOne;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, false);
    assert_eq!(out, Outcome::Exit(0x4000_0000));
}

#[test]
fn run_x87_fadd_st_pop() {
    // fld m64 [1.5]; fld m64 [2.5]; faddp st(1) → st0=4.0、stack は 1 段。
    // fstp m64 [dst] → 4.0。
    let prog: &[u8] = &[
        0xDD, 0x05, 0x00, 0x14, 0x00, 0x00, // fld m64 [0x1400] = 1.5
        0xDD, 0x05, 0x08, 0x14, 0x00, 0x00, // fld m64 [0x1408] = 2.5
        0xDE, 0xC1, // faddp st(1) → st(1)+=st(0), pop → st0=4.0
        0xDD, 0x1D, 0x10, 0x14, 0x00, 0x00, // fstp m64 [0x1410]
        0x8B, 0x1D, 0x14, 0x14, 0x00, 0x00, // mov ebx,[0x1414]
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
        .write(VirtAddr(0x1408), &2.5f64.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    let mut sys = ExitOne;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, false);
    assert_eq!(out, Outcome::Exit(0x4010_0000));
}

#[test]
fn run_x87_transcendental() {
    // 超越関数は host f64 による近似。代表値で三角・指数・対数・
    // 逆正接とスタック規則（push/pop）を確認する。
    let mut prog = vec![
        0xDB, 0xE3, // finit: mask x87 exceptions
        0xDD, 0x05, 0x00, 0x18, 0, 0, 0xD9, 0xFE, 0xDD, 0x1D, 0x00, 0x20, 0, 0, // sin(pi/6)
        0xDD, 0x05, 0x08, 0x18, 0, 0, 0xD9, 0xFF, 0xDD, 0x1D, 0x08, 0x20, 0, 0, // cos(pi/3)
        0xDD, 0x05, 0x00, 0x18, 0, 0, 0xD9, 0xFB, 0xDD, 0x1D, 0x10, 0x20, 0, 0, 0xDD, 0x1D, 0x18,
        0x20, 0, 0, // fsincos: cos then sin
        0xDD, 0x05, 0x10, 0x18, 0, 0, 0xD9, 0xF2, 0xDD, 0x1D, 0x20, 0x20, 0, 0, 0xDD, 0x1D, 0x28,
        0x20, 0, 0, // fptan: 1 then tan
        0xDD, 0x05, 0x18, 0x18, 0, 0, 0xD9, 0xF0, 0xDD, 0x1D, 0x30, 0x20, 0, 0, // f2xm1(0.5)
        0xDD, 0x05, 0x20, 0x18, 0, 0, 0xDD, 0x05, 0x28, 0x18, 0, 0, 0xD9, 0xF1, 0xDD, 0x1D, 0x38,
        0x20, 0, 0, // 8*log2(3)
        0xDD, 0x05, 0x38, 0x18, 0, 0, 0xDD, 0x05, 0x30, 0x18, 0, 0, 0xD9, 0xF9, 0xDD, 0x1D, 0x40,
        0x20, 0, 0, // 5*log2(1+1)
        0xDD, 0x05, 0x30, 0x18, 0, 0, 0xDD, 0x05, 0x28, 0x18, 0, 0, 0xD9, 0xF3, 0xDD, 0x1D, 0x48,
        0x20, 0, 0, // atan2(1,3)
        0xB8, 1, 0, 0, 0, 0xCD, 0x80,
    ];
    prog.resize(0x800, 0x90);
    for v in [
        std::f64::consts::FRAC_PI_6,
        std::f64::consts::FRAC_PI_3,
        std::f64::consts::FRAC_PI_6,
        0.5f64,
        8.0,
        3.0,
        1.0,
        5.0,
    ] {
        prog.extend_from_slice(&v.to_bits().to_le_bytes());
    }
    let (out, env) = run32(&prog, 200);
    assert_eq!(out, Outcome::Exit(0));
    let read = |a: u64| {
        let mut b = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(a), &mut b, polyisa_mem::Access::DATA_LE)
            .unwrap();
        f64::from_bits(u64::from_le_bytes(b))
    };
    for (a, want) in [
        (0x2000, 0.5f64),
        (0x2008, 0.5),
        (0x2010, (std::f64::consts::FRAC_PI_6).cos()),
        (0x2018, 0.5),
        (0x2020, 1.0),
        (0x2028, (std::f64::consts::FRAC_PI_6).tan()),
        (0x2030, 2f64.powf(0.5) - 1.0),
        (0x2038, 8.0 * 3f64.log2()),
        (0x2040, 5.0),
        (0x2048, 1f64.atan2(3.0)),
    ] {
        let got = read(a);
        assert!(
            (got - want).abs() < 1e-14,
            "offset {a:#x}: got {got:?}, want {want:?}"
        );
    }
}

#[test]
fn run_x87_transcendental_branch_target() {
    // taken branch の直後に concrete hook の命令が来ても、古い
    // Ctrl::Jump に引きずられず EIP が進むことを確認する。
    let mut prog = vec![
        0xDB, 0xE3, // finit: mask x87 exceptions
        0xDD, 0x05, 0x00, 0x18, 0, 0, // fld qword [0x1800] = 0.5
        0xEB, 0x00, // jmp +0（次の fsin へ）
        0xD9, 0xFE, // fsin
        0xDD, 0x1D, 0x00, 0x20, 0, 0, // fstp qword [0x2000]
        0xB8, 1, 0, 0, 0, 0xCD, 0x80,
    ];
    prog.resize(0x800, 0x90);
    prog.extend_from_slice(&0.5f64.to_bits().to_le_bytes());
    let (out, env) = run32(&prog, 20);
    assert_eq!(out, Outcome::Exit(0));
    let mut b = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut b, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert!((f64::from_bits(u64::from_le_bytes(b)) - 0.5f64.sin()).abs() < 1e-15);
}

#[test]
fn run_x87_transcendental_small_and_range() {
    // 2^-1022 は f64 の最小正規数。変換で 0 に潰れなければ
    // fsin(x) は x として残る。2^63 は範囲外なので ST(0) 不変、
    // C2=1。続く範囲内 fsin は C2 を下ろす。
    let mut prog = vec![
        0xDB, 0xE3, // finit: mask x87 exceptions
        0xDD, 0x05, 0x00, 0x18, 0, 0, // fld qword [0x1800] = 2^-1022
        0xD9, 0xFE, // fsin
        0xDD, 0x1D, 0x00, 0x20, 0, 0, // fstp qword [0x2000]
        0xDB, 0x2D, 0x08, 0x18, 0, 0, // fld tbyte [0x1808] = 2^63
        0xD9, 0xFE, // fsin（範囲外）
        0xDD, 0x3D, 0x08, 0x20, 0, 0, // fnstsw word [0x2008]
        0xDD, 0x05, 0x00, 0x18, 0, 0, // fld qword [0x1800]
        0xD9, 0xFE, // fsin（範囲内）
        0xDD, 0x3D, 0x0A, 0x20, 0, 0, // fnstsw word [0x200a]
        0xB8, 1, 0, 0, 0, 0xCD, 0x80,
    ];
    prog.resize(0x800, 0x90);
    prog.extend_from_slice(&f64::MIN_POSITIVE.to_bits().to_le_bytes());
    prog.extend_from_slice(&(1u64 << 63).to_le_bytes());
    prog.extend_from_slice(&0x403eu16.to_le_bytes()); // biased exp for 2^63
    prog.resize(0x820, 0);
    let (out, env) = run32(&prog, 80);
    assert_eq!(out, Outcome::Exit(0));
    let read64 = |a: u64| {
        let mut b = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(a), &mut b, polyisa_mem::Access::DATA_LE)
            .unwrap();
        f64::from_bits(u64::from_le_bytes(b))
    };
    assert_eq!(read64(0x2000), f64::MIN_POSITIVE.sin());
    let read16 = |a: u64| {
        let mut b = [0u8; 2];
        env.backend
            .mem
            .read(VirtAddr(a), &mut b, polyisa_mem::Access::DATA_LE)
            .unwrap();
        u16::from_le_bytes(b)
    };
    assert_ne!(read16(0x2008) & 0x0400, 0, "2^63 は C2=1");
    assert_eq!(read16(0x200a) & 0x0400, 0, "範囲内 fsin は C2=0");
}

#[test]
fn run_x87_trig_out_of_range_does_not_push() {
    // FPTAN/FSINCOS は範囲外なら push しない。1 回の fld で
    // top は 0 から 7 へ進むだけで、out-of-range では 7 のまま。
    for op in [0xF2u8, 0xFB] {
        let mut prog = vec![
            0xDB, 0x2D, 0x00, 0x18, 0, 0, // fld tbyte [0x1800] = 2^63
            0xD9, op, // fptan/fsincos（範囲外、push しない）
            0xB8, 1, 0, 0, 0, 0xCD, 0x80,
        ];
        prog.resize(0x800, 0x90);
        prog.extend_from_slice(&(1u64 << 63).to_le_bytes());
        prog.extend_from_slice(&0x403eu16.to_le_bytes());
        prog.resize(0x810, 0);
        let (out, mut env) = run32(&prog, 30);
        assert_eq!(out, Outcome::Exit(0));
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            7,
            "op {op:#x} は push しない"
        );
        let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
        assert_ne!(fsw & 0x0400, 0);
    }
}

#[test]
fn run_x87_fprem_exact_complete_and_partial_reduction() {
    fn setup_fprem() -> BareEnv {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env
    }
    // 7/2: trunc 商 3、剰余 +1。Q=3 なので C1=Q0 と C3=Q1。
    let mut env = setup_fprem();
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 0xE000_0000_0000_0000);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x4001);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(1), 0x8000_0000_0000_0000);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(1), 0x4000);
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0xF8]) // fprem
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        0x8000_0000_0000_0000
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x3FFF
    );
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_eq!(fsw & 0x0400, 0, "C2 must be clear");
    assert_ne!(fsw & 0x0200, 0, "C1=Q0");
    assert_ne!(fsw & 0x4000, 0, "C3=Q1");
    assert_eq!(fsw & 0x0100, 0, "C0=Q2");

    // 指数差 69 の 2^70+256 を 3 で割る。1 回目は部分剰余 128、
    // C2=1。もう 1 回で完全剰余 2 になる。
    let mut env = setup_fprem();
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0002);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x4045);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(1), 0xC000_0000_0000_0000);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(1), 0x4000);
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0xF8, 0xD9, 0xF8])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0))
        ),
        (0x8000_0080_0000_0000, 0x401F),
        "partial remainder follows the 37-bit first reduction"
    );
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_ne!(fsw & 0x0400, 0, "first reduction is partial");
    let out = run_x86::run_mode(&mut env, 0x1002, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(
        (
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0))
        ),
        (0x8000_0000_0000_0000, 0x4000),
        "second reduction must be 2.0"
    );
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_eq!(fsw & 0x0400, 0, "second reduction completes");
    assert_eq!(fsw & 0x0300, 0, "Q0/Q2 are clear for quotient 42");
    assert_ne!(fsw & 0x4000, 0, "Q1 is set for quotient 42");
}

#[test]
fn run_a2_fscale_fxtract_fprem() {
    // fscale: 3.0 * 2^2 = 12.0。fxtract: 8.0 → 指数 3.0 / 仮数 1.0。
    // fprem: 7 mod 2 = 1.0（trunc）。fprem1: 3.5→RNE 4 → 7-8 = -1.0。
    let mut prog = vec![
        0xDD, 0x05, 0x80, 0x10, 0x00, 0x00, // fld qword [0x1080] = 2.0
        0xDD, 0x05, 0x88, 0x10, 0x00, 0x00, // fld qword [0x1088] = 3.0
        0xD9, 0xFD, // fscale
        0xDD, 0x1D, 0x00, 0x20, 0x00, 0x00, // fstp qword [0x2000]
        0xDD, 0x05, 0x90, 0x10, 0x00, 0x00, // fld qword [0x1090] = 8.0
        0xD9, 0xF4, // fxtract
        0xDD, 0x1D, 0x08, 0x20, 0x00, 0x00, // fstp qword [0x2008]
        0xDD, 0x1D, 0x10, 0x20, 0x00, 0x00, // fstp qword [0x2010]
        0xDD, 0x05, 0x80, 0x10, 0x00, 0x00, // fld 2.0
        0xDD, 0x05, 0x98, 0x10, 0x00, 0x00, // fld qword [0x1098] = 7.0
        0xD9, 0xF8, // fprem
        0xDD, 0x1D, 0x18, 0x20, 0x00, 0x00, // fstp qword [0x2018]
        0xDD, 0x05, 0x80, 0x10, 0x00, 0x00, // fld 2.0
        0xDD, 0x05, 0x98, 0x10, 0x00, 0x00, // fld 7.0
        0xD9, 0xF5, // fprem1
        0xDD, 0x1D, 0x20, 0x20, 0x00, 0x00, // fstp qword [0x2020]
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    prog.resize(0x80, 0x90);
    for v in [2.0f64, 3.0, 8.0, 7.0] {
        prog.extend_from_slice(&v.to_bits().to_le_bytes());
    }
    let (out, env) = run32(&prog, 50);
    assert_eq!(out, Outcome::Exit(0));
    let mut b8 = [0u8; 8];
    for (off, want) in [
        (0x2000, 12.0f64),
        // fxtract: ST(0)=仮数 1.0 が先、ST(1)=指数 3.0 が次。
        (0x2008, 1.0),
        (0x2010, 3.0),
        (0x2018, 1.0),
        (0x2020, -1.0),
    ] {
        env.backend
            .mem
            .read(VirtAddr(off), &mut b8, polyisa_mem::Access::DATA_LE)
            .unwrap();
        assert_eq!(
            f64::from_bits(u64::from_le_bytes(b8)),
            want,
            "offset {off:#x}"
        );
    }
}

#[test]
fn run_x87_transcendental_hook_updates_last_instruction() {
    // concrete hook で実行する FSIN も non-control なので FIP を更新する。
    // 入力 0 では結果も正確なので例外なく FOP は残り、register-only 形なので FDP は変えない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0xEE, 0xD9, 0xFE])
        .unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::fdp_ref(), 0x5555u64);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fip_ref()), 0x1002);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fop_ref()), 0);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fdp_ref()), 0x5555);
}
