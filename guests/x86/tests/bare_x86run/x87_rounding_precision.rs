// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 FPU の FCW 精度制御・丸めモード・非正規化数演算および指数スケーリングの実行テストである。

use crate::harness::{X64Exit, bare_x86_env, x87_recalc_tag, x87_seed_valid};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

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
