// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 FPU の基本四則演算・平方根および超越関数・部分剰余命令の実行テストである。

use crate::harness::{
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

// Covers: REQ-X86-0080 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0074 in=point out=partial obs=indirect oracle=spec ctx=modes:64
// Covers: REQ-X86-0086 in=point out=full obs=direct oracle=spec ctx=modes:64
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

// Covers: REQ-X86-0080 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0074 in=point out=partial obs=indirect oracle=spec ctx=modes:64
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

// Covers: REQ-X86-0080 in=point out=full obs=direct oracle=spec ctx=modes:64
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

// Covers: REQ-X86-0080 in=point out=partial obs=indirect oracle=spec ctx=modes:32
// Covers: REQ-X86-0070 in=point out=partial obs=indirect oracle=spec ctx=modes:32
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

// Covers: REQ-X86-0085 in=point out=partial obs=indirect oracle=spec ctx=modes:32
// Covers: REQ-X86-0077 in=point out=partial obs=indirect oracle=spec ctx=modes:32
// Covers: REQ-X86-0080 in=point out=partial obs=indirect oracle=spec ctx=modes:32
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

// Covers: REQ-X86-0071 in=point out=partial obs=indirect oracle=spec ctx=modes:64
// Covers: REQ-X86-0080 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_fadd_m64_rip_adds_double() {
    // DC 05 FA0F0000 = fadd m64 [rip+0xffa]。1.5 + 2.5 = 4.0。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    x87_seed_valid(&mut env, 0, 0xC000_0000_0000_0000, 0x3FFF); // 1.5
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDC, 0x05, 0xFA, 0x0F, 0x00, 0x00])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &2.5f64.to_le_bytes())
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x4001
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        0x8000_0000_0000_0000
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 0);
}

// Covers: REQ-X86-0075 in=point out=partial obs=indirect oracle=spec ctx=modes:64
// Covers: REQ-X86-0080 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0086 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_fadd_sti_st0_dc_form() {
    // DC C1 = fadd %st(1), %st(0)。ST(1) に 1+3=4 を書き、ST(0) は 3 のまま。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    x87_seed_valid(&mut env, 0, 0xC000_0000_0000_0000, 0x4000); // 3.0
    x87_seed_valid(&mut env, 1, 0x8000_0000_0000_0000, 0x3FFF); // 1.0
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDC, 0xC1])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(1)),
        0x4001
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(1)),
        0x8000_0000_0000_0000
    );
    // ST(0) は不変で TOP も動かない。
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x4000
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        0xC000_0000_0000_0000
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 0);
}

// Covers: REQ-X86-0072 in=point out=partial obs=indirect oracle=spec ctx=modes:64
// Covers: REQ-X86-0081 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_fiadd_m32_converts_and_adds() {
    // DA 05 FA0F0000 = fiadd m32int [rip+0xffa]。1.0 + 7 = 8.0。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    x87_seed_valid(&mut env, 0, 0x8000_0000_0000_0000, 0x3FFF); // 1.0
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDA, 0x05, 0xFA, 0x0F, 0x00, 0x00])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &7i32.to_le_bytes())
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x4002
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        0x8000_0000_0000_0000
    );
}

// Covers: REQ-X86-0073 in=point out=partial obs=indirect oracle=spec ctx=modes:64
// Covers: REQ-X86-0081 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_fiadd_m16_converts_and_adds() {
    // DE 05 FA0F0000 = fiadd m16int [rip+0xffa]。3.0 + (-2) = 1.0。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    x87_seed_valid(&mut env, 0, 0xC000_0000_0000_0000, 0x4000); // 3.0
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDE, 0x05, 0xFA, 0x0F, 0x00, 0x00])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &(-2i16).to_le_bytes())
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x3FFF
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        0x8000_0000_0000_0000
    );
}

// Covers: REQ-X86-0085 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0076 in=point out=partial obs=indirect oracle=spec ctx=modes:64
// Covers: REQ-X86-0077 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_faddp_pop_marks_empty_and_increments_top() {
    // DE C1 = faddp。ST(1) に 1.5+2.5=4.0 を残し、旧 ST(0) の物理レジスタは
    // empty(3) になり TOP は 0 から 1 へ進む。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    x87_seed_valid(&mut env, 0, 0xA000_0000_0000_0000, 0x4000); // 2.5
    x87_seed_valid(&mut env, 1, 0xC000_0000_0000_0000, 0x3FFF); // 1.5
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDE, 0xC1])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 1);
    // 旧 ST(0)（物理 0）の tag は empty。結果の物理 1 は 4.0 で valid。
    assert_eq!(x87_tag(&mut env, 0), 3);
    assert_eq!(x87_tag(&mut env, 1), 0);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(1)),
        0x4001
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(1)),
        0x8000_0000_0000_0000
    );
}
