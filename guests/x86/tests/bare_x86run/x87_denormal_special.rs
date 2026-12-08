// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 FPU の非正規化数・NaN／無限大伝搬・丸めおよび精度例外の実行テストである。

use crate::harness::{X64Exit, bare_x86_env, x87_recalc_tag, x87_seed_valid};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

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
