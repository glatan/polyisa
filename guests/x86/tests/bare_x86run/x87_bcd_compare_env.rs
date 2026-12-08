// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 FPU の比較・BCD 変換・タグ管理および環境保存復元命令の実行テストである（FNSTENV・FSAVE）。

use crate::harness::{
    ExitOne, X64Exit, bare_x86_env, env16, run16m, run32, x87_recalc_tag, x87_tag,
};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

#[test]
fn run_x87_compare_denormal_against_zero() {
    fn once(a_sig: u64, a_exp: u16, b_sig: u64, b_exp: u16) -> (u32, u16) {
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
            .set(polyisa_guest_x86::sem::st_sig_ref(1), b_sig);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(1), b_exp);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xDB, 0xE9]) // fucomi st(0),st(1)
            .unwrap();
        x87_recalc_tag(&mut env, 0);
        x87_recalc_tag(&mut env, 1);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::eflags_ref()),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    // tiny > +0、+0 < tiny、tiny == tiny。指数 0 を零と混同しない。
    let (fl, fsw) = once(1, 0, 0, 0);
    assert_eq!(fl & 0x45, 0, "ZF/PF/CF");
    assert_ne!(fsw & (1 << 1), 0, "DE");
    let (fl, _) = once(0, 0, 1, 0);
    assert_eq!(fl & 0x45, 0x1, "CF");
    let (fl, _) = once(1, 0, 1, 0);
    assert_eq!(fl & 0x45, 0x40, "ZF");
    // -tiny は +0 より小さい。
    let (fl, _) = once(1, 0x8000, 0, 0);
    assert_eq!(fl & 0x45, 0x1, "CF");
}

#[test]
fn run_fisttp_m64_truncates_independent_of_fcw() {
    // DD 4C 24 30 = fisttpq 0x30(%rsp)。ST=1.5、FCW=nearest でも
    // FISTTP は常に切り捨てて 1 を書く。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x3FFF);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 0xC000_0000_0000_0000);
    x87_recalc_tag(&mut env, 0);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDD, 0x4C, 0x24, 0x30])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fcw_ref()), 0x037F);
    assert_ne!(env.backend.get(polyisa_guest_x86::sem::fsw_ref()) & 0x20, 0);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 1);
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut got = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x2030), &mut got, acc)
        .unwrap();
    assert_eq!(u64::from_le_bytes(got), 1);
}

#[test]
fn run_fistp_m64_sibd_honors_rounding() {
    // DF 7C 24 30 = fistpq 0x30(%rsp)。RC に従って整数を書き、ST(0) を捨てる。
    // seq 0x4d0c31 は RC=ゼロ方向。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    fn once(exp: u16, sig: u64, fcw: u16) -> (u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.step(|b| {
            polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2000);
            let cw = b.konst::<polyisa_sem::W16>(fcw);
            b.set(polyisa_guest_x86::sem::fcw_ref(), cw);
            Ok(())
        })
        .unwrap();
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), exp);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(0), sig);
        x87_recalc_tag(&mut env, 0);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xDF, 0x7C, 0x24, 0x30])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 1);
        assert_eq!(x87_tag(&mut env, 0), 3);
        let acc = polyisa_mem::Access {
            endian: polyisa_mem::Endian::Le,
            align: polyisa_mem::Align::Unaligned,
            kind: polyisa_mem::AccessKind::DataRead,
        };
        let mut got = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x2030), &mut got, acc)
            .unwrap();
        (
            u64::from_le_bytes(got),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
        )
    }
    let three = (1u64 << 63) | (1u64 << 62);
    let trunc = 0x037F | 0x0C00;
    assert_eq!(once(0x4000, three, trunc).0, 3);
    assert_eq!(once(0x3FFF, three, trunc).0, 1);
    assert_eq!(once(0xBFFF, three, trunc).0, u64::MAX);
    assert_eq!(once(0x3FFF, three, 0x037F).0, 2);
    assert_eq!(once(0x3FFE, 1u64 << 63, 0x037F).0, 0);
}

#[test]
fn run_fild_m64_sibd_pushes_three() {
    // DF 6C 24 30 = fildq 0x30(%rsp)。3 を載せる。seq 0x4d0c4d。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2030), &3u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDF, 0x6C, 0x24, 0x30])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 7);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(7)),
        0x4000
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(7)),
        (1u64 << 63) | (1u64 << 62)
    );
}

#[test]
fn run_fistp_m16_overflow_sets_invalid_and_stores_indefinite() {
    // DF 1C 24 = fistp word [rsp]。32768.0 は signed 16bit に入らないので
    // IE が立ち、masked response は integer indefinite の 0x8000。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000u32);
    env.backend
        .set(polyisa_guest_x86::sem::fcw_ref(), 0x037Fu16);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), 1u64 << 63);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x400Eu16);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDF, 0x1C, 0x24])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_ne!(env.backend.get(polyisa_guest_x86::sem::fsw_ref()) & 1, 0);
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut got = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut got, acc)
        .unwrap();
    assert_eq!(u16::from_le_bytes(got), 0x8000);
}

#[test]
fn run_x87_fild_fistp() {
    // fild m32 [42]; fistp m64 [dst] → dst = 42。
    let prog: &[u8] = &[
        0xDB, 0x05, 0x00, 0x14, 0x00, 0x00, // fild m32 [0x1400]
        0xDF, 0x3D, 0x08, 0x14, 0x00, 0x00, // fistp m64 [0x1408]
        0x8B, 0x1D, 0x08, 0x14, 0x00, 0x00, // mov ebx,[0x1408]
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let (_o, mut env) = run32(prog, 0);
    env.backend
        .mem
        .write(VirtAddr(0x1400), &42i32.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    let mut sys = ExitOne;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, false);
    assert_eq!(out, Outcome::Exit(42));
}

#[test]
fn run_x87_fucomi_flags() {
    // fld1; fldz; fucomi st(1) → st0(0) < st1(1) → CF=1。setc bl。
    let prog: &[u8] = &[
        0xD9, 0xE8, // fld1
        0xD9, 0xEE, // fldz
        0xDB, 0xE9, // fucomi st(1) → CF=1,ZF=0
        0x0F, 0x92, 0xC3, // setc bl
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(1));
}

#[test]
fn run_fcom_m32_less() {
    // fld [0x2000]=1.0f のあと D8 15 = fcom [0x2004]=2.0f。ST0<2.0 で C0=1。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x3f800000u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2004), &0x40000000u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0xD9, 0x05, 0xFA, 0x0F, 0x00, 0x00, // fld dword [0x2000]
                0xD8, 0x15, 0xF8, 0x0F, 0x00, 0x00, // fcom dword [0x2004]
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x100C });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::fsw_ref()) & 0x4500,
        0x0100
    );
    // FCOM はポップしない。
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 7);
}

#[test]
fn run_fcomp_m64_greater_pops() {
    // fld [0x2000]=3.0 のあと DC 1D = fcomp [0x2008]=1.0。ST0>1.0 で C=0、pop。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x4008_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x3FF0_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0xDD, 0x05, 0xFA, 0x0F, 0x00, 0x00, // fld qword [0x2000]
                0xDC, 0x1D, 0xFC, 0x0F, 0x00, 0x00, // fcomp qword [0x2008]
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x100C });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::fsw_ref()) & 0x4500,
        0
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 0);
}

#[test]
fn run_ficom_m16_equal() {
    // fld [0x2000]=1.0f のあと DE 15 = ficom word [0x2004]=1。等しく C3=1。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x3f800000u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2004), &1i16.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0xD9, 0x05, 0xFA, 0x0F, 0x00, 0x00, // fld dword [0x2000]
                0xDE, 0x15, 0xF8, 0x0F, 0x00, 0x00, // ficom word [0x2004]
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x100C });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::fsw_ref()) & 0x4500,
        0x4000
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 7);
}

#[test]
fn run_ficomp_m16_pops() {
    // fld 1.0 のあと DE 1D = ficomp word [0x2004]=2。ST0<2 で C0=1、pop。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x3f800000u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2004), &2i16.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0xD9, 0x05, 0xFA, 0x0F, 0x00, 0x00, // fld dword [0x2000]
                0xDE, 0x1D, 0xF8, 0x0F, 0x00, 0x00, // ficomp word [0x2004]
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x100C });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::fsw_ref()) & 0x4500,
        0x0100
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 0);
}

#[test]
fn run_fnstsw_m16_stores_top_and_c() {
    // fld 1.0; fcom 2.0 (C0=1); DD 3D = fnstsw [0x2100]。
    // TOP=7 が bit11-13 に載り 0x3800|0x0100=0x3900。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x3f800000u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2004), &0x40000000u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0xD9, 0x05, 0xFA, 0x0F, 0x00, 0x00, // fld dword [0x2000]
                0xD8, 0x15, 0xF8, 0x0F, 0x00, 0x00, // fcom dword [0x2004]
                0xDD, 0x3D, 0xEE, 0x10, 0x00, 0x00, // fnstsw word [0x2100]
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 3, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1012 });
    let mut buf = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x2100), &mut buf, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u16::from_le_bytes(buf), 0x3900);
}

#[test]
fn run_fucomp_st1() {
    // fld 2.0; fld 1.0; DD E9 = fucomp st(1)。ST0=1.0<ST1=2.0 で C0=1、pop。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x4000_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x3FF0_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0xDD, 0x05, 0xFA, 0x0F, 0x00, 0x00, // fld qword [0x2000]
                0xDD, 0x05, 0xFC, 0x0F, 0x00, 0x00, // fld qword [0x2008]
                0xDD, 0xE9, // fucomp st(1)
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 3, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x100E });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::fsw_ref()) & 0x4500,
        0x0100
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 7);
}

#[test]
fn run_fnsave_frstor_roundtrip() {
    // fld 1.0; DD 35 = fsave [0x2100]（top=0 に初期化）; DD 25 = frstor [0x2100]。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x3f800000u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0xD9, 0x05, 0xFA, 0x0F, 0x00, 0x00, // fld dword [0x2000]
                0xDD, 0x35, 0xF4, 0x10, 0x00, 0x00, // fsave [0x2100]
                0xDD, 0x25, 0xEE, 0x10, 0x00, 0x00, // frstor [0x2100]
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x100C });
    // FSAVE 後は初期化: top=0。
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 0);
    let out = run_x86::run_mode(&mut env, 0x100C, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1012 });
    // FRSTOR で top=7、ST(0)=1.0（exp 0x3fff、sig は整数ビットのみ）に戻る。
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 7);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(7)),
        0x3fff
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(7)),
        1u64 << 63
    );
}

#[test]
fn run_fbld_m80() {
    // DF 25 = fbld [0x2000]。パック十進 12345 を積む（top=7、12345=0x3039<<50、exp=0x400C）。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    let bcd: [u8; 10] = [0x45, 0x23, 0x01, 0, 0, 0, 0, 0, 0, 0x00];
    env.backend.mem.write(VirtAddr(0x2000), &bcd).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDF, 0x25, 0xFA, 0x0F, 0x00, 0x00])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 7);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(7)),
        0x400C
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(7)),
        0xC0E4_0000_0000_0000
    );
}

#[test]
fn run_fbld_m80_negative() {
    // 符号バイト 0x80 で -12345。exp の bit15 が立つ。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    let bcd: [u8; 10] = [0x45, 0x23, 0x01, 0, 0, 0, 0, 0, 0, 0x80];
    env.backend.mem.write(VirtAddr(0x2000), &bcd).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDF, 0x25, 0xFA, 0x0F, 0x00, 0x00])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(7)),
        0xC00C
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(7)),
        0xC0E4_0000_0000_0000
    );
}

#[test]
fn run_fbstp_m80() {
    // fld dword [0x2000]=42.0f のあと DF 35 = fbstp [0x2100]。
    // 書き込みは 0x42 0x00*8 0x00。pop で top=0 に戻る。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x4228_0000u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0xD9, 0x05, 0xFA, 0x0F, 0x00, 0x00, // fld dword [0x2000]
                0xDF, 0x35, 0xF4, 0x10, 0x00, 0x00, // fbstp tbyte [0x2100]
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x100C });
    let mut buf = [0xAAu8; 10];
    env.backend
        .mem
        .read(VirtAddr(0x2100), &mut buf, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(buf[0], 0x42);
    assert!(buf[1..10].iter().all(|b| *b == 0));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 0);
}

#[test]
fn run_fnstsw_ax() {
    // fld 1.0; fcom 2.0 (C0=1); DF E0 = fnstsw ax -> AX=0x3900。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x3f800000u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2004), &0x40000000u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0xD9, 0x05, 0xFA, 0x0F, 0x00, 0x00, // fld dword [0x2000]
                0xD8, 0x15, 0xF8, 0x0F, 0x00, 0x00, // fcom dword [0x2004]
                0xDF, 0xE0, // fnstsw ax
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 3, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x100E });
    assert_eq!(env.backend.get(Gpr(0).state()) & 0xFFFF, 0x3900);
}

#[test]
fn run_a2_ftst_fxam() {
    // ftst: 1.0 → C ビット全クリア、0.0 → C3。fxam: 0.0 → Zero(100)=C3、
    // 1.0 → Normal(010)=C2。fsw は fnstsw m16 で退避する。
    let mut prog = vec![
        0xD9, 0x05, 0x40, 0x10, 0x00, 0x00, // fld dword [0x1040]
        0xD9, 0xE4, // ftst
        0xDD, 0x3D, 0x00, 0x20, 0x00, 0x00, // fnstsw word [0x2000]
        0xD9, 0xEE, // fldz
        0xD9, 0xE4, // ftst
        0xDD, 0x3D, 0x02, 0x20, 0x00, 0x00, // fnstsw word [0x2002]
        0xD9, 0xE5, // fxam
        0xDD, 0x3D, 0x04, 0x20, 0x00, 0x00, // fnstsw word [0x2004]
        0xD9, 0xE8, // fld1
        0xD9, 0xE5, // fxam
        0xDD, 0x3D, 0x06, 0x20, 0x00, 0x00, // fnstsw word [0x2006]
        0xD9, 0xE8, // fld1
        0xD9, 0xE0, // fchs → -1.0
        0xD9, 0xE5, // fxam → Normal + sign(C1)
        0xDD, 0x3D, 0x08, 0x20, 0x00, 0x00, // fnstsw word [0x2008]
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    prog.extend_from_slice(&0x3f800000u32.to_le_bytes());
    let (out, env) = run32(&prog, 50);
    assert_eq!(out, Outcome::Exit(0));
    let mut b2 = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut b2, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u16::from_le_bytes(b2) & 0x4700, 0);
    env.backend
        .mem
        .read(VirtAddr(0x2004), &mut b2, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u16::from_le_bytes(b2) & 0x4700, 0x4000);
    env.backend
        .mem
        .read(VirtAddr(0x2004), &mut b2, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u16::from_le_bytes(b2) & 0x4700, 0x4000);
    env.backend
        .mem
        .read(VirtAddr(0x2006), &mut b2, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u16::from_le_bytes(b2) & 0x4700, 0x0400);
    env.backend
        .mem
        .read(VirtAddr(0x2008), &mut b2, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u16::from_le_bytes(b2) & 0x4700, 0x0600);
}

#[test]
fn run_a2_fcompp_fucompp() {
    // 等値の 2 ポップ比較で C3=1。両命令とも top は元に戻る。
    let prog: &[u8] = &[
        0xD9, 0xE8, 0xD9, 0xE8, // fld1; fld1
        0xDE, 0xD9, // fcompp
        0xDD, 0x3D, 0x00, 0x20, 0x00, 0x00, // fnstsw word [0x2000]
        0xD9, 0xE8, 0xD9, 0xE8, 0xDA, 0xE9, // fucompp
        0xDD, 0x3D, 0x02, 0x20, 0x00, 0x00, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    let (out, mut env) = run32(prog, 50);
    assert_eq!(out, Outcome::Exit(0));
    let mut b2 = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut b2, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u16::from_le_bytes(b2) & 0x4700, 0x4000);
    env.backend
        .mem
        .read(VirtAddr(0x2002), &mut b2, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u16::from_le_bytes(b2) & 0x4700, 0x4000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 0);
}

#[test]
fn run_a2_fnstenv_fldenv() {
    // fldcw で区別可能な FCW を設定 → fld1 → fnstenv → finit → fldenv で
    // FCW/FSW/TOP が往復する。fnstenv が書く FSW の TOP ビットは 7<<11。
    let mut prog = vec![
        0xD9, 0x2D, 0x60, 0x10, 0x00, 0x00, // fldcw word [0x1060]
        0xD9, 0xE8, // fld1
        0xD9, 0x35, 0x00, 0x20, 0x00, 0x00, // fnstenv [0x2000]
        0xDB, 0xE3, // finit
        0xD9, 0x25, 0x00, 0x20, 0x00, 0x00, // fldenv [0x2000]
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    prog.resize(0x60, 0x90);
    prog.extend_from_slice(&0x0fffu16.to_le_bytes());
    let (out, mut env) = run32(&prog, 50);
    assert_eq!(out, Outcome::Exit(0));
    let mut b2 = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut b2, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u16::from_le_bytes(b2), 0x0fff);
    env.backend
        .mem
        .read(VirtAddr(0x2004), &mut b2, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u16::from_le_bytes(b2) & 0x3800, 7 << 11);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 7);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fcw_ref()), 0x0fff);
}

#[test]
fn run_a2_fst_sti() {
    // DD D1 = fst st(1): st(1) に st(0) を複製。両方 2.0 になる。
    let mut prog = vec![
        0xDD, 0x05, 0x40, 0x10, 0x00, 0x00, // fld qword [0x1040] = 1.0
        0xDD, 0x05, 0x48, 0x10, 0x00, 0x00, // fld qword [0x1048] = 2.0
        0xDD, 0xD1, // fst st(1)
        0xDD, 0xD8, // fstp st(0)
        0xDD, 0x1D, 0x00, 0x20, 0x00, 0x00, // fstp qword [0x2000]
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    prog.extend_from_slice(&1.0f64.to_bits().to_le_bytes());
    prog.extend_from_slice(&2.0f64.to_bits().to_le_bytes());
    let (out, env) = run32(&prog, 50);
    assert_eq!(out, Outcome::Exit(0));
    let mut b8 = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut b8, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(f64::from_bits(u64::from_le_bytes(b8)), 2.0);
}

#[test]
fn run16_x87_fnstenv_real16_layout() {
    // 16-bit real-address mode format（SDM Figure 8-12）。
    // FLD m32 は non-control で FIP/FDP を残す。例外がないので FOP は変わらず、FNSTENV は 14 バイト形式を書く。
    let prog: &[u8] = &[
        0xD9, 0x06, 0x00, 0x30, // fld dword [0x3000] @0x1000
        0xD9, 0x36, 0x00, 0x20, // fnstenv [0x2000]  @0x1004
    ];
    let mut env = env16(prog, 0x1000);
    let out = run16m(&mut env, 0x1000, "x86_64", 2);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let h16 = |a: u64| {
        let mut b = [0u8; 2];
        env.backend.mem.read(VirtAddr(a), &mut b, acc).unwrap();
        u16::from_le_bytes(b)
    };
    assert_eq!(h16(0x2006), 0x1000, "FIP[15:0]");
    assert_eq!(h16(0x2008), 0, "FIP[19:16]=0、例外なしでは FOP は残る");
    assert_eq!(h16(0x200a), 0x3000, "FDP[15:0]");
    assert_eq!(h16(0x200c), 0, "FDP[19:16] と予約 bits");
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fip_ref()), 0x1000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fdp_ref()), 0x3000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fop_ref()), 0);
}

#[test]
fn run16_x87_fnstenv_real32_layout() {
    // operand-size override 付き FNSTENV は 32-bit real-address mode format
    // （SDM Figure 8-10）を書く。
    let prog: &[u8] = &[
        0xD9, 0x06, 0x00, 0x30, // fld dword [0x3000] @0x1000
        0x66, 0xD9, 0x36, 0x00, 0x20, // fnstenv [0x2000] @0x1004
    ];
    let mut env = env16(prog, 0x1000);
    let out = run16m(&mut env, 0x1000, "x86_64", 2);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1009 });
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let h16 = |a: u64| {
        let mut b = [0u8; 2];
        env.backend.mem.read(VirtAddr(a), &mut b, acc).unwrap();
        u16::from_le_bytes(b)
    };
    assert_eq!(h16(0x2000), 0, "FCW 初期値");
    assert_eq!(h16(0x2002), 0, "FCW 上位予約");
    assert_eq!(h16(0x200c), 0x1000, "FIP[15:0]");
    assert_eq!(h16(0x200e), 0, "FIP low word の上位予約");
    assert_eq!(h16(0x2010), 0, "例外なしでは FOP は残る");
    assert_eq!(h16(0x2012), 0, "FIP[31:16] の低位 12bit");
    assert_eq!(h16(0x2014), 0x3000, "FDP[15:0]");
    assert_eq!(h16(0x2016), 0, "FDP low word の上位予約");
    assert_eq!(h16(0x2018), 0, "予約 low half");
    assert_eq!(h16(0x201a), 0, "FDP[31:16] の低位 12bit");
}

#[test]
fn run16_x87_fnsave_real16_data_offset() {
    // 14 バイト環境の直後（+14）から ST image が始まる。
    let prog: &[u8] = &[
        0xD9, 0x06, 0x00, 0x30, // fld dword [0x3000]
        0xDD, 0x36, 0x00, 0x20, // fnsave [0x2000]
    ];
    let mut env = env16(prog, 0x1000);
    env.backend
        .mem
        .write(VirtAddr(0x3000), &0x3f800000u32.to_le_bytes())
        .unwrap();
    let out = run16m(&mut env, 0x1000, "x86_64", 2);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let mut image = [0u8; 10];
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    env.backend
        .mem
        .read(VirtAddr(0x200e), &mut image, acc)
        .unwrap();
    assert_eq!(&image[..8], &(1u64 << 63).to_le_bytes());
    assert_eq!(&image[8..], &0x3fffu16.to_le_bytes());
}

#[test]
fn run_x87_fnstenv_protected16_layout() {
    // 32 ビット保護モードで 66 を付けた FNSTENVは 16-bit protected format
    // （SDM Figure 8-11）を書く。FOP はこの形式に無い。
    let prog: &[u8] = &[
        0xD9, 0x05, 0x00, 0x30, 0x00, 0x00, // fld dword [0x3000] @0x1000
        0x66, 0xD9, 0x35, 0x00, 0x20, 0x00, 0x00, // fnstenv [0x2000]
    ];
    let (out, mut env) = run32(prog, 2);
    assert_eq!(out, Outcome::StepLimit { pc: 0x100d });
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut b = [0u8; 2];
    let mut h16 = |a: u64, env: &mut BareEnv| {
        env.backend.mem.read(VirtAddr(a), &mut b, acc).unwrap();
        u16::from_le_bytes(b)
    };
    assert_eq!(h16(0x2006, &mut env), 0x1000, "FIP low16");
    assert_eq!(h16(0x200a, &mut env), 0x3000, "FDP low16");
}

#[test]
fn run_x87_tags_distinguish_zero_valid_and_empty() {
    // FLD1; FLDZ で physical7=valid(1.0)、physical6=zero(+0.0)。
    // FNSTENV は full tag、FXSAVE は abridged tag を書く。データ領域は論理順。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    let prog: &[u8] = &[
        0x48, 0xBB, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2000
        0xD9, 0xE8, // fld1
        0xD9, 0xEE, // fldz
        0xD9, 0x33, // fnstenv [rbx]
        0x48, 0x83, 0xC3, 0x40, // add rbx,0x40
        0x0F, 0xAE, 0x03, // fxsave [rbx]
        0xDD, 0xD8, // fstp st(0)
        0x48, 0x83, 0xC3, 0x40, // add rbx,0x40
        0x0F, 0xAE, 0x03, // fxsave [rbx]
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 9, true);
    assert_eq!(
        out,
        Outcome::StepLimit {
            pc: 0x1000 + prog.len() as u64
        }
    );
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut h = [0u8; 2];
    env.backend.mem.read(VirtAddr(0x2008), &mut h, acc).unwrap();
    assert_eq!(u16::from_le_bytes(h), 0x1fff, "full tag: valid/zero/empty");
    let mut fx = [0u8; 0x60];
    env.backend
        .mem
        .read(VirtAddr(0x2040), &mut fx, acc)
        .unwrap();
    assert_eq!(fx[4], 0xc0, "abridged tag: physical6/7 nonempty");
    let q = |i: usize| u64::from_le_bytes(fx[i..i + 8].try_into().unwrap());
    let wh = |i: usize| u16::from_le_bytes(fx[i..i + 2].try_into().unwrap());
    assert_eq!((q(32), wh(40)), (0, 0), "logical ST(0)=+0.0");
    assert_eq!(
        (q(48), wh(56)),
        (0x8000_0000_0000_0000, 0x3fff),
        "logical ST(1)=1.0"
    );
    env.backend
        .mem
        .read(VirtAddr(0x2084), &mut h[..1], acc)
        .unwrap();
    assert_eq!(h[0], 0x80, "pop は zero だけを empty にする");
}

#[test]
fn run_x87_last_instruction_pointers_update_and_save() {
    // FLD/FSTP は non-control なので FIP/FDP を更新する。例外がないので FOP は残る。
    // 後の FLDCW/FXSAVE は control/state-save 側なので last instruction
    // record を書き換えない。FNOP 自体も non-control として記録されるが、
    // この列では後続の FSTP が最終記録になる。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    let prog: &[u8] = &[
        0x48, 0xBB, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2000
        0xDD, 0x03, // fld qword [rbx]         @0x100a
        0xD9, 0xD0, // fnop                   @0x100c
        0xDD, 0x1B, // fstp qword [rbx]       @0x100e
        0xD9, 0x2B, // fldcw [rbx]            @0x1010
        0x0F, 0xAE, 0x43, 0x40, // fxsave [rbx+0x40] @0x1012
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::fop_ref(), 0x0123u16);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 6, true);
    assert_eq!(
        out,
        Outcome::StepLimit {
            pc: 0x1000 + prog.len() as u64
        }
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fip_ref()), 0x100e);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fop_ref()), 0x0123);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fdp_ref()), 0x2000);
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut fx = [0u8; 24];
    env.backend
        .mem
        .read(VirtAddr(0x2040), &mut fx, acc)
        .unwrap();
    let q = |i: usize| u64::from_le_bytes(fx[i..i + 8].try_into().unwrap());
    let h = |i: usize| u16::from_le_bytes(fx[i..i + 2].try_into().unwrap());
    assert_eq!(h(6), 0x0123, "例外なしでは FXSAVE FOP は残る");
    assert_eq!(q(8), 0x100e, "FXSAVE FIP");
    assert_eq!(q(16), 0x2000, "FXSAVE FDP");
}

#[test]
fn run_x87_fnop_updates_last_instruction_pointer() {
    // FNOP はデータレジスタを変えないが、SDM Vol.2 FNOP の記述どおり
    // FPU instruction pointer は FNOP 自身へ更新する。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0xE8, 0xD9, 0xD0])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fip_ref()), 0x1002);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fop_ref()), 0);
}

#[test]
fn run_x87_fldenv_restores_instruction_pointers() {
    // 32 ビット保護モード環境形式: FIP=+12、FCS=+16、FOP=+18、
    // FDP=+20、FDS=+24。FLDENV 自体は last pointer を更新しない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x200c), &0x1234_5678u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0x001bu16.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2012), &0x0123u16.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2014), &0x2345_6789u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2018), &0x002bu16.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xBB, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xD9, 0x23, // fldenv [rbx]
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(
        out,
        Outcome::StepLimit {
            pc: 0x1000 + prog.len() as u64
        }
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::fip_ref()),
        0x1234_5678
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fcs_ref()), 0x001b);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fop_ref()), 0x0123);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::fdp_ref()),
        0x2345_6789
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fds_ref()), 0x002b);
}

#[test]
fn run_x87_fldenv_recomputes_nonzero_tag_from_data() {
    // FLDENV image の slot0 は valid(00) と書かれていても、実データが
    // +0.0 なら内部 tag は zero(01) へ再計算される。形式は 32 ビット
    // 保護モードの 28 バイト環境。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0xfffcu16.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xBB, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2000
        0xD9, 0x23, // fldenv [rbx]
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(
        out,
        Outcome::StepLimit {
            pc: 0x1000 + prog.len() as u64
        }
    );
    assert_eq!(x87_tag(&mut env, 0), 1);
    for slot in 1..8 {
        assert_eq!(x87_tag(&mut env, slot), 3);
    }
}

#[test]
fn run_x87_fsave_frstor_restores_tags_and_logical_order() {
    // FLD1; FLDZ のあと FNSAVE/FRSTOR。論理 ST(0)=+0、ST(1)=1.0、
    // physical6=zero、physical7=valid へ戻る。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    let prog: &[u8] = &[
        0x48, 0xBB, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2000
        0xD9, 0xE8, // fld1
        0xD9, 0xEE, // fldz
        0xDD, 0x33, // fnsave [rbx]
        0xDD, 0x23, // frstor [rbx]
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 5, true);
    assert_eq!(
        out,
        Outcome::StepLimit {
            pc: 0x1000 + prog.len() as u64
        }
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 6);
    assert_eq!(x87_tag(&mut env, 6), 1, "physical6 は zero");
    assert_eq!(x87_tag(&mut env, 7), 0, "physical7 は valid");
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::st_sig_ref(6)), 0);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::st_exp_ref(6)), 0);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(7)),
        0x8000_0000_0000_0000
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(7)),
        0x3fff
    );
}
