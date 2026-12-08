// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 FPU の空スタック・スタック溢れ・数値例外・非正規化ロードおよび MMX タグ更新の実行テストである。

use crate::harness::{X64Exit, bare_x86_env, run32, x87_recalc_tag, x87_seed_valid, x87_tag};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

#[test]
fn run_x87_fbstp_empty_source_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u16, [u8; 10]) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(3).state(), 0x2000);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xDF, 0x33])
            .unwrap(); // fbstp tbyte [rbx]
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        let mut buf = [0u8; 10];
        env.backend
            .mem
            .read(VirtAddr(0x2000), &mut buf, polyisa_mem::Access::DATA_LE)
            .unwrap();
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            buf,
        )
    }
    let (fsw, top, mem) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!(
        (top, mem),
        (
            1,
            [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0xFF, 0xFF]
        )
    );
    let (fsw, top, mem) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!((top, mem), (0, [0; 10]));
}

#[test]
fn run_x87_fbstp_fractional_sets_pe() {
    // 42.5 は整数部へ丸めると inexact。PE が立つ。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(3).state(), 0x2100);
    // 42.5 = 1.010101b * 2^5。exp=0x4004, sig=0xA800000000000000。
    let mut v42_5 = [0u8; 10];
    v42_5[..8].copy_from_slice(&0xAA00000000000000u64.to_le_bytes());
    v42_5[8..].copy_from_slice(&0x4004u16.to_le_bytes());
    env.backend.mem.write(VirtAddr(0x2000), &v42_5).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0xDB, 0x2B, // fld tbyte [rbx]  (rbx=0x2100 ではないので修正)
            ],
        )
        .unwrap();
    // rbx を値のある 0x2000 へ向け直す
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0xDB, 0x2B, // fld tbyte [rbx]
                0xDF, 0x35, 0xF8, 0x10, 0x00, 0x00, // fbstp tbyte [0x2100] (rip 相対)
            ],
        )
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_ne!(fsw & 0x20, 0, "fractional 入力で PE が立つ");
    assert_eq!(fsw & 1, 0, "42.5 は IE にならない");
    // BCD 出力は 42。
    let mut buf = [0u8; 10];
    env.backend
        .mem
        .read(VirtAddr(0x2100), &mut buf, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(buf[0], 0x42, "nearest-even で 42");
    assert!(buf[1..9].iter().all(|b| *b == 0));
}

#[test]
fn run_x87_fbstp_out_of_range_masked_and_unmasked() {
    // 2^63 は int64 の範囲外で IE。masked では indefinite+pop、
    // unmasked では store/pop 抑止。
    fn once(fcw: u16) -> (u16, u16, [u8; 10]) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        // 2^63: exp=0x403E, sig=0x8000000000000000。
        let mut v = [0u8; 10];
        v[..8].copy_from_slice(&0x8000000000000000u64.to_le_bytes());
        v[8..].copy_from_slice(&0x403Eu16.to_le_bytes());
        env.backend.mem.write(VirtAddr(0x2000), &v).unwrap();
        env.backend.set(Gpr(3).state(), 0x2000);
        env.backend
            .mem
            .write(
                VirtAddr(0x1000),
                &[
                    0xDB, 0x2B, // fld tbyte [rbx]
                    0xDF, 0x35, 0xF8, 0x10, 0x00, 0x00, // fbstp tbyte [0x2100] (rip 相対)
                ],
            )
            .unwrap();
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
        let mut buf = [0u8; 10];
        env.backend
            .mem
            .read(VirtAddr(0x2100), &mut buf, polyisa_mem::Access::DATA_LE)
            .unwrap();
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            buf,
        )
    }
    // masked (IM=1): indefinite を書き pop する。
    // fld で top は 0→7 へ進み、pop で 7→0 へ戻る。
    let (fsw, top, mem) = once(0x037F);
    assert_ne!(fsw & 1, 0, "IE が立つ");
    assert_eq!(fsw & 0x8080, 0, "masked では ES/B が立たない");
    assert_eq!(top, 0, "fld の push を pop が相殺する");
    assert_eq!(
        mem,
        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0xFF, 0xFF],
        "BCD indefinite"
    );
    // unmasked (IM=0): store/pop を抑止し ES/B が立つ。
    let (fsw, top, mem) = once(0x037E);
    assert_ne!(fsw & 1, 0, "IE が立つ");
    assert_ne!(fsw & 0x80, 0, "unmasked で ES が立つ");
    assert_eq!(top, 7, "fld の push だけが残り pop しない");
    assert_eq!(mem, [0; 10], "store しない");
}

#[test]
fn run_x87_fistp_empty_source_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u16, u32) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .map(VirtAddr(0x2000), 1, Perms(Perms::R.0 | Perms::W.0))
            .unwrap();
        env.backend.set(Gpr(3).state(), 0x2000);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xDB, 0x1B])
            .unwrap(); // fistp dword [rbx]
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        let mut buf = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x2000), &mut buf, polyisa_mem::Access::DATA_LE)
            .unwrap();
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            u32::from_le_bytes(buf),
        )
    }
    let (fsw, top, mem) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!((top, mem), (1, 0x8000_0000));
    let (fsw, top, mem) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!((top, mem), (0, 0));
}

#[test]
fn run_x87_fstp_m64_empty_source_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u16, u64) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(3).state(), 0x2000);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xDD, 0x1B])
            .unwrap(); // fstp qword [rbx]
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        let mut buf = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x2000), &mut buf, polyisa_mem::Access::DATA_LE)
            .unwrap();
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            u64::from_le_bytes(buf),
        )
    }
    let (fsw, top, mem) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!((top, mem), (1, 0xfff8_0000_0000_0000));
    let (fsw, top, mem) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!((top, mem), (0, 0));
}

#[test]
fn run_x87_fstp_m80_empty_source_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u16, [u8; 10]) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(3).state(), 0x2000);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xDB, 0x3B])
            .unwrap(); // fstp tbyte [rbx]
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        let mut buf = [0u8; 10];
        env.backend
            .mem
            .read(VirtAddr(0x2000), &mut buf, polyisa_mem::Access::DATA_LE)
            .unwrap();
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            buf,
        )
    }
    let indefinite = [0, 0, 0, 0, 0, 0, 0, 0xC0, 0xFF, 0xFF];
    let (fsw, top, mem) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!((top, mem), (1, indefinite));
    let (fsw, top, mem) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!((top, mem), (0, [0; 10]));
}

#[test]
fn run_x87_fstp_st_empty_source_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u16, u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xDD, 0xD9])
            .unwrap(); // fstp st(1)
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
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
fn run_x87_binary_empty_source_masked_and_unmasked() {
    fn once(opcode: u8, fcw: u16) -> (u16, u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, opcode])
            .unwrap();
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
    // FPREM と FSCALE。ST(1) が empty なので masked では ST(0)=indefinite。
    for opcode in [0xF8, 0xFD] {
        let (fsw, sig, exp) = once(opcode, 0x037F);
        assert_eq!(fsw & 0x241, 0x41, "opcode {opcode:#x}");
        assert_eq!(fsw & 0x8080, 0, "opcode {opcode:#x}");
        assert_eq!(
            (sig, exp),
            (0xC000_0000_0000_0000, 0xFFFF),
            "opcode {opcode:#x}"
        );
        let (fsw, sig, exp) = once(opcode, 0x037E);
        assert_eq!(fsw & 0x82C1, 0x80C1, "opcode {opcode:#x}");
        assert_eq!(
            (sig, exp),
            (0x8000_0000_0000_0000, 0x3FFF),
            "opcode {opcode:#x}"
        );
    }
}

#[test]
fn run_x87_unary_empty_operand_masked_and_unmasked() {
    fn once(opcode: u8, fcw: u16) -> (u16, u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, opcode])
            .unwrap();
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
    for opcode in [0xFA, 0xFC] {
        let (fsw, sig, exp) = once(opcode, 0x037F);
        assert_eq!(fsw & 0x241, 0x41, "opcode {opcode:#x}");
        assert_eq!(fsw & 0x8080, 0, "opcode {opcode:#x}");
        assert_eq!(
            (sig, exp),
            (0xC000_0000_0000_0000, 0xFFFF),
            "opcode {opcode:#x}"
        );
        let (fsw, sig, exp) = once(opcode, 0x037E);
        assert_eq!(fsw & 0x82C1, 0x80C1, "opcode {opcode:#x}");
        assert_eq!((sig, exp), (0, 0), "opcode {opcode:#x}");
    }
}

#[test]
fn run_x87_fxch_empty_source_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u64, u16, u64, u16, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xC9])
            .unwrap(); // fxch st(1)
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        x87_seed_valid(&mut env, 0, 0xC000_0000_0000_0000, 0x4000);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(1)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(1)),
            x87_tag(&mut env, 0),
            x87_tag(&mut env, 1),
        )
    }
    // empty だった ST(1) に indefinite を入れてから交換する。
    let (fsw, sig0, exp0, sig1, exp1, tag0, tag1) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!((sig0, exp0), (0xC000_0000_0000_0000, 0xFFFF));
    assert_eq!((sig1, exp1), (0xC000_0000_0000_0000, 0x4000));
    assert_eq!((tag0, tag1), (2, 0));
    // unmasked では交換しない。
    let (fsw, sig0, exp0, sig1, exp1, tag0, tag1) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!((sig0, exp0), (0xC000_0000_0000_0000, 0x4000));
    assert_eq!((sig1, exp1), (0, 0));
    assert_eq!((tag0, tag1), (0, 3));
}

#[test]
fn run_x87_fcomp_empty_source_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0xD9])
            .unwrap(); // fcomp st(1)
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        x87_seed_valid(&mut env, 0, 0x8000_0000_0000_0000, 0x3FFF);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
        )
    }
    // masked #IS では unordered (C3=C2=C0=1) を置いて pop する。
    let (fsw, top) = once(0x037F);
    assert_eq!(fsw & 0x4541, 0x4541);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!(top, 1);
    // unmasked では C ビットと TOP を変えない。
    let (fsw, top) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!(fsw & 0x4500, 0);
    assert_eq!(top, 0);
}

#[test]
fn run_x87_fcom_fucom_nan_invalid_and_unmasked_commit() {
    fn once(opcode1: u8, sig1: u64, exp1: u16, fcw: u16) -> (u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        x87_seed_valid(&mut env, 0, 0x8000_0000_0000_0000, 0x3FFF);
        x87_seed_valid(&mut env, 1, sig1, exp1);
        // C0 を事前に立て、unmasked invalid で比較結果が上書き
        // されないことを見る。
        env.backend.set(polyisa_guest_x86::sem::fsw_ref(), 0x0100);
        let modrm = if opcode1 == 0xD8 { 0xD1 } else { 0xE1 };
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[opcode1, modrm])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
        )
    }
    let qnan = (0xC000_0000_0000_0001u64, 0x7FFFu16);
    let snan = (0x8000_0000_0000_0001u64, 0x7FFFu16);
    // D8 E0+i は FCOM。QNaN でも #IA。masked では unordered の
    // C3/C2/C0 を commit する。
    let (fsw, _) = once(0xD8, qnan.0, qnan.1, 0x037F);
    assert_ne!(fsw & 1, 0, "IE");
    assert_eq!(fsw & 0x8080, 0, "masked ES/B");
    assert_eq!(fsw & 0x4500, 0x4500, "unordered C bits");
    // unmasked では IE/ES/B は立つが、事前の C0 以外の C ビットは
    // 変えない。
    let (fsw, _) = once(0xD8, qnan.0, qnan.1, 0x037E);
    assert_eq!(fsw & 0x8081, 0x8081);
    assert_eq!(fsw & 0x4500, 0x0100);
    // DD E0+i は FUCOM。QNaN では #IA を立てないが unordered にはなる。
    let (fsw, _) = once(0xDD, qnan.0, qnan.1, 0x037F);
    assert_eq!(fsw & 1, 0, "QNaN FUCOM IE");
    assert_eq!(fsw & 0x4500, 0x4500);
    // FUCOM でも SNaN は #IA。unmasked では commit しない。
    let (fsw, _) = once(0xDD, snan.0, snan.1, 0x037E);
    assert_eq!(fsw & 0x8081, 0x8081);
    assert_eq!(fsw & 0x4500, 0x0100);
}

#[test]
fn run_x87_fcomi_fucomi_nan_invalid_rules() {
    fn once(modrm: u8, sig1: u64, exp1: u16, fcw: u16) -> (u32, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(4).state(), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        x87_seed_valid(&mut env, 0, 0x8000_0000_0000_0000, 0x3FFF);
        x87_seed_valid(&mut env, 1, sig1, exp1);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xDB, modrm])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::eflags_ref()),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
        )
    }
    let qnan = (0xC000_0000_0000_0001u64, 0x7FFFu16);
    let snan = (0x8000_0000_0000_0001u64, 0x7FFFu16);
    // DB F1=FCOMI。QNaN でも #IA。masked では ZF/PF/CF=111。
    let (fl, fsw) = once(0xF1, qnan.0, qnan.1, 0x037F);
    assert_eq!(fl & 0x45, 0x45);
    assert_ne!(fsw & 1, 0);
    // unmasked では EFLAGS を更新しない。
    let (fl, fsw) = once(0xF1, qnan.0, qnan.1, 0x037E);
    assert_eq!(fl & 0x45, 0);
    assert_eq!(fsw & 0x8081, 0x8081);
    // DB E9=FUCOMI。QNaN では #IA なしで unordered、SNaN では #IA。
    let (fl, fsw) = once(0xE9, qnan.0, qnan.1, 0x037F);
    assert_eq!(fl & 0x45, 0x45);
    assert_eq!(fsw & 1, 0);
    let (fl, fsw) = once(0xE9, snan.0, snan.1, 0x037E);
    assert_eq!(fl & 0x45, 0);
    assert_eq!(fsw & 0x8081, 0x8081);
}

#[test]
fn run_x87_push_overflow_sets_sf_c1_and_loads_indefinite() {
    fn once(fcw: u16) -> (u16, u16, u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend
            .set(polyisa_guest_x86::sem::fsw_ref(), 1u16 << 9);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend
            .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
        let mut prog = Vec::new();
        for _ in 0..9 {
            prog.extend_from_slice(&[0xD9, 0xE8]); // fld1
        }
        env.backend.mem.write(VirtAddr(0x1000), &prog).unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 9, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1012 });
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(7)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(7)),
        )
    }
    // IE(bit0)+SF(bit6)+C1(bit9)。masked overflow では 9 個目も
    // TOP を進め、QNaN floating-point indefinite を置く。
    let (fsw, top, sig, exp) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x241);
    assert_eq!(top, 7);
    assert_eq!(sig, 0xC000_0000_0000_0000);
    assert_eq!(exp, 0xFFFF);
    // unmasked overflow では TOP とレジスタを変えない。ES/B は立つ。
    let (fsw, top, sig, exp) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x82C1);
    assert_eq!(top, 0);
    assert_eq!(sig, 0x8000_0000_0000_0000);
    assert_eq!(exp, 0x3FFF);
}

#[test]
fn run_x87_fld_st_underflow_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u16, u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD9, 0xC0])
            .unwrap(); // fld st(0)
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend
            .set(polyisa_guest_x86::sem::fsw_ref(), 1u16 << 9);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            env.backend.get(polyisa_guest_x86::sem::st_sig_ref(7)),
            env.backend.get(polyisa_guest_x86::sem::st_exp_ref(7)),
            x87_tag(&mut env, 7),
        )
    }
    let (fsw, top, sig, exp, tag7) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!(top, 7);
    assert_eq!((sig, exp), (0xC000_0000_0000_0000, 0xFFFF));
    assert_eq!(tag7, 2);
    let (fsw, top, sig, exp, tag7) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!(fsw & (1 << 9), 0);
    assert_eq!(top, 0);
    assert_eq!((sig, exp), (0, 0));
    assert_eq!(tag7, 3);
}

#[test]
fn run_x87_fstp_m64_underflow_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u16, u64) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xDD, 0x1B])
            .unwrap(); // fstp qword [rbx]
        env.backend
            .mem
            .write(VirtAddr(0x2000), &0x1122_3344_5566_7788u64.to_le_bytes())
            .unwrap();
        env.backend.set(Gpr(3).state(), 0x2000);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        let mut mem = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x2000), &mut mem, polyisa_mem::Access::DATA_LE)
            .unwrap();
        (
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
            u64::from_le_bytes(mem),
        )
    }
    let (fsw, top, mem) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!(top, 1);
    assert_eq!(mem, 0xFFF8_0000_0000_0000);
    let (fsw, top, mem) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!(fsw & (1 << 9), 0);
    assert_eq!(top, 0);
    assert_eq!(mem, 0x1122_3344_5566_7788);
}

#[test]
fn run_x87_fstp_m64_rounds_by_fcw_and_reports_precision() {
    fn once(fcw: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xDD, 0x1B])
            .unwrap(); // fstp qword [rbx]
        env.backend.set(Gpr(3).state(), 0x2000);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        // 1+2^-53。倍精度では 1.0 と 1+2^-52 の中間。
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0400);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x3FFF);
        x87_recalc_tag(&mut env, 0);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        let mut mem = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x2000), &mut mem, polyisa_mem::Access::DATA_LE)
            .unwrap();
        (
            u64::from_le_bytes(mem),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
        )
    }
    let (mem, fsw, top) = once(0x037F);
    assert_eq!(mem, 0x3FF0_0000_0000_0000);
    assert_ne!(fsw & (1 << 5), 0);
    assert_eq!(top, 1);
    let (mem, _, _) = once(0x0F7F);
    assert_eq!(mem, 0x3FF0_0000_0000_0000);
    let (mem, _, _) = once(0x0B7F);
    assert_eq!(mem, 0x3FF0_0000_0000_0001);
}

#[test]
fn run_x87_fstp_m64_numeric_underflow_masked_and_unmasked() {
    fn once(fcw: u16, exp: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xDD, 0x1B])
            .unwrap(); // fstp qword [rbx]
        env.backend
            .mem
            .write(VirtAddr(0x2000), &0x1122_3344_5566_7788u64.to_le_bytes())
            .unwrap();
        env.backend.set(Gpr(3).state(), 0x2000);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend
            .set(polyisa_guest_x86::sem::fsw_ref(), 1u16 << 9);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        // exponent 0x3BCD は 2^-1074、0x3BCC はその半分 2^-1075。
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0000);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), exp);
        x87_recalc_tag(&mut env, 0);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        let mut mem = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x2000), &mut mem, polyisa_mem::Access::DATA_LE)
            .unwrap();
        (
            u64::from_le_bytes(mem),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
        )
    }
    let (mem, fsw, top) = once(0x037F, 0x3BCD);
    assert_eq!(mem, 1);
    assert_eq!(fsw & ((1 << 4) | (1 << 5)), 0);
    assert_eq!(top, 1);
    let (mem, fsw, top) = once(0x036F, 0x3BCD);
    assert_eq!(mem, 0x1122_3344_5566_7788);
    assert_ne!(fsw & (1 << 4), 0);
    assert_eq!(fsw & (1 << 5), 0);
    assert_eq!(top, 0);
    // 2^-1075 は倍精度へ丸めると inexact tiny。masked では UE+PE を
    // 立てて zero を書く。UM=0 では store/pop を抑止し、規則どおり
    // PE を立てず C1 をクリアする。
    let (mem, fsw, top) = once(0x037F, 0x3BCC);
    assert_eq!(mem, 0);
    assert_ne!(fsw & (1 << 4), 0);
    assert_ne!(fsw & (1 << 5), 0);
    assert_eq!(top, 1);
    let (mem, fsw, top) = once(0x036F, 0x3BCC);
    assert_eq!(mem, 0x1122_3344_5566_7788);
    assert_ne!(fsw & (1 << 4), 0);
    assert_eq!(fsw & (1 << 5), 0);
    assert_eq!(fsw & (1 << 9), 0);
    assert_eq!(top, 0);
}

#[test]
fn run_x87_fstp_m64_numeric_overflow_masked_and_unmasked() {
    fn once(fcw: u16) -> (u64, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xDD, 0x1B])
            .unwrap(); // fstp qword [rbx]
        env.backend
            .mem
            .write(VirtAddr(0x2000), &0x1122_3344_5566_7788u64.to_le_bytes())
            .unwrap();
        env.backend.set(Gpr(3).state(), 0x2000);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend
            .set(polyisa_guest_x86::sem::fsw_ref(), 1u16 << 9);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        // 2^1024 は倍精度の有限範囲を超える。
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0000);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x43FF);
        x87_recalc_tag(&mut env, 0);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        let mut mem = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x2000), &mut mem, polyisa_mem::Access::DATA_LE)
            .unwrap();
        (
            u64::from_le_bytes(mem),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
        )
    }
    let (mem, fsw, top) = once(0x037F);
    assert_eq!(mem, 0x7FF0_0000_0000_0000);
    assert_ne!(fsw & (1 << 3), 0);
    assert_ne!(fsw & (1 << 5), 0);
    assert_eq!(top, 1);
    let (mem, fsw, top) = once(0x0377);
    assert_eq!(mem, 0x1122_3344_5566_7788);
    assert_ne!(fsw & (1 << 3), 0);
    assert_eq!(fsw & (1 << 5), 0);
    assert_eq!(fsw & (1 << 9), 0);
    assert_eq!(top, 0);
}

#[test]
fn run_x87_fistp_m32_invalid_masked_and_unmasked() {
    fn once(fcw: u16, op0: u8, op1: u8) -> (u32, u16, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[op0, op1])
            .unwrap(); // fistp/fisttp dword [rbx]
        env.backend
            .mem
            .write(VirtAddr(0x2000), &0x1122_3344u32.to_le_bytes())
            .unwrap();
        env.backend.set(Gpr(3).state(), 0x2000);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), fcw);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend
            .set(polyisa_guest_x86::sem::st_sig_ref(0), 0x8000_0000_0000_0000);
        env.backend
            .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x7FFF);
        x87_recalc_tag(&mut env, 0);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        let mut mem = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x2000), &mut mem, polyisa_mem::Access::DATA_LE)
            .unwrap();
        (
            u32::from_le_bytes(mem),
            env.backend.get(polyisa_guest_x86::sem::fsw_ref()),
            env.backend.get(polyisa_guest_x86::sem::top_ref()),
        )
    }
    for (op0, op1) in [(0xDB, 0x1B), (0xDB, 0x0B)] {
        let (mem, fsw, top) = once(0x037F, op0, op1);
        assert_eq!(mem, 0x8000_0000);
        assert_ne!(fsw & 1, 0);
        assert_eq!(top, 1);
        let (mem, fsw, top) = once(0x037E, op0, op1);
        assert_eq!(mem, 0x1122_3344);
        assert_ne!(fsw & 1, 0);
        assert_ne!(fsw & 0x8080, 0);
        assert_eq!(top, 0);
    }
}

#[test]
fn run_x87_fstp_m32_underflow_stores_single_indefinite() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0x1B])
        .unwrap(); // fstp dword [rbx]
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend
        .set(polyisa_guest_x86::sem::fsw_ref(), 1u16 << 9);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    let mut mem = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut mem, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u32::from_le_bytes(mem), 0xFFC0_0000);
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 1);
}

#[test]
fn run_x87_fld_denormal_memory_sets_denormal_flag() {
    fn once(op0: u8, bytes: &[u8], want_exp: u16) -> (u16, u64, u16) {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[op0, 0x03])
            .unwrap(); // fld fp [rbx]
        env.backend.mem.write(VirtAddr(0x2000), bytes).unwrap();
        env.backend.set(Gpr(3).state(), 0x2000);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
        let sig: u64 = env.backend.get(polyisa_guest_x86::sem::st_sig_ref(7));
        let exp: u16 = env.backend.get(polyisa_guest_x86::sem::st_exp_ref(7));
        assert_eq!(exp, want_exp);
        (fsw, sig, exp)
    }
    let (fsw, sig, exp) = once(0xD9, &1u32.to_le_bytes(), 0x3F6A);
    assert_eq!(fsw & 0x43, 0x2);
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 0x3F6A));
    let (fsw, sig, exp) = once(0xD9, &0x4000u32.to_le_bytes(), 0x3F78);
    assert_eq!(fsw & 0x43, 0x2);
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 0x3F78));
    let (fsw, sig, exp) = once(0xDD, &1u64.to_le_bytes(), 0x3BCD);
    assert_eq!(fsw & 0x43, 0x2);
    assert_eq!((sig, exp), (0x8000_0000_0000_0000, 0x3BCD));
}

#[test]
fn run_x87_successful_push_clears_c1() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0xE8])
        .unwrap(); // fld1
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend
        .set(polyisa_guest_x86::sem::fsw_ref(), 1u16 << 9);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    assert_eq!(fsw & (1 << 9), 0);
    assert_eq!(fsw & 0x41, 0);
}

#[test]
fn run_mmx_entry_and_emms_update_x87_tags() {
    // FLD1 で x87 スタックを nonempty にしたあと PADDB mm0,mm0 を
    // 実行すると、MMX 遷移で TOP=0・全 tag valid・MM0 に対応する
    // exponent/sign は全 1 になる。EMMS は全 tag を empty に戻す。
    let prog: &[u8] = &[
        0xD9, 0xE8, // fld1
        0x0F, 0xFC, 0xC0, // paddb mm0,mm0
        0x0F, 0x77, // emms
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    let (out, mut env) = run32(prog, 10);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 0);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::ftw_ref()), 0xffff);

    let prog2: &[u8] = &[
        0xD9, 0xE8, // fld1
        0x0F, 0xFC, 0xC0, // paddb mm0,mm0
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    let (out, mut env) = run32(prog2, 10);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 0);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::ftw_ref()), 0);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0xffff
    );
}

#[test]
fn run_x87_fclex_clears_exception_state() {
    // DB E2 = fnclex。例外フラグ・SF/ES/B を落とし、条件コードは残す。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fsw_ref(), 0xFFFF);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDB, 0xE2])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fsw_ref()), 0x7F00);
}
