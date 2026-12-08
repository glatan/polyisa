// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 FPU のスタック転送・メモリロード／ストア・交換および制御語命令の実行テストである。

use crate::harness::{X64Exit, bare_x86_env, x87_recalc_tag, x87_seed_valid, x87_tag};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

#[test]
fn run_fnstcw_mem8() {
    // run 経由で D9 7D C6 (FNSTCW -0x3a(%rbp)) を回す。seq の停止点 0x476e4a に対応。
    // RBP=0x2000、fcw=0x037F -> [0x1FC6]=0x037F になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(5).state(), 0x2000);
    env.step(|b| {
        let v = b.konst::<polyisa_sem::W16>(0x037F);
        b.set(polyisa_guest_x86::sem::fcw_ref(), v);
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0xD9, 0x7D, 0xC6, // fnstcw -0x3a(%rbp)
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
            VirtAddr(0x1FC6),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(back), 0x037F);
}

#[test]
fn run_fld_m32_rip_pushes_one() {
    // D9 05 FA 0F 00 00 = flds 0xffa(%rip)。次の RIP 0x1006 から 0x2000 の 1.0。
    // 80ビットは指数 0x3fff、仮数の整数ビットだけ。seq 0x402335。
    // Ref: SPEC-X86-INTEL-SDM (v093).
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
        .write(VirtAddr(0x1000), &[0xD9, 0x05, 0xFA, 0x0F, 0x00, 0x00])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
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
fn run_fstp_st0_pops() {
    // D9 05 … のあと DD D8。1.0 を載せて FSTP ST(0) すると空に戻る。seq 0x4024ee。
    // Ref: SPEC-X86-INTEL-SDM (v093).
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
            &[0xD9, 0x05, 0xFA, 0x0F, 0x00, 0x00, 0xDD, 0xD8],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 0);
    assert_eq!(x87_tag(&mut env, 7), 3);
}

#[test]
fn run_fild_m32_sibd_pushes_three() {
    // DB 44 24 20 = fildl 0x20(%rsp)。3 は 1.1 * 2^1。seq 0x4018bc。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2020), &3u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x2000u32);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDB, 0x44, 0x24, 0x20])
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
fn run_fild_m64_sib_pushes_2_pow_40() {
    // DF 2C 24 = fildq (%rsp)。2^40 は指数 16423、仮数は整数ビットだけ。seq 0x4018c4。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &(1u64 << 40).to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x2000u32);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDF, 0x2C, 0x24])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 7);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(7)),
        16423
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(7)),
        1u64 << 63
    );
}

#[test]
fn run_fstp_m64_sibd_stores_three() {
    // DD 5C 24 08 = fstpl 0x8(%rsp)。3.0 を倍精度で書いて ST(0) を捨てる。seq 0x4d3169。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000u32);
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x4000u16);
    env.backend.set(
        polyisa_guest_x86::sem::st_sig_ref(0),
        (1u64 << 63) | (1u64 << 62),
    );
    x87_seed_valid(&mut env, 0, (1u64 << 63) | (1u64 << 62), 0x4000);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDD, 0x5C, 0x24, 0x08])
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
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x2008), &mut back, acc)
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 0x4008_0000_0000_0000);
}

#[test]
fn run_fld_m64_rsp_pushes_three() {
    // DD 04 24 = fld QWORD PTR [rsp]。3.0 を 80 ビットへ伸ばして載せる。awk length 0x401b17。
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
        .write(VirtAddr(0x2000), &0x4008_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDD, 0x04, 0x24])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 7);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(7)),
        0x4000
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(7)),
        (1u64 << 63) | (1u64 << 62)
    );
    let rsp: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4));
    assert_eq!(rsp, 0x2000);
}

#[test]
fn run_fld_m64_memnd_pushes_three() {
    // DD 00 = fldl (%rax)。3.0 を 80 ビットへ伸ばして載せる。seq 0x4d0723。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x4008_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDD, 0x00])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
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
fn run_fstp_m80_memnd_stores_three() {
    // DB 3F = fstpt (%rdi)。3.0 を 10 バイトで書いて ST(0) を捨てる。seq 0x4d0725。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(7), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x4000u16);
    env.backend.set(
        polyisa_guest_x86::sem::st_sig_ref(0),
        (1u64 << 63) | (1u64 << 62),
    );
    x87_seed_valid(&mut env, 0, (1u64 << 63) | (1u64 << 62), 0x4000);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDB, 0x3F])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 1);
    assert_eq!(x87_tag(&mut env, 0), 3);
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut sig = [0u8; 8];
    let mut exp = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut sig, acc)
        .unwrap();
    env.backend
        .mem
        .read(VirtAddr(0x2008), &mut exp, acc)
        .unwrap();
    assert_eq!(u64::from_le_bytes(sig), (1u64 << 63) | (1u64 << 62));
    assert_eq!(u16::from_le_bytes(exp), 0x4000);
}

#[test]
fn run_fld_m80_rip_pushes_ten_bytes() {
    // DB 2D FA 0F 00 00 = fldt [rip+0xffa]。次命令 0x1006、宛先 0x2000。dd 0x4d0e58。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x2000),
            &((1u64 << 63) | (1u64 << 62)).to_le_bytes(),
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x4000u16.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDB, 0x2D, 0xFA, 0x0F, 0x00, 0x00])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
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
fn run_fld_m80_sibd32_pushes_three() {
    // DB AC 24 80 1D 00 00 = fldt 0x1d80(%rsp)。10 バイトを載せる。seq 0x4d0853。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x3d80),
            &((1u64 << 63) | (1u64 << 62)).to_le_bytes(),
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x3d88), &0x4000u16.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0xDB, 0xAC, 0x24, 0x80, 0x1D, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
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
fn run_fld_st0_duplicates() {
    // D9 C0 = fld %st(0)。同じ値をもう一段載せる。元の段は残る。seq 0x4d0867。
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
    x87_seed_valid(&mut env, 0, (1u64 << 63) | (1u64 << 62), 0x4000);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0xC0])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 7);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x4000
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        (1u64 << 63) | (1u64 << 62)
    );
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
fn run_fstp_m80_sib_stores_three() {
    // DB 3C 24 = fstpt (%rsp)。10 バイトを書いて ST(0) を捨てる。seq 0x4d0869。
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
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x4000u16);
    env.backend.set(
        polyisa_guest_x86::sem::st_sig_ref(0),
        (1u64 << 63) | (1u64 << 62),
    );
    x87_seed_valid(&mut env, 0, (1u64 << 63) | (1u64 << 62), 0x4000);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDB, 0x3C, 0x24])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 1);
    assert_eq!(x87_tag(&mut env, 0), 3);
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut sig = [0u8; 8];
    let mut exp = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut sig, acc)
        .unwrap();
    env.backend
        .mem
        .read(VirtAddr(0x2008), &mut exp, acc)
        .unwrap();
    assert_eq!(u64::from_le_bytes(sig), (1u64 << 63) | (1u64 << 62));
    assert_eq!(u16::from_le_bytes(exp), 0x4000);
}

#[test]
fn run_fstp_m80_sibd32_stores_three() {
    // DB BC 24 80 1D 00 00 = fstpt 0x1d80(%rsp)。seq 0x4d0874。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x4000u16);
    env.backend.set(
        polyisa_guest_x86::sem::st_sig_ref(0),
        (1u64 << 63) | (1u64 << 62),
    );
    x87_seed_valid(&mut env, 0, (1u64 << 63) | (1u64 << 62), 0x4000);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0xDB, 0xBC, 0x24, 0x80, 0x1D, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 1);
    assert_eq!(x87_tag(&mut env, 0), 3);
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut got_sig = [0u8; 8];
    let mut got_exp = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x3d80), &mut got_sig, acc)
        .unwrap();
    env.backend
        .mem
        .read(VirtAddr(0x3d88), &mut got_exp, acc)
        .unwrap();
    assert_eq!(u64::from_le_bytes(got_sig), (1u64 << 63) | (1u64 << 62));
    assert_eq!(u16::from_le_bytes(got_exp), 0x4000);
}

#[test]
fn run_fld_m80_sibd_pushes_three() {
    // DB 6C 24 20 = fldt 0x20(%rsp)。10 バイトを載せる。seq 0x4d7466。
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
        .write(
            VirtAddr(0x2020),
            &((1u64 << 63) | (1u64 << 62)).to_le_bytes(),
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2028), &0x4000u16.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDB, 0x6C, 0x24, 0x20])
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
fn run_fld_m80_sib_pushes_three() {
    // DB 2C 24 = fldt (%rsp)。10 バイトを載せる。seq 0x4d74d4。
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
        .write(
            VirtAddr(0x2000),
            &((1u64 << 63) | (1u64 << 62)).to_le_bytes(),
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x4000u16.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDB, 0x2C, 0x24])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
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
fn run_fstp_m80_sibd_stores_three() {
    // DB 7C 24 20 = fstpt 0x20(%rsp)。10 バイトを書いて ST(0) を捨てる。seq 0x4d74d7。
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
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x4000u16);
    env.backend.set(
        polyisa_guest_x86::sem::st_sig_ref(0),
        (1u64 << 63) | (1u64 << 62),
    );
    x87_seed_valid(&mut env, 0, (1u64 << 63) | (1u64 << 62), 0x4000);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDB, 0x7C, 0x24, 0x20])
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
    let mut sig = [0u8; 8];
    let mut exp = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x2020), &mut sig, acc)
        .unwrap();
    env.backend
        .mem
        .read(VirtAddr(0x2028), &mut exp, acc)
        .unwrap();
    assert_eq!(u64::from_le_bytes(sig), (1u64 << 63) | (1u64 << 62));
    assert_eq!(u16::from_le_bytes(exp), 0x4000);
}

#[test]
fn run_fldz_pushes_zero() {
    // D9 EE = fldz。+0 を載せ、元の ST(0) は残る。seq 0x4d097f。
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
        .write(VirtAddr(0x1000), &[0xD9, 0xEE])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 7);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::st_exp_ref(7)), 0);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::st_sig_ref(7)), 0);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x4000
    );
}

#[test]
fn run_fxch_st1_swaps_three_and_one() {
    // D9 C9 = fxch %st(1)。ST(0) と ST(1) を入れ替える。seq 0x4d0981。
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
        .set(polyisa_guest_x86::sem::st_exp_ref(1), 0x3FFFu16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(1), 1u64 << 63);
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0xC9])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 0);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)),
        0x3FFF
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)),
        1u64 << 63
    );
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
fn run_fucomip_st1_pops() {
    // DF E9 = fucomip %st(1), %st。等しいときは ZF を立て、先頭の段を捨てる。dd 0x4d0ea6。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x8D7);
    let three = (1u64 << 63) | (1u64 << 62);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(0), 0x4000u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(0), three);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(1), 0x4000u16);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(1), three);
    x87_recalc_tag(&mut env, 0);
    x87_recalc_tag(&mut env, 1);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xDF, 0xE9])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x42);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 1);
    assert_eq!(x87_tag(&mut env, 0), 3);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(1)),
        0x4000
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(1)),
        three
    );
}

#[test]
fn run_fucomi_st1_sets_flags() {
    // DB E9 = fucomi %st(1), %st。OF/SF/AF を消し、ZF/PF/CF だけを書く。seq 0x4d0983。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    fn once(exp0: u16, sig0: u64, exp1: u16, sig1: u64) -> u32 {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(polyisa_guest_x86::sem::top_ref(), 0u16);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x8D7);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(0), exp0);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(0), sig0);
        env.backend.set(polyisa_guest_x86::sem::st_exp_ref(1), exp1);
        env.backend.set(polyisa_guest_x86::sem::st_sig_ref(1), sig1);
        x87_recalc_tag(&mut env, 0);
        x87_recalc_tag(&mut env, 1);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xDB, 0xE9])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::top_ref()), 0);
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::st_exp_ref(0)), exp0);
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::st_sig_ref(0)), sig0);
        env.backend.get(polyisa_guest_x86::sem::eflags_ref())
    }
    let three = (1u64 << 63) | (1u64 << 62);
    let one = 1u64 << 63;
    assert_eq!(once(0x4000, three, 0x3FFF, one), 0x2);
    assert_eq!(once(0x3FFF, one, 0x4000, three), 0x3);
    assert_eq!(once(0x4000, three, 0x4000, three), 0x42);
    assert_eq!(once(0xBFFF, one, 0x3FFF, one), 0x3);
    assert_eq!(once(0, 0, 0x8000, 0), 0x42);
    assert_eq!(once(0x7FFF, 0xC000_0000_0000_0000, 0x3FFF, one), 0x47);
}

#[test]
fn run_fnstcw_sibd_rsp() {
    // D9 7C 24 4E = fnstcw 0x4e(%rsp)。制御ワードを書く。seq 0x4d0c17。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2000);
        let v = b.konst::<polyisa_sem::W16>(0x037F);
        b.set(polyisa_guest_x86::sem::fcw_ref(), v);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0x7C, 0x24, 0x4E])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut got = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x204E), &mut got, acc)
        .unwrap();
    assert_eq!(u16::from_le_bytes(got), 0x037F);
}

#[test]
fn run_fldcw_sibd_rsp() {
    // D9 6C 24 4C = fldcw 0x4c(%rsp)。制御ワードを読む。seq 0x4d0c2d。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2000);
        let v = b.konst::<polyisa_sem::W16>(0x037F);
        b.set(polyisa_guest_x86::sem::fcw_ref(), v);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x204C), &0x0C00u16.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD9, 0x6C, 0x24, 0x4C])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fcw_ref()), 0x0C00);
}
