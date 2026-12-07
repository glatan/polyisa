// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 FPU のスタック転送・比較・BCD・タグおよび環境保存命令の実行テストである（FLD・FSTP・FCOM・FNSTENV・FSAVE）。

use super::harness::{
    ExitOne, X64Exit, bare_x86_env, env16, run16m, run32, x87_recalc_tag, x87_seed_valid, x87_tag,
};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_engine::bare::BareEnv;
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
