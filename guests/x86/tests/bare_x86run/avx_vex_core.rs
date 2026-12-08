// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! VEX 符号化の AVX／AVX2 基本算術・シフト・水平演算命令の実行テストである。

use crate::harness::{X64Exit, bare_x86_env, w32};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

#[test]
fn run64_vex_avx() {
    // VEX 命令の実行。x86_64_v3 モデル（avx あり）で
    // VMOVUPS/VADDPS/VADDSS/VZEROUPPER/VZEROALL と
    // XSAVE/XRSTOR の YMMH 成分を回す。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    // AVX 状態を使うので電源投入状態に xcr0 の SSE+YMM ビットを足す。
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    // 入力: [0x2000..0x2020] = f32 1.0 × 8、[0x20A0..0x20C0] = f32 4.0 × 8。
    env.backend
        .mem
        .write(
            VirtAddr(0x2000),
            &[0x3F80_0000u32.to_le_bytes(); 8].concat(),
        )
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x20A0),
            &[0x4080_0000u32.to_le_bytes(); 8].concat(),
        )
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0xC5, 0xFC, 0x10, 0x00, // vmovups ymm0,[rax] → 8×1.0
        0xC5, 0xFC, 0x58, 0xC8, // vaddps ymm1,ymm0,ymm0 → 8×2.0
        0xC5, 0xFC, 0x11, 0x48, 0x40, // vmovups [rax+0x40],ymm1 → 0x2040
        0xC5, 0xF8, 0x77, // vzeroupper → ymm_hi=0
        0xC5, 0xF8, 0x10, 0x10, // vmovups xmm2,[rax] → 4×1.0
        0xC5, 0xEA, 0x58, 0x18, // vaddss xmm3,xmm2,[rax] → [2.0,1.0,1.0,1.0]
        0xC5, 0xF8, 0x11, 0x58, 0x60, // vmovups [rax+0x60],xmm3 → 0x2060
        0x48, 0xBB, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x3000
        0xC5, 0xFC, 0x10, 0x00, // vmovups ymm0,[rax] → 8×1.0
        0xB8, 0x07, 0x00, 0x00, 0x00, // mov eax,7（RFBM）
        0x31, 0xD2, // xor edx,edx
        0x0F, 0xAE, 0x23, // xsave [rbx] → xstate_bv=7、YMMH @+576
        0xC5, 0xFC, 0x77, // vzeroall → xmm+ymm_hi 全 0
        0xB8, 0x07, 0x00, 0x00, 0x00, // mov eax,7（RFBM）
        0x31, 0xD2, // xor edx,edx
        0x0F, 0xAE, 0x2B, // xrstor [rbx] → ymm0 復元
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0xC5, 0xFC, 0x11, 0x80, 0x80, 0x00, 0x00, 0x00, // vmovups [rax+0x80],ymm0 → 0x2080
        // SQRT は src（r/m）の平方根を取る（src1 ではない）回帰検査。
        0xC5, 0xFC, 0x51, 0xB0, 0xA0, 0x00, 0x00, 0x00, // vsqrtps ymm6,[rax+0xA0] → 8×2.0
        0xC5, 0xFC, 0x11, 0xB0, 0xC0, 0x00, 0x00, 0x00, // vmovups [rax+0xC0],ymm6 → 0x20C0
        0xC5, 0xEA, 0x51, 0xB8, 0xA0, 0x00, 0x00,
        0x00, // vsqrtss xmm7,xmm2,[rax+0xA0] → [2.0,1.0,1.0,1.0]
        0xC5, 0xF8, 0x11, 0xB8, 0xE0, 0x00, 0x00, 0x00, // vmovups [rax+0xE0],xmm7 → 0x20E0
        // VMOVSS のメモリ形も上位を src1 とマージする（0 クリアではない）。
        0xC5, 0xEA, 0x10, 0xB8, 0xA0, 0x00, 0x00,
        0x00, // vmovss xmm7,xmm2,[rax+0xA0] → [4.0,1.0,1.0,1.0]
        0xC5, 0xF8, 0x11, 0xB8, 0xF0, 0x00, 0x00, 0x00, // vmovups [rax+0xF0],xmm7 → 0x20F0
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall → exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        100,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0xB0];
    env.backend.mem.read(VirtAddr(0x2040), &mut v, acc).unwrap();
    {
        let w = |i: usize| u32::from_le_bytes(v[i..i + 4].try_into().unwrap());
        for i in 0..8 {
            assert_eq!(w(i * 4), 0x4000_0000, "vaddps ymm lane{i}");
        }
        // vaddss は下位のみ加算で残りは src1 を引き継ぐ。
        assert_eq!(w(0x20), 0x4000_0000, "vaddss 下位");
        for i in 1..4 {
            assert_eq!(w(0x20 + i * 4), 0x3F80_0000, "vaddss 上位 lane{i} は src1");
        }
    }
    // XSAVE 領域: XSTATE_BV=7、YMMH 成分（+576）は 4×1.0。
    env.backend
        .mem
        .read(VirtAddr(0x3200), &mut v[..8], acc)
        .unwrap();
    assert_eq!(
        u64::from_le_bytes(v[..8].try_into().unwrap()),
        7,
        "xstate_bv"
    );
    env.backend
        .mem
        .read(VirtAddr(0x3240), &mut v[..16], acc)
        .unwrap();
    {
        let w = |i: usize| u32::from_le_bytes(v[i..i + 4].try_into().unwrap());
        for i in 0..4 {
            assert_eq!(w(i * 4), 0x3F80_0000, "ymmh lane{i}");
        }
    }
    // XRSTOR で ymm0（ymm_hi 込み）が復元される。
    env.backend.mem.read(VirtAddr(0x2080), &mut v, acc).unwrap();
    {
        let w = |i: usize| u32::from_le_bytes(v[i..i + 4].try_into().unwrap());
        for i in 0..8 {
            assert_eq!(w(i * 4), 0x3F80_0000, "xrstor ymm0 lane{i}");
        }
    }
    // vsqrtps は r/m ソースの平方根（sqrt(4.0)=2.0）。
    env.backend.mem.read(VirtAddr(0x20C0), &mut v, acc).unwrap();
    {
        let w = |i: usize| u32::from_le_bytes(v[i..i + 4].try_into().unwrap());
        for i in 0..8 {
            assert_eq!(w(i * 4), 0x4000_0000, "vsqrtps ymm lane{i}");
        }
        assert_eq!(w(0x20), 0x4000_0000, "vsqrtss 下位");
        for i in 1..4 {
            assert_eq!(w(0x20 + i * 4), 0x3F80_0000, "vsqrtss 上位 lane{i} は src1");
        }
    }
    // vmovss のメモリ形は上位を src1 とマージする。
    env.backend.mem.read(VirtAddr(0x20F0), &mut v, acc).unwrap();
    let w = |i: usize| u32::from_le_bytes(v[i..i + 4].try_into().unwrap());
    assert_eq!(w(0), 0x4080_0000, "vmovss 下位はメモリ値");
    for i in 1..4 {
        assert_eq!(w(i * 4), 0x3F80_0000, "vmovss 上位 lane{i} は src1");
    }
}

#[test]
fn run64_vex_haddsub() {
    // SSE3 の水平加減算と ADDSUB の VEX 形。xmm 形の上位クリアと
    // ymm 形の 128 ビットレーン独立性を確かめる。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    let f32v = |a: &[f32]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let f64v = |a: &[f64]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    env.backend
        .mem
        .write(
            VirtAddr(0x2000),
            &f32v(&[1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0]),
        )
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x2020),
            &f32v(&[3.0, 5.0, 7.0, 9.0, 11.0, 13.0, 15.0, 17.0]),
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2100), &f64v(&[1.0, 4.0, 9.0, 16.0]))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2120), &f64v(&[2.0, 8.0, 18.0, 32.0]))
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x48, 0xBB, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2100
        0xC5, 0xFC, 0x10, 0x00, // vmovups ymm0,[rax]
        0xC5, 0xFC, 0x10, 0x48, 0x20, // vmovups ymm1,[rax+0x20]
        0xC5, 0xFF, 0x7C, 0xD1, // vhaddps ymm2,ymm0,ymm1
        0xC5, 0xFC, 0x11, 0x50, 0x40, // vmovups [rax+0x40],ymm2
        0xC5, 0xFF, 0x7D, 0xD9, // vhsubps ymm3,ymm0,ymm1
        0xC5, 0xFC, 0x11, 0x58, 0x60, // vmovups [rax+0x60],ymm3
        0xC5, 0xFF, 0xD0, 0xE1, // vaddsubps ymm4,ymm0,ymm1
        0xC5, 0xFC, 0x11, 0xA0, 0x80, 0x00, 0x00, 0x00, // vmovups [rax+0x80],ymm4
        0xC5, 0xFC, 0x10, 0x23, // vmovups ymm4,[rbx]
        0xC5, 0xFC, 0x10, 0x6B, 0x20, // vmovups ymm5,[rbx+0x20]
        0xC5, 0xD9, 0x7C, 0xF5, // vhaddpd xmm6,xmm4,xmm5
        0xC5, 0xFC, 0x11, 0x73, 0x40, // vmovups [rbx+0x40],ymm6
        0xC5, 0xDD, 0x7D, 0xFD, // vhsubpd ymm7,ymm4,ymm5
        0xC5, 0xFC, 0x11, 0x7B, 0x60, // vmovups [rbx+0x60],ymm7
        0xC5, 0xDD, 0xD0, 0xC5, // vaddsubpd ymm0,ymm4,ymm5
        0xC5, 0xFC, 0x11, 0x83, 0x80, 0x00, 0x00, 0x00, // vmovups [rbx+0x80],ymm0
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        100,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0x20];
    let read32 = |env: &BareEnv, at: u64, expect: &[f32]| {
        let mut v = [0u8; 0x20];
        env.backend.mem.read(VirtAddr(at), &mut v, acc).unwrap();
        for (i, e) in expect.iter().enumerate() {
            assert_eq!(w32(&v, i * 4), e.to_bits(), "f32 lane{i} at {at:#x}");
        }
    };
    read32(
        &env,
        0x2040,
        &[3.0, 12.0, 8.0, 16.0, 48.0, 192.0, 24.0, 32.0],
    );
    read32(
        &env,
        0x2060,
        &[-1.0, -4.0, -2.0, -2.0, -16.0, -64.0, -2.0, -2.0],
    );
    read32(
        &env,
        0x2080,
        &[-2.0, 7.0, -3.0, 17.0, 5.0, 45.0, 49.0, 145.0],
    );
    env.backend.mem.read(VirtAddr(0x2140), &mut v, acc).unwrap();
    let r64 = |v: &[u8; 0x20], i: usize| f64::from_le_bytes(v[i..i + 8].try_into().unwrap());
    assert_eq!((r64(&v, 0), r64(&v, 8)), (5.0, 10.0), "vhaddpd xmm 下位");
    assert_eq!(
        (r64(&v, 16), r64(&v, 24)),
        (0.0, 0.0),
        "vhaddpd xmm は上位をゼロクリア"
    );
    env.backend.mem.read(VirtAddr(0x2160), &mut v, acc).unwrap();
    assert_eq!(
        [r64(&v, 0), r64(&v, 8), r64(&v, 16), r64(&v, 24)],
        [-3.0, -6.0, -7.0, -14.0],
        "vhsubpd ymm"
    );
    env.backend.mem.read(VirtAddr(0x2180), &mut v, acc).unwrap();
    assert_eq!(
        [r64(&v, 0), r64(&v, 8), r64(&v, 16), r64(&v, 24)],
        [-1.0, 12.0, -9.0, 48.0],
        "vaddsubpd ymm"
    );
}

#[test]
fn run64_vex_avx2() {
    // AVX/AVX2 のパック整数演算（B1b-1）。x86_64_v3（avx2 あり）。
    // 3 オペランド演算・xmm カウントシフト・即値シフト
    // （Op/En B：vvvv が宛先）・バイトシフトを回す。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    // [0x2000..0x2020] = バイト値 = インデックス（0..31）。
    // [0x2020..0x2040] = 0x01 × 32。[0x21C0] = qword 2（シフト数）。
    let src: Vec<u8> = (0..32u8).collect();
    env.backend.mem.write(VirtAddr(0x2000), &src).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2020), &[0x01u8; 32])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x21C0), &2u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0xC5, 0xFE, 0x6F, 0x00, // vmovdqu ymm0,[rax] → バイト 0..31
        0xC5, 0xFE, 0x6F, 0x48, 0x20, // vmovdqu ymm1,[rax+0x20] → 0x01×32
        0xC5, 0xFD, 0xFC, 0xD1, // vpaddb ymm2,ymm0,ymm1 → バイト i+1
        0xC5, 0xFE, 0x7F, 0x50, 0x40, // vmovdqu [rax+0x40],ymm2 → 0x2040
        0xC5, 0xF9, 0xF9, 0xD9, // vpsubw xmm3,xmm0,xmm1 → w-0x0101
        0xC5, 0xFA, 0x7F, 0x58, 0x60, // vmovdqu [rax+0x60],xmm3 → 0x2060
        0xC5, 0xFD, 0x64, 0xE1, // vpcmpgtb ymm4,ymm0,ymm1
        0xC5, 0xFE, 0x7F, 0xA0, 0x80, 0x00, 0x00, 0x00, // vmovdqu [rax+0x80],ymm4 → 0x2080
        0x48, 0xBB, 0xC0, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x21C0
        0xC5, 0xFD, 0xF3, 0x2B, // vpsllq ymm5,ymm0,[rbx] → q<<2
        0xC5, 0xFE, 0x7F, 0xA8, 0xC0, 0x00, 0x00, 0x00, // vmovdqu [rax+0xC0],ymm5 → 0x20C0
        0xC5, 0xE5, 0x72, 0xE4, 0x03, // vpsrad ymm3,ymm4,3 → 0x20E0
        0xC5, 0xFE, 0x7F, 0x98, 0xE0, 0x00, 0x00, 0x00, // vmovdqu [rax+0xE0],ymm3
        0xC5, 0xFD, 0xE5, 0xF9, // vpmulhw ymm7,ymm0,ymm1 → hi16
        0xC5, 0xFE, 0x7F, 0xB8, 0x00, 0x01, 0x00, 0x00, // vmovdqu [rax+0x100],ymm7 → 0x2100
        0xC4, 0xE2, 0x79, 0x08, 0xD1, // vpsignb xmm2,xmm0,xmm1 → =xmm0
        0xC5, 0xFA, 0x7F, 0x90, 0x20, 0x01, 0x00, 0x00, // vmovdqu [rax+0x120],xmm2 → 0x2120
        0xC4, 0xE2, 0x7D, 0x40, 0x10, // vpmulld ymm2,ymm0,[rax] → d²
        0xC5, 0xFE, 0x7F, 0x90, 0x30, 0x01, 0x00, 0x00, // vmovdqu [rax+0x130],ymm2 → 0x2130
        0xC4, 0xE2, 0x7D, 0x29, 0xD1, // vpcmpeqq ymm2,ymm0,ymm1 → 0
        0xC5, 0xFE, 0x7F, 0x90, 0x80, 0x01, 0x00, 0x00, // vmovdqu [rax+0x180],ymm2 → 0x2180
        0xC4, 0xE2, 0x79, 0x3A, 0xD1, // vpminuw xmm2,xmm0,xmm1
        0xC5, 0xFA, 0x7F, 0x90, 0xA0, 0x01, 0x00, 0x00, // vmovdqu [rax+0x1A0],xmm2 → 0x21A0
        0xC5, 0xC1, 0x71, 0xD5, 0x04, // vpsrlw xmm7,xmm5,4 → 0x2150
        0xC5, 0xFA, 0x7F, 0xB8, 0x50, 0x01, 0x00, 0x00, // vmovdqu [rax+0x150],xmm7
        0xC5, 0xCD, 0x73, 0xDC, 0x04, // vpsrldq ymm6,ymm4,4 → 0x2160
        0xC5, 0xFE, 0x7F, 0xB0, 0x60, 0x01, 0x00, 0x00, // vmovdqu [rax+0x160],ymm6
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall → exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        100,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0x40];
    // vpaddb: バイト i+1。
    env.backend.mem.read(VirtAddr(0x2040), &mut v, acc).unwrap();
    for (i, b) in v.iter().enumerate().take(32) {
        assert_eq!(*b, (i + 1) as u8, "vpaddb byte{i}");
    }
    // vpsubw: w_i = ((2i+1)<<8|2i) - 0x0101。
    env.backend.mem.read(VirtAddr(0x2060), &mut v, acc).unwrap();
    {
        let w = |i: usize| u16::from_le_bytes(v[i..i + 2].try_into().unwrap());
        let exp = [
            0xFFFFu16, 0x0201, 0x0403, 0x0605, 0x0807, 0x0A09, 0x0C0B, 0x0E0D,
        ];
        for (i, e) in exp.iter().enumerate() {
            assert_eq!(w(i * 2), *e, "vpsubw w{i}");
        }
    }
    // vpcmpgtb: バイト 0・1 は 0、残りは 0xFF。
    env.backend.mem.read(VirtAddr(0x2080), &mut v, acc).unwrap();
    for (i, b) in v.iter().enumerate().take(32) {
        assert_eq!(*b, if i < 2 { 0 } else { 0xFF }, "vpcmpgtb byte{i}");
    }
    // vpsllq: qword レーン <<2。
    env.backend.mem.read(VirtAddr(0x20C0), &mut v, acc).unwrap();
    {
        let q = |i: usize| u64::from_le_bytes(v[i..i + 8].try_into().unwrap());
        let exp = [
            0x1C18_1410_0C08_0400u64,
            0x3C38_3430_2C28_2420,
            0x5C58_5450_4C48_4440,
            0x7C78_7470_6C68_6460,
        ];
        for (i, e) in exp.iter().enumerate() {
            assert_eq!(q(i * 8), *e, "vpsllq q{i}");
        }
    }
    // vpsrad: d0 = 0xFFFF0000 → 0xFFFFE000、残りは 0xFFFFFFFF。
    env.backend.mem.read(VirtAddr(0x20E0), &mut v, acc).unwrap();
    {
        let d = |i: usize| u32::from_le_bytes(v[i..i + 4].try_into().unwrap());
        assert_eq!(d(0), 0xFFFF_E000, "vpsrad d0");
        for i in 1..8 {
            assert_eq!(d(i * 4), 0xFFFF_FFFF, "vpsrad d{i}");
        }
    }
    // vpmulhw: 各語の hi16 = 2i+1。
    env.backend.mem.read(VirtAddr(0x2100), &mut v, acc).unwrap();
    {
        let w = |i: usize| u16::from_le_bytes(v[i..i + 2].try_into().unwrap());
        for i in 0..16 {
            assert_eq!(w(i * 2), (2 * i + 1) as u16, "vpmulhw w{i}");
        }
    }
    // vpsignb: 第 2 ソースが正なので第 1 ソースそのまま。
    env.backend.mem.read(VirtAddr(0x2120), &mut v, acc).unwrap();
    for (i, b) in v.iter().enumerate().take(16) {
        assert_eq!(*b, i as u8, "vpsignb byte{i}");
    }
    // vpmulld: dword レーンの二乗（下位 32）。
    env.backend.mem.read(VirtAddr(0x2130), &mut v, acc).unwrap();
    {
        let d = |i: usize| u32::from_le_bytes(v[i..i + 4].try_into().unwrap());
        for i in 0..8 {
            let a = u32::from_le_bytes(src[i * 4..i * 4 + 4].try_into().unwrap());
            assert_eq!(d(i * 4), a.wrapping_mul(a), "vpmulld d{i}");
        }
    }
    // vpcmpeqq: 全レーン不一致で 0。
    env.backend.mem.read(VirtAddr(0x2180), &mut v, acc).unwrap();
    assert!(v[..32].iter().all(|&x| x == 0), "vpcmpeqq");
    // vpminuw: w0=0x0100、残りは 0x0101。
    env.backend.mem.read(VirtAddr(0x21A0), &mut v, acc).unwrap();
    {
        let w = |i: usize| u16::from_le_bytes(v[i..i + 2].try_into().unwrap());
        assert_eq!(w(0), 0x0100, "vpminuw w0");
        for i in 1..8 {
            assert_eq!(w(i * 2), 0x0101, "vpminuw w{i}");
        }
    }
    // vpsrlw xmm7: xmm5（vpsllq 結果の下位）の各語 >>4。
    env.backend.mem.read(VirtAddr(0x2150), &mut v, acc).unwrap();
    {
        let w = |i: usize| u16::from_le_bytes(v[i..i + 2].try_into().unwrap());
        let exp = [
            0x0040u16, 0x00C0, 0x0141, 0x01C1, 0x0242, 0x02C2, 0x0343, 0x03C3,
        ];
        for (i, e) in exp.iter().enumerate() {
            assert_eq!(w(i * 2), *e, "vpsrlw w{i}");
        }
    }
    // vpsrldq: 各 128 レーンを 4 バイト右シフト。
    env.backend.mem.read(VirtAddr(0x2160), &mut v, acc).unwrap();
    for l in 0..2 {
        for i in 0..16 {
            let e = if i < 12 { 0xFF } else { 0 };
            assert_eq!(v[l * 16 + i], e, "vpsrldq lane{l} byte{i}");
        }
    }
}

#[test]
fn run64_vex_variable_shift() {
    // AVX2 の可変シフト。要素ごとのカウント、幅以上のカウント、
    // 算術右シフトの符号埋め、xmm 形の上位クリアを確かめる。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    let u32v = |a: &[u32]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let u64v = |a: &[u64]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    env.backend
        .mem
        .write(
            VirtAddr(0x2000),
            &u32v(&[
                0x1234_5678,
                0x8000_0000,
                0x0000_F000,
                0xFFFF_0000,
                2,
                4,
                8,
                16,
            ]),
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2020), &u32v(&[4, 1, 8, 32, 0, 4, 8, 40]))
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x2100),
            &u64v(&[
                0x1234_5678_9ABC_DEF0,
                0x8000_0000_0000_0000,
                0x0000_F000_0000_0000,
                4,
            ]),
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2120), &u64v(&[4, 1, 8, 64]))
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x48, 0xBB, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2100
        0xC5, 0xFE, 0x6F, 0x00, // vmovdqu ymm0,[rax]
        0xC5, 0xFE, 0x6F, 0x48, 0x20, // vmovdqu ymm1,[rax+0x20]
        0xC4, 0xE2, 0x7D, 0x47, 0xD1, // vpsllvd ymm2,ymm0,ymm1
        0xC5, 0xFE, 0x7F, 0x50, 0x40, // vmovdqu [rax+0x40],ymm2
        0xC4, 0xE2, 0x7D, 0x45, 0xD9, // vpsrlvd ymm3,ymm0,ymm1
        0xC5, 0xFE, 0x7F, 0x58, 0x60, // vmovdqu [rax+0x60],ymm3
        0xC4, 0xE2, 0x7D, 0x46, 0x60, 0x20, // vpsravd ymm4,ymm0,[rax+0x20]
        0xC5, 0xFE, 0x7F, 0xA0, 0x80, 0x00, 0x00, 0x00, // vmovdqu [rax+0x80],ymm4
        0xC4, 0xE2, 0x79, 0x47, 0xE9, // vpsllvd xmm5,xmm0,xmm1
        0xC5, 0xFE, 0x7F, 0xA8, 0xA0, 0x00, 0x00, 0x00, // vmovdqu [rax+0xA0],ymm5
        0xC5, 0xFE, 0x6F, 0x03, // vmovdqu ymm0,[rbx]
        0xC5, 0xFE, 0x6F, 0x4B, 0x20, // vmovdqu ymm1,[rbx+0x20]
        0xC4, 0xE2, 0xFD, 0x47, 0xD1, // vpsllvq ymm2,ymm0,ymm1
        0xC5, 0xFE, 0x7F, 0x53, 0x40, // vmovdqu [rbx+0x40],ymm2
        0xC4, 0xE2, 0xFD, 0x45, 0x5B, 0x20, // vpsrlvq ymm3,ymm0,[rbx+0x20]
        0xC5, 0xFE, 0x7F, 0x5B, 0x60, // vmovdqu [rbx+0x60],ymm3
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        100,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let read32s = |at: u64, expect: &[u32; 8]| {
        let mut v = [0u8; 0x20];
        env.backend.mem.read(VirtAddr(at), &mut v, acc).unwrap();
        for (i, e) in expect.iter().enumerate() {
            assert_eq!(w32(&v, i * 4), *e, "dword lane{i} at {at:#x}");
        }
    };
    read32s(0x2040, &[0x2345_6780, 0, 0x00F0_0000, 0, 2, 0x40, 0x800, 0]);
    read32s(
        0x2060,
        &[0x0123_4567, 0x4000_0000, 0x0000_00F0, 0, 2, 0, 0, 0],
    );
    read32s(
        0x2080,
        &[
            0x0123_4567,
            0xC000_0000,
            0x0000_00F0,
            0xFFFF_FFFF,
            2,
            0,
            0,
            0,
        ],
    );
    read32s(0x20A0, &[0x2345_6780, 0, 0x00F0_0000, 0, 0, 0, 0, 0]);
    let read64s = |at: u64, expect: &[u64; 4]| {
        let mut v = [0u8; 0x20];
        env.backend.mem.read(VirtAddr(at), &mut v, acc).unwrap();
        for (i, e) in expect.iter().enumerate() {
            let got = u64::from_le_bytes(v[i * 8..i * 8 + 8].try_into().unwrap());
            assert_eq!(got, *e, "qword lane{i} at {at:#x}");
        }
    };
    read64s(
        0x2140,
        &[0x2345_6789_ABCD_EF00, 0, 0x00F0_0000_0000_0000, 0],
    );
    read64s(
        0x2160,
        &[
            0x0123_4567_89AB_CDEF,
            0x4000_0000_0000_0000,
            0x0000_00F0_0000_0000,
            0,
        ],
    );
}

#[test]
fn run64_vex_avg_muldq() {
    // VPAVGB/W の丸め付き平均と VPMULDQ の符号付き偶数 dword 積。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &[0xFFu8; 32])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2020), &[0x01u8; 32])
        .unwrap();
    let u32v = |a: &[u32]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    env.backend
        .mem
        .write(
            VirtAddr(0x2100),
            &u32v(&[
                0xFFFF_FFFE,
                111,
                0x4000_0000,
                222,
                0xFFFF_FFFF,
                333,
                123_456,
                444,
            ]),
        )
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x2120),
            &u32v(&[3, 0, 0xFFFF_FFFC, 0, 2, 0, 0xFFFF_FFF9, 0]),
        )
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x48, 0xBB, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2100
        0xC5, 0xFE, 0x6F, 0x00, // vmovdqu ymm0,[rax]
        0xC5, 0xFE, 0x6F, 0x48, 0x20, // vmovdqu ymm1,[rax+0x20]
        0xC5, 0xFD, 0xE0, 0xD1, // vpavgb ymm2,ymm0,ymm1
        0xC5, 0xFE, 0x7F, 0x50, 0x40, // vmovdqu [rax+0x40],ymm2
        0xC5, 0xFD, 0xE3, 0xD9, // vpavgw ymm3,ymm0,ymm1
        0xC5, 0xFE, 0x7F, 0x58, 0x60, // vmovdqu [rax+0x60],ymm3
        0xC5, 0xFE, 0x6F, 0x03, // vmovdqu ymm0,[rbx]
        0xC5, 0xFE, 0x6F, 0x4B, 0x20, // vmovdqu ymm1,[rbx+0x20]
        0xC4, 0xE2, 0x7D, 0x28, 0xE1, // vpmuldq ymm4,ymm0,ymm1
        0xC5, 0xFE, 0x7F, 0x63, 0x40, // vmovdqu [rbx+0x40],ymm4
        0xC4, 0xE2, 0x79, 0x28, 0x6B, 0x20, // vpmuldq xmm5,xmm0,[rbx+0x20]
        0xC5, 0xFE, 0x7F, 0x6B, 0x60, // vmovdqu [rbx+0x60],ymm5
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        100,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0x20];
    env.backend.mem.read(VirtAddr(0x2040), &mut v, acc).unwrap();
    assert!(v.iter().all(|x| *x == 0x80), "vpavgb は桁あふれしても 0x80");
    env.backend.mem.read(VirtAddr(0x2060), &mut v, acc).unwrap();
    for i in 0..16 {
        assert_eq!(
            u16::from_le_bytes(v[i * 2..i * 2 + 2].try_into().unwrap()),
            0x8080,
            "vpavgw lane{i}"
        );
    }
    let read64s = |at: u64, expect: &[u64; 4]| {
        let mut v = [0u8; 0x20];
        env.backend.mem.read(VirtAddr(at), &mut v, acc).unwrap();
        for (i, e) in expect.iter().enumerate() {
            let got = u64::from_le_bytes(v[i * 8..i * 8 + 8].try_into().unwrap());
            assert_eq!(got, *e, "qword lane{i} at {at:#x}");
        }
    };
    read64s(
        0x2140,
        &[
            0xFFFF_FFFF_FFFF_FFFA,
            0xFFFF_FFFF_0000_0000,
            0xFFFF_FFFF_FFFF_FFFE,
            0xFFFF_FFFF_FFF2_D040,
        ],
    );
    read64s(
        0x2160,
        &[0xFFFF_FFFF_FFFF_FFFA, 0xFFFF_FFFF_0000_0000, 0, 0],
    );
}

#[test]
fn run64_sse_mmx_bridge_rcp() {
    // SSE1/2 の残り: RCP/RSQRT、MMX との整数・浮動小数点変換、
    // MOVDQ2Q/MOVQ2DQ、EMMS の実行到達を確かめる。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    let mut data = Vec::new();
    for x in [0x4080_0000u32, 0x3f80_0000, 0x4180_0000, 0x3e80_0000] {
        data.extend(x.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2000), &data).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2020), &3i32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2024), &(-2i32).to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2028), &5i32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x202c), &(-6i32).to_le_bytes())
        .unwrap();
    let mut cvt = Vec::new();
    for x in [2.5f32, -3.5, 0.0, 0.0] {
        cvt.extend(x.to_bits().to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2030), &cvt).unwrap();
    let mut cvd = Vec::new();
    for x in [2.5f64, -3.5] {
        cvd.extend(x.to_bits().to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2040), &cvd).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2060), &0x1122_3344_5566_7788u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2068), &0xdead_beef_cafe_babeu64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2070), &0xaaaa_5555_aaaa_5555u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2078), &0x1122_3344_5566_7788u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0, 0, 0, 0, 0, 0, 0x48, 0xBB, 0x00, 0x28, 0, 0, 0, 0, 0, 0, 0x0F,
        0x53, 0x08, 0xC5, 0xFA, 0x7F, 0x0B, 0x0F, 0x52, 0x10, 0xC5, 0xFA, 0x7F, 0x53, 0x10, 0x0F,
        0x6F, 0x40, 0x20, 0x0F, 0x6F, 0x48, 0x28, 0x0F, 0x10, 0x78, 0x70, 0x0F, 0x2A, 0xF8, 0xC5,
        0xFA, 0x7F, 0x7B, 0x20, 0x66, 0x44, 0x0F, 0x2A, 0xC1, 0xC5, 0x7A, 0x7F, 0x43, 0x30, 0x0F,
        0x10, 0x48, 0x30, 0x0F, 0x2D, 0xD1, 0x0F, 0x7F, 0x53, 0x40, 0x0F, 0x2C, 0xD9, 0x0F, 0x7F,
        0x5B, 0x48, 0x66, 0x44, 0x0F, 0x10, 0x40, 0x40, 0x66, 0x41, 0x0F, 0x2D, 0xE0, 0x0F, 0x7F,
        0x63, 0x50, 0x66, 0x41, 0x0F, 0x2C, 0xE8, 0x0F, 0x7F, 0x6B, 0x58, 0x0F, 0x6F, 0x70, 0x60,
        0xF3, 0x44, 0x0F, 0xD6, 0xCE, 0xC5, 0x7A, 0x7F, 0x4B, 0x60, 0x44, 0x0F, 0x10, 0x50, 0x60,
        0xF2, 0x41, 0x0F, 0xD6, 0xFA, 0x0F, 0x7F, 0x7B, 0x70, 0x0F, 0x77, 0x48, 0xC7, 0xC0, 0x3C,
        0, 0, 0, 0x48, 0x31, 0xFF, 0x0F, 0x05,
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        200,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0x80];
    env.backend.mem.read(VirtAddr(0x2800), &mut v, acc).unwrap();
    assert_eq!(
        &v[0x00..0x10],
        &[
            0, 0, 0x80, 0x3e, 0, 0, 0x80, 0x3f, 0, 0, 0x80, 0x3d, 0, 0, 0x80, 0x40
        ],
        "rcpps"
    );
    assert_eq!(
        &v[0x10..0x20],
        &[
            0, 0, 0, 0x3f, 0, 0, 0x80, 0x3f, 0, 0, 0x80, 0x3e, 0, 0, 0, 0x40
        ],
        "rsqrtps"
    );
    assert_eq!(
        &v[0x20..0x28],
        &[0, 0, 0x40, 0x40, 0, 0, 0, 0xc0],
        "cvtpi2ps low"
    );
    assert_eq!(
        &v[0x28..0x30],
        &0x1122_3344_5566_7788u64.to_le_bytes(),
        "cvtpi2ps preserves high"
    );
    assert_eq!(
        &v[0x30..0x40],
        &[0, 0, 0, 0, 0, 0, 0x14, 0x40, 0, 0, 0, 0, 0, 0, 0x18, 0xc0],
        "cvtpi2pd"
    );
    assert_eq!(
        &v[0x40..0x48],
        &[2, 0, 0, 0, 0xfc, 0xff, 0xff, 0xff],
        "cvtps2pi rne"
    );
    assert_eq!(
        &v[0x48..0x50],
        &[2, 0, 0, 0, 0xfd, 0xff, 0xff, 0xff],
        "cvttps2pi"
    );
    assert_eq!(
        &v[0x50..0x58],
        &[2, 0, 0, 0, 0xfc, 0xff, 0xff, 0xff],
        "cvtpd2pi rne"
    );
    assert_eq!(
        &v[0x58..0x60],
        &[2, 0, 0, 0, 0xfd, 0xff, 0xff, 0xff],
        "cvttpd2pi"
    );
    assert_eq!(
        &v[0x60..0x68],
        &0x1122_3344_5566_7788u64.to_le_bytes(),
        "movq2dq low"
    );
    assert_eq!(&v[0x68..0x70], &[0; 8], "movq2dq high zero");
    assert_eq!(
        &v[0x70..0x78],
        &0x1122_3344_5566_7788u64.to_le_bytes(),
        "movdq2q"
    );
}
