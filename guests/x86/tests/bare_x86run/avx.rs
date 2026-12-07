// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! VEX 符号化の AVX／AVX2／FMA／F16C／VNNI／XOP 命令の実行テストである。

use super::harness::{X64Exit, bare_x86_env, w32};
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
fn run64_vex_align_blend_perm_ins() {
    // VPALIGNR・VPBLENDD・VPERMPD・VPINSRQ。VPBLENDD は
    // imm[7:4] が上位 128 ビットに効くことを確かめる。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    let a: Vec<u8> = (0x40..0x60).collect();
    let c: Vec<u8> = (0x00..0x20).collect();
    env.backend.mem.write(VirtAddr(0x2000), &a).unwrap();
    env.backend.mem.write(VirtAddr(0x2020), &c).unwrap();
    let qv = |a: &[u64]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    env.backend
        .mem
        .write(VirtAddr(0x2100), &qv(&[1, 2, 3, 4]))
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x48, 0xBB, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2100
        0xC5, 0xFE, 0x6F, 0x00, // vmovdqu ymm0,[rax]
        0xC5, 0xFE, 0x6F, 0x48, 0x20, // vmovdqu ymm1,[rax+0x20]
        0xC4, 0xE3, 0x7D, 0x0F, 0xD1, 0x04, // vpalignr ymm2,ymm0,ymm1,4
        0xC5, 0xFE, 0x7F, 0x50, 0x40, // vmovdqu [rax+0x40],ymm2
        0xC4, 0xE3, 0x7D, 0x02, 0xD9, 0xA5, // vpblendd ymm3,ymm0,ymm1,0xA5
        0xC5, 0xFE, 0x7F, 0x58, 0x60, // vmovdqu [rax+0x60],ymm3
        0xC4, 0xE3, 0xFD, 0x01, 0x23, 0x1B, // vpermpd ymm4,[rbx],0x1B
        0xC5, 0xFE, 0x7F, 0x63, 0x20, // vmovdqu [rbx+0x20],ymm4
        0xC4, 0xE3, 0xF9, 0x22, 0x2B, 0x01, // vpinsrq xmm5,xmm0,[rbx],1
        0xC5, 0xFA, 0x7F, 0x6B, 0x40, // vmovdqu [rbx+0x40],xmm5
        0xC4, 0xE3, 0x79, 0x0F, 0x70, 0x20, 0x04, // vpalignr xmm6,xmm0,[rax+0x20],4
        0xC5, 0xFA, 0x7F, 0xB0, 0x80, 0x00, 0x00, 0x00, // vmovdqu [rax+0x80],xmm6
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
    let align_expect: Vec<u8> = [
        0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x40, 0x41, 0x42,
        0x43, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x50, 0x51,
        0x52, 0x53,
    ]
    .into_iter()
    .collect();
    env.backend.mem.read(VirtAddr(0x2040), &mut v, acc).unwrap();
    assert_eq!(&v[..], &align_expect[..], "vpalignr ymm");
    env.backend
        .mem
        .read(VirtAddr(0x2080), &mut v[..16], acc)
        .unwrap();
    assert_eq!(&v[..16], &align_expect[..16], "vpalignr xmm mem");
    env.backend.mem.read(VirtAddr(0x2060), &mut v, acc).unwrap();
    let blend_expect = [
        0x0302_0100,
        0x4746_4544,
        0x0B0A_0908,
        0x4F4E_4D4C,
        0x5352_5150,
        0x1716_1514,
        0x5B5A_5958,
        0x1F1E_1D1C,
    ];
    for (i, e) in blend_expect.iter().enumerate() {
        assert_eq!(w32(&v, i * 4), *e, "vpblendd lane{i}");
    }
    env.backend.mem.read(VirtAddr(0x2120), &mut v, acc).unwrap();
    for (i, e) in [4u64, 3, 2, 1].iter().enumerate() {
        let got = u64::from_le_bytes(v[i * 8..i * 8 + 8].try_into().unwrap());
        assert_eq!(got, *e, "vpermpd q{i}");
    }
    env.backend
        .mem
        .read(VirtAddr(0x2140), &mut v[..16], acc)
        .unwrap();
    let lo = u64::from_le_bytes(v[..8].try_into().unwrap());
    let hi = u64::from_le_bytes(v[8..16].try_into().unwrap());
    assert_eq!(lo, 0x4746_4544_4342_4140, "vpinsrq は下位を温存");
    assert_eq!(hi, 1, "vpinsrq は q1 に挿入");
}

#[test]
fn run64_vex_permil2() {
    // XOP の VPERMIL2PS/PD。W=1 では r/m が選択子、is4 が第2
    // データソースになることと、M2Z=2 のゼロ化を確かめる。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX
        | polyisa_guest_x86::FEAT_XOP;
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
        .write(VirtAddr(0x2000), &u32v(&[10, 20, 30, 40]))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2010), &u32v(&[50, 60, 70, 80]))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2020), &u32v(&[1, 14, 7, 0]))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2040), &u64v(&[11, 22]))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2050), &u64v(&[33, 44]))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2060), &u64v(&[14, 6]))
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x48, 0xBB, 0x00, 0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2200
        0xC5, 0xFA, 0x6F, 0x00, // vmovdqu xmm0,[rax]
        0xC5, 0xFA, 0x6F, 0x50, 0x10, // vmovdqu xmm2,[rax+0x10]
        0xC5, 0xFA, 0x6F, 0x48, 0x20, // vmovdqu xmm1,[rax+0x20]
        // vpermil2ps xmm3,xmm0,xmm2,xmm1,2（W=1:is4=src2,rm=ctrl）
        0xC4, 0xE3, 0xF9, 0x48, 0xD9, 0x22, 0xC5, 0xFA, 0x7F, 0x1B, // vmovdqu [rbx],xmm3
        0xC5, 0xFA, 0x6F, 0x60, 0x40, // vmovdqu xmm4,[rax+0x40]
        0xC5, 0xFA, 0x6F, 0x70, 0x50, // vmovdqu xmm6,[rax+0x50]
        0xC5, 0xFA, 0x6F, 0x68, 0x60, // vmovdqu xmm5,[rax+0x60]
        // vpermil2pd xmm7,xmm4,xmm6,xmm5,2（W=1）
        0xC4, 0xE3, 0xD9, 0x49, 0xFD, 0x62, 0xC5, 0xFA, 0x7F, 0x7B,
        0x10, // vmovdqu [rbx+0x10],xmm7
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
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0x20];
    env.backend.mem.read(VirtAddr(0x2200), &mut v, acc).unwrap();
    for (i, e) in [20u32, 0, 80, 10].iter().enumerate() {
        assert_eq!(w32(&v, i * 4), *e, "vpermil2ps lane{i}");
    }
    for (i, e) in [0u64, 44].iter().enumerate() {
        let got = u64::from_le_bytes(v[0x10 + i * 8..0x10 + i * 8 + 8].try_into().unwrap());
        assert_eq!(got, *e, "vpermil2pd lane{i}");
    }
}

#[test]
fn run64_vex_ifma() {
    // AVX-IFMA（VEX 形）。52 ビット入力マスク、低位/高位積、
    // dest の累算入力と ymm レーンを確かめる。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3") | polyisa_guest_x86::FEAT_AVXIFMA;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    let qv = |a: &[u64]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let x0 = ((1u64 << 51) + 3) | (1u64 << 63);
    let y0 = ((1u64 << 50) + 5) | (1u64 << 62);
    let xv = [x0, 0x12345, x0, 0x12345];
    let yv = [y0, 0x23456, y0, 0x23456];
    let av = [7, 0x1000, 7, 0x1000];
    env.backend.mem.write(VirtAddr(0x2000), &qv(&xv)).unwrap();
    env.backend.mem.write(VirtAddr(0x2020), &qv(&yv)).unwrap();
    env.backend.mem.write(VirtAddr(0x2040), &qv(&av)).unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x48, 0xBB, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2100
        0x48, 0xB9, 0x20, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rcx,0x2020
        0xC5, 0xFE, 0x6F, 0x00, // vmovdqu ymm0,[rax]
        0xC5, 0xFE, 0x6F, 0x48, 0x20, // vmovdqu ymm1,[rax+0x20]
        0xC5, 0xFA, 0x6F, 0x50, 0x40, // vmovdqu xmm2,[rax+0x40]
        0xC4, 0xE2, 0xF9, 0xB4, 0xD1, // vpmadd52luq xmm2,xmm0,xmm1
        0xC5, 0xFA, 0x7F, 0x13, // vmovdqu [rbx],xmm2
        0xC5, 0xFA, 0x6F, 0x58, 0x40, // vmovdqu xmm3,[rax+0x40]
        0xC4, 0xE2, 0xF9, 0xB5, 0xD9, // vpmadd52huq xmm3,xmm0,xmm1
        0xC5, 0xFA, 0x7F, 0x5B, 0x10, // vmovdqu [rbx+0x10],xmm3
        0xC5, 0xFE, 0x6F, 0x60, 0x40, // vmovdqu ymm4,[rax+0x40]
        0xC4, 0xE2, 0xFD, 0xB4, 0xE1, // vpmadd52luq ymm4,ymm0,ymm1
        0xC5, 0xFE, 0x7F, 0x63, 0x20, // vmovdqu [rbx+0x20],ymm4
        0xC5, 0xFE, 0x6F, 0x68, 0x40, // vmovdqu ymm5,[rax+0x40]
        0xC4, 0xE2, 0xFD, 0xB5, 0x29, // vpmadd52huq ymm5,ymm0,[rcx]
        0xC5, 0xFE, 0x7F, 0x6B, 0x40, // vmovdqu [rbx+0x40],ymm5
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
    let mut v = [0u8; 0x60];
    env.backend.mem.read(VirtAddr(0x2100), &mut v, acc).unwrap();
    let q = |at: usize| u64::from_le_bytes(v[at..at + 8].try_into().unwrap());
    assert_eq!(q(0), 0x0004_0000_0000_0016, "l xmm q0");
    assert_eq!(q(8), 0x0000_0002_8215_ed2e, "l xmm q1");
    assert_eq!(q(16), 0x0002_0000_0000_000a, "h xmm q0");
    assert_eq!(q(24), 0x1000, "h xmm q1");
    for at in [32usize, 48] {
        assert_eq!(q(at), 0x0004_0000_0000_0016, "l ymm q0 at {at}");
        assert_eq!(q(at + 8), 0x0000_0002_8215_ed2e, "l ymm q1 at {at}");
    }
    for at in [64usize, 80] {
        assert_eq!(q(at), 0x0002_0000_0000_000a, "h ymm mem q0 at {at}");
        assert_eq!(q(at + 8), 0x1000, "h ymm mem q1 at {at}");
    }
}

#[test]
fn run64_vex_vnni() {
    // AVX-VNNI と INT8/INT16 拡張の代表形。符号性・ラップと
    // 符号飽和を dword レーンごとに確かめる。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_AVXVNNI
        | polyisa_guest_x86::FEAT_AVXVNNIINT8
        | polyisa_guest_x86::FEAT_AVXVNNIINT16;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    let bytes = |v: &[u8]| -> Vec<u8> { v.repeat(4) };
    env.backend
        .mem
        .write(VirtAddr(0x2000), &bytes(&[0xff, 2, 3, 4]))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2010), &bytes(&[1, 1, 1, 1]))
        .unwrap();
    let w10 = [1u8, 0, 0, 0].repeat(4);
    env.backend.mem.write(VirtAddr(0x2020), &w10).unwrap();
    env.backend.mem.write(VirtAddr(0x2030), &w10).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2040), &[0xffu8; 16])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2050), &[0xffu8; 16])
        .unwrap();
    let d32 = |x: u32| -> Vec<u8> { x.to_le_bytes().repeat(4) };
    env.backend.mem.write(VirtAddr(0x2060), &d32(1000)).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2070), &d32(0x7fff_ffff))
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x48, 0xBB, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2100
        0xC5, 0xFA, 0x6F, 0x00, // vmovdqu xmm0,[rax]
        0xC5, 0xFA, 0x6F, 0x48, 0x10, // vmovdqu xmm1,[rax+0x10]
        0xC5, 0xFA, 0x6F, 0x50, 0x60, // vmovdqu xmm2,[rax+0x60]
        0xC4, 0xE2, 0x79, 0x50, 0xD1, // vpdpbusd xmm2,xmm0,xmm1
        0xC5, 0xFA, 0x7F, 0x13, // vmovdqu [rbx],xmm2
        0xC5, 0xFA, 0x6F, 0x58, 0x70, // vmovdqu xmm3,[rax+0x70]
        0xC4, 0xE2, 0x79, 0x51, 0xD9, // vpdpbusds xmm3,xmm0,xmm1
        0xC5, 0xFA, 0x7F, 0x5B, 0x10, // vmovdqu [rbx+0x10],xmm3
        0xC5, 0xFA, 0x6F, 0x40, 0x20, // vmovdqu xmm0,[rax+0x20]
        0xC5, 0xFA, 0x6F, 0x48, 0x30, // vmovdqu xmm1,[rax+0x30]
        0xC5, 0xFA, 0x6F, 0x60, 0x70, // vmovdqu xmm4,[rax+0x70]
        0xC4, 0xE2, 0x79, 0x52, 0xE1, // vpdpwssd xmm4,xmm0,xmm1
        0xC5, 0xFA, 0x7F, 0x63, 0x20, // vmovdqu [rbx+0x20],xmm4
        0xC5, 0xFA, 0x6F, 0x68, 0x70, // vmovdqu xmm5,[rax+0x70]
        0xC4, 0xE2, 0x79, 0x53, 0xE9, // vpdpwssds xmm5,xmm0,xmm1
        0xC5, 0xFA, 0x7F, 0x6B, 0x30, // vmovdqu [rbx+0x30],xmm5
        0xC5, 0xFA, 0x6F, 0x40, 0x40, // vmovdqu xmm0,[rax+0x40]
        0xC5, 0xFA, 0x6F, 0x48, 0x40, // vmovdqu xmm1,[rax+0x40]
        0xC5, 0xC9, 0xEF, 0xF6, // vpxor xmm6,xmm6,xmm6
        0xC4, 0xE2, 0x78, 0x50, 0xF1, // vpdpbuud xmm6,xmm0,xmm1
        0xC5, 0xFA, 0x7F, 0x73, 0x40, // vmovdqu [rbx+0x40],xmm6
        0xC5, 0xC1, 0xEF, 0xFF, // vpxor xmm7,xmm7,xmm7
        0xC4, 0xE2, 0x7B, 0x50, 0xF9, // vpdpbssd xmm7,xmm0,xmm1
        0xC5, 0xFA, 0x7F, 0x7B, 0x50, // vmovdqu [rbx+0x50],xmm7
        0xC5, 0xFA, 0x6F, 0x40, 0x50, // vmovdqu xmm0,[rax+0x50]
        0xC5, 0xFA, 0x6F, 0x48, 0x50, // vmovdqu xmm1,[rax+0x50]
        0xC4, 0x41, 0x39, 0xEF, 0xC0, // vpxor xmm8,xmm8,xmm8
        0xC4, 0x62, 0x78, 0xD2, 0xC1, // vpdpwuud xmm8,xmm0,xmm1
        0xC5, 0x7A, 0x7F, 0x43, 0x60, // vmovdqu [rbx+0x60],xmm8
        0xC4, 0x41, 0x31, 0xEF, 0xC9, // vpxor xmm9,xmm9,xmm9
        0xC4, 0x62, 0x7A, 0xD2, 0xC9, // vpdpwsud xmm9,xmm0,xmm1
        0xC5, 0x7A, 0x7F, 0x4B, 0x70, // vmovdqu [rbx+0x70],xmm9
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
    env.backend.mem.read(VirtAddr(0x2100), &mut v, acc).unwrap();
    for ((base, insn), e) in [
        (0usize, "vpdpbusd"),
        (16, "vpdpbusds"),
        (32, "vpdpwssd"),
        (48, "vpdpwssds"),
        (64, "vpdpbuud"),
        (80, "vpdpbssd"),
        (96, "vpdpwuud"),
        (112, "vpdpwsud"),
    ]
    .into_iter()
    .zip([
        0x0000_04f0,
        0x7fff_ffff,
        0x8000_0000,
        0x7fff_ffff,
        0x0003_f804,
        4,
        0xfffc_0002,
        0xfffe_0002,
    ]) {
        for lane in 0..4 {
            assert_eq!(w32(&v, base + lane * 4), e, "{insn} lane{lane}");
        }
    }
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

#[test]
fn run64_avxneconvert() {
    // AVX-NE-CONVERT。偶奇要素の拡張、broadcast、RNE 固定の
    // BF16 縮小（tie-to-even・NaN quiet・入力非正規フラッシュ）を見る。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3") | polyisa_guest_x86::FEAT_AVXNECONVERT;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    let mut half = Vec::new();
    for h in [0x3c00u16, 0x4000, 0x4200, 0x4400, 0x0001, 0, 0x7c01, 0] {
        half.extend(h.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2000), &half).unwrap();
    let mut fp = Vec::new();
    for x in [
        0x3f80_0000u32,
        0x3f80_8000,
        0x3f81_8000,
        0x7f81_2345,
        0x7f7f_ffff,
        0x007f_c000,
        0xbf80_0000,
        0,
    ] {
        fp.extend(x.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2020), &fp).unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x48, 0xBB, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2100
        0xC4, 0xE2, 0x79, 0xB0, 0x08, // vcvtneeph2ps xmm1,[rax]
        0xC5, 0xFA, 0x7F, 0x0B, // vmovdqu [rbx],xmm1
        0xC4, 0xE2, 0x78, 0xB0, 0x10, // vcvtneoph2ps xmm2,[rax]
        0xC5, 0xFA, 0x7F, 0x53, 0x10, // vmovdqu [rbx+0x10],xmm2
        0xC4, 0xE2, 0x7A, 0xB0, 0x18, // vcvtneebf162ps xmm3,[rax]
        0xC5, 0xFA, 0x7F, 0x5B, 0x20, // vmovdqu [rbx+0x20],xmm3
        0xC4, 0xE2, 0x7B, 0xB0, 0x20, // vcvtneobf162ps xmm4,[rax]
        0xC5, 0xFA, 0x7F, 0x63, 0x30, // vmovdqu [rbx+0x30],xmm4
        0xC4, 0xE2, 0x79, 0xB1, 0x28, // vbcstnesh2ps xmm5,[rax]
        0xC5, 0xFA, 0x7F, 0x6B, 0x40, // vmovdqu [rbx+0x40],xmm5
        0xC4, 0xE2, 0x7A, 0xB1, 0x30, // vbcstnebf162ps xmm6,[rax]
        0xC5, 0xFA, 0x7F, 0x73, 0x50, // vmovdqu [rbx+0x50],xmm6
        0xC5, 0xFE, 0x6F, 0x40, 0x20, // vmovdqu ymm0,[rax+0x20]
        0xC4, 0xE2, 0x7A, 0x72, 0xF8, // vcvtneps2bf16 xmm7,xmm0
        0xC5, 0xFA, 0x7F, 0x7B, 0x60, // vmovdqu [rbx+0x60],xmm7
        0xC4, 0x62, 0x7E, 0x72, 0xC0, // vcvtneps2bf16 xmm8,ymm0
        0xC5, 0x7A, 0x7F, 0x43, 0x70, // vmovdqu [rbx+0x70],xmm8
        0xC4, 0x62, 0x7D, 0xB0, 0x08, // vcvtneeph2ps ymm9,[rax]
        0xC5, 0x7E, 0x7F, 0x8B, 0x80, 0x00, 0x00, 0x00, // vmovdqu [rbx+0x80],ymm9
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
    let mut v = [0u8; 0xa0];
    env.backend.mem.read(VirtAddr(0x2100), &mut v, acc).unwrap();
    let even = [0x3f80_0000, 0x4040_0000, 0x3380_0000, 0x7fc0_2000];
    let odd = [0x4000_0000, 0x4080_0000, 0, 0];
    let bfe = [0x3c00_0000, 0x4200_0000, 0x0001_0000, 0x7c01_0000];
    let bfo = [0x4000_0000, 0x4400_0000, 0, 0];
    for (base, exp) in [(0usize, even), (16, odd), (32, bfe), (48, bfo)] {
        for (i, e) in exp.into_iter().enumerate() {
            assert_eq!(w32(&v, base + i * 4), e, "cvt at {base} lane{i}");
        }
    }
    for i in 0..4 {
        assert_eq!(w32(&v, 64 + i * 4), 0x3f80_0000, "bcst fp16 lane{i}");
        assert_eq!(w32(&v, 80 + i * 4), 0x3c00_0000, "bcst bf16 lane{i}");
    }
    assert_eq!(
        &v[0x60..0x68],
        &[0x80, 0x3f, 0x80, 0x3f, 0x82, 0x3f, 0xc1, 0x7f]
    );
    assert_eq!(
        &v[0x70..0x80],
        &[
            0x80, 0x3f, 0x80, 0x3f, 0x82, 0x3f, 0xc1, 0x7f, 0x80, 0x7f, 0, 0, 0x80, 0xbf, 0, 0
        ]
    );
    for (i, e) in even.into_iter().enumerate() {
        assert_eq!(w32(&v, 0x80 + i * 4), e, "ymm even lane{i}");
    }
    for i in 4..8 {
        assert_eq!(w32(&v, 0x80 + i * 4), 0, "ymm even upper lane{i}");
    }
}

#[test]
fn run64_vex_moves() {
    // VEX のデータ移動・比較・特殊演算（B1b-2）。x86_64_v3。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    // [0x2000] = f32 [1,-2,3,-4,5,-6,7,-8]。[0x2020] = f64 [1.5,-2.5]。
    let mut d0 = Vec::new();
    for i in 0..8 {
        let f = if i % 2 == 0 {
            (i / 2) as f32 * 2.0 + 1.0
        } else {
            -((i / 2) as f32 * 2.0 + 2.0)
        };
        d0.extend_from_slice(&f.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2000), &d0).unwrap();
    let mut d1 = Vec::new();
    d1.extend_from_slice(&1.5f64.to_le_bytes());
    d1.extend_from_slice(&(-2.5f64).to_le_bytes());
    env.backend.mem.write(VirtAddr(0x2020), &d1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2040), &0x1122_3344_5566_7788u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2048), &0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2050), &0x99AA_BBCC_DDEE_FF00u64.to_le_bytes())
        .unwrap();
    // [0x2060] = qword 0x11/0x22/0x33/0x44（vmovddup ymm 用）。
    let mut d2 = Vec::new();
    for i in 0..4u64 {
        d2.extend_from_slice(&(0x1111_1111_1111_1111u64 * (i + 1)).to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2060), &d2).unwrap();
    let d6: Vec<u8> = [0x0Au32, 0x0B, 0x0C, 0x0D]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    env.backend.mem.write(VirtAddr(0x2080), &d6).unwrap();
    let d7: Vec<u8> = [0x11u32, 0x12, 0x13, 0x14]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    env.backend.mem.write(VirtAddr(0x2090), &d7).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x20A0), &0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes())
        .unwrap();
    // [0x20B0] = 前半 0x80+i・後半 i（vpmovmskb と vpabsb 用）。
    let mut d3: Vec<u8> = (0..16u8).map(|i| 0x80 + i).collect();
    d3.extend(0..16u8);
    env.backend.mem.write(VirtAddr(0x20B0), &d3).unwrap();
    // [0x20D0] = s16 [1..=16]（vpmaddwd・vpmulhrsw 用）。
    let mut d4 = Vec::new();
    for i in 1..=16i16 {
        d4.extend_from_slice(&i.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x20D0), &d4).unwrap();
    // [0x20F0] = u16 [5,3,1,9,7,2,4,8]（vphminposuw 用）。
    let mut d5 = Vec::new();
    for i in [5u16, 3, 1, 9, 7, 2, 4, 8] {
        d5.extend_from_slice(&i.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x20F0), &d5).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2330), &0x1FC0u32.to_le_bytes())
        .unwrap();
    // [0x2340] = 全バイト 0x01（vtestps/vtestpd の符号ビット検査用）。
    env.backend
        .mem
        .write(VirtAddr(0x2340), &[0x01u8; 16])
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0xC5, 0xFC, 0x28, 0x00, // vmovaps ymm0,[rax]
        0xC5, 0xF9, 0x28, 0x48, 0x20, // vmovapd xmm1,[rax+0x20]
        0xC5, 0xF0, 0x12, 0x50, 0x40, // vmovlps xmm2,xmm1,[rax+0x40]
        0xC5, 0xF8, 0x29, 0x90, 0x00, 0x01, 0x00, 0x00, // vmovaps [rax+0x100],xmm2
        0xC5, 0xE8, 0x16, 0x58, 0x50, // vmovhps xmm3,xmm2,[rax+0x50]
        0xC5, 0xF8, 0x29, 0x98, 0x10, 0x01, 0x00, 0x00, // vmovaps [rax+0x110],xmm3
        0xC5, 0xE8, 0x16, 0xE3, // vmovlhps xmm4,xmm2,xmm3
        0xC5, 0xF8, 0x29, 0xA0, 0x20, 0x01, 0x00, 0x00, // vmovaps [rax+0x120],xmm4
        0xC5, 0xD8, 0x12, 0xEB, // vmovhlps xmm5,xmm4,xmm3
        0xC5, 0xF8, 0x29, 0xA8, 0x30, 0x01, 0x00, 0x00, // vmovaps [rax+0x130],xmm5
        0xC5, 0xFF, 0x12, 0x70, 0x60, // vmovddup ymm6,[rax+0x60]
        0xC5, 0xFC, 0x29, 0xB0, 0x40, 0x01, 0x00, 0x00, // vmovaps [rax+0x140],ymm6
        0xC5, 0xFA, 0x12, 0xB8, 0x80, 0x00, 0x00, 0x00, // vmovsldup xmm7,[rax+0x80]
        0xC5, 0xF8, 0x29, 0xB8, 0x60, 0x01, 0x00, 0x00, // vmovaps [rax+0x160],xmm7
        0xC5, 0x7A, 0x16, 0x80, 0x90, 0x00, 0x00, 0x00, // vmovshdup xmm8,[rax+0x90]
        0xC5, 0x78, 0x29, 0x80, 0x70, 0x01, 0x00, 0x00, // vmovaps [rax+0x170],xmm8
        0xC5, 0xFE, 0x6F, 0x90, 0xB0, 0x00, 0x00, 0x00, // vmovdqu ymm2,[rax+0xB0]
        0xC5, 0xFD, 0xD7, 0xDA, // vpmovmskb ebx,ymm2 → 0x0000FFFF
        0xC5, 0xFC, 0x50, 0xE8, // vmovmskps ebp,ymm0 → 0xAA
        0xC5, 0x7A, 0x7E, 0x90, 0xA0, 0x00, 0x00, 0x00, // vmovq xmm10,[rax+0xA0]
        0xC5, 0x78, 0x29, 0x90, 0x80, 0x01, 0x00, 0x00, // vmovaps [rax+0x180],xmm10
        0xBA, 0x78, 0x56, 0x34, 0x12, // mov edx,0x12345678
        0xC5, 0x79, 0x6E, 0xCA, // vmovd xmm9,edx
        0xC5, 0x79, 0x7E, 0xCE, // vmovd esi,xmm9
        0xC5, 0x7C, 0xC2, 0x18, 0x00, // vcmpeqps ymm11,ymm0,[rax],0
        0xC5, 0x7C, 0x29, 0x98, 0xB0, 0x01, 0x00, 0x00, // vmovaps [rax+0x1B0],ymm11
        0xC5, 0xF1, 0xC2, 0x50, 0x20, 0x08, // vcmpeq_uqpd xmm2,xmm1,[rax+0x20],8
        0xC5, 0xF8, 0x29, 0x90, 0xD0, 0x01, 0x00, 0x00, // vmovaps [rax+0x1D0],xmm2
        0xC5, 0xF2, 0xC2, 0x58, 0x40, 0x0D, // vcmpgess xmm3,xmm1,[rax+0x40],13
        0xC5, 0xF8, 0x29, 0x98, 0xE0, 0x01, 0x00, 0x00, // vmovaps [rax+0x1E0],xmm3
        0xC5, 0xF3, 0xC2, 0xE2, 0x1F, // vcmptrue_ussd xmm4,xmm1,xmm2,0x1F
        0xC5, 0xF8, 0x29, 0xA0, 0xF0, 0x01, 0x00, 0x00, // vmovaps [rax+0x1F0],xmm4
        0xC5, 0xFD, 0xF4, 0x28, // vpmuludq ymm5,ymm0,[rax]
        0xC5, 0xFC, 0x29, 0xA8, 0x20, 0x02, 0x00, 0x00, // vmovaps [rax+0x220],ymm5
        0xC5, 0xF1, 0xF5, 0x70, 0x20, // vpmaddwd xmm6,xmm1,[rax+0x20]
        0xC5, 0xF8, 0x29, 0xB0, 0x40, 0x02, 0x00, 0x00, // vmovaps [rax+0x240],xmm6
        0xC5, 0xFD, 0xF6, 0x38, // vpsadbw ymm7,ymm0,[rax]
        0xC5, 0xFC, 0x29, 0xB8, 0x50, 0x02, 0x00, 0x00, // vmovaps [rax+0x250],ymm7
        0xC4, 0x62, 0x71, 0x01, 0x40, 0x40, // vphaddw xmm8,xmm1,[rax+0x40]
        0xC5, 0x78, 0x29, 0x80, 0x70, 0x02, 0x00, 0x00, // vmovaps [rax+0x270],xmm8
        0xC4, 0x62, 0x7D, 0x06, 0x08, // vphsubd ymm9,ymm0,[rax]
        0xC5, 0x7C, 0x29, 0x88, 0x80, 0x02, 0x00, 0x00, // vmovaps [rax+0x280],ymm9
        0xC4, 0x62, 0x71, 0x04, 0x50, 0x60, // vpmaddubsw xmm10,xmm1,[rax+0x60]
        0xC5, 0x78, 0x29, 0x90, 0xA0, 0x02, 0x00, 0x00, // vmovaps [rax+0x2A0],xmm10
        0xC4, 0x62, 0x71, 0x0B, 0x58, 0x70, // vpmulhrsw xmm11,xmm1,[rax+0x70]
        0xC5, 0x78, 0x29, 0x98, 0xB0, 0x02, 0x00, 0x00, // vmovaps [rax+0x2B0],xmm11
        0xC4, 0x62, 0x79, 0x1C, 0xA0, 0xB0, 0x00, 0x00, 0x00, // vpabsb xmm12,[rax+0xB0]
        0xC5, 0x78, 0x29, 0xA0, 0xC0, 0x02, 0x00, 0x00, // vmovaps [rax+0x2C0],xmm12
        0xC4, 0x62, 0x79, 0x41, 0xA8, 0xF0, 0x00, 0x00, 0x00, // vphminposuw xmm13,[rax+0xF0]
        0xC5, 0x78, 0x29, 0xA8, 0xD0, 0x02, 0x00, 0x00, // vmovaps [rax+0x2D0],xmm13
        0xC4, 0x62, 0x71, 0x03, 0x70, 0x70, // vphaddsw xmm14,xmm1,[rax+0x70]
        0xC5, 0x78, 0x29, 0xB0, 0xE0, 0x02, 0x00, 0x00, // vmovaps [rax+0x2E0],xmm14
        0xC4, 0x62, 0x71, 0x05, 0xB8, 0x80, 0x00, 0x00, 0x00, // vphsubw xmm15,xmm1,[rax+0x80]
        0xC5, 0x78, 0x29, 0xB8, 0xF0, 0x02, 0x00, 0x00, // vmovaps [rax+0x2F0],xmm15
        0xC4, 0xE2, 0x7D, 0x17, 0x00, // vptest ymm0,[rax] → ZF=0
        0x0F, 0x95, 0xC1, // setnz cl → cl=1
        0xC4, 0x41, 0x01, 0xEF, 0xFF, // vpxor xmm15,xmm15,xmm15
        0xC4, 0x42, 0x79, 0x0E, 0xFF, // vtestps xmm15,xmm15 → ZF=1
        0x41, 0x0F, 0x94, 0xC2, // setz r10b → r10b=1
        // vtestps は符号ビットのみ検査：0x01 充填では a&c≠0 でも
        // ZF=1、CF=1（全ビット AND の VPTEST との差分）。
        0xC5, 0x7A, 0x6F, 0xB0, 0x40, 0x03, 0x00, 0x00, // vmovdqu xmm14,[rax+0x340]
        0xC4, 0x42, 0x79, 0x0E, 0xF6, // vtestps xmm14,xmm14 → ZF=1,CF=1
        0x41, 0x0F, 0x94, 0xC3, // setz r11b → r11b=1
        0x41, 0x0F, 0x92, 0xC1, // setc r9b → r9b=1
        0xC4, 0x42, 0x79, 0x0F, 0xF6, // vtestpd xmm14,xmm14 → ZF=1
        0x41, 0x0F, 0x94, 0xC4, // setz r12b → r12b=1
        0xC5, 0x7D, 0x50, 0xC0, // vmovmskpd r8d,ymm0 → 0xF
        0xC5, 0xFD, 0xE7, 0x80, 0x50, 0x03, 0x00, 0x00, // vmovntdq [rax+0x350],ymm0
        // VEX.128 の reg→reg ストア（29 形）は宛先 ymm 上位をゼロにする。
        0xC5, 0x7C, 0x10, 0x10, // vmovups ymm10,[rax]
        0xC4, 0xC1, 0x78, 0x29, 0xCA, // vmovaps xmm10,xmm1（ストア形）
        0xC5, 0x7C, 0x29, 0x90, 0x70, 0x03, 0x00, 0x00, // vmovaps [rax+0x370],ymm10
        0xC5, 0xF8, 0xAE, 0x90, 0x30, 0x03, 0x00, 0x00, // vldmxcsr [rax+0x330]
        0xC5, 0xF8, 0xAE, 0x98, 0x34, 0x03, 0x00, 0x00, // vstmxcsr [rax+0x334]
        0xC5, 0xFC, 0x2B, 0x80, 0x00, 0x03, 0x00, 0x00, // vmovntps [rax+0x300],ymm0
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
    let mut v = [0u8; 0x40];
    // vmovlps: lo=0x1122334455667788、hi=xmm1.hi（-2.5）。
    env.backend.mem.read(VirtAddr(0x2100), &mut v, acc).unwrap();
    assert_eq!(
        &v[..8],
        &0x1122_3344_5566_7788u64.to_le_bytes(),
        "vmovlps lo"
    );
    assert_eq!(&v[8..16], &(-2.5f64).to_le_bytes(), "vmovlps hi");
    // vmovhps: lo=xmm2.lo、hi=0x99AABBCCDDEEFF00。
    env.backend.mem.read(VirtAddr(0x2110), &mut v, acc).unwrap();
    assert_eq!(
        &v[..8],
        &0x1122_3344_5566_7788u64.to_le_bytes(),
        "vmovhps lo"
    );
    assert_eq!(
        &v[8..16],
        &0x99AA_BBCC_DDEE_FF00u64.to_le_bytes(),
        "vmovhps hi"
    );
    // vmovlhps: lo=xmm2.lo、hi=xmm3.lo。
    env.backend.mem.read(VirtAddr(0x2120), &mut v, acc).unwrap();
    assert_eq!(
        &v[..8],
        &0x1122_3344_5566_7788u64.to_le_bytes(),
        "vmovlhps lo"
    );
    assert_eq!(
        &v[8..16],
        &0x1122_3344_5566_7788u64.to_le_bytes(),
        "vmovlhps hi"
    );
    // vmovhlps: lo=xmm3.hi、hi=xmm4.hi。
    env.backend.mem.read(VirtAddr(0x2130), &mut v, acc).unwrap();
    assert_eq!(
        &v[0..8],
        &0x99AA_BBCC_DDEE_FF00u64.to_le_bytes(),
        "vmovhlps lo"
    );
    assert_eq!(
        &v[8..16],
        &0x1122_3344_5566_7788u64.to_le_bytes(),
        "vmovhlps hi"
    );
    // vmovddup ymm: [q0,q0,q2,q2]。
    env.backend.mem.read(VirtAddr(0x2140), &mut v, acc).unwrap();
    {
        let q = |i: usize| u64::from_le_bytes(v[i * 8..i * 8 + 8].try_into().unwrap());
        assert_eq!(q(0), 0x1111_1111_1111_1111, "vmovddup q0");
        assert_eq!(q(1), 0x1111_1111_1111_1111, "vmovddup q1");
        assert_eq!(q(2), 0x3333_3333_3333_3333, "vmovddup q2");
        assert_eq!(q(3), 0x3333_3333_3333_3333, "vmovddup q3");
    }
    // vmovsldup: [0x0A,0x0A,0x0C,0x0C]。
    env.backend.mem.read(VirtAddr(0x2160), &mut v, acc).unwrap();
    {
        let d = |i: usize| u32::from_le_bytes(v[i * 4..i * 4 + 4].try_into().unwrap());
        assert_eq!(d(0), 0x0A);
        assert_eq!(d(1), 0x0A);
        assert_eq!(d(2), 0x0C);
        assert_eq!(d(3), 0x0C);
    }
    // vmovshdup: [0x12,0x12,0x14,0x14]。
    env.backend.mem.read(VirtAddr(0x2170), &mut v, acc).unwrap();
    {
        let d = |i: usize| u32::from_le_bytes(v[i * 4..i * 4 + 4].try_into().unwrap());
        assert_eq!(d(0), 0x12);
        assert_eq!(d(1), 0x12);
        assert_eq!(d(2), 0x14);
        assert_eq!(d(3), 0x14);
    }
    // vmovq load: lo=0xDEADBEEFCAFEBABE、hi=0。
    env.backend.mem.read(VirtAddr(0x2180), &mut v, acc).unwrap();
    assert_eq!(&v[..8], &0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes(), "vmovq lo");
    assert_eq!(&v[8..16], &[0u8; 8], "vmovq hi");
    // vcmpeqps: 全要素一致 → 全 1。
    env.backend.mem.read(VirtAddr(0x21B0), &mut v, acc).unwrap();
    assert!(v[..32].iter().all(|b| *b == 0xFF), "vcmpeqps");
    // vcmppd UEQ: 両要素一致 → 全 1。
    env.backend.mem.read(VirtAddr(0x21D0), &mut v, acc).unwrap();
    assert!(v[..16].iter().all(|b| *b == 0xFF), "vcmppd ueq");
    // vcmpgess: 下位のみマスク（a=+0.0、c=[rax+0x40] の f32 =
    // 0x55667788 ≈ 6.05e13 → GE は偽）。上位は src1 のまま。
    env.backend.mem.read(VirtAddr(0x21E0), &mut v, acc).unwrap();
    assert_eq!(&v[..4], &[0u8; 4], "vcmpgess lo");
    assert_eq!(&v[4..16], &d1[4..16], "vcmpss upper");
    // vcmptrue_ussd: 下位 qword 全 1、上位は src1 の上位。
    env.backend.mem.read(VirtAddr(0x21F0), &mut v, acc).unwrap();
    assert!(v[..8].iter().all(|b| *b == 0xFF), "vcmpsd true lo");
    assert_eq!(&v[8..16], &(-2.5f64).to_le_bytes(), "vcmpsd hi");
    // vpmuludq ymm: 偶数 u32 × 偶数 u32。ymm0 dword = f32 ビット。
    env.backend.mem.read(VirtAddr(0x2220), &mut v, acc).unwrap();
    {
        let f32d: Vec<u32> = (0..8)
            .map(|i| u32::from_le_bytes(d0[i * 4..i * 4 + 4].try_into().unwrap()))
            .collect();
        for i in 0..4 {
            let e = (f32d[i * 2] as u64).wrapping_mul(f32d[i * 2] as u64);
            let q = u64::from_le_bytes(v[i * 8..i * 8 + 8].try_into().unwrap());
            assert_eq!(q, e, "vpmuludq q{i}");
        }
    }
    // vpmaddwd: xmm1 の s16 × [0x2020] の s16。xmm1 = f64 ビット →
    // 1.5 = 0x3FF8_0000_0000_0000 → w = [0,0,0,0x3FF8]、
    // -2.5 = 0xC004_0000_0000_0000 → w = [0,0,0,0xC004]。
    // d0 = a0*b0+a1*b1 = 0。1.5-hi: 0*0 + 0x3FF8*0xC004 = ?
    env.backend.mem.read(VirtAddr(0x2240), &mut v, acc).unwrap();
    {
        let a: Vec<i16> = (0..8)
            .map(|i| i16::from_le_bytes(d1[i * 2..i * 2 + 2].try_into().unwrap()))
            .collect();
        let c: Vec<i16> = (0..8)
            .map(|i| i16::from_le_bytes(d1[i * 2..i * 2 + 2].try_into().unwrap()))
            .collect();
        for i in 0..4 {
            let e = (a[i * 2] as i32) * (c[i * 2] as i32)
                + (a[i * 2 + 1] as i32) * (c[i * 2 + 1] as i32);
            let x = i32::from_le_bytes(v[i * 4..i * 4 + 4].try_into().unwrap());
            assert_eq!(x, e, "vpmaddwd d{i}");
        }
    }
    // vpsadbw ymm: 各 qword の 8 バイト絶対差分和（同じデータ → 0）。
    env.backend.mem.read(VirtAddr(0x2250), &mut v, acc).unwrap();
    {
        for i in 0..4 {
            let w = u16::from_le_bytes(v[i * 8..i * 8 + 2].try_into().unwrap());
            assert_eq!(w, 0, "vpsadbw w{i}");
        }
    }
    // vphaddw: [0x2040] s16 = [0x7788,0x5566,0x3344,0x1122,0xFF00,
    // 0xDDEE,0xBBCC,0x99AA]。dst lo4 = 自身のペア和、hi4 = mem のペア和。
    env.backend.mem.read(VirtAddr(0x2270), &mut v, acc).unwrap();
    {
        let s: Vec<i16> = (0..8)
            .map(|i| i16::from_le_bytes(d1[i * 2..i * 2 + 2].try_into().unwrap()))
            .collect();
        let c: Vec<i16> = [
            0x7788u16 as i16,
            0x5566,
            0x3344,
            0x1122,
            0xBABEu16 as i16,
            0xCAFEu16 as i16,
            0xBEEFu16 as i16,
            0xDEADu16 as i16,
        ]
        .to_vec();
        for i in 0..4 {
            let e = s[i * 2].wrapping_add(s[i * 2 + 1]);
            let x = i16::from_le_bytes(v[i * 2..i * 2 + 2].try_into().unwrap());
            assert_eq!(x, e, "vphaddw w{i}");
            let e2 = c[i * 2].wrapping_add(c[i * 2 + 1]);
            let x2 = i16::from_le_bytes(v[(i + 4) * 2..(i + 4) * 2 + 2].try_into().unwrap());
            assert_eq!(x2, e2, "vphaddw whi{i}");
        }
    }
    // vphsubd ymm: lo4 = s1 のペア差、hi4 = s2 のペア差（レーン内）。
    env.backend.mem.read(VirtAddr(0x2280), &mut v, acc).unwrap();
    {
        let s: Vec<i32> = (0..8)
            .map(|i| i32::from_le_bytes(d0[i * 4..i * 4 + 4].try_into().unwrap()))
            .collect();
        for l in 0..2 {
            for i in 0..2 {
                let e = s[l * 4 + i * 2].wrapping_sub(s[l * 4 + i * 2 + 1]);
                let x =
                    i32::from_le_bytes(v[(l * 4 + i) * 4..(l * 4 + i) * 4 + 4].try_into().unwrap());
                assert_eq!(x, e, "vphsubd l{l} d{i}");
                let e2 = s[l * 4 + i * 2].wrapping_sub(s[l * 4 + i * 2 + 1]);
                let x2 = i32::from_le_bytes(
                    v[(l * 4 + i + 2) * 4..(l * 4 + i + 2) * 4 + 4]
                        .try_into()
                        .unwrap(),
                );
                assert_eq!(x2, e2, "vphsubd l{l} dhi{i}");
            }
        }
    }
    // vpmaddubsw: src1 = xmm1（d1 = f64 ビット列、u8）、src2 =
    // [0x2060]（d2 前半 = 0x11 充填、s8）。
    env.backend.mem.read(VirtAddr(0x22A0), &mut v, acc).unwrap();
    {
        let s = &d1[..16];
        let c = &d2[..16];
        for i in 0..8 {
            let e = (s[i * 2] as i32 * (c[i * 2] as i8) as i32
                + s[i * 2 + 1] as i32 * (c[i * 2 + 1] as i8) as i32)
                .clamp(-32768, 32767) as i16;
            let x = i16::from_le_bytes(v[i * 2..i * 2 + 2].try_into().unwrap());
            assert_eq!(x, e, "vpmaddubsw w{i}");
        }
    }
    // vpmulhrsw: ((a*c)<<1 + 0x8000)>>16。src2 = [0x2070] =
    // [0x3333×4, 0x4444×4]。
    env.backend.mem.read(VirtAddr(0x22B0), &mut v, acc).unwrap();
    {
        let s: Vec<i16> = (0..8)
            .map(|i| i16::from_le_bytes(d1[i * 2..i * 2 + 2].try_into().unwrap()))
            .collect();
        let c: Vec<i16> = [0x3333i16; 4]
            .iter()
            .chain([0x4444i16; 4].iter())
            .copied()
            .collect();
        for i in 0..8 {
            let e = (((s[i] as i32 * c[i] as i32) * 2 + 0x8000) >> 16) as i16;
            let x = i16::from_le_bytes(v[i * 2..i * 2 + 2].try_into().unwrap());
            assert_eq!(x, e, "vpmulhrsw w{i}");
        }
    }
    // vphaddsw: dst lo4 = src1 の飽和ペア和、hi4 = src2 の飽和ペア和。
    // src2 = [0x2070]。0x4444+0x4444 は飽和。
    env.backend.mem.read(VirtAddr(0x22E0), &mut v, acc).unwrap();
    {
        let s: Vec<i16> = (0..8)
            .map(|i| i16::from_le_bytes(d1[i * 2..i * 2 + 2].try_into().unwrap()))
            .collect();
        let c: Vec<i16> = [0x3333i16; 4]
            .iter()
            .chain([0x4444i16; 4].iter())
            .copied()
            .collect();
        for i in 0..8 {
            let src = if i < 4 { &s } else { &c };
            let j = (i % 4) * 2;
            let e = (src[j] as i32 + src[j + 1] as i32).clamp(-32768, 32767) as i16;
            let x = i16::from_le_bytes(v[i * 2..i * 2 + 2].try_into().unwrap());
            assert_eq!(x, e, "vphaddsw w{i}");
        }
    }
    // vphsubw: dst lo4 = src1 のペア差、hi4 = src2 のペア差。src2 =
    // [0x2080] = u16 [0xA,0,0xB,0,0xC,0,0xD,0]。
    env.backend.mem.read(VirtAddr(0x22F0), &mut v, acc).unwrap();
    {
        let s: Vec<i16> = (0..8)
            .map(|i| i16::from_le_bytes(d1[i * 2..i * 2 + 2].try_into().unwrap()))
            .collect();
        let c: Vec<i16> = [0xA, 0, 0xB, 0, 0xC, 0, 0xD, 0].to_vec();
        for i in 0..8 {
            let src = if i < 4 { &s } else { &c };
            let j = (i % 4) * 2;
            let e = src[j].wrapping_sub(src[j + 1]);
            let x = i16::from_le_bytes(v[i * 2..i * 2 + 2].try_into().unwrap());
            assert_eq!(x, e, "vphsubw w{i}");
        }
    }
    // vpabsb: [0x20B0] = [0x80..0x8F] → [0x80,0x7F..0x70]。
    env.backend.mem.read(VirtAddr(0x22C0), &mut v, acc).unwrap();
    for (i, &x) in v[..16].iter().enumerate() {
        assert_eq!(x, (0x80u8).wrapping_sub(i as u8), "vpabsb b{i}");
    }
    // vphminposuw: [0x20F0] u16 = [5,3,1,9,7,2,4,8] → min=1 idx=2。
    env.backend.mem.read(VirtAddr(0x22D0), &mut v, acc).unwrap();
    assert_eq!(&v[..2], &1u16.to_le_bytes(), "vphminposuw min");
    assert_eq!(&v[2..4], &2u16.to_le_bytes(), "vphminposuw idx");
    // vpmovmskb ymm: 前半 16 バイトが符号付き → 0x0000FFFF。
    assert_eq!(env.backend.get(Gpr(3).state()), 0x0000_FFFF, "vpmovmskb");
    // vmovmskps ymm: [1,-2,3,-4,5,-6,7,-8] → 0b10101010。
    assert_eq!(env.backend.get(Gpr(5).state()), 0xAA, "vmovmskps");
    // vmovd: edx=0x12345678 → esi。
    assert_eq!(env.backend.get(Gpr(6).state()), 0x1234_5678, "vmovd");
    // vptest: ymm0 & [rax] ≠ 0 → ZF=0（cl=1）。vtestps xmm15=0 →
    // ZF=1（r10b=1）。
    assert_eq!(env.backend.get(Gpr(1).state()), 1, "vptest ZF=0");
    assert_eq!(env.backend.get(Gpr(10).state()), 1, "vtestps ZF=1");
    // vtestps/vtestpd: 0x01 充填は符号ビットを持たないので
    // ZF=1・CF=1（全ビット AND なら CF=0、ZF=0 になる入力）。
    assert_eq!(env.backend.get(Gpr(11).state()), 1, "vtestps sign ZF");
    assert_eq!(env.backend.get(Gpr(9).state()), 1, "vtestps sign CF");
    assert_eq!(env.backend.get(Gpr(12).state()), 1, "vtestpd sign ZF");
    // vmovmskpd ymm: 各 qword の bit63 = 第 2 f32 の符号 → 0b1111。
    assert_eq!(env.backend.get(Gpr(8).state()), 0xF, "vmovmskpd");
    // vmovntps/vmovntdq: ymm0 をそのまま保存。
    env.backend.mem.read(VirtAddr(0x2300), &mut v, acc).unwrap();
    assert_eq!(&v[..32], &d0[..], "vmovntps");
    env.backend.mem.read(VirtAddr(0x2350), &mut v, acc).unwrap();
    assert_eq!(&v[..32], &d0[..], "vmovntdq");
    // vmovaps xmm10,xmm1: L=0 reg→reg は ymm10 上位をゼロにする。
    env.backend.mem.read(VirtAddr(0x2370), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &d1[..16], "vmovaps r-r lo");
    assert_eq!(&v[16..32], &[0u8; 16], "vmovaps r-r ymm_hi=0");
    // vstmxcsr: vldmxcsr した 0x1FC0 の往復。
    env.backend.mem.read(VirtAddr(0x2334), &mut v, acc).unwrap();
    assert_eq!(&v[..4], &0x1FC0u32.to_le_bytes(), "vstmxcsr");
}

#[test]
fn run64_vex_cvt_shuf() {
    // VEX の変換・シャッフル系（B1b-3）。x86_64_v3。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    // [0x2000] = f32 [1.0,2.5,-3.5,4.0,5.0,-6.0,7.5,-8.5]。
    let mut d = Vec::new();
    for f in [1.0f32, 2.5, -3.5, 4.0, 5.0, -6.0, 7.5, -8.5] {
        d.extend_from_slice(&f.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2000), &d).unwrap();
    // [0x2020] = f64 [1.5,-2.5,3.5,-4.5]。
    let mut d = Vec::new();
    for f in [1.5f64, -2.5, 3.5, -4.5] {
        d.extend_from_slice(&f.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2020), &d).unwrap();
    // [0x2040] = s32 [1..=-8 交互]。
    let mut d = Vec::new();
    for i in [1i32, -2, 3, -4, 5, -6, 7, -8] {
        d.extend_from_slice(&i.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2040), &d).unwrap();
    // [0x2060] = s16 [1..=-8 交互]。
    let mut d = Vec::new();
    for i in [1i16, -2, 3, -4, 5, -6, 7, -8] {
        d.extend_from_slice(&i.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2060), &d).unwrap();
    // [0x2080] = 0x40..0x5F、[0x20A0] = 0x60..0x7F。
    env.backend
        .mem
        .write(VirtAddr(0x2080), &(0x40u8..0x60).collect::<Vec<_>>())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x20A0), &(0x60u8..0x80).collect::<Vec<_>>())
        .unwrap();
    // [0x20C0] = f32 9.5、[0x20C8] = f64 -7.25、[0x20D0] = s32 42。
    env.backend
        .mem
        .write(VirtAddr(0x20C0), &9.5f32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x20C8), &(-7.25f64).to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x20D0), &42i32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0xC5, 0xFC, 0x5A, 0x08, // vcvtps2pd ymm1,[rax]
        0xC5, 0xFD, 0x29, 0x88, 0x00, 0x01, 0x00, 0x00, // vmovapd [rax+0x100],ymm1
        0xC5, 0xFD, 0x5A, 0x50, 0x20, // vcvtpd2ps xmm2,[rax+0x20]
        0xC5, 0xF8, 0x29, 0x90, 0x20, 0x01, 0x00, 0x00, // vmovaps [rax+0x120],xmm2
        0xC5, 0xFC, 0x5B, 0x58, 0x40, // vcvtdq2ps ymm3,[rax+0x40]
        0xC5, 0xFC, 0x29, 0x98, 0x40, 0x01, 0x00, 0x00, // vmovaps [rax+0x140],ymm3
        0xC5, 0xF9, 0x5B, 0x20, // vcvtps2dq xmm4,[rax]
        0xC5, 0xF9, 0x7F, 0xA0, 0x60, 0x01, 0x00, 0x00, // vmovdqa [rax+0x160],xmm4
        0xC5, 0xFA, 0x5B, 0x28, // vcvttps2dq xmm5,[rax]
        0xC5, 0xF9, 0x7F, 0xA8, 0x70, 0x01, 0x00, 0x00, // vmovdqa [rax+0x170],xmm5
        0xC5, 0xFB, 0xE6, 0x70, 0x20, // vcvtpd2dq xmm6,[rax+0x20]
        0xC5, 0xF9, 0x7F, 0xB0, 0x80, 0x01, 0x00, 0x00, // vmovdqa [rax+0x180],xmm6
        0xC5, 0xFF, 0xE6, 0x78, 0x20, // vcvtpd2dq xmm7,[rax+0x20] (L=1)
        0xC5, 0xF9, 0x7F, 0xB8, 0x90, 0x01, 0x00, 0x00, // vmovdqa [rax+0x190],xmm7
        0xC5, 0x7E, 0xE6, 0x40, 0x40, // vcvtdq2pd ymm8,[rax+0x40]
        0xC5, 0x7D, 0x29, 0x80, 0xA0, 0x01, 0x00, 0x00, // vmovapd [rax+0x1A0],ymm8
        0xC5, 0x7A, 0x6F, 0x88, 0x90, 0x00, 0x00, 0x00, // vmovdqu xmm9,[rax+0x90]
        0xC5, 0x32, 0x5A, 0x90, 0xC0, 0x00, 0x00, 0x00, // vcvtss2sd xmm10,xmm9,[rax+0xC0]
        0xC5, 0x7A, 0x7F, 0x90, 0xC0, 0x01, 0x00, 0x00, // vmovdqu [rax+0x1C0],xmm10
        0xC5, 0x7A, 0x6F, 0x98, 0xA0, 0x00, 0x00, 0x00, // vmovdqu xmm11,[rax+0xA0]
        0xC5, 0x23, 0x5A, 0xA0, 0xC8, 0x00, 0x00, 0x00, // vcvtsd2ss xmm12,xmm11,[rax+0xC8]
        0xC5, 0x7A, 0x7F, 0xA0, 0xD0, 0x01, 0x00, 0x00, // vmovdqu [rax+0x1D0],xmm12
        0xC5, 0x7A, 0x6F, 0xB0, 0x80, 0x00, 0x00, 0x00, // vmovdqu xmm14,[rax+0x80]
        0xC5, 0x0A, 0x2A, 0xA8, 0xD0, 0x00, 0x00, 0x00, // vcvtsi2ss xmm13,xmm14,[rax+0xD0]
        0xC5, 0x7A, 0x7F, 0xA8, 0xE0, 0x01, 0x00, 0x00, // vmovdqu [rax+0x1E0],xmm13
        0xC5, 0x0B, 0x2A, 0xB8, 0xD0, 0x00, 0x00, 0x00, // vcvtsi2sd xmm15,xmm14,[rax+0xD0]
        0xC5, 0x7A, 0x7F, 0xB8, 0xF0, 0x01, 0x00, 0x00, // vmovdqu [rax+0x1F0],xmm15
        0xC5, 0xFA, 0x2C, 0x88, 0xC0, 0x00, 0x00, 0x00, // vcvttss2si ecx,[rax+0xC0]
        0x89, 0x88, 0x00, 0x02, 0x00, 0x00, // mov [rax+0x200],ecx
        0xC4, 0xE1, 0xFB, 0x2D, 0x90, 0xC8, 0x00, 0x00, 0x00, // vcvtsd2si rdx,[rax+0xC8]
        0x48, 0x89, 0x90, 0x08, 0x02, 0x00, 0x00, // mov [rax+0x208],rdx
        0xC5, 0xFE, 0x6F, 0x80, 0x80, 0x00, 0x00, 0x00, // vmovdqu ymm0,[rax+0x80]
        0xC5, 0xFE, 0x6F, 0x88, 0xA0, 0x00, 0x00, 0x00, // vmovdqu ymm1,[rax+0xA0]
        0xC5, 0xFC, 0xC6, 0xD1, 0x1B, // vshufps ymm2,ymm0,ymm1,0x1B
        0xC5, 0xFC, 0x29, 0x90, 0x20, 0x02, 0x00, 0x00, // vmovaps [rax+0x220],ymm2
        0xC5, 0xFD, 0xC6, 0xD9, 0x09, // vshufpd ymm3,ymm0,ymm1,0x09
        0xC5, 0xFD, 0x29, 0x98, 0x40, 0x02, 0x00, 0x00, // vmovapd [rax+0x240],ymm3
        0xC5, 0xFD, 0x70, 0xA0, 0x80, 0x00, 0x00, 0x00, 0x1B, // vpshufd ymm4,[rax+0x80],0x1B
        0xC5, 0xFD, 0x7F, 0xA0, 0x60, 0x02, 0x00, 0x00, // vmovdqa [rax+0x260],ymm4
        0xC5, 0xFA, 0x70, 0x68, 0x60, 0x1B, // vpshufhw xmm5,[rax+0x60],0x1B
        0xC5, 0xF9, 0x7F, 0xA8, 0x80, 0x02, 0x00, 0x00, // vmovdqa [rax+0x280],xmm5
        0xC5, 0xFB, 0x70, 0x68, 0x60, 0x1B, // vpshuflw xmm5,[rax+0x60],0x1B
        0xC5, 0xF9, 0x7F, 0xA8, 0x90, 0x02, 0x00, 0x00, // vmovdqa [rax+0x290],xmm5
        0xC5, 0xFD, 0x60, 0xF1, // vpunpcklbw ymm6,ymm0,ymm1
        0xC5, 0xFD, 0x7F, 0xB0, 0xA0, 0x02, 0x00, 0x00, // vmovdqa [rax+0x2A0],ymm6
        0xC5, 0x7A, 0x6F, 0x80, 0x80, 0x00, 0x00, 0x00, // vmovdqu xmm8,[rax+0x80]
        0xC5, 0x7A, 0x6F, 0x88, 0x90, 0x00, 0x00, 0x00, // vmovdqu xmm9,[rax+0x90]
        0xC4, 0x41, 0x39, 0x6D, 0xD1, // vpunpckhqdq xmm10,xmm8,xmm9
        0xC5, 0x79, 0x7F, 0x90, 0xC0, 0x02, 0x00, 0x00, // vmovdqa [rax+0x2C0],xmm10
        0xC5, 0xFC, 0x14, 0xF1, // vunpcklps ymm6,ymm0,ymm1
        0xC5, 0xFD, 0x7F, 0xB0, 0xD0, 0x02, 0x00, 0x00, // vmovdqa [rax+0x2D0],ymm6
        0xC4, 0x41, 0x39, 0x15, 0xD1, // vunpckhpd xmm10,xmm8,xmm9
        0xC5, 0x79, 0x7F, 0x90, 0xF0, 0x02, 0x00, 0x00, // vmovdqa [rax+0x2F0],xmm10
        0xC4, 0xE2, 0x7D, 0x00, 0xA8, 0xE0, 0x00, 0x00, 0x00, // vpshufb ymm5,ymm0,[rax+0xE0]
        0xC5, 0xFD, 0x7F, 0xA8, 0x00, 0x03, 0x00, 0x00, // vmovdqa [rax+0x300],ymm5
        0xC5, 0xF9, 0x6F, 0x50, 0x60, // vmovdqa xmm2,[rax+0x60]
        0xC5, 0xE9, 0x63, 0x78, 0x60, // vpacksswb xmm7,xmm2,[rax+0x60]
        0xC5, 0xF9, 0x7F, 0xB8, 0x20, 0x03, 0x00, 0x00, // vmovdqa [rax+0x320],xmm7
        0xC5, 0xFD, 0x6F, 0x58, 0x40, // vmovdqa ymm3,[rax+0x40]
        0xC4, 0xE2, 0x65, 0x2B, 0xE3, // vpackusdw ymm4,ymm3,ymm3
        0xC5, 0xFD, 0x7F, 0xA0, 0x40, 0x03, 0x00, 0x00, // vmovdqa [rax+0x340],ymm4
        0x44, 0x0F, 0x5B, 0x50, 0x40, // cvtdq2ps xmm10,[rax+0x40]
        0xC5, 0x79, 0x7F, 0x90, 0x60, 0x03, 0x00, 0x00, // vmovdqa [rax+0x360],xmm10
        0xF3, 0x44, 0x0F, 0x5B, 0x18, // cvttps2dq xmm11,[rax]
        0xC5, 0x79, 0x7F, 0x98, 0x70, 0x03, 0x00, 0x00, // vmovdqa [rax+0x370],xmm11
        0x66, 0x44, 0x0F, 0x6F, 0x60, 0x60, // movdqa xmm12,[rax+0x60]
        0x66, 0x44, 0x0F, 0x63, 0x60, 0x60, // packsswb xmm12,[rax+0x60]
        0x66, 0x44, 0x0F, 0x7F, 0xA0, 0x80, 0x03, 0x00, 0x00, // movdqa [rax+0x380],xmm12
        0x31, 0xFF, // xor edi,edi
        0xB8, 0x3C, 0x00, 0x00, 0x00, // mov eax,60
        0x0F, 0x05, // syscall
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
    let mut v = [0u8; 0x40];
    let f64v = |a: [f64; 4]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let f32v = |a: [f32; 4]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let i32v = |a: [i32; 4]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let u32v = |a: &[u32]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    // vcvtps2pd ymm: [rax] の f32 4 個 → f64。
    env.backend.mem.read(VirtAddr(0x2100), &mut v, acc).unwrap();
    assert_eq!(&v[..32], &f64v([1.0, 2.5, -3.5, 4.0])[..], "vcvtps2pd");
    // vcvtpd2ps xmm: ymm ソース → f32 4 個。
    env.backend.mem.read(VirtAddr(0x2120), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &f32v([1.5, -2.5, 3.5, -4.5])[..], "vcvtpd2ps");
    // vcvtdq2ps ymm: s32 8 個 → f32。
    env.backend.mem.read(VirtAddr(0x2140), &mut v, acc).unwrap();
    let mut e = f32v([1.0, -2.0, 3.0, -4.0]);
    e.extend(f32v([5.0, -6.0, 7.0, -8.0]));
    assert_eq!(&v[..32], &e[..], "vcvtdq2ps");
    // vcvtps2dq: 最近接（偶数丸め）。2.5→2、-3.5→-4。
    env.backend.mem.read(VirtAddr(0x2160), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &i32v([1, 2, -4, 4])[..], "vcvtps2dq");
    // vcvttps2dq: 切り捨て。
    env.backend.mem.read(VirtAddr(0x2170), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &i32v([1, 2, -3, 4])[..], "vcvttps2dq");
    // vcvtpd2dq L=0: 下位 2 要素のみ、上位 64 ビットは 0。
    env.backend.mem.read(VirtAddr(0x2180), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &i32v([2, -2, 0, 0])[..], "vcvtpd2dq l0");
    // vcvtpd2dq L=1: ymm ソース → xmm 4 要素。
    env.backend.mem.read(VirtAddr(0x2190), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &i32v([2, -2, 4, -4])[..], "vcvtpd2dq l1");
    // vcvtdq2pd ymm: 128 ビットソースの s32 4 個 → f64。
    env.backend.mem.read(VirtAddr(0x21A0), &mut v, acc).unwrap();
    assert_eq!(&v[..32], &f64v([1.0, -2.0, 3.0, -4.0])[..], "vcvtdq2pd");
    // vcvtss2sd: lo64 だけ変換、hi64 は vvvv ソース（xmm9）のまま。
    env.backend.mem.read(VirtAddr(0x21C0), &mut v, acc).unwrap();
    assert_eq!(&v[..8], &9.5f64.to_le_bytes(), "vcvtss2sd lo");
    assert_eq!(
        &v[8..16],
        &0x5F5E_5D5C_5B5A_5958u64.to_le_bytes(),
        "vcvtss2sd hi"
    );
    // vcvtsd2ss: lo32 変換、残りは xmm11。
    env.backend.mem.read(VirtAddr(0x21D0), &mut v, acc).unwrap();
    assert_eq!(&v[..4], &(-7.25f32).to_le_bytes(), "vcvtsd2ss lo");
    assert_eq!(
        &v[4..16],
        &u32v(&[0x67666564, 0x6B6A6968, 0x6F6E6D6C])[..],
        "vcvtsd2ss hi"
    );
    // vcvtsi2ss / vcvtsi2sd: 変換結果を vvvv（xmm14）へマージ。
    env.backend.mem.read(VirtAddr(0x21E0), &mut v, acc).unwrap();
    assert_eq!(&v[..4], &42.0f32.to_le_bytes(), "vcvtsi2ss lo");
    assert_eq!(
        &v[4..16],
        &u32v(&[0x47464544, 0x4B4A4948, 0x4F4E4D4C])[..],
        "vcvtsi2ss hi"
    );
    env.backend.mem.read(VirtAddr(0x21F0), &mut v, acc).unwrap();
    assert_eq!(&v[..8], &42.0f64.to_le_bytes(), "vcvtsi2sd lo");
    assert_eq!(
        &v[8..16],
        &0x4F4E_4D4C_4B4A_4948u64.to_le_bytes(),
        "vcvtsi2sd hi"
    );
    // vcvttss2si: 9.5 切り捨て = 9。vcvtsd2si: -7.25 最近接 = -7。
    env.backend.mem.read(VirtAddr(0x2200), &mut v, acc).unwrap();
    assert_eq!(&v[..4], &9i32.to_le_bytes(), "vcvttss2si");
    env.backend.mem.read(VirtAddr(0x2208), &mut v, acc).unwrap();
    assert_eq!(&v[..8], &(-7i64).to_le_bytes(), "vcvtsd2si");
    // vshufps 0x1B: 各レーン [a3,a2,c1,c0]。
    env.backend.mem.read(VirtAddr(0x2220), &mut v, acc).unwrap();
    let mut e = u32v(&[0x4F4E4D4C, 0x4B4A4948, 0x67666564, 0x63626160]);
    e.extend(u32v(&[0x5F5E5D5C, 0x5B5A5958, 0x77767574, 0x73727170]));
    assert_eq!(&v[..32], &e[..], "vshufps");
    // vshufpd 0x09: L0 は imm[1:0]=01 → [a1,c0]、L1 は imm[3:2]=10 → [a0,c1]。
    env.backend.mem.read(VirtAddr(0x2240), &mut v, acc).unwrap();
    let mut e = 0x4F4E_4D4C_4B4A_4948u64.to_le_bytes().to_vec();
    e.extend(0x6766_6564_6362_6160u64.to_le_bytes());
    e.extend(0x5756_5554_5352_5150u64.to_le_bytes());
    e.extend(0x7F7E_7D7C_7B7A_7978u64.to_le_bytes());
    assert_eq!(&v[..32], &e[..], "vshufpd");
    // vpshufd 0x1B: 各レーンの dword 逆順。
    env.backend.mem.read(VirtAddr(0x2260), &mut v, acc).unwrap();
    let mut e = u32v(&[0x4F4E4D4C, 0x4B4A4948, 0x47464544, 0x43424140]);
    e.extend(u32v(&[0x5F5E5D5C, 0x5B5A5958, 0x57565554, 0x53525150]));
    assert_eq!(&v[..32], &e[..], "vpshufd");
    // vpshufhw/vpshuflw 0x1B: 上位/下位 4 ワード逆順。
    env.backend.mem.read(VirtAddr(0x2280), &mut v, acc).unwrap();
    let mut e = Vec::new();
    for i in [1i16, -2, 3, -4, -8, 7, -6, 5] {
        e.extend_from_slice(&i.to_le_bytes());
    }
    assert_eq!(&v[..16], &e[..], "vpshufhw");
    env.backend.mem.read(VirtAddr(0x2290), &mut v, acc).unwrap();
    let mut e = Vec::new();
    for i in [-4i16, 3, -2, 1, 5, -6, 7, -8] {
        e.extend_from_slice(&i.to_le_bytes());
    }
    assert_eq!(&v[..16], &e[..], "vpshuflw");
    // vpunpcklbw: 各レーンで下位 8 バイトを交互に。
    env.backend.mem.read(VirtAddr(0x22A0), &mut v, acc).unwrap();
    let mut e = Vec::new();
    for base in [0x40u8, 0x50] {
        for i in 0..8u8 {
            e.push(base + i);
            e.push(base + 0x20 + i);
        }
    }
    assert_eq!(&v[..32], &e[..], "vpunpcklbw");
    // vpunpckhqdq/vunpckhpd: 上位 qword 同士。
    let hi = [
        0x4F4E_4D4C_4B4A_4948u64.to_le_bytes(),
        0x5F5E_5D5C_5B5A_5958u64.to_le_bytes(),
    ]
    .concat();
    env.backend.mem.read(VirtAddr(0x22C0), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &hi[..], "vpunpckhqdq");
    env.backend.mem.read(VirtAddr(0x22F0), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &hi[..], "vunpckhpd");
    // vunpcklps: 各レーン [a0,b0,a1,b1]。
    env.backend.mem.read(VirtAddr(0x22D0), &mut v, acc).unwrap();
    let mut e = u32v(&[0x43424140, 0x63626160, 0x47464544, 0x67666564]);
    e.extend(u32v(&[0x53525150, 0x73727170, 0x57565554, 0x77767574]));
    assert_eq!(&v[..32], &e[..], "vunpcklps");
    // vpshufb: 制御 0 → 各レーンの byte0 を繰り返し。
    env.backend.mem.read(VirtAddr(0x2300), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &[0x40u8; 16], "vpshufb lo");
    assert_eq!(&v[16..32], &[0x50u8; 16], "vpshufb hi");
    // vpacksswb: s16 → s8（2 段重ね）。
    let packed: Vec<u8> = [1i8, -2, 3, -4, 5, -6, 7, -8, 1, -2, 3, -4, 5, -6, 7, -8]
        .iter()
        .flat_map(|i| i.to_le_bytes())
        .collect();
    env.backend.mem.read(VirtAddr(0x2320), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &packed[..], "vpacksswb");
    // vpackusdw: s32 → u16 飽和（負は 0）。各レーン [a 結果|c 結果]。
    env.backend.mem.read(VirtAddr(0x2340), &mut v, acc).unwrap();
    let mut e = Vec::new();
    for i in [1u16, 0, 3, 0, 1, 0, 3, 0, 5, 0, 7, 0, 5, 0, 7, 0] {
        e.extend_from_slice(&i.to_le_bytes());
    }
    assert_eq!(&v[..32], &e[..], "vpackusdw");
    // レガシー cvtdq2ps/cvttps2dq/packsswb（新規マップ項目）。
    env.backend.mem.read(VirtAddr(0x2360), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &f32v([1.0, -2.0, 3.0, -4.0])[..], "cvtdq2ps");
    env.backend.mem.read(VirtAddr(0x2370), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &i32v([1, 2, -3, 4])[..], "cvttps2dq");
    env.backend.mem.read(VirtAddr(0x2380), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &packed[..], "packsswb");
}

#[test]
fn run64_vex_blend_perm() {
    // VEX の blend・dpp・round・extend・insert/extract・permute・
    // broadcast 系（B1b-4a）。x86_64_v3（avx+avx2 あり）。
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
    // [0x2000] = f32 [1..8]、[0x2020] = f64 [1.5,-2.5,3.5,-4.5]。
    let mut d = Vec::new();
    for f in [1.0f32, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0] {
        d.extend_from_slice(&f.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2000), &d).unwrap();
    let mut d = Vec::new();
    for f in [1.5f64, -2.5, 3.5, -4.5] {
        d.extend_from_slice(&f.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2020), &d).unwrap();
    // [0x2040] = 0x40..0x5F、[0x2060] = s16、[0x2080] = permute 制御。
    env.backend
        .mem
        .write(VirtAddr(0x2040), &(0x40u8..0x60).collect::<Vec<_>>())
        .unwrap();
    let mut d = Vec::new();
    for i in [
        1i16, -2, 3, -4, 5, -6, 7, -8, 9, -10, 11, -12, 13, -14, 15, -16,
    ] {
        d.extend_from_slice(&i.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2060), &d).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2080), &u32v(&[3, 0, 1, 2, 7, 4, 5, 6]))
        .unwrap();
    // [0x20A0] = 0x80..0x9F（符号拡張ソース）。
    env.backend
        .mem
        .write(VirtAddr(0x20A0), &(0x80u8..0xA0).collect::<Vec<_>>())
        .unwrap();
    // [0x20C0] = blendvps マスク、[0x20D0] = pblendvb マスク、
    // [0x20E0] = blendvpd マスク、[0x20F0] = f32 2.7。
    env.backend
        .mem
        .write(VirtAddr(0x20C0), &u32v(&[0x8000_0000, 0, 0x8000_0000, 0]))
        .unwrap();
    let mut m = Vec::new();
    for _ in 0..4 {
        m.extend_from_slice(&[0xFF, 0xFF, 0, 0]);
    }
    env.backend.mem.write(VirtAddr(0x20D0), &m).unwrap();
    let mut d = Vec::new();
    for q in [0x8000_0000_0000_0000u64, 0, 0x8000_0000_0000_0000, 0] {
        d.extend_from_slice(&q.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x20E0), &d).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x20F0), &2.7f32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xb8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0xc5, 0xfc, 0x10, 0x20, // vmovups ymm4,[rax]
        0xc5, 0xfa, 0x6f, 0x50, 0x40, // vmovdqu xmm2,[rax+0x40]
        0xc5, 0xfa, 0x6f, 0x70, 0x60, // vmovdqu xmm6,[rax+0x60]
        0xc5, 0xfa, 0x6f, 0xb8, 0xc0, 0x00, 0x00, 0x00, // vmovdqu xmm7,[rax+0xC0]
        0xc5, 0x7a, 0x6f, 0x80, 0xd0, 0x00, 0x00, 0x00, // vmovdqu xmm8,[rax+0xD0]
        0xc5, 0x7e, 0x6f, 0x88, 0xe0, 0x00, 0x00, 0x00, // vmovdqu ymm9,[rax+0xE0]
        0xc4, 0xe3, 0x69, 0x0c, 0x08, 0x55, // vblendps xmm1,xmm2,[rax],0x55
        0xc5, 0xfa, 0x7f, 0x88, 0x00, 0x01, 0x00, 0x00, // vmovdqu [rax+0x100],xmm1
        0xc4, 0xe3, 0x5d, 0x0d, 0x58, 0x20, 0x33, // vblendpd ymm3,ymm4,[rax+0x20],0x33
        0xc5, 0xfe, 0x7f, 0x98, 0x20, 0x01, 0x00, 0x00, // vmovdqu [rax+0x120],ymm3
        0xc4, 0xe3, 0x49, 0x0e, 0x68, 0x40, 0xa5, // vpblendw xmm5,xmm6,[rax+0x40],0xA5
        0xc5, 0xfa, 0x7f, 0xa8, 0x40, 0x01, 0x00, 0x00, // vmovdqu [rax+0x140],xmm5
        0xc4, 0xe3, 0x69, 0x4a, 0x08, 0x70, // vblendvps xmm1,xmm2,[rax],xmm7
        0xc5, 0xfa, 0x7f, 0x88, 0x50, 0x01, 0x00, 0x00, // vmovdqu [rax+0x150],xmm1
        0xc4, 0xe3, 0x5d, 0x4b, 0x58, 0x20, 0x90, // vblendvpd ymm3,ymm4,[rax+0x20],ymm9
        0xc5, 0xfe, 0x7f, 0x98, 0x60, 0x01, 0x00, 0x00, // vmovdqu [rax+0x160],ymm3
        0xc4, 0xe3, 0x49, 0x4c, 0x68, 0x40, 0x80, // vpblendvb xmm5,xmm6,[rax+0x40],xmm8
        0xc5, 0xfa, 0x7f, 0xa8, 0x80, 0x01, 0x00, 0x00, // vmovdqu [rax+0x180],xmm5
        0xc4, 0xe3, 0x5d, 0x40, 0x08, 0xf1, // vdpps ymm1,ymm4,[rax],0xF1
        0xc5, 0xfe, 0x7f, 0x88, 0xa0, 0x01, 0x00, 0x00, // vmovdqu [rax+0x1A0],ymm1
        0xc5, 0x79, 0x10, 0x50, 0x20, // vmovupd xmm10,[rax+0x20]
        0xc4, 0xe3, 0x29, 0x41, 0x58, 0x20, 0x31, // vdppd xmm3,xmm10,[rax+0x20],0x31
        0xc5, 0xfa, 0x7f, 0x98, 0xc0, 0x01, 0x00, 0x00, // vmovdqu [rax+0x1C0],xmm3
        0xc4, 0xe3, 0x49, 0x42, 0x68, 0x40, 0x19, // vmpsadbw xmm5,xmm6,[rax+0x40],0x19
        0xc5, 0xfa, 0x7f, 0xa8, 0xe0, 0x01, 0x00, 0x00, // vmovdqu [rax+0x1E0],xmm5
        0xc4, 0xe3, 0x7d, 0x08, 0x08, 0x09, // vroundps ymm1,[rax],0x09
        0xc5, 0xfe, 0x7f, 0x88, 0x00, 0x02, 0x00, 0x00, // vmovdqu [rax+0x200],ymm1
        0xc4, 0xe3, 0x79, 0x09, 0x50, 0x20, 0x0a, // vroundpd xmm2,[rax+0x20],0x0A
        0xc5, 0xf9, 0x11, 0x90, 0x20, 0x02, 0x00, 0x00, // vmovupd [rax+0x220],xmm2
        0xc4, 0xe3, 0x59, 0x0a, 0x98, 0xf0, 0x00, 0x00, 0x00,
        0x02, // vroundss xmm3,xmm4,[rax+0xF0],0x02
        0xc5, 0xfa, 0x7f, 0x98, 0x40, 0x02, 0x00, 0x00, // vmovdqu [rax+0x240],xmm3
        0xc4, 0xe3, 0x29, 0x0b, 0x68, 0x20, 0x01, // vroundsd xmm5,xmm10,[rax+0x20],0x01
        0xc5, 0xf9, 0x11, 0xa8, 0x60, 0x02, 0x00, 0x00, // vmovupd [rax+0x260],xmm5
        0xc4, 0x62, 0x79, 0x20, 0x98, 0xa0, 0x00, 0x00, 0x00, // vpmovsxbw xmm11,[rax+0xA0]
        0xc5, 0x7a, 0x7f, 0x98, 0x80, 0x02, 0x00, 0x00, // vmovdqu [rax+0x280],xmm11
        0xc4, 0x62, 0x7d, 0x20, 0xa0, 0xa0, 0x00, 0x00, 0x00, // vpmovsxbw ymm12,[rax+0xA0]
        0xc5, 0x7e, 0x7f, 0xa0, 0xa0, 0x02, 0x00, 0x00, // vmovdqu [rax+0x2A0],ymm12
        0xc4, 0x62, 0x79, 0x33, 0x68, 0x60, // vpmovzxwd xmm13,[rax+0x60]
        0xc5, 0x7a, 0x7f, 0xa8, 0xe0, 0x02, 0x00, 0x00, // vmovdqu [rax+0x2E0],xmm13
        0xc4, 0x62, 0x79, 0x25, 0x30, // vpmovsxdq xmm14,[rax]
        0xc5, 0x7a, 0x7f, 0xb0, 0x00, 0x03, 0x00, 0x00, // vmovdqu [rax+0x300],xmm14
        0xc4, 0xe3, 0x69, 0x21, 0x48, 0x44, 0x30, // vinsertps xmm1,xmm2,[rax+0x44],0x30
        0xc5, 0xfa, 0x7f, 0x88, 0x20, 0x03, 0x00, 0x00, // vmovdqu [rax+0x320],xmm1
        0xc5, 0x7a, 0x6f, 0x78, 0x60, // vmovdqu xmm15,[rax+0x60]
        0xc4, 0xc3, 0x69, 0x21, 0xdf, 0xd0, // vinsertps xmm3,xmm2,xmm15,0xD0
        0xc5, 0xfa, 0x7f, 0x98, 0x40, 0x03, 0x00, 0x00, // vmovdqu [rax+0x340],xmm3
        0xc4, 0xe3, 0x41, 0x20, 0x70, 0x45, 0x05, // vpinsrb xmm6,xmm7,[rax+0x45],5
        0xc5, 0xfa, 0x7f, 0xb0, 0x60, 0x03, 0x00, 0x00, // vmovdqu [rax+0x360],xmm6
        0xc4, 0x63, 0x21, 0x22, 0x50, 0x40, 0x01, // vpinsrd xmm10,xmm11,[rax+0x40],1
        0xc5, 0x7a, 0x7f, 0x90, 0x80, 0x03, 0x00, 0x00, // vmovdqu [rax+0x380],xmm10
        0xc4, 0x63, 0x79, 0x16, 0xb8, 0xa0, 0x03, 0x00, 0x00,
        0x02, // vpextrd [rax+0x3A0],xmm15,2
        0xc4, 0xc1, 0x79, 0xc5, 0xcf, 0x04, // vpextrw ecx,xmm15,4
        0xc4, 0xe2, 0x69, 0x0c, 0x98, 0x80, 0x00, 0x00,
        0x00, // vpermilps xmm3,xmm2,[rax+0x80]
        0xc5, 0xfa, 0x7f, 0x98, 0xc0, 0x03, 0x00, 0x00, // vmovdqu [rax+0x3C0],xmm3
        0xc5, 0xfd, 0x10, 0x70, 0x20, // vmovupd ymm6,[rax+0x20]
        0xc4, 0xe2, 0x4d, 0x0d, 0xa8, 0x80, 0x00, 0x00,
        0x00, // vpermilpd ymm5,ymm6,[rax+0x80]
        0xc5, 0xfe, 0x7f, 0xa8, 0xe0, 0x03, 0x00, 0x00, // vmovdqu [rax+0x3E0],ymm5
        0xc4, 0xe3, 0x7d, 0x04, 0x38, 0x1b, // vpermilps ymm7,[rax],0x1B
        0xc5, 0xfe, 0x7f, 0xb8, 0x00, 0x04, 0x00, 0x00, // vmovdqu [rax+0x400],ymm7
        0xc4, 0x63, 0x79, 0x05, 0x40, 0x20, 0x03, // vpermilpd xmm8,[rax+0x20],0x03
        0xc5, 0x79, 0x11, 0x80, 0x20, 0x04, 0x00, 0x00, // vmovupd [rax+0x420],xmm8
        0xc4, 0x63, 0x5d, 0x06, 0x48, 0x40, 0x21, // vperm2f128 ymm9,ymm4,[rax+0x40],0x21
        0xc5, 0x7e, 0x7f, 0x88, 0x40, 0x04, 0x00, 0x00, // vmovdqu [rax+0x440],ymm9
        0xc4, 0x63, 0x1d, 0x46, 0x58, 0x40, 0x30, // vperm2i128 ymm11,ymm12,[rax+0x40],0x30
        0xc5, 0x7e, 0x7f, 0x98, 0x80, 0x04, 0x00, 0x00, // vmovdqu [rax+0x480],ymm11
        0xc4, 0x63, 0xfd, 0x00, 0x68, 0x20, 0x1b, // vpermq ymm13,[rax+0x20],0x1B
        0xc5, 0x7e, 0x7f, 0xa8, 0xa0, 0x04, 0x00, 0x00, // vmovdqu [rax+0x4A0],ymm13
        0xc5, 0x7e, 0x6f, 0xb8, 0x80, 0x00, 0x00, 0x00, // vmovdqu ymm15,[rax+0x80]
        0xc4, 0x62, 0x05, 0x36, 0x30, // vpermd ymm14,ymm15,[rax]
        0xc5, 0x7e, 0x7f, 0xb0, 0xc0, 0x04, 0x00, 0x00, // vmovdqu [rax+0x4C0],ymm14
        0xc5, 0xfe, 0x6f, 0x88, 0x80, 0x00, 0x00, 0x00, // vmovdqu ymm1,[rax+0x80]
        0xc4, 0xe2, 0x75, 0x16, 0x00, // vpermps ymm0,ymm1,[rax]
        0xc5, 0xfe, 0x7f, 0x80, 0xe0, 0x04, 0x00, 0x00, // vmovdqu [rax+0x4E0],ymm0
        0xc5, 0xfe, 0x6f, 0x18, // vmovdqu ymm3,[rax]
        0xc4, 0xe3, 0x65, 0x18, 0x50, 0x40, 0x01, // vinsertf128 ymm2,ymm3,[rax+0x40],1
        0xc5, 0xfe, 0x7f, 0x90, 0x00, 0x05, 0x00, 0x00, // vmovdqu [rax+0x500],ymm2
        0xc4, 0xe3, 0x55, 0x38, 0x60, 0x60, 0x00, // vinserti128 ymm4,ymm5,[rax+0x60],0
        0xc5, 0xfe, 0x7f, 0xa0, 0x20, 0x05, 0x00, 0x00, // vmovdqu [rax+0x520],ymm4
        0xc4, 0xe3, 0x7d, 0x19, 0xb0, 0x40, 0x05, 0x00, 0x00,
        0x01, // vextractf128 [rax+0x540],ymm6,1
        0xc4, 0xe3, 0x7d, 0x39, 0xb8, 0x60, 0x05, 0x00, 0x00,
        0x00, // vextracti128 [rax+0x560],ymm7,0
        0xc4, 0x62, 0x7d, 0x18, 0x00, // vbroadcastss ymm8,[rax]
        0xc5, 0x7e, 0x7f, 0x80, 0x80, 0x05, 0x00, 0x00, // vmovdqu [rax+0x580],ymm8
        0xc4, 0x42, 0x79, 0x18, 0xca, // vbroadcastss xmm9,xmm10
        0xc5, 0x7a, 0x7f, 0x88, 0xc0, 0x05, 0x00, 0x00, // vmovdqu [rax+0x5C0],xmm9
        0xc4, 0x62, 0x7d, 0x19, 0x58, 0x20, // vbroadcastsd ymm11,[rax+0x20]
        0xc5, 0x7e, 0x7f, 0x98, 0xe0, 0x05, 0x00, 0x00, // vmovdqu [rax+0x5E0],ymm11
        0xc4, 0x62, 0x7d, 0x1a, 0x60, 0x40, // vbroadcastf128 ymm12,[rax+0x40]
        0xc5, 0x7e, 0x7f, 0xa0, 0x00, 0x06, 0x00, 0x00, // vmovdqu [rax+0x600],ymm12
        0xc4, 0x62, 0x7d, 0x58, 0x28, // vpbroadcastd ymm13,[rax]
        0xc5, 0x7e, 0x7f, 0xa8, 0x20, 0x06, 0x00, 0x00, // vmovdqu [rax+0x620],ymm13
        0xc4, 0x62, 0x79, 0x78, 0xb0, 0xa0, 0x00, 0x00, 0x00, // vpbroadcastb xmm14,[rax+0xA0]
        0xc5, 0x7a, 0x7f, 0xb0, 0x40, 0x06, 0x00, 0x00, // vmovdqu [rax+0x640],xmm14
        0xc4, 0x62, 0x7d, 0x59, 0x78, 0x20, // vpbroadcastq ymm15,[rax+0x20]
        0xc5, 0x7e, 0x7f, 0xb8, 0x60, 0x06, 0x00, 0x00, // vmovdqu [rax+0x660],ymm15
        0xc4, 0xe2, 0x7d, 0x5a, 0x40, 0x60, // vbroadcasti128 ymm0,[rax+0x60]
        0xc5, 0xfe, 0x7f, 0x80, 0x80, 0x06, 0x00, 0x00, // vmovdqu [rax+0x680],ymm0
        0xc4, 0xe2, 0x79, 0x2a, 0x08, // vmovntdqa xmm1,[rax]
        0xc5, 0xfa, 0x7f, 0x88, 0xa0, 0x06, 0x00, 0x00, // vmovdqu [rax+0x6A0],xmm1
        0xc4, 0xe2, 0x7d, 0x2a, 0x10, // vmovntdqa ymm2,[rax]
        0xc5, 0xfe, 0x7f, 0x90, 0xc0, 0x06, 0x00, 0x00, // vmovdqu [rax+0x6C0],ymm2
        0xc4, 0xe3, 0x79, 0x14, 0x80, 0xe0, 0x06, 0x00, 0x00,
        0x03, // vpextrb [rax+0x6E0],xmm0,3
        0xc4, 0xe3, 0x79, 0x17, 0x88, 0x00, 0x07, 0x00, 0x00,
        0x02, // vextractps [rax+0x700],xmm1,2
        0xc4, 0xe3, 0xf9, 0x16, 0x88, 0x20, 0x07, 0x00, 0x00,
        0x01, // vpextrq [rax+0x720],xmm1,1
        0xc5, 0x7e, 0x6f, 0x88, 0xa0, 0x00, 0x00, 0x00, // vmovdqu ymm9,[rax+0xA0]
        0xc4, 0x63, 0x35, 0x42, 0x40, 0x40, 0x2b, // vmpsadbw ymm8,ymm9,[rax+0x40],0x2B
        0xc5, 0x7e, 0x7f, 0x80, 0x40, 0x07, 0x00, 0x00, // vmovdqu [rax+0x740],ymm8
        0xc4, 0x63, 0x0d, 0x18, 0x70, 0x20, 0x01, // vinsertf128 ymm14,ymm14,[rax+0x20],1
        0xc4, 0xc3, 0x7d, 0x19, 0xf6, 0x00, // vextractf128 xmm14,ymm6,0
        0xc5, 0x7e, 0x7f, 0xb0, 0x60, 0x07, 0x00, 0x00, // vmovdqu [rax+0x760],ymm14
        0x48, 0xc7, 0xc0, 0x3c, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xff, // xor rdi,rdi
        0x0f, 0x05, // syscall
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
    let mut v = [0u8; 0x40];
    let f64v = |a: &[f64]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let f32v = |a: &[f32]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let u16v = |a: &[u16]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let u64v = |a: &[u64]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    // vblendps 0x55: [c0,a1,c2,a3]。
    env.backend.mem.read(VirtAddr(0x2100), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &u32v(&[0x3F80_0000, 0x4746_4544, 0x4040_0000, 0x4F4E_4D4C])[..],
        "vblendps"
    );
    // vblendpd 0x33: [c0,c1,a2,a3]。
    env.backend.mem.read(VirtAddr(0x2120), &mut v, acc).unwrap();
    let mut e = f64v(&[1.5, -2.5]);
    e.extend(u64v(&[0x40C0_0000_40A0_0000, 0x4100_0000_40E0_0000]));
    assert_eq!(&v[..32], &e[..], "vblendpd");
    // vpblendw 0xA5。
    env.backend.mem.read(VirtAddr(0x2140), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &u16v(&[
            0x4140, 0xFFFE, 0x4544, 0xFFFC, 0x0005, 0x4B4A, 0x0007, 0x4F4E
        ])[..],
        "vpblendw"
    );
    // vblendvps: マスクレジスタ imm8[7:4]=xmm7。
    env.backend.mem.read(VirtAddr(0x2150), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &u32v(&[0x3F80_0000, 0x4746_4544, 0x4040_0000, 0x4F4E_4D4C])[..],
        "vblendvps"
    );
    // vblendvpd: マスク ymm9。
    env.backend.mem.read(VirtAddr(0x2160), &mut v, acc).unwrap();
    let mut e = f64v(&[1.5]);
    e.extend(u64v(&[0x4080_0000_4040_0000]));
    e.extend(f64v(&[3.5]));
    e.extend(u64v(&[0x4100_0000_40E0_0000]));
    assert_eq!(&v[..32], &e[..], "vblendvpd");
    // vpblendvb: バイト単位マスク xmm8。
    env.backend.mem.read(VirtAddr(0x2180), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &u16v(&[
            0x4140, 0xFFFE, 0x4544, 0xFFFC, 0x4948, 0xFFFA, 0x4D4C, 0xFFF8
        ])[..],
        "vpblendvb"
    );
    // vdpps 0xF1: 全要素積和を lane0 へ。lo=30、hi=174。
    env.backend.mem.read(VirtAddr(0x21A0), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &f32v(&[30.0, 0.0, 0.0, 0.0, 174.0, 0.0, 0.0, 0.0])[..],
        "vdpps"
    );
    // vdppd 0x31: 1.5^2 + 2.5^2 = 8.5。
    env.backend.mem.read(VirtAddr(0x21C0), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &f64v(&[8.5, 0.0])[..], "vdppd");
    // vmpsadbw 0x19: a ブロック 0、c ブロック 4 からの絶対差和。
    env.backend.mem.read(VirtAddr(0x21E0), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &u16v(&[
            0x01F8, 0x01FA, 0x01FE, 0x01F8, 0x01F4, 0x01F6, 0x01FA, 0x01F4
        ])[..],
        "vmpsadbw"
    );
    // vroundps RDN: 整数値はそのまま。
    env.backend.mem.read(VirtAddr(0x2200), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &f32v(&[1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0])[..],
        "vroundps"
    );
    // vroundpd RUP: ceil(1.5)=2、ceil(-2.5)=-2。
    env.backend.mem.read(VirtAddr(0x2220), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &f64v(&[2.0, -2.0])[..], "vroundpd");
    // vroundss RUP: ceil(2.7)=3、上位は xmm4=[1,2,3,4] をマージ。
    env.backend.mem.read(VirtAddr(0x2240), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &f32v(&[3.0, 2.0, 3.0, 4.0])[..], "vroundss");
    // vroundsd RDN: floor(1.5)=1、hi64 は xmm10=-2.5。
    env.backend.mem.read(VirtAddr(0x2260), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &f64v(&[1.0, -2.5])[..], "vroundsd");
    // vpmovsxbw xmm（8 バイト→8 ワード）/ymm（16 バイト→16 ワード）。
    env.backend.mem.read(VirtAddr(0x2280), &mut v, acc).unwrap();
    let mut e = Vec::new();
    for b in 0x80u16..0x88 {
        e.extend_from_slice(&(b | 0xFF00).to_le_bytes());
    }
    assert_eq!(&v[..16], &e[..], "vpmovsxbw l0");
    env.backend.mem.read(VirtAddr(0x22A0), &mut v, acc).unwrap();
    let mut e = Vec::new();
    for b in 0x80u16..0x90 {
        e.extend_from_slice(&(b | 0xFF00).to_le_bytes());
    }
    assert_eq!(&v[..32], &e[..], "vpmovsxbw l1");
    // vpmovzxwd: s16 [1,-2,3,-4] → u32。
    env.backend.mem.read(VirtAddr(0x22E0), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &u32v(&[0x0000_0001, 0x0000_FFFE, 0x0000_0003, 0x0000_FFFC])[..],
        "vpmovzxwd"
    );
    // vpmovsxdq: f32 1.0/2.0 のビット（正）→ i64。
    env.backend.mem.read(VirtAddr(0x2300), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &u64v(&[0x3F80_0000, 0x4000_0000])[..],
        "vpmovsxdq"
    );
    // vinsertps メモリ形: lane3 に m32 を挿入（xmm2=roundpd 結果）。
    env.backend.mem.read(VirtAddr(0x2320), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &u32v(&[0x0000_0000, 0x4000_0000, 0x0000_0000, 0x4746_4544])[..],
        "vinsertps mem"
    );
    // vinsertps レジスタ形: count_s=3 → lane1 に xmm15 の lane3。
    env.backend.mem.read(VirtAddr(0x2340), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &u32v(&[0x0000_0000, 0xFFF8_0007, 0x0000_0000, 0xC000_0000])[..],
        "vinsertps reg"
    );
    // vpinsrb: byte5 に m8 0x45 を挿入。
    env.backend.mem.read(VirtAddr(0x2360), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &[
            0x00, 0x00, 0x00, 0x80, 0x00, 0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00,
            0x00, 0x00
        ][..],
        "vpinsrb"
    );
    // vpinsrd: dword1 に m32 を挿入（xmm11=pmovsxbw 結果）。
    env.backend.mem.read(VirtAddr(0x2380), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &u32v(&[0xFF81_FF80, 0x4342_4140, 0xFF85_FF84, 0xFF87_FF86])[..],
        "vpinsrd"
    );
    // vpextrd: xmm15 の dword2 = s16 [5,-6]。
    env.backend.mem.read(VirtAddr(0x23A0), &mut v, acc).unwrap();
    assert_eq!(&v[..4], &0xFFFA_0005u32.to_le_bytes(), "vpextrd");
    // vpextrw → ecx = xmm15 の word4 = 5。
    assert_eq!(env.backend.get(Gpr(1).state()), 5u32, "vpextrw");
    // vpermilps 可変形: 制御 [3,0,1,2]（xmm2=roundpd 結果）。
    env.backend.mem.read(VirtAddr(0x23C0), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &u32v(&[0xC000_0000, 0x0000_0000, 0x4000_0000, 0x0000_0000])[..],
        "vpermilps var"
    );
    // vpermilpd 可変形: 制御 bit1 で交差。
    env.backend.mem.read(VirtAddr(0x23E0), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &f64v(&[-2.5, 1.5, -4.5, 3.5])[..],
        "vpermilpd var"
    );
    // vpermilps 即値形 0x1B: レーン内逆順。
    env.backend.mem.read(VirtAddr(0x2400), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &f32v(&[4.0, 3.0, 2.0, 1.0, 8.0, 7.0, 6.0, 5.0])[..],
        "vpermilps imm"
    );
    // vpermilpd 即値形 0x03: 両レーンとも src.q1。
    env.backend.mem.read(VirtAddr(0x2420), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &f64v(&[-2.5, -2.5])[..], "vpermilpd imm");
    // vperm2f128 0x21: lo=a.hi、hi=c.lo。
    env.backend.mem.read(VirtAddr(0x2440), &mut v, acc).unwrap();
    let mut e = f32v(&[5.0, 6.0, 7.0, 8.0]);
    e.extend(u32v(&[0x4342_4140, 0x4746_4544, 0x4B4A_4948, 0x4F4E_4D4C]));
    assert_eq!(&v[..32], &e[..], "vperm2f128");
    // vperm2i128 0x30: lo=a.lo、hi=c.hi。
    env.backend.mem.read(VirtAddr(0x2480), &mut v, acc).unwrap();
    let mut e = Vec::new();
    for b in 0x80u16..0x88 {
        e.extend_from_slice(&(b | 0xFF00).to_le_bytes());
    }
    e.extend(0x50u8..0x60);
    assert_eq!(&v[..32], &e[..], "vperm2i128");
    // vpermq 0x1B: qword 逆順。
    env.backend.mem.read(VirtAddr(0x24A0), &mut v, acc).unwrap();
    assert_eq!(&v[..32], &f64v(&[-4.5, 3.5, -2.5, 1.5])[..], "vpermq");
    // vpermd: idx [3,0,1,2,7,4,5,6] で全 256 ビット選択。
    env.backend.mem.read(VirtAddr(0x24C0), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &f32v(&[4.0, 1.0, 2.0, 3.0, 8.0, 5.0, 6.0, 7.0])[..],
        "vpermd"
    );
    // vpermps: 同じ選択子で同じ結果。
    env.backend.mem.read(VirtAddr(0x24E0), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &f32v(&[4.0, 1.0, 2.0, 3.0, 8.0, 5.0, 6.0, 7.0])[..],
        "vpermps"
    );
    // vinsertf128: 上位 128 を m128 で置き換え。
    env.backend.mem.read(VirtAddr(0x2500), &mut v, acc).unwrap();
    let mut e = f32v(&[1.0, 2.0, 3.0, 4.0]);
    e.extend(u32v(&[0x4342_4140, 0x4746_4544, 0x4B4A_4948, 0x4F4E_4D4C]));
    assert_eq!(&v[..32], &e[..], "vinsertf128");
    // vinserti128: 下位 128 を m128（s16）で置き換え、上位は ymm5.hi。
    env.backend.mem.read(VirtAddr(0x2520), &mut v, acc).unwrap();
    let mut e = Vec::new();
    for i in [1i16, -2, 3, -4, 5, -6, 7, -8] {
        e.extend_from_slice(&i.to_le_bytes());
    }
    e.extend(f64v(&[-4.5, 3.5]));
    assert_eq!(&v[..32], &e[..], "vinserti128");
    // vextractf128: ymm6.hi。
    env.backend.mem.read(VirtAddr(0x2540), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &f64v(&[3.5, -4.5])[..], "vextractf128");
    // vextracti128: ymm7.lo。
    env.backend.mem.read(VirtAddr(0x2560), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &f32v(&[4.0, 3.0, 2.0, 1.0])[..], "vextracti128");
    // vbroadcastss ymm: 1.0 × 8。
    env.backend.mem.read(VirtAddr(0x2580), &mut v, acc).unwrap();
    assert_eq!(&v[..32], &f32v(&[1.0; 8])[..], "vbroadcastss mem");
    // vbroadcastss xmm レジスタ形（AVX2）。
    env.backend.mem.read(VirtAddr(0x25C0), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &u32v(&[0xFF81_FF80; 4])[..], "vbroadcastss reg");
    // vbroadcastsd: 1.5 × 4。
    env.backend.mem.read(VirtAddr(0x25E0), &mut v, acc).unwrap();
    assert_eq!(&v[..32], &f64v(&[1.5; 4])[..], "vbroadcastsd");
    // vbroadcastf128。
    env.backend.mem.read(VirtAddr(0x2600), &mut v, acc).unwrap();
    let mut e = u32v(&[0x4342_4140, 0x4746_4544, 0x4B4A_4948, 0x4F4E_4D4C]);
    e.extend(u32v(&[0x4342_4140, 0x4746_4544, 0x4B4A_4948, 0x4F4E_4D4C]));
    assert_eq!(&v[..32], &e[..], "vbroadcastf128");
    // vpbroadcastd: 0x3F800000 × 8。
    env.backend.mem.read(VirtAddr(0x2620), &mut v, acc).unwrap();
    assert_eq!(&v[..32], &u32v(&[0x3F80_0000; 8])[..], "vpbroadcastd");
    // vpbroadcastb: 0x80 × 16。
    env.backend.mem.read(VirtAddr(0x2640), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &[0x80u8; 16][..], "vpbroadcastb");
    // vpbroadcastq: f64 1.5 × 4。
    env.backend.mem.read(VirtAddr(0x2660), &mut v, acc).unwrap();
    assert_eq!(&v[..32], &f64v(&[1.5; 4])[..], "vpbroadcastq");
    // vbroadcasti128: s16 [1..8] を両半分に。
    env.backend.mem.read(VirtAddr(0x2680), &mut v, acc).unwrap();
    let mut e = Vec::new();
    for _ in 0..2 {
        for i in [1i16, -2, 3, -4, 5, -6, 7, -8] {
            e.extend_from_slice(&i.to_le_bytes());
        }
    }
    assert_eq!(&v[..32], &e[..], "vbroadcasti128");
    // vmovntdqa xmm/ymm。
    env.backend.mem.read(VirtAddr(0x26A0), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &f32v(&[1.0, 2.0, 3.0, 4.0])[..], "vmovntdqa l0");
    env.backend.mem.read(VirtAddr(0x26C0), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &f32v(&[1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0])[..],
        "vmovntdqa l1"
    );
    // vpextrb: xmm0(broadcasti128 結果)の byte3 = 0xFF。
    env.backend.mem.read(VirtAddr(0x26E0), &mut v, acc).unwrap();
    assert_eq!(v[0], 0xFF, "vpextrb");
    // vextractps: xmm1 の dword2 = f32 3.0。
    env.backend.mem.read(VirtAddr(0x2700), &mut v, acc).unwrap();
    assert_eq!(&v[..4], &3.0f32.to_le_bytes(), "vextractps");
    // vpextrq: xmm1 の qword1 = f64 として [3.0,4.0] のビット。
    env.backend.mem.read(VirtAddr(0x2720), &mut v, acc).unwrap();
    assert_eq!(&v[..8], &0x4080_0000_4040_0000u64.to_le_bytes(), "vpextrq");
    // vmpsadbw ymm 0x2B: 下位は imm[2:0]=3（a ブロック0・c ブロック3）。
    // a=0x80..、c=0x40.. → Σ|0x80+i+j-(0x4C+j)| = 4*(0x34+i)。
    // 上位は imm[5:3]=5（a ブロック1・c ブロック1）→ 4*(0x40+i)。
    env.backend.mem.read(VirtAddr(0x2740), &mut v, acc).unwrap();
    let mut e = Vec::new();
    for i in 0..8u16 {
        e.extend_from_slice(&(208 + 4 * i).to_le_bytes());
    }
    for i in 0..8u16 {
        e.extend_from_slice(&(256 + 4 * i).to_le_bytes());
    }
    assert_eq!(&v[..32], &e[..], "vmpsadbw ymm");
    // vextractf128 xmm 宛先: xmm14=ymm6.lo、ymm14.hi はゼロ。
    env.backend.mem.read(VirtAddr(0x2760), &mut v, acc).unwrap();
    let mut e = f64v(&[1.5, -2.5]);
    e.extend([0; 16]);
    assert_eq!(&v[..32], &e[..], "vextractf128 reg");
}

#[test]
fn run64_vex_gather() {
    // VMASKMOVPS/PD・VPMASKMOVD/Q のロード/ストアと
    // VGATHER*/VPGATHER* の VSIB 収集（B1b-4b）。
    // マスクされなかったロード要素はフォールト抑制
    // （未写像アドレスの index を混入して確認）。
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
    // [0x2000] = dword d[k] = 0x11111111*(k+1)。
    // [0x2020] = qword q[k] = 0x1000..*(k+1)+k。
    // [0x2040] = index dword [0,2,4,6,1,3,5,7]、[0x2060] = [0,2,4,6]。
    // [0x2070] = index qword [0,1]、[0x2080] = [0,1,2,3]。
    // [0x20A0] = [0xAA×8]、[0x21A0] = 区別可能な preset。
    // [0x20B0-0x2180] = 各種マスクと壊れた index 混入。
    // [0x2500-0x2640] = 0xEE（ストア形の書き残し検査用）。
    env.backend
        .mem
        .write(
            VirtAddr(0x2000),
            &u32v(&[
                0x1111_1111,
                0x2222_2222,
                0x3333_3333,
                0x4444_4444,
                0x5555_5555,
                0x6666_6666,
                0x7777_7777,
                0x8888_8888,
            ]),
        )
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x2020),
            &u64v(&[
                0x1000_0000_0000_0000,
                0x2000_0000_0000_0001,
                0x3000_0000_0000_0002,
                0x4000_0000_0000_0003,
                0x5000_0000_0000_0004,
                0x6000_0000_0000_0005,
                0x7000_0000_0000_0006,
                0x8000_0000_0000_0007,
            ]),
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2040), &u32v(&[0, 2, 4, 6, 1, 3, 5, 7]))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2060), &u32v(&[0xFFFF_FFFE, 2, 4, 6]))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2070), &u64v(&[0, 1]))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2080), &u64v(&[0, 1, 2, 3]))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x20A0), &[0xAA; 32])
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x20B0),
            &u32v(&[0xFFFF_FFFF, 0, 0xFFFF_FFFF, 0xFFFF_FFFF]),
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x20C0), &[0xFF; 32])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x20E0), &u32v(&[0xFFFF_FFFF, 0, 0xFFFF_FFFF, 0]))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x20F0), &u32v(&[0, 0xFFFF_FFFF, 0, 0xFFFF_FFFF]))
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x2100),
            &u64v(&[0xFFFF_FFFF_FFFF_FFFF, 0, 0xFFFF_FFFF_FFFF_FFFF, 0]),
        )
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x2120),
            &u64v(&[0, 0xFFFF_FFFF_FFFF_FFFF, 0, 0xFFFF_FFFF_FFFF_FFFF]),
        )
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x2140),
            &u32v(&[
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0,
                0,
                0,
                0,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
            ]),
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2160), &u32v(&[0, 0x4000_0000, 4, 6]))
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x2180),
            &u32v(&[
                0,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
            ]),
        )
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x21A0),
            &u32v(&[0xAAAA_0001, 0xBBBB_0002, 0xCCCC_0003, 0xDDDD_0004]),
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2500), &[0xEE; 0x140])
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xb8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0xc5, 0xf9, 0x6f, 0x58, 0x40, // vmovdqa xmm3,[rax+0x40]
        0xc5, 0xf9, 0x6f, 0x90, 0xb0, 0x00, 0x00, 0x00, // vmovdqa xmm2,[rax+0xB0]
        0xc5, 0xf9, 0x6f, 0x88, 0xa0, 0x01, 0x00, 0x00, // vmovdqa xmm1,[rax+0x1A0]
        0xc4, 0xe2, 0x69, 0x92, 0x0c, 0x98, // vgatherdps xmm1,[rax+xmm3*4],xmm2
        0xc5, 0xfa, 0x7f, 0x88, 0x00, 0x02, 0x00, 0x00, // vmovdqu [rax+0x200],xmm1
        0xc5, 0xfa, 0x7f, 0x90, 0x20, 0x02, 0x00, 0x00, // vmovdqu [rax+0x220],xmm2
        0xc5, 0xf9, 0x6f, 0x98, 0x60, 0x01, 0x00, 0x00, // vmovdqa xmm3,[rax+0x160]
        0xc5, 0xf9, 0x6f, 0x90, 0xb0, 0x00, 0x00, 0x00, // vmovdqa xmm2,[rax+0xB0]
        0xc5, 0xf1, 0xef, 0xc9, // vpxor xmm1,xmm1,xmm1
        0xc4, 0xe2, 0x69, 0x92, 0x0c, 0x98, // vgatherdps xmm1,[rax+xmm3*4],xmm2
        0xc5, 0xfa, 0x7f, 0x88, 0x40, 0x02, 0x00, 0x00, // vmovdqu [rax+0x240],xmm1
        0xc5, 0xfe, 0x6f, 0x58, 0x40, // vmovdqu ymm3,[rax+0x40]
        0xc5, 0xfe, 0x6f, 0x90, 0xc0, 0x00, 0x00, 0x00, // vmovdqu ymm2,[rax+0xC0]
        0xc5, 0xf5, 0xef, 0xc9, // vpxor ymm1,ymm1,ymm1
        0xc4, 0xe2, 0x6d, 0x92, 0x0c, 0x98, // vgatherdps ymm1,[rax+ymm3*4],ymm2
        0xc5, 0xfe, 0x7f, 0x88, 0x60, 0x02, 0x00, 0x00, // vmovdqu [rax+0x260],ymm1
        0xc5, 0xf9, 0x6f, 0x58, 0x60, // vmovdqa xmm3,[rax+0x60]
        0xc5, 0xfe, 0x6f, 0x90, 0xc0, 0x00, 0x00, 0x00, // vmovdqu ymm2,[rax+0xC0]
        0xc4, 0xe2, 0xed, 0x92, 0x4c, 0x98, 0x20, // vgatherdpd ymm1,[rax+xmm3*4+0x20],ymm2
        0xc5, 0xfe, 0x7f, 0x88, 0x80, 0x02, 0x00, 0x00, // vmovdqu [rax+0x280],ymm1
        0xc5, 0xf9, 0x6f, 0x58, 0x70, // vmovdqa xmm3,[rax+0x70]
        0xc5, 0xf9, 0x6f, 0x90, 0xb0, 0x00, 0x00, 0x00, // vmovdqa xmm2,[rax+0xB0]
        0xc5, 0xf9, 0x6f, 0x88, 0xa0, 0x01, 0x00, 0x00, // vmovdqa xmm1,[rax+0x1A0]
        0xc4, 0xe2, 0x69, 0x93, 0x0c, 0x98, // vgatherqps xmm1,[rax+xmm3*4],xmm2
        0xc5, 0xfe, 0x7f, 0x88, 0xa0, 0x02, 0x00, 0x00, // vmovdqu [rax+0x2A0],ymm1
        0xc5, 0xfe, 0x6f, 0x98, 0x80, 0x00, 0x00, 0x00, // vmovdqu ymm3,[rax+0x80]
        0xc5, 0xfe, 0x6f, 0x90, 0xc0, 0x00, 0x00, 0x00, // vmovdqu ymm2,[rax+0xC0]
        0xc5, 0xf5, 0xef, 0xc9, // vpxor ymm1,ymm1,ymm1
        0xc4, 0xe2, 0xed, 0x91, 0x4c, 0xd8, 0x20, // vpgatherqq ymm1,[rax+ymm3*8+0x20],ymm2
        0xc5, 0xfe, 0x7f, 0x88, 0xc0, 0x02, 0x00, 0x00, // vmovdqu [rax+0x2C0],ymm1
        0xc5, 0xfe, 0x6f, 0x58, 0x40, // vmovdqu ymm3,[rax+0x40]
        0xc5, 0xfe, 0x6f, 0x90, 0x80, 0x01, 0x00, 0x00, // vmovdqu ymm2,[rax+0x180]
        0xc5, 0xfe, 0x6f, 0x88, 0xa0, 0x00, 0x00, 0x00, // vmovdqu ymm1,[rax+0xA0]
        0xc4, 0xe2, 0x6d, 0x90, 0x0c, 0x98, // vpgatherdd ymm1,[rax+ymm3*4],ymm2
        0xc5, 0xfe, 0x7f, 0x88, 0xe0, 0x02, 0x00, 0x00, // vmovdqu [rax+0x2E0],ymm1
        0xc5, 0xf9, 0x6f, 0x90, 0xe0, 0x00, 0x00, 0x00, // vmovdqa xmm2,[rax+0xE0]
        0xc4, 0xe2, 0x69, 0x2c, 0x28, // vmaskmovps xmm5,xmm2,[rax]
        0xc5, 0xfa, 0x7f, 0xa8, 0x00, 0x03, 0x00, 0x00, // vmovdqu [rax+0x300],xmm5
        0xc5, 0xfe, 0x6f, 0x90, 0x40, 0x01, 0x00, 0x00, // vmovdqu ymm2,[rax+0x140]
        0xc4, 0xe2, 0x6d, 0x2c, 0x28, // vmaskmovps ymm5,ymm2,[rax]
        0xc5, 0xfe, 0x7f, 0xa8, 0x20, 0x03, 0x00, 0x00, // vmovdqu [rax+0x320],ymm5
        0xc5, 0xfe, 0x6f, 0x90, 0x00, 0x01, 0x00, 0x00, // vmovdqu ymm2,[rax+0x100]
        0xc4, 0xe2, 0x6d, 0x2d, 0x68, 0x20, // vmaskmovpd ymm5,ymm2,[rax+0x20]
        0xc5, 0xfe, 0x7f, 0xa8, 0x40, 0x03, 0x00, 0x00, // vmovdqu [rax+0x340],ymm5
        0xc5, 0xfa, 0x6f, 0x20, // vmovdqu xmm4,[rax]
        0xc5, 0xf9, 0x6f, 0x98, 0xf0, 0x00, 0x00, 0x00, // vmovdqa xmm3,[rax+0xF0]
        0xc4, 0xe2, 0x61, 0x2e, 0xa0, 0x00, 0x05, 0x00,
        0x00, // vmaskmovps [rax+0x500],xmm3,xmm4
        0xc5, 0xfe, 0x6f, 0x60, 0x20, // vmovdqu ymm4,[rax+0x20]
        0xc5, 0xfe, 0x6f, 0x98, 0x20, 0x01, 0x00, 0x00, // vmovdqu ymm3,[rax+0x120]
        0xc4, 0xe2, 0x65, 0x2f, 0xa0, 0x40, 0x05, 0x00,
        0x00, // vmaskmovpd [rax+0x540],ymm3,ymm4
        0xc5, 0xfe, 0x6f, 0x90, 0x40, 0x01, 0x00, 0x00, // vmovdqu ymm2,[rax+0x140]
        0xc4, 0xe2, 0x6d, 0x8c, 0x28, // vpmaskmovd ymm5,ymm2,[rax]
        0xc5, 0xfe, 0x7f, 0xa8, 0x80, 0x05, 0x00, 0x00, // vmovdqu [rax+0x580],ymm5
        0xc5, 0xfe, 0x6f, 0x90, 0x00, 0x01, 0x00, 0x00, // vmovdqu ymm2,[rax+0x100]
        0xc4, 0xe2, 0xed, 0x8c, 0x68, 0x20, // vpmaskmovq ymm5,ymm2,[rax+0x20]
        0xc5, 0xfe, 0x7f, 0xa8, 0xa0, 0x05, 0x00, 0x00, // vmovdqu [rax+0x5A0],ymm5
        0xc5, 0xfa, 0x6f, 0x20, // vmovdqu xmm4,[rax]
        0xc5, 0xf9, 0x6f, 0x98, 0xe0, 0x00, 0x00, 0x00, // vmovdqa xmm3,[rax+0xE0]
        0xc4, 0xe2, 0x61, 0x8e, 0xa0, 0xc0, 0x05, 0x00,
        0x00, // vpmaskmovd [rax+0x5C0],xmm3,xmm4
        0xc5, 0xfe, 0x6f, 0x60, 0x20, // vmovdqu ymm4,[rax+0x20]
        0xc5, 0xfe, 0x6f, 0x98, 0x20, 0x01, 0x00, 0x00, // vmovdqu ymm3,[rax+0x120]
        0xc4, 0xe2, 0xe5, 0x8e, 0xa0, 0x00, 0x06, 0x00,
        0x00, // vpmaskmovq [rax+0x600],ymm3,ymm4
        0xc5, 0xfe, 0x6f, 0x90, 0xc0, 0x00, 0x00, 0x00, // vmovdqu ymm2,[rax+0xC0]
        0xc4, 0xe2, 0x6d, 0x2c, 0x10, // vmaskmovps ymm2,ymm2,[rax]
        0xc5, 0xfe, 0x7f, 0x90, 0x20, 0x06, 0x00, 0x00, // vmovdqu [rax+0x620],ymm2
        0x48, 0xc7, 0xc0, 0x3c, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xff, // xor rdi,rdi
        0x0f, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        300,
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
    // vgatherdps xmm: マスク [F,0,F,F] → 要素1 は dst 温存。
    env.backend.mem.read(VirtAddr(0x2200), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &u32v(&[0x1111_1111, 0xBBBB_0002, 0x5555_5555, 0x7777_7777])[..],
        "vgatherdps xmm"
    );
    // マスクレジスタは終了時にクリアされる。
    env.backend.mem.read(VirtAddr(0x2220), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &[0; 16], "vgather mask clear");
    // vgatherdps xmm・壊れた index（0x40000000*4=未写像）は
    // マスクでフォールト抑制。
    env.backend.mem.read(VirtAddr(0x2240), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &u32v(&[0x1111_1111, 0, 0x5555_5555, 0x7777_7777])[..],
        "vgatherdps bad idx"
    );
    // vgatherdps ymm: idx [0,2,4,6,1,3,5,7]。
    env.backend.mem.read(VirtAddr(0x2260), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &u32v(&[
            0x1111_1111,
            0x3333_3333,
            0x5555_5555,
            0x7777_7777,
            0x2222_2222,
            0x4444_4444,
            0x6666_6666,
            0x8888_8888,
        ])[..],
        "vgatherdps ymm"
    );
    // vgatherdpd ymm: dword idx [-2,2,4,6] scale4 +0x20。
    // idx0 は負の符号拡張で 0x2018 → q[6]|q[7]<<32。
    env.backend.mem.read(VirtAddr(0x2280), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &u64v(&[
            0x8888_8888_7777_7777,
            0x2000_0000_0000_0001,
            0x3000_0000_0000_0002,
            0x4000_0000_0000_0003,
        ])[..],
        "vgatherdpd ymm"
    );
    // vgatherqps xmm: 2 要素のみ。要素1 は dst 温存、
    // 要素2-3 と ymm_hi はゼロ。
    env.backend.mem.read(VirtAddr(0x22A0), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &u32v(&[0x1111_1111, 0xBBBB_0002, 0, 0, 0, 0, 0, 0])[..],
        "vgatherqps xmm"
    );
    // vpgatherqq ymm: qword idx [0,1,2,3] scale8 → q[0..3]。
    env.backend.mem.read(VirtAddr(0x22C0), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &u64v(&[
            0x1000_0000_0000_0000,
            0x2000_0000_0000_0001,
            0x3000_0000_0000_0002,
            0x4000_0000_0000_0003,
        ])[..],
        "vpgatherqq ymm"
    );
    // vpgatherdd ymm: 要素0 は dst 温存。
    env.backend.mem.read(VirtAddr(0x22E0), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &u32v(&[
            0xAAAA_AAAA,
            0x3333_3333,
            0x5555_5555,
            0x7777_7777,
            0x2222_2222,
            0x4444_4444,
            0x6666_6666,
            0x8888_8888,
        ])[..],
        "vpgatherdd ymm"
    );
    // vmaskmovps xmm ロード: [F,0,F,0] → [d0,0,d2,0]。
    env.backend.mem.read(VirtAddr(0x2300), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &u32v(&[0x1111_1111, 0, 0x3333_3333, 0])[..],
        "vmaskmovps ld xmm"
    );
    // vmaskmovps ymm ロード: [F,F,0,0,0,0,F,F]。
    env.backend.mem.read(VirtAddr(0x2320), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &u32v(&[
            0x1111_1111,
            0x2222_2222,
            0,
            0,
            0,
            0,
            0x7777_7777,
            0x8888_8888
        ])[..],
        "vmaskmovps ld ymm"
    );
    // vmaskmovpd ymm ロード: qword [F,0,F,0]。
    env.backend.mem.read(VirtAddr(0x2340), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &u64v(&[0x1000_0000_0000_0000, 0, 0x3000_0000_0000_0002, 0])[..],
        "vmaskmovpd ld ymm"
    );
    // vmaskmovps ストア xmm: [0,F,0,F] → 要素1,3 のみ書き込み。
    env.backend.mem.read(VirtAddr(0x2500), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &u32v(&[0xEEEE_EEEE, 0x2222_2222, 0xEEEE_EEEE, 0x4444_4444])[..],
        "vmaskmovps st xmm"
    );
    // vmaskmovpd ストア ymm: qword [0,F,0,F]。
    env.backend.mem.read(VirtAddr(0x2540), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &u64v(&[
            0xEEEE_EEEE_EEEE_EEEE,
            0x2000_0000_0000_0001,
            0xEEEE_EEEE_EEEE_EEEE,
            0x4000_0000_0000_0003,
        ])[..],
        "vmaskmovpd st ymm"
    );
    // vpmaskmovd ymm ロード。
    env.backend.mem.read(VirtAddr(0x2580), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &u32v(&[
            0x1111_1111,
            0x2222_2222,
            0,
            0,
            0,
            0,
            0x7777_7777,
            0x8888_8888
        ])[..],
        "vpmaskmovd ld"
    );
    // vpmaskmovq ymm ロード。
    env.backend.mem.read(VirtAddr(0x25A0), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &u64v(&[0x1000_0000_0000_0000, 0, 0x3000_0000_0000_0002, 0])[..],
        "vpmaskmovq ld"
    );
    // vpmaskmovd ストア xmm: [F,0,F,0] → 要素0,2。
    env.backend.mem.read(VirtAddr(0x25C0), &mut v, acc).unwrap();
    assert_eq!(
        &v[..16],
        &u32v(&[0x1111_1111, 0xEEEE_EEEE, 0x3333_3333, 0xEEEE_EEEE])[..],
        "vpmaskmovd st"
    );
    // vpmaskmovq ストア ymm: qword [0,F,0,F]。
    env.backend.mem.read(VirtAddr(0x2600), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &u64v(&[
            0xEEEE_EEEE_EEEE_EEEE,
            0x2000_0000_0000_0001,
            0xEEEE_EEEE_EEEE_EEEE,
            0x4000_0000_0000_0003,
        ])[..],
        "vpmaskmovq st"
    );
    // vmaskmovps dst==mask（ymm2 を両方に使う）。全要素有効な
    // マスクなので全幅がロードされる。dst のゼロ化より先に
    // マスク上位を読まないと上位がゼロになる。
    env.backend.mem.read(VirtAddr(0x2620), &mut v, acc).unwrap();
    assert_eq!(
        &v[..32],
        &u32v(&[
            0x1111_1111,
            0x2222_2222,
            0x3333_3333,
            0x4444_4444,
            0x5555_5555,
            0x6666_6666,
            0x7777_7777,
            0x8888_8888,
        ])[..],
        "vmaskmovps dst==mask"
    );
}

#[test]
fn run64_vex_bmi() {
    // BMI1/BMI2（B1c-1）。ANDN・BLS*/BEXTR/BZHI のフラグ
    // 更新、PDEP/PEXT、MULX、SHLX/SHRX/SARX（フラグ不変）、
    // RORX、TZCNT（レガシー F3 0F BC）を検査する。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    let u32v = |a: &[u32]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let u64v = |a: &[u64]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    // [0x2000] = andn のメモリソース。
    env.backend
        .mem
        .write(VirtAddr(0x2000), &u64v(&[0x00FF_00FF_00FF_00FF]))
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xbe, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rsi,0x2000
        0xb9, 0xf0, 0xf0, 0xf0, 0xf0, // mov ecx,0xF0F0F0F0
        0xbb, 0x00, 0xff, 0x00, 0xff, // mov ebx,0xFF00FF00
        0xc4, 0xe2, 0x70, 0xf2, 0xc3, // andn eax,ecx,ebx
        0x89, 0x46, 0x40, // mov [rsi+0x40],eax
        0xc4, 0x62, 0xf0, 0xf2, 0xc3, // andn r8,rcx,rbx
        0x4c, 0x89, 0x46, 0x48, // mov [rsi+0x48],r8
        0xc4, 0xe2, 0x70, 0xf2, 0x16, // andn edx,ecx,[rsi]
        0x89, 0x56, 0x50, // mov [rsi+0x50],edx
        0x31, 0xed, // xor ebp,ebp
        0xc4, 0xe2, 0x40, 0xf3, 0xcd, // blsr edi,ebp
        0x9c, // pushf
        0x41, 0x59, // pop r9
        0x4c, 0x89, 0x4e, 0x58, // mov [rsi+0x58],r9
        0xbd, 0x28, 0x00, 0x00, 0x00, // mov ebp,0x28
        0xc4, 0xe2, 0x40, 0xf3, 0xcd, // blsr edi,ebp
        0x89, 0x7e, 0x60, // mov [rsi+0x60],edi
        0xc4, 0xe2, 0x40, 0xf3, 0xd5, // blsmsk edi,ebp
        0x89, 0x7e, 0x64, // mov [rsi+0x64],edi
        0xc4, 0xe2, 0x40, 0xf3, 0xdd, // blsi edi,ebp
        0x9c, // pushf
        0x41, 0x5a, // pop r10
        0x4c, 0x89, 0x56, 0x68, // mov [rsi+0x68],r10
        0x89, 0x7e, 0x70, // mov [rsi+0x70],edi
        0xbb, 0x23, 0xe1, 0xcd, 0xab, // mov ebx,0xABCDE123
        0xb9, 0x04, 0x0a, 0x00, 0x00, // mov ecx,0x0A04
        0xc4, 0xe2, 0x70, 0xf7, 0xc3, // bextr eax,ebx,ecx
        0x89, 0x46, 0x74, // mov [rsi+0x74],eax
        0xb9, 0x08, 0x00, 0x00, 0x00, // mov ecx,0x0008
        0xc4, 0xe2, 0x70, 0xf7, 0xc3, // bextr eax,ebx,ecx
        0x89, 0x46, 0x78, // mov [rsi+0x78],eax
        0xb9, 0x08, 0x00, 0x00, 0x00, // mov ecx,8
        0xc4, 0xe2, 0x70, 0xf5, 0xc3, // bzhi eax,ebx,ecx
        0x89, 0x46, 0x7c, // mov [rsi+0x7c],eax
        0xb9, 0x28, 0x00, 0x00, 0x00, // mov ecx,40
        0xc4, 0xe2, 0x70, 0xf5, 0xc3, // bzhi eax,ebx,ecx
        0x9c, // pushf
        0x41, 0x5b, // pop r11
        0x4c, 0x89, 0x9e, 0x80, 0x00, 0x00, 0x00, // mov [rsi+0x80],r11
        0x89, 0x86, 0x88, 0x00, 0x00, 0x00, // mov [rsi+0x88],eax
        0xb9, 0x0f, 0x0f, 0x00, 0x00, // mov ecx,0x0F0F
        0xbb, 0xf0, 0xf0, 0x00, 0x00, // mov ebx,0xF0F0
        0xc4, 0xe2, 0x73, 0xf5, 0xc3, // pdep eax,ecx,ebx
        0x89, 0x86, 0x8c, 0x00, 0x00, 0x00, // mov [rsi+0x8c],eax
        0xbb, 0x00, 0x0f, 0x00, 0x00, // mov ebx,0x0F00
        0xc4, 0xe2, 0x62, 0xf5, 0xc1, // pext eax,ebx,ecx
        0x89, 0x86, 0x94, 0x00, 0x00, 0x00, // mov [rsi+0x94],eax
        0xba, 0x10, 0x00, 0x00, 0x00, // mov edx,0x10
        0xbb, 0x00, 0x01, 0x00, 0x00, // mov ebx,0x100
        0xc4, 0xe2, 0x73, 0xf6, 0xc3, // mulx ecx,eax,ebx
        0x89, 0x8e, 0x98, 0x00, 0x00, 0x00, // mov [rsi+0x98],ecx
        0x89, 0x86, 0x9c, 0x00, 0x00, 0x00, // mov [rsi+0x9c],eax
        0x48, 0xba, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // movabs rdx,0x100000000
        0x48, 0xbb, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x100
        0xc4, 0x62, 0xf3, 0xf6, 0xc3, // mulx rcx,r8,rbx
        0x48, 0x89, 0x8e, 0xa0, 0x00, 0x00, 0x00, // mov [rsi+0xa0],rcx
        0x4c, 0x89, 0x86, 0xa8, 0x00, 0x00, 0x00, // mov [rsi+0xa8],r8
        0xbb, 0x00, 0x00, 0x00, 0x80, // mov ebx,0x80000000
        0xb9, 0x04, 0x00, 0x00, 0x00, // mov ecx,4
        0x39, 0xc0, // cmp eax,eax（ZF=1 を立てる）
        0xc4, 0xe2, 0x71, 0xf7, 0xc3, // shlx eax,ebx,ecx
        0x9c, // pushf
        0x41, 0x59, // pop r9
        0x4c, 0x89, 0x8e, 0xb0, 0x00, 0x00, 0x00, // mov [rsi+0xb0],r9
        0x89, 0x86, 0xb8, 0x00, 0x00, 0x00, // mov [rsi+0xb8],eax
        0xc4, 0xe2, 0x73, 0xf7, 0xc3, // shrx eax,ebx,ecx
        0x89, 0x86, 0xbc, 0x00, 0x00, 0x00, // mov [rsi+0xbc],eax
        0xc4, 0xe2, 0x72, 0xf7, 0xc3, // sarx eax,ebx,ecx
        0x89, 0x86, 0xc0, 0x00, 0x00, 0x00, // mov [rsi+0xc0],eax
        0xbb, 0x78, 0x56, 0x34, 0x12, // mov ebx,0x12345678
        0xc4, 0xe3, 0x7b, 0xf0, 0xc3, 0x07, // rorx eax,ebx,7
        0x89, 0x86, 0xc4, 0x00, 0x00, 0x00, // mov [rsi+0xc4],eax
        0xc4, 0xe3, 0xfb, 0xf0, 0xc3, 0x09, // rorx rax,rbx,9
        0x48, 0x89, 0x86, 0xc8, 0x00, 0x00, 0x00, // mov [rsi+0xc8],rax
        0xbb, 0x28, 0x00, 0x00, 0x00, // mov ebx,0x28
        0xf3, 0x0f, 0xbc, 0xc3, // tzcnt eax,ebx
        0x89, 0x86, 0xd0, 0x00, 0x00, 0x00, // mov [rsi+0xd0],eax
        0x31, 0xdb, // xor ebx,ebx
        0xf3, 0x0f, 0xbc, 0xc3, // tzcnt eax,ebx
        0x9c, // pushf
        0x41, 0x59, // pop r9
        0x4c, 0x89, 0x8e, 0xd4, 0x00, 0x00, 0x00, // mov [rsi+0xd4],r9
        0x89, 0x86, 0xdc, 0x00, 0x00, 0x00, // mov [rsi+0xdc],eax
        0x48, 0xc7, 0xc0, 0x3c, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xff, // xor rdi,rdi
        0x0f, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        300,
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
    macro_rules! chk {
        ($a:expr, $e:expr, $m:expr) => {{
            env.backend.mem.read(VirtAddr($a), &mut v, acc).unwrap();
            assert_eq!(&v[..$e.len()], &$e[..], $m);
        }};
    }
    // フラグ比較は CF|ZF|SF|OF（0x8C1）にマスクする。
    // AF/PF は不定で実装が残している値に依存しない。
    macro_rules! chkf {
        ($a:expr, $e:expr, $m:expr) => {{
            env.backend.mem.read(VirtAddr($a), &mut v, acc).unwrap();
            let got = u64::from_le_bytes(v[..8].try_into().unwrap()) & 0x8C1;
            assert_eq!(got, $e, $m);
        }};
    }
    // andn 32: ~0xF0F0F0F0 & 0xFF00FF00 = 0x0F000F00。
    chk!(0x2040, u32v(&[0x0F00_0F00]), "andn 32");
    // andn 64: 同上の 64 ビット。
    chk!(0x2048, u64v(&[0x0000_0000_0F00_0F00]), "andn 64");
    // andn メモリ形: ~ecx & 0x00FF00FF = 0x000F000F。
    chk!(0x2050, u32v(&[0x000F_000F]), "andn mem");
    // blsr src=0: CF=1・ZF=1。
    chkf!(0x2058, 0x41, "blsr flags");
    // blsr 0x28 → 0x20。blsmsk → 0x0F。blsi → 0x08・CF=1。
    chk!(0x2060, u32v(&[0x20]), "blsr val");
    chk!(0x2064, u32v(&[0x0F]), "blsmsk val");
    chkf!(0x2068, 0x01, "blsi flags");
    chk!(0x2070, u32v(&[0x08]), "blsi val");
    // bextr start=4 len=10: (0xABCDE123>>4)&0x3FF = 0x212。
    chk!(0x2074, u32v(&[0x212]), "bextr");
    // bextr len=0 → 0。
    chk!(0x2078, u32v(&[0]), "bextr len0");
    // bzhi idx=8: 0xABCDE123 & 0xFF = 0x23。
    chk!(0x207C, u32v(&[0x23]), "bzhi idx8");
    // bzhi idx=40 >= 32: CF=1・結果は src（負→SF=1）。
    chkf!(0x2080, 0x81, "bzhi flags");
    chk!(0x2088, u32v(&[0xABCD_E123]), "bzhi keep");
    // pdep src=0x0F0F mask=0xF0F0 → 0x00F0。
    chk!(0x208C, u32v(&[0x00F0]), "pdep");
    // pext src=0x0F00 mask=0x0F0F → 0xF0。
    chk!(0x2094, u32v(&[0xF0]), "pext");
    // mulx 32: 0x10*0x100 → lo=0x1000 hi=0。
    chk!(0x2098, u32v(&[0x1000]), "mulx lo");
    chk!(0x209C, u32v(&[0]), "mulx hi");
    // mulx 64: 0x100000000*0x100 → lo=0x10000000000 hi=0。
    chk!(0x20A0, u64v(&[0x0000_0100_0000_0000]), "mulx64 lo");
    chk!(0x20A8, u64v(&[0]), "mulx64 hi");
    // shlx はフラグを触らない（cmp の ZF=1 が残る）。
    chkf!(0x20B0, 0x40, "shlx flags keep");
    chk!(0x20B8, u32v(&[0]), "shlx val");
    chk!(0x20BC, u32v(&[0x0800_0000]), "shrx val");
    chk!(0x20C0, u32v(&[0xF800_0000]), "sarx val");
    chk!(0x20C4, u32v(&[0xF024_68AC]), "rorx 32");
    chk!(0x20C8, u64v(&[0x3C00_0000_0009_1A2B]), "rorx 64");
    chk!(0x20D0, u32v(&[3]), "tzcnt val");
    // tzcnt src=0: CF=1、結果は幅（32）。
    chkf!(0x20D4, 0x01, "tzcnt flags");
    chk!(0x20DC, u32v(&[32]), "tzcnt zero");
}

#[test]
fn run64_vex_fma_f16c() {
    // FMA（132/213/231・パック/スカラ・6 演算）と F16C
    // （VCVTPH2PS/VCVTPS2PH、imm8 RC・MXCSR.RC の丸め）を検査する。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    let u32v = |a: &[u32]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let u64v = |a: &[u64]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let mut data = Vec::new();
    // 0x2000: f32 [1..8]、0x2020: 2.0×8、0x2040: 0.5×8。
    data.extend(u32v(&[
        0x3F80_0000,
        0x4000_0000,
        0x4040_0000,
        0x4080_0000,
        0x40A0_0000,
        0x40C0_0000,
        0x40E0_0000,
        0x4100_0000,
    ]));
    data.extend(u32v(&[0x4000_0000; 8]));
    data.extend(u32v(&[0x3F00_0000; 8]));
    // 0x2060: f64 [1,2,3,4]、0x2080: 0.5×4、0x20A0: 1.0×4。
    data.extend(u64v(&[
        0x3FF0_0000_0000_0000,
        0x4000_0000_0000_0000,
        0x4008_0000_0000_0000,
        0x4010_0000_0000_0000,
    ]));
    data.extend(u64v(&[0x3FE0_0000_0000_0000; 4]));
    data.extend(u64v(&[0x3FF0_0000_0000_0000; 4]));
    // 0x20C0: f32 [9,11,12,13]、0x20D0: [10,99,98,97]、0x20E0: [0.25,0,0,0]。
    data.extend(u32v(&[0x4110_0000, 0x4130_0000, 0x4140_0000, 0x4150_0000]));
    data.extend(u32v(&[0x4120_0000, 0x42C6_0000, 0x42C4_0000, 0x42C2_0000]));
    data.extend(u32v(&[0x3E80_0000, 0, 0, 0]));
    // 0x20F0/0x2100/0x2110: f64 [3,70]/[4,80]/[0.5,60]。
    data.extend(u64v(&[0x4008_0000_0000_0000, 0x4051_8000_0000_0000]));
    data.extend(u64v(&[0x4010_0000_0000_0000, 0x4054_0000_0000_0000]));
    data.extend(u64v(&[0x3FE0_0000_0000_0000, 0x404E_0000_0000_0000]));
    // 0x2120: 半精度 [1,2,3,4,0.5,1.5,2.5,3.5]。
    data.extend([
        0x00, 0x3C, 0x00, 0x40, 0x00, 0x42, 0x00, 0x44, //
        0x00, 0x38, 0x00, 0x3E, 0x00, 0x41, 0x00, 0x43,
    ]);
    // 0x2130: f32 [1.5,2.5,-3.5,1+2^-11]。
    data.extend(u32v(&[0x3FC0_0000, 0x4020_0000, 0xC060_0000, 0x3F80_1000]));
    // 0x2140: f32 [同上,16,32,-0.0,1e-8]。
    data.extend(u32v(&[
        0x3FC0_0000,
        0x4020_0000,
        0xC060_0000,
        0x3F80_1000,
        0x4180_0000,
        0x4200_0000,
        0x8000_0000,
        0x322B_CC77,
    ]));
    // 0x2160: MXCSR = 既定 + RC=RUP（0x4000）。
    data.extend(u32v(&[0x5F80]));
    data.resize(0x164, 0);
    env.backend.mem.write(VirtAddr(0x2000), &data).unwrap();
    let prog: &[u8] = &[
        0x48, 0xbe, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rsi,0x2000
        0xc5, 0xfc, 0x10, 0x06, // vmovups ymm0,[rsi]
        0xc5, 0xfc, 0x10, 0x4e, 0x20, // vmovups ymm1,[rsi+0x20]
        0xc5, 0xfc, 0x10, 0x56, 0x40, // vmovups ymm2,[rsi+0x40]
        0xc4, 0xe2, 0x75, 0x98, 0xc2, // vfmadd132ps ymm0,ymm1,ymm2
        0xc5, 0xfc, 0x11, 0x86, 0x00, 0x02, 0x00, 0x00, // vmovups [rsi+0x200],ymm0
        0xc5, 0xfc, 0x10, 0x1e, // vmovups ymm3,[rsi]
        0xc4, 0xe2, 0x75, 0x96, 0xda, // vfmaddsub132ps ymm3,ymm1,ymm2
        0xc5, 0xfc, 0x11, 0x9e, 0x20, 0x02, 0x00, 0x00, // vmovups [rsi+0x220],ymm3
        0xc5, 0xfc, 0x10, 0x26, // vmovups ymm4,[rsi]
        0xc4, 0xe2, 0x75, 0x97, 0xe2, // vfmsubadd132ps ymm4,ymm1,ymm2
        0xc5, 0xfc, 0x11, 0xa6, 0x40, 0x02, 0x00, 0x00, // vmovups [rsi+0x240],ymm4
        0xc5, 0xfc, 0x10, 0x2e, // vmovups ymm5,[rsi]
        0xc4, 0xe2, 0x75, 0x9a, 0xea, // vfmsub132ps ymm5,ymm1,ymm2
        0xc5, 0xfc, 0x11, 0xae, 0x60, 0x02, 0x00, 0x00, // vmovups [rsi+0x260],ymm5
        0xc5, 0xfc, 0x10, 0x36, // vmovups ymm6,[rsi]
        0xc4, 0xe2, 0x75, 0x9c, 0xf2, // vfnmadd132ps ymm6,ymm1,ymm6
        0xc5, 0xfc, 0x11, 0xb6, 0x80, 0x02, 0x00, 0x00, // vmovups [rsi+0x280],ymm6
        0xc5, 0xfc, 0x10, 0x3e, // vmovups ymm7,[rsi]
        0xc4, 0xe2, 0x75, 0x9e, 0xfa, // vfnmsub132ps ymm7,ymm1,ymm7
        0xc5, 0xfc, 0x11, 0xbe, 0xa0, 0x02, 0x00, 0x00, // vmovups [rsi+0x2a0],ymm7
        0xc5, 0x7d, 0x10, 0x46, 0x60, // vmovupd ymm8,[rsi+0x60]
        0xc5, 0x7d, 0x10, 0x8e, 0x80, 0x00, 0x00, 0x00, // vmovupd ymm9,[rsi+0x80]
        0xc5, 0x7d, 0x10, 0x96, 0xa0, 0x00, 0x00, 0x00, // vmovupd ymm10,[rsi+0xa0]
        0xc4, 0x42, 0xb5, 0xa8, 0xc2, // vfmadd213pd ymm8,ymm9,ymm10
        0xc5, 0x7d, 0x11, 0x86, 0xc0, 0x02, 0x00, 0x00, // vmovupd [rsi+0x2c0],ymm8
        0xc5, 0x7d, 0x10, 0x5e, 0x60, // vmovupd ymm11,[rsi+0x60]
        0xc4, 0x42, 0xb5, 0xb8, 0xda, // vfmadd231pd ymm11,ymm9,ymm10
        0xc5, 0x7d, 0x11, 0x9e, 0xe0, 0x02, 0x00, 0x00, // vmovupd [rsi+0x2e0],ymm11
        0xc5, 0x7a, 0x6f, 0xa6, 0xc0, 0x00, 0x00, 0x00, // vmovdqu xmm12,[rsi+0xc0]
        0xc5, 0x7a, 0x6f, 0xae, 0xd0, 0x00, 0x00, 0x00, // vmovdqu xmm13,[rsi+0xd0]
        0xc5, 0x7a, 0x6f, 0xb6, 0xe0, 0x00, 0x00, 0x00, // vmovdqu xmm14,[rsi+0xe0]
        0xc4, 0x42, 0x11, 0x99, 0xe6, // vfmadd132ss xmm12,xmm13,xmm14
        0xc5, 0x7a, 0x7f, 0xa6, 0x00, 0x03, 0x00, 0x00, // vmovdqu [rsi+0x300],xmm12
        0xc5, 0x7a, 0x6f, 0xa6, 0xc0, 0x00, 0x00, 0x00, // vmovdqu xmm12,[rsi+0xc0]
        0xc4, 0x42, 0x11, 0xab, 0xe6, // vfmsub213ss xmm12,xmm13,xmm14
        0xc5, 0x7a, 0x7f, 0xa6, 0x10, 0x03, 0x00, 0x00, // vmovdqu [rsi+0x310],xmm12
        0xc5, 0x7a, 0x6f, 0xa6, 0xf0, 0x00, 0x00, 0x00, // vmovdqu xmm12,[rsi+0xf0]
        0xc5, 0x7a, 0x6f, 0xae, 0x00, 0x01, 0x00, 0x00, // vmovdqu xmm13,[rsi+0x100]
        0xc5, 0x7a, 0x6f, 0xb6, 0x10, 0x01, 0x00, 0x00, // vmovdqu xmm14,[rsi+0x110]
        0xc4, 0x42, 0x91, 0x99, 0xe6, // vfmadd132sd xmm12,xmm13,xmm14
        0xc5, 0x7a, 0x7f, 0xa6, 0x20, 0x03, 0x00, 0x00, // vmovdqu [rsi+0x320],xmm12
        0xc4, 0xe2, 0x79, 0x13, 0x86, 0x20, 0x01, 0x00, 0x00, // vcvtph2ps xmm0,[rsi+0x120]
        0xc5, 0xfa, 0x7f, 0x86, 0x30, 0x03, 0x00, 0x00, // vmovdqu [rsi+0x330],xmm0
        0xc4, 0xe2, 0x7d, 0x13, 0x86, 0x20, 0x01, 0x00, 0x00, // vcvtph2ps ymm0,[rsi+0x120]
        0xc5, 0xfe, 0x7f, 0x86, 0x40, 0x03, 0x00, 0x00, // vmovdqu [rsi+0x340],ymm0
        0xc5, 0xfa, 0x6f, 0x8e, 0x30, 0x01, 0x00, 0x00, // vmovdqu xmm1,[rsi+0x130]
        0xc4, 0xe3, 0x79, 0x1d, 0xc8, 0x00, // vcvtps2ph xmm0,xmm1,0
        0xc5, 0xfa, 0x7f, 0x86, 0x60, 0x03, 0x00, 0x00, // vmovdqu [rsi+0x360],xmm0
        0xc5, 0xfe, 0x6f, 0x8e, 0x40, 0x01, 0x00, 0x00, // vmovdqu ymm1,[rsi+0x140]
        0xc4, 0xe3, 0x7d, 0x1d, 0xc8, 0x03, // vcvtps2ph xmm0,ymm1,3
        0xc5, 0xfa, 0x7f, 0x86, 0x70, 0x03, 0x00, 0x00, // vmovdqu [rsi+0x370],xmm0
        0xc5, 0xfa, 0x6f, 0x8e, 0x30, 0x01, 0x00, 0x00, // vmovdqu xmm1,[rsi+0x130]
        0xc4, 0xe3, 0x79, 0x1d, 0xc8, 0x02, // vcvtps2ph xmm0,xmm1,2
        0xc5, 0xfa, 0x7f, 0x86, 0x80, 0x03, 0x00, 0x00, // vmovdqu [rsi+0x380],xmm0
        0x0f, 0xae, 0x96, 0x60, 0x01, 0x00, 0x00, // ldmxcsr [rsi+0x160]
        0xc5, 0xfa, 0x6f, 0x8e, 0x30, 0x01, 0x00, 0x00, // vmovdqu xmm1,[rsi+0x130]
        0xc4, 0xe3, 0x79, 0x1d, 0xc8, 0x04, // vcvtps2ph xmm0,xmm1,4（MXCSR）
        0xc5, 0xfa, 0x7f, 0x86, 0x90, 0x03, 0x00, 0x00, // vmovdqu [rsi+0x390],xmm0
        0xc5, 0xfa, 0x6f, 0x8e, 0x30, 0x01, 0x00, 0x00, // vmovdqu xmm1,[rsi+0x130]
        0xc4, 0xe3, 0x79, 0x1d, 0xc8,
        0x11, // vcvtps2ph xmm0,xmm1,0x11（bit4 無視→imm RC=RDN）
        0xc5, 0xfa, 0x7f, 0x86, 0xb0, 0x03, 0x00, 0x00, // vmovdqu [rsi+0x3b0],xmm0
        0xc5, 0xfe, 0x6f, 0x8e, 0x40, 0x01, 0x00, 0x00, // vmovdqu ymm1,[rsi+0x140]
        0xc4, 0xe3, 0x7d, 0x1d, 0x8e, 0xa0, 0x03, 0x00, 0x00,
        0x01, // vcvtps2ph [rsi+0x3a0],ymm1,1
        0x48, 0xc7, 0xc0, 0x3c, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xff, // xor rdi,rdi
        0x0f, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        300,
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
    macro_rules! chk {
        ($a:expr, $e:expr, $m:expr) => {{
            env.backend.mem.read(VirtAddr($a), &mut v, acc).unwrap();
            assert_eq!(&v[..$e.len()], &$e[..], $m);
        }};
    }
    // vfmadd132ps: A*0.5 + 2 = [2.5,3,3.5,4,4.5,5,5.5,6]。
    chk!(
        0x2200,
        u32v(&[
            0x4020_0000,
            0x4040_0000,
            0x4060_0000,
            0x4080_0000,
            0x4090_0000,
            0x40A0_0000,
            0x40B0_0000,
            0x40C0_0000,
        ]),
        "fmadd132"
    );
    // vfmaddsub132: 偶数 A*0.5-2、奇数 A*0.5+2。
    chk!(
        0x2220,
        u32v(&[
            0xBFC0_0000,
            0x4040_0000,
            0xBF00_0000,
            0x4080_0000,
            0x3F00_0000,
            0x40A0_0000,
            0x3FC0_0000,
            0x40C0_0000,
        ]),
        "fmaddsub"
    );
    // vfmsubadd132: 偶数 +、奇数 −。
    chk!(
        0x2240,
        u32v(&[
            0x4020_0000,
            0xBF80_0000,
            0x4060_0000,
            0,
            0x4090_0000,
            0x3F80_0000,
            0x40B0_0000,
            0x4000_0000,
        ]),
        "fmsubadd"
    );
    // vfmsub132: A*0.5-2。
    chk!(
        0x2260,
        u32v(&[
            0xBFC0_0000,
            0xBF80_0000,
            0xBF00_0000,
            0,
            0x3F00_0000,
            0x3F80_0000,
            0x3FC0_0000,
            0x4000_0000,
        ]),
        "fmsub132"
    );
    // vfnmadd132: -A*0.5+2。
    chk!(
        0x2280,
        u32v(&[
            0x3FC0_0000,
            0x3F80_0000,
            0x3F00_0000,
            0,
            0xBF00_0000,
            0xBF80_0000,
            0xBFC0_0000,
            0xC000_0000,
        ]),
        "fnmadd132"
    );
    // vfnmsub132: -A*0.5-2。
    chk!(
        0x22A0,
        u32v(&[
            0xC020_0000,
            0xC040_0000,
            0xC060_0000,
            0xC080_0000,
            0xC090_0000,
            0xC0A0_0000,
            0xC0B0_0000,
            0xC0C0_0000,
        ]),
        "fnmsub132"
    );
    // vfmadd213pd: vvvv(0.5)*dst + src(1.0) = [1.5,2,2.5,3]。
    chk!(
        0x22C0,
        u64v(&[
            0x3FF8_0000_0000_0000,
            0x4000_0000_0000_0000,
            0x4004_0000_0000_0000,
            0x4008_0000_0000_0000,
        ]),
        "fmadd213pd"
    );
    // vfmadd231pd: vvvv(0.5)*src(1.0) + dst = [1.5,2.5,3.5,4.5]。
    chk!(
        0x22E0,
        u64v(&[
            0x3FF8_0000_0000_0000,
            0x4004_0000_0000_0000,
            0x400C_0000_0000_0000,
            0x4012_0000_0000_0000,
        ]),
        "fmadd231pd"
    );
    // vfmadd132ss: 9*0.25+10 = 12.25、上位は vvvv 由来 [99,98,97]。
    chk!(
        0x2300,
        u32v(&[0x4144_0000, 0x42C6_0000, 0x42C4_0000, 0x42C2_0000]),
        "fmadd132ss"
    );
    // vfmsub213ss: vvvv(10)*dst(9) - src(0.25) = 89.75。
    chk!(
        0x2310,
        u32v(&[0x42B3_8000, 0x42C6_0000, 0x42C4_0000, 0x42C2_0000]),
        "fmsub213ss"
    );
    // vfmadd132sd: 3*0.5+4 = 5.5、上位 64 は vvvv 由来 80.0。
    chk!(
        0x2320,
        u64v(&[0x4016_0000_0000_0000, 0x4054_0000_0000_0000]),
        "fmadd132sd"
    );
    // vcvtph2ps xmm: [1,2,3,4]。
    chk!(
        0x2330,
        u32v(&[0x3F80_0000, 0x4000_0000, 0x4040_0000, 0x4080_0000]),
        "ph2ps xmm"
    );
    // vcvtph2ps ymm: [1,2,3,4,0.5,1.5,2.5,3.5]。
    chk!(
        0x2340,
        u32v(&[
            0x3F80_0000,
            0x4000_0000,
            0x4040_0000,
            0x4080_0000,
            0x3F00_0000,
            0x3FC0_0000,
            0x4020_0000,
            0x4060_0000,
        ]),
        "ph2ps ymm"
    );
    // vcvtps2ph RNE: [1.5,2.5,-3.5,1+2^-11→1.0(tie-even)]。
    // 上位 64 ビットはゼロ。
    chk!(
        0x2360,
        &[
            0x00, 0x3E, 0x00, 0x41, 0x00, 0xC3, 0x00, 0x3C, 0, 0, 0, 0, 0, 0, 0, 0
        ][..],
        "ps2ph rne"
    );
    // vcvtps2ph ymm RTZ: [...,16,32,-0.0,1e-8→0]。
    chk!(
        0x2370,
        &[
            0x00, 0x3E, 0x00, 0x41, 0x00, 0xC3, 0x00, 0x3C, 0x00, 0x4C, 0x00, 0x50, 0x00, 0x80,
            0x00, 0x00
        ][..],
        "ps2ph ymm rtz"
    );
    // vcvtps2ph RUP: 1+2^-11 → 0x3C01。
    chk!(
        0x2380,
        &[
            0x00, 0x3E, 0x00, 0x41, 0x00, 0xC3, 0x01, 0x3C, 0, 0, 0, 0, 0, 0, 0, 0
        ][..],
        "ps2ph rup"
    );
    // vcvtps2ph MXCSR.RC=RUP: 同上。
    chk!(
        0x2390,
        &[
            0x00, 0x3E, 0x00, 0x41, 0x00, 0xC3, 0x01, 0x3C, 0, 0, 0, 0, 0, 0, 0, 0
        ][..],
        "ps2ph mxcsr"
    );
    // imm8=0x11: bit2=0 なので imm RC=1（RDN）。bit4 は無視
    // （MXCSR=RUP に引っ張られず 1+2^-11→0x3C00）。
    chk!(
        0x23B0,
        &[
            0x00, 0x3E, 0x00, 0x41, 0x00, 0xC3, 0x00, 0x3C, 0, 0, 0, 0, 0, 0, 0, 0
        ][..],
        "ps2ph ignored bits"
    );
    // vcvtps2ph メモリ宛先 RDN: ymm1 全 8 要素。
    chk!(
        0x23A0,
        &[
            0x00, 0x3E, 0x00, 0x41, 0x00, 0xC3, 0x00, 0x3C, 0x00, 0x4C, 0x00, 0x50, 0x00, 0x80,
            0x00, 0x00
        ][..],
        "ps2ph mem"
    );
}

#[test]
fn run64_xop() {
    // AMD XOP/FMA4/TBM（8F 接頭辞）と VEX.0F3A 形 FMA4。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_XOP
        | polyisa_guest_x86::FEAT_FMA4
        | polyisa_guest_x86::FEAT_TBM;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 3, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    let mut data = Vec::new();
    let mut qw = |v: u64| data.extend(v.to_le_bytes());
    // +0x00 D1 {2.0, 4.0}
    qw(0x4000_0000_0000_0000);
    qw(0x4010_0000_0000_0000);
    // +0x10 D2 {3.0, 5.0}
    qw(0x4008_0000_0000_0000);
    qw(0x4014_0000_0000_0000);
    // +0x20 D3 {1.0, -1.0}
    qw(0x3FF0_0000_0000_0000);
    qw(0xBFF0_0000_0000_0000);
    // +0x30 F1 {1.5, -2.25, 3.0, -0.75}
    qw(0xC010_0000_3FC0_0000);
    qw(0xBF40_0000_4040_0000);
    // +0x40 M1、+0x50 M2、+0x60 M3（vpcmov/vpcom のオペランド）。
    qw(0xFFFF_FFFF_FFFF_FFFF);
    qw(0x0F0F_0F0F_0F0F_0F0F);
    qw(0xAAAA_AAAA_AAAA_AAAA);
    qw(0xBBBB_BBBB_BBBB_BBBB);
    qw(0xFF00_FF00_FF00_FF00);
    qw(0xF0F0_F0F0_F0F0_F0F0);
    // +0x70 CNT（vpsh の符号付きカウント）。
    qw(0x00FF_FF00_00FF_FF02 | (4u64 << 8)); // bytes [02,FF,04,00,08,F0,00,FF]
    // → bytes: 02 FF 04 00 08 F0 00 FF —— 後半 8 は次 qw
    data.truncate(0x70);
    data.extend([
        0x02u8, 0xFF, 0x04, 0x00, 0x08, 0xF0, 0x01, 0x03, // CNT lo
        0x05, 0x07, 0x80, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, // CNT hi
        // +0x80 SHF
        0x01, 0x81, 0x10, 0xFF, 0x01, 0x02, 0x03, 0x7F, 0x80, 0xF0, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06,
    ]);
    env.backend.mem.write(VirtAddr(0x2000), &data).unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x48, 0xBB, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2100
        0x66, 0x0F, 0x6F, 0x08, // movdqa xmm1,[rax] → D1
        0x66, 0x0F, 0x6F, 0x50, 0x10, // movdqa xmm2,[rax+0x10] → D2
        0x66, 0x0F, 0x6F, 0x58, 0x20, // movdqa xmm3,[rax+0x20] → D3
        // FMA4（VEX.0F3A 形、W=0: src2=rm=xmm2・src3=is4=xmm3）。
        0xC4, 0xE3, 0x71, 0x69, 0xE2, 0x30, // vfmaddpd xmm4,xmm1,xmm2,xmm3 → {7,19}
        0x66, 0x0F, 0x7F, 0x23, // movdqa [rbx],xmm4
        // W=1: src2=is4=xmm3・src3=rm=xmm2 → {2*1+3, 4*(-1)+5}={5,1}。
        0xC4, 0xE3, 0xF1, 0x69, 0xE2, 0x30, // vfmaddpd xmm4,...
        0x66, 0x0F, 0x7F, 0x63, 0x10, // movdqa [rbx+0x10],xmm4
        // FMA4 スカラ形（VEX.0F3A 6B）はレーン 0 だけ計算して
        // 上位を 0 クリアする（src1 上位の継承はしない）。
        0xC4, 0xE3, 0x71, 0x6B, 0xE2, 0x30, // vfmaddsd xmm4,xmm1,xmm2,xmm3 → {7.0, 0}
        0x66, 0x0F, 0x7F, 0x63, 0x20, // movdqa [rbx+0x20],xmm4
        // VPCMOV: dst=(s1&s3)|(s2&~s3)。
        0x66, 0x0F, 0x6F, 0x48, 0x40, // movdqa xmm1,[rax+0x40] → M1
        0x66, 0x0F, 0x6F, 0x50, 0x50, // movdqa xmm2,[rax+0x50] → M2
        0x66, 0x0F, 0x6F, 0x58, 0x60, // movdqa xmm3,[rax+0x60] → M3
        0x8F, 0xE8, 0x70, 0xA2, 0xE2, 0x30, // vpcmov xmm4,xmm1,xmm2,xmm3
        0x66, 0x0F, 0x7F, 0x63, 0x30, // movdqa [rbx+0x30],xmm4
        // VPCOMB eq（xmm2==xmm2）→ 全 1。
        0x8F, 0xE8, 0x68, 0xCC, 0xEA, 0x04, // vpcomb xmm5,xmm2,xmm2,4
        0x66, 0x0F, 0x7F, 0x6B, 0x40, // movdqa [rbx+0x40],xmm5
        // VPcomub lt（M2<M3、符号なしバイト比較）。
        0x8F, 0xE8, 0x68, 0xEC, 0xF3, 0x00, // vpcomub xmm6,xmm2,xmm3,0
        0x66, 0x0F, 0x7F, 0x73, 0x50, // movdqa [rbx+0x48],xmm6
        // VFRCZPS — 小数部抽出。
        0x66, 0x0F, 0x6F, 0x48, 0x30, // movdqa xmm1,[rax+0x30] → F1
        0x8F, 0xE9, 0x78, 0x80, 0xF9, // vfrczps xmm7,xmm1
        0x66, 0x0F, 0x7F, 0x7B, 0x60, // movdqa [rbx+0x50],xmm7
        // VFRCZSS — スカラ形はレーン 0 のみ、上位は 0 クリア。
        0x8F, 0xE9, 0x78, 0x82, 0xF9, // vfrczss xmm7,xmm1 → {0.5, 0,0,0}
        0x66, 0x0F, 0x7F, 0xBB, 0xC0, 0x00, 0x00, 0x00, // movdqa [rbx+0xC0],xmm7
        // VPSHLB — レーンごとの符号付きシフト（左=論理）。
        0x66, 0x0F, 0x6F, 0xA0, 0x80, 0x00, 0x00, 0x00, // movdqa xmm4,[rax+0x80] → SHF
        0x66, 0x0F, 0x6F, 0x50, 0x70, // movdqa xmm2,[rax+0x70] → CNT
        0x8F, 0xE9, 0x68, 0x94, 0xCC, // vpshlb xmm1,xmm4,xmm2
        0x66, 0x0F, 0x7F, 0x4B, 0x70, // movdqa [rbx+0x60],xmm1
        // W=1 は src=vvvv・cnt=r/m（同じ計算を逆配置で書く）。
        0x8F, 0xE9, 0xD8, 0x94, 0xCA, // vpshlb xmm1,xmm4(SHF),xmm2(CNT)
        0x66, 0x0F, 0x7F, 0x8B, 0xB0, 0x00, 0x00, 0x00, // movdqa [rbx+0xB0],xmm1
        // VPROTB — ローテート（負カウントは右回転と同値）。
        0x8F, 0xE9, 0x68, 0x90, 0xCC, // vprotb xmm1,xmm4,xmm2
        0x66, 0x0F, 0x7F, 0x8B, 0x80, 0x00, 0x00, 0x00, // movdqa [rbx+0x70],xmm1
        // VPSHAB — 算術シフト（負カウントで符号拡張の右）。
        0x8F, 0xE9, 0x68, 0x98, 0xCC, // vpshab xmm1,xmm4,xmm2
        0x66, 0x0F, 0x7F, 0x8B, 0x90, 0x00, 0x00, 0x00, // movdqa [rbx+0x80],xmm1
        // TBM（XOP.9 グループ、宛先 vvvv=eax）。
        0xB9, 0x0A, 0x00, 0x00, 0x00, // mov ecx,0x0A
        0x8F, 0xE9, 0x78, 0x01, 0xC9, // blcfill eax,ecx → 0xA & 0xB = 0xA
        0x89, 0x83, 0xA0, 0x00, 0x00, 0x00, // mov [rbx+0xA0],eax
        0xB9, 0xF0, 0x00, 0x00, 0x00, // mov ecx,0xF0
        0x8F, 0xE9, 0x78, 0x02, 0xC9, // blcmsk eax,ecx → 0xF0 ^ 0xF1 = 0x01
        0x89, 0x83, 0xA4, 0x00, 0x00, 0x00, // mov [rbx+0xA4],eax
        // TBM BEXTR（XOP.A、imm32 [7:0]=start・[15:8]=len）。
        0xBA, 0xEF, 0xCD, 0xAB, 0x00, // mov edx,0x00ABCDEF
        0x8F, 0xEA, 0x78, 0x10, 0xC2, 0x04, 0x08, 0x00, 0x00, // bextr eax,edx,start=4,len=8
        0x89, 0x83, 0xA8, 0x00, 0x00, 0x00, // mov [rbx+0xA8],eax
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
        200,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0xD0];
    env.backend.mem.read(VirtAddr(0x2100), &mut v, acc).unwrap();
    let q = |i: usize| u64::from_le_bytes(v[i..i + 8].try_into().unwrap());
    // VEX.0F3A 形 FMA4: {2*3+1, 4*5+(-1)} = {7.0, 19.0}。
    assert_eq!(q(0x00), 0x401C_0000_0000_0000, "fma4 w0 lo");
    assert_eq!(q(0x08), 0x4033_0000_0000_0000, "fma4 w0 hi");
    // W=1: {2*1+3, 4*(-1)+5} = {5.0, 1.0}。
    assert_eq!(q(0x10), 0x4014_0000_0000_0000, "fma4 w1 lo");
    assert_eq!(q(0x18), 0x3FF0_0000_0000_0000, "fma4 w1 hi");
    // スカラ FMA4: レーン 0=7.0、上位 64 ビットは 0 クリア。
    assert_eq!(q(0x20), 0x401C_0000_0000_0000, "fma4sd lo");
    assert_eq!(q(0x28), 0, "fma4sd hi");
    // VPCMOV: (M1&M3)|(M2&~M3)。
    assert_eq!(q(0x30), 0xFFAA_FFAA_FFAA_FFAA, "vpcmov lo");
    assert_eq!(q(0x38), 0x0B0B_0B0B_0B0B_0B0B, "vpcmov hi");
    // VPCOMB eq → 全 1。
    assert_eq!(q(0x40), 0xFFFF_FFFF_FFFF_FFFF, "vpcomb lo");
    assert_eq!(q(0x48), 0xFFFF_FFFF_FFFF_FFFF, "vpcomb hi");
    // VPCOMUB lt: byte i = M2[i]<M3[i] ? 0xFF : 0。
    assert_eq!(q(0x50), 0xFF00_FF00_FF00_FF00, "vpcomub lo");
    assert_eq!(q(0x58), 0xFFFF_FFFF_FFFF_FFFF, "vpcomub hi");
    // VFRCZPS: {0.5,-0.25,0.0,-0.75}。
    assert_eq!(q(0x60), 0xBE80_0000_3F00_0000, "vfrczps lo");
    assert_eq!(q(0x68), 0xBF40_0000_0000_0000, "vfrczps hi");
    // VFRCZSS: レーン 0=0.5、残りは 0 クリア。
    assert_eq!(q(0xC0), 0x3F00_0000, "vfrczss lo");
    assert_eq!(q(0xC8), 0, "vfrczss hi");
    // VPSHLB: bytes [04,40,00,FF,00,00,06,F8 | 00×8]。
    assert_eq!(q(0x70), 0xF806_0000_FF00_4004, "vpshlb lo");
    assert_eq!(q(0x78), 0, "vpshlb hi");
    // W=1 形は src/cnt を交換して同じ結果。
    assert_eq!(q(0xB0), 0xF806_0000_FF00_4004, "vpshlb w1 lo");
    assert_eq!(q(0xB8), 0, "vpshlb w1 hi");
    // VPROTB: bytes [04,C0,01,FF,01,02,06,FB | 10,78,01,04,0C,20,50,C0]。
    assert_eq!(q(0x80), 0xFB06_0201_FF01_C004, "vprotb lo");
    assert_eq!(q(0x88), 0xC050_200C_0401_7810, "vprotb hi");
    // VPSHAB: bytes [04,C0,00,FF,00,00,06,F8 | 00×8]。
    assert_eq!(q(0x90), 0xF806_0000_FF00_C004, "vpshab lo");
    assert_eq!(q(0x98), 0, "vpshab hi");
    // TBM: blcfill=0x0A、blcmsk=0x01、bextr=0xDE。
    assert_eq!(q(0xA0) & 0xFFFF_FFFF, 0x0A, "blcfill");
    assert_eq!(q(0xA0) >> 32 & 0xFFFF_FFFF, 0x01, "blcmsk");
    assert_eq!(q(0xA8) & 0xFFFF_FFFF, 0xDE, "bextr");
}

/// VDPBF16PS の累積順序・NaN 優先順位・denormal flush。
/// acc + hi を先に RNE で丸め、次に lo を足す。1.0 + 2^-24 + 2^-24 は
/// 各ステップの丸めで 1.0 に戻る（単一回の丸めなら 1+2^-23 になる）。
#[test]
fn run_vdpbf16ps_accumulation_order_and_nan_priority() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512VL;
    // acc: lane0=1.0, lane1=NaN, lane2=0, lane3=denormal
    let acc: &[u32] = &[0x3F800000, 0x7FC00099, 0x00000000, 0x00000001];
    // src1 bf16 pairs: lane0=(1.0,1.0), lane1=(hi=1.0,lo=NaN),
    // lane2=(denormal,denormal), lane3=(0,0)
    let x: &[u32] = &[0x3F803F80, 0x3F807FC1, 0x00010001, 0x00000000];
    // src2: lane0=(2^-24,2^-24), lane1=(2.0,2.0), lane2=(2.0,2.0), lane3=(0,0)
    let y: &[u32] = &[0x33803380, 0x40004000, 0x40004000, 0x00000000];
    for (i, v) in acc.iter().enumerate() {
        env.backend
            .mem
            .write(VirtAddr(0x2000 + 4 * i as u64), &v.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2010 + 4 * i as u64), &x[i].to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2020 + 4 * i as u64), &y[i].to_le_bytes())
            .unwrap();
    }
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x48, 0xBB, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2100
        0xC5, 0xFA, 0x6F, 0x00, // vmovdqu xmm0,[rax]
        0xC5, 0xFA, 0x6F, 0x48, 0x10, // vmovdqu xmm1,[rax+0x10]
        0xC5, 0xFA, 0x6F, 0x50, 0x20, // vmovdqu xmm2,[rax+0x20]
        0x62, 0xF2, 0x76, 0x08, 0x52, 0xC2, // vdpbf16ps xmm0,xmm1,xmm2
        0xC5, 0xFA, 0x7F, 0x03, // vmovdqu [rbx],xmm0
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
        200,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let mut buf = [0u8; 16];
    env.backend
        .mem
        .read(VirtAddr(0x2100), &mut buf, polyisa_mem::Access::DATA_LE)
        .unwrap();
    let lane = |i: usize| u32::from_le_bytes(buf[i * 4..i * 4 + 4].try_into().unwrap());
    assert_eq!(
        lane(0),
        0x3F800000,
        "1.0+2^-24+2^-24 は各 step で 1.0 へ丸まる"
    );
    assert_eq!(lane(1), 0x7FC10000, "NaN は src1lo 優先で quiet 伝播");
    assert_eq!(lane(2), 0x00000000, "denormal 入力は zero 扱い");
    assert_eq!(lane(3), 0x00000000, "denormal の acc は zero 扱い");
}
