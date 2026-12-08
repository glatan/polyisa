// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! VEX 符号化の AVX／AVX2 転送・型変換・シャッフル命令の実行テストである。

use crate::harness::{X64Exit, bare_x86_env, w32};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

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
