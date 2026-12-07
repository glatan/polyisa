// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! AVX10／AVX10.2 の FP8／BF16／飽和変換命令の実行テストである。

use super::harness::{ExcProbe, X64Exit, bare_x86_env};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;
#[test]
fn run64_avx10_vcomxss_flags() {
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F;
    fn once(feats: u128, a: u32, c: u32) -> u32 {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            u128::from(a),
        );
        env.backend.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(1)),
            u128::from(c),
        );
        // vcomxss xmm0,xmm1。EVEX map0F/F3/W0/LL=0、vvvv=1111b。
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0x62, 0xF1, 0x7E, 0x08, 0x2F, 0xC1])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode_ex(
            &mut env,
            0x1000,
            &mut sys,
            1,
            true,
            feats,
            &polyisa_guest_x86::model_params("x86_64"),
        );
        assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
        env.backend.get(polyisa_guest_x86::sem::eflags_ref())
    }
    let mask = 0x800 | 0x80 | 0x40 | 0x10 | 0x4 | 0x1;
    assert_eq!(once(feats, 0x3F80_0000, 0x4000_0000) & mask, 0x801, "less");
    assert_eq!(once(feats, 0x4000_0000, 0x3F80_0000) & mask, 0, "greater");
    assert_eq!(once(feats, 0x3F80_0000, 0x3F80_0000) & mask, 0x8C0, "equal");
    assert_eq!(
        once(feats, 0x7FC0_0000, 0x3F80_0000) & mask,
        0x885,
        "unordered"
    );
}

#[test]
fn run64_avx10() {
    // AVX10.2（B4c-2）: BF16 パック演算・VDPBF16PS・FP8 変換。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 3, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    // 0x2100: bf16 1.0 ×16（0x3F80）。0x2120: bf16 3.0（0x4040）。
    // 0x2140: f16 2.0（0x4000）。0x2160: f16 3.0（0x4200）。
    // 0x2180: f16 65504.0（0x7BFF、最大正数）。0x21A0: f16 -65504.0。
    let mut w = |addr: u64, v: u16| {
        let mut d = Vec::new();
        for _ in 0..16 {
            d.extend(v.to_le_bytes());
        }
        env.backend.mem.write(VirtAddr(addr), &d).unwrap();
    };
    w(0x2100, 0x3F80);
    w(0x2120, 0x4040);
    w(0x2140, 0x4000);
    w(0x2160, 0x4200);
    w(0x2180, 0x7BFF);
    w(0x21A0, 0xFBFF);
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2100
        0x48, 0xBB, 0x00, 0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2200
        0x62, 0xF1, 0xFE, 0x28, 0x6F, 0x08, // vmovdqu64 ymm1,[rax]
        0x62, 0xF1, 0xFE, 0x28, 0x6F, 0x50, 0x01, // vmovdqu64 ymm2,[rax+0x20]
        0x62, 0xF1, 0xFE, 0x28, 0x6F, 0x58, 0x02, // vmovdqu64 ymm3,[rax+0x40]
        0x62, 0xF1, 0xFE, 0x28, 0x6F, 0x60, 0x03, // vmovdqu64 ymm4,[rax+0x60]
        0x62, 0x71, 0xFE, 0x28, 0x6F, 0x98, 0x80, 0x00, 0x00,
        0x00, // vmovdqu64 ymm11,[rax+0x80]
        0x62, 0x71, 0xFE, 0x28, 0x6F, 0xA0, 0xA0, 0x00, 0x00,
        0x00, // vmovdqu64 ymm12,[rax+0xA0]
        0x62, 0xF5, 0x75, 0x28, 0x58, 0xC2, // vaddbf16 ymm0,ymm1,ymm2
        0x62, 0xF5, 0x7D, 0x28, 0x51, 0xE8, // vsqrtbf16 ymm5,ymm0
        0x62, 0xF5, 0x7D, 0x28, 0x5C, 0xF2, // vsubbf16 ymm6,ymm0,ymm2
        0x62, 0xF2, 0x76, 0x28, 0x52, 0xFA, // vdpbf16ps ymm7,ymm1,ymm2
        0x62, 0x72, 0x7E, 0x28, 0x74, 0xC3, // vcvtph2bf8 xmm8,ymm3
        0x62, 0x75, 0x7E, 0x28, 0x18, 0xCC, // vcvtph2hf8 xmm9,ymm4
        0x62, 0x72, 0x67, 0x28, 0x74, 0xD4, // vcvt2ph2bf8 ymm10,ymm3,ymm4
        0x62, 0x55, 0x7E, 0x28, 0x1B, 0xEB, // vcvtph2hf8s xmm13,ymm11
        0x62, 0x55, 0x7E, 0x28, 0x74, 0xF4, // vcvtph2bf8s xmm14,ymm12
        0x62, 0xF6, 0x7C, 0x28, 0x4C, 0xCD, // vrcpbf16 ymm1,ymm5
        0x62, 0xF6, 0x7C, 0x28, 0x4E, 0xD0, // vrsqrtbf16 ymm2,ymm0
        0x62, 0xF1, 0xFE, 0x28, 0x7F, 0x03, // vmovdqu64 [rbx],ymm0
        0x62, 0xF1, 0xFE, 0x28, 0x7F, 0x6B, 0x01, // vmovdqu64 [rbx+0x20],ymm5
        0x62, 0xF1, 0xFE, 0x28, 0x7F, 0x73, 0x02, // vmovdqu64 [rbx+0x40],ymm6
        0x62, 0xF1, 0xFE, 0x28, 0x7F, 0x7B, 0x03, // vmovdqu64 [rbx+0x60],ymm7
        0x62, 0x71, 0xFE, 0x28, 0x7F, 0x43, 0x04, // vmovdqu64 [rbx+0x80],ymm8
        0x62, 0x71, 0xFE, 0x28, 0x7F, 0x4B, 0x05, // vmovdqu64 [rbx+0xa0],ymm9
        0x62, 0x71, 0xFE, 0x28, 0x7F, 0x53, 0x06, // vmovdqu64 [rbx+0xc0],ymm10
        0x62, 0x71, 0xFE, 0x28, 0x7F, 0x6B, 0x07, // vmovdqu64 [rbx+0xe0],ymm13
        0x62, 0x71, 0xFE, 0x28, 0x7F, 0x73, 0x08, // vmovdqu64 [rbx+0x100],ymm14
        0x62, 0xF1, 0xFE, 0x28, 0x7F, 0x4B, 0x09, // vmovdqu64 [rbx+0x120],ymm1
        0x62, 0xF1, 0xFE, 0x28, 0x7F, 0x53, 0x0A, // vmovdqu64 [rbx+0x140],ymm2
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
    let q = |off: u64| -> u64 {
        let mut b = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x2200 + off), &mut b, acc)
            .unwrap();
        u64::from_le_bytes(b)
    };
    // vaddbf16: 1.0 + 3.0 = 4.0（0x4080）。
    assert_eq!(q(0x00), 0x4080_4080_4080_4080, "vaddbf16 lo");
    assert_eq!(q(0x08), 0x4080_4080_4080_4080, "vaddbf16 hi");
    // vsqrt(4.0) = 2.0（0x4000）。
    assert_eq!(q(0x20), 0x4000_4000_4000_4000, "vsqrtbf16 lo");
    assert_eq!(q(0x28), 0x4000_4000_4000_4000, "vsqrtbf16 hi");
    // vsubbf16: 4.0 - 3.0 = 1.0（0x3F80）。
    assert_eq!(q(0x40), 0x3F80_3F80_3F80_3F80, "vsubbf16 lo");
    // vdpbf16ps: 0 + 1.0*3.0 + 1.0*3.0 = 6.0（0x40C00000）。
    assert_eq!(q(0x60), 0x40C0_0000_40C0_0000, "vdpbf16ps lo");
    assert_eq!(q(0x68), 0x40C0_0000_40C0_0000, "vdpbf16ps hi");
    // vcvtph2bf8: f16 2.0 → E5M2 0x40、上位は 0。
    assert_eq!(q(0x80), 0x4040_4040_4040_4040, "vcvtph2bf8 lo");
    assert_eq!(q(0x88), 0x4040_4040_4040_4040, "vcvtph2bf8 mid");
    assert_eq!(q(0x90), 0, "vcvtph2bf8 upper");
    // vcvtph2hf8: f16 3.0 → E4M3 0x44、上位は 0。
    assert_eq!(q(0xA0), 0x4444_4444_4444_4444, "vcvtph2hf8 lo");
    assert_eq!(q(0xB0), 0, "vcvtph2hf8 upper");
    // vcvt2ph2bf8: 下位 16 バイト = cvt(src2 f16 3.0) = 0x42、
    // 上位 16 バイト = cvt(src1 f16 2.0) = 0x40。
    assert_eq!(q(0xC0), 0x4242_4242_4242_4242, "vcvt2ph2bf8 lo");
    assert_eq!(q(0xC8), 0x4242_4242_4242_4242, "vcvt2ph2bf8 mid");
    assert_eq!(q(0xD0), 0x4040_4040_4040_4040, "vcvt2ph2bf8 hi");
    // vcvtph2hf8s: f16 65504 → E4M3 飽和 0x7E、上位は 0。
    assert_eq!(q(0xE0), 0x7E7E_7E7E_7E7E_7E7E, "vcvtph2hf8s lo");
    assert_eq!(q(0xE8), 0x7E7E_7E7E_7E7E_7E7E, "vcvtph2hf8s mid");
    assert_eq!(q(0xF0), 0, "vcvtph2hf8s upper");
    // vcvtph2bf8s: f16 -65504 → E5M2 飽和 -57344（0xFB）、上位は 0。
    assert_eq!(q(0x100), 0xFBFB_FBFB_FBFB_FBFB, "vcvtph2bf8s lo");
    assert_eq!(q(0x108), 0xFBFB_FBFB_FBFB_FBFB, "vcvtph2bf8s mid");
    assert_eq!(q(0x110), 0, "vcvtph2bf8s upper");
    // 1/2.0 = 0.5、rsqrt(4.0) = 0.5（bf16 0x3F00）。
    assert_eq!(q(0x120), 0x3F00_3F00_3F00_3F00, "vrcpbf16 lo");
    assert_eq!(q(0x128), 0x3F00_3F00_3F00_3F00, "vrcpbf16 hi");
    assert_eq!(q(0x140), 0x3F00_3F00_3F00_3F00, "vrsqrtbf16 lo");
    assert_eq!(q(0x148), 0x3F00_3F00_3F00_3F00, "vrsqrtbf16 hi");
}

#[test]
fn run64_avx10_bf16_compare_class() {
    // VCMPBF16 の LT と VFPCLASSBF16 の QNaN/+zero 分類を確認する。
    // BF16 denormal は DAZ され、+zero として分類される。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    let set16 = |env: &mut BareEnv, r: u8, lane: usize, v: u16| {
        let part = polyisa_guest_x86::sem::zreg_ref(r, lane / 8);
        let cur: u128 = env.backend.get(part);
        let mut b = cur.to_le_bytes();
        b[(lane % 8) * 2..(lane % 8) * 2 + 2].copy_from_slice(&v.to_le_bytes());
        env.backend.set(part, u128::from_le_bytes(b));
    };
    // lane0: 1<3、lane1: 3>1、lane2: QNaN、lane3: BF16 denormal。
    set16(&mut env, 1, 0, 0x3f80);
    set16(&mut env, 2, 0, 0x4040);
    set16(&mut env, 1, 1, 0x4040);
    set16(&mut env, 2, 1, 0x3f80);
    set16(&mut env, 1, 2, 0x7fc0);
    set16(&mut env, 2, 2, 0x3f80);
    set16(&mut env, 1, 3, 0x0001);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF3, 0x77, 0x28, 0xC2, 0xCA, 0x01, // vcmpbf16 k1,ymm1,ymm2,lt
                0x62, 0xF3, 0x7F, 0x28, 0x66, 0xD1, 0x03, // vfpclassbf16 k2,ymm1,qnan+poszero
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0x31, 0xFF, // xor rdi,rdi
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let k1: u64 = env.backend.get(polyisa_guest_x86::sem::kref(1));
    let k2: u64 = env.backend.get(polyisa_guest_x86::sem::kref(2));
    assert_eq!(k1 & 0xffff, 1, "only lane0 is less-than");
    assert_eq!(k2 & 0xffff, 0xfffc, "qnan lane2 and zero lanes3..15");
}

#[test]
fn run64_avx10_bf16_fma() {
    // vfmadd132: dst=2, src1=3, src2=5 → dst*src2+src1=13。
    // vfnmadd231: dst=2, src1=3, src2=5 → -(src1*src2)+dst=-13。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    for r in [0u8, 3] {
        env.backend.set(
            polyisa_guest_x86::sem::zreg_ref(r, 0),
            u128::from(0x4000u16), // bf16 2.0
        );
    }
    for r in [1u8, 4] {
        env.backend.set(
            polyisa_guest_x86::sem::zreg_ref(r, 0),
            u128::from(0x4040u16), // bf16 3.0
        );
    }
    for r in [2u8, 5] {
        env.backend.set(
            polyisa_guest_x86::sem::zreg_ref(r, 0),
            u128::from(0x40a0u16), // bf16 5.0
        );
    }
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF6, 0x74, 0x28, 0x98, 0xC2, // vfmadd132bf16 ymm0,ymm1,ymm2
                0x62, 0xF6, 0x5C, 0x28, 0xBC, 0xDD, // vfnmadd231bf16 ymm3,ymm4,ymm5
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0x31, 0xFF, // xor rdi,rdi
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let lo0: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    let lo3: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(3, 0));
    assert_eq!(lo0 as u16, 0x4150, "bf16 13.0");
    assert_eq!(lo3 as u16, 0xc150, "bf16 -13.0");
}

#[test]
fn run64_avx10_bf16_unary_scale() {
    // GETEXP(4)=2、SCALEF(3,1.5)=6、RNDSCALE(1.75,M=0)=2、
    // REDUCE(1.75,M=0)=-0.25、GETMANT(3,interval0)=1.5。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    for (r, v) in [
        (0u8, 0x4080u16), // 4.0
        (1, 0x4040),      // 3.0
        (2, 0x3fc0),      // 1.5
        (3, 0x3fe0),      // 1.75
    ] {
        env.backend
            .set(polyisa_guest_x86::sem::zreg_ref(r, 0), u128::from(v));
    }
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF6, 0x7C, 0x28, 0x42, 0xE8, // vgetexpbf16 ymm5,ymm0
                0x62, 0xF6, 0x74, 0x28, 0x2C, 0xF2, // vscalefbf16 ymm6,ymm1,ymm2
                0x62, 0xF3, 0x7F, 0x28, 0x08, 0xFB, 0x00, // vrndscalebf16 ymm7,ymm3,0
                0x62, 0xF3, 0x7F, 0x28, 0x56, 0xE3, 0x00, // vreducebf16 ymm4,ymm3,0
                0x62, 0xF3, 0x7F, 0x28, 0x26, 0xC1, 0x00, // vgetmantbf16 ymm0,ymm1,0
                0x62, 0xF3, 0x77, 0x28, 0x52, 0xCA, 0x00, // vminmaxbf16 ymm1,ymm1,ymm2,0
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0x31, 0xFF, // xor rdi,rdi
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        12,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let lane0 = |env: &mut BareEnv, r: u8| {
        let v: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(r, 0));
        v as u16
    };
    assert_eq!(lane0(&mut env, 5), 0x4000, "getexp(4)=2");
    assert_eq!(lane0(&mut env, 6), 0x40c0, "scalef(3,1)=6");
    assert_eq!(lane0(&mut env, 7), 0x4000, "round(1.75)=2");
    assert_eq!(lane0(&mut env, 4), 0xbe80, "reduce(1.75)=-0.25");
    assert_eq!(lane0(&mut env, 0), 0x3fc0, "getmant(3)=1.5");
    assert_eq!(lane0(&mut env, 1), 0x3fc0, "min(3,1.5)=1.5");
}

#[test]
fn run64_avx10_vcvt2ps2phx() {
    // ymm2 の fp32[0]=1.5 が word0、ymm1 の fp32[0]=2.5 が
    // 上位半分の先頭 word8 に入る。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from(0x4020_0000u32), // fp32 2.5
    );
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(2, 0),
        u128::from(0x3fc0_0000u32), // fp32 1.5
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF2, 0x75, 0x28, 0x67, 0xC2, // vcvt2ps2phx ymm0,ymm1,ymm2
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0x31, 0xFF, // xor rdi,rdi
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        6,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let lo: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    let mid: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 1));
    assert_eq!(lo as u16, 0x3e00, "fp16 1.5");
    assert_eq!(mid as u16, 0x4100, "fp16 2.5");
}

#[test]
fn run64_avx10_vcomisbf16() {
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(0, 0),
        u128::from(0x4080u16),
    ); // 4.0
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from(0x4040u16),
    ); // 3.0
    env.backend
        .set(polyisa_guest_x86::sem::eflags_ref(), 0x8d5u32);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF5, 0x7D, 0x08, 0x2F, 0xC1, // vcomisbf16 xmm0,xmm1
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        6,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let f: u32 = env.backend.get(polyisa_guest_x86::sem::eflags_ref());
    assert_eq!(f & (0x1 | 0x4 | 0x10 | 0x40 | 0x80 | 0x800), 0);
}

#[test]
fn run64_avx10_vmovw() {
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from(0xabcd_1234u32),
    );
    env.backend
        .set(polyisa_guest_x86::sem::zreg_ref(1, 1), u128::MAX);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x48, 0xC7, 0xC0, 0x00, 0x20, 0x00, 0x00, // mov rax,0x2000
                0x62, 0xF5, 0x7E, 0x08, 0x6E, 0xC1, // vmovw xmm0,xmm1
                0x62, 0xF5, 0x7E, 0x08, 0x7E, 0x00, // vmovw [rax],xmm0
                0x62, 0xF5, 0x7E, 0x08, 0x6E, 0x10, // vmovw xmm2,[rax]
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let z0: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    let z2: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(2, 0));
    assert_eq!(z0, 0x1234);
    assert_eq!(z2, 0x1234);
    let mut w = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut w, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(w, [0x34, 0x12]);
}

#[test]
fn run64_avx10_vcvthf82ph() {
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from(0x0138u16), // byte0=1.0, byte1=min subnormal
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF5, 0x7F, 0x28, 0x1E, 0xC1, // vcvthf82ph ymm0,xmm1
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        6,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let lo: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    assert_eq!(lo as u16, 0x3c00);
    assert_eq!((lo >> 16) as u16, 0x1800);
}

#[test]
fn run64_avx10_vdpphps() {
    // acc=1 + (2*4) + (1*3) = 12。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(0, 0),
        u128::from(0x3f80_0000u32),
    );
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from(0x4000_3c00u32), // fp16 [1,2]
    );
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(2, 0),
        u128::from(0x4400_4200u32), // fp16 [3,4]
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF2, 0x74, 0x28, 0x52, 0xC2, // vdpphps ymm0,ymm1,ymm2
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        6,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let lo: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    assert_eq!(lo as u32, 0x4140_0000);
}

#[test]
fn run64_avx10_vcvtbiasph2fp8() {
    // bias=0、入力 lane0 は fp16 +Inf。非飽和 BF8 は Inf、
    // 飽和 BF8 は E5M2_MAX、非飽和 HF8 は NaN、飽和 HF8 は E4M3_MAX。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(2, 0),
        u128::from(0x7c00u16),
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF2, 0x74, 0x28, 0x74, 0xC2, // vcvtbiasph2bf8 xmm0,ymm1,ymm2
                0x62, 0xF5, 0x74, 0x28, 0x74, 0xDA, // vcvtbiasph2bf8s xmm3,ymm1,ymm2
                0x62, 0xF5, 0x74, 0x28, 0x18, 0xE2, // vcvtbiasph2hf8 xmm4,ymm1,ymm2
                0x62, 0xF5, 0x74, 0x28, 0x1B, 0xEA, // vcvtbiasph2hf8s xmm5,ymm1,ymm2
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    for (r, want) in [(0u8, 0x7cu8), (3, 0x7b), (4, 0x7f), (5, 0x7e)] {
        let v: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(r, 0));
        assert_eq!(v as u8, want, "zmm{r}");
    }
}

#[test]
fn run64_avx10_vminmaxps() {
    // VMINMAXPS imm=0 は signed minimum。lane0 で min(3.0,1.5)=1.5。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from(0x4040_0000u32), // 3.0f
    );
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(2, 0),
        u128::from(0x3fc0_0000u32), // 1.5f
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF3, 0x75, 0x28, 0x52, 0xC2, 0x00, // vminmaxps ymm0,ymm1,ymm2,0
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let lo: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    assert_eq!(lo as u32, 0x3fc0_0000);
}

#[test]
fn run64_avx10_vminmaxss() {
    // scalar minimum は低 dword だけを更新し、XMM 上位は src1 を保つ。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from(0xdead_beefu64) << 32 | u128::from(0x4040_0000u32),
    );
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(2, 0),
        u128::from(0x3fc0_0000u32),
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF3, 0x75, 0x28, 0x53, 0xC2, 0x00, // vminmaxss xmm0,xmm1,xmm2,0
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let lo: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    assert_eq!(lo as u32, 0x3fc0_0000);
    assert_eq!((lo >> 32) as u32, 0xdead_beef);
}

#[test]
fn run64_avx10_vcvtbf162ibs() {
    // 入力 1.5 は RNE で 2、truncation で 1。結果は word の下位 byte。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(2, 0),
        u128::from(0x3fc0u16), // bf16 1.5
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF5, 0x7F, 0x28, 0x68, 0xC2, // vcvttbf162ibs xmm0,xmm2
                0x62, 0xF5, 0x7F, 0x28, 0x69, 0xDA, // vcvtbf162ibs xmm3,xmm2
                0x62, 0xF5, 0x7F, 0x28, 0x6A, 0xE2, // vcvttbf162iubs xmm4,xmm2
                0x62, 0xF5, 0x7F, 0x28, 0x6B, 0xEA, // vcvtbf162iubs xmm5,xmm2
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    for (r, want) in [(0u8, 1u16), (3, 2), (4, 1), (5, 2)] {
        let v: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(r, 0));
        assert_eq!(v as u16, want, "zmm{r}");
    }
}

#[test]
fn run64_avx10_vcvtph2ibs() {
    // fp16 1.5 は RNE で 2、truncation で 1。結果は word の下位 byte。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(2, 0),
        u128::from(0x3e00u16), // fp16 1.5
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF5, 0x7C, 0x28, 0x68, 0xC2, // vcvttph2ibs xmm0,ymm2
                0x62, 0xF5, 0x7C, 0x28, 0x69, 0xDA, // vcvtph2ibs xmm3,ymm2
                0x62, 0xF5, 0x7C, 0x28, 0x6A, 0xE2, // vcvttph2iubs xmm4,ymm2
                0x62, 0xF5, 0x7C, 0x28, 0x6B, 0xEA, // vcvtph2iubs xmm5,ymm2
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    for (r, want) in [(0u8, 1u16), (3, 2), (4, 1), (5, 2)] {
        let v: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(r, 0));
        assert_eq!(v as u16, want, "zmm{r}");
    }
}

#[test]
fn run64_avx10_vcvtps2ibs() {
    // fp32 1.5 は RNE で 2、truncation で 1。byte は dword の下位。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(2, 0),
        u128::from(0x3fc0_0000u32), // fp32 1.5
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF5, 0x7D, 0x28, 0x68, 0xC2, // vcvttps2ibs xmm0,ymm2
                0x62, 0xF5, 0x7D, 0x28, 0x69, 0xDA, // vcvtps2ibs xmm3,ymm2
                0x62, 0xF5, 0x7D, 0x28, 0x6A, 0xE2, // vcvttps2iubs xmm4,ymm2
                0x62, 0xF5, 0x7D, 0x28, 0x6B, 0xEA, // vcvtps2iubs xmm5,ymm2
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    for (r, want) in [(0u8, 1u32), (3, 2), (4, 1), (5, 2)] {
        let v: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(r, 0));
        assert_eq!(v as u32, want, "zmm{r}");
    }
}

#[test]
fn run64_avx10_vcvtt_int_saturating() {
    // 1.9 の truncation は 1。PD→DWORD/QWORD と PS→DWORD/QWORD を確認する。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(2, 0),
        u128::from(0x3ffe_6666_6666_6666u64), // fp64 1.9
    );
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(6, 0),
        u128::from(0x3ff3_3333u32), // fp32 1.9
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF5, 0xFC, 0x28, 0x6D, 0xC2, // vcvttpd2dqs xmm0,ymm2
                0x62, 0xF5, 0xFD, 0x28, 0x6D, 0xDA, // vcvttpd2qqs ymm3,ymm2
                0x62, 0xF5, 0x7C, 0x28, 0x6D, 0xE6, // vcvttps2dqs xmm4,ymm6
                0x62, 0xF5, 0x7D, 0x28, 0x6D, 0xEE, // vcvttps2qqs ymm5,xmm6
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    for (r, want) in [(0u8, 1u64), (3, 1), (4, 1), (5, 1)] {
        let v: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(r, 0));
        assert_eq!(v as u64, want, "zmm{r}");
    }
}

#[test]
fn run64_avx10_vcvtt_scalar_saturating() {
    // scalar saturating conversion。+1.9 は signed/unsigned とも 1、
    // -1.9 は signed で -1、unsigned で 0。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(2, 0),
        u128::from(0x3ffe_6666_6666_6666u64), // fp64 1.9
    );
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(6, 0),
        u128::from(0xbff3_3333u32), // fp32 -1.9
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF5, 0x7F, 0x08, 0x6D, 0xCA, // vcvttsd2sis ecx,xmm2
                0x62, 0xF5, 0x7F, 0x08, 0x6C, 0xD2, // vcvttsd2usis edx,xmm2
                0x62, 0xF5, 0x7E, 0x08, 0x6D, 0xDE, // vcvttss2sis ebx,xmm6
                0x62, 0xF5, 0x7E, 0x08, 0x6C, 0xFE, // vcvttss2usis edi,xmm6
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    for (r, want) in [(1u8, 1u32), (2, 1), (3, 0xffff_ffff), (7, 0)] {
        let v: u32 = env.backend.get(Gpr(r).state());
        assert_eq!(v, want, "gpr{r}");
    }
}

#[test]
fn run64_avx10_evex_vnni() {
    // byte: 10+1*5+2*6+3*7+4*8=80、word: 10+1*3+2*4=21。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::zreg_ref(0, 0), u128::from(10u32));
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from(0x0002_0001u32),
    );
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(2, 0),
        u128::from(0x0004_0003u32),
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF2, 0x74, 0x28, 0xD2, 0xC2, // vpdpwuud ymm0,ymm1,ymm2
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    assert_eq!(v as u32, 21);
}

#[test]
fn run64_avx10_vmpsadbw_evex() {
    // imm=0 では先頭 4 バイト固定ブロックとの SAD を sliding window で計算する。
    // src1=1..16、src2=0 なので最初の 2 word は 1+2+3+4=10、2+3+4+5=14。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    let mut src1 = [0u8; 16];
    for (i, b) in src1.iter_mut().enumerate() {
        *b = i as u8 + 1;
    }
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from_le_bytes(src1),
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF3, 0x76, 0x28, 0x42, 0xC2, 0x00, // vmpsadbw ymm0,ymm1,ymm2,0
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    assert_eq!(v as u32, 0x000e_000a);
}

#[test]
fn run64_avx10_fp8_to_bf16() {
    // E5M2 0x40=2.0 は BF16 0x4000、E4M3 0x38=1.0 は BF16 0x3f80。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_3
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::zreg_ref(1, 0), u128::from(0x40u8));
    env.backend
        .set(polyisa_guest_x86::sem::zreg_ref(3, 0), u128::from(0x38u8));
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF5, 0xFF, 0x28, 0x1F, 0xC1, // vcvtbf82bf16 ymm0,xmm1
                0x62, 0xF5, 0x7F, 0x28, 0x1F, 0xD3, // vcvthf82bf16 ymm2,xmm3
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let v0: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    let v2: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(2, 0));
    assert_eq!(v0 as u16, 0x4000);
    assert_eq!(v2 as u16, 0x3f80);
}

#[test]
fn run64_avx10_bf16_to_fp8() {
    // 2 ソース形は下位出力←src2、上位出力←src1。BF16 1.0→BF8 0x3c、
    // BF16 2.0→BF8 0x40。単一ソース HF8 では BF16 1.0→0x38。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_3
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from(0x4000u16),
    );
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(2, 0),
        u128::from(0x3f80u16),
    );
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(3, 0),
        u128::from(0x3f80u16),
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF2, 0xF7, 0x08, 0x74, 0xC2, // vcvt2bf162bf8 xmm0,xmm1,xmm2
                0x62, 0xF5, 0xFE, 0x08, 0x18, 0xD3, // vcvtbf162hf8 xmm2,xmm3
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let v0: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    let v2: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(2, 0));
    let b0 = v0.to_le_bytes();
    assert_eq!(b0[0], 0x3c);
    assert_eq!(b0[8], 0x40);
    assert_eq!(v2 as u8, 0x38);
}

#[test]
fn run64_avx10_bias_bf16_to_fp8() {
    // BF16 0x3f9f は BF8 へ切り捨てると 0x3c。bias 0x10 が
    // 下位 5 bit へ加わり carry するため 0x3d になる。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_3
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::zreg_ref(1, 0), u128::from(0x10u8));
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(2, 0),
        u128::from(0x3f9fu16),
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF2, 0xF4, 0x08, 0x74, 0xC2, // vcvtbiasbf162bf8 xmm0,xmm1,xmm2
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let v0: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    assert_eq!(v0 as u8, 0x3d);
}

#[test]
fn run64_avx10_bf16_to_uf8() {
    // E5M3 UF8 では BF16 1.0→0x78、2.0→0x80。2 ソース形は
    // 下位←src2、上位←src1。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_3
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from(0x4000u16),
    );
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(2, 0),
        u128::from(0x3f80u16),
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF5, 0xF7, 0x08, 0x16, 0xC2, // vcvt2bf162uf8 xmm0,xmm1,xmm2
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let v0: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    let b0 = v0.to_le_bytes();
    assert_eq!(b0[0], 0x78);
    assert_eq!(b0[8], 0x80);
}

#[test]
fn run64_avx10_fp16_to_fp4() {
    // FP16 1.0→FP4 index2、-2.0→sign bit+index4。2 要素を
    // nibble packing すると low=2、high=0xc で 0xc2。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_3
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from(0xc000_3c00u32),
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF5, 0x7E, 0x08, 0x76, 0xC1, // vcvtph2bf4s xmm0,xmm1
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let v0: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    assert_eq!(v0 as u8, 0xc2);
}

#[test]
fn run64_avx10_vpinterleave() {
    // low byte interleave は全ベクトル線形配列の下位半分を使い、
    // src1[0],src2[0],src1[1],src2[1] の順に並べる。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_3
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from(0x0201u16),
    );
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(2, 0),
        u128::from(0x8281u16),
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF6, 0x75, 0x08, 0x60, 0xC2, // vpinterleavelb xmm0,xmm1,xmm2
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let v0: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    assert_eq!(v0 as u32, 0x8202_8101);
}

#[test]
fn run64_avx10_ps_to_fp8() {
    // FP32 1.0 を FP8 E5M2 へ変換すると指数は rebias され 0x3c。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_V2_AUX
        | polyisa_guest_x86::FEAT_AVX10_3
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from(0x3f80_0000u32),
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF5, 0x7E, 0x08, 0x39, 0xC1, // vcvtps2bf8 xmm0,xmm1
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
                0x0F, 0x05, // syscall
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let v0: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    assert_eq!(v0 as u8, 0x3c);
}

#[test]
fn run64_avx10_vbitrev() {
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_BMM
        | polyisa_guest_x86::FEAT_AVX10_3
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::zreg_ref(1, 0), u128::from(0x80u8));
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF6, 0x7C, 0x08, 0x81, 0xC1, // vbitrev xmm0,xmm1
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, 0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00,
                0x0F, 0x05,
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let v0: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    assert_eq!(v0 as u8, 1);
}

fn avx10_aux_feats() -> u128 {
    polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_V2_AUX
        | polyisa_guest_x86::FEAT_AVX10_3
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL
}

fn avx10_exit_tail() -> [u8; 16] {
    [
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, 0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, 0x0F,
        0x05,
    ]
}

#[test]
fn run64_avx10_fp8_to_fp4() {
    // BF8 1.0 (0x3c) は FP4 E2M1 の code2 (1.0) になる。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::zreg_ref(1, 0), u128::from(0x3cu8));
    let mut prog = vec![0x62, 0xF5, 0xFE, 0x08, 0x3D, 0xC8];
    prog.extend_from_slice(&avx10_exit_tail());
    env.backend.mem.write(VirtAddr(0x1000), &prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        avx10_aux_feats(),
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let v0: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    assert_eq!(v0 as u8, 2);
}

#[test]
fn run64_avx10_vpmovssdb() {
    // -200 は対称飽和で -127 (0x81)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from(-200i32 as u32),
    );
    let mut prog = vec![0x62, 0xF2, 0x7E, 0x08, 0x41, 0xC8];
    prog.extend_from_slice(&avx10_exit_tail());
    env.backend.mem.write(VirtAddr(0x1000), &prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        avx10_aux_feats(),
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let v0: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    assert_eq!(v0 as u8, 0x81);
}

#[test]
fn run64_avx10_vpmovssdb_mem() {
    // メモリ宛て形では dword 要素ごとに byte を詰めて書く。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from(-200i32 as u32),
    );
    // vpmovssdb [r8],xmm1。EVEX.R'/X/B は 0 で r8 は通常の rex 拡張側。
    let mut prog = vec![0x62, 0xF2, 0x7E, 0x08, 0x41, 0x0B];
    prog.extend_from_slice(&avx10_exit_tail());
    env.backend.mem.write(VirtAddr(0x1000), &prog).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(3), 0x2000);
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        avx10_aux_feats(),
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let mut b = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut b, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(b, [0x81]);
}

#[test]
fn run64_avx10_fp8_broadcast_src() {
    // VCVTPS2BF8 の m32bcst 形は dword を全要素へ複製する。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &1.0f32.to_le_bytes())
        .unwrap();
    // vcvtps2bf8 xmm0,[r8]{1to4}。EVEX.b=1 は byte4 bit1。
    let mut prog = vec![0x62, 0xF5, 0x7E, 0x18, 0x39, 0x03];
    prog.extend_from_slice(&avx10_exit_tail());
    env.backend.mem.write(VirtAddr(0x1000), &prog).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(3), 0x2000);
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        avx10_aux_feats(),
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let v0: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    assert_eq!(v0 as u32, 0x3c3c_3c3c);
}

#[test]
fn run64_avx10_vunpackb() {
    // size=2,start=0。0xe4 の 2-bit 要素は 0,1,2,3。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::zreg_ref(1, 0), u128::from(0xe4u8));
    let mut prog = vec![0x62, 0xF3, 0x7C, 0x08, 0x3D, 0xC1, 0x08];
    prog.extend_from_slice(&avx10_exit_tail());
    env.backend.mem.write(VirtAddr(0x1000), &prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        avx10_aux_feats(),
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let v0: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    assert_eq!(v0 as u32, 0x0302_0100);
}

#[test]
fn run64_avx10_vpmldsabflydq() {
    // imm8=0: SRC1/SRC2 の low dword を A/B、Z は 128 bit 車線先頭の
    // low dword。A'=A+MontMul(B,Z)、B'=A-MontMul(B,Z) を Q 折りたたみで確認する。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    let pack = |d0: u32, d2: u32| -> u128 { u128::from(d0) | (u128::from(d2) << 64) };
    env.backend
        .set(polyisa_guest_x86::sem::zreg_ref(0, 0), pack(1, 2));
    env.backend
        .set(polyisa_guest_x86::sem::zreg_ref(1, 0), pack(3, 4));
    env.backend
        .set(polyisa_guest_x86::sem::zreg_ref(2, 0), pack(5, 0));
    let mut prog = vec![0x62, 0xF3, 0xF5, 0x08, 0xDC, 0xC2, 0x00];
    prog.extend_from_slice(&avx10_exit_tail());
    env.backend.mem.write(VirtAddr(0x1000), &prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        avx10_aux_feats() | polyisa_guest_x86::FEAT_AVX10_VPMLDSABFLYDQ,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let v0: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    let d = |i: u32| ((v0 >> (i * 32)) & 0xffff_ffff) as u32;
    assert_eq!(
        [d(0), d(1), d(2), d(3)],
        [0x0065_a5a2, 0x001a_3a61, 0x005c_e783, 0x0022_f882]
    );
}

/// AVX10 saturating conversion の MXCSR invalid/precision 生成。
#[test]
fn run_avx10_satcvt_mxcsr() {
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    // 入力: 3.7 / NaN / 5.0 / 1e300
    env.backend
        .mem
        .write(VirtAddr(0x2000), &3.7f64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x7FF8000000000001u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2010), &5.0f64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2018), &1e300f64.to_le_bytes())
        .unwrap();
    // MXCSR 初期値 0x1F80（すべて mask）
    env.backend
        .mem
        .write(VirtAddr(0x2020), &0x1F80u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x48, 0xBB, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2100
        // case1: 3.7 → 3, precision
        0x0F, 0xAE, 0x50, 0x20, // ldmxcsr [rax+0x20]
        0xF2, 0x0F, 0x10, 0x08, // movsd xmm1,[rax]
        0x62, 0xF5, 0xFF, 0x08, 0x6D, 0xC1, // vcvttsd2sis xmm1,rax
        0x48, 0x89, 0x03, // mov [rbx],rax
        0x0F, 0xAE, 0x5B, 0x08, // stmxcsr [rbx+8]
        // case2: NaN → 0, invalid
        0x48, 0xB8, 0x08, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2008
        0x0F, 0xAE, 0x50, 0x18, // ldmxcsr [rax+0x18] (=0x2020)
        0xF2, 0x0F, 0x10, 0x08, // movsd xmm1,[rax]
        0x62, 0xF5, 0xFF, 0x08, 0x6D, 0xC1, // vcvttsd2sis xmm1,rax
        0x48, 0x89, 0x43, 0x10, // mov [rbx+0x10],rax
        0x0F, 0xAE, 0x5B, 0x18, // stmxcsr [rbx+0x18]
        // case3: 5.0 exact → flag なし
        0x48, 0xB8, 0x10, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2010
        0x0F, 0xAE, 0x50, 0x10, // ldmxcsr [rax+0x10] (=0x2020)
        0xF2, 0x0F, 0x10, 0x08, // movsd xmm1,[rax]
        0x62, 0xF5, 0xFF, 0x08, 0x6D, 0xC1, // vcvttsd2sis xmm1,rax
        0x48, 0x89, 0x43, 0x20, // mov [rbx+0x20],rax
        0x0F, 0xAE, 0x5B, 0x28, // stmxcsr [rbx+0x28]
        // case4: 1e300 → 飽和, invalid
        0x48, 0xB8, 0x18, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2018
        0x0F, 0xAE, 0x50, 0x08, // ldmxcsr [rax+0x8] (=0x2020)
        0xF2, 0x0F, 0x10, 0x08, // movsd xmm1,[rax]
        0x62, 0xF5, 0xFF, 0x08, 0x6D, 0xC1, // vcvttsd2sis xmm1,rax
        0x48, 0x89, 0x43, 0x30, // mov [rbx+0x30],rax
        0x0F, 0xAE, 0x5B, 0x38, // stmxcsr [rbx+0x38]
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
    let mut buf = [0u8; 0x40];
    env.backend
        .mem
        .read(VirtAddr(0x2100), &mut buf, polyisa_mem::Access::DATA_LE)
        .unwrap();
    let rd64 = |o: usize| u64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
    let rd32 = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
    assert_eq!(rd64(0), 3, "3.7 は 3 へ truncate");
    assert_eq!(rd32(8) & 0x20, 0x20, "fractional で precision");
    assert_eq!(rd32(8) & 1, 0, "in-range では invalid なし");
    assert_eq!(rd64(0x10), 0, "NaN は 0");
    assert_eq!(rd32(0x18) & 1, 1, "NaN で invalid");
    assert_eq!(rd64(0x20), 5, "5.0 は 5");
    assert_eq!(rd32(0x28) & 0x21, 0, "exact では flag なし");
    assert_eq!(rd64(0x30), i64::MAX as u64, "1e300 は飽和");
    assert_eq!(rd32(0x38) & 1, 1, "範囲外で invalid");
}

#[test]
fn run64_avx10_saturating_conversion_unmasked_xm() {
    use polyisa_sem::ExceptionKind;
    // vcvttps2ibs で 1.5 を trunc すると inexact。MXCSR の precision
    // mask(bit12)を落とすと unmasked になり #XM で fault する。
    // destination は commit されない。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AVX10_2
        | polyisa_guest_x86::FEAT_AVX10
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_AVX512BW
        | polyisa_guest_x86::FEAT_AVX512CD
        | polyisa_guest_x86::FEAT_AVX512DQ
        | polyisa_guest_x86::FEAT_AVX512VL;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(2, 0),
        u128::from(0x3fc0_0000u32), // fp32 1.5
    );
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(0, 0),
        u128::from(0xdead_beefu32),
    );
    // precision mask(bit12)だけ落とす。
    env.backend
        .set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1f80 & !(1 << 12));
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x62, 0xF5, 0x7D, 0x28, 0x68, 0xC2], // vcvttps2ibs xmm0,ymm2
        )
        .unwrap();
    let mut sys = ExcProbe {
        kind: None,
        addr: None,
    };
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        1,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    let _ = out;
    assert_eq!(sys.kind, Some(ExceptionKind::Fp), "unmasked PE は #XM");
    // fault なので destination は書き戻されない。
    let v: u128 = env.backend.get(polyisa_guest_x86::sem::zreg_ref(0, 0));
    assert_eq!(v as u32, 0xdead_beef, "fault では非 commit");
    // MXCSR の PE flag は立つ（handler が原因を読むため）。
    let mx: u32 = env.backend.get(polyisa_guest_x86::sem::mxcsr_ref());
    assert_ne!(mx & (1 << 5), 0, "PE flag は commit される");
}
