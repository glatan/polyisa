// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! EVEX 符号化の AVX-512 命令およびマスク書き込みの実行テストである（VMOVDQU8・VPBROADCAST・VPTESTMB）。

use super::harness::{ExitOne, X64Exit, bare_x86_env};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;
#[test]
fn run64_evex_movdqu() {
    // B2a-1 の EVEX 基盤検査：VMOVDQU32/64 の {k} マージ、{z}
    // ゼロイング、L'L のベクタ長、zmm16-31、disp8*N スケーリング、
    // マスク付きストアのフォールト抑制を確かめる。
    let feats = polyisa_guest_x86::model_feats("x86_64_v4");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    let u32v = |a: &[u32]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let u64v = |a: &[u64]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    // データ: [0x2000..0x2040] = dwords 0x100..0x10F。
    let d: Vec<u32> = (0..16).map(|i| 0x100 + i).collect();
    env.backend.mem.write(VirtAddr(0x2000), &u32v(&d)).unwrap();
    // マスクストア先の番兵（0x20C0..0x2100）と zmm6 プリセット
    // （0x2100..0x2140 = dwords 0x600+i）。
    env.backend
        .mem
        .write(VirtAddr(0x20C0), &[0xAAu8; 0x40])
        .unwrap();
    let p: Vec<u32> = (0..16).map(|i| 0x600 + i).collect();
    env.backend.mem.write(VirtAddr(0x2100), &u32v(&p)).unwrap();
    // k1=0x00FF（dword 0-7）、k2=0x3333、k3=0xAA（qword 奇数）、
    // k5=0x0F0F。
    env.backend.set(polyisa_guest_x86::sem::kref(1), 0x00FF);
    env.backend.set(polyisa_guest_x86::sem::kref(2), 0x3333);
    env.backend.set(polyisa_guest_x86::sem::kref(3), 0x00AA);
    env.backend.set(polyisa_guest_x86::sem::kref(5), 0x0F0F);
    let prog: &[u8] = &[
        0x48, 0xb8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x62, 0xf1, 0x7e, 0x48, 0x6f, 0x00, // vmovdqu32 zmm0,[rax]
        0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x40, 0x01, // vmovdqu32 [rax+0x40],zmm0
        0x62, 0xf1, 0x7e, 0xc9, 0x6f, 0x08, // vmovdqu32 zmm1{k1}{z},[rax]
        0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48, 0x02, // vmovdqu32 [rax+0x80],zmm1
        0x62, 0xf1, 0x7e, 0x4a, 0x7f, 0x40, 0x03, // vmovdqu32 [rax+0xC0]{k2},zmm0
        0x62, 0xe1, 0x7e, 0x48, 0x6f, 0x00, // vmovdqu32 zmm16,[rax]
        0x62, 0xa1, 0x7e, 0xc9, 0x6f, 0xc8, // vmovdqu32 zmm17{{k1}}{{z}},zmm16
        0x62, 0xe1, 0x7e, 0x48, 0x7f, 0x48, 0x05, // vmovdqu32 [rax+0x140],zmm17
        0x62, 0xf1, 0xfe, 0xcb, 0x6f, 0x28, // vmovdqu64 zmm5{{k3}}{{z}},[rax]
        0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x68, 0x07, // vmovdqu32 [rax+0x1C0],zmm5
        0x62, 0xf1, 0x7e, 0x48, 0x6f, 0x70, 0x04, // vmovdqu32 zmm6,[rax+0x100]
        0x62, 0xf1, 0x7e, 0x2d, 0x6f, 0x30, // vmovdqu32 ymm6{k5},[rax]
        0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x70, 0x0a, // vmovdqu32 [rax+0x280],zmm6
        0x62, 0xf1, 0x7e, 0x8a, 0x6f, 0x38, // vmovdqu32 xmm7{{k2}}{{z}},[rax]
        0x62, 0xf1, 0x7e, 0x08, 0x7f, 0x78, 0x2c, // vmovdqu32 [rax+0x2C0],xmm7
        0x48, 0x31, 0xdb, // xor ebx,ebx
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xcd, 0x80, // int 0x80
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        200,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v4"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0x40];
    // 素通しストア: 16 dword 全転送。
    env.backend.mem.read(VirtAddr(0x2040), &mut v, acc).unwrap();
    assert_eq!(&v[..], &u32v(&d)[..], "zmm0 store");
    // マスク+ゼロイングロード: dword 0-7 が転送、8-15 は 0。
    env.backend.mem.read(VirtAddr(0x2080), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16).map(|i| if i < 8 { 0x100 + i } else { 0 }).collect();
        assert_eq!(&v[..], &u32v(&e)[..], "zmm1{{k1}}{{z}} load");
    }
    // マスクストア k2=0x3333: dword 0,1,4,5,8,9,12,13 が転送、
    // 他は番兵 0xAAAAAAAA が残る。
    env.backend.mem.read(VirtAddr(0x20C0), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16)
            .map(|i| {
                if (0x3333u32 >> i) & 1 != 0 {
                    0x100 + i
                } else {
                    0xAAAA_AAAA
                }
            })
            .collect();
        assert_eq!(&v[..], &u32v(&e)[..], "masked store {{k2}}");
    }
    // zmm16-31: zmm17{{k1}}{{z}} = zmm16（低 8 dword のみ）。
    env.backend.mem.read(VirtAddr(0x2140), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16).map(|i| if i < 8 { 0x100 + i } else { 0 }).collect();
        assert_eq!(&v[..], &u32v(&e)[..], "zmm17{{k1}}{{z}}");
    }
    // VMOVDQU64 {k3}{z}: 奇数 qword のみ転送（要素幅 64）。
    env.backend.mem.read(VirtAddr(0x21C0), &mut v, acc).unwrap();
    {
        let q: Vec<u64> = (0..16)
            .map(|i| u64::from(0x100u32 + i as u32))
            .collect::<Vec<u64>>()
            .chunks(2)
            .map(|c| c[0] | (c[1] << 32))
            .collect();
        let e: Vec<u64> = (0..8).map(|i| if i % 2 == 1 { q[i] } else { 0 }).collect();
        assert_eq!(&v[..], &u64v(&e)[..], "vmovdqu64 zmm5{{k3}}{{z}}");
    }
    // ymm 形のマージ（z=0、VL=256 で要素 0-7 のみ）: dword 0-3 が
    // [rax]、4-7 は zmm6 の旧値（0x600+i）、上位 256 は 0。
    env.backend.mem.read(VirtAddr(0x2280), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16)
            .map(|i| match i {
                0..=3 => 0x100 + i,
                4..=7 => 0x600 + i,
                _ => 0,
            })
            .collect();
        assert_eq!(&v[..], &u32v(&e)[..], "ymm6{{k5}} merge");
    }
    // xmm 形マスク+ゼロイング: dword 0,1 が転送、他は 0。
    let k2: u64 = env.backend.get(polyisa_guest_x86::sem::kref(2));
    assert_eq!(k2, 0x3333, "kmask[2] after run");
    env.backend.mem.read(VirtAddr(0x22C0), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..4).map(|i| if i < 2 { 0x100 + i } else { 0 }).collect();
        assert_eq!(&v[..16], &u32v(&e)[..], "xmm7{{k2}}{{z}}");
    }
}

#[test]
fn run64_evex_alu() {
    // B2a-2 の EVEX 演算基盤検査：VADDPS/VADDPD・VPADDD/VPADDQ の
    // 512 ビット実行、W 選択、{k} マージ/{z} ゼロイング、埋め込み
    // broadcast（要素スケールの disp8）、{er} 丸め指定を確かめる。
    let feats = polyisa_guest_x86::model_feats("x86_64_v4");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    let u32v = |a: &[u32]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let u64v = |a: &[u64]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let f32v = |f: f32| -> Vec<u8> { u32v(&[f.to_bits(); 16]) };
    let f64v = |f: f64| -> Vec<u8> { u64v(&[f.to_bits(); 8]) };
    // +0x000: f32 1.0x16、+0x040: f32 0.5x16、+0x0C0: -2^-25 x16
    // +0x100: f64 1.0x8、+0x140: f64 0.25x8
    // +0x180: dword (i+1)*4、+0x1C0: dword i
    // +0x200: qword i*0x1000、+0x240: qword i、+0x280: f32 2.0x16
    env.backend.mem.write(VirtAddr(0x2000), &f32v(1.0)).unwrap();
    env.backend.mem.write(VirtAddr(0x2040), &f32v(0.5)).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x20C0), &u32v(&[0xB3000000; 16]))
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2100), &f64v(1.0)).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2140), &f64v(0.25))
        .unwrap();
    let d7: Vec<u32> = (0..16).map(|i| (i + 1) * 4).collect();
    env.backend.mem.write(VirtAddr(0x2180), &u32v(&d7)).unwrap();
    let d8: Vec<u32> = (0..16).collect();
    env.backend.mem.write(VirtAddr(0x21C0), &u32v(&d8)).unwrap();
    let q9: Vec<u64> = (0..8).map(|i| i * 0x1000).collect();
    env.backend.mem.write(VirtAddr(0x2200), &u64v(&q9)).unwrap();
    let q10: Vec<u64> = (0..8).collect();
    env.backend
        .mem
        .write(VirtAddr(0x2240), &u64v(&q10))
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2280), &f32v(2.0)).unwrap();
    // k3=0xAAAA（dword 奇数）、k5=0x0F0F。
    env.backend.set(polyisa_guest_x86::sem::kref(3), 0xAAAA);
    env.backend.set(polyisa_guest_x86::sem::kref(5), 0x0F0F);
    let prog: &[u8] = &[
        0x48, 0xb8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x62, 0xf1, 0x7e, 0x48, 0x6f, 0x10, // vmovdqu32 zmm2,[rax]
        0x62, 0xf1, 0x7e, 0x48, 0x6f, 0x58, 0x01, // vmovdqu32 zmm3,[rax+0x40]
        0x62, 0xf1, 0x7e, 0x48, 0x6f, 0x60, 0x03, // vmovdqu32 zmm4,[rax+0xC0]
        0x62, 0xf1, 0xfe, 0x48, 0x6f, 0x68, 0x04, // vmovdqu64 zmm5,[rax+0x100]
        0x62, 0xf1, 0xfe, 0x48, 0x6f, 0x70, 0x05, // vmovdqu64 zmm6,[rax+0x140]
        0x62, 0xf1, 0x7e, 0x48, 0x6f, 0x78, 0x06, // vmovdqu32 zmm7,[rax+0x180]
        0x62, 0x71, 0x7e, 0x48, 0x6f, 0x40, 0x07, // vmovdqu32 zmm8,[rax+0x1C0]
        0x62, 0x71, 0xfe, 0x48, 0x6f, 0x48, 0x08, // vmovdqu64 zmm9,[rax+0x200]
        0x62, 0x71, 0xfe, 0x48, 0x6f, 0x50, 0x09, // vmovdqu64 zmm10,[rax+0x240]
        // 1) vaddps zmm1,zmm2,zmm3 -> 1.5
        0x62, 0xf1, 0x6c, 0x48, 0x58, 0xcb, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x0b, // [rax+0x2C0]
        // 2) vaddpd zmm1,zmm5,zmm6 -> 1.25
        0x62, 0xf1, 0xd5, 0x48, 0x58, 0xce, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x0c, // [rax+0x300]
        // 3) vaddps zmm1,zmm2,[rax+0x280] -> 3.0（非 broadcast、
        //    disp8=0x0A はベクタ幅スケールで 0x280）
        0x62, 0xf1, 0x6c, 0x48, 0x58, 0x48, 0x0a, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x0d, // [rax+0x340]
        // 4) vaddps zmm1,zmm2,[rax+0x44]{1to16} -> 1.5
        //    （broadcast、disp8=0x11 は要素スケールで 0x44）
        0x62, 0xf1, 0x6c, 0x58, 0x58, 0x48, 0x11, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x0e, // [rax+0x380]
        // 5) vaddps zmm1,zmm2,zmm4,{rd-sae} -> 1.0-2^-24
        0x62, 0xf1, 0x6c, 0x38, 0x58, 0xcc, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x0f, // [rax+0x3C0]
        // 6) vaddps zmm1,zmm2,zmm4,{rn-sae} -> 1.0
        0x62, 0xf1, 0x6c, 0x18, 0x58, 0xcc, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x10, // [rax+0x400]
        // 7) vaddps zmm1{k3},zmm2,zmm2 -> 奇数 dword=2.0、他は 1.0 温存
        0x62, 0xf1, 0x6c, 0x4b, 0x58, 0xca, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x11, // [rax+0x440]
        // 8) vaddps zmm1{k3}{z},zmm2,zmm3 -> 奇数 dword=1.5、他は 0
        0x62, 0xf1, 0x6c, 0xcb, 0x58, 0xcb, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x12, // [rax+0x480]
        // 9) vpaddd zmm1{k5},zmm7,zmm8 -> dword 0-3,8-11 = (i+1)*4+i、
        //    他は #8 の値を温存
        0x62, 0xd1, 0x45, 0x4d, 0xfe, 0xc8, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x13, // [rax+0x4C0]
        // 10) vpaddq zmm1,zmm9,zmm10 -> i*0x1000+i
        0x62, 0xd1, 0xb5, 0x48, 0xd4, 0xca, 0x62, 0xf1, 0xfe, 0x48, 0x7f, 0x48,
        0x14, // [rax+0x500]
        // 11) vpaddd zmm1,zmm7,[rax+0x48]{1to16}
        //     -> (i+1)*4 + 0x3F000000（disp8=0x12 要素スケール）
        0x62, 0xf1, 0x45, 0x58, 0xfe, 0x48, 0x12, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x15, // [rax+0x540]
        // 12) vpaddq zmm1,zmm9,[rax+0x108]{1to8}
        //     -> i*0x1000 + 0x3FF0000000000000（disp8=0x21 要素スケール）
        0x62, 0xf1, 0xb5, 0x58, 0xd4, 0x48, 0x21, 0x62, 0xf1, 0xfe, 0x48, 0x7f, 0x48,
        0x16, // [rax+0x580]
        // 13) vpaddd zmm1,zmm7,[rax+0x1C0] -> (i+1)*4+i
        //     （非 broadcast、disp8=7 ベクタ幅スケール）
        0x62, 0xf1, 0x45, 0x48, 0xfe, 0x48, 0x07, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x17, // [rax+0x5C0]
        // 14) vaddps zmm1{k3}{z},zmm2,[rax]{1to16}
        //     -> 奇数 dword=2.0、他は 0（broadcast + マスク + ゼロ）
        0x62, 0xf1, 0x6c, 0xdb, 0x58, 0x08, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48, 0x18,
        // [rax+0x600]
        // 15) vaddps zmm1{k3},zmm2,zmm4,{rd-sae}
        //     -> 奇数 dword=0x3F7FFFFF、他は #14 の値を温存
        //     （{er} + opmask マージ）
        0x62, 0xf1, 0x6c, 0x3b, 0x58, 0xcc, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48, 0x19,
        // [rax+0x640]
        0x48, 0x31, 0xdb, // xor ebx,ebx
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xcd, 0x80, // int 0x80
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        300,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v4"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0x40];
    let f32n: Vec<u32> = (0..16).map(|i| (i + 1) * 4 + i).collect();
    // 1) vaddps: 16 x 1.5。
    env.backend.mem.read(VirtAddr(0x22C0), &mut v, acc).unwrap();
    assert_eq!(&v[..], &u32v(&[0x3FC00000; 16])[..], "vaddps zmm");
    // 2) vaddpd: 8 x 1.25。
    env.backend.mem.read(VirtAddr(0x2300), &mut v, acc).unwrap();
    assert_eq!(&v[..], &u64v(&[1.25f64.to_bits(); 8])[..], "vaddpd zmm");
    // 3) 非 broadcast メモリ形: 16 x 3.0。
    env.backend.mem.read(VirtAddr(0x2340), &mut v, acc).unwrap();
    assert_eq!(&v[..], &u32v(&[0x40400000; 16])[..], "vaddps mem");
    // 4) broadcast + 要素スケール disp8: 16 x 1.5。
    env.backend.mem.read(VirtAddr(0x2380), &mut v, acc).unwrap();
    assert_eq!(&v[..], &u32v(&[0x3FC00000; 16])[..], "vaddps bcst");
    // 5) {rd-sae}: 1.0 - 2^-24 = 0x3F7FFFFF。
    env.backend.mem.read(VirtAddr(0x23C0), &mut v, acc).unwrap();
    assert_eq!(&v[..], &u32v(&[0x3F7FFFFF; 16])[..], "vaddps rd-sae");
    // 6) {rn-sae}: 1.0。
    env.backend.mem.read(VirtAddr(0x2400), &mut v, acc).unwrap();
    assert_eq!(&v[..], &u32v(&[0x3F800000; 16])[..], "vaddps rn-sae");
    // 7) {k3} マージ: 奇数 dword=2.0、他は 1.0。
    env.backend.mem.read(VirtAddr(0x2440), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16)
            .map(|i| if i % 2 == 1 { 0x40000000 } else { 0x3F800000 })
            .collect();
        assert_eq!(&v[..], &u32v(&e)[..], "vaddps {{k3}} merge");
    }
    // 8) {k3}{z}: 奇数 dword=1.5、他は 0。
    env.backend.mem.read(VirtAddr(0x2480), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16)
            .map(|i| if i % 2 == 1 { 0x3FC00000 } else { 0 })
            .collect();
        assert_eq!(&v[..], &u32v(&e)[..], "vaddps {{k3}}{{z}}");
    }
    // 9) vpaddd {k5}: dword 0-3,8-11 が和、他は #8 を温存。
    env.backend.mem.read(VirtAddr(0x24C0), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16)
            .map(|i| match i {
                0..=3 | 8..=11 => (i + 1) * 4 + i,
                5 | 7 | 13 | 15 => 0x3FC00000,
                _ => 0,
            })
            .collect();
        assert_eq!(&v[..], &u32v(&e)[..], "vpaddd {{k5}} merge");
    }
    // 10) vpaddq: i*0x1000+i。
    env.backend.mem.read(VirtAddr(0x2500), &mut v, acc).unwrap();
    {
        let e: Vec<u64> = (0..8).map(|i| i * 0x1000 + i).collect();
        assert_eq!(&v[..], &u64v(&e)[..], "vpaddq zmm");
    }
    // 11) vpaddd broadcast: (i+1)*4 + 0x3F000000。
    env.backend.mem.read(VirtAddr(0x2540), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16).map(|i| (i + 1) * 4 + 0x3F000000).collect();
        assert_eq!(&v[..], &u32v(&e)[..], "vpaddd bcst");
    }
    // 12) vpaddq broadcast: i*0x1000 + 0x3FF0000000000000。
    env.backend.mem.read(VirtAddr(0x2580), &mut v, acc).unwrap();
    {
        let e: Vec<u64> = (0..8).map(|i| i * 0x1000 + 0x3FF0000000000000).collect();
        assert_eq!(&v[..], &u64v(&e)[..], "vpaddq bcst");
    }
    // 13) vpaddd 非 broadcast メモリ: (i+1)*4+i。
    env.backend.mem.read(VirtAddr(0x25C0), &mut v, acc).unwrap();
    assert_eq!(&v[..], &u32v(&f32n)[..], "vpaddd mem");
    // 14) broadcast + {k3}{z}: 奇数 dword=2.0、他は 0。
    env.backend.mem.read(VirtAddr(0x2600), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16)
            .map(|i| if i % 2 == 1 { 0x40000000 } else { 0 })
            .collect();
        assert_eq!(&v[..], &u32v(&e)[..], "vaddps bcst {{k3}}{{z}}");
    }
    // 15) {er} + {k3} マージ: 奇数 dword=0x3F7FFFFF、他は #14 を
    // 温存（偶数=0、奇数=2.0 のうち奇数だけが上書きされるので
    // 結果は奇数=0x3F7FFFFF、偶数=0）。
    env.backend.mem.read(VirtAddr(0x2640), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16)
            .map(|i| if i % 2 == 1 { 0x3F7FFFFF } else { 0 })
            .collect();
        assert_eq!(&v[..], &u32v(&e)[..], "vaddps rd-sae {{k3}}");
    }
}

#[test]
fn run64_evex_alu2() {
    // B2b の FVM 演算群検査：evfloat/eint/elogic/eabs の一般化
    // 意味論が 512 ビット演算・W 選択・{k}{z}・broadcast・DQ ゲート
    // で正しく動くことを確かめる。
    let feats = polyisa_guest_x86::model_feats("x86_64_v4");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    let u32v = |a: &[u32]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let u64v = |a: &[u64]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    // +0x000: f32 4.0x16、+0x040: f32 2.0x16
    // +0x080: f64 4.0x8、+0x0C0: f64 16.0x8
    // +0x100: dword (i+1)*8、+0x140: dword i*4
    // +0x180: qword (i+1)*0x100、+0x1C0: qword i
    // +0x200: dword (i-8)、+0x240: qword (i-4)
    env.backend
        .mem
        .write(VirtAddr(0x2000), &u32v(&[4.0f32.to_bits(); 16]))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2040), &u32v(&[2.0f32.to_bits(); 16]))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2080), &u64v(&[4.0f64.to_bits(); 8]))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x20C0), &u64v(&[16.0f64.to_bits(); 8]))
        .unwrap();
    let d7: Vec<u32> = (0..16).map(|i| (i + 1) * 8).collect();
    env.backend.mem.write(VirtAddr(0x2100), &u32v(&d7)).unwrap();
    let d8: Vec<u32> = (0..16).map(|i| i * 4).collect();
    env.backend.mem.write(VirtAddr(0x2140), &u32v(&d8)).unwrap();
    let q9: Vec<u64> = (0..8).map(|i| (i + 1) * 0x100).collect();
    env.backend.mem.write(VirtAddr(0x2180), &u64v(&q9)).unwrap();
    let q10: Vec<u64> = (0..8).collect();
    env.backend
        .mem
        .write(VirtAddr(0x21C0), &u64v(&q10))
        .unwrap();
    let d11: Vec<u32> = (0..16).map(|i| (i as i64 - 8) as u64 as u32).collect();
    env.backend
        .mem
        .write(VirtAddr(0x2200), &u32v(&d11))
        .unwrap();
    let q12: Vec<u64> = (0..8).map(|i| (i as i64 - 4) as u64).collect();
    env.backend
        .mem
        .write(VirtAddr(0x2240), &u64v(&q12))
        .unwrap();
    // k3=0xAAAA: qword/dword とも奇数レーン。
    env.backend.set(polyisa_guest_x86::sem::kref(3), 0xAAAA);
    let prog: &[u8] = &[
        0x48, 0xb8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x62, 0xf1, 0x7e, 0x48, 0x6f, 0x10, // vmovdqu32 zmm2,[rax]
        0x62, 0xf1, 0x7e, 0x48, 0x6f, 0x58, 0x01, // vmovdqu32 zmm3,[rax+0x40]
        0x62, 0xf1, 0xfe, 0x48, 0x6f, 0x68, 0x02, // vmovdqu64 zmm5,[rax+0x80]
        0x62, 0xf1, 0xfe, 0x48, 0x6f, 0x70, 0x03, // vmovdqu64 zmm6,[rax+0xC0]
        0x62, 0xf1, 0x7e, 0x48, 0x6f, 0x78, 0x04, // vmovdqu32 zmm7,[rax+0x100]
        0x62, 0x71, 0x7e, 0x48, 0x6f, 0x40, 0x05, // vmovdqu32 zmm8,[rax+0x140]
        0x62, 0x71, 0xfe, 0x48, 0x6f, 0x48, 0x06, // vmovdqu64 zmm9,[rax+0x180]
        0x62, 0x71, 0xfe, 0x48, 0x6f, 0x50, 0x07, // vmovdqu64 zmm10,[rax+0x1C0]
        0x62, 0x71, 0x7e, 0x48, 0x6f, 0x58, 0x08, // vmovdqu32 zmm11,[rax+0x200]
        0x62, 0x71, 0xfe, 0x48, 0x6f, 0x60, 0x09, // vmovdqu64 zmm12,[rax+0x240]
        // 1) vsubps zmm1,zmm2,zmm3 -> 2.0
        0x62, 0xf1, 0x6c, 0x48, 0x5c, 0xcb, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x0b, // [rax+0x2C0]
        // 2) vmulps zmm1,zmm2,[rax+0x44]{1to16} -> 8.0
        0x62, 0xf1, 0x6c, 0x58, 0x59, 0x48, 0x11, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x0c, // [rax+0x300]
        // 3) vminpd zmm1{k3}{z},zmm5,zmm6
        //    -> qword 1,3,5,7=4.0、他は 0
        0x62, 0xf1, 0xd5, 0xcb, 0x5d, 0xce, 0x62, 0xf1, 0xfe, 0x48, 0x7f, 0x48,
        0x0d, // [rax+0x340]
        // 4) vsqrtpd zmm1,zmm6 -> 4.0
        0x62, 0xf1, 0xfd, 0x48, 0x51, 0xce, 0x62, 0xf1, 0xfe, 0x48, 0x7f, 0x48,
        0x0e, // [rax+0x380]
        // 5) vpsubd zmm1,zmm7,zmm8 -> (i+1)*8 - i*4 = 8+4i
        0x62, 0xd1, 0x45, 0x48, 0xfa, 0xc8, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x0f, // [rax+0x3C0]
        // 6) vpmulld zmm1,zmm7,zmm8 -> (i+1)*8 * i*4
        0x62, 0xd2, 0x45, 0x48, 0x40, 0xc8, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x10, // [rax+0x400]
        // 7) vpminsq zmm1,zmm9,zmm10 -> min((i+1)*0x100,i) = i
        0x62, 0xd2, 0xb5, 0x48, 0x39, 0xca, 0x62, 0xf1, 0xfe, 0x48, 0x7f, 0x48,
        0x11, // [rax+0x440]
        // 8) vpmullq zmm1,zmm9,zmm10 -> (i+1)*0x100 * i
        0x62, 0xd2, 0xb5, 0x48, 0x40, 0xca, 0x62, 0xf1, 0xfe, 0x48, 0x7f, 0x48,
        0x12, // [rax+0x480]
        // 9) vpandd zmm1,zmm7,zmm8 -> (i+1)*8 & i*4
        0x62, 0xd1, 0x45, 0x48, 0xdb, 0xc8, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x13, // [rax+0x4C0]
        // 10) vpandnq zmm1,zmm9,zmm10 -> ~(i+1)*0x100 & i
        0x62, 0xd1, 0xb5, 0x48, 0xdf, 0xca, 0x62, 0xf1, 0xfe, 0x48, 0x7f, 0x48,
        0x14, // [rax+0x500]
        // 11) vporq zmm1,zmm9,zmm10 -> (i+1)*0x100 | i
        0x62, 0xd1, 0xb5, 0x48, 0xeb, 0xca, 0x62, 0xf1, 0xfe, 0x48, 0x7f, 0x48,
        0x15, // [rax+0x540]
        // 12) vpxord zmm1,zmm7,zmm8 -> (i+1)*8 ^ i*4
        0x62, 0xd1, 0x45, 0x48, 0xef, 0xc8, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x16, // [rax+0x580]
        // 13) vpabsd zmm1,zmm11 -> |i-8|
        0x62, 0xd2, 0x7d, 0x48, 0x1e, 0xcb, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x17, // [rax+0x5C0]
        // 14) vpabsq zmm1,zmm12 -> |i-4|
        0x62, 0xd2, 0xfd, 0x48, 0x1f, 0xcc, 0x62, 0xf1, 0xfe, 0x48, 0x7f, 0x48,
        0x18, // [rax+0x600]
        // 15) vpminsd zmm1,zmm7,zmm8 -> min((i+1)*8,i*4) = i*4
        0x62, 0xd2, 0x45, 0x48, 0x39, 0xc8, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x19, // [rax+0x640]
        // 16) vpmaxud zmm1,zmm7,zmm8 -> (i+1)*8
        0x62, 0xd2, 0x45, 0x48, 0x3f, 0xc8, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x1a, // [rax+0x680]
        // 17) vpabsd zmm1{k3}{z},zmm11
        //     -> dword 奇数レーン=|i-8|、他は 0
        0x62, 0xd2, 0x7d, 0xcb, 0x1e, 0xcb, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x1b, // [rax+0x6C0]
        // 18) vpandd zmm1{k3},zmm7,zmm8
        //     -> dword 奇数レーン=and、他は #17 を温存
        0x62, 0xd1, 0x45, 0x4b, 0xdb, 0xc8, 0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x48,
        0x1c, // [rax+0x700]
        0x48, 0x31, 0xdb, // xor ebx,ebx
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xcd, 0x80, // int 0x80
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        300,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v4"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0x40];
    // 1) vsubps: 16 x 2.0。
    env.backend.mem.read(VirtAddr(0x22C0), &mut v, acc).unwrap();
    assert_eq!(&v[..], &u32v(&[0x40000000; 16])[..], "vsubps");
    // 2) vmulps broadcast: 16 x 8.0。
    env.backend.mem.read(VirtAddr(0x2300), &mut v, acc).unwrap();
    assert_eq!(&v[..], &u32v(&[0x41000000; 16])[..], "vmulps bcst");
    // 3) vminpd {k3}{z}: qword 1,3,5,7=4.0、他は 0。
    env.backend.mem.read(VirtAddr(0x2340), &mut v, acc).unwrap();
    {
        let e: Vec<u64> = (0..8)
            .map(|i| if i % 2 == 1 { 4.0f64.to_bits() } else { 0 })
            .collect();
        assert_eq!(&v[..], &u64v(&e)[..], "vminpd {{k3}}{{z}}");
    }
    // 4) vsqrtpd: 8 x 4.0。
    env.backend.mem.read(VirtAddr(0x2380), &mut v, acc).unwrap();
    assert_eq!(&v[..], &u64v(&[4.0f64.to_bits(); 8])[..], "vsqrtpd");
    // 5) vpsubd: 8+4i。
    env.backend.mem.read(VirtAddr(0x23C0), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16).map(|i| 8 + 4 * i).collect();
        assert_eq!(&v[..], &u32v(&e)[..], "vpsubd");
    }
    // 6) vpmulld: (i+1)*8 * i*4。
    env.backend.mem.read(VirtAddr(0x2400), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16).map(|i| (i + 1) * 8 * (i * 4)).collect();
        assert_eq!(&v[..], &u32v(&e)[..], "vpmulld");
    }
    // 7) vpminsq: i。
    env.backend.mem.read(VirtAddr(0x2440), &mut v, acc).unwrap();
    {
        let e: Vec<u64> = (0..8).collect();
        assert_eq!(&v[..], &u64v(&e)[..], "vpminsq");
    }
    // 8) vpmullq: (i+1)*0x100 * i。
    env.backend.mem.read(VirtAddr(0x2480), &mut v, acc).unwrap();
    {
        let e: Vec<u64> = (0..8).map(|i| (i + 1) * 0x100 * i).collect();
        assert_eq!(&v[..], &u64v(&e)[..], "vpmullq");
    }
    // 9) vpandd: (i+1)*8 & i*4。
    env.backend.mem.read(VirtAddr(0x24C0), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16).map(|i| ((i + 1) * 8) & (i * 4)).collect();
        assert_eq!(&v[..], &u32v(&e)[..], "vpandd");
    }
    // 10) vpandnq: ~(i+1)*0x100 & i。
    env.backend.mem.read(VirtAddr(0x2500), &mut v, acc).unwrap();
    {
        let e: Vec<u64> = (0..8).map(|i| !((i + 1) * 0x100) & i).collect();
        assert_eq!(&v[..], &u64v(&e)[..], "vpandnq");
    }
    // 11) vporq: (i+1)*0x100 | i。
    env.backend.mem.read(VirtAddr(0x2540), &mut v, acc).unwrap();
    {
        let e: Vec<u64> = (0..8).map(|i| ((i + 1) * 0x100) | i).collect();
        assert_eq!(&v[..], &u64v(&e)[..], "vporq");
    }
    // 12) vpxord: (i+1)*8 ^ i*4。
    env.backend.mem.read(VirtAddr(0x2580), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16).map(|i| ((i + 1) * 8) ^ (i * 4)).collect();
        assert_eq!(&v[..], &u32v(&e)[..], "vpxord");
    }
    // 13) vpabsd: |i-8|。
    env.backend.mem.read(VirtAddr(0x25C0), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16)
            .map(|i| (i as i64 - 8).unsigned_abs() as u32)
            .collect();
        assert_eq!(&v[..], &u32v(&e)[..], "vpabsd");
    }
    // 14) vpabsq: |i-4|。
    env.backend.mem.read(VirtAddr(0x2600), &mut v, acc).unwrap();
    {
        let e: Vec<u64> = (0..8).map(|i| (i as i64 - 4).unsigned_abs()).collect();
        assert_eq!(&v[..], &u64v(&e)[..], "vpabsq");
    }
    // 15) vpminsd: i*4。
    env.backend.mem.read(VirtAddr(0x2640), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16).map(|i| i * 4).collect();
        assert_eq!(&v[..], &u32v(&e)[..], "vpminsd");
    }
    // 16) vpmaxud: (i+1)*8。
    env.backend.mem.read(VirtAddr(0x2680), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16).map(|i| (i + 1) * 8).collect();
        assert_eq!(&v[..], &u32v(&e)[..], "vpmaxud");
    }
    // 17) vpabsd {k3}{z}: dword 奇数レーン=|i-8|、他は 0。
    env.backend.mem.read(VirtAddr(0x26C0), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16)
            .map(|i| {
                if i % 2 == 1 {
                    (i as i64 - 8).unsigned_abs() as u32
                } else {
                    0
                }
            })
            .collect();
        assert_eq!(&v[..], &u32v(&e)[..], "vpabsd {{k3}}{{z}}");
    }
    // 18) vpandd {k3}: dword 奇数=and、他は #17 を温存。
    env.backend.mem.read(VirtAddr(0x2700), &mut v, acc).unwrap();
    {
        let e: Vec<u32> = (0..16)
            .map(|i| {
                if i % 2 == 1 {
                    ((i + 1) * 8) & (i * 4)
                } else {
                    0
                }
            })
            .collect();
        assert_eq!(&v[..], &u32v(&e)[..], "vpandd {{k3}} merge");
    }
}

#[test]
fn run64_vmovdqu8_masked_store_byte_granular() {
    // vmovdqu8 のマスク粒度修正（d37fbd8a）の回帰：バイト単位でマスクが効き、
    // マスクの立たないバイトは merge されて不変でなければならない。
    // 粒度の誤りはヒープ破壊（A2）の根本原因だった。
    let feats = polyisa_guest_x86::model_feats("x86_64_v4");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 2, Perms::RW).unwrap();
    // 書込み先は 0xaa で初期化、ソースは 0x10..0x1f。
    env.backend
        .mem
        .write(VirtAddr(0x2100), &[0xaau8; 16])
        .unwrap();
    let src: [u8; 16] = core::array::from_fn(|i| 0x10 + i as u8);
    env.backend.mem.write(VirtAddr(0x2200), &src).unwrap();
    let prog: &[u8] = &[
        0x48, 0xc7, 0xc3, 0x00, 0x21, 0x00, 0x00, // mov rbx,0x2100
        0x48, 0xc7, 0xc1, 0x00, 0x22, 0x00, 0x00, // mov rcx,0x2200
        0xb8, 0x0f, 0x0f, 0x00, 0x00, // mov eax,0x0F0F
        0xc5, 0xf8, 0x92, 0xc8, // kmovw k1,eax
        0x62, 0xf1, 0x7f, 0x08, 0x6f, 0x01, // vmovdqu8 xmm0,[rcx]
        0x62, 0xf1, 0x7f, 0x09, 0x7f, 0x03, // vmovdqu8 [rbx]{k1},xmm0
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
        &polyisa_guest_x86::model_params("x86_64_v4"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    // マスク 0x0F0F: バイト 0-3 と 8-11 はソース値、他は 0xaa のまま。
    let mut back = [0u8; 16];
    env.backend
        .mem
        .read(VirtAddr(0x2100), &mut back, acc)
        .unwrap();
    for (i, b) in back.iter().enumerate() {
        let masked = i < 4 || (8..12).contains(&i);
        let want = if masked { 0x10 + i as u8 } else { 0xaa };
        assert_eq!(*b, want, "byte{i}");
    }
}

#[test]
fn run64_vpbroadcast_gpr_form_masks_input_to_element() {
    // ev_splat128 の入力正規化修正（23e81051）の回帰：GPR 形の
    // vpbroadcastb/w は上位バイトに不要な値が残っていても要素幅だけを
    // 複製しなければならない。不要な値がレーン 1 以降に混入すると
    // core::str::simd_contains のプローブベクタが壊れて memmem が
    // 偽陰性になっていた（デバッグビルドでは潜伏）。
    let feats = polyisa_guest_x86::model_feats("x86_64_v4");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 2, Perms::RW).unwrap();
    let prog: &[u8] = &[
        0x48, 0xc7, 0xc3, 0x00, 0x21, 0x00, 0x00, // mov rbx,0x2100
        0xb8, 0x41, 0xbe, 0xad, 0xde, // mov eax,0xDEADBE41（al=0x41）
        0x62, 0xf2, 0x7d, 0x08, 0x7a, 0xc0, // vpbroadcastb xmm0,eax
        0xc5, 0xfa, 0x7f, 0x03, // vmovdqu [rbx],xmm0
        0xb8, 0x41, 0x42, 0xad, 0xde, // mov eax,0xDEAD4241（ax=0x4241）
        0x62, 0xf2, 0x7d, 0x08, 0x7b, 0xc8, // vpbroadcastw xmm1,eax
        0xc5, 0xfa, 0x7f, 0x4b, 0x10, // vmovdqu [rbx+0x10],xmm1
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
        &polyisa_guest_x86::model_params("x86_64_v4"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut back = [0u8; 32];
    env.backend
        .mem
        .read(VirtAddr(0x2100), &mut back, acc)
        .unwrap();
    // byte 複製: 16 バイトすべて 0x41。word 複製: 41 42 の繰り返し。
    assert_eq!(&back[..16], &[0x41u8; 16][..], "vpbroadcastb");
    for i in 0..8 {
        assert_eq!(back[16 + i * 2], 0x41, "vpbroadcastw lane{i} lo");
        assert_eq!(back[17 + i * 2], 0x42, "vpbroadcastw lane{i} hi");
    }
}

#[test]
fn run64_vptestmb_accepts_writemask() {
    // vptestm/nm の no_mask 除去（bc374066）の回帰：vptestmb は writemask を
    // 取るのが正しく、{k} 付きでデコード失敗してはならない。結果は
    // writemask AND 済みで、マスク外のビットは 0。glibc memmem の
    // EVEX パスが vptestmb k{k} を使いデコード失敗していた。
    let feats = polyisa_guest_x86::model_feats("x86_64_v4");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 2, Perms::RW).unwrap();
    // xmm0 入力（0x2200）と xmm1 入力（0x2210）。バイト AND が非 0 ならビットが立つ。
    let x0: [u8; 16] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xf0, 0xaa, 0x55, 0xff, 0x01, 0x80, 0x00, 0xff, 0xff, 0xff,
        0xff,
    ];
    let x1: [u8; 16] = [
        0xff, 0xff, 0xff, 0xff, 0x0f, 0x0f, 0x0a, 0xaa, 0xff, 0x02, 0x80, 0xff, 0xff, 0xff, 0xff,
        0xff,
    ];
    env.backend.mem.write(VirtAddr(0x2200), &x0).unwrap();
    env.backend.mem.write(VirtAddr(0x2210), &x1).unwrap();
    let prog: &[u8] = &[
        0x48, 0xc7, 0xc3, 0x00, 0x21, 0x00, 0x00, // mov rbx,0x2100
        0x48, 0xc7, 0xc1, 0x00, 0x22, 0x00, 0x00, // mov rcx,0x2200
        0xb8, 0xf0, 0x0f, 0x00, 0x00, // mov eax,0x0FF0
        0xc5, 0xf8, 0x92, 0xc8, // kmovw k1,eax
        0x62, 0xf1, 0x7f, 0x08, 0x6f, 0x01, // vmovdqu8 xmm0,[rcx]
        0x62, 0xf1, 0x7f, 0x08, 0x6f, 0x49, 0x01, // vmovdqu8 xmm1,[rcx+0x10]
        0x62, 0xf2, 0x7d, 0x09, 0x26, 0xd1, // vptestmb xmm1,xmm0,k2{k1}
        0xc5, 0xf8, 0x93, 0xc2, // kmovw eax,k2
        0x66, 0x89, 0x03, // mov [rbx],ax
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
        &polyisa_guest_x86::model_params("x86_64_v4"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    // writemask 0x0FF0 の内側ではビット 4,6,8,10 が立ち 0x0550。
    // マスク外（0-3, 12-15）は入力が真でも 0 でなければならない。
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x2100), &mut back, acc)
        .unwrap();
    assert_eq!(
        u16::from_le_bytes(back),
        0x0550,
        "k2={:04x}",
        u16::from_le_bytes(back)
    );
}
