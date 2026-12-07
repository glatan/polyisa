// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! AMX タイル演算および ACE 外積・行列命令の実行テストである（TILELOAD・TDP・TCVTROW・BSR）。

use super::harness::{X64Exit, bare_x86_env};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;
#[test]
fn xsave_avx512_amx_components_roundtrip() {
    // XSAVE/XRSTOR の意味論を直接呼び、AVX-512 と AMX 成分の
    // 標準レイアウト往復を確かめる。命令経路の XSAVE は
    // run64_xsave_xcr0 が既に通している。
    use polyisa_guest_x86::decode::Rm;
    use polyisa_guest_x86::{sem, sem_ea};
    let mut env = bare_x86_env();
    env.backend.mem.map(VirtAddr(0x4000), 3, Perms::RW).unwrap();
    env.backend.set(sem::xcr0_ref(), 0x1e00e7);
    env.backend.set(Gpr(0).state(), 0x1e00e7u32);
    env.backend.set(Gpr(2).state(), 0u32);
    let k1 = 0x1122_3344_5566_7788u64;
    let z0h = 0x0123_4567_89AB_CDEF_1020_3040_5060_7080u128;
    let z16l = 0xFEDC_BA98_7654_3210_0807_0605_0403_0201u128;
    let cfg = 0x0100_0000_0040_0001u64;
    let tile = 0xA5A5_5A5A_1234_5678u64;
    let egpr = 0x1122_3344_5566_7788u64;
    env.backend.set(sem::kref(1), k1);
    env.backend.set(sem::zreg_ref(0, 2), z0h);
    env.backend.set(sem::zreg_ref(16, 0), z16l);
    env.backend.set(sem::tilecfg_qref(0), cfg);
    env.backend.set(sem::tmm_qref(0), tile);
    env.backend.set(sem::x_ref(sem::Gpr(20)), egpr);
    let scale = 0x0123_4567_89ab_cdefu64;
    env.backend.set(sem::scaledata_qref(0), scale);
    let ea = Rm::Mem {
        a: 0x4000,
        wseg: None,
    };
    sem_ea::xsave(&mut env.backend, &ea, 64).unwrap();
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let q = |env: &mut BareEnv, off: u64| {
        let mut b = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x4000 + off), &mut b, acc)
            .unwrap();
        u64::from_le_bytes(b)
    };
    assert_eq!(q(&mut env, 512), 0x1e00e7, "xstate_bv");
    assert_eq!(q(&mut env, 0x440 + 8), k1, "opmask k1");
    assert_eq!(q(&mut env, 0x480), z0h as u64, "zmm0 hi256 low qword");
    assert_eq!(q(&mut env, 0x680), z16l as u64, "zmm16 low qword");
    assert_eq!(q(&mut env, 0xac0), cfg, "tilecfg qword0");
    assert_eq!(q(&mut env, 0xb00), tile, "tiledata qword0");
    assert_eq!(q(&mut env, 0x3c0 + 4 * 8), egpr, "apx r20");
    assert_eq!(q(&mut env, 0x2b00), scale, "scaledata qword0");
    env.backend.set(sem::kref(1), 0);
    env.backend.set(sem::zreg_ref(0, 2), 0);
    env.backend.set(sem::zreg_ref(16, 0), 0);
    env.backend.set(sem::tilecfg_qref(0), 0);
    env.backend.set(sem::tmm_qref(0), 0);
    env.backend.set(sem::x_ref(sem::Gpr(20)), 0);
    env.backend.set(sem::scaledata_qref(0), 0);
    sem_ea::xrstor(&mut env.backend, &ea, 64).unwrap();
    assert_eq!(env.backend.get(sem::kref(1)), k1);
    assert_eq!(env.backend.get(sem::zreg_ref(0, 2)), z0h);
    assert_eq!(env.backend.get(sem::zreg_ref(16, 0)), z16l);
    assert_eq!(env.backend.get(sem::tilecfg_qref(0)), cfg);
    assert_eq!(env.backend.get(sem::tmm_qref(0)), tile);
    assert_eq!(env.backend.get(sem::x_ref(sem::Gpr(20))), egpr);
    assert_eq!(env.backend.get(sem::scaledata_qref(0)), scale);
}

#[test]
fn run64_amx() {
    // AMX（B4b）: LDTILECFG→TILELOADD→TDPBSSD→TILESTORED の一通り。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AMX_TILE
        | polyisa_guest_x86::FEAT_AMX_INT8
        | polyisa_guest_x86::FEAT_AMX_BF16
        | polyisa_guest_x86::FEAT_AMX_FP16
        | polyisa_guest_x86::FEAT_AMX_COMPLEX
        | polyisa_guest_x86::FEAT_AMX_MOVRS;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 3, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    // XTILECFG(17)|XTILEDATA(18) の許可 + x87/SSE。
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x6_0003);
    // TILECFG at 0x2000: palette=1, startRow=0、tmm0-2 は
    // rows=2・colsb=8（dst=M=2×N=2 dword、src1=M×(4K=8B)、src2=K=2 行）。
    let mut cfg = [0u8; 64];
    cfg[0] = 1;
    for i in 0..3 {
        cfg[16 + 2 * i..18 + 2 * i].copy_from_slice(&8u16.to_le_bytes());
        cfg[48 + i] = 2;
    }
    env.backend.mem.write(VirtAddr(0x2000), &cfg).unwrap();
    // A(src1): 2 行×8B = [[1..=8],[9..=16]]。ストライド 16 を使い、
    // row1 は連続領域ではなく 0x2110 に置く。
    // B(src2) も row0=0x2120、row1=0x2130 のストライド配置にする。
    let a0: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    let a1: [u8; 8] = [9, 10, 11, 12, 13, 14, 15, 16];
    let b0: [u8; 8] = [1, 0, 0, 0, 0, 1, 0, 0];
    let b1: [u8; 8] = [0, 0, 1, 0, 0, 0, 0, 1];
    env.backend.mem.write(VirtAddr(0x2100), &a0).unwrap();
    env.backend.mem.write(VirtAddr(0x2110), &a1).unwrap();
    env.backend.mem.write(VirtAddr(0x2120), &b0).unwrap();
    env.backend.mem.write(VirtAddr(0x2130), &b1).unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0xC4, 0xE2, 0x78, 0x49, 0x00, // ldtilecfg (%rax)
        0x48, 0xBE, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rsi,0x2100
        0x48, 0xBF, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // movabs rdi,16（stride）
        0xC4, 0xE2, 0x7B, 0x4A, 0x0C, 0x3E, // tileloaddrs (%rsi,%rdi),tmm1
        0x48, 0xBE, 0x20, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rsi,0x2120
        0xC4, 0xE2, 0x79, 0x4A, 0x14, 0x3E, // tileloaddrst1 (%rsi,%rdi),tmm2
        0xC4, 0xE2, 0x6B, 0x5E, 0xC1, // tdpbssd %tmm2,%tmm1,%tmm0
        0x48, 0xBB, 0x00, 0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2200
        0xC4, 0xE2, 0x7A, 0x4B, 0x04, 0x3B, // tilestored %tmm0,(%rbx,%rdi)
        0x48, 0xBA, 0x00, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx,0x2300
        0xC4, 0xE2, 0x79, 0x49, 0x02, // sttilecfg (%rdx)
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
    // TDPBSSD: dst[m][n] = Σ_k Σ_q A[m][4k+q]·B[k][4n+q]。
    // A=[[1..8],[9..16]]、B=単位行列 → dst=[[8,10],[24,26]]（dword）。
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let q = |o: u64| {
        let mut b = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x2200 + o), &mut b, acc)
            .unwrap();
        u64::from_le_bytes(b)
    };
    assert_eq!(q(0), 0x0000_000A_0000_0008, "tdpbssd row0 got {:x}", q(0));
    assert_eq!(q(0x10), 0x0000_001A_0000_0018, "tdpbssd row1");
    // STTILECFG は設定をそのまま書き戻す。
    let mut back = [0u8; 64];
    env.backend
        .mem
        .read(VirtAddr(0x2300), &mut back, acc)
        .unwrap();
    assert_eq!(back, cfg, "sttilecfg round-trip");
}

#[test]
fn run64_amx_tileload_fault_records_start_row() {
    // TILELOADD は restartable。row0 の読み込み後に row1 が未写像で
    // fault したら、startRow=1 を残し row0 のデータは保持する。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AMX_TILE
        | polyisa_guest_x86::FEAT_AMX_INT8;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x6_0003);
    let mut cfg = [0u8; 64];
    cfg[0] = 1;
    cfg[16 + 2..18 + 2].copy_from_slice(&4u16.to_le_bytes());
    cfg[48 + 1] = 3;
    env.backend.mem.write(VirtAddr(0x2000), &cfg).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2ff0), &[1, 2, 3, 4])
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0, 0, 0, 0, 0, 0, // movabs rax,0x2000
        0xC4, 0xE2, 0x78, 0x49, 0x00, // ldtilecfg (%rax)
        0x48, 0xBE, 0xF0, 0x2F, 0, 0, 0, 0, 0, 0, // movabs rsi,0x2ff0
        0x48, 0xC7, 0xC7, 0x10, 0, 0, 0, // mov rdi,0x10
        0xC4, 0xE2, 0x7B, 0x4B, 0x0C, 0x3E, // tileloaddrs (%rsi,%rdi),tmm1
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        20,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert!(matches!(out, Outcome::Unimplemented { .. }));
    let tilecfg_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg);
    let tmm_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
    assert_eq!(env.backend.state[tilecfg_off + 1], 1, "startRow");
    assert_eq!(
        &env.backend.state[tmm_off + 1024..tmm_off + 1028],
        &[1, 2, 3, 4],
        "completed row"
    );
}

#[test]
fn run64_amx_tileload_requires_sib() {
    // AMX-E3: TILELOADD/TILESTORED のメモリオペランドは SIB 必須。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AMX_TILE
        | polyisa_guest_x86::FEAT_AMX_INT8;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x6_0003);
    let mut cfg = [0u8; 64];
    cfg[0] = 1;
    cfg[16..18].copy_from_slice(&4u16.to_le_bytes());
    cfg[48] = 1;
    env.backend.mem.write(VirtAddr(0x2000), &cfg).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x48, 0xB8, 0x00, 0x20, 0, 0, 0, 0, 0, 0, // movabs rax,0x2000
                0xC4, 0xE2, 0x78, 0x49, 0x00, // ldtilecfg (%rax)
                0xC4, 0xE2, 0x7B, 0x4B, 0x00, // tileloadd (%rax),tmm0（SIB なし）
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
    assert!(matches!(out, Outcome::Unimplemented { .. }));
}

#[test]
fn run64_amx_ldtilecfg_palette0_ignores_payload() {
    // palette 0 は release。payload の他バイトは無視し、STTILECFG には
    // init state の全零が戻る。
    let feats = polyisa_guest_x86::model_feats("x86_64") | polyisa_guest_x86::FEAT_AMX_TILE;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x6_0003);
    let cfg = [0xa5u8; 64];
    let mut cfg0 = cfg;
    cfg0[0] = 0;
    env.backend.mem.write(VirtAddr(0x2000), &cfg0).unwrap();
    env.backend.mem.write(VirtAddr(0x2100), &cfg).unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0, 0, 0, 0, 0, 0, // movabs rax,0x2000
        0xC4, 0xE2, 0x78, 0x49, 0x00, // ldtilecfg (%rax)
        0x48, 0xB8, 0x00, 0x21, 0, 0, 0, 0, 0, 0, // movabs rax,0x2100
        0xC4, 0xE2, 0x79, 0x49, 0x00, // sttilecfg (%rax)
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, // mov rax,60
        0x48, 0x31, 0xFF, 0x0F, 0x05,
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        20,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0xffu8; 64];
    env.backend
        .mem
        .read(VirtAddr(0x2100), &mut back, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(back, [0u8; 64]);
}

#[test]
fn run64_amx_tilezero_zeroes_full_tile() {
    let feats = polyisa_guest_x86::model_feats("x86_64") | polyisa_guest_x86::FEAT_AMX_TILE;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x6_0003);
    let mut cfg = [0u8; 64];
    cfg[0] = 1;
    cfg[16 + 2..18 + 2].copy_from_slice(&8u16.to_le_bytes());
    cfg[48 + 1] = 2;
    env.backend.mem.write(VirtAddr(0x2000), &cfg).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x48, 0xB8, 0x00, 0x20, 0, 0, 0, 0, 0, 0, // movabs rax,0x2000
                0xC4, 0xE2, 0x78, 0x49, 0x00, // ldtilecfg (%rax)
                0xC4, 0xE2, 0x7B, 0x49, 0xC9, // tilezero %tmm1
            ],
        )
        .unwrap();
    let tmm_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
    let tile1 = tmm_off + 1024;
    env.backend.state[tile1..tile1 + 32].fill(0xa5);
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
    assert!(matches!(out, Outcome::StepLimit { .. }), "{out:?}");
    assert_eq!(&env.backend.state[tile1..tile1 + 32], &[0u8; 32]);
}

#[test]
fn run64_amx_ldtilecfg_rejects_invalid_palette1_configs() {
    let feats = polyisa_guest_x86::model_feats("x86_64") | polyisa_guest_x86::FEAT_AMX_TILE;
    for case in 0..4 {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend
            .set(polyisa_guest_x86::sem::xcr0_ref(), 0x6_0003);
        let mut cfg = [0u8; 64];
        cfg[0] = 1;
        cfg[16..18].copy_from_slice(&4u16.to_le_bytes());
        cfg[48] = 1;
        match case {
            0 => cfg[2] = 1,   // 予約バイト
            1 => cfg[16] = 65, // colsb > 64
            2 => cfg[48] = 17, // rows > 16
            _ => cfg[16] = 0,  // rows だけ非零
        }
        env.backend.mem.write(VirtAddr(0x2000), &cfg).unwrap();
        env.backend
            .mem
            .write(
                VirtAddr(0x1000),
                &[
                    0x48, 0xB8, 0x00, 0x20, 0, 0, 0, 0, 0, 0, // movabs rax,0x2000
                    0xC4, 0xE2, 0x78, 0x49, 0x00, // ldtilecfg (%rax)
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
        assert!(
            matches!(out, Outcome::Unimplemented { .. }),
            "case {case}: {out:?}"
        );
    }
}

#[test]
fn run64_amx_fp8_dot() {
    // 1x1 の FP8 積和。src1 は BF8 1.0 (0x3c)、src2 は HF8 1.0 (0x38)。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AMX_TILE
        | polyisa_guest_x86::FEAT_AMX_FP8;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 2, Perms::RW).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x6_0003);
    let mut cfg = [0u8; 64];
    cfg[0] = 1;
    for i in 0..3 {
        cfg[16 + 2 * i..18 + 2 * i].copy_from_slice(&4u16.to_le_bytes());
        cfg[48 + i] = 1;
    }
    env.backend.mem.write(VirtAddr(0x2000), &cfg).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2100), &[0x3c, 0, 0, 0])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2110), &[0x38, 0, 0, 0])
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0, 0, 0, 0, 0, 0, // movabs rax,0x2000
        0xC4, 0xE2, 0x78, 0x49, 0x00, // ldtilecfg (%rax)
        0x48, 0xBE, 0x00, 0x21, 0, 0, 0, 0, 0, 0, // movabs rsi,0x2100
        0x48, 0x31, 0xFF, // xor rdi,rdi (stride 0; rows=1)
        0xC4, 0xE2, 0x7B, 0x4B, 0x0C, 0x3E, // tileloaddrs (%rsi,%rdi),tmm1
        0x48, 0xBE, 0x10, 0x21, 0, 0, 0, 0, 0, 0, // movabs rsi,0x2110
        0xC4, 0xE2, 0x79, 0x4B, 0x14, 0x3E, // tileloaddrst1 (%rsi,%rdi),tmm2
        0xC4, 0xE5, 0x6B, 0xFD, 0xC1, // tdpbhf8ps %tmm2,%tmm1,%tmm0
        0x48, 0xBB, 0x00, 0x22, 0, 0, 0, 0, 0, 0, // movabs rbx,0x2200
        0xC4, 0xE2, 0x7A, 0x4B, 0x04, 0x3B, // tilestored %tmm0,(%rbx,%rdi)
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05,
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
    let mut b = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2200), &mut b, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u32::from_le_bytes(b), 1.0f32.to_bits());
}

#[test]
fn run64_amx_fp8_exact_accumulation() {
    // 2^12 + 3×2^-13 は、固定小数点で集約して一度だけ丸めると
    // 2^12 の次の FP32 へ進む。逐次 FP32 加算なら 2^-13 は各回で捨てられる。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AMX_TILE
        | polyisa_guest_x86::FEAT_AMX_FP8;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 2, Perms::RW).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x6_0003);
    let mut cfg = [0u8; 64];
    cfg[0] = 1;
    let shapes = [(4u16, 1u8), (16, 1), (4, 4)];
    for (i, (colsb, rows)) in shapes.iter().enumerate() {
        cfg[16 + 2 * i..18 + 2 * i].copy_from_slice(&colsb.to_le_bytes());
        cfg[48 + i] = *rows;
    }
    env.backend.mem.write(VirtAddr(0x2000), &cfg).unwrap();
    // BF8: 2^6=0x54、2^-7=0x20、2^-6=0x24。
    let a = [0x54, 0, 0, 0, 0x20, 0, 0, 0, 0x20, 0, 0, 0, 0x20, 0, 0, 0];
    let b = [0x54, 0, 0, 0, 0x24, 0, 0, 0, 0x24, 0, 0, 0, 0x24, 0, 0, 0];
    env.backend.mem.write(VirtAddr(0x2100), &a).unwrap();
    env.backend.mem.write(VirtAddr(0x2110), &b).unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0, 0, 0, 0, 0, 0, 0xC4, 0xE2, 0x78, 0x49, 0x00, 0x48, 0xBE, 0x00,
        0x21, 0, 0, 0, 0, 0, 0, 0x48, 0xC7, 0xC7, 4, 0, 0, 0, // mov rdi,4 (stride)
        0xC4, 0xE2, 0x7B, 0x4B, 0x0C, 0x3E, // tileloadd (%rsi,%rdi),tmm1
        0x48, 0xBE, 0x10, 0x21, 0, 0, 0, 0, 0, 0, 0xC4, 0xE2, 0x79, 0x4B, 0x14,
        0x3E, // tileloaddt1 (%rsi,%rdi),tmm2
        0xC4, 0xE5, 0x68, 0xFD, 0xC1, // tdpbf8ps %tmm2,%tmm1,%tmm0
        0x48, 0xBB, 0x00, 0x22, 0, 0, 0, 0, 0, 0, 0xC4, 0xE2, 0x7A, 0x4B, 0x04,
        0x3B, // tilestored %tmm0,(%rbx,%rdi)
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, 0x48, 0x31, 0xFF, 0x0F, 0x05,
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
    let mut b = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2200), &mut b, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u32::from_le_bytes(b), 0x4580_0001);
}

#[test]
fn run64_amx_fp16_split_partial_sums() {
    // TDPFP16PS は偶数側・奇数側の partial sum を独立に求め、
    // 最後に e+o と accumulator を加える。逐次加算とは丸めが分かれる入力。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AMX_TILE
        | polyisa_guest_x86::FEAT_AMX_FP16;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 2, Perms::RW).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x6_0003);
    let mut cfg = [0u8; 64];
    cfg[0] = 1;
    let shapes = [(4u16, 1u8), (16, 1), (4, 4)];
    for (i, (colsb, rows)) in shapes.iter().enumerate() {
        cfg[16 + 2 * i..18 + 2 * i].copy_from_slice(&colsb.to_le_bytes());
        cfg[48 + i] = *rows;
    }
    env.backend.mem.write(VirtAddr(0x2000), &cfg).unwrap();
    // K=4。A と B の各 dword は low/high FP16 pair で同じ値にする。
    let pairs = [
        (0x3800u16, 0x4000u16),
        (0x0001, 0x4000),
        (0x3c01, 0x0400),
        (0xbc00, 0x3555),
    ];
    let mut a = Vec::new();
    let mut b = Vec::new();
    for (lo, hi) in pairs {
        let w = u32::from(lo) | u32::from(hi) << 16;
        a.extend_from_slice(&w.to_le_bytes());
        b.extend_from_slice(&w.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2100), &a).unwrap();
    env.backend.mem.write(VirtAddr(0x2110), &b).unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0, 0, 0, 0, 0, 0, // movabs rax,0x2000
        0xC4, 0xE2, 0x78, 0x49, 0x00, // ldtilecfg (%rax)
        0x48, 0xBE, 0x00, 0x21, 0, 0, 0, 0, 0, 0, // movabs rsi,0x2100
        0x48, 0xC7, 0xC7, 4, 0, 0, 0, // mov rdi,4
        0xC4, 0xE2, 0x7B, 0x4B, 0x0C, 0x3E, // tileloaddrs (%rsi,%rdi),tmm1
        0x48, 0xBE, 0x10, 0x21, 0, 0, 0, 0, 0, 0, // movabs rsi,0x2110
        0xC4, 0xE2, 0x79, 0x4B, 0x14, 0x3E, // tileloaddrst1 (%rsi,%rdi),tmm2
        0xC4, 0xE2, 0x6B, 0x5C, 0xC1, // tdpfp16ps %tmm2,%tmm1,%tmm0
        0x48, 0xBB, 0x00, 0x22, 0, 0, 0, 0, 0, 0, // movabs rbx,0x2200
        0xC4, 0xE2, 0x7A, 0x4B, 0x04, 0x3B, // tilestored %tmm0,(%rbx,%rdi)
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, // mov rax,60
        0x48, 0x31, 0xFF, 0x0F, 0x05,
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
    let mut b = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2200), &mut b, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u32::from_le_bytes(b), 0x4125_cee5);
}

#[test]
fn run64_amx_bf16_denormal_input_is_zero() {
    // BF16 0x0001 は denormal。TDPBF16PS は入力 denormalを zero として扱うので、
    // 2^127 を掛けても 2^-6 にはならず結果は +0 になる。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AMX_TILE
        | polyisa_guest_x86::FEAT_AMX_BF16;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 2, Perms::RW).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x6_0003);
    let mut cfg = [0u8; 64];
    cfg[0] = 1;
    for i in 0..3 {
        cfg[16 + 2 * i..18 + 2 * i].copy_from_slice(&4u16.to_le_bytes());
        cfg[48 + i] = 1;
    }
    env.backend.mem.write(VirtAddr(0x2000), &cfg).unwrap();
    let a = 0x0001u32; // low=BF16 denormal、high=+0
    let b = 0x7f00u32; // low=BF16 2^127、high=+0
    env.backend
        .mem
        .write(VirtAddr(0x2100), &a.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2110), &b.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0, 0, 0, 0, 0, 0, 0xC4, 0xE2, 0x78, 0x49, 0x00, 0x48, 0xBE, 0x00,
        0x21, 0, 0, 0, 0, 0, 0, 0x48, 0x31, 0xFF, 0xC4, 0xE2, 0x7B, 0x4B, 0x0C, 0x3E, 0x48, 0xBE,
        0x10, 0x21, 0, 0, 0, 0, 0, 0, 0xC4, 0xE2, 0x79, 0x4B, 0x14, 0x3E, 0xC4, 0xE2, 0x6A, 0x5C,
        0xC1, // tdpbf16ps %tmm2,%tmm1,%tmm0
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, 0x48, 0x31, 0xFF, 0x0F, 0x05,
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
    let tmm = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
    assert_eq!(&env.backend.state[tmm..tmm + 4], &[0, 0, 0, 0]);
}

#[test]
fn run64_amx_complex_fp16_real_imag() {
    // (1+2i)*(3+4i): real=-5、imag=10。complex FP16 は B を
    // row-major complex number として読み、結果は real/imag の2命令に分かれる。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AMX_TILE
        | polyisa_guest_x86::FEAT_AMX_COMPLEX;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 2, Perms::RW).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x6_0003);
    let mut cfg = [0u8; 64];
    cfg[0] = 1;
    for (i, (colsb, rows)) in [(4u16, 1u8), (4, 1), (4, 1), (4, 1)].iter().enumerate() {
        cfg[16 + 2 * i..18 + 2 * i].copy_from_slice(&colsb.to_le_bytes());
        cfg[48 + i] = *rows;
    }
    env.backend.mem.write(VirtAddr(0x2000), &cfg).unwrap();
    let a = u32::from(0x3c00u16) | u32::from(0x4000u16) << 16; // 1+2i
    let b = u32::from(0x4200u16) | u32::from(0x4400u16) << 16; // 3+4i
    env.backend
        .mem
        .write(VirtAddr(0x2100), &a.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2110), &b.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0, 0, 0, 0, 0, 0, 0xC4, 0xE2, 0x78, 0x49, 0x00, 0x48, 0xBE, 0x00,
        0x21, 0, 0, 0, 0, 0, 0, 0x48, 0x31, 0xFF, 0xC4, 0xE2, 0x7B, 0x4B, 0x0C,
        0x3E, // tileloadd (%rsi,%rdi),tmm1
        0x48, 0xBE, 0x10, 0x21, 0, 0, 0, 0, 0, 0, 0xC4, 0xE2, 0x79, 0x4B, 0x14,
        0x3E, // tileloaddt1 (%rsi,%rdi),tmm2
        0xC4, 0xE2, 0x68, 0x6C, 0xC1, // tcmmrlfp16ps %tmm2,%tmm1,%tmm0
        0xC4, 0xE2, 0x69, 0x6C, 0xD9, // tcmmimfp16ps %tmm2,%tmm1,%tmm3
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, 0x48, 0x31, 0xFF, 0x0F, 0x05,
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
    let tmm = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
    let real = u32::from_le_bytes(env.backend.state[tmm..tmm + 4].try_into().unwrap());
    let imag = u32::from_le_bytes(
        env.backend.state[tmm + 3 * 1024..tmm + 3 * 1024 + 4]
            .try_into()
            .unwrap(),
    );
    assert_eq!(real, (-5.0f32).to_bits());
    assert_eq!(imag, 10.0f32.to_bits());
}

#[test]
fn run64_amx_tdp_clears_start_row() {
    // TDP/TCMM の成功時も TILECFG.startRow は 0 へ戻る。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AMX_TILE
        | polyisa_guest_x86::FEAT_AMX_BF16;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x6_0003);
    let cfg = core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg);
    let tmm = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
    env.backend.state[cfg] = 1;
    env.backend.state[cfg + 1] = 1;
    for i in 0..3 {
        env.backend.state[cfg + 16 + 2 * i..cfg + 18 + 2 * i].copy_from_slice(&4u16.to_le_bytes());
        env.backend.state[cfg + 48 + i] = 1;
    }
    // 1.0 * 1.0 を入れておき、演算自体は成功させる。
    env.backend.state[tmm + 1024..tmm + 1028].copy_from_slice(&0x3f80u32.to_le_bytes());
    env.backend.state[tmm + 2048..tmm + 2052].copy_from_slice(&0x3f80u32.to_le_bytes());
    let prog: &[u8] = &[
        0xC4, 0xE2, 0x6A, 0x5C, 0xC1, // tdpbf16ps %tmm2,%tmm1,%tmm0
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, 0x48, 0x31, 0xFF, 0x0F, 0x05,
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        20,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.state[cfg + 1], 0);
}

#[test]
fn run64_amx_avx512_tilemovrow_palette1() {
    // AMX-AVX512-only では SCALEDATA(XCR0[20]) なしで palette 1 の
    // TILEMOVROW read を実行できる。行は colsb stride で読み、
    // 構成外の列は zero-fill、start_row は成功時に 0 へ戻る。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AMX_TILE
        | polyisa_guest_x86::FEAT_AMX_AVX512;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    // XTILECFG/XTILEDATA・AVX-512 state・x87/SSE/AVX。bit20 は立てない。
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x6_00e7);
    let tilecfg_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg);
    let tmm_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
    env.backend.state[tilecfg_off] = 1;
    env.backend.state[tilecfg_off + 1] = 7;
    // tmm1: rows=2, colsb=8。row1 はパックされたタイル内 offset 8。
    env.backend.state[tilecfg_off + 16 + 2..tilecfg_off + 16 + 4]
        .copy_from_slice(&8u16.to_le_bytes());
    env.backend.state[tilecfg_off + 48 + 1] = 2;
    for i in 0..8usize {
        env.backend.state[tmm_off + 1024 + 8 + i] = 0x40 + i as u8;
    }
    let prog: &[u8] = &[
        0x41, 0xB8, 0x01, 0x00, 0x00, 0x00, // mov r8d,1
        0x62, 0xF3, 0x7D, 0x48, 0x07, 0xC1, 0x01, // tilemovrow zmm0,tmm1,1
        // vvvv=1000b（r8d）を逆格納した GPR 形。r8-r15 も行番号に使える。
        0x62, 0xF2, 0x3D, 0x48, 0x4A, 0xC1, // tilemovrow zmm0,tmm1,r8d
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
        20,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    for p in 0..4usize {
        let got = env
            .backend
            .get(polyisa_guest_x86::sem::zreg_ref(0, p))
            .to_le_bytes();
        for (i, x) in got.iter().enumerate() {
            let at = p * 16 + i;
            let want = if at < 8 { 0x40 + at as u8 } else { 0 };
            assert_eq!(*x, want, "zmm0 byte {at}");
        }
    }
    assert_eq!(env.backend.state[tilecfg_off + 1], 0, "start_row reset");
}

#[test]
fn run64_ace_tilemovrow_requires_scaledata_xcr0() {
    // ACE 実装では palette 1 の read 形も ACE-E1 に従い、
    // AMX-AVX512-only と違って XCR0[20]（SCALEDATA）を要求する。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_AMX_TILE
        | polyisa_guest_x86::FEAT_ACE;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x6_00e7);
    let tilecfg_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg);
    env.backend.state[tilecfg_off] = 1;
    env.backend.state[tilecfg_off + 16 + 2..tilecfg_off + 16 + 4]
        .copy_from_slice(&8u16.to_le_bytes());
    env.backend.state[tilecfg_off + 48 + 1] = 2;
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x62, 0xF3, 0x7D, 0x48, 0x07, 0xC1, 0x01],
        )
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
    assert!(matches!(out, Outcome::Unimplemented { .. }));
}

#[test]
fn run64_ace_top1ps_top1pd() {
    // ACE v2 optional の IEEE outer product。FP32/FP64 とも
    // rank-1 FMA で 1.0 + 2.0*3.0 = 7.0 を蓄積する。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_ACE
        | polyisa_guest_x86::FEAT_ACE_V2
        | polyisa_guest_x86::FEAT_ACE_OP_FP32
        | polyisa_guest_x86::FEAT_ACE_OP_FP64;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x16_00e7);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1f80);
    let tilecfg_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg);
    let tmm_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
    env.backend.state[tilecfg_off] = 2;
    env.backend.state[tmm_off + 6 * 1024..tmm_off + 6 * 1024 + 4]
        .copy_from_slice(&0x3f80_0000u32.to_le_bytes());
    env.backend.state[tmm_off + 5 * 1024..tmm_off + 5 * 1024 + 8]
        .copy_from_slice(&0x3ff0_0000_0000_0000u64.to_le_bytes());
    env.backend.state[tmm_off + 7 * 1024..tmm_off + 7 * 1024 + 4]
        .copy_from_slice(&0x3f80_0000u32.to_le_bytes());
    let set32 = |env: &mut BareEnv, r: u8, v: u32| {
        let mut b = [0u8; 16];
        b[..4].copy_from_slice(&v.to_le_bytes());
        env.backend.set(
            polyisa_guest_x86::sem::zreg_ref(r, 0),
            u128::from_le_bytes(b),
        );
    };
    let set64 = |env: &mut BareEnv, r: u8, v: u64| {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&v.to_le_bytes());
        env.backend.set(
            polyisa_guest_x86::sem::zreg_ref(r, 0),
            u128::from_le_bytes(b),
        );
    };
    set32(&mut env, 1, 0x4000_0000); // 2.0f32
    set32(&mut env, 0, 0x4040_0000); // 3.0f32
    set64(&mut env, 2, 0x4000_0000_0000_0000); // 2.0f64
    set64(&mut env, 4, 0x4008_0000_0000_0000); // 3.0f64
    set32(&mut env, 5, 0x3f80_0000); // 1.0f32
    set32(&mut env, 6, 0x3300_0000); // 2^-25 f32
    let prog: &[u8] = &[
        0x62, 0xF2, 0x7C, 0x48, 0x48, 0xF1, // top1ps tmm6,zmm1,zmm0
        0x62, 0xF2, 0xDF, 0x48, 0x48, 0xEA, // top1pd tmm5,zmm2{+1},zmm4
        // top1ps tmm7,zmm5,zmm6 {ru-sae}。1+2^-25 は RNE では
        // 1.0、RUP では次の FP32 へ丸まる。
        0x62, 0xF2, 0x4C, 0x58, 0x48, 0xFD, 0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00,
        0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall → exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        u32::from_le_bytes(
            env.backend.state[tmm_off + 6 * 1024..tmm_off + 6 * 1024 + 4]
                .try_into()
                .unwrap()
        ),
        0x40e0_0000,
        "TOP1PS result"
    );
    assert_eq!(
        u64::from_le_bytes(
            env.backend.state[tmm_off + 5 * 1024..tmm_off + 5 * 1024 + 8]
                .try_into()
                .unwrap()
        ),
        0x401c_0000_0000_0000,
        "TOP1PD result"
    );
    assert_eq!(
        u32::from_le_bytes(
            env.backend.state[tmm_off + 7 * 1024..tmm_off + 7 * 1024 + 4]
                .try_into()
                .unwrap()
        ),
        0x3f80_0001,
        "TOP1PS embedded round-up"
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::mxcsr_ref()), 0x1f80);
}

#[test]
fn run64_ace_top2bf16_numeric_corners() {
    // ACE v1 pseudocode の数値境界。BF16 subnormal は入力で flush、
    // FP32 subnormal accumulator は accumulate 前に flush する。一方、
    // subnormal product は個々に FTZ せず、2 項の和が normal なら残る。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_ACE;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x16_00e7);
    let tilecfg_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg);
    let tmm_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
    env.backend.state[tilecfg_off] = 2;
    // col4 の accumulator は negative subnormal。DAZ=1 なら -0 へ
    // flush され、+0 との RNE 加算は +0 になる。
    env.backend.state[tmm_off + 1024 + 16..tmm_off + 1024 + 20]
        .copy_from_slice(&0x8000_0001u32.to_le_bytes());
    let set32 = |env: &mut BareEnv, r: u8, lane: usize, v: u32| {
        let part = polyisa_guest_x86::sem::zreg_ref(r, lane / 4);
        let cur: u128 = env.backend.get(part);
        let mut b = cur.to_le_bytes();
        b[(lane % 4) * 4..(lane % 4) * 4 + 4].copy_from_slice(&v.to_le_bytes());
        env.backend.set(part, u128::from_le_bytes(b));
    };
    // A row0 は low/high とも 0.5。B は列ごとの corner case。
    set32(&mut env, 0, 0, 0x3f00_3f00);
    set32(&mut env, 1, 0, 0x0000_0001); // low BF16 min subnormal, high 0
    set32(&mut env, 1, 1, 0x0000_7fc0); // low BF16 qNaN
    set32(&mut env, 1, 2, 0x0080_0080); // 両方 BF16 min normal
    set32(&mut env, 1, 3, 0x0000_0080); // low だけ BF16 min normal
    // lane4 は +0/+0 のまま。
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF2, 0x76, 0x48, 0x5C, 0xC8, // top2bf16ps tmm1,zmm0,zmm1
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
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let got = |col: usize| {
        u32::from_le_bytes(
            env.backend.state[tmm_off + 1024 + col * 4..tmm_off + 1024 + col * 4 + 4]
                .try_into()
                .unwrap(),
        )
    };
    assert_eq!(got(0), 0, "BF16 subnormal input is DAZ-flushed");
    assert_eq!(got(1), 0xffc0_0000, "NaN collapses to QNaN indefinite");
    assert_eq!(
        got(2),
        0x0080_0000,
        "two subnormal products may sum to a normal result"
    );
    assert_eq!(got(3), 0, "subnormal sum-of-products is FTZ-flushed");
    assert_eq!(got(4), 0, "subnormal accumulator is DAZ-flushed");
}

#[test]
fn run64_ace_mx_fp8_exceptional_values() {
    // ACE v1 MX FP8 の exceptional value 規則。E8M0 NaN scale、
    // FP8 NaN、Inf×0、反符号 Inf 同士の和は QNaN indefinite。
    // 同符号 Inf は Inf のまま accumulate する。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_ACE;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x16_00e7);
    let tilecfg_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg);
    let tmm_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
    let scale_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, scaledata);
    env.backend.state[tilecfg_off] = 2;
    env.backend.state[scale_off..scale_off + 128].fill(0x7f);
    env.backend.state[scale_off] = 0xff; // col0 の B-scale は E8M0 NaN
    let set32 = |env: &mut BareEnv, r: u8, lane: usize, v: u32| {
        let part = polyisa_guest_x86::sem::zreg_ref(r, lane / 4);
        let cur: u128 = env.backend.get(part);
        let mut b = cur.to_le_bytes();
        b[(lane % 4) * 4..(lane % 4) * 4 + 4].copy_from_slice(&v.to_le_bytes());
        env.backend.set(part, u128::from_le_bytes(b));
    };
    // BF8: 0x3c=1.0、0x7c=+Inf、0xfc=-Inf、0x7d=NaN。
    // A row0 は byte0/2 が 1.0、byte1/3 が 0。
    set32(&mut env, 8, 0, 0x003c_003c);
    set32(&mut env, 9, 0, 0x0000_003c); // scale NaN で無関係
    set32(&mut env, 9, 1, 0x0000_007d); // NaN input
    set32(&mut env, 9, 2, 0x0000_7c00); // byte1 Inf × A byte1 zero
    set32(&mut env, 9, 3, 0x0000_007c); // byte0 Inf × A byte0 1.0
    set32(&mut env, 9, 4, 0x0000_fc7c); // +Inf と -Inf の和
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xD3, 0x34, 0x48, 0x8D, 0xE0, 0x00, // top4mxbf8ps tmm4,zmm8,zmm9,0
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
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let got = |col: usize| {
        u32::from_le_bytes(
            env.backend.state[tmm_off + 4 * 1024 + col * 4..tmm_off + 4 * 1024 + col * 4 + 4]
                .try_into()
                .unwrap(),
        )
    };
    assert_eq!(got(0), 0xffc0_0000, "E8M0 NaN scale");
    assert_eq!(got(1), 0xffc0_0000, "FP8 NaN input");
    assert_eq!(got(2), 0xffc0_0000, "Inf times zero");
    assert_eq!(got(3), 0x7f80_0000, "same-sign Inf product");
    assert_eq!(got(4), 0xffc0_0000, "opposite-sign Inf sum");
}

#[test]
fn run64_ace_mx_scale_format_corners() {
    // E5M3 zero scale は acc の符号を持つ zero を作る。ACE v2 の
    // MX INT8 sign extension は E8M0 固定なので、imm8[6] は FMT として
    // 解釈せず、scale 0x00 を 2^-127 として扱う。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_ACE
        | polyisa_guest_x86::FEAT_ACE_V2;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x16_00e7);
    let tilecfg_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg);
    let tmm_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
    let scale_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, scaledata);
    env.backend.state[tilecfg_off] = 2;
    // row0 col0 の accumulator を -0 にすると、scale 後の sop が
    // 正しく -0 なら -0 + -0 = -0、誤って +0 なら RNE で +0 になる。
    env.backend.state[tmm_off + 5 * 1024..tmm_off + 5 * 1024 + 4]
        .copy_from_slice(&0x8000_0000u32.to_le_bytes());
    // E5M3 の 1.0 は exponent=15,mantissa=0 の 0x78。col0 だけ zero。
    env.backend.state[scale_off..scale_off + 128].fill(0x78);
    env.backend.state[scale_off] = 0;
    // INT8 は group1 を選び、A-scale だけ E8M0 unit、B-scale を 0x00 にする。
    env.backend.state[scale_off + 1] = 0;
    env.backend.state[scale_off + 65] = 0x7f;
    let set32 = |env: &mut BareEnv, r: u8, lane: usize, v: u32| {
        let part = polyisa_guest_x86::sem::zreg_ref(r, lane / 4);
        let cur: u128 = env.backend.get(part);
        let mut b = cur.to_le_bytes();
        b[(lane % 4) * 4..(lane % 4) * 4 + 4].copy_from_slice(&v.to_le_bytes());
        env.backend.set(part, u128::from_le_bytes(b));
    };
    // INT4: row0 の nibble0=-1、row1 の nibble0=+1。B col0=+1。
    set32(&mut env, 12, 0, 0x0000_000f);
    set32(&mut env, 12, 1, 0x0000_0001);
    set32(&mut env, 13, 0, 0x0000_0001);
    // INT8: 4 項とも 127。scale0=0 は E8M0 なら 2^-127。
    set32(&mut env, 6, 0, 0x7f7f_7f7f);
    set32(&mut env, 7, 0, 0x7f7f_7f7f);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xD3, 0x17, 0x48, 0x8E, 0xEC,
                0x40, // top8fmxnssps tmm5,zmm12,zmm13,0x40
                0x62, 0xF3, 0x47, 0x48, 0x8F, 0xDE, 0x49, // top4mxbssps tmm3,zmm6,zmm7,0x49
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
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let got = |tile: usize, row: usize| {
        let at = tmm_off + tile * 1024 + row * 64;
        u32::from_le_bytes(env.backend.state[at..at + 4].try_into().unwrap())
    };
    assert_eq!(got(5, 0), 0x8000_0000, "negative acc with E5M3 zero scale");
    assert_eq!(got(5, 1), 0, "positive acc with E5M3 zero scale");
    assert_eq!(
        got(3, 0),
        0x01fc_0400,
        "INT8 treats scale 0x00 as E8M0 even when imm8[6]=1"
    );
}

#[test]
fn run64_ace_top2phps_preserves_fp16_subnormals() {
    // FP16 min-subnormal 2^-24 は FP32 では正規数として正確に表せる。
    // TOP2PHPS の widening は DAZ を掛けないので、1.0×2^-24 は zero に
    // flush されず 0x33800000 になる。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_ACE
        | polyisa_guest_x86::FEAT_ACE_OP_FP16;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x16_00e7);
    env.backend.state[core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg)] = 2;
    // row0 の low half=1.0、col0 の low half=FP16 min-subnormal。
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from(0x0000_3c00u32),
    );
    env.backend
        .set(polyisa_guest_x86::sem::zreg_ref(0, 0), u128::from(1u32));
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xF2, 0x7F, 0x48, 0x5C, 0xF1, // top2phps tmm6,zmm1,zmm0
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
        8,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let tmm_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
    let got = u32::from_le_bytes(
        env.backend.state[tmm_off + 6 * 1024..tmm_off + 6 * 1024 + 4]
            .try_into()
            .unwrap(),
    );
    assert_eq!(got, 0x3380_0000);
}

#[test]
fn run64_ace_mx_fixpoint_rounding_boundaries() {
    // BF8 の fixed-point 値は integer なので、rank-4 の積和で
    // 24-bit significand の tie/sticky 境界を厳密に構成できる。
    // 33554432+n を 2^-32 倍すると、n=1,2,3 は偶数側 tie 境界、
    // n=5,6,7 は奇数側 tie 境界になる。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_ACE;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x16_00e7);
    let tilecfg_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg);
    let scale_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, scaledata);
    env.backend.state[tilecfg_off] = 2;
    env.backend.state[scale_off..scale_off + 128].fill(0x7f);
    let set32 = |env: &mut BareEnv, r: u8, lane: usize, v: u32| {
        let part = polyisa_guest_x86::sem::zreg_ref(r, lane / 4);
        let cur: u128 = env.backend.get(part);
        let mut b = cur.to_le_bytes();
        b[(lane % 4) * 4..(lane % 4) * 4 + 4].copy_from_slice(&v.to_le_bytes());
        env.backend.set(part, u128::from_le_bytes(b));
    };
    // A: 最初の2項だけ BF8 min-subnormal（fixed-point 1）。
    set32(&mut env, 8, 0, 0x0000_0101);
    // B col: 0x60 は fixed-point 33554432。2項目に 1,2,3,5,6,7 を置く。
    for (col, small) in [1u32, 2, 3, 5, 6, 7].into_iter().enumerate() {
        set32(&mut env, 9, col, 0x60 | small << 8);
    }
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x62, 0xD3, 0x34, 0x48, 0x8D, 0xE0, 0x00, // top4mxbf8ps tmm4,zmm8,zmm9,0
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
        8,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let tmm_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
    let got = |col: usize| {
        let at = tmm_off + 4 * 1024 + col * 4;
        u32::from_le_bytes(env.backend.state[at..at + 4].try_into().unwrap())
    };
    assert_eq!(got(0), 0x3c00_0000, "even LSB, below tie rounds down");
    assert_eq!(got(1), 0x3c00_0000, "even LSB, exact tie rounds down");
    assert_eq!(got(2), 0x3c00_0001, "even LSB, above tie rounds up");
    assert_eq!(got(3), 0x3c00_0001, "odd LSB, below tie rounds down");
    assert_eq!(got(4), 0x3c00_0002, "odd LSB, exact tie rounds up");
    assert_eq!(got(5), 0x3c00_0002, "odd LSB, above tie rounds up");
}

#[test]
fn run64_ace_top1ps_unmasked_invalid_faults_before_tile_write() {
    // inf*0 は IE を立てる。IM=0 なら ACE-E7 の #XM fault で、
    // MXCSR は更新されるが tile は fault 前の値を保つ。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_ACE
        | polyisa_guest_x86::FEAT_ACE_OP_FP32;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x16_00e7);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1f00);
    let tilecfg_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg);
    let tmm_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
    env.backend.state[tilecfg_off] = 2;
    env.backend.state[tmm_off + 6 * 1024..tmm_off + 6 * 1024 + 4]
        .copy_from_slice(&0x3f80_0000u32.to_le_bytes());
    let mut inf = [0u8; 16];
    inf[..4].copy_from_slice(&0x7f80_0000u32.to_le_bytes());
    env.backend.set(
        polyisa_guest_x86::sem::zreg_ref(1, 0),
        u128::from_le_bytes(inf),
    );
    // zmm0 lane0 は初期値 0 なので、row0/col0 は inf*0 になる。
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x62, 0xF2, 0x7C, 0x48, 0x48, 0xF1])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        1,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert!(matches!(out, Outcome::Unimplemented { .. }));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::mxcsr_ref()) & 1,
        1,
        "IE sticky flag"
    );
    assert_eq!(
        u32::from_le_bytes(
            env.backend.state[tmm_off + 6 * 1024..tmm_off + 6 * 1024 + 4]
                .try_into()
                .unwrap()
        ),
        0x3f80_0000,
        "tile not written on fault"
    );
}

#[test]
fn run64_ace_palette2_ldtilecfg() {
    // ACE palette2 は固定形状で、LDTILECFG 成功時に TILEDATA=0、
    // SCALEDATA=0x7f へ初期化される。実行には XCR0[20,18:17] が要る。
    let feats = polyisa_guest_x86::model_feats("x86_64") | polyisa_guest_x86::FEAT_AMX_TILE;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x16_0003);
    // leaf 0x1D.0（tile palette 情報）の EAX bit0-7 が max_palette。
    // LEAF_IDS 上の位置は葉番号から引く（葉の追加で index がずれる
    // 事故を避ける）。
    let palette_leaf = polyisa_guest_x86::cpuid::LEAF_IDS
        .iter()
        .position(|&(leaf, sub)| leaf == 0x1D && sub == 0)
        .unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::cpuid_ref(palette_leaf, 0), 2u32);
    let mut cfg = [0u8; 64];
    cfg[0] = 2;
    env.backend.mem.write(VirtAddr(0x2000), &cfg).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::scaledata_qref(0), 0xdead_beef);
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0xC4, 0xE2, 0x78, 0x49, 0x00, // ldtilecfg (%rax)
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
        20,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.state[core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg)],
        2
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::scaledata_qref(0)),
        0x7f7f_7f7f_7f7f_7f7f
    );
}

#[test]
fn run64_ace_bsr_moves() {
    // BSRINIT→BSRMOVL write/read。SPEC-ACE v1 §6.3.5/§13 の
    // エンコードで、lower half が ZMM 経由で往復することを確かめる。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_ACE;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x16_00e7);
    let tilecfg_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg);
    env.backend.state[tilecfg_off] = 2;
    let scale_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, scaledata);
    env.backend.state[scale_off..scale_off + 128].fill(0x11);
    // zmm1 = 00..3f。zget64 は 16 バイト part×4 の順で読む。
    for p in 0..4usize {
        let mut b = [0u8; 16];
        for (i, x) in b.iter_mut().enumerate() {
            *x = (p * 16 + i) as u8;
        }
        env.backend.set(
            polyisa_guest_x86::sem::zreg_ref(1, p),
            u128::from_le_bytes(b),
        );
    }
    // zmm3 = 80..bf（full move の upper half 用）。
    for p in 0..4usize {
        let mut b = [0u8; 16];
        for (i, x) in b.iter_mut().enumerate() {
            *x = 0x80 + (p * 16 + i) as u8;
        }
        env.backend.set(
            polyisa_guest_x86::sem::zreg_ref(3, p),
            u128::from_le_bytes(b),
        );
    }
    let prog: &[u8] = &[
        0xC4, 0xE2, 0xFB, 0x49, 0xC0, // bsrinit
        0x62, 0xF6, 0xFE, 0x48, 0x95, 0xC1, // bsrmovl bsr0,zmm1
        0x62, 0xF6, 0x7E, 0x48, 0x95, 0xC2, // bsrmovl zmm2,bsr0
        0x62, 0xF6, 0xE4, 0x48, 0x95, 0xC1, // bsrmovf bsr0,zmm3,zmm1
        0x62, 0xF6, 0x7F, 0x48, 0x95, 0xC4, // bsrmovh zmm4,bsr0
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
        20,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    for p in 0..4usize {
        let got = env
            .backend
            .get(polyisa_guest_x86::sem::zreg_ref(2, p))
            .to_le_bytes();
        for (i, x) in got.iter().enumerate() {
            assert_eq!(*x, (p * 16 + i) as u8, "zmm2 byte {}", p * 16 + i);
        }
    }
    for p in 0..4usize {
        let got = env
            .backend
            .get(polyisa_guest_x86::sem::zreg_ref(4, p))
            .to_le_bytes();
        for (i, x) in got.iter().enumerate() {
            assert_eq!(*x, 0x80 + (p * 16 + i) as u8, "zmm4 byte {}", p * 16 + i);
        }
    }
    // 最後の BSRMOVF で lower=zmm1、upper=zmm3 になる。
    assert_eq!(env.backend.state[scale_off], 0);
    assert_eq!(env.backend.state[scale_off + 63], 63);
    assert_eq!(env.backend.state[scale_off + 64], 0x80);
    assert_eq!(env.backend.state[scale_off + 127], 0xbf);
}

#[test]
fn run64_ace_tilemovrow_imm() {
    // TILEMOVROW immediate 形の read/write。palette2 の固定形状
    // 16 行×64 バイトで row 3 を読み、row 4 へ書く。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_ACE;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x16_00e7);
    let tilecfg_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg);
    let tmm_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
    env.backend.state[tilecfg_off] = 2;
    for i in 0..64usize {
        env.backend.state[tmm_off + 1024 + 3 * 64 + i] = i as u8;
        env.backend.state[tmm_off + 1024 + 4 * 64 + i] = 0xaa;
    }
    for p in 0..4usize {
        let mut b = [0u8; 16];
        for (i, x) in b.iter_mut().enumerate() {
            *x = 0x80 + (p * 16 + i) as u8;
        }
        env.backend.set(
            polyisa_guest_x86::sem::zreg_ref(2, p),
            u128::from_le_bytes(b),
        );
    }
    let prog: &[u8] = &[
        0x62, 0xF3, 0x7D, 0x48, 0x07, 0xC1, 0x03, // tilemovrow zmm0,tmm1,3
        0x62, 0xF3, 0xFD, 0x48, 0x07, 0xCA, 0x04, // tilemovrow tmm1,zmm2,4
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
        20,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    for p in 0..4usize {
        let got = env
            .backend
            .get(polyisa_guest_x86::sem::zreg_ref(0, p))
            .to_le_bytes();
        for (i, x) in got.iter().enumerate() {
            assert_eq!(*x, (p * 16 + i) as u8);
        }
    }
    for i in 0..64usize {
        assert_eq!(
            env.backend.state[tmm_off + 1024 + 4 * 64 + i],
            0x80 + i as u8,
            "row4 byte {i}"
        );
    }
}

#[test]
fn run64_ace_tcvtrow_imm() {
    // TCVTROW 系 immediate 形。row2 は int32、row3 は fp32 として
    // 読み、5 種類の変換結果を別々の ZMM へ出す。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_ACE;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x16_00e7);
    let tilecfg_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg);
    let tmm_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
    env.backend.state[tilecfg_off] = 2;
    let tile1 = tmm_off + 1024;
    // row2: [1, -2, 16777217, ...]。col2 は f32 への変換で丸めが効く。
    let ints = [1i32, -2, 16_777_217];
    for (c, x) in ints.iter().enumerate() {
        env.backend.state[tile1 + 2 * 64 + c * 4..tile1 + 2 * 64 + c * 4 + 4]
            .copy_from_slice(&x.to_le_bytes());
    }
    // row3: [1.5, fp32-denormal, ...]。
    let floats = [0x3fc0_0000u32, 1];
    for (c, x) in floats.iter().enumerate() {
        env.backend.state[tile1 + 3 * 64 + c * 4..tile1 + 3 * 64 + c * 4 + 4]
            .copy_from_slice(&x.to_le_bytes());
    }
    let prog: &[u8] = &[
        0x62, 0xF3, 0x7E, 0x48, 0x07, 0xC1, 0x02, // tcvtrowd2ps zmm0,tmm1,2
        0x62, 0xF3, 0x7F, 0x48, 0x07, 0xC9, 0x03, // tcvtrowps2bf16h zmm1,tmm1,3
        0x62, 0xF3, 0x7E, 0x48, 0x77, 0xD1, 0x03, // tcvtrowps2bf16l zmm2,tmm1,3
        0x62, 0xF3, 0x7C, 0x48, 0x07, 0xD9, 0x03, // tcvtrowps2phh zmm3,tmm1,3
        0x62, 0xF3, 0x7F, 0x48, 0x77, 0xE1, 0x03, // tcvtrowps2phl zmm4,tmm1,3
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
        30,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let mut lanebytes = |r: u8, lane: usize| {
        env.backend
            .get(polyisa_guest_x86::sem::zreg_ref(r, lane / 4))
            .to_le_bytes()[(lane % 4) * 4..(lane % 4) * 4 + 4]
            .try_into()
            .unwrap()
    };
    let mut u32lane = |r: u8, lane: usize| u32::from_le_bytes(lanebytes(r, lane));
    assert_eq!(u32lane(0, 0), 0x3f80_0000, "int 1");
    assert_eq!(u32lane(0, 1), 0xc000_0000, "int -2");
    assert_eq!(u32lane(0, 2), 0x4b80_0000, "int RNE");
    // 1.5 → bf16 0x3fc0。H は bits31:16、L は bits15:0。
    assert_eq!(u32lane(1, 0), 0x3fc0_0000, "bf16 high");
    assert_eq!(u32lane(2, 0), 0x0000_3fc0, "bf16 low");
    // fp32 denormal は DAZ=1 で零。bf16/fp16 とも lane1 は 0。
    assert_eq!(u32lane(1, 1), 0, "bf16 input denormal");
    assert_eq!(u32lane(4, 1), 0, "fp16 input denormal");
    // 1.5 → fp16 0x3e00。
    assert_eq!(u32lane(3, 0), 0x3e00_0000, "fp16 high");
    assert_eq!(u32lane(4, 0), 0x0000_3e00, "fp16 low");
}

#[test]
fn run64_ace_outer_products_basic() {
    // TOP4BSSD/TOP2BF16PS の rank-4/rank-2 outer product。
    // row0/col0 の代表値で整数累積と FP32 累積を確認する。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_AVX512F
        | polyisa_guest_x86::FEAT_ACE
        | polyisa_guest_x86::FEAT_ACE_V2
        | polyisa_guest_x86::FEAT_ACE_OP_FP16;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x16_00e7);
    let tilecfg_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg);
    let tmm_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
    env.backend.state[tilecfg_off] = 2;
    let tile1 = tmm_off + 1024;
    // int32 accumulator row0/col0 = 5、fp32 accumulator row1/col0 = 1.0。
    env.backend.state[tile1..tile1 + 4].copy_from_slice(&5i32.to_le_bytes());
    env.backend.state[tmm_off + 2048..tmm_off + 2052]
        .copy_from_slice(&0x3f80_0000u32.to_le_bytes());
    // TOP2PHPS 用。tile6 row0/col0=1.0、zmm1=[1.0,2.0]、
    // zmm0=[3.0,4.0] の FP16 pair。
    env.backend.state[tmm_off + 6 * 1024..tmm_off + 6 * 1024 + 4]
        .copy_from_slice(&0x3f80_0000u32.to_le_bytes());
    let scaledata_off = core::mem::offset_of!(polyisa_guest_x86::CpuState, scaledata);
    env.backend.state[scaledata_off..scaledata_off + 128].fill(0x7f);
    // zmm2 lane0: int bytes [1,2,3,4]、bf16 pair [1.0,2.0]。
    // zmm3 lane0: int bytes [5,6,7,8]、bf16 pair [3.0,4.0]。
    let z2first = 0x4000_3f80u32;
    let z3first = 0x4080_4040u32;
    for (r, first) in [(2u8, z2first), (3u8, z3first)] {
        env.backend.set(
            polyisa_guest_x86::sem::zreg_ref(r, 0),
            u128::from_le_bytes(
                first
                    .to_le_bytes()
                    .into_iter()
                    .chain([0u8; 12])
                    .collect::<Vec<u8>>()
                    .try_into()
                    .unwrap(),
            ),
        );
    }
    // int 側は同じ lane 解釈では都合が悪いので、byte 配列を直接別 lane には置かず、
    // row0/col0 の int テスト専用値を lane0 へ重ねる前に別々に実行する。
    // ここでは zmm4/5 に int 用、zmm2/3 に bf16 用を置く。
    for (r, bytes) in [(4u8, [1u8, 2, 3, 4]), (5u8, [5u8, 6, 7, 8])] {
        let mut b = [0u8; 16];
        b[..4].copy_from_slice(&bytes);
        env.backend.set(
            polyisa_guest_x86::sem::zreg_ref(r, 0),
            u128::from_le_bytes(b),
        );
    }
    for (r, first) in [(1u8, 0x4000_3c00u32), (0u8, 0x4400_4200)] {
        env.backend.set(
            polyisa_guest_x86::sem::zreg_ref(r, 0),
            u128::from_le_bytes(
                first
                    .to_le_bytes()
                    .into_iter()
                    .chain([0u8; 12])
                    .collect::<Vec<u8>>()
                    .try_into()
                    .unwrap(),
            ),
        );
    }
    for r in [6u8, 7] {
        let mut b = [0u8; 16];
        b[0] = 64; // MX INT8 の 1.0（2^-6 scale）
        env.backend.set(
            polyisa_guest_x86::sem::zreg_ref(r, 0),
            u128::from_le_bytes(b),
        );
    }
    for r in [8u8, 9] {
        let mut b = [0u8; 16];
        b[0] = 0x3c; // col0 用の BF8 1.0
        b[4] = 0x3c; // row1 用の BF8 1.0
        env.backend.set(
            polyisa_guest_x86::sem::zreg_ref(r, 0),
            u128::from_le_bytes(b),
        );
    }
    for r in [12u8, 13] {
        let mut b = [0u8; 16];
        b[0] = 1;
        env.backend.set(
            polyisa_guest_x86::sem::zreg_ref(r, 0),
            u128::from_le_bytes(b),
        );
    }
    let prog: &[u8] = &[
        // top4bssd tmm1,zmm4,zmm5。vvvv=5 なので P1 の vvvv フィールドは !5=0xa。
        0x62, 0xF2, 0x57, 0x48, 0x5E, 0xCC,
        // top2bf16ps tmm2,zmm2,zmm3。vvvv=3 なので !3=0xc。
        0x62, 0xF2, 0x66, 0x48, 0x5C, 0xD2,
        // top2phps tmm6,zmm1,zmm0。vvvv=0 なのでフィールドは 1111b。
        0x62, 0xF2, 0x7F, 0x48, 0x5C, 0xF1,
        // top4mxbssps tmm3,zmm6,zmm7,0（src2=zmm7 なので vvvv フィールドは !7=8）
        0x62, 0xF3, 0x47, 0x48, 0x8F, 0xDE, 0x00, // top4mxbf8ps tmm4,zmm8,zmm9,0
        0x62, 0xD3, 0x34, 0x48, 0x8D, 0xE0, 0x00, // top8fmxnssps tmm5,zmm12,zmm13,0
        0x62, 0xD3, 0x17, 0x48, 0x8E, 0xEC, 0x00, 0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00,
        0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall → exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        20,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        i32::from_le_bytes(env.backend.state[tile1..tile1 + 4].try_into().unwrap()),
        75,
        "5 + 1*5+2*6+3*7+4*8"
    );
    assert_eq!(
        u32::from_le_bytes(
            env.backend.state[tmm_off + 2048..tmm_off + 2052]
                .try_into()
                .unwrap()
        ),
        0x4140_0000,
        "1.0 + 1*3 + 2*4 = 12.0"
    );
    assert_eq!(
        u32::from_le_bytes(
            env.backend.state[tmm_off + 6 * 1024..tmm_off + 6 * 1024 + 4]
                .try_into()
                .unwrap()
        ),
        0x4140_0000,
        "TOP2PHPS 1.0 + 1*3 + 2*4 = 12.0"
    );
    assert_eq!(
        u32::from_le_bytes(
            env.backend.state[tmm_off + 3 * 1024..tmm_off + 3 * 1024 + 4]
                .try_into()
                .unwrap()
        ),
        0x3f80_0000,
        "MX INT8 1.0 * 1.0 with unit scales"
    );
    assert_eq!(
        u32::from_le_bytes(
            env.backend.state[tmm_off + 4 * 1024 + 64..tmm_off + 4 * 1024 + 68]
                .try_into()
                .unwrap()
        ),
        0x3f80_0000,
        "BF8 1.0 * 1.0 with unit scales"
    );
    assert_eq!(
        u32::from_le_bytes(
            env.backend.state[tmm_off + 5 * 1024..tmm_off + 5 * 1024 + 4]
                .try_into()
                .unwrap()
        ),
        0x3f80_0000,
        "MX INT4 1 * 1 with unit scales"
    );
}
