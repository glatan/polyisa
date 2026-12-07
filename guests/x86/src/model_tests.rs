// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 の CPU 状態レイアウト、モデル定義、世代ゲート、CPUID 導出の単体テストである。

use super::*;
use polyisa_guest::GuestIsa;

#[test]
fn family_name() {
    assert_eq!(X86::family(), "x86");
}

#[test]
fn state_layout_pinned() {
    assert_eq!(core::mem::offset_of!(CpuState, q), 0);
    assert_eq!(core::mem::offset_of!(CpuState, eip), 8 * 8);
    assert_eq!(core::mem::offset_of!(CpuState, eflags), 8 * 8 + 4);
    assert_eq!(core::mem::offset_of!(CpuState, x), 8 * 8 + 4 + 4);
    assert_eq!(core::mem::offset_of!(CpuState, xmm), 8 * 8 + 4 + 4 + 8 * 8);
    assert_eq!(
        core::mem::offset_of!(CpuState, fcw),
        8 * 8 + 4 + 4 + 8 * 8 + 16 * 16
    );
    assert_eq!(core::mem::offset_of!(CpuState, top), 394);
    assert_eq!(core::mem::offset_of!(CpuState, st_exp), 396);
    assert_eq!(core::mem::offset_of!(CpuState, st_sig), 416);
    assert_eq!(core::mem::offset_of!(CpuState, fs_base), 512);
    assert_eq!(core::mem::offset_of!(CpuState, gs_base), 520);
    // mxcsr（sregs 12 + fsw 2 + cpuid 544 を
    // gs_base 以降に足した位置）。
    assert_eq!(core::mem::offset_of!(CpuState, mxcsr), 1104);
    // xcr0 は末尾（rand_state・pkru の後）。
    assert_eq!(core::mem::offset_of!(CpuState, xcr0), 1160);
    assert_eq!(core::mem::offset_of!(CpuState, xcomp_supp), 1168);
    assert_eq!(core::mem::offset_of!(CpuState, xcomp_perm), 1176);
    assert_eq!(core::mem::offset_of!(CpuState, ymm_hi), 1184);
    assert_eq!(core::mem::offset_of!(CpuState, zmm_hi), 1440);
    assert_eq!(core::mem::offset_of!(CpuState, zmm16), 1952);
    assert_eq!(core::mem::offset_of!(CpuState, kmask), 2976);
    assert_eq!(core::mem::offset_of!(CpuState, x2), 3040);
    assert_eq!(core::mem::offset_of!(CpuState, tmm), 3168);
    assert_eq!(core::mem::offset_of!(CpuState, tilecfg), 3168 + 8 * 1024);
    assert_eq!(core::mem::offset_of!(CpuState, misc_enable), 11552);
    assert_eq!(core::mem::size_of::<CpuState>(), 11560);
}

#[test]
fn insn_count() {
    // 段階4の x86 最小 853 件にオペコード表の記述を足した件数。
    assert_eq!(INSNS.len(), 2946);
}

#[test]
fn cpu_models() {
    assert!(FEATURES.contains(&"i386"));
    assert!(MODELS.contains(&"generic32"));
}

#[test]
fn cpuid_leaf_regs() {
    // CPUID テーブル導出。MWAITX = 8000_0001:ECX[29]、
    // CLZERO/RDPRU = 8000_0008:EBX[0]/EBX[4]。
    let feats: std::collections::BTreeSet<String> = [
        "clzero",
        "rdpru",
        "mwaitx",
        "sha512",
        "sm3",
        "sm4",
        "raoint",
        "cmpccxadd",
        "movrs",
        "avxneconvert",
        "user_msr",
        "amx_tile",
        "amx_int8",
        "amx_bf16",
        "amx_fp16",
        "amx_complex",
        "amx_movrs",
        "amx_avx512",
        "via_padlock_rng",
        "via_padlock_rng_en",
        "apx",
        "xsave",
        "xsaveopt",
        "xsavec",
        "avx",
        "avx512f",
        "avx10",
        "avx10_2",
        "avx10_3",
        "avx10_v1_aux",
        "avx10_v2_aux",
        "avx10_bmm",
        "avx10_vpmldsabflydq",
        "amx_tile",
        "ace",
        "ace_v2",
        "ace_op_fp16",
        "ace_op_fp32",
        "ace_op_fp64",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let tbl = cpuid::derive(&feats, &Default::default());
    assert_eq!(tbl[6][0], 1, "leaf 7 max subleaf");
    assert_eq!(tbl[7][0] & 0b1111, 0b1111, "sha512/sm3/sm4/raoint");
    assert_eq!(tbl[7][0] & (1 << 7), 1 << 7, "cmpccxadd");
    assert_eq!(tbl[7][0] & (1 << 31), 1 << 31, "movrs");
    assert_eq!(tbl[7][3] & (1 << 5), 1 << 5, "avxneconvert");
    assert_eq!(tbl[7][3] & (1 << 15), 1 << 15, "user_msr");
    assert_eq!(tbl[8][0] & 0x1e_00e7, 0x1e_00e7, "leaf d xcr0 components");
    assert_eq!(tbl[8][1], 0x2b80, "leaf d xsave max size");
    assert_eq!(tbl[9], [3, 11008, 0, 0], "leaf d xsaveopt/xsavec");
    assert_eq!(tbl[11], [0x40, 0x440, 0, 0], "leaf d opmask component");
    assert_eq!(tbl[12], [0x200, 0x480, 0, 0], "leaf d zmm_hi256 component");
    assert_eq!(tbl[13], [0x400, 0x680, 0, 0], "leaf d hi16_zmm component");
    assert_eq!(tbl[14], [8, 0xa80, 0, 0], "leaf d pkru component");
    assert_eq!(tbl[15], [0x40, 0xac0, 2, 0], "leaf d xtilecfg component");
    assert_eq!(tbl[16], [0x2000, 0xb00, 2, 0], "leaf d xtiledata component");
    assert_eq!(tbl[17], [0x80, 0x3c0, 2, 0], "leaf d apx egpr component");
    assert_eq!(tbl[18][0], 2, "leaf 1d max palette");
    assert_eq!(tbl[19][0], 0x0400_2000, "leaf 1d tile geometry eax");
    assert_eq!(tbl[19][1], 0x0008_0040, "leaf 1d tile geometry ebx");
    assert_eq!(tbl[19][2], 0x10, "leaf 1d max rows");
    assert_eq!(tbl[20][1], 16 | (64 << 8), "leaf 1e tmul shape");
    assert_eq!(
        tbl[21][0] & 0x18f,
        0x18f,
        "leaf 1e amx mirrors+avx512+movrs"
    );
    // LEAF_IDS 順: index 12 = 0x8000_0001、index 13 = 0x8000_0008。
    assert_eq!(tbl[23][2] & (1 << 29), 1 << 29, "mwaitx");
    assert_eq!(tbl[24][1] & 0b1_0001, 0b1_0001, "clzero+rdpru");
    assert_eq!(tbl[24][0], 0x3020, "addr size");
    assert_eq!(tbl[25][0], 0xC000_0001, "via max leaf");
    assert_eq!(tbl[26][3] & 0xC, 0xC, "padlock present+enabled");
    assert_eq!(tbl[0][0], 0x24, "max basic leaf");
    assert_eq!(tbl[7][3] & (1 << 19), 1 << 19, "leaf7 avx10");
    assert_eq!(tbl[27], [1, 0x7_0003, 0, 0], "leaf24 avx10 version");
    assert_eq!(tbl[28], [0, 0, 0x8E, 0], "leaf24 aux bits");
    assert_eq!(tbl[29], [2 | 0x7_0000, 0, 0, 0], "leaf1d ace palette");
    assert_eq!(tbl[30], [0x80, 0x2b00, 2, 0], "leaf d scaledata component");
    assert_eq!(tbl[2], [0x21, 0x01c0_003f, 63, 0], "leaf4 l1d");
    assert_eq!(tbl[5], [0x63, 0x03c0_003f, 32767, 0], "leaf4 l3");
    assert_eq!(tbl[31], [1, 100, 24_000_000, 0], "leaf15 frequency");
    assert_eq!(tbl[32], [2400, 2400, 0, 0], "leaf16 frequency");
    assert_eq!(tbl[33], [0, 1, 0x100, 0], "leaf1f smt topology");
    assert_eq!(tbl[34], [0, 1, 0x102, 0], "leaf1f core topology");
    // フィーチャーなしではビットは立たない。
    let empty = std::collections::BTreeSet::new();
    let tbl = cpuid::derive(&empty, &Default::default());
    assert_eq!(tbl[22][2] & (1 << 29), 0);
    assert_eq!(tbl[23][1], 0);
    assert_eq!(tbl[17], [0; 4]);
    assert_eq!(tbl[29], [0; 4]);
    assert_eq!(tbl[28], [0; 4]);
    assert_eq!(tbl[26], [0; 4]);
    assert_eq!(tbl[27], [0; 4]);
    assert_eq!(tbl[28], [0; 4]);
    assert_eq!(tbl[29], [0; 4]);
}

#[test]
fn generation_gates() {
    // 世代ゲート（A0）。実モードの modes = o16/a16 = 0。
    let sel = model_feats;
    let m16 = 0u32;
    // INVD/WBINVD/INVLPG は i486 以降。386 では #UD 側。
    for op in [0x08u8, 0x09] {
        assert!(decode_map(&[0x0F, op], m16, sel("i386")).is_none());
        assert!(decode_map(&[0x0F, op], m16, sel("i486")).is_some());
    }
    // F3 0F 09 は WBNOINVD、無印・66・F2 は WBINVD。
    assert_eq!(
        decode_map(&[0xF3, 0x0F, 0x09], m16, sel("i486")).map(|d| d.insn),
        Some(Insn::Wbnoinvd)
    );
    for pfx in [&[][..], &[0x66][..], &[0xF2][..]] {
        let mut b = pfx.to_vec();
        b.extend([0x0F, 0x09]);
        assert_eq!(
            decode_map(&b, m16, sel("i486")).map(|d| d.insn),
            Some(Insn::Wbinvd)
        );
    }
    assert!(decode_map(&[0x0F, 0x01, 0x38], m16, sel("i386")).is_none());
    assert!(decode_map(&[0x0F, 0x01, 0x38], m16, sel("i486")).is_some());
    // XSTORE は enabled ビット付きの VIA/Zhaoxin PadLock RNG
    // 命令。present だけまたは通常 Intel/AMD モデルでは #UD。
    let m64 = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);
    assert!(decode_map(&[0x0F, 0xA7, 0xC0], m64, sel("x86_64")).is_none());
    assert!(decode_map(&[0x0F, 0xA7, 0xC0], m64, 0).is_none());
    let enabled = FEAT_VIA_PADLOCK_RNG_EN;
    assert_eq!(
        decode_map(&[0x0F, 0xA7, 0xC0], m64, enabled).unwrap().insn,
        Insn::Xstore
    );
    // 0F: 8088/186 では POP CS、286 以降は副表。
    assert_eq!(
        decode_map(&[0x0F], m16, sel("i8088")).map(|d| d.insn),
        Some(Insn::PopCs)
    );
    assert_eq!(
        decode_map(&[0x0F], m16, sel("i186")).map(|d| d.insn),
        Some(Insn::PopCs)
    );
    assert_eq!(
        decode_map(&[0x0F, 0x01, 0xE0], m16, sel("i286")).map(|d| d.insn),
        Some(Insn::SmswEw)
    );
    // 0x82: 8086-386EX の 0x80 別名（SST 80286/80386 実測）。
    assert!(decode_map(&[0x82, 0xC0, 0x05], m16, sel("i8088")).is_some());
    assert!(decode_map(&[0x82, 0xC0, 0x05], m16, sel("i186")).is_some());
    assert!(decode_map(&[0x82, 0xC0, 0x05], m16, sel("i286")).is_some());
    assert!(decode_map(&[0x82, 0xC0, 0x05], m16, sel("i386")).is_some());
    // 80186 系: PUSH imm / INS / OUTS / PUSHA / ENTER / BOUND。
    for prog in [
        &[0x6A, 0x05][..],
        &[0x68, 0x34, 0x12][..],
        &[0x6C][..],
        &[0x6D][..],
        &[0x6E][..],
        &[0x6F][..],
        &[0x60][..],
        &[0x61][..],
        &[0x62, 0x00][..],
        &[0xC8, 0x00, 0x00, 0x00][..],
        &[0xC9][..],
        &[0xC0, 0xC0, 0x02][..],
    ] {
        assert!(
            decode_map(prog, m16, sel("i186")).is_some(),
            "i186 で解読できない: {prog:02x?}"
        );
        assert!(
            decode_map(prog, m16, sel("i8088")).is_none(),
            "i8088 で解読してしまう: {prog:02x?}"
        );
    }
    // SMSW/LMSW は 286 実モードのみ。
    assert_eq!(
        decode_map(&[0x0F, 0x01, 0xF0], m16, sel("i286")).map(|d| d.insn),
        Some(Insn::LmswEw)
    );
    // 186 では 0F が POP CS なので副表へは落ちない。
    assert_eq!(
        decode_map(&[0x0F, 0x01, 0xE0], m16, sel("i186")).map(|d| d.insn),
        Some(Insn::PopCs)
    );
}

#[test]
fn model_defs_and_default_feats() {
    // 既定（先頭）モデルは x86_64 で、SSE4.2 までを含む。
    assert_eq!(MODEL_DEFS[0].0, "x86_64");
    assert_ne!(DEFAULT_FEATS & FEAT_SSE2, 0);
    assert_ne!(DEFAULT_FEATS & FEAT_SSE, 0);
    assert_ne!(DEFAULT_FEATS & FEAT_CPUID, 0);
    assert_ne!(DEFAULT_FEATS & FEAT_SSE4_2, 0);
    // モデル行は (名前, 親, 追加, 削除, ident) の5項。8088 は
    // POP CS と 0x82 別名の世代旗を持つ。
    let i8088 = MODEL_DEFS.iter().find(|r| r.0 == "i8088").unwrap();
    assert!(i8088.2.contains(&"pop_cs") && i8088.2.contains(&"op82"));
    // v2 は v1 を親に popcnt/cx16 を足す（ident は親から継承する）。
    let v4 = MODEL_DEFS.iter().find(|r| r.0 == "x86_64_v4").unwrap();
    assert_eq!(v4.1, "x86_64_v3");
    let v2 = MODEL_DEFS.iter().find(|r| r.0 == "x86_64_v2").unwrap();
    assert!(v2.2.contains(&"popcnt"));
    assert_eq!(
        v4.4.iter().find(|(k, _)| *k == "cpuid.family").unwrap().1,
        "6"
    );
    // ident の feature→CPUID ビット表が機能と対応する。
    assert!(IDENT_BITS.iter().any(|(f, ..)| *f == "sse2"));
    assert!(FEAT_BITS.iter().any(|(f, _)| *f == "sse4_2"));
}

#[test]
fn model_params_resolve() {
    // bsf_zero_input は全モデルで宣言値 unchanged(0)。オーバーライドは
    // 親連鎖で解決され、未知のモデル名は既定値になる。
    assert_eq!(DEFAULT_PARAMS.bsf_zero_input, 0);
    assert_eq!(model_params("x86_64").bsf_zero_input, 0);
    assert_eq!(model_params("i8088").bsf_zero_input, 0);
    assert_eq!(model_params("nope"), DEFAULT_PARAMS);
    // 既定モデルと全モデルで値が解決される（親は空でないことを前提にしない）。
    for row in MODEL_DEFS {
        let _ = model_params(row.0);
    }
}
