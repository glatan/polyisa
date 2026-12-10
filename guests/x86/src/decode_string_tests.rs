// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 文字列命令のデコード直接テストである。期待値は両社の opcode 表と命令項から手で組み立てた。
//! Ref: SPEC-X86-INTEL-SDM (v093)、SPEC-X86-AMD-APM (Vol.3 Rev 3.39)。

use super::*;

const M64: u32 = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);

fn dec(bytes: &[u8]) -> MapDec {
    decode_map(bytes, M64, FEAT_I186).unwrap()
}

// Covers: REQ-X86-0348 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0349 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0350 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0351 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0352 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0353 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0354 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0355 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0356 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0357 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_string_operation_forms() {
    let want = [
        (0xA4, Insn::MovsB),
        (0xA5, Insn::MovsV),
        (0xA6, Insn::CmpsB),
        (0xA7, Insn::CmpsV),
        (0xAA, Insn::StosB),
        (0xAB, Insn::StosV),
        (0xAC, Insn::LodsB),
        (0xAD, Insn::LodsV),
        (0xAE, Insn::ScasB),
        (0xAF, Insn::ScasV),
    ];
    for (op, insn) in want {
        let d = dec(&[op]);
        assert_eq!(d.insn, insn);
        assert_eq!(d.len, 1);
        assert!(!d.has_modrm);
        assert_eq!(d.imm_bits, 0);
    }
}

// Covers: REQ-X86-0358 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:16,32,64
// Covers: REQ-X86-0359 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0378 in=point out=partial obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_string_prefix_widths() {
    let d = dec(&[0xA5]);
    assert_eq!(d.insn, Insn::MovsV);
    assert_eq!(d.osize, 32);
    let d = dec(&[0x66, 0xA7]);
    assert_eq!(d.insn, Insn::CmpsV);
    assert_eq!(d.osize, 16);
    let d = dec(&[0x48, 0xAB]);
    assert_eq!(d.insn, Insn::StosV);
    assert_eq!(d.osize, 64);
    let d = dec(&[0x66, 0x48, 0xAD]);
    assert_eq!(d.insn, Insn::LodsV);
    assert_eq!(d.osize, 64);
    let d = dec(&[0x48, 0xA4]);
    assert_eq!(d.insn, Insn::MovsB);
    assert_eq!(d.len, 2);
    let d = dec(&[0x66, 0xAE]);
    assert_eq!(d.insn, Insn::ScasB);
    let d = dec(&[0xF3, 0xA4]);
    assert_eq!(d.insn, Insn::MovsB);
    assert_eq!(d.rep, 0xF3);
    assert_eq!(d.len, 2);
    let d = dec(&[0xF2, 0xAF]);
    assert_eq!(d.insn, Insn::ScasV);
    assert_eq!(d.rep, 0xF2);
}

// Covers: REQ-X86-0360 in=point out=partial obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_string_address_size_prefix() {
    let d = dec(&[0xA5]);
    assert_eq!(d.asize, 64);
    let d = dec(&[0x67, 0xA5]);
    assert_eq!(d.insn, Insn::MovsV);
    assert_eq!(d.asize, 32);
    assert_eq!(d.len, 2);
    let d = dec(&[0x67, 0x48, 0xA5]);
    assert_eq!(d.asize, 32);
    assert_eq!(d.osize, 64);
}
