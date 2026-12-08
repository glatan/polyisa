// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ADD/SUB/CMP の legacy integer forms のデコード直接テストである。
//! 27 形式を 64 ビットモードで decode_map に通し、命令種・長さ・
//! 被演算子幅・ModRM/SIB/変位の消費・即値幅を確認する。
//! 期待値は仕様のオペコード表と命令項から手で組み立てた。
//! Ref: SPEC-X86-INTEL-SDM (v093)、SPEC-X86-AMD-APM (Vol.3 Rev 3.39)。

use super::*;

const M64: u32 = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);

fn dec(bytes: &[u8]) -> MapDec {
    decode_map(bytes, M64, 0).unwrap()
}

// Covers: REQ-X86-0010 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0011 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0012 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0013 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0014 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0015 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_add_forms() {
    // 00 /r: ADD Eb,Gb。mod=11 のレジスタ直接は 2 バイト。
    let d = dec(&[0x00, 0xC8]);
    assert_eq!(d.insn, Insn::AddEbGb);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    // mod=01 r/m=100 は SIB+disp8 で 4 バイト。
    let d = dec(&[0x00, 0x44, 0x24, 0x08]);
    assert_eq!(d.insn, Insn::AddEbGb);
    assert_eq!(d.len, 4);
    assert!(d.has_sib);
    assert_eq!(d.disp, 8);
    // 01 /r: ADD Ev,Gv。既定の被演算子幅は 32。
    let d = dec(&[0x01, 0xC8]);
    assert_eq!(d.insn, Insn::AddEvGv);
    assert_eq!(d.len, 2);
    assert_eq!(d.osize, 32);
    // 02 /r: ADD Gb,Eb。
    let d = dec(&[0x02, 0xC8]);
    assert_eq!(d.insn, Insn::AddGbEb);
    assert_eq!(d.len, 2);
    // 03 /r: ADD Gv,Ev。
    let d = dec(&[0x03, 0xC8]);
    assert_eq!(d.insn, Insn::AddGvEv);
    assert_eq!(d.len, 2);
    // 04 ib: ADD AL,Ib。imm8 で 2 バイト。
    let d = dec(&[0x04, 0x7F]);
    assert_eq!(d.insn, Insn::AddAlIb);
    assert_eq!(d.len, 2);
    assert!(!d.has_modrm);
    assert_eq!(d.imm, 0x7F);
    assert_eq!(d.imm_bits, 8);
    // 05 iz: ADD eAX,Iz。既定幅 32 では imm32 で 5 バイト。
    let d = dec(&[0x05, 0x78, 0x56, 0x34, 0x12]);
    assert_eq!(d.insn, Insn::AddEaxIz);
    assert_eq!(d.len, 5);
    assert_eq!(d.imm, 0x1234_5678);
    assert_eq!(d.imm_bits, 32);
}

// Covers: REQ-X86-0016 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0017 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0018 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0019 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0020 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0021 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_sub_forms() {
    let d = dec(&[0x28, 0xC8]);
    assert_eq!(d.insn, Insn::SubEbGb);
    assert_eq!(d.len, 2);
    let d = dec(&[0x29, 0xC8]);
    assert_eq!(d.insn, Insn::SubEvGv);
    assert_eq!(d.len, 2);
    assert_eq!(d.osize, 32);
    let d = dec(&[0x2A, 0xC8]);
    assert_eq!(d.insn, Insn::SubGbEb);
    assert_eq!(d.len, 2);
    let d = dec(&[0x2B, 0xC8]);
    assert_eq!(d.insn, Insn::SubGvEv);
    assert_eq!(d.len, 2);
    let d = dec(&[0x2C, 0x7F]);
    assert_eq!(d.insn, Insn::SubAlIb);
    assert_eq!(d.len, 2);
    assert_eq!(d.imm_bits, 8);
    let d = dec(&[0x2D, 0x78, 0x56, 0x34, 0x12]);
    assert_eq!(d.insn, Insn::SubEaxIz);
    assert_eq!(d.len, 5);
    assert_eq!(d.imm, 0x1234_5678);
    assert_eq!(d.imm_bits, 32);
}

// Covers: REQ-X86-0022 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0023 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0024 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0025 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0026 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0027 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_cmp_forms() {
    let d = dec(&[0x38, 0xC8]);
    assert_eq!(d.insn, Insn::CmpEbGb);
    assert_eq!(d.len, 2);
    let d = dec(&[0x39, 0xC8]);
    assert_eq!(d.insn, Insn::CmpEvGv);
    assert_eq!(d.len, 2);
    assert_eq!(d.osize, 32);
    let d = dec(&[0x3A, 0xC8]);
    assert_eq!(d.insn, Insn::CmpGbEb);
    assert_eq!(d.len, 2);
    let d = dec(&[0x3B, 0xC8]);
    assert_eq!(d.insn, Insn::CmpGvEv);
    assert_eq!(d.len, 2);
    let d = dec(&[0x3C, 0x7F]);
    assert_eq!(d.insn, Insn::CmpAlIb);
    assert_eq!(d.len, 2);
    assert_eq!(d.imm_bits, 8);
    let d = dec(&[0x3D, 0x78, 0x56, 0x34, 0x12]);
    assert_eq!(d.insn, Insn::CmpEaxIz);
    assert_eq!(d.len, 5);
    assert_eq!(d.imm, 0x1234_5678);
    assert_eq!(d.imm_bits, 32);
}

// Covers: REQ-X86-0028 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0029 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0030 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_group1_80() {
    // 80 /0 ib: ADD Eb,Ib。
    let d = dec(&[0x80, 0xC0, 0x7F]);
    assert_eq!(d.insn, Insn::AddEbIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x7F);
    assert_eq!(d.imm_bits, 8);
    // 80 /5 ib: SUB Eb,Ib。
    let d = dec(&[0x80, 0xE8, 0x7F]);
    assert_eq!(d.insn, Insn::SubEbIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm_bits, 8);
    // 80 /7 ib: CMP Eb,Ib。
    let d = dec(&[0x80, 0xF8, 0x7F]);
    assert_eq!(d.insn, Insn::CmpEbIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm_bits, 8);
}

// Covers: REQ-X86-0031 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0032 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0033 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_group1_81() {
    // 81 /0 iz: ADD Ev,Iz。既定幅では imm32。
    let d = dec(&[0x81, 0xC0, 0x78, 0x56, 0x34, 0x12]);
    assert_eq!(d.insn, Insn::AddEvIz);
    assert_eq!(d.len, 6);
    assert_eq!(d.imm, 0x1234_5678);
    assert_eq!(d.imm_bits, 32);
    // 81 /5 iz: SUB Ev,Iz。
    let d = dec(&[0x81, 0xE8, 0x78, 0x56, 0x34, 0x12]);
    assert_eq!(d.insn, Insn::SubEvIz);
    assert_eq!(d.len, 6);
    assert_eq!(d.imm_bits, 32);
    // 81 /7 iz: CMP Ev,Iz。
    let d = dec(&[0x81, 0xF8, 0x78, 0x56, 0x34, 0x12]);
    assert_eq!(d.insn, Insn::CmpEvIz);
    assert_eq!(d.len, 6);
    assert_eq!(d.imm_bits, 32);
    // 66h では imm16 になり 4 バイト。
    let d = dec(&[0x66, 0x81, 0xC0, 0x34, 0x12]);
    assert_eq!(d.insn, Insn::AddEvIz);
    assert_eq!(d.len, 5);
    assert_eq!(d.imm, 0x1234);
    assert_eq!(d.imm_bits, 16);
}

// Covers: REQ-X86-0034 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0035 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0036 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_group1_83() {
    // 83 /0 ib: ADD Ev,Ib。imm8 は実行時に符号拡張する入力で、
    // デコード上の即値幅は 8 のまま。
    let d = dec(&[0x83, 0xC0, 0x80]);
    assert_eq!(d.insn, Insn::AddEvIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x80);
    assert_eq!(d.imm_bits, 8);
    // 83 /5 ib: SUB Ev,Ib。
    let d = dec(&[0x83, 0xE8, 0x80]);
    assert_eq!(d.insn, Insn::SubEvIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm_bits, 8);
    // 83 /7 ib: CMP Ev,Ib。
    let d = dec(&[0x83, 0xF8, 0x80]);
    assert_eq!(d.insn, Insn::CmpEvIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm_bits, 8);
}

// Covers: REQ-X86-0050 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0054 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_opsize_resolution() {
    // 既定は 32。
    assert_eq!(dec(&[0x01, 0xC8]).osize, 32);
    // REX.W は 64。
    assert_eq!(dec(&[0x48, 0x01, 0xC8]).osize, 64);
    // 66h は 16。
    assert_eq!(dec(&[0x66, 0x01, 0xC8]).osize, 16);
    // REX.W は 66h より優先する。ただし REX はオペコードの直前に
    // あるときだけ効くので、66h が REX の後ろに来た並びでは
    // REX は効力を失い 16 ビットになる。
    assert_eq!(dec(&[0x66, 0x48, 0x01, 0xC8]).osize, 64);
    assert_eq!(dec(&[0x48, 0x66, 0x01, 0xC8]).osize, 16);
}

// Covers: REQ-X86-0053 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn decode_imm32_stays_32_in_width64() {
    // REX.W で被演算子幅が 64 でも即値は imm32 のまま。
    let d = dec(&[0x48, 0x05, 0xFF, 0xFF, 0xFF, 0xFF]);
    assert_eq!(d.insn, Insn::AddEaxIz);
    assert_eq!(d.osize, 64);
    assert_eq!(d.len, 6);
    assert_eq!(d.imm_bits, 32);
    let d = dec(&[0x48, 0x81, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF]);
    assert_eq!(d.insn, Insn::AddEvIz);
    assert_eq!(d.osize, 64);
    assert_eq!(d.imm_bits, 32);
}

// Covers: REQ-X86-0052 in=point out=partial obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_rex_register_extension() {
    // REX.R は ModRM reg、REX.B は r/m を拡張する。
    // 4C 01 C8: REX.WB、add %r8,%rax（reg=0+B 拡張の rm…ではなく
    // reg=1 rm=0 で REX.B が r/m 側に効く形は mod=11 で確認する）。
    let d = dec(&[0x44, 0x01, 0xC0]);
    assert_eq!(d.insn, Insn::AddEvGv);
    assert_eq!(crate::decode::reg(&d).0, 8);
    let d = dec(&[0x41, 0x01, 0xC0]);
    assert_eq!(d.insn, Insn::AddEvGv);
    assert_eq!(crate::decode::rm_reg(&d).0, 8);
    // REX.X は SIB index を拡張する。
    let d = dec(&[0x42, 0x01, 0x04, 0x40]);
    assert_eq!(d.insn, Insn::AddEvGv);
    assert!(d.has_sib);
}

// Covers: REQ-X86-0051 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
#[test]
fn decode_rex_byte_register_decode() {
    // バイト命令で REX ありのレジスタ番号 4-7 はデコード上は
    // 同じ番号だが、意味は実行時に SPL 系へ変わる。ここでは
    // REX 付きのバイト形が decode されることを確認する。
    let d = dec(&[0x40, 0x00, 0xE0]);
    assert_eq!(d.insn, Insn::AddEbGb);
    assert_ne!(d.rex, 0);
}
