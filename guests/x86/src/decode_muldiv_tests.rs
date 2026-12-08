// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 乗除算群（MUL・IMUL・DIV・IDIV）と符号拡張（CBW/CWDE/CDQE・CWD/CDQ/CQO）の
//! legacy forms のデコード直接テストである。各形式を 64 ビットモードで
//! decode_map に通し、命令種・長さ・被演算子幅・ModRM/SIB/変位・即値の消費を確認する。
//! 期待値は仕様のオペコード表と命令項から手で組み立てた。
//! Ref: SPEC-X86-INTEL-SDM (v093)、SPEC-X86-AMD-APM (Vol.3 Rev 3.39)。

use super::*;

const M64: u32 = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);

fn dec(bytes: &[u8]) -> MapDec {
    decode_map(bytes, M64, FEAT_I186).unwrap()
}

// Covers: REQ-X86-0221 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0222 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0223 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0224 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_group3_f6_muldiv_forms() {
    // F6 /4-/7: MUL/IMUL/DIV/IDIV Eb。mod=11 は 2 バイト、即値は続かない。
    let d = dec(&[0xF6, 0xE1]);
    assert_eq!(d.insn, Insn::MulEb);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xF6, 0xE9]);
    assert_eq!(d.insn, Insn::ImulEb);
    assert_eq!(d.len, 2);
    let d = dec(&[0xF6, 0xF1]);
    assert_eq!(d.insn, Insn::DivEb);
    assert_eq!(d.len, 2);
    let d = dec(&[0xF6, 0xF9]);
    assert_eq!(d.insn, Insn::IdivEb);
    assert_eq!(d.len, 2);
    // mod=01 r/m=100 は SIB+disp8 で 4 バイト。
    let d = dec(&[0xF6, 0x64, 0x24, 0x08]);
    assert_eq!(d.insn, Insn::MulEb);
    assert_eq!(d.len, 4);
    assert!(d.has_sib);
    assert_eq!(d.disp, 8);
}

// Covers: REQ-X86-0225 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0226 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0227 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0228 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_group3_f7_muldiv_forms() {
    // F7 /4-/7: MUL/IMUL/DIV/IDIV Ev。既定の被演算子幅は 32。
    let d = dec(&[0xF7, 0xE1]);
    assert_eq!(d.insn, Insn::MulEv);
    assert_eq!(d.len, 2);
    assert_eq!(d.osize, 32);
    let d = dec(&[0xF7, 0xE9]);
    assert_eq!(d.insn, Insn::ImulEv);
    assert_eq!(d.len, 2);
    let d = dec(&[0xF7, 0xF1]);
    assert_eq!(d.insn, Insn::DivEv);
    assert_eq!(d.len, 2);
    let d = dec(&[0xF7, 0xF9]);
    assert_eq!(d.insn, Insn::IdivEv);
    assert_eq!(d.len, 2);
    // REX.W は被演算子幅を 64 にする。
    let d = dec(&[0x48, 0xF7, 0xE1]);
    assert_eq!(d.insn, Insn::MulEv);
    assert_eq!(d.osize, 64);
    // 66h は 16 にする。
    let d = dec(&[0x66, 0xF7, 0xF1]);
    assert_eq!(d.insn, Insn::DivEv);
    assert_eq!(d.osize, 16);
}

// Covers: REQ-X86-0229 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_imul_gv_ev_form() {
    // 0F AF /r: IMUL Gv,Ev。即値は続かない。
    let d = dec(&[0x0F, 0xAF, 0xC3]);
    assert_eq!(d.insn, Insn::ImulGvEv);
    assert_eq!(d.len, 3);
    assert!(d.has_modrm);
    assert_eq!(d.osize, 32);
    // REX.W+SIB+disp8。
    let d = dec(&[0x48, 0x0F, 0xAF, 0x44, 0x24, 0x08]);
    assert_eq!(d.insn, Insn::ImulGvEv);
    assert_eq!(d.len, 6);
    assert!(d.has_sib);
    assert_eq!(d.osize, 64);
}

// Covers: REQ-X86-0230 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_imul_gv_ev_ib_form() {
    // 6B /r ib: IMUL Gv,Ev,Ib。ModRM の後に imm8 が続く。
    let d = dec(&[0x6B, 0xC3, 0x03]);
    assert_eq!(d.insn, Insn::ImulGvEvIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 3);
    assert_eq!(d.imm_bits, 8);
    // SIB+disp8 の後に imm8。
    let d = dec(&[0x6B, 0x44, 0x24, 0x08, 0xFE]);
    assert_eq!(d.insn, Insn::ImulGvEvIb);
    assert_eq!(d.len, 5);
    assert_eq!(d.imm, 0xFE);
    assert_eq!(d.imm_bits, 8);
}

// Covers: REQ-X86-0231 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_imul_gv_ev_iz_form() {
    // 69 /r id: IMUL Gv,Ev,Iz。既定幅では imm32。
    let d = dec(&[0x69, 0xC3, 0x07, 0x00, 0x00, 0x00]);
    assert_eq!(d.insn, Insn::ImulGvEvIz);
    assert_eq!(d.len, 6);
    assert_eq!(d.imm, 7);
    assert_eq!(d.imm_bits, 32);
    // 66h では imm16。
    let d = dec(&[0x66, 0x69, 0xC3, 0x07, 0x00]);
    assert_eq!(d.insn, Insn::ImulGvEvIz);
    assert_eq!(d.len, 5);
    assert_eq!(d.imm, 7);
    assert_eq!(d.imm_bits, 16);
    // REX.W でも即値は imm32 のまま。
    let d = dec(&[0x48, 0x69, 0xC3, 0x07, 0x00, 0x00, 0x00]);
    assert_eq!(d.insn, Insn::ImulGvEvIz);
    assert_eq!(d.len, 7);
    assert_eq!(d.imm_bits, 32);
    assert_eq!(d.osize, 64);
}

// Covers: REQ-X86-0232 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_cbw_cwde_cdqe_form() {
    // 98: ModRM も即値も続かない 1 バイト。既定は CWDE（幅 32）。
    let d = dec(&[0x98]);
    assert_eq!(d.insn, Insn::Cwde);
    assert_eq!(d.len, 1);
    assert!(!d.has_modrm);
    assert_eq!(d.osize, 32);
    // 66h は CBW（幅 16）、REX.W は CDQE（幅 64）。
    let d = dec(&[0x66, 0x98]);
    assert_eq!(d.insn, Insn::Cwde);
    assert_eq!(d.len, 2);
    assert_eq!(d.osize, 16);
    let d = dec(&[0x48, 0x98]);
    assert_eq!(d.insn, Insn::Cwde);
    assert_eq!(d.len, 2);
    assert_eq!(d.osize, 64);
}

// Covers: REQ-X86-0233 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_cwd_cdq_cqo_form() {
    // 99: ModRM も即値も続かない 1 バイト。既定は CDQ（幅 32）。
    let d = dec(&[0x99]);
    assert_eq!(d.insn, Insn::Cdq);
    assert_eq!(d.len, 1);
    assert!(!d.has_modrm);
    assert_eq!(d.osize, 32);
    // 66h は CWD（幅 16）、REX.W は CQO（幅 64）。
    let d = dec(&[0x66, 0x99]);
    assert_eq!(d.insn, Insn::Cdq);
    assert_eq!(d.osize, 16);
    let d = dec(&[0x48, 0x99]);
    assert_eq!(d.insn, Insn::Cdq);
    assert_eq!(d.osize, 64);
}
