// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! シフト・回転群と SHLD/SHRD の legacy forms のデコード直接テストである。
//! 期待値は両社の opcode 表と命令項から手で組み立てた。
//! Ref: SPEC-X86-INTEL-SDM (v093)、SPEC-X86-AMD-APM (Vol.3 Rev 3.39)。

use super::*;

const M64: u32 = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);

fn dec(bytes: &[u8]) -> MapDec {
    decode_map(bytes, M64, FEAT_I186).unwrap()
}

// Covers: REQ-X86-0158 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0159 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0160 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0161 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0162 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0163 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0164 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0165 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0166 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0167 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0168 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0169 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0170 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0171 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0172 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0173 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0174 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0175 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0176 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0177 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0178 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0179 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0180 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0181 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0182 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0183 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0184 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0185 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0186 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0187 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0188 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0189 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0190 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0191 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0192 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0193 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0194 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0195 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0196 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0197 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0198 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0199 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_group2_shift_rotate_forms() {
    let d = dec(&[0xC0, 0xC0, 0x21]);
    assert_eq!(d.insn, Insn::RolEbIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x21);
    assert_eq!(d.imm_bits, 8);
    assert!(d.has_modrm);
    let d = dec(&[0xC0, 0xC8, 0x21]);
    assert_eq!(d.insn, Insn::RorEbIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x21);
    assert_eq!(d.imm_bits, 8);
    assert!(d.has_modrm);
    let d = dec(&[0xC0, 0xD0, 0x21]);
    assert_eq!(d.insn, Insn::RclEbIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x21);
    assert_eq!(d.imm_bits, 8);
    assert!(d.has_modrm);
    let d = dec(&[0xC0, 0xD8, 0x21]);
    assert_eq!(d.insn, Insn::RcrEbIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x21);
    assert_eq!(d.imm_bits, 8);
    assert!(d.has_modrm);
    let d = dec(&[0xC0, 0xE0, 0x21]);
    assert_eq!(d.insn, Insn::ShlEbIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x21);
    assert_eq!(d.imm_bits, 8);
    assert!(d.has_modrm);
    let d = dec(&[0xC0, 0xE8, 0x21]);
    assert_eq!(d.insn, Insn::ShrEbIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x21);
    assert_eq!(d.imm_bits, 8);
    assert!(d.has_modrm);
    let d = dec(&[0xC0, 0xF8, 0x21]);
    assert_eq!(d.insn, Insn::SarEbIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x21);
    assert_eq!(d.imm_bits, 8);
    assert!(d.has_modrm);
    let d = dec(&[0xC1, 0xC0, 0x21]);
    assert_eq!(d.insn, Insn::RolEvIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x21);
    assert_eq!(d.imm_bits, 8);
    assert!(d.has_modrm);
    let d = dec(&[0xC1, 0xC8, 0x21]);
    assert_eq!(d.insn, Insn::RorEvIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x21);
    assert_eq!(d.imm_bits, 8);
    assert!(d.has_modrm);
    let d = dec(&[0xC1, 0xD0, 0x21]);
    assert_eq!(d.insn, Insn::RclEvIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x21);
    assert_eq!(d.imm_bits, 8);
    assert!(d.has_modrm);
    let d = dec(&[0xC1, 0xD8, 0x21]);
    assert_eq!(d.insn, Insn::RcrEvIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x21);
    assert_eq!(d.imm_bits, 8);
    assert!(d.has_modrm);
    let d = dec(&[0xC1, 0xE0, 0x21]);
    assert_eq!(d.insn, Insn::ShlEvIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x21);
    assert_eq!(d.imm_bits, 8);
    assert!(d.has_modrm);
    let d = dec(&[0xC1, 0xE8, 0x21]);
    assert_eq!(d.insn, Insn::ShrEvIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x21);
    assert_eq!(d.imm_bits, 8);
    assert!(d.has_modrm);
    let d = dec(&[0xC1, 0xF8, 0x21]);
    assert_eq!(d.insn, Insn::SarEvIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x21);
    assert_eq!(d.imm_bits, 8);
    assert!(d.has_modrm);
    let d = dec(&[0xD0, 0xC0]);
    assert_eq!(d.insn, Insn::RolEb1);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD0, 0xC8]);
    assert_eq!(d.insn, Insn::RorEb1);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD0, 0xD0]);
    assert_eq!(d.insn, Insn::RclEb1);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD0, 0xD8]);
    assert_eq!(d.insn, Insn::RcrEb1);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD0, 0xE0]);
    assert_eq!(d.insn, Insn::ShlEb1);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD0, 0xE8]);
    assert_eq!(d.insn, Insn::ShrEb1);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD0, 0xF8]);
    assert_eq!(d.insn, Insn::SarEb1);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD1, 0xC0]);
    assert_eq!(d.insn, Insn::RolEv1);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD1, 0xC8]);
    assert_eq!(d.insn, Insn::RorEv1);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD1, 0xD0]);
    assert_eq!(d.insn, Insn::RclEv1);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD1, 0xD8]);
    assert_eq!(d.insn, Insn::RcrEv1);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD1, 0xE0]);
    assert_eq!(d.insn, Insn::ShlEv1);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD1, 0xE8]);
    assert_eq!(d.insn, Insn::ShrEv1);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD1, 0xF8]);
    assert_eq!(d.insn, Insn::SarEv1);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD2, 0xC0]);
    assert_eq!(d.insn, Insn::RolEbCl);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD2, 0xC8]);
    assert_eq!(d.insn, Insn::RorEbCl);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD2, 0xD0]);
    assert_eq!(d.insn, Insn::RclEbCl);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD2, 0xD8]);
    assert_eq!(d.insn, Insn::RcrEbCl);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD2, 0xE0]);
    assert_eq!(d.insn, Insn::ShlEbCl);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD2, 0xE8]);
    assert_eq!(d.insn, Insn::ShrEbCl);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD2, 0xF8]);
    assert_eq!(d.insn, Insn::SarEbCl);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD3, 0xC0]);
    assert_eq!(d.insn, Insn::RolEvCl);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD3, 0xC8]);
    assert_eq!(d.insn, Insn::RorEvCl);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD3, 0xD0]);
    assert_eq!(d.insn, Insn::RclEvCl);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD3, 0xD8]);
    assert_eq!(d.insn, Insn::RcrEvCl);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD3, 0xE0]);
    assert_eq!(d.insn, Insn::ShlEvCl);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD3, 0xE8]);
    assert_eq!(d.insn, Insn::ShrEvCl);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xD3, 0xF8]);
    assert_eq!(d.insn, Insn::SarEvCl);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    // REX.W は Ev 形の被演算子幅を 64 にする。
    let d = dec(&[0x48, 0xD1, 0xE0]);
    assert_eq!(d.insn, Insn::ShlEv1);
    assert_eq!(d.osize, 64);
}

// Covers: REQ-X86-0200 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0201 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0202 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0203 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_shld_shrd_forms() {
    let d = dec(&[0x0F, 0xA4, 0xD8, 0x08]);
    assert_eq!(d.insn, Insn::ShldEvGvIb);
    assert_eq!(d.len, 4);
    assert_eq!(d.imm, 8);
    assert_eq!(d.imm_bits, 8);
    let d = dec(&[0x0F, 0xA5, 0xD8]);
    assert_eq!(d.insn, Insn::ShldEvGvCl);
    assert_eq!(d.len, 3);
    let d = dec(&[0x0F, 0xAC, 0xD8, 0x08]);
    assert_eq!(d.insn, Insn::ShrdEvGvIb);
    assert_eq!(d.len, 4);
    assert_eq!(d.imm, 8);
    assert_eq!(d.imm_bits, 8);
    let d = dec(&[0x0F, 0xAD, 0xD8]);
    assert_eq!(d.insn, Insn::ShrdEvGvCl);
    assert_eq!(d.len, 3);
    // REX.W は被演算子幅を 64 にし、REX.R/B は reg/rm を拡張する。
    let d = dec(&[0x4C, 0x0F, 0xA5, 0xC8]);
    assert_eq!(d.insn, Insn::ShldEvGvCl);
    assert_eq!(d.osize, 64);
}
