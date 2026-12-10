// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MOV/MOVZX/MOVSX/MOVSXD/LEA の 64 ビットモード decode 直接テストである。

use super::*;

const M64: u32 = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);

fn dec(bytes: &[u8]) -> MapDec {
    decode_map(bytes, M64, 0).unwrap()
}

// Covers: REQ-X86-0403 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0404 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0405 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0406 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0428 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0429 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_mov_modrm_forms() {
    for (op, insn) in [
        (0x88, Insn::MovEbGb),
        (0x89, Insn::MovEvGv),
        (0x8A, Insn::MovGbEb),
        (0x8B, Insn::MovGvEv),
    ] {
        let d = dec(&[op, 0x44, 0x24, 0x08]);
        assert_eq!(d.insn, insn);
        assert_eq!(d.len, 4);
        assert!(d.has_sib);
        assert_eq!(d.disp, 8);
    }
    let d = dec(&[0xC6, 0xC0, 0x7F]);
    assert_eq!(d.insn, Insn::MovEbIb);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm_bits, 8);
    let d = dec(&[0x48, 0xC7, 0xC0, 1, 2, 3, 4]);
    assert_eq!(d.insn, Insn::MovEvIz);
    assert_eq!(d.len, 7);
    assert_eq!(d.osize, 64);
    assert_eq!(d.imm_bits, 32);
}

// Covers: REQ-X86-0408 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0409 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0410 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0411 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0450 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_mov_moffs_forms() {
    let bytes = [0xA0, 1, 2, 3, 4, 5, 6, 7, 8];
    let d = dec(&bytes);
    assert_eq!(d.insn, Insn::MovAlOb);
    assert_eq!(d.len, 9);
    assert_eq!(d.imm_bits, 64);
    let mut b = bytes;
    b[0] = 0xA1;
    assert_eq!(dec(&b).insn, Insn::MovEaxOv);
    b[0] = 0xA2;
    assert_eq!(dec(&b).insn, Insn::MovObAl);
    b[0] = 0xA3;
    assert_eq!(dec(&b).insn, Insn::MovOvEax);
    let d = dec(&[0x67, 0xA3, 1, 2, 3, 4]);
    assert_eq!(d.insn, Insn::MovOvEax);
    assert_eq!(d.len, 6);
    assert_eq!(d.imm_bits, 32);
    let d = dec(&[0x48, 0xA1, 1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(d.len, 10);
    assert_eq!(d.imm_bits, 64);
    assert_eq!(d.osize, 64);
}

// Covers: REQ-X86-0412 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0413 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0414 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0415 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0416 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0417 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0418 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0419 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0420 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0421 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0422 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0423 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0424 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0425 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0426 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0427 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0436 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_mov_opreg_immediate_forms() {
    for x in 0..8u8 {
        let d = dec(&[0xB0 + x, 0x5A]);
        assert_eq!(d.insn, Insn::MovRbIb);
        assert_eq!(d.len, 2);
        assert_eq!(d.opcode & 7, x);
    }
    for x in 0..8u8 {
        let d = dec(&[0xB8 + x, 1, 2, 3, 4]);
        assert_eq!(d.insn, Insn::MovRvIv);
        assert_eq!(d.len, 5);
        assert_eq!(d.imm_bits, 32);
    }
    let d = dec(&[0x66, 0xB8, 1, 2]);
    assert_eq!(d.len, 4);
    assert_eq!(d.imm_bits, 16);
    let d = dec(&[0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(d.len, 10);
    assert_eq!(d.imm_bits, 64);
}

// Covers: REQ-X86-0449 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0430 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0431 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0432 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0433 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0442 in=point out=partial obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_extension_forms() {
    let d = dec(&[0x48, 0x63, 0x44, 0x24, 0x08]);
    assert_eq!(d.insn, Insn::MovsxdGvEz);
    assert_eq!(d.len, 5);
    assert!(d.has_sib);
    // 66h 付きでも同じ命令にデコードされ、operand size は 16 になる。
    let d = dec(&[0x66, 0x63, 0xC0]);
    assert_eq!(d.insn, Insn::MovsxdGvEz);
    assert_eq!(d.len, 3);
    assert_eq!(d.osize, 16);
    for (op, insn) in [
        (0xB6, Insn::MovzxGvEb),
        (0xB7, Insn::MovzxGvEw),
        (0xBE, Insn::MovsxGvEb),
        (0xBF, Insn::MovsxGvEw),
    ] {
        let d = dec(&[0x0F, op, 0xC0]);
        assert_eq!(d.insn, insn);
        assert_eq!(d.len, 3);
        assert_eq!(d.osize, 32);
    }
    let d = dec(&[0x48, 0x0F, 0xB6, 0xC0]);
    assert_eq!(d.osize, 64);
    let d = dec(&[0x66, 0x0F, 0xB6, 0xC0]);
    assert_eq!(d.osize, 16);
}

// Covers: REQ-X86-0407 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0447 in=point out=partial obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_lea_memory_only() {
    let d = dec(&[0x8D, 0x44, 0x24, 0x08]);
    assert_eq!(d.insn, Insn::LeaGvM);
    assert_eq!(d.len, 4);
    assert!(decode_map(&[0x8D, 0xC0], M64, 0).is_none());
}
