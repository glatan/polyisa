// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! CMOVcc/SETcc/BT 系/BSF/BSR の 64 ビットモード decode 直接テストである。

use super::*;

const M64: u32 = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);

fn dec(bytes: &[u8]) -> MapDec {
    decode_map(bytes, M64, FEAT_CMOV).unwrap()
}

// Covers: REQ-X86-0452 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0453 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0454 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0455 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0456 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0457 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0458 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0459 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0460 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0461 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0462 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0463 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0464 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0465 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0466 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0467 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_cmovcc_forms() {
    let expected = [
        Insn::CmovjoGvEv,
        Insn::CmovjnoGvEv,
        Insn::CmovjbGvEv,
        Insn::CmovjaeGvEv,
        Insn::CmovjeGvEv,
        Insn::CmovjneGvEv,
        Insn::CmovjbeGvEv,
        Insn::CmovjaGvEv,
        Insn::CmovjsGvEv,
        Insn::CmovjnsGvEv,
        Insn::CmovjpGvEv,
        Insn::CmovjnpGvEv,
        Insn::CmovjlGvEv,
        Insn::CmovjgeGvEv,
        Insn::CmovjleGvEv,
        Insn::CmovjgGvEv,
    ];
    for (x, insn) in expected.into_iter().enumerate() {
        let d = dec(&[0x0F, 0x40 + x as u8, 0xC0]);
        assert_eq!(d.insn, insn);
        assert_eq!(d.len, 3);
        assert_eq!(d.osize, 32);
    }
    assert_eq!(dec(&[0x48, 0x0F, 0x40, 0xC0]).osize, 64);
    assert_eq!(dec(&[0x66, 0x0F, 0x40, 0xC0]).osize, 16);
}

// Covers: REQ-X86-0468 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0469 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0470 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0471 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0472 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0473 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0474 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0475 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0476 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0477 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0478 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0479 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0480 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0481 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0482 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0483 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_setcc_forms() {
    let expected = [
        Insn::SetjoEb,
        Insn::SetjnoEb,
        Insn::SetjbEb,
        Insn::SetjaeEb,
        Insn::SetjeEb,
        Insn::SetjneEb,
        Insn::SetjbeEb,
        Insn::SetjaEb,
        Insn::SetjsEb,
        Insn::SetjnsEb,
        Insn::SetjpEb,
        Insn::SetjnpEb,
        Insn::SetjlEb,
        Insn::SetjgeEb,
        Insn::SetjleEb,
        Insn::SetjgEb,
    ];
    for (x, insn) in expected.into_iter().enumerate() {
        let d = dec(&[0x0F, 0x90 + x as u8, 0xC0]);
        assert_eq!(d.insn, insn);
        assert_eq!(d.len, 3);
    }
    // ModRM.reg は使われない。reg=7 でも同じ命令にデコードされる。
    assert_eq!(dec(&[0x0F, 0x94, 0xF8]).insn, Insn::SetjeEb);
}

// Covers: REQ-X86-0484 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0485 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0486 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0487 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0488 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0489 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0490 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0491 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0492 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0493 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_bit_test_and_scan_forms() {
    for (op, insn) in [
        (0xA3, Insn::BtEvGv),
        (0xAB, Insn::BtsEvGv),
        (0xB3, Insn::BtrEvGv),
        (0xBB, Insn::BtcEvGv),
    ] {
        let d = dec(&[0x0F, op, 0xC0]);
        assert_eq!(d.insn, insn);
        assert_eq!(d.len, 3);
        assert_eq!(d.osize, 32);
    }
    for (group, insn) in [
        (4, Insn::BtEvIb),
        (5, Insn::BtsEvIb),
        (6, Insn::BtrEvIb),
        (7, Insn::BtcEvIb),
    ] {
        let d = dec(&[0x0F, 0xBA, 0xC0 | (group << 3), 0x1F]);
        assert_eq!(d.insn, insn);
        assert_eq!(d.len, 4);
        assert_eq!(d.imm_bits, 8);
    }
    assert_eq!(dec(&[0x0F, 0xBC, 0xC0]).insn, Insn::BsfGvEv);
    assert_eq!(dec(&[0x0F, 0xBD, 0xC0]).insn, Insn::BsrGvEv);
    assert_eq!(dec(&[0x48, 0x0F, 0xBC, 0xC0]).osize, 64);
    assert_eq!(dec(&[0x66, 0x0F, 0xBD, 0xC0]).osize, 16);
}
