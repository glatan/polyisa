// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! フラグ操作命令の legacy forms のデコード直接テストである。
//! 期待値は両社の opcode 表と命令項から手で組み立てた。
//! Ref: SPEC-X86-INTEL-SDM (v093)、SPEC-X86-AMD-APM (Vol.3 Rev 3.39)。

use super::*;

const M64: u32 = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);

fn dec(bytes: &[u8]) -> MapDec {
    decode_map(bytes, M64, FEAT_I186 | FEAT_LAHF_LM).unwrap()
}

// Covers: REQ-X86-0379 in=point out=full obs=direct oracle=spec ctx=modes:64;extensions:lahf-sahf-64
// Covers: REQ-X86-0380 in=point out=full obs=direct oracle=spec ctx=modes:64;extensions:lahf-sahf-64
// Covers: REQ-X86-0381 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0382 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0383 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0384 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0385 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0395 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0396 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_flag_operation_forms() {
    let want = [
        (0x9e, Insn::Sahf),
        (0x9f, Insn::Lahf),
        (0xf5, Insn::Cmc),
        (0xf8, Insn::Clc),
        (0xf9, Insn::Stc),
        (0xfa, Insn::Cli),
        (0xfb, Insn::Sti),
        (0xfc, Insn::Cld),
        (0xfd, Insn::Std),
    ];
    for (op, insn) in want {
        let d = dec(&[op]);
        assert_eq!(d.insn, insn);
        assert_eq!(d.len, 1);
        assert!(!d.has_modrm);
    }
}

// Covers: REQ-X86-0394 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn decode_lahf_sahf_feature_gate() {
    assert!(decode_map(&[0x9e], M64, FEAT_I186).is_none());
    assert!(decode_map(&[0x9f], M64, FEAT_I186).is_none());
    assert!(decode_map(&[0x9e], M64, FEAT_I186 | FEAT_LAHF_LM).is_some());
    assert!(decode_map(&[0x9f], M64, FEAT_I186 | FEAT_LAHF_LM).is_some());
}
