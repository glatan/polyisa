// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! near 制御転送・LOOP/JrCXZ・XCHG/NOP/XLAT の legacy forms のデコード直接テストである。
//! 期待値は両社の opcode 表と命令項から手で組み立てた。
//! Ref: SPEC-X86-INTEL-SDM (v093)、SPEC-X86-AMD-APM (Vol.3 Rev 3.39)。

use super::*;

const M64: u32 = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);

fn dec(bytes: &[u8]) -> MapDec {
    decode_map(bytes, M64, FEAT_I186).unwrap()
}

// Covers: REQ-X86-0248 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0249 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0250 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0251 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0252 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0253 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0254 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0255 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0256 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0257 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0258 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0259 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0260 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0261 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0262 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0263 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_jcc_rel8_forms() {
    let want = [
        Insn::JoJb,
        Insn::JnoJb,
        Insn::JbJb,
        Insn::JaeJb,
        Insn::JeJb,
        Insn::JneJb,
        Insn::JbeJb,
        Insn::JaJb,
        Insn::JsJb,
        Insn::JnsJb,
        Insn::JpJb,
        Insn::JnpJb,
        Insn::JlJb,
        Insn::JgeJb,
        Insn::JleJb,
        Insn::JgJb,
    ];
    for (i, insn) in want.iter().enumerate() {
        let d = dec(&[0x70 + i as u8, 0xFE]);
        assert_eq!(&d.insn, insn);
        assert_eq!(d.len, 2);
        assert!(!d.has_modrm);
        assert_eq!(d.rel, -2);
    }
}

// Covers: REQ-X86-0264 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0265 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0266 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0267 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0268 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0269 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0270 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0271 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0272 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0273 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0274 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0275 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0276 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0277 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0278 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0279 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_jcc_rel32_forms() {
    let want = [
        Insn::JoJz,
        Insn::JnoJz,
        Insn::JbJz,
        Insn::JaeJz,
        Insn::JeJz,
        Insn::JneJz,
        Insn::JbeJz,
        Insn::JaJz,
        Insn::JsJz,
        Insn::JnsJz,
        Insn::JpJz,
        Insn::JnpJz,
        Insn::JlJz,
        Insn::JgeJz,
        Insn::JleJz,
        Insn::JgJz,
    ];
    for (i, insn) in want.iter().enumerate() {
        let d = dec(&[0x0F, 0x80 + i as u8, 0xFC, 0xFF, 0xFF, 0xFF]);
        assert_eq!(&d.insn, insn);
        assert_eq!(d.len, 6);
        assert!(!d.has_modrm);
        assert_eq!(d.rel, -4);
    }
}

// Covers: REQ-X86-0280 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0281 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0282 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0283 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0284 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0285 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0286 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0287 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0288 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0289 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0290 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_control_flow_fixed_forms() {
    assert_eq!(dec(&[0xEB, 0xFE]).insn, Insn::JmpJb);
    assert_eq!(dec(&[0xEB, 0xFE]).len, 2);
    let d = dec(&[0xE9, 1, 0, 0, 0]);
    assert_eq!(d.insn, Insn::JmpJz);
    assert_eq!(d.len, 5);
    assert_eq!(d.rel, 1);
    let d = dec(&[0xFF, 0xE1]);
    assert_eq!(d.insn, Insn::JmpEv);
    assert_eq!(d.len, 2);
    assert!(d.has_modrm);
    let d = dec(&[0xE8, 0xFC, 0xFF, 0xFF, 0xFF]);
    assert_eq!(d.insn, Insn::CallJz);
    assert_eq!(d.len, 5);
    assert_eq!(d.rel, -4);
    let d = dec(&[0xFF, 0xD1]);
    assert_eq!(d.insn, Insn::CallEv);
    assert_eq!(d.len, 2);
    let d = dec(&[0xC2, 0x34, 0x12]);
    assert_eq!(d.insn, Insn::RetIw);
    assert_eq!(d.len, 3);
    assert_eq!(d.imm, 0x1234);
    assert_eq!(dec(&[0xC3]).insn, Insn::Ret);
    assert_eq!(dec(&[0xE0, 0xFE]).insn, Insn::LoopneJb);
    assert_eq!(dec(&[0xE1, 0xFE]).insn, Insn::LoopeJb);
    assert_eq!(dec(&[0xE2, 0xFE]).insn, Insn::LoopJb);
    assert_eq!(dec(&[0xE3, 0xFE]).insn, Insn::JcxzJb);
}

// Covers: REQ-X86-0291 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0292 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0293 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0294 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0295 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0296 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0297 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0298 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0299 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0300 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0301 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0302 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_xchg_nop_xlat_forms() {
    let d = dec(&[0x86, 0xD8]);
    assert_eq!(d.insn, Insn::XchgEbGb);
    assert_eq!(d.len, 2);
    let d = dec(&[0x48, 0x87, 0x44, 0x24, 8]);
    assert_eq!(d.insn, Insn::XchgEvGv);
    assert_eq!(d.len, 5);
    assert!(d.has_sib);
    assert_eq!(d.osize, 64);
    for op in 0x90..=0x97 {
        let d = dec(&[op]);
        assert_eq!(d.insn, Insn::XchgRvEax);
        assert_eq!(d.len, 1);
    }
    let d = dec(&[0x0F, 0x1F, 0x00]);
    assert_eq!(d.insn, Insn::NopEv);
    assert_eq!(d.len, 3);
    assert!(d.has_modrm);
    let d = dec(&[0xD7]);
    assert_eq!(d.insn, Insn::Xlat);
    assert_eq!(d.len, 1);
    assert!(!d.has_modrm);
}

// Covers: REQ-X86-0323 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0324 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0325 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0326 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0327 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0328 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0329 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0330 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0331 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0332 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0333 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0334 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0335 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0336 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0337 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0338 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0339 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0340 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0341 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0342 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0343 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0344 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0345 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0346 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn decode_stack_operation_forms() {
    let push = [
        Insn::PushRv,
        Insn::PushRv,
        Insn::PushRv,
        Insn::PushRv,
        Insn::PushRv,
        Insn::PushRv,
        Insn::PushRv,
        Insn::PushRv,
    ];
    for (i, insn) in push.iter().enumerate() {
        let d = dec(&[0x50 + i as u8]);
        assert_eq!(&d.insn, insn);
        assert_eq!(d.len, 1);
        assert!(!d.has_modrm);
    }
    let d = dec(&[0x41, 0x57]);
    assert_eq!(d.insn, Insn::PushRv);
    assert_eq!(d.rex & 1, 1);
    for op in 0x58..=0x5f {
        let d = dec(&[op]);
        assert_eq!(d.insn, Insn::PopRv);
        assert_eq!(d.len, 1);
    }
    let d = dec(&[0x68, 0xff, 0xff, 0xff, 0xff]);
    assert_eq!(d.insn, Insn::PushIz);
    assert_eq!(d.len, 5);
    assert_eq!(d.imm, 0xffff_ffff);
    let d = dec(&[0x66, 0x68, 0x34, 0x12]);
    assert_eq!(d.insn, Insn::PushIz);
    assert_eq!(d.len, 4);
    assert_eq!(d.imm, 0x1234);
    let d = dec(&[0x6a, 0x80]);
    assert_eq!(d.insn, Insn::PushIb);
    assert_eq!(d.len, 2);
    assert_eq!(d.imm, 0x80);
    let d = dec(&[0xff, 0x74, 0x24, 0x08]);
    assert_eq!(d.insn, Insn::PushEv);
    assert_eq!(d.len, 4);
    assert!(d.has_sib);
    let d = dec(&[0x8f, 0x47, 0x40]);
    assert_eq!(d.insn, Insn::PopEv);
    assert_eq!(d.len, 3);
    assert_eq!(d.modrm & 7, 7);
    assert_eq!(dec(&[0x9c]).insn, Insn::Pushf);
    assert_eq!(dec(&[0x9d]).insn, Insn::Popf);
    let d = dec(&[0xc8, 0x10, 0x00, 0x02]);
    assert_eq!(d.insn, Insn::EnterIwIb);
    assert_eq!(d.len, 4);
    assert_eq!(d.imm, 0x10);
    assert_eq!(d.imm2, 2);
    assert_eq!(dec(&[0xc9]).insn, Insn::Leave);
}
