// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 符号拡張・切り詰め・幅混在比較の単体テストである。

use super::*;
use crate::chain::call_block;
use polyisa_ir::IrBackend;
use polyisa_sem::{Backend, Cmp, StateRef, W8, W32, W64};

/// `prog` を IR 解釈と生成コードで走らせて全 state を照合し、
/// さらに `check` で期待値を検証する。
fn run_both(
    prog: impl Fn(&mut IrBackend) -> Result<(), polyisa_ir::IrExit>,
    init: &[(usize, u64)],
) -> InterpBackend {
    let mut irb = IrBackend::new();
    irb.cur_pc = 0x100;
    irb.cur_next = 0x104;
    if let Err(e) = prog(&mut irb) {
        irb.abort(e);
    }
    polyisa_ir::optimize(&mut irb.ir);
    let rec = polyisa_ir::Recorded {
        entry: 0x100,
        fall: 0x104,
        ir: irb.ir,
        insns: 1,
    };
    let mut want = InterpBackend::new(128);
    let mut got = InterpBackend::new(128);
    for (off, v) in init {
        want.set(StateRef::<W64>::from_offset(*off), *v);
        got.set(StateRef::<W64>::from_offset(*off), *v);
    }
    let _ = polyisa_ir::exec(&rec.ir, &mut want, rec.fall);
    let c = backend::compile_opts(&rec, false).expect("コンパイルできる");
    let (x, _inv) = call_block(&mut got, &c, &mut None);
    assert!(matches!(x, BlockExit::Next(0x104)), "{x:?}");
    for off in [0usize, 8, 16, 24, 32, 40, 48, 56] {
        assert_eq!(
            got.get(StateRef::<W64>::from_offset(off)),
            want.get(StateRef::<W64>::from_offset(off)),
            "state[{off}] が IR 解釈とずれる",
        );
    }
    got
}

/// sext i8(-1) → W32 → zext W64 は 0xffffffff。
/// 正準形でない sext 出力（0xffffffffffffffff）がキャッシュに載ると
/// zext のキャッシュ再利用でそのまま漏れる（S3 のバグ）。
#[test]
fn sext_output_is_canonical() {
    let mut got = run_both(
        |b| {
            let a = b.get(StateRef::<W8>::from_offset(0));
            let s: polyisa_ir::IrVal = b.sext::<W8, W32>(a);
            let z = b.zext::<W32, W64>(s);
            b.set(StateRef::<W64>::from_offset(8), z);
            Ok(())
        },
        &[(0, 0xff)],
    );
    assert_eq!(got.get(StateRef::<W64>::from_offset(8)), 0xffff_ffff);
}

/// 除算インライン化のエッジケース: IR は全域定義(0 除算は商=全ビット1・
/// 剰余=被除数、MIN/-1 は wrapping)なので host の div/idiv の trap を
/// 起こさず IR の答えと一致しなければならない。
#[test]
fn div_edge_cases_match_ir() {
    // (dividend, divisor) の組を W64/W32・4 演算で網羅する。
    let cases: &[u64] = &[
        0,
        1,
        7,
        100,
        u64::from(u32::MAX),
        1u64 << 63,
        u64::MAX,
        // i64::MIN 相当
        1u64 << 63,
    ];
    for &a in cases {
        for &b in cases {
            let mut got = run_both(
                move |bb| {
                    let x = bb.get(StateRef::<W64>::from_offset(0));
                    let y = bb.get(StateRef::<W64>::from_offset(8));
                    let q = bb.udiv::<W64>(x, y);
                    bb.set(StateRef::<W64>::from_offset(16), q);
                    let r = bb.urem::<W64>(x, y);
                    bb.set(StateRef::<W64>::from_offset(24), r);
                    let sq = bb.sdiv::<W64>(x, y);
                    bb.set(StateRef::<W64>::from_offset(32), sq);
                    let sr = bb.srem::<W64>(x, y);
                    bb.set(StateRef::<W64>::from_offset(40), sr);
                    Ok(())
                },
                &[(0, a), (8, b)],
            );
            let _ = got.get(StateRef::<W64>::from_offset(16));
        }
    }
    // -1 除算・MIN/-1 の定点(符号ありで特に重要)。
    for (a, b) in [
        (100u64, u64::MAX),     // 100 / -1
        (1u64 << 63, u64::MAX), // MIN / -1
        (u64::MAX, u64::MAX),   // -1 / -1
        (0, u64::MAX),          // 0 / -1
    ] {
        run_both(
            move |bb| {
                let x = bb.get(StateRef::<W64>::from_offset(0));
                let y = bb.get(StateRef::<W64>::from_offset(8));
                let sq = bb.sdiv::<W64>(x, y);
                bb.set(StateRef::<W64>::from_offset(16), sq);
                let sr = bb.srem::<W64>(x, y);
                bb.set(StateRef::<W64>::from_offset(24), sr);
                Ok(())
            },
            &[(0, a), (8, b)],
        );
    }
    // W32 の経路も独立に打つ(32 ビット除算の正準化)。
    for (a, b) in [
        (100u64, 7u64),
        (100, 0),
        (0xffff_ffff, 1),
        (0x8000_0000, 0xffff_ffff), // i32::MIN / -1
        (7, 0),
    ] {
        run_both(
            move |bb| {
                let x = bb.get(StateRef::<W32>::from_offset(0));
                let y = bb.get(StateRef::<W32>::from_offset(8));
                let q = bb.udiv::<W32>(x, y);
                bb.set(StateRef::<W32>::from_offset(16), q);
                let r = bb.urem::<W32>(x, y);
                bb.set(StateRef::<W32>::from_offset(20), r);
                let sq = bb.sdiv::<W32>(x, y);
                bb.set(StateRef::<W32>::from_offset(24), sq);
                let sr = bb.srem::<W32>(x, y);
                bb.set(StateRef::<W32>::from_offset(28), sr);
                Ok(())
            },
            &[(0, a), (8, b)],
        );
    }
}

/// sext → そのまま W64 で観測。0xffffffffffffffff になるのが正しい。
#[test]
fn sext_to_w64_sign_extends() {
    let mut got = run_both(
        |b| {
            let a = b.get(StateRef::<W8>::from_offset(0));
            let s = b.sext::<W8, W64>(a);
            b.set(StateRef::<W64>::from_offset(8), s);
            Ok(())
        },
        &[(0, 0x80)],
    );
    assert_eq!(
        got.get(StateRef::<W64>::from_offset(8)),
        0xffff_ffff_ffff_ff80
    );
}

/// trunc W64→W32 は上位を捨てる。0x1_00000000 → 0。
#[test]
fn trunc_drops_high_bits() {
    let mut got = run_both(
        |b| {
            let a = b.get(StateRef::<W64>::from_offset(0));
            let t = b.trunc::<W64, W32>(a);
            let z = b.zext::<W32, W64>(t);
            b.set(StateRef::<W64>::from_offset(8), z);
            Ok(())
        },
        &[(0, 0x1_0000_0005)],
    );
    assert_eq!(got.get(StateRef::<W64>::from_offset(8)), 5);
}

/// W32 signed cmp: 0xffffffff は signed では -1。
/// LtS(-1, 1) は真、LtU(0xffffffff, 1) は偽。64 ビット幅で比較すると
/// どちらも逆になるので幅正確性の検出になる。
#[test]
fn signed_cmp_w32_highbit() {
    let mut got = run_both(
        |b| {
            let a = b.get(StateRef::<W32>::from_offset(0));
            let one = b.konst::<W32>(1);
            let one64 = b.konst::<W64>(1);
            let zero64 = b.konst::<W64>(0);
            let c1 = b.cmp::<W32>(Cmp::LtS, a, one);
            let z1 = b.select::<W64>(c1, one64, zero64);
            b.set(StateRef::<W64>::from_offset(8), z1);
            let c2 = b.cmp::<W32>(Cmp::LtU, a, one);
            let z2 = b.select::<W64>(c2, one64, zero64);
            b.set(StateRef::<W64>::from_offset(16), z2);
            Ok(())
        },
        &[(0, 0xffff_ffff)],
    );
    assert_eq!(got.get(StateRef::<W64>::from_offset(8)), 1, "LtS(-1,1)");
    assert_eq!(got.get(StateRef::<W64>::from_offset(16)), 0, "LtU(-1,1)");
}

/// cmp → select の連鎖。signed の大小で選ぶ値が変わる。
#[test]
fn cmp_sel_chain_signed() {
    let mut got = run_both(
        |b| {
            let a = b.get(StateRef::<W32>::from_offset(0));
            let one = b.konst::<W32>(1);
            let c = b.cmp::<W32>(Cmp::LtS, a, one);
            let tt = b.konst::<W64>(111);
            let ff = b.konst::<W64>(222);
            let s = b.select::<W64>(c, tt, ff);
            b.set(StateRef::<W64>::from_offset(8), s);
            Ok(())
        },
        &[(0, 0xffff_ffff)],
    );
    assert_eq!(got.get(StateRef::<W64>::from_offset(8)), 111);
}
