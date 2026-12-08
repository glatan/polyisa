// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC の条件コード評価（算術・減算・論理・ユニット・シフト条件）である。
//!
//! 算術/加算/減算/論理/ユニット/シフト条件は
//! SPEC-PARISC-11 §5.1 Table 5-3 〜 5-7 と SPEC-PARISC-20 付録D
//! Table D-3 〜 D-15 に従う。

use polyisa_sem::{Backend, Cmp, W64};

use super::state::{and_n, bnot, bval, is_neg, is_zero, k, sext_bits};

/// 算術・論理共通の条件（do_cond）。`cf` は 4 ビットの cf 桁
/// （cf>>1 が基底条件、cf&1 が反転）。`uv` は符号なし
/// オーバーフロー（0/1 の値）、`sv` は do_*_sv の値（符号ビット
/// を見る）。使わない側は 0 を渡す。
pub(super) fn arith_cond<B: Backend>(
    b: &mut B,
    cf: u64,
    d: bool,
    res: B::V<W64>,
    uv: B::V<W64>,
    sv: B::V<W64>,
) -> B::B {
    let zero = k(b, 0);
    let c = match cf >> 1 {
        // never / TR（f=1）
        0 => {
            return if cf & 1 != 0 {
                true_cond(b)
            } else {
                false_cond(b)
            };
        }
        // = / <>
        1 => is_zero(b, res, d),
        // < / >=  ((N^V)：res^sv の符号）
        2 => {
            let t = b.xor(res, sv);
            is_neg(b, t, d)
        }
        // <= / >  ((N^V)|Z)
        3 => {
            let t = b.xor(res, sv);
            let s = is_neg(b, t, d);
            let tmp = b.select::<W64>(s, zero, res);
            is_zero(b, tmp, d)
        }
        // NUV / UV（carry が立たない / 立つ）
        4 => b.cmp(Cmp::Eq, uv, zero),
        // ZNV / VNZ（!UV | Z / UV & !Z）
        5 => {
            let z = b.cmp(Cmp::Eq, uv, zero);
            let tmp = b.select::<W64>(z, zero, res);
            is_zero(b, tmp, d)
        }
        // SV / NSV
        6 => is_neg(b, sv, d),
        // OD / EV
        _ => {
            let t = and_n(b, res, 1);
            b.cmp(Cmp::Ne, t, zero)
        }
    };
    if cf & 1 != 0 { bnot(b, c) } else { c }
}

/// 偽の条件（TCG_COND_NEVER 相当）。
pub(super) fn false_cond<B: Backend>(b: &mut B) -> B::B {
    let zero = k(b, 0);
    let one = k(b, 1);
    b.cmp(Cmp::Eq, one, zero)
}

/// 引き算の条件（do_sub_cond）。case1-5 は in1/in2 の直接比較、
/// それ以外は do_cond に回す。`res` = in1-in2。
pub(super) fn sub_cond<B: Backend>(
    b: &mut B,
    cf: u64,
    d: bool,
    res: B::V<W64>,
    in1: B::V<W64>,
    in2: B::V<W64>,
    sv: B::V<W64>,
) -> B::B {
    // 32 ビット条件は下位 32 ビットで比較する。cf>>1==2/3 は
    // 符号付き大小（<,<=）、1/4/5 は等価・符号なし大小
    // （=,<<,<<=）なので、それぞれ ext32s/ext32u で揃える。
    // Ref: SPEC-PARISC-11 §5 Table 5-3.
    let signed = matches!(cf >> 1, 2 | 3);
    let (i1, i2) = if d {
        (in1, in2)
    } else if signed {
        (sext_bits(b, in1, 32), sext_bits(b, in2, 32))
    } else {
        (and_n(b, in1, 0xffff_ffff), and_n(b, in2, 0xffff_ffff))
    };
    let (op, _) = match cf >> 1 {
        1 => (Cmp::Eq, true),  // = / <>
        2 => (Cmp::LtS, true), // < / >=
        3 => (Cmp::LeS, true), // <= / >
        4 => (Cmp::LtU, true), // << / >>=  （NUV 系は符号なし比較）
        5 => (Cmp::LeU, true), // <<= / >>
        _ => {
            // 0/6/7 は do_cond（sv を使う場合がある）。
            let zero = k(b, 0);
            return arith_cond(b, cf, d, res, zero, sv);
        }
    };
    let c = b.cmp(op, i1, i2);
    if cf & 1 != 0 { bnot(b, c) } else { c }
}

/// DS の減算側（PSW.V=1）の条件解釈。c1..c3 は被演算子比較、
/// c4/5 は DS 定義の符号なしオーバーフロー（シフトアウト桁を
/// 含む）、c6/7 は結果の sv/奇偶。`opd1` はシフト済み値、
/// `opd2` は減数 GR[r2]（どちらも下位 32 ビットを見る）。
/// Ref: SPEC-PARISC-11 §5.1（DS の条件は V に応じ減算/加算条件に
/// 類似）および Table 5-3、SPEC-PARISC-20 §7-47/付録D Table D-3.
pub(super) fn ds_sub_cond<B: Backend>(
    b: &mut B,
    cf: u64,
    res: B::V<W64>,
    opd1: B::V<W64>,
    opd2: B::V<W64>,
    uv: B::V<W64>,
    sv: B::V<W64>,
) -> B::B {
    let zero = k(b, 0);
    let c = match cf >> 1 {
        // never / TR（f=1）
        0 => {
            return if cf & 1 != 0 {
                true_cond(b)
            } else {
                false_cond(b)
            };
        }
        // =（opd1 == opd2 ⟺ 語の結果が 0）
        1 => is_zero(b, res, false),
        // < / <=（符号付き被演算子比較）
        2 | 3 => {
            let i1 = sext_bits(b, opd1, 32);
            let i2 = sext_bits(b, opd2, 32);
            if cf >> 1 == 2 {
                b.cmp(Cmp::LtS, i1, i2)
            } else {
                b.cmp(Cmp::LeS, i1, i2)
            }
        }
        // <<（UV：シフトアウト桁 | 語の borrow）
        4 => b.cmp(Cmp::Ne, uv, zero),
        // <<=（UV | 語の結果が 0）
        5 => {
            let u = b.cmp(Cmp::Ne, uv, zero);
            let u = bval(b, u);
            let z = is_zero(b, res, false);
            let z = bval(b, z);
            let t = b.or(u, z);
            b.cmp(Cmp::Ne, t, zero)
        }
        // SV
        6 => is_neg(b, sv, false),
        // OD
        _ => {
            let t = and_n(b, res, 1);
            b.cmp(Cmp::Ne, t, zero)
        }
    };
    if cf & 1 != 0 { bnot(b, c) } else { c }
}

/// 論理命令の条件。Table 5-5/D-9 で未定義の case4-6 は
/// never/tr として扱う（設計判断）。
pub(super) fn log_cond<B: Backend>(b: &mut B, cf: u64, d: bool, res: B::V<W64>) -> B::B {
    let c = match cf >> 1 {
        0 | 4 | 5 | 6 => {
            return if cf & 1 != 0 {
                true_cond(b)
            } else {
                false_cond(b)
            };
        }
        1 => is_zero(b, res, d),
        2 => is_neg(b, res, d),
        3 => {
            let zero = k(b, 0);
            if d {
                b.cmp(Cmp::LeS, res, zero)
            } else {
                let s = sext_bits(b, res, 32);
                b.cmp(Cmp::LeS, s, zero)
            }
        }
        _ => {
            let zero = k(b, 0);
            let t = and_n(b, res, 1);
            b.cmp(Cmp::Ne, t, zero)
        }
    };
    if cf & 1 != 0 { bnot(b, c) } else { c }
}

/// 真の条件。
fn true_cond<B: Backend>(b: &mut B) -> B::B {
    let zero = k(b, 0);
    b.cmp(Cmp::Eq, zero, zero)
}

/// シフト・dep/extr・movb 系の 3 ビット圧縮条件（do_sed_cond）。
pub(super) fn sed_cond<B: Backend>(b: &mut B, orig: u64, d: bool, res: B::V<W64>) -> B::B {
    let mut c = orig & 3;
    if c == 3 {
        c = 7;
    }
    let f = (orig >> 2) & 1;
    log_cond(b, c * 2 + f, d, res)
}

/// uxor 等のユニット条件（do_unit_zero_cond）。d=false では
/// case1 は未定義。
pub(super) fn unit_zero_cond<B: Backend>(b: &mut B, cf: u64, d: bool, res: B::V<W64>) -> B::B {
    let d_repl: u64 = if d { 0x0000_0001_0000_0001 } else { 1 };
    let (ones, sgns) = match cf >> 1 {
        1 => {
            // SBW/NBW：16 ビット語境界。32 ビットでは未定義。
            if d { (d_repl, d_repl << 31) } else { (0, 0) }
        }
        // SBZ/NBZ：8 ビット。
        2 => {
            let ones = d_repl.wrapping_mul(0x0101_0101);
            (ones, ones << 7)
        }
        // SHZ/NHZ：16 ビット。
        3 => {
            let ones = d_repl.wrapping_mul(0x0001_0001);
            (ones, ones << 15)
        }
        _ => (0, 0),
    };
    if ones == 0 {
        return if cf & 1 != 0 {
            true_cond(b)
        } else {
            false_cond(b)
        };
    }
    let o = k(b, ones);
    let g = k(b, sgns);
    let t = b.sub(res, o);
    let not_res = b.not(res);
    let t = b.and(t, not_res);
    let t = b.and(t, g);
    let zero = k(b, 0);
    if cf & 1 != 0 {
        b.cmp(Cmp::Eq, t, zero)
    } else {
        b.cmp(Cmp::Ne, t, zero)
    }
}

/// ユニットゼロ検出の本体。`unit` は 8/16/32 ビット。`res` の
/// unit ビット単位のいずれかが 0 なら真を返す。
/// （(res - 1) & ~res & sign トリックを各ユニットに並列適用）。
fn unit_any_zero<B: Backend>(b: &mut B, res: B::V<W64>, unit: u64, d: bool) -> B::B {
    let d_repl: u64 = if d { 0x0000_0001_0000_0001 } else { 1 };
    let (ones, sgns) = match unit {
        32 => (d_repl, d_repl << 31),
        8 => {
            let ones = d_repl.wrapping_mul(0x0101_0101);
            (ones, ones << 7)
        }
        _ => {
            let ones = d_repl.wrapping_mul(0x0001_0001);
            (ones, ones << 15)
        }
    };
    let o = k(b, ones);
    let g = k(b, sgns);
    let t = b.sub(res, o);
    let not_res = b.not(res);
    let t = b.and(t, not_res);
    let t = b.and(t, g);
    let zero = k(b, 0);
    b.cmp(Cmp::Ne, t, zero)
}

/// uaddcm/uaddcmt のユニット条件（Table 5-6/D-11/D-12）。
/// `xsum` は in1 ^ in2 ^ res（各ビット位置へのキャリーインで、
/// ユニット境界ビットがユニットのキャリーアウトを表す）。
/// `cout` は最上位ユニットのキャリーアウト（0/1）。
/// c=1 は PA 2.0 の 32 ビット語単位の条件（64 ビット時のみ）。
/// 未定義の c（0,5）は never/tr。
pub(super) fn unit_add_cond<B: Backend>(
    b: &mut B,
    cf: u64,
    d: bool,
    res: B::V<W64>,
    xsum: B::V<W64>,
    cout: B::V<W64>,
) -> B::B {
    let c = match cf >> 1 {
        // SWZ（d のみ）：32 ビット語のいずれかが 0。
        1 if d => unit_any_zero(b, res, 32, d),
        // SBZ：8 ビット単位。
        2 => unit_any_zero(b, res, 8, d),
        // SHZ：16 ビット単位。
        3 => unit_any_zero(b, res, 16, d),
        // キャリー系：ユニット境界（LSB 側 7/3/1 ビット）か最終
        // キャリーアウトのいずれかが立てば真。c=5 は dw のみ
        // （SWC）。d=false の c=5 は未定義 → never/tr。
        c @ (4..=7) => {
            let mask: u64 = match (c, d) {
                (4, true) => 0x1111_1111_1111_1110, // 4 ビット桁（16 桁中 15）
                (4, false) => 0x1111_1110,          // 4 ビット桁（8 桁中 7）
                (5, true) => 0x0000_0001_0000_0000, // 32 ビット語（2 中 1）
                (6, true) => 0x0101_0101_0101_0100, // バイト（8 中 7）
                (6, false) => 0x0101_0100,          // バイト（4 中 3）
                (7, true) => 0x0001_0001_0001_0000, // ハーフワード（4 中 3）
                (7, false) => 0x0001_0000,          // ハーフワード（2 中 1）
                _ => {
                    return if cf & 1 != 0 {
                        true_cond(b)
                    } else {
                        false_cond(b)
                    };
                }
            };
            let t = and_n(b, xsum, mask);
            let zero = k(b, 0);
            let any = b.cmp(Cmp::Ne, t, zero);
            let any = bval(b, any);
            let v = b.or(any, cout);
            b.cmp(Cmp::Ne, v, zero)
        }
        _ => {
            return if cf & 1 != 0 {
                true_cond(b)
            } else {
                false_cond(b)
            };
        }
    };
    if cf & 1 != 0 { bnot(b, c) } else { c }
}
