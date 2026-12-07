// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ソフトウェア浮動小数点の単体テストである。

use super::*;

#[test]
fn zero_minus_negative_finite_is_positive() {
    let z = F32::from_bits(0);
    let n = F32::from_bits(0x88d5_1b22);
    assert_eq!(z.sub(n).0.bits(), 0x08d5_1b22);
}

#[test]
fn subnormal_input_is_normalized_before_precision_conversion() {
    let (got, flags) = F64::from_bits(1).to_f32(Rm::Rne);
    assert_eq!(got.bits(), 0);
    assert_eq!(flags, FP_NX | FP_UF);
}

#[test]
fn directed_underflow_to_normal_still_sets_uf() {
    // 最小正規数×小型正規数+最大非正規数。RUP では最小正規数へ
    // 丸め上がるが、丸め前は tiny なので NX|UF が立つ。
    let a = F32::from_bits(0x0080_0000);
    let b = F32::from_bits(0x0a1f_0529);
    let c = F32::from_bits(0x007f_ffff);
    let (got, flags) = a.fmadd_rm(b, c, Rm::Rup);
    assert_eq!(got.bits(), 0x0080_0000);
    assert_eq!(flags, FP_NX | FP_UF);
}

#[test]
fn underflow_rounded_to_normal_in_rne_does_not_set_uf() {
    // min normal から窓外の小さい値を引く。交付値は RNE で
    // min normal へ戻るため tininess はなく、NX だけが立つ。
    let a = F32::from_bits(0x0080_0000);
    let b = F32::from_bits(0xa3a7_488e);
    let c = F32::from_bits(0x0080_0000);
    let (got, flags) = a.fmadd(b, c);
    assert_eq!(got.bits(), 0x0080_0000);
    assert_eq!(flags, FP_NX);
}

#[test]
fn opposite_signed_zero_sum_is_negative_only_in_rdn() {
    let pz = F32::from_bits(0);
    let nz = F32::from_bits(0x8000_0000);
    assert_eq!(pz.add(nz).0.bits(), 0);
    assert_eq!(pz.add_rm(nz, Rm::Rdn).0.bits(), 0x8000_0000);
    assert_eq!(nz.add(nz).0.bits(), 0x8000_0000);
}

#[test]
fn exact_cancellation_is_negative_zero_in_rdn() {
    let one = F32::from_bits(0x3f80_0000);
    let minus_one = F32::from_bits(0xbf80_0000);
    assert_eq!(one.add(minus_one).0.bits(), 0);
    assert_eq!(one.add_rm(minus_one, Rm::Rdn).0.bits(), 0x8000_0000);
}

#[test]
fn directed_rounding_sees_shifted_out_subtrahend() {
    // 0xfca5ba01 + 0x5dc732fa は負の大きい値から正の小さい値を引く。
    // 小さい側は有効桁の窓外だが、RUP では負側が 0 へ近づくため 1 ulp 下がる。
    let a = F32::from_bits(0xfca5_ba01);
    let b = F32::from_bits(0x5dc7_32fa);
    let (got, flags) = a.add_rm(b, Rm::Rup);
    assert_eq!(got.bits(), 0xfca5_ba00);
    assert_eq!(flags, FP_NX);
}

#[test]
fn negative_sticky_makes_exact_half_round_down() {
    // 0x4dcb5323 + 0xc2e09f01 は、丸め前の端数が半 ulp より
    // わずかに小さい。符号つき sticky を潰すと RNE で上へ誤る。
    let a = F32::from_bits(0x4dcb_5323);
    let b = F32::from_bits(0xc2e0_9f01);
    let (got, flags) = a.add(b);
    assert_eq!(got.bits(), 0x4dcb_531f);
    assert_eq!(flags, FP_NX);
}

#[test]
fn basics() {
    assert!(F64::canonical_nan().is_nan());
    assert!(F64::inf(false).is_inf());
    assert!(F32::zero().is_zero());
    assert_eq!(
        F64::from_bits(0x3ff0_0000_0000_0000).bits(),
        0x3ff0_0000_0000_0000
    );
}

#[test]
fn one_plus_two() {
    let one = F64::from_bits(0x3ff0_0000_0000_0000);
    let two = F64::from_bits(0x4000_0000_0000_0000);
    assert_eq!(one.add(two).0.bits(), 0x4008_0000_0000_0000);
    assert_eq!(two.sub(one).0.bits(), one.bits());
    assert_eq!(one.mul(two).0.bits(), two.bits());
    assert_eq!(two.div(one).0.bits(), two.bits());
}

#[test]
fn special_values() {
    let inf = F64::inf(false);
    let ninf = F64::inf(true);
    let zero = F64::zero();
    // inf + -inf は NaN。
    assert!(inf.add(ninf).0.is_nan());
    // 0/0 は NaN。
    assert!(zero.div(zero).0.is_nan());
    // 有限/0 は無限大。
    let one = F64::from_bits(0x3ff0_0000_0000_0000);
    assert_eq!(one.div(zero).0.bits(), inf.bits());
    // 0 * inf は NaN。
    assert!(zero.mul(inf).0.is_nan());
    // -0 + -0 は -0、それ以外は +0。
    let nzero = F64::from_bits(0x8000_0000_0000_0000);
    assert_eq!(nzero.add(nzero).0.bits(), nzero.bits());
    assert_eq!(nzero.add(zero).0.bits(), zero.bits());
}

#[test]
fn f32_basic() {
    let one = F32::from_bits(0x3f80_0000);
    let two = F32::from_bits(0x4000_0000);
    assert_eq!(one.add(two).0.bits(), 0x4040_0000);
    assert_eq!(one.mul(two).0.bits(), two.bits());
}

#[test]
fn fp8_fp4_basic() {
    let one = F32::from_bits(0x3f80_0000);
    // E4M3: bias 7、1.0 は 0x38。
    let a = one.to_e4m3(Rm::Rne);
    assert_eq!(a.0.bits(), 0x38);
    assert_eq!(a.1, 0);
    assert_eq!(a.0.to_f32(Rm::Rne).0.bits(), one.bits());
    // E5M2: bias 15、1.0 は 0x3c。
    let b = one.to_e5m2(Rm::Rne);
    assert_eq!(b.0.bits(), 0x3c);
    assert_eq!(b.0.to_f32(Rm::Rne).0.bits(), one.bits());
    // E2M1: bias 1、1.0 は 0b0010。
    let c = one.to_e2m1(Rm::Rne);
    assert_eq!(c.0.bits(), 0x2);
    assert_eq!(c.0.to_f32(Rm::Rne).0.bits(), one.bits());
    // 丸め: E4M3 は仮数 3 ビット。1.0625 (0x3f880000) は 0x38 に偶数側で丸まる。
    let m = F32::from_bits(0x3f88_0000).to_e4m3(Rm::Rne);
    assert_eq!(m.0.bits(), 0x38);
    assert_eq!(m.1, FP_NX);
    // E5M2 の無限大は 0x7c。
    assert!(E5M2::from_bits(0x7c).is_inf());
    // NaN は正準 NaN に畳む。
    assert!(F32::from_bits(0x7fc0_0000).to_e4m3(Rm::Rne).0.is_nan());
}

#[test]
fn fp8_fp4_ocp_top_row() {
    // OCP: E4M3 の exp=15 は有限値（256〜448）、0x7F のみ NaN。
    assert_eq!(E4M3::from_bits(0x7e).to_f32(Rm::Rne).0.bits(), 0x43e0_0000); // 448
    assert!(E4M3::from_bits(0x7f).to_f32(Rm::Rne).0.is_nan());
    // f32 256〜448 → 0x78〜0x7E。
    assert_eq!(F32::from_bits(0x4380_0000).to_e4m3(Rm::Rne).0.bits(), 0x78); // 256
    assert_eq!(F32::from_bits(0x43e0_0000).to_e4m3(Rm::Rne).0.bits(), 0x7e); // 448
    // 448 と次の刻み 480 の中点 464 は偶数側 448 へ。超過は NaN。
    assert_eq!(F32::from_bits(0x43e8_0000).to_e4m3(Rm::Rne).0.bits(), 0x7e); // 464
    assert_eq!(F32::from_bits(0x43f0_0000).to_e4m3(Rm::Rne).0.bits(), 0x7f); // 480→NaN
    assert_eq!(F32::inf(false).to_e4m3(Rm::Rne).0.bits(), 0x7f);
    // 248 は 240/256 の中点。偶数側の 256 に寄せる。
    assert_eq!(F32::from_bits(0x4378_0000).to_e4m3(Rm::Rne).0.bits(), 0x78); // 248
    // OCP: E2M1 の 0x6=4.0・0x7=6.0。
    assert_eq!(E2M1::from_bits(0x6).to_f32(Rm::Rne).0.bits(), 0x4080_0000);
    assert_eq!(E2M1::from_bits(0x7).to_f32(Rm::Rne).0.bits(), 0x40c0_0000);
    assert_eq!(F32::from_bits(0x4080_0000).to_e2m1(Rm::Rne).0.bits(), 0x6); // 4.0
    assert_eq!(F32::from_bits(0x40c0_0000).to_e2m1(Rm::Rne).0.bits(), 0x7); // 6.0
    assert_eq!(F32::from_bits(0x40e0_0000).to_e2m1(Rm::Rne).0.bits(), 0x7); // 7.0→飽和
    // NaN は最大値 0x7 に寄せる（OCP の E2M1 に NaN はない）。
    assert_eq!(F32::from_bits(0x7fc0_0000).to_e2m1(Rm::Rne).0.bits(), 0x7);
}

#[test]
fn sqrt_cases() {
    let four = F64::from_bits(0x4010_0000_0000_0000);
    let two = F64::from_bits(0x4000_0000_0000_0000);
    assert_eq!(four.sqrt().0.bits(), two.bits());
    assert_eq!(F64::zero().sqrt().0.bits(), F64::zero().bits());
    assert!(F64::from_bits(0xbff0_0000_0000_0000).sqrt().0.is_nan());
    assert_eq!(F64::inf(false).sqrt().0.bits(), F64::inf(false).bits());
    // 2 の平方根は丸めで決まる。
    assert_eq!(two.sqrt().0.bits(), 0x3ff6_a09e_667f_3bcd);
}

#[test]
fn int_conversions() {
    let one5 = F64::from_bits(0x3ff8_0000_0000_0000);
    assert_eq!(one5.to_i64(Rm::Rne).0, 2);
    assert_eq!(one5.to_u64(Rm::Rne).0, 2);
    let neg = F64::from_bits(0xbff8_0000_0000_0000);
    assert_eq!(neg.to_i64(Rm::Rne).0, -2);
    assert_eq!(neg.to_u64(Rm::Rne).0, 0);
    // 範囲外は飽和する。
    assert_eq!(
        F64::from_bits(0x43e0_0000_0000_0000).to_i64(Rm::Rne).0,
        i64::MAX
    );
    assert_eq!(
        F64::from_bits(0xc3e0_0000_0000_0000).to_i64(Rm::Rne).0,
        i64::MIN
    );
    assert_eq!(F64::canonical_nan().to_i64(Rm::Rne).0, i64::MAX);
    assert_eq!(F64::canonical_nan().to_u64(Rm::Rne).0, u64::MAX);
    // 整数からは正確に丸める。u64::MAX は 2^64 に切り上がる。
    assert_eq!(F64::from_i64(-42, Rm::Rne).0.bits(), 0xc045_0000_0000_0000);
    assert_eq!(
        F64::from_u64(u64::MAX, Rm::Rne).0.bits(),
        0x43f0_0000_0000_0000
    );
    assert_eq!(F32::from_bits(0x3f80_0000).to_i64(Rm::Rne).0, 1);
}

#[test]
fn f32_f64_convert() {
    let one = F32::from_bits(0x3f80_0000);
    assert_eq!(one.to_f64(Rm::Rne).0.bits(), 0x3ff0_0000_0000_0000);
    let back: F32 = one.to_f64(Rm::Rne).0.to_f32(Rm::Rne).0;
    assert_eq!(back.bits(), one.bits());
    // 狭める方向は丸める。
    let third64 = F64::from_bits(0x3fd5_5555_5555_5555);
    assert_eq!(third64.to_f32(Rm::Rne).0.bits(), 0x3eaa_aaab);
}

#[test]
fn comparisons() {
    let one = F64::from_bits(0x3ff0_0000_0000_0000);
    let two = F64::from_bits(0x4000_0000_0000_0000);
    let nan = F64::canonical_nan();
    let pz = F64::zero();
    let nz = F64::from_bits(0x8000_0000_0000_0000);
    assert!(one.lt(two).0);
    assert!(!two.lt(one).0);
    assert!(one.le(one).0);
    assert!(pz.eq(nz).0);
    assert!(!nan.eq(nan).0);
    assert!(!nan.lt(one).0);
    assert!(!one.lt(nan).0);
    assert_eq!(one.fmin(two).0.bits(), one.bits());
    assert_eq!(one.fmax(two).0.bits(), two.bits());
    assert_eq!(nan.fmin(one).0.bits(), one.bits());
    assert_eq!(one.fmin(nan).0.bits(), one.bits());
    assert_eq!(pz.fmax(nz).0.bits(), pz.bits());
    assert_eq!(pz.fmin(nz).0.bits(), nz.bits());
}

/// ホストの演算との差分検査。NaN はビット比較せず、NaN 同士で一致とみなす。
fn diff_f64<F>(mut f: F, n: u32)
where
    F: FnMut(u64, u64) -> (u64, f64),
{
    let mut s = 0x1234_5678_9abc_def1u64;
    let mut next = move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    for _ in 0..n {
        // 非正規数も混ぜるためビット列から作る（指数部が 0 のものを間引かない）。
        let a = next();
        let b = next();
        let (got, want) = f(a, b);
        let want_bits = want.to_bits();
        if want.is_nan() {
            assert!(
                (got & 0x7ff0_0000_0000_0000) == 0x7ff0_0000_0000_0000
                    && got & 0x000f_ffff_ffff_ffff != 0,
                "want NaN, got {got:#x}"
            );
        } else {
            assert_eq!(got, want_bits, "a={a:#x} b={b:#x}");
        }
    }
}

#[test]
fn diff_add() {
    diff_f64(
        |a, b| {
            let r = F64::from_bits(a).add(F64::from_bits(b));
            (r.0.bits(), f64::from_bits(a) + f64::from_bits(b))
        },
        20_000,
    );
}

#[test]
fn diff_sub() {
    diff_f64(
        |a, b| {
            let r = F64::from_bits(a).sub(F64::from_bits(b));
            (r.0.bits(), f64::from_bits(a) - f64::from_bits(b))
        },
        20_000,
    );
}

#[test]
fn diff_mul() {
    diff_f64(
        |a, b| {
            let r = F64::from_bits(a).mul(F64::from_bits(b));
            (r.0.bits(), f64::from_bits(a) * f64::from_bits(b))
        },
        20_000,
    );
}

#[test]
fn diff_div() {
    diff_f64(
        |a, b| {
            let r = F64::from_bits(a).div(F64::from_bits(b));
            (r.0.bits(), f64::from_bits(a) / f64::from_bits(b))
        },
        20_000,
    );
}

/// f32 の差分検査。
fn diff_f32<F>(mut f: F, n: u32)
where
    F: FnMut(u32, u32) -> (u32, f32),
{
    let mut s = 0x9e37_79b9u64;
    let mut next = move || {
        s = s
            .wrapping_mul(0x5851_f42d_4c95_7f2d)
            .wrapping_add(0x1405_7b7e_f767_814f);
        (s >> 32) as u32
    };
    for _ in 0..n {
        let a = next();
        let b = next();
        let (got, want) = f(a, b);
        if want.is_nan() {
            assert!(
                (got & 0x7f80_0000) == 0x7f80_0000 && got & 0x007f_ffff != 0,
                "want NaN, got {got:#x}"
            );
        } else {
            assert_eq!(got, want.to_bits(), "a={a:#x} b={b:#x}");
        }
    }
}

/// 打ち消しと非正規数に偏らせた差分検査。指数差が小さく結果が小さい場合を集中的に試す。
/// 左シフトと sticky の相互作用の検証が目的である。
fn stress_cancellation() {
    let mut s = 0x243f_6a88_85a3_08d3u64;
    let mut next = move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    // 指数を emin 近傍に偏らせる。
    for _ in 0..200_000 {
        let e1 = 1 + (next() % 30);
        let e2 = 1 + (next() % 30);
        let m1 = next() & ((1 << 52) - 1);
        let m2 = next() & ((1 << 52) - 1);
        let a = (e1 << 52) | m1;
        let b = (e2 << 52) | m2;
        let r = F64::from_bits(a).add(F64::from_bits(b));
        let w = f64::from_bits(a) + f64::from_bits(b);
        assert_eq!(r.0.bits(), w.to_bits(), "add a={a:#x} b={b:#x}");
        let r = F64::from_bits(a).sub(F64::from_bits(b));
        let w = f64::from_bits(a) - f64::from_bits(b);
        assert_eq!(r.0.bits(), w.to_bits(), "sub a={a:#x} b={b:#x}");
        let r = F64::from_bits(a).mul(F64::from_bits(b));
        let w = f64::from_bits(a) * f64::from_bits(b);
        assert_eq!(r.0.bits(), w.to_bits(), "mul a={a:#x} b={b:#x}");
        let r = F64::from_bits(a).div(F64::from_bits(b));
        let w = f64::from_bits(a) / f64::from_bits(b);
        if w.is_nan() {
            assert!(r.0.is_nan(), "div nan a={a:#x} b={b:#x}");
        } else {
            assert_eq!(r.0.bits(), w.to_bits(), "div a={a:#x} b={b:#x}");
        }
    }
}

#[test]
fn diff_extra() {
    // sqrt、変換、比較、min/max の差分検査。
    let mut s = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    for _ in 0..20_000 {
        let a = next();
        let fa = f64::from_bits(a);
        let r = F64::from_bits(a).sqrt();
        let w = fa.sqrt();
        if w.is_nan() {
            assert!(r.0.is_nan(), "sqrt nan {a:#x}");
        } else {
            assert_eq!(r.0.bits(), w.to_bits(), "sqrt {a:#x}");
        }
        if fa.is_finite() && fa.abs() < 9.0e18 {
            // `as` は切り捨てなので、RNE の期待値は round_ties_even で作る。
            assert_eq!(
                F64::from_bits(a).to_i64(Rm::Rne).0,
                fa.round_ties_even() as i64,
                "to_i64 {a:#x}"
            );
            if fa >= 0.0 {
                assert_eq!(
                    F64::from_bits(a).to_u64(Rm::Rne).0,
                    fa.round_ties_even() as u64,
                    "to_u64 {a:#x}"
                );
            }
            assert_eq!(
                F64::from_bits(a).to_f32(Rm::Rne).0.bits() as u32,
                (fa as f32).to_bits(),
                "to_f32 {a:#x}"
            );
        }
        let b = next();
        let fb = f64::from_bits(b);
        assert_eq!(F64::from_bits(a).eq(F64::from_bits(b)).0, fa == fb, "eq");
        assert_eq!(
            F64::from_bits(a).lt(F64::from_bits(b)).0,
            fa < fb,
            "lt {a:#x} {b:#x}"
        );
        assert_eq!(
            F64::from_bits(a).fmin(F64::from_bits(b)).0.bits(),
            fa.min(fb).to_bits(),
            "min {a:#x} {b:#x}"
        );
        assert_eq!(
            F64::from_bits(a).fmax(F64::from_bits(b)).0.bits(),
            fa.max(fb).to_bits(),
            "max {a:#x} {b:#x}"
        );
        let c = next() as u32;
        // NaN は正規化される（RISC-V の fcvt と同じ）。それ以外は host と一致する。
        let fc = F32::from_bits(u64::from(c));
        if fc.is_nan() {
            assert!(fc.to_f64(Rm::Rne).0.is_nan(), "f32 to f64 nan {c:#x}");
        } else {
            assert_eq!(
                fc.to_f64(Rm::Rne).0.bits(),
                f64::from(f32::from_bits(c)).to_bits(),
                "f32 to f64"
            );
        }
    }
}

#[test]
fn stress() {
    stress_cancellation();
}

#[test]
fn diff_f32_all() {
    diff_f32(
        |a, b| {
            let r = F32::from_bits(u64::from(a)).add(F32::from_bits(u64::from(b)));
            (r.0.bits() as u32, f32::from_bits(a) + f32::from_bits(b))
        },
        20_000,
    );
    diff_f32(
        |a, b| {
            let r = F32::from_bits(u64::from(a)).sub(F32::from_bits(u64::from(b)));
            (r.0.bits() as u32, f32::from_bits(a) - f32::from_bits(b))
        },
        20_000,
    );
    diff_f32(
        |a, b| {
            let r = F32::from_bits(u64::from(a)).mul(F32::from_bits(u64::from(b)));
            (r.0.bits() as u32, f32::from_bits(a) * f32::from_bits(b))
        },
        20_000,
    );
    diff_f32(
        |a, b| {
            let r = F32::from_bits(u64::from(a)).div(F32::from_bits(u64::from(b)));
            (r.0.bits() as u32, f32::from_bits(a) / f32::from_bits(b))
        },
        20_000,
    );
}
