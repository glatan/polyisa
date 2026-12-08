// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 十進浮動小数点（DFP）の単体テストである。

use super::*;

#[test]
fn parse_and_print() {
    let d = Dec::parse("1.50").unwrap();
    assert_eq!(d.to_sci(), "1.50");
    let d = Dec::parse("-0.001").unwrap();
    assert_eq!(d.to_sci(), "-0.001");
    let d = Dec::parse("1E+3").unwrap();
    assert_eq!(d.to_sci(), "1E+3");
    let d = Dec::parse("12.34E-9").unwrap();
    assert_eq!(d.to_sci(), "1.234E-8");
}

#[test]
fn add_basic() {
    let ctx = Ctx::DEC64;
    let a = Dec::parse("5.75").unwrap();
    let b = Dec::parse("3.3").unwrap();
    let (r, f) = a.add(&b, &ctx);
    assert_eq!(r.to_sci(), "9.05");
    assert_eq!(f, 0);
    // ddadd011
    let a = Dec::parse("0.4444444444444446").unwrap();
    let b = Dec::parse("0.5555555555555555").unwrap();
    let (r, f) = a.add(&b, &ctx);
    assert_eq!(r.to_sci(), "1.000000000000000");
    assert_eq!(f, cond::INEXACT | cond::ROUNDED);
}

#[test]
fn div_basic() {
    let ctx = Ctx::DEC64;
    let (r, f) = Dec::parse("1")
        .unwrap()
        .div(&Dec::parse("3").unwrap(), &ctx);
    assert_eq!(r.to_sci(), "0.3333333333333333");
    assert_eq!(f, cond::INEXACT | cond::ROUNDED);
    let (r2, f2) = Dec::parse("2")
        .unwrap()
        .div(&Dec::parse("2").unwrap(), &ctx);
    assert_eq!(r2.to_sci(), "1");
    assert_eq!(f2, 0);
}

#[test]
fn encode_roundtrip() {
    for s in ["0", "1", "-1", "1234567890123456", "1.5", "-Inf", "NaN"] {
        let d = Dec::parse(s).unwrap();
        let bits = encode(FMT_D64, &d).unwrap();
        let back = decode(FMT_D64, bits);
        assert_eq!(back.to_sci(), d.to_sci(), "{s}");
    }
}

#[test]
fn encode_rejects_unrepresentable() {
    // 係数が 16 桁を超える → 上位桁を落とすのではなく None。
    let d = Dec::parse("12345678901234567").unwrap();
    assert_eq!(encode(FMT_D64, &d), None);
    // 係数が収まっても指数が範囲外なら None。
    let d = Dec::parse("1E-400").unwrap();
    assert_eq!(encode(FMT_D64, &d), None);
    let d = Dec::parse("1E+400").unwrap();
    assert_eq!(encode(FMT_D64, &d), None);
    // 境界：Etiny（係数 1、exp -398）は表現できる。
    let d = Dec::parse("1E-398").unwrap();
    assert!(encode(FMT_D64, &d).is_some());
    // NaN ペイロードが prec-1 = 15 桁を超えると None。
    let mut d = Dec::nan(false);
    d.coef = vec![1; 16];
    assert_eq!(encode(FMT_D64, &d), None);
    d.coef = vec![1; 15];
    assert!(encode(FMT_D64, &d).is_some());
}
