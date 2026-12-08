// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! WebAssembly バイナリの基本符号化とテキストアトム（数値・指標・型）の解析である。

use std::collections::HashMap;

use crate::sexpr::Sx;
use crate::types::{Limits, RefType, ValType};

use super::{R, err};

// ---------------------------------------------------------------------------
// LEB128 などの小さな出力器
// ---------------------------------------------------------------------------

pub(super) fn ulebs(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

pub(super) fn slebs(out: &mut Vec<u8>, mut v: i64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        let sign = b & 0x40;
        v >>= 7;
        if (v == 0 && sign == 0) || (v == -1 && sign != 0) {
            out.push(b);
            break;
        }
        b |= 0x80;
        out.push(b);
    }
}

pub(super) fn emit_name(out: &mut Vec<u8>, s: &str) {
    ulebs(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

pub(super) fn emit_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    ulebs(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

pub(super) fn emit_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    ulebs(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

pub(super) fn emit_valtype(out: &mut Vec<u8>, t: ValType) {
    out.push(match t {
        ValType::I32 => 0x7f,
        ValType::I64 => 0x7e,
        ValType::F32 => 0x7d,
        ValType::F64 => 0x7c,
        ValType::V128 => 0x7b,
        ValType::Ref(r) => r.code(),
    });
}

pub(super) fn emit_limits(out: &mut Vec<u8>, lim: &Limits) {
    match lim.max {
        None => {
            out.push(0);
            ulebs(out, u64::from(lim.min));
        }
        Some(mx) => {
            out.push(1);
            ulebs(out, u64::from(lim.min));
            ulebs(out, u64::from(mx));
        }
    }
}

// ---------------------------------------------------------------------------
// アトムの解析：数値・指標・型
// ---------------------------------------------------------------------------

/// `_` を除いた数字列を `u128` として読む（10進・16進）。
/// `_` は数字同士の間にしか置けない（spec の num 字句規則）。
fn underscores_ok(s: &str, hex: bool) -> bool {
    let b = s.as_bytes();
    for i in 0..b.len() {
        if b[i] == b'_' {
            let ok = |c: u8| {
                if hex {
                    c.is_ascii_hexdigit()
                } else {
                    c.is_ascii_digit()
                }
            };
            if i == 0 || i + 1 == b.len() || !ok(b[i - 1]) || !ok(b[i + 1]) {
                return false;
            }
        }
    }
    true
}

fn parse_int_digits(s: &str) -> R<u128> {
    let s: String = s.chars().filter(|c| *c != '_').collect();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u128::from_str_radix(hex, 16).map_err(|_| err("unknown operator"))
    } else {
        s.parse::<u128>().map_err(|_| err("unknown operator"))
    }
}

/// 符号付き整数（`+`/`-` 接頭辞を許す）。
pub(crate) fn parse_int_signed(s: &str) -> R<i128> {
    let (neg, t) = match s.strip_prefix('-') {
        Some(t) => (true, t),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    if !underscores_ok(t, t.starts_with("0x") || t.starts_with("0X")) {
        return Err(err("unknown operator"));
    }
    let v = parse_int_digits(t)? as i128;
    Ok(if neg { -v } else { v })
}

/// 16進浮動小数 `0x<mant>.<frac>p<exp>` を仮数と指数に分解する。
fn hexfloat_parts(s: &str) -> R<(u128, i64)> {
    let body = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or_else(|| err("unknown operator"))?;
    let (mant_s, exp_s) = match body.split_once(['p', 'P']) {
        Some((m, e)) => (m, e),
        None => (body, "0"),
    };
    if !underscores_ok(mant_s, true) || !underscores_ok(exp_s, false) {
        return Err(err("unknown operator"));
    }
    let e: i64 = exp_s.parse().map_err(|_| err("unknown operator"))?;
    let (ip, fp) = match mant_s.split_once('.') {
        Some((i, f)) => (i, f),
        None => (mant_s, ""),
    };
    // 少なくとも 1 つの 16 進桁が必要。
    if ip.chars().chain(fp.chars()).all(|c| c == '_') {
        return Err(err("unknown operator"));
    }
    let mut mant: u128 = 0;
    let mut dropped = 0i64;
    let mut sticky = false;
    for c in ip.chars().chain(fp.chars()) {
        if c == '_' {
            continue;
        }
        let d = c.to_digit(16).ok_or_else(|| err("unknown operator"))?;
        // u128 を超える下位桁は捨てて指数側に回し、丸め判定用の
        // sticky ビットに畳み込む。
        match mant
            .checked_mul(16)
            .and_then(|m| m.checked_add(u128::from(d)))
        {
            Some(m) => mant = m,
            None => {
                sticky |= d != 0;
                dropped += 1;
            }
        }
    }
    let frac_bits = 4 * fp.chars().filter(|c| *c != '_').count() as i64;
    // 捨てた桁は mant の 16 倍ずつだった → 指数を 4 ずつ戻す。
    // sticky は丸め判定用に最下位ビットとして残す。
    let mut e = e - frac_bits + 4 * dropped;
    if sticky || dropped > 0 {
        if let Some(m) = mant.checked_shl(1) {
            mant = m | u128::from(sticky);
            e -= 1;
        } else {
            mant |= u128::from(sticky);
        }
    }
    Ok((mant, e))
}

/// `m` を `drop` ビット捨てて roundTiesToEven する。
fn shift_round(m: u128, drop: u32) -> u128 {
    if drop == 0 {
        return m;
    }
    if drop > 128 {
        return 0;
    }
    if drop == 128 {
        // hi は 0 で、仮数全部が捨てられる。ちょうど半分（m == 2^127）は
        // タイで偶数側の 0、それより大きければ 1。
        return u128::from(m > (1u128 << 127));
    }
    let low = m & ((1u128 << drop) - 1);
    let half = 1u128 << (drop - 1);
    let mut hi = m >> drop;
    if low > half || (low == half && (hi & 1) == 1) {
        hi += 1;
    }
    hi
}

/// 値 `mant * 2^e` を IEEE 浮動小数点ビットに変換する（roundTiesToEven）。
/// `ebits`/`fbits` は指数・仮数のビット数。
fn float_bits_of(mant: u128, e: i64, ebits: u32, fbits: u32) -> u64 {
    if mant == 0 {
        return 0;
    }
    let emax = (1i64 << (ebits - 1)) - 1;
    let emin = 1 - emax;
    let msb = 127 - mant.leading_zeros() as i64; // mant の最上位ビット位置
    let mut exp2 = msb + e; // 実値の二進指数（mant が 1.xxx 相当になる指数）
    // 正規数として prec=fbits+1 桁に丸める。
    let prec = i64::from(fbits) + 1;
    let drop = (msb + 1 - prec).max(0) as u32;
    let mut m = shift_round(mant, drop);
    // 丸めで桁上がりしたら指数を上げる。
    if m >> (prec) != 0 {
        m >>= 1;
        exp2 += 1;
    }
    if exp2 > emax {
        return inf_bits(ebits);
    }
    if exp2 >= emin {
        let expf = ((exp2 + emax) as u64) << fbits;
        // 正規化：先頭の 1 を prec-1 位に揃えてから隠れビットを除く。
        let msb2 = (127 - m.leading_zeros()) as i64;
        let sh = (prec - 1 - msb2).max(0) as u32;
        let frac = ((m as u64) << sh) & ((1u64 << fbits) - 1);
        return expf | frac;
    }
    // 非正規数：値 = mant × 2^e を
    // field × 2^(emin - fbits) の形に合わせる。
    // 丸め桁上がり後の exp2 ではなく元の e を使う（桁上がりで
    // 指数が 1 増えたまま計算すると field が 1 ulp 高くなる）。
    let shift = e - emin + i64::from(fbits);
    let m2 = if shift >= 0 {
        // 非正規なので field < 2^fbits、シフト量は必ず u32 に収まる。
        mant << (shift as u32)
    } else {
        shift_round(mant, (-shift) as u32)
    };
    // 非正規の最大は 2^fbits-1。繰り上がりで最小正規数になることもある。
    if m2 >> fbits != 0 {
        return 1u64 << fbits;
    }
    (m2 as u64) & ((1u64 << fbits) - 1)
}

fn inf_bits(ebits: u32) -> u64 {
    match ebits {
        8 => 0x7f80_0000,
        _ => 0x7ff0_0000_0000_0000,
    }
}

enum NanKind {
    Canonical,
    Arith,
}

fn nan_bits(f32_bits: bool, kind: Option<NanKind>) -> u64 {
    let payload = match kind {
        None | Some(NanKind::Canonical) => 1u64 << if f32_bits { 22 } else { 51 },
        Some(NanKind::Arith) => (1u64 << if f32_bits { 22 } else { 51 }) | 1,
    };
    let exp = if f32_bits {
        0x7f80_0000u64
    } else {
        0x7ff0_0000_0000_0000u64
    };
    exp | payload
}

fn nan_payload(f32_bits: bool, p: u64) -> u64 {
    let mask = if f32_bits {
        0x007f_ffffu64
    } else {
        0x000f_ffff_ffff_ffffu64
    };
    let exp = if f32_bits {
        0x7f80_0000u64
    } else {
        0x7ff0_0000_0000_0000u64
    };
    exp | (p & mask)
}

/// 浮動小数アトム → ビット列。
pub(crate) fn parse_float_bits(s: &str, f32_bits: bool) -> R<u64> {
    let (neg, t) = match s.strip_prefix('-') {
        Some(t) => (true, t),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let sign = u64::from(neg) << if f32_bits { 31 } else { 63 };
    let hex = t.starts_with("0x") || t.starts_with("0X") || t.contains("nan:0x");
    if !underscores_ok(t, hex) {
        return Err(err("unknown operator"));
    }
    let clean: String = t.chars().filter(|c| *c != '_').collect();
    match clean.as_str() {
        "inf" => Ok(sign | inf_bits(if f32_bits { 8 } else { 11 })),
        "nan" | "nan:canonical" => Ok(sign | nan_bits(f32_bits, Some(NanKind::Canonical))),
        "nan:arithmetic" => Ok(sign | nan_bits(f32_bits, Some(NanKind::Arith))),
        _ => {
            if let Some(p) = clean.strip_prefix("nan:0x") {
                let payload = u64::from_str_radix(p, 16).map_err(|_| err("unknown operator"))?;
                let max = if f32_bits {
                    0x007f_ffffu64
                } else {
                    0x000f_ffff_ffff_ffffu64
                };
                // payload は 1..=max（0 は NaN ではなく ±inf になる）。
                if payload == 0 || payload > max {
                    return Err(err("constant out of range"));
                }
                return Ok(sign | nan_payload(f32_bits, payload));
            }
            if clean.starts_with("0x") || clean.starts_with("0X") {
                let (mant, e) = hexfloat_parts(&clean)?;
                let (eb, fb) = if f32_bits { (8, 23) } else { (11, 52) };
                let v = float_bits_of(mant, e, eb, fb);
                // 無限大へのあふれは literal の範囲外。
                if v == inf_bits(eb) {
                    return Err(err("constant out of range"));
                }
                return Ok(sign | v);
            }
            // 10進の num 形は先頭が数字。
            if !clean.starts_with(|c: char| c.is_ascii_digit()) {
                return Err(err("unknown operator"));
            }
            let f = if f32_bits {
                f64::from(clean.parse::<f32>().map_err(|_| err("unknown operator"))?)
            } else {
                clean.parse::<f64>().map_err(|_| err("unknown operator"))?
            };
            if f.is_infinite() {
                return Err(err("constant out of range"));
            }
            let bits = if f32_bits {
                u64::from((f as f32).to_bits())
            } else {
                f.to_bits()
            };
            Ok(sign | bits)
        }
    }
}

/// 任意指標アトムか（`$name` または数字始まり）。`end` などの
/// キーワードを指標と誤読しないための判定。
pub(super) fn idx_atom(sx: &Sx) -> bool {
    match sx.atom() {
        Some(a) if a.starts_with('$') => true,
        Some(a) => a
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == '+'),
        None => false,
    }
}

/// `$name` または非負整数の指標。
pub(super) fn idx_of(sx: &Sx, names: &HashMap<String, u32>, kind: &str) -> R<u32> {
    match sx {
        Sx::Atom(a) if a.starts_with('$') => names
            .get(a.as_str())
            .copied()
            .ok_or_else(|| err(&format!("unknown {kind}"))),
        Sx::Atom(a) => {
            let v = parse_int_signed(a)?;
            if v < 0 || v > i128::from(u32::MAX) {
                return Err(err(&format!("unknown {kind}")));
            }
            Ok(v as u32)
        }
        _ => Err(err(&format!("unknown {kind}"))),
    }
}

fn valtype_of(s: &str) -> Option<ValType> {
    Some(match s {
        "i32" => ValType::I32,
        "i64" => ValType::I64,
        "f32" => ValType::F32,
        "f64" => ValType::F64,
        "v128" => ValType::V128,
        "funcref" => ValType::Ref(RefType::Func),
        "externref" => ValType::Ref(RefType::Extern),
        _ => return None,
    })
}

pub(super) fn reftype_of(s: &str) -> Option<RefType> {
    match s {
        "funcref" => Some(RefType::Func),
        "externref" => Some(RefType::Extern),
        _ => None,
    }
}

/// 参照型の S 式。アトム `funcref`/`externref` とリスト形
/// `(ref ht)` / `(ref null ht)`（ht = func|extern）を受理する。
/// nullability は内部モデルに持たず Func/Extern に潰す。
/// `(ref [null] ht)` の nullability つき参照型。第2戻り値は non-null。
pub(super) fn reftype_sx_nn(sx: &Sx) -> Option<(RefType, bool)> {
    if let Some(a) = sx.atom() {
        return reftype_of(a).map(|t| (t, false));
    }
    let l = sx.list()?;
    if l.first().and_then(Sx::atom) != Some("ref") {
        return None;
    }
    let mut j = 1;
    let mut nn = true;
    if l.get(1).and_then(Sx::atom) == Some("null") {
        nn = false;
        j = 2;
    }
    match l.get(j).and_then(Sx::atom) {
        Some("func") => Some((RefType::Func, nn)),
        Some("extern") => Some((RefType::Extern, nn)),
        _ => None,
    }
}

pub(super) fn reftype_sx(sx: &Sx) -> Option<RefType> {
    reftype_sx_nn(sx).map(|(t, _)| t)
}

/// 値型の S 式。アトムに加え `(ref [null] ht)` も受理する。
/// param/result/global の型位置で使う。
pub(super) fn valtype_sx(sx: &Sx) -> Option<ValType> {
    if let Some(a) = sx.atom() {
        return valtype_of(a);
    }
    reftype_sx(sx).map(ValType::Ref)
}
