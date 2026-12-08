// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 十進浮動小数点の文字列表現（`to_sci`・`to_eng`・`parse`）と DPD 符号化・復号である。

use crate::dpd;

use super::context::{Ctx, Dec, Kind, Rm, dtrim, parse_digits};

impl Dec {
    // ---- 文字列 ----

    /// 科学的記法の文字列（GDA の to-scientific-string）。
    #[must_use]
    pub fn to_sci(&self) -> String {
        let neg = if self.neg { "-" } else { "" };
        match self.kind {
            Kind::Inf => return format!("{neg}Infinity"),
            Kind::Qnan | Kind::Snan => {
                let s = if self.kind == Kind::Snan {
                    "sNaN"
                } else {
                    "NaN"
                };
                if !self.coef.iter().all(|&d| d == 0) {
                    let digs: String = self.coef.iter().map(|&d| (b'0' + d) as char).collect();
                    return format!("{neg}{s}{digs}");
                }
                return format!("{neg}{s}");
            }
            Kind::Finite => {}
        }
        let digs: String = self.coef.iter().map(|&d| (b'0' + d) as char).collect();
        let n = digs.len() as i32;
        let adj = self.exp + n - 1;
        let body = if self.exp <= 0 && adj >= -6 {
            // 科学的記法にしない範囲。
            if self.exp == 0 {
                digs.clone()
            } else if adj >= 0 {
                // 桁の途中に小数点。
                let int_n = (adj + 1) as usize;
                if int_n >= digs.len() {
                    format!("{}{}", digs, "0".repeat(int_n - digs.len()))
                } else {
                    format!("{}.{}", &digs[..int_n], &digs[int_n..])
                }
            } else {
                format!("0.{}{}", "0".repeat((-adj - 1) as usize), digs)
            }
        } else {
            // 科学的記法。d[.ddd]E±adj。
            if digs.len() == 1 {
                format!("{}E{}{}", digs, if adj < 0 { "-" } else { "+" }, adj.abs())
            } else {
                format!(
                    "{}.{}E{}{}",
                    &digs[..1],
                    &digs[1..],
                    if adj < 0 { "-" } else { "+" },
                    adj.abs()
                )
            }
        };
        format!("{neg}{body}")
    }

    /// 工学記法の文字列（指数は 3 の倍数）。
    #[must_use]
    pub fn to_eng(&self) -> String {
        if self.kind != Kind::Finite {
            return self.to_sci();
        }
        let neg = if self.neg { "-" } else { "" };
        let digs: String = self.coef.iter().map(|&d| (b'0' + d) as char).collect();
        let n = digs.len() as i32;
        let adj = self.exp + n - 1;
        if self.is_zero() {
            // 0：指数が -6..=0 なら素直な小数、それ以外は指数を
            // 3 の倍数に切り上げて 0.00..E±e3。
            let e = i64::from(self.exp);
            if (-6..=0).contains(&e) {
                if e == 0 {
                    return format!("{neg}0");
                }
                return format!("{neg}0.{}", "0".repeat((-e) as usize));
            }
            let r = e.rem_euclid(3);
            let e3 = e + if r == 0 { 0 } else { 3 - r };
            let z = (e3 - e) as usize;
            let mant = if z == 0 {
                "0".to_string()
            } else {
                format!("0.{}", "0".repeat(z))
            };
            return if e3 == 0 {
                format!("{neg}{mant}")
            } else {
                format!("{neg}{mant}E{}{}", if e3 < 0 { "-" } else { "+" }, e3.abs())
            };
        }
        if self.exp <= 0 && adj >= -6 {
            // to_sci と同じ非科学記法範囲。
            return self.to_sci();
        }
        // 整数部の桁数: adj mod 3 + 1（1..3）。
        let int_n = (adj.rem_euclid(3) + 1) as usize;
        let e3 = adj - adj.rem_euclid(3);
        let mut coef = digs.clone();
        if coef.len() < int_n {
            coef.push_str(&"0".repeat(int_n - coef.len()));
        }
        // 調整後の指数が 0 なら指数部は出さない（"100" 等）。
        let body = if coef.len() == int_n {
            coef
        } else {
            format!("{}.{}", &coef[..int_n], &coef[int_n..])
        };
        if e3 == 0 {
            return format!("{neg}{body}");
        }
        format!("{neg}{body}E{}{}", if e3 < 0 { "-" } else { "+" }, e3.abs())
    }

    /// 文字列の解析（GDA の to-number 構文）。受理できなければ `None`。
    /// 前後の空白は文法に含まれないので受理しない。
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let t = s;
        if t.is_empty() {
            return None;
        }
        let (neg, rest) = match t.as_bytes()[0] {
            b'-' => (true, &t[1..]),
            b'+' => (false, &t[1..]),
            _ => (false, t),
        };
        let low = rest.to_ascii_lowercase();
        if low == "inf" || low == "infinity" {
            return Some(Self::inf(neg));
        }
        if let Some(p) = low.strip_prefix("snan") {
            let mut d = Self::nan(true);
            d.neg = neg;
            if let Some(c) = parse_digits(p) {
                if !c.is_empty() {
                    d.coef = c;
                    dtrim(&mut d.coef);
                }
            } else if !p.is_empty() {
                return None;
            }
            return Some(d);
        }
        if let Some(p) = low.strip_prefix("nan") {
            let mut d = Self::nan(false);
            d.neg = neg;
            if let Some(c) = parse_digits(p) {
                if !c.is_empty() {
                    d.coef = c;
                    dtrim(&mut d.coef);
                }
            } else if !p.is_empty() {
                return None;
            }
            return Some(d);
        }
        // [digits][.digits][E[+/-]digits]
        let bytes = rest.as_bytes();
        let mut i = 0;
        let mut int_part = Vec::new();
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            int_part.push(bytes[i] - b'0');
            i += 1;
        }
        let mut frac = Vec::new();
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                frac.push(bytes[i] - b'0');
                i += 1;
            }
        }
        if int_part.is_empty() && frac.is_empty() {
            return None;
        }
        let mut exp: i64 = 0;
        if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
            i += 1;
            let mut esign = 1i64;
            if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
                if bytes[i] == b'-' {
                    esign = -1;
                }
                i += 1;
            }
            if i >= bytes.len() || !bytes[i].is_ascii_digit() {
                return None;
            }
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                exp = exp
                    .checked_mul(10)?
                    .checked_add(i64::from(bytes[i] - b'0'))?;
                if exp > 2_000_000_000 {
                    exp = 2_000_000_000; // i32 に収まる上限（後で Inf/0 に潰す）
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    break;
                }
                i += 1;
            }
            exp *= esign;
        }
        if i != bytes.len() {
            return None;
        }
        let mut coef = int_part;
        coef.extend_from_slice(&frac);
        let exp = exp
            .checked_sub(frac.len() as i64)?
            .clamp(i64::from(i32::MIN), i64::from(i32::MAX));
        let mut d = Self::finite(neg, coef, exp as i32);
        // 全桁 0 の -0 は符号を保持する。
        if neg {
            d.neg = true;
        }
        Some(d)
    }
}

// ---- DPD 符号化 ----

/// 十進浮動小数点の交換形式。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DfpFmt {
    /// 総ビット数（32/64/128）。
    pub bits: u32,
    /// 係数桁数。
    pub prec: u32,
    /// 調整済み指数の最大。
    pub emax: i32,
    /// 指数バイアス（= -etiny）。
    pub bias: i32,
    /// 組合せフィールドに入らない指数ビット数。
    pub exp_cont_bits: u32,
}

impl DfpFmt {
    /// この形式の文脈（IEEE 交換形式は clamp が有効）。
    #[must_use]
    pub const fn ctx(&self) -> Ctx {
        Ctx {
            prec: self.prec,
            emax: self.emax,
            emin: -self.emax + 1,
            rm: Rm::HalfEven,
            clamp: true,
        }
    }

    /// 係数のデクレット数（先頭桁を除く (prec-1)/3）。
    const fn declets(&self) -> u32 {
        (self.prec - 1) / 3
    }
}

/// decimal32。
pub const FMT_D32: DfpFmt = DfpFmt {
    bits: 32,
    prec: 7,
    emax: 96,
    bias: 101,
    exp_cont_bits: 6,
};

/// decimal64。
pub const FMT_D64: DfpFmt = DfpFmt {
    bits: 64,
    prec: 16,
    emax: 384,
    bias: 398,
    exp_cont_bits: 8,
};

/// decimal128。
pub const FMT_D128: DfpFmt = DfpFmt {
    bits: 128,
    prec: 34,
    emax: 6144,
    bias: 6176,
    exp_cont_bits: 12,
};

/// 値を交換形式のビット列に符号化する。
///
/// 係数の桁数が形式の精度を超える値や、指数継続フィールドに収まらない
/// 指数は表現不能なので `None` を返す（黙って上位桁や指数を落とさない）。
/// 呼び出し側は `Dec::finish` で文脈を適用してから使うこと。
#[must_use]
pub fn encode(f: DfpFmt, d: &Dec) -> Option<u128> {
    let neg_bit = u128::from(d.neg) << (f.bits - 1);
    match d.kind {
        Kind::Inf => {
            // 組合せフィールド 11110。
            Some(neg_bit | (0b11110u128 << (f.bits - 6)))
        }
        Kind::Qnan | Kind::Snan => {
            // 組合せフィールド 11111、指数継続の先頭ビットが sNaN 印。
            let mut v = neg_bit | (0b11111u128 << (f.bits - 6));
            if d.kind == Kind::Snan {
                v |= 1u128 << (f.bits - 7);
            }
            // ペイロードは係数フィールドにデクレットで収める。
            let ncoef = f.prec - 1;
            let coef = &d.coef;
            let nl = coef.len();
            if nl > ncoef as usize {
                // 収まらないペイロードは表現不能。
                return None;
            }
            let mut pad = vec![0u8; ncoef as usize - coef.len()];
            pad.extend_from_slice(coef);
            let mut bits: u128 = 0;
            for i in 0..f.declets() {
                let c0 = u16::from(pad[(i * 3) as usize]);
                let c1 = u16::from(pad[(i * 3 + 1) as usize]);
                let c2 = u16::from(pad[(i * 3 + 2) as usize]);
                let dl = dpd::bcd_to_dpd((c0 << 8) | (c1 << 4) | c2);
                bits |= u128::from(dl) << (10 * (f.declets() - 1 - i));
            }
            Some(v | bits)
        }
        Kind::Finite => {
            // 係数を prec 桁に揃える（先頭は組合せフィールド）。
            let coef = &d.coef;
            let n = coef.len();
            if n > f.prec as usize {
                // 精度を超える係数は表現不能（黙って上位桁を捨てない）。
                return None;
            }
            let mut full = vec![0u8; f.prec as usize - coef.len()];
            full.extend_from_slice(coef);
            let lead = i64::from(full[0]);
            let exp = i64::from(d.exp) + i64::from(f.bias);
            // バイアス付き指数は [0, emax+bias] に入るものだけが表現できる。
            if exp < 0 || exp > i64::from(f.emax) + i64::from(f.bias) {
                return None;
            }
            let exp = exp as u128;
            let eb = f.exp_cont_bits;
            let exp_top = (exp >> eb) & 3;
            let exp_lo = exp & ((1 << eb) - 1);
            // 組合せフィールド。
            let comb: u128 = if lead < 8 {
                (exp_top << 3) | lead as u128
            } else {
                0b11000 | (exp_top << 1) | (lead as u128 & 1)
            };
            let mut v = neg_bit | (comb << (f.bits - 6)) | (exp_lo << (f.declets() * 10));
            // 残りの係数桁をデクレットに。
            for i in 0..f.declets() {
                let c0 = u16::from(full[(1 + i * 3) as usize]);
                let c1 = u16::from(full[(2 + i * 3) as usize]);
                let c2 = u16::from(full[(3 + i * 3) as usize]);
                let dl = dpd::bcd_to_dpd((c0 << 8) | (c1 << 4) | c2);
                v |= u128::from(dl) << (10 * (f.declets() - 1 - i));
            }
            Some(v)
        }
    }
}

/// 交換形式のビット列を値に復号する。
#[must_use]
pub fn decode(f: DfpFmt, bits: u128) -> Dec {
    let neg = (bits >> (f.bits - 1)) & 1 == 1;
    let comb = ((bits >> (f.bits - 6)) & 0b11111) as u32;
    if comb == 0b11110 {
        return Dec::inf(neg);
    }
    if comb == 0b11111 {
        let sig = (bits >> (f.bits - 7)) & 1 == 1;
        // ペイロードは係数フィールドのデクレット。
        let ncoef = f.prec - 1;
        let mut coef = vec![0u8; ncoef as usize];
        for i in 0..f.declets() {
            let dl = ((bits >> (10 * (f.declets() - 1 - i))) & 0x3ff) as u16;
            let b = dpd::dpd_to_bcd(dl);
            coef[(i * 3) as usize] = (b >> 8) as u8;
            coef[(i * 3 + 1) as usize] = ((b >> 4) & 0xf) as u8;
            coef[(i * 3 + 2) as usize] = (b & 0xf) as u8;
        }
        let mut d = Dec::nan(sig);
        d.neg = neg;
        dtrim(&mut coef);
        d.coef = coef;
        return d;
    }
    // 有限値。
    let eb = f.exp_cont_bits;
    let exp_lo = (bits >> (f.declets() * 10)) & ((1 << eb) - 1);
    let (lead, exp_top): (u8, u128) = if comb >> 3 == 0b11 {
        (8 + (comb & 1) as u8, u128::from((comb >> 1) & 3))
    } else {
        ((comb & 7) as u8, u128::from((comb >> 3) & 3))
    };
    let exp = (exp_top << eb) | exp_lo;
    let mut coef = Vec::with_capacity(f.prec as usize);
    coef.push(lead);
    for i in 0..f.declets() {
        let dl = ((bits >> (10 * (f.declets() - 1 - i))) & 0x3ff) as u16;
        let b = dpd::dpd_to_bcd(dl);
        coef.push((b >> 8) as u8);
        coef.push(((b >> 4) & 0xf) as u8);
        coef.push((b & 0xf) as u8);
    }
    let mut d = Dec {
        neg,
        kind: Kind::Finite,
        coef,
        exp: (exp as i64 - i64::from(f.bias)) as i32,
    };
    dtrim(&mut d.coef);
    d
}
