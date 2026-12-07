// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 二進浮動小数点と整数・他精度形式（FP16/BF16/FP8/FP4 を含む）との相互変換である。

use crate::bigint::bitlen_u128;
use crate::round::{expand, finish, normalize_window, shr_jam};
use crate::{BF16, Binary, E2M1, E4M3, E5M2, F16, F32, F64, FP_NV, FP_NX, Rm};

impl<const E: u32, const M: u32> Binary<E, M> {
    /// 符号つき 32 ビット整数に変換する。範囲外は飽和し NV を立てる。
    #[must_use]
    pub fn to_i32(self, rm: Rm) -> (i32, u8) {
        if self.is_nan() {
            return (i32::MAX, FP_NV);
        }
        let (neg, exp, frac) = self.decode();
        if self.is_inf() {
            return (if neg { i32::MIN } else { i32::MAX }, FP_NV);
        }
        if self.is_zero() {
            return (0, 0);
        }
        let (ue, m) = expand(exp, frac, M, Self::bias());
        let e = ue - M as i64;
        let (v, f) = to_int_signed(neg, m, e, 32, rm);
        (v as i32, f)
    }

    /// 符号なし 32 ビット整数に変換する。範囲外は飽和し NV を立てる。
    #[must_use]
    pub fn to_u32(self, rm: Rm) -> (u32, u8) {
        if self.is_nan() {
            return (u32::MAX, FP_NV);
        }
        let (neg, exp, frac) = self.decode();
        if self.is_inf() {
            return (if neg { 0 } else { u32::MAX }, FP_NV);
        }
        if self.is_zero() {
            return (0, 0);
        }
        if neg {
            // 負の有限値：丸めて0になればNX、そうでなければNVで0を返す。
            let (ue, m) = expand(exp, frac, M, Self::bias());
            let e = ue - M as i64;
            let (sv, sf) = to_int_signed(true, m, e, 32, rm);
            if sv == 0 {
                return (0, sf);
            }
            return (0, FP_NV);
        }
        let (ue, m) = expand(exp, frac, M, Self::bias());
        let e = ue - M as i64;
        let (v, f) = to_int_unsigned(m, e, 32, rm);
        (v as u32, f)
    }

    /// 符号つき 64 ビット整数に変換する。範囲外は飽和し NV を立てる。
    /// 丸めで値が変われば NX を立てる。
    #[must_use]
    pub fn to_i64(self, rm: Rm) -> (i64, u8) {
        if self.is_nan() {
            return (i64::MAX, FP_NV);
        }
        let (neg, exp, frac) = self.decode();
        if self.is_inf() {
            return (if neg { i64::MIN } else { i64::MAX }, FP_NV);
        }
        if self.is_zero() {
            return (0, 0);
        }
        let (ue, m) = expand(exp, frac, M, Self::bias());
        // 値 = m * 2^(ue-M)。整数部と端数に分ける。
        let e = ue - M as i64;
        let (v, f) = to_int_signed(neg, m, e, 64, rm);
        (v as i64, f)
    }

    /// 符号なし 64 ビット整数に変換する。範囲外は飽和し NV を立てる。
    /// 負は 0 になる。丸めで値が変われば NX を立てる。
    #[must_use]
    pub fn to_u64(self, rm: Rm) -> (u64, u8) {
        if self.is_nan() {
            return (u64::MAX, FP_NV);
        }
        let (neg, exp, frac) = self.decode();
        if self.is_inf() {
            return (if neg { 0 } else { u64::MAX }, FP_NV);
        }
        if self.is_zero() {
            return (0, 0);
        }
        if neg {
            let (ue, m) = expand(exp, frac, M, Self::bias());
            let e = ue - M as i64;
            let (sv, sf) = to_int_signed(true, m, e, 64, rm);
            if sv == 0 {
                return (0, sf);
            }
            return (0, FP_NV);
        }
        let (ue, m) = expand(exp, frac, M, Self::bias());
        let e = ue - M as i64;
        to_int_unsigned(m, e, 64, rm)
    }

    /// 符号つき 64 ビット整数から変換する。
    #[must_use]
    pub fn from_i64(v: i64, rm: Rm) -> (Self, u8) {
        let neg = v < 0;
        from_mag(neg, v.unsigned_abs() as u128, rm)
    }

    /// 符号なし 64 ビット整数から変換する。
    #[must_use]
    pub fn from_u64(v: u64, rm: Rm) -> (Self, u8) {
        from_mag(false, u128::from(v), rm)
    }
}

/// 符号つき整数への変換。値は `m * 2^e`（m は非負の整数）である。
/// 丸めた結果が範囲外なら飽和し NV を立てる。丸めで値が変われば NX を立てる。
fn to_int_signed(neg: bool, m: u128, e: i64, bits: u32, rm: Rm) -> (i128, u8) {
    let max = (1i128 << (bits - 1)) - 1;
    // 大きすぎる値は飽和する。
    if e >= 64 {
        return (if neg { -max - 1 } else { max }, FP_NV);
    }
    let (mut q, dropped_any) = if e >= 0 {
        (m << e as u32, false)
    } else {
        let d = (-e) as u32;
        // d は最大で 1074 程度になる。u128 を超えるシフトに注意する。
        if d >= 128 {
            // 0 への丸め。RDN/RUP では符号方向に 1 になることがある。
            let one = match rm {
                Rm::Rdn => neg,
                Rm::Rup => !neg,
                _ => false,
            };
            return (u128::from(one) as i128 * if neg { -1 } else { 1 }, FP_NX);
        }
        let q = m >> d;
        let dropped = m & ((1u128 << d) - 1);
        (q, dropped != 0)
    };
    // 丸め。d は e<0 のときの小数ビット数、e>=0 のときは端数なしである。
    let up = if e >= 0 {
        false
    } else {
        let d = (-e) as u32;
        let dropped = m & ((1u128 << d) - 1);
        let half = 1u128 << (d - 1);
        match rm {
            Rm::Rne => dropped > half || (dropped == half && (q & 1) == 1),
            Rm::Rtz => false,
            Rm::Rdn => neg && dropped_any,
            Rm::Rup => !neg && dropped_any,
            Rm::Rmm => dropped >= half,
        }
    };
    if up {
        q = q.saturating_add(1);
    }
    let nx = if dropped_any { FP_NX } else { 0 };
    // 範囲検査は丸めた値で行う。
    if neg {
        if q > max as u128 + 1 {
            return (-max - 1, FP_NV);
        }
        if q == max as u128 + 1 {
            return (-max - 1, nx);
        }
        (-(q as i128), nx)
    } else {
        if q > max as u128 {
            return (max, FP_NV);
        }
        (q as i128, nx)
    }
}

/// 符号なし整数への変換。呼び出し側で非負・有限を保証する。
fn to_int_unsigned(m: u128, e: i64, bits: u32, rm: Rm) -> (u64, u8) {
    let max = (1u128 << bits) - 1;
    if e >= 64 {
        return (max as u64, FP_NV);
    }
    let (mut q, dropped_any) = if e >= 0 {
        (m << e as u32, false)
    } else {
        let d = (-e) as u32;
        if d >= 128 {
            let one = matches!(rm, Rm::Rup);
            return (u128::from(one) as u64, FP_NX);
        }
        let q = m >> d;
        let dropped = m & ((1u128 << d) - 1);
        (q, dropped != 0)
    };
    let up = if e >= 0 {
        false
    } else {
        let d = (-e) as u32;
        let dropped = m & ((1u128 << d) - 1);
        let half = 1u128 << (d - 1);
        match rm {
            Rm::Rne => dropped > half || (dropped == half && (q & 1) == 1),
            Rm::Rtz | Rm::Rdn => false,
            Rm::Rup => dropped_any,
            Rm::Rmm => dropped >= half,
        }
    };
    if up {
        q = q.saturating_add(1);
    }
    let nx = if dropped_any { FP_NX } else { 0 };
    if q > max {
        return (max as u64, FP_NV);
    }
    (q as u64, nx)
}

/// 32 ビット形式と 64 ビット形式の相互変換。
impl F16 {
    /// 32 ビット形式に変換する。
    #[must_use]
    pub fn to_f32(self, rm: Rm) -> (F32, u8) {
        convert(self, rm)
    }

    /// 64 ビット形式に変換する。
    #[must_use]
    pub fn to_f64(self, rm: Rm) -> (F64, u8) {
        convert(self, rm)
    }
}

impl F64 {
    /// BF16（16 ビット）に変換する。
    #[must_use]
    pub fn to_bf16(self, rm: Rm) -> (BF16, u8) {
        convert(self, rm)
    }
}

impl F32 {
    /// 64 ビット形式に変換する。
    #[must_use]
    pub fn to_f64(self, rm: Rm) -> (F64, u8) {
        convert(self, rm)
    }

    /// 16 ビット形式に変換する。
    #[must_use]
    pub fn to_f16(self, rm: Rm) -> (F16, u8) {
        convert(self, rm)
    }

    /// BF16（16 ビット）に変換する。
    #[must_use]
    pub fn to_bf16(self, rm: Rm) -> (BF16, u8) {
        convert(self, rm)
    }

    /// E4M3（8 ビット）に変換する。OCP 仕様: Inf なし・オーバーフローは NaN。
    #[must_use]
    pub fn to_e4m3(self, rm: Rm) -> (E4M3, u8) {
        if self.is_nan() || self.is_inf() {
            return (E4M3::from_bits(0x7f | ((self.decode().0 as u64) << 7)), 0);
        }
        let (r, f) = convert::<8, 23, 4, 3>(self, rm);
        // IEEE モデルで Inf 行に丸め込まれた有限値は OCP では 256〜448。
        if r.bits() & 0x7f != 0x78 {
            return (r, f);
        }
        let (neg, exp, frac) = self.decode();
        let sgn = (neg as u64) << 7;
        let eu = exp as i64 - 127;
        let m24 = (1u64 << 23) | frac;
        // 指数欄 15 の刻みは 32（2^8 の 1/8）。値は 256 + frac3 * 32。
        // eu = 7 の到達範囲は 248 以上なので丸めると frac3 = 0（256）。
        // eu = 8 では frac3 = round((m24 - 2^23) / 2^20)。
        let (q, rem, half) = if eu == 7 {
            (0u64, 1u64, 1u64) // 248 以上 → 0x78 に寄せる。常に非正確。
        } else if eu == 8 {
            let shift = 20u32;
            let num = m24 - (1 << 23);
            (num >> shift, num & ((1 << shift) - 1), 1u64 << (shift - 1))
        } else {
            // 上限超過（eu >= 9）は NaN。
            return (E4M3::from_bits(0x7f | sgn), 0);
        };
        let inc = match rm {
            Rm::Rne => rem > half || (rem == half && q & 1 == 1),
            Rm::Rtz => false,
            Rm::Rdn => neg && rem != 0,
            Rm::Rup => !neg && rem != 0,
            Rm::Rmm => rem >= half,
        };
        let q = q + u64::from(inc);
        // frac3 = 7 は OCP で NaN 行。6（448）までが有限値。
        if q >= 7 {
            return (E4M3::from_bits(0x7f | sgn), 0);
        }
        let nx = if rem != 0 || eu == 7 { FP_NX } else { 0 };
        (E4M3::from_bits(0x78 | q | sgn), nx)
    }

    /// E5M2（8 ビット）に変換する。
    #[must_use]
    pub fn to_e5m2(self, rm: Rm) -> (E5M2, u8) {
        convert(self, rm)
    }

    /// E2M1（4 ビット）に変換する。特殊値なし・上限超過は最大値 6.0。
    #[must_use]
    pub fn to_e2m1(self, rm: Rm) -> (E2M1, u8) {
        if self.is_nan() || self.is_inf() {
            return (E2M1::from_bits(0x7 | ((self.decode().0 as u64) << 3)), 0);
        }
        let (r, f) = convert::<8, 23, 2, 1>(self, rm);
        // IEEE モデルで exp=3 行に丸め込まれた有限値は OCP では 4.0/6.0。
        if r.bits() & 0x7 != 0x6 {
            return (r, f);
        }
        let (neg, exp, frac) = self.decode();
        let sgn = (neg as u64) << 3;
        let eu = exp as i64 - 127;
        let m24 = (1u64 << 23) | frac;
        // 値は 2^2*(1+m)。frac1 = round(m*2)。eu = 2 では (m24-2^23)/2^22。
        let (q, rem, half) = if eu == 2 {
            let shift = 22u32;
            let num = m24 - (1 << 23);
            (num >> shift, num & ((1 << shift) - 1), 1u64 << (shift - 1))
        } else if eu > 2 {
            // 6.0 超は最大値に飽和。
            return (E2M1::from_bits(0x7 | sgn), FP_NX);
        } else {
            // eu = 1 で IEEE モデルが exp=3 行に来るのは 3.5 以上のみ。
            (0, 1, 1)
        };
        let inc = match rm {
            Rm::Rne => rem > half || (rem == half && q & 1 == 1),
            Rm::Rtz => false,
            Rm::Rdn => neg && rem != 0,
            Rm::Rup => !neg && rem != 0,
            Rm::Rmm => rem >= half,
        };
        let q = (q + u64::from(inc)).min(1);
        (
            E2M1::from_bits(0x6 | q | sgn),
            if rem != 0 { FP_NX } else { 0 },
        )
    }
}

impl F64 {
    /// 32 ビット形式に変換する。
    #[must_use]
    pub fn to_f32(self, rm: Rm) -> (F32, u8) {
        convert(self, rm)
    }

    /// 16 ビット形式に変換する。
    #[must_use]
    pub fn to_f16(self, rm: Rm) -> (F16, u8) {
        convert(self, rm)
    }
}

impl BF16 {
    /// 32 ビット形式に変換する。
    #[must_use]
    pub fn to_f32(self, rm: Rm) -> (F32, u8) {
        convert(self, rm)
    }
}

/// FP8/FP4 の小さい形式から 32 ビットへの変換。
impl E4M3 {
    /// 32 ビット形式に変換する。OCP 仕様: 0x7F/0xFF が NaN。
    #[must_use]
    pub fn to_f32(self, rm: Rm) -> (F32, u8) {
        let v = self.bits() & 0xff;
        if v & 0x7f == 0x7f {
            return (F32::canonical_nan(), 0);
        }
        if v & 0x7f == 0x78 {
            // exp 欄 15・仮数 0 は 256.0。
            return (F32::from_bits((v >> 7) << 31 | 0x4380_0000), 0);
        }
        if v & 0x7f > 0x78 {
            // 0x79〜0x7E: 256 + frac*32。
            let mag = 256 + ((v & 7) * 32) as i64;
            let (r, _) = F32::from_i64(mag, Rm::Rne);
            return (F32::from_bits(r.bits() | (v >> 7) << 31), 0);
        }
        convert(self, rm)
    }
}

impl E5M2 {
    /// 32 ビット形式に変換する。
    #[must_use]
    pub fn to_f32(self, rm: Rm) -> (F32, u8) {
        convert(self, rm)
    }
}

impl E2M1 {
    /// 32 ビット形式に変換する。0x6 = 4.0、0x7 = 6.0。
    #[must_use]
    pub fn to_f32(self, rm: Rm) -> (F32, u8) {
        let v = self.bits() & 0xf;
        if v & 0x7 >= 0x6 {
            let mag = if v & 1 == 1 { 6 } else { 4 };
            let (r, _) = F32::from_i64(mag, Rm::Rne);
            return (F32::from_bits(r.bits() | (v >> 3) << 31), 0);
        }
        convert(self, rm)
    }
}

/// 整数の絶対値から浮動小数点を作る。RNE。
fn from_mag<const E: u32, const M: u32>(neg: bool, mag: u128, rm: Rm) -> (Binary<E, M>, u8) {
    if mag == 0 {
        return (Binary::zero_signed(neg), 0);
    }
    let bitlen = 128 - mag.leading_zeros() as i64;
    // 窓 [2^(M+3), 2^(M+4)) に寄せる。余りは sticky になる。
    let shift = (M as i64 + 4) - bitlen;
    let (mut m, sticky): (u128, i8) = if shift >= 0 {
        (mag << shift as u32, 0)
    } else {
        let s = (-shift) as u32;
        (mag >> s, (mag & ((1u128 << s) - 1) != 0) as i8)
    };
    let mut e = bitlen - 1;
    let sticky = normalize_window::<E, M>(&mut e, &mut m, sticky);
    finish::<E, M>(neg, &mut e, &mut m, sticky, rm)
}

/// 形式を変える。指数範囲の違いは `finish` が扱う。
fn convert<const E1: u32, const M1: u32, const E2: u32, const M2: u32>(
    v: Binary<E1, M1>,
    rm: Rm,
) -> (Binary<E2, M2>, u8) {
    let (neg, exp, frac) = v.decode();
    if v.is_nan() {
        let f = if v.is_signaling_nan() { FP_NV } else { 0 };
        return (Binary::<E2, M2>::canonical_nan(), f);
    }
    if v.is_inf() {
        return (Binary::<E2, M2>::inf(neg), 0);
    }
    if v.is_zero() {
        return (Binary::<E2, M2>::zero_signed(neg), 0);
    }
    let bias1 = Binary::<E1, M1>::bias();
    let (ue, m) = expand(exp, frac, M1, bias1);
    let mut e = ue;
    let mut m = m;
    // 非正規化数の仮数を先に正規化する。精度変換の右シフトを先に
    // 行うと、小さい非正規化数が 0 に潰れて指数だけが残る。
    let bitlen = bitlen_u128(m);
    if bitlen < M1 as i64 + 1 {
        let k = (M1 as i64 + 1 - bitlen) as u32;
        m <<= k;
        e -= i64::from(k);
    }
    // 対象の形式の仮数幅に合わせる。余りは sticky に畳む。
    let mut m = m << 3;
    let mut sticky: i8 = 0;
    if M1 > M2 {
        let d = M1 - M2;
        sticky = shr_jam(&mut m, d) as i8;
    } else if M2 > M1 {
        m <<= M2 - M1;
    }
    let sticky = normalize_window::<E2, M2>(&mut e, &mut m, sticky);
    finish::<E2, M2>(neg, &mut e, &mut m, sticky, rm)
}
