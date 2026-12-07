// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 二進浮動小数点の基本演算（加減乗除・積和・平方根・比較）である。

use crate::bigint::{
    big_add, big_any_below, big_bitlen, big_cmp, big_shifted, big_shr_low, big_sub, big_to_u128,
    bitlen_u128, isqrt_rem,
};
use crate::round::{expand, finish, normalize_window, shr_jam, tiny_after_rounding_exact};
use crate::{Binary, FP_DZ, FP_NV, FP_NX, FP_UF, Rm};

// 演算名は `Backend` の語彙に合わせる。`std::ops` は実装しない。
#[allow(clippy::should_implement_trait)]
impl<const E: u32, const M: u32> Binary<E, M> {
    /// ビット列から作る。幅より上は切り捨てる。
    #[must_use]
    pub const fn from_bits(bits: u64) -> Self {
        Self {
            bits: bits & Self::mask(),
        }
    }

    /// ビット列を取り出す。
    #[must_use]
    pub const fn bits(self) -> u64 {
        self.bits
    }

    const fn width() -> u32 {
        1 + E + M
    }

    pub(crate) const fn mask() -> u64 {
        if Self::width() >= 64 {
            u64::MAX
        } else {
            (1u64 << Self::width()) - 1
        }
    }

    pub(crate) const fn bias() -> i64 {
        ((1u64 << (E - 1)) - 1) as i64
    }

    const fn exp_max() -> u64 {
        (1u64 << E) - 1
    }

    /// 正のゼロ。
    #[must_use]
    pub const fn zero() -> Self {
        Self { bits: 0 }
    }

    /// 正の無限大。
    #[must_use]
    pub const fn inf(neg: bool) -> Self {
        Self {
            bits: ((neg as u64) << (E + M)) | (Self::exp_max() << M),
        }
    }

    /// 正準 NaN。RISC-V が伝搬に使う決定値である。
    #[must_use]
    pub const fn canonical_nan() -> Self {
        Self {
            bits: (Self::exp_max() << M) | (1u64 << (M - 1)),
        }
    }

    pub(crate) fn decode(self) -> (bool, u32, u64) {
        let neg = (self.bits >> (E + M)) & 1 == 1;
        let exp = ((self.bits >> M) & ((1u64 << E) - 1)) as u32;
        let frac = self.bits & ((1u64 << M) - 1);
        (neg, exp, frac)
    }

    /// NaN かどうか。ペイロードは問わない。
    #[must_use]
    pub fn is_nan(self) -> bool {
        let (_, exp, frac) = self.decode();
        exp == Self::exp_max() as u32 && frac != 0
    }

    /// シグナリング NaN かどうか。仮数部の最上位ビットが 0 の NaN である。
    #[must_use]
    pub fn is_signaling_nan(self) -> bool {
        let (_, exp, frac) = self.decode();
        exp == Self::exp_max() as u32 && frac != 0 && (frac >> (M - 1)) & 1 == 0
    }

    /// 無限大かどうか。
    #[must_use]
    pub fn is_inf(self) -> bool {
        let (_, exp, frac) = self.decode();
        exp == Self::exp_max() as u32 && frac == 0
    }

    /// ゼロかどうか。符号は問わない。
    #[must_use]
    pub fn is_zero(self) -> bool {
        self.bits & Self::mask() & ((1u64 << (E + M)) - 1) == 0
    }

    /// 加算。RNE。
    #[must_use]
    pub fn add(self, other: Self) -> (Self, u8) {
        self.add_rm(other, Rm::Rne)
    }

    /// 丸め指定付き加算。
    #[must_use]
    pub fn add_rm(self, other: Self, rm: Rm) -> (Self, u8) {
        add_sub(self, other, false, rm)
    }

    /// 減算。`a - b` は `a + (-b)` である。
    #[must_use]
    pub fn sub(self, other: Self) -> (Self, u8) {
        self.sub_rm(other, Rm::Rne)
    }

    /// 丸め指定付き減算。
    #[must_use]
    pub fn sub_rm(self, other: Self, rm: Rm) -> (Self, u8) {
        add_sub(self, other, true, rm)
    }

    /// 乗算。RNE。
    #[must_use]
    pub fn mul(self, other: Self) -> (Self, u8) {
        self.mul_rm(other, Rm::Rne)
    }

    /// 丸め指定付き乗算。
    #[must_use]
    pub fn mul_rm(self, other: Self, rm: Rm) -> (Self, u8) {
        let (s1, e1, f1) = self.decode();
        let (s2, e2, f2) = other.decode();
        let neg = s1 ^ s2;
        if self.is_nan() || other.is_nan() {
            let mut f = 0;
            if self.is_signaling_nan() || other.is_signaling_nan() {
                f |= FP_NV;
            }
            return (Self::canonical_nan(), f);
        }
        let inf1 = self.is_inf();
        let inf2 = other.is_inf();
        let zero1 = self.is_zero();
        let zero2 = other.is_zero();
        if (inf1 && zero2) || (zero1 && inf2) {
            return (Self::canonical_nan(), FP_NV);
        }
        if inf1 || inf2 {
            return (Self::inf(neg), 0);
        }
        if zero1 || zero2 {
            return (Self::zero_signed(neg), 0);
        }
        let bias = Self::bias();
        let (ue1, m1) = expand(e1, f1, M, bias);
        let (ue2, m2) = expand(e2, f2, M, bias);
        // 積は最大で 2M+2 ビット。窓 [2^P, 2^(P+1))（P = M+3）に寄せる。
        // 不変条件：値は m * 2^(e-M-3) である。
        let p = m1 * m2;
        let bitlen = 128 - p.leading_zeros() as i64;
        let shift = (bitlen - 1) - (M as i64 + 3);
        let mut e = ue1 + ue2 - M as i64 + 3 + shift;
        let mut m: u128;
        let mut sticky: i8 = 0;
        if shift >= 0 {
            let s = shift as u32;
            if s >= 128 {
                sticky = (p != 0) as i8;
                m = 0;
            } else {
                sticky = (s > 0 && (p & ((1u128 << s) - 1)) != 0) as i8;
                m = p >> s;
            }
        } else {
            m = p << (-shift as u32);
        }
        // m == 0 にはならない（入力が非ゼロのため）。正規化と丸めは共通化する。
        sticky = normalize_window::<E, M>(&mut e, &mut m, sticky);
        finish::<E, M>(neg, &mut e, &mut m, sticky, rm)
    }

    /// 除算。RNE。
    #[must_use]
    pub fn div(self, other: Self) -> (Self, u8) {
        self.div_rm(other, Rm::Rne)
    }

    /// 丸め指定付き除算。
    #[must_use]
    pub fn div_rm(self, other: Self, rm: Rm) -> (Self, u8) {
        let (s1, e1, f1) = self.decode();
        let (s2, e2, f2) = other.decode();
        let neg = s1 ^ s2;
        if self.is_nan() || other.is_nan() {
            let mut f = 0;
            if self.is_signaling_nan() || other.is_signaling_nan() {
                f |= FP_NV;
            }
            return (Self::canonical_nan(), f);
        }
        let inf1 = self.is_inf();
        let inf2 = other.is_inf();
        let zero1 = self.is_zero();
        let zero2 = other.is_zero();
        if (inf1 && inf2) || (zero1 && zero2) {
            return (Self::canonical_nan(), FP_NV);
        }
        if inf1 {
            return (Self::inf(neg), 0);
        }
        if zero1 {
            return (Self::zero_signed(neg), 0);
        }
        if zero2 {
            return (Self::inf(neg), FP_DZ);
        }
        if inf2 {
            return (Self::zero_signed(neg), 0);
        }
        let bias = Self::bias();
        let (ue1, m1) = expand(e1, f1, M, bias);
        let (ue2, m2) = expand(e2, f2, M, bias);
        // 商を M+3 ビットの窓に寄せる。余りは sticky に畳む。
        // m1 は最大 M+1 ビット、m2 は最小 1 ビットなので shift >= 3 が常に成り立つ。
        let shift = M as i64 + 3 + (bitlen_u128(m2) - bitlen_u128(m1));
        debug_assert!(shift >= 0);
        let num = m1 << shift as u32;
        let m = num / m2;
        let sticky = u8::from(!num.is_multiple_of(m2)) as i8;
        let mut e = ue1 - ue2 - shift + M as i64 + 3;
        let mut m = m;
        let sticky = normalize_window::<E, M>(&mut e, &mut m, sticky);
        finish::<E, M>(neg, &mut e, &mut m, sticky, rm)
    }

    /// 等しいか。NaN は等しくない。+0 と -0 は等しい。
    /// シグナリング NaN が入力なら NV を立てる。
    #[must_use]
    pub fn eq(self, other: Self) -> (bool, u8) {
        if self.is_nan() || other.is_nan() {
            let f = if self.is_signaling_nan() || other.is_signaling_nan() {
                FP_NV
            } else {
                0
            };
            return (false, f);
        }
        if self.is_zero() && other.is_zero() {
            return (true, 0);
        }
        (self.bits == other.bits, 0)
    }

    /// 小さいか。NaN があれば偽。NaN入力ではNVを立てる（quietでも）。
    /// feqのみsNaNでNV、flt/fleはquietでもNV（SPEC-RISCV-UNPRIV F章）。
    #[must_use]
    pub fn lt(self, other: Self) -> (bool, u8) {
        if self.is_nan() || other.is_nan() {
            return (false, FP_NV);
        }
        let (s1, e1, f1) = self.decode();
        let (s2, e2, f2) = other.decode();
        let r = match (s1, s2) {
            (true, false) => !self.is_zero() || !other.is_zero(),
            (false, true) => false,
            (false, false) => (e1, f1) < (e2, f2),
            (true, true) => (e1, f1) > (e2, f2),
        };
        (r, 0)
    }

    /// 以下か。NaN があれば偽。NaN入力ではNVを立てる。
    #[must_use]
    pub fn le(self, other: Self) -> (bool, u8) {
        if self.is_nan() || other.is_nan() {
            return (false, FP_NV);
        }
        let (lt, f1) = self.lt(other);
        let (eq, f2) = self.eq(other);
        (lt || eq, f1 | f2)
    }

    /// 最小値。NaN がある場合は他方を返し、両方 NaN なら正準 NaN を返す。
    /// シグナリング NaN があれば NV を立てる。+0 と -0 では -0 を返す。
    #[must_use]
    pub fn fmin(self, other: Self) -> (Self, u8) {
        let f = if self.is_signaling_nan() || other.is_signaling_nan() {
            FP_NV
        } else {
            0
        };
        if self.is_nan() {
            return if other.is_nan() {
                (Self::canonical_nan(), f)
            } else {
                (other, f)
            };
        }
        if other.is_nan() {
            return (self, f);
        }
        if self.lt(other).0 {
            (self, 0)
        } else if other.lt(self).0 {
            (other, 0)
        } else if self.negative() {
            (self, 0)
        } else {
            (other, 0)
        }
    }

    /// 最大値。NaN の扱いは `fmin` と同じ。+0 と -0 では +0 を返す。
    #[must_use]
    pub fn fmax(self, other: Self) -> (Self, u8) {
        let f = if self.is_signaling_nan() || other.is_signaling_nan() {
            FP_NV
        } else {
            0
        };
        if self.is_nan() {
            return if other.is_nan() {
                (Self::canonical_nan(), f)
            } else {
                (other, f)
            };
        }
        if other.is_nan() {
            return (self, f);
        }
        if self.lt(other).0 {
            (other, 0)
        } else if other.lt(self).0 {
            (self, 0)
        } else if self.negative() {
            (other, 0)
        } else {
            (self, 0)
        }
    }

    fn negative(self) -> bool {
        self.decode().0
    }

    pub(crate) fn zero_signed(neg: bool) -> Self {
        Self {
            bits: (neg as u64) << (E + M),
        }
    }

    /// 積和融合。`self * other + addend` を一回の丸めで求める（RNE）。
    ///
    /// FMSUB・FNMADD・FNMSUB は引数の符号反転（正確）でこの形に直す。
    /// NaN 入力は正準 NaN、inf * 0 と inf - inf は NaN になる。
    #[must_use]
    pub fn fmadd(self, other: Self, addend: Self) -> (Self, u8) {
        self.fmadd_rm(other, addend, Rm::Rne)
    }

    /// 丸め指定付き積和融合。
    #[must_use]
    pub fn fmadd_rm(self, other: Self, addend: Self, rm: Rm) -> (Self, u8) {
        let (s1, e1, f1) = self.decode();
        let (s2, e2, f2) = other.decode();
        let (s3, e3, f3) = addend.decode();
        if self.is_nan() || other.is_nan() || addend.is_nan() {
            let mut f = 0;
            if self.is_signaling_nan() || other.is_signaling_nan() || addend.is_signaling_nan() {
                f |= FP_NV;
            }
            return (Self::canonical_nan(), f);
        }
        let sp = s1 ^ s2;
        let inf1 = self.is_inf();
        let inf2 = other.is_inf();
        let zero1 = self.is_zero();
        let zero2 = other.is_zero();
        let inf3 = addend.is_inf();
        let zero3 = addend.is_zero();
        if (inf1 && zero2) || (zero1 && inf2) {
            return (Self::canonical_nan(), FP_NV);
        }
        if inf1 || inf2 {
            if inf3 && s3 != sp {
                return (Self::canonical_nan(), FP_NV);
            }
            return (Self::inf(sp), 0);
        }
        if inf3 {
            return (Self::inf(s3), 0);
        }
        if zero1 || zero2 {
            if zero3 {
                return (
                    if sp == s3 {
                        Self::zero_signed(sp)
                    } else {
                        Self::zero_signed(rm == Rm::Rdn)
                    },
                    0,
                );
            }
            return (addend, 0);
        }
        let bias = Self::bias();
        let (ue1, m1) = expand(e1, f1, M, bias);
        let (ue2, m2) = expand(e2, f2, M, bias);
        let (ue3, m3) = expand(e3, f3, M, bias);
        // exact product: m_p * 2^(ue_p - 2M)。u128 に収まる。
        let ue_p = ue1 + ue2;
        let m_p = m1 * m2;
        let lsb_p = ue_p - 2 * M as i64;
        let lsb3 = ue3 - M as i64;
        // 積と加数を最小の位へ正確にそろえる。両項とも 2 進整数なので、
        // キャンセルが起きても丸め前の値を失わない。指数差は f64 でも
        // 数千ビットに収まり、リム数は小さい。
        let base = lsb_p.min(lsb3);
        let vp = big_shifted(m_p, (lsb_p - base) as usize);
        let v3 = big_shifted(m3, (lsb3 - base) as usize);
        let (acc, neg) = if sp == s3 {
            (big_add(&vp, &v3), sp)
        } else {
            match big_cmp(&vp, &v3) {
                core::cmp::Ordering::Greater => (big_sub(&vp, &v3), sp),
                core::cmp::Ordering::Less => (big_sub(&v3, &vp), s3),
                core::cmp::Ordering::Equal => (Vec::new(), false),
            }
        };
        if acc.is_empty() {
            // 正確な打ち消しは、加減算と同じく RDN だけ -0 になる。
            return (Self::zero_signed(rm == Rm::Rdn), 0);
        }
        // finish の不変条件に合わせ、上位 M+4 ビットとそれ以下の
        // sticky へ畳む。ここでの端数は常に正なので、加減算のような
        // 符号つき sticky は要らない。
        let bitlen = big_bitlen(&acc);
        let shift = bitlen as i64 - (M as i64 + 4);
        let (mut m_win, sticky) = if shift >= 0 {
            let sh = shift as usize;
            (
                big_shr_low(&acc, sh, M as usize + 4),
                i8::from(big_any_below(&acc, sh)),
            )
        } else {
            (big_to_u128(&acc) << (-shift) as u32, 0)
        };
        let mut e = base + bitlen as i64 - 1;
        let tiny = tiny_after_rounding_exact::<E, M>(&acc, base, neg, rm);
        let s = normalize_window::<E, M>(&mut e, &mut m_win, sticky);
        let (v, mut flags) = finish::<E, M>(neg, &mut e, &mut m_win, s, rm);
        if tiny && flags & FP_NX != 0 {
            flags |= FP_UF;
        }
        (v, flags)
    }

    /// 平方根。RNE。負の値（負の無限大を含む）は NaN になる。
    #[must_use]
    pub fn sqrt(self) -> (Self, u8) {
        self.sqrt_rm(Rm::Rne)
    }

    /// 丸め指定付き平方根。
    #[must_use]
    pub fn sqrt_rm(self, rm: Rm) -> (Self, u8) {
        let (neg, exp, frac) = self.decode();
        if self.is_nan() {
            let f = if self.is_signaling_nan() { FP_NV } else { 0 };
            return (Self::canonical_nan(), f);
        }
        if neg && !self.is_zero() {
            return (Self::canonical_nan(), FP_NV);
        }
        if self.is_zero() || self.is_inf() {
            return (self, 0);
        }
        let bias = Self::bias();
        let (ue, m) = expand(exp, frac, M, bias);
        // E_in = ue - M が奇数のときは m を倍にして偶数に揃える。
        let (mut ein, mut m) = (ue - M as i64, m);
        if ein & 1 != 0 {
            m <<= 1;
            ein -= 1;
        }
        // m を M+1 ビット以上にそろえる。isqrt の商が窓の下限を下回ると、
        // 左シフトで埋めたゼロが GRS に混ざり丸めを誤るためである。
        // 2 ビットずつ動かすので ein の偶奇は保たれる。
        while m < (1u128 << (M + 1)) {
            m <<= 2;
            ein -= 2;
        }
        // 十分な余裕を持って整数平方根を取る。余りは sticky になる。
        const EXTRA: u32 = 64;
        let scaled = m << EXTRA;
        let (mut q, rem) = isqrt_rem(scaled);
        let mut sticky: i8 = i8::from(rem != 0);
        // value = q * 2^(E_in/2 - EXTRA/2)。窓の不変条件に合わせる。
        let mut e = ein / 2 - (EXTRA as i64) / 2 + M as i64 + 3;
        sticky = normalize_window::<E, M>(&mut e, &mut q, sticky);
        finish::<E, M>(neg, &mut e, &mut q, sticky, rm)
    }
}

/// 加減算の中核。`flip` が真のとき第 2 引数の符号を反転する。
fn add_sub<const E: u32, const M: u32>(
    a: Binary<E, M>,
    b: Binary<E, M>,
    flip: bool,
    rm: Rm,
) -> (Binary<E, M>, u8) {
    let (s1, e1, f1) = a.decode();
    let (mut s2, e2, f2) = b.decode();
    if flip {
        s2 = !s2;
    }
    if a.is_nan() || b.is_nan() {
        let mut f = 0;
        if a.is_signaling_nan() || b.is_signaling_nan() {
            f |= FP_NV;
        }
        return (Binary::canonical_nan(), f);
    }
    let inf1 = a.is_inf();
    let inf2 = b.is_inf();
    if inf1 && inf2 {
        if s1 == s2 {
            return (Binary::inf(s1), 0);
        }
        return (Binary::canonical_nan(), FP_NV);
    }
    if inf1 {
        return (Binary::inf(s1), 0);
    }
    if inf2 {
        return (Binary::inf(s2), 0);
    }
    let zero1 = a.is_zero();
    let zero2 = b.is_zero();
    if zero1 && zero2 {
        // 同符号のゼロはその符号を保つ。+0 + -0 は RDN だけ -0、
        // それ以外では +0 になる。Ref: SPEC-IEEE754 (2019).
        let neg = if s1 == s2 { s1 } else { rm == Rm::Rdn };
        return (Binary::zero_signed(neg), 0);
    }
    if zero1 {
        let magnitude = Binary::<E, M>::mask() & !(1u64 << (E + M));
        return (
            Binary::from_bits(b.bits & magnitude | ((s2 as u64) << (E + M))),
            0,
        );
    }
    if zero2 {
        return (Binary::from_bits(a.bits), 0);
    }
    let bias = Binary::<E, M>::bias();
    let (ue1, f1e) = expand(e1, f1, M, bias);
    let (ue2, f2e) = expand(e2, f2, M, bias);
    // 3 ビットの余裕を持たせ、大きい指数に寄せる。
    // sticky は i8 で、0=正確、1=切り捨てた正の端数、-1=切り捨てた負の端数（減算時）を表す。
    let mut m1 = f1e << 3;
    let mut m2 = f2e << 3;
    let mut dropped = false;
    // 切り捨てた側のオペランドの符号。端数の符号はこれで決まる。
    let mut s_shifted: i8 = 0;
    let mut e = ue1;
    if ue1 > ue2 {
        let d = (ue1 - ue2) as u32;
        dropped = shr_jam(&mut m2, d);
        s_shifted = if s2 { -1 } else { 1 };
    } else if ue2 > ue1 {
        let d = (ue2 - ue1) as u32;
        dropped = shr_jam(&mut m1, d);
        s_shifted = if s1 { -1 } else { 1 };
        e = ue2;
    }
    // 丸めの判定に要るのは端数の有無と符号だけである（大きさは問わない）。
    // 符号は結果の符号と切り捨てた側の符号の積で決まる。
    let (mut m, neg) = if s1 == s2 {
        (m1 + m2, s1)
    } else if m1 >= m2 {
        (m1 - m2, s1)
    } else {
        (m2 - m1, s2)
    };
    if m == 0 {
        // exact zero は +0。切り捨てで残っただけなら切り捨てた側の符号になる。
        // 切り捨てがあれば微小な非ゼロ値であり、不正確である。
        let f = if dropped { FP_NX } else { 0 };
        let neg = if dropped {
            s_shifted < 0
        } else {
            rm == Rm::Rdn
        };
        return (Binary::zero_signed(neg), f);
    }
    let r_sign: i8 = if neg { -1 } else { 1 };
    let mut sticky: i8 = if dropped { r_sign * s_shifted } else { 0 };
    // 反対符号の加算で、指数合わせにより小さい側が窓の外へ落ちたとき、
    // 整数部どうしの差は正確な値より 1 スケール単位未満だけ大きい。
    // 負の端数は、下位 3 ビットが 0 なら 1 単位借りて正の端数へ読み替える。
    // これをしないと、有効桁に入らない減算が丸め方向の結果へ反映されない。
    if sticky < 0 && m & 7 == 0 {
        m -= 1;
        sticky = 1;
    }
    // 正規化。e は emin を下回りうる。下回り分は jam で寄せる。
    let sticky = normalize_window::<E, M>(&mut e, &mut m, sticky);
    finish::<E, M>(neg, &mut e, &mut m, sticky, rm)
}
