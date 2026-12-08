// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 十進浮動小数点の四則・単項・比較・量子化・平方根演算である。

use core::cmp::Ordering;

use crate::PackedDec;

use super::context::{
    Ctx, Dec, Kind, Rm, abs_add, abs_cmp, abs_sub, cmp_sparse, cond, dec1, dlen, dtrim,
    lo_add_carry, nan_minmax, propagate_nan, round_up, scale_coef,
};

impl Dec {
    // ---- 四則 ----

    /// 加算。
    #[must_use]
    pub fn add(&self, other: &Self, ctx: &Ctx) -> (Self, u32) {
        self.add_sub(other, false, ctx)
    }

    /// 減算。`a - b`。
    #[must_use]
    pub fn sub(&self, other: &Self, ctx: &Ctx) -> (Self, u32) {
        self.add_sub(other, true, ctx)
    }

    fn add_sub(&self, other: &Self, flip: bool, ctx: &Ctx) -> (Self, u32) {
        if let Some(r) = propagate_nan(self, Some(other), None, ctx) {
            return r;
        }
        let (ia, ib) = (self.kind == Kind::Inf, other.kind == Kind::Inf);
        let sb = other.neg ^ flip;
        if ia && ib {
            if self.neg == sb {
                return (Self::inf(self.neg), 0);
            }
            return (Self::nan(false), cond::INVALID);
        }
        if ia {
            return (Self::inf(self.neg), 0);
        }
        if ib {
            return (Self::inf(sb), 0);
        }
        // 有限。
        let za = self.is_zero();
        let zb = other.is_zero();
        if za && zb {
            // +0 + -0 → +0（RDN 系を除く）。指数は小さい方。
            let neg = match ctx.rm {
                Rm::Floor => self.neg || sb,
                _ => self.neg && sb,
            };
            let mut d = Self::zero(neg);
            d.exp = self.exp.min(other.exp);
            return d.finish(ctx);
        }
        if za || zb {
            // 片方が 0 → もう片方を優先指数 min(e1,e2) に寄せる。
            // 係数に 0 を足して指数を下げるが、precision を超える分は
            // 暗黙に捨てたものとして Rounded を立てる。
            let src = if za { (other, sb) } else { (self, self.neg) };
            let mut d = src.0.clone();
            d.neg = src.1;
            let e = self.exp.min(other.exp);
            let mut flags = 0u32;
            let diff = i64::from(d.exp) - i64::from(e);
            if diff > 0 {
                let n0 = dlen(&d.coef);
                let room = (ctx.prec as usize).saturating_sub(n0);
                let pad = (diff as usize).min(room);
                for _ in 0..pad {
                    d.coef.push(0);
                }
                d.exp -= pad as i32;
                if d.exp > e {
                    // 優先指数に届かない → 末尾の 0 を暗黙に捨てた。
                    flags |= cond::ROUNDED;
                }
            }
            let (r, f) = d.finish(ctx);
            return (r, f | flags);
        }
        // 共通指数に寄せて整数加算。指数差が巨大なときは係数を
        // 分けて仮想的に切り捨てる（cap 桁の窓）。
        let e = i64::from(self.exp).min(i64::from(other.exp));
        let la = dlen(&self.coef);
        let lb = dlen(&other.coef);
        let s1 = i64::from(self.exp) - e;
        let s2 = i64::from(other.exp) - e;
        let cap = (ctx.prec as usize + la.max(lb) + 4) as i64;
        let top1 = s1 + la as i64;
        let top2 = s2 + lb as i64;
        let l = top1.max(top2);
        let (res_coef, res_neg, res_exp, sticky) = if l <= cap {
            let a_coef = scale_coef(&self.coef, s1);
            let b_coef = scale_coef(&other.coef, s2);
            if self.neg == sb {
                (abs_add(&a_coef, &b_coef), self.neg, e, false)
            } else {
                match abs_cmp(&a_coef, &b_coef) {
                    Ordering::Greater => (abs_sub(&a_coef, &b_coef), self.neg, e, false),
                    Ordering::Less => (abs_sub(&b_coef, &a_coef), sb, e, false),
                    Ordering::Equal => {
                        let mut d = Self::zero(ctx.rm == Rm::Floor);
                        d.exp = self.exp.min(other.exp);
                        return d.finish(ctx);
                    }
                }
            }
        } else {
            // 切り捨て位置 low（これ未満の位置は窓の外）。
            // 係数の桁は位置 [shift, shift+len) にある。
            let low = l - cap;
            let split = |coef: &[u8], shift: i64| -> (Vec<u8>, Vec<u8>) {
                let n = dlen(coef) as i64;
                let top = shift + n;
                let hi_n = (top - low.max(shift)).max(0) as usize;
                let lo_n = (low.min(top) - shift).max(0) as usize;
                let base = coef.len() - n as usize;
                let hi = coef[base..base + hi_n].to_vec();
                let lo = coef[base + n as usize - lo_n..].to_vec();
                (hi, lo)
            };
            let (hi_a, lo_a) = split(&self.coef, s1);
            let (hi_b, lo_b) = split(&other.coef, s2);
            // hi は位置 low 基準の整数：係数の最下位の位置が s_i なら
            // s_i - low 個の 0 を末尾に足す（shift>low のときのみ正）。
            let eff = |hi: &[u8], shift: i64| -> Vec<u8> {
                let mut v = hi.to_vec();
                v.resize(hi.len() + (shift - low).max(0) as usize, 0);
                v
            };
            let ea = eff(&hi_a, s1);
            let eb = eff(&hi_b, s2);
            if self.neg == sb {
                // 同符号加算：lo 同士の和が窓へ繰り上がることがある。
                let (carry, sticky) = lo_add_carry(&lo_a, s1, &lo_b, s2, low);
                let mut out = abs_add(&ea, &eb);
                if carry {
                    let mut one = vec![0; out.len()];
                    *one.last_mut().unwrap() = 1;
                    out = abs_add(&out, &one);
                }
                (out, self.neg, e + low, sticky)
            } else {
                // 減算：真の大小は桁全体（hi+lo）で決める。
                match cmp_sparse(&self.coef, s1, &other.coef, s2) {
                    Ordering::Equal => {
                        let mut d = Self::zero(ctx.rm == Rm::Floor);
                        d.exp = self.exp.min(other.exp);
                        return d.finish(ctx);
                    }
                    ord => {
                        // 被減数の lo が減数の lo より小さいと借位が窓に入る。
                        let (w_a, w_b, neg) = if ord == Ordering::Greater {
                            ((ea, lo_a, s1), (eb, lo_b, s2), self.neg)
                        } else {
                            ((eb, lo_b, s2), (ea, lo_a, s1), sb)
                        };
                        let borrow = cmp_sparse(&w_a.1, w_a.2, &w_b.1, w_b.2) == Ordering::Less;
                        let sticky = cmp_sparse(&w_a.1, w_a.2, &w_b.1, w_b.2) != Ordering::Equal;
                        let mut out = abs_sub(&w_a.0, &w_b.0);
                        if borrow {
                            dec1(&mut out);
                        }
                        if out.iter().all(|&d| d == 0) {
                            let mut d = Self::zero(ctx.rm == Rm::Floor);
                            d.exp = i32::try_from(e + low).unwrap_or(i32::MIN + 1);
                            return d.finish(ctx);
                        }
                        (out, neg, e + low, sticky)
                    }
                }
            }
        };
        let d = Self {
            neg: res_neg,
            kind: Kind::Finite,
            coef: res_coef,
            exp: res_exp as i32,
        };
        d.finish_st(ctx, sticky)
    }

    /// 乗算。
    #[must_use]
    pub fn mul(&self, other: &Self, ctx: &Ctx) -> (Self, u32) {
        if let Some(r) = propagate_nan(self, Some(other), None, ctx) {
            return r;
        }
        let neg = self.neg ^ other.neg;
        let (ia, ib) = (self.kind == Kind::Inf, other.kind == Kind::Inf);
        if (ia && other.is_zero()) || (ib && self.is_zero()) {
            return (Self::nan(false), cond::INVALID);
        }
        if ia || ib {
            return (Self::inf(neg), 0);
        }
        if self.is_zero() || other.is_zero() {
            let mut d = Self::zero(neg);
            // 0 * x の指数は e1 + e2。
            d.exp = self.exp.saturating_add(other.exp);
            return d.finish(ctx);
        }
        let pa = PackedDec::from_digits(&self.coef, false).unwrap();
        let pb = PackedDec::from_digits(&other.coef, false).unwrap();
        let prod = pa.mul(&pb);
        let d = Self {
            neg,
            kind: Kind::Finite,
            coef: prod.digits,
            exp: self.exp.saturating_add(other.exp),
        };
        d.finish(ctx)
    }

    /// 除算。
    #[must_use]
    pub fn div(&self, other: &Self, ctx: &Ctx) -> (Self, u32) {
        if let Some(r) = propagate_nan(self, Some(other), None, ctx) {
            return r;
        }
        let neg = self.neg ^ other.neg;
        let (ia, ib) = (self.kind == Kind::Inf, other.kind == Kind::Inf);
        if ia && ib {
            return (Self::nan(false), cond::INVALID);
        }
        if ia {
            return (Self::inf(neg), 0);
        }
        let (za, zb) = (self.is_zero(), other.is_zero());
        if zb {
            if za {
                return (Self::nan(false), cond::DIV_UNDEFINED);
            }
            return (Self::inf(neg), cond::DIV_ZERO);
        }
        if ib {
            // GDA: 有限 ÷ Inf は符号付き 0、指数は etiny、Clamped。
            let mut d = Self::zero(neg);
            let etiny = i32::try_from(i64::from(ctx.emin) - i64::from(ctx.prec) + 1)
                .unwrap_or(i32::MIN + 1);
            d.exp = etiny;
            return (d, cond::CLAMPED);
        }
        if za {
            // 0 ÷ 有限：優先指数は e1-e2。クランプ範囲は finish と同じで
            // clamp=0 なら [etiny, emax]、clamp=1 なら [etiny, etop]。
            let mut d = Self::zero(neg);
            let mut flags = 0u32;
            let etiny = i64::from(ctx.emin) - i64::from(ctx.prec) + 1;
            let hi = if ctx.clamp {
                i64::from(ctx.emax) - i64::from(ctx.prec) + 1
            } else {
                i64::from(ctx.emax)
            };
            let mut e = i64::from(self.exp) - i64::from(other.exp);
            if e < etiny {
                e = etiny;
                flags |= cond::CLAMPED;
            } else if e > hi {
                e = hi;
                flags |= cond::CLAMPED;
            }
            d.exp = i32::try_from(e).unwrap_or(i32::MAX);
            return (d, flags);
        }
        // 商の整数部の桁数は la-lb または la-lb+1。余りが尽きるまで
        // 係数を伸ばし、必要なら precision+1 桁で丸める。
        let a = PackedDec::from_digits(&self.coef, false).unwrap();
        let b = PackedDec::from_digits(&other.coef, false).unwrap();
        let la = a.digit_len() as i64;
        let lb = b.digit_len() as i64;
        let p = i64::from(ctx.prec);
        // 商の整数部の桁数の見積もり。
        let q_int = la - lb;
        // まず scale 桁だけ伸ばして商を求める。
        let scale = (p - q_int).max(1);
        let mut num = a.digits.clone();
        num.resize(a.digits.len() + scale.max(0) as usize, 0);
        let num_pd = PackedDec::from_digits(&num, false).unwrap();
        let (mut q, mut r) = num_pd.divmod(&b).unwrap();
        // 余りが残る間は商を 1 桁ずつ伸ばす（ガード桁まで）。
        let mut res_exp = i64::from(self.exp) - i64::from(other.exp) - scale;
        let mut exact = r.is_zero();
        while !exact && q.digit_len() as i64 <= p {
            // もう 1 桁。
            let mut rn = r.digits.clone();
            rn.push(0);
            let r10 = PackedDec::from_digits(&rn, false).unwrap();
            let (g, r2) = r10.divmod(&b).unwrap();
            let mut qd = q.digits.clone();
            qd.push(g.digits.first().copied().unwrap_or(0));
            q = PackedDec::from_digits(&qd, false).unwrap();
            r = r2;
            res_exp -= 1;
            exact = r.is_zero();
        }
        let mut d = Self {
            neg,
            kind: Kind::Finite,
            coef: q.digits.clone(),
            exp: res_exp as i32,
        };
        dtrim(&mut d.coef);
        if exact {
            // 正確な商。優先指数 e1-e2 を上限として末尾 0 は削る
            // （係数が prec 内のままなら削れるところまで）。
            let pref = i64::from(self.exp) - i64::from(other.exp);
            while i64::from(d.exp) < pref && d.coef.last() == Some(&0) {
                d.coef.pop();
                d.exp += 1;
            }
        }
        d.finish_st(ctx, !exact)
    }

    /// 積和。`a*b + c` を一度だけ丸める。
    #[must_use]
    pub fn fma(&self, b: &Self, c: &Self, ctx: &Ctx) -> (Self, u32) {
        // sNaN は即座に伝播。
        if [self, b, c].iter().any(|d| d.kind == Kind::Snan) {
            return propagate_nan(self, Some(b), Some(c), ctx).unwrap();
        }
        let neg_prod = self.neg ^ b.neg;
        let (ia, ib, ic) = (
            self.kind == Kind::Inf,
            b.kind == Kind::Inf,
            c.kind == Kind::Inf,
        );
        if (ia && b.is_zero()) || (ib && self.is_zero()) {
            // Inf*0。加数 c が qNaN でも Invalid_operation は立つ。
            // 結果は伝播した NaN（あれば）。
            if let Some((n, _)) = propagate_nan(self, Some(b), Some(c), ctx) {
                return (n, cond::INVALID);
            }
            return (Self::nan(false), cond::INVALID);
        }
        if let Some(r) = propagate_nan(self, Some(b), Some(c), ctx) {
            return r;
        }
        if (ia || ib) && ic && neg_prod != c.neg {
            // Inf - Inf。
            return (Self::nan(false), cond::INVALID);
        }
        if ia || ib {
            return (Self::inf(neg_prod), 0);
        }
        if ic {
            return (Self::inf(c.neg), 0);
        }
        let pa = PackedDec::from_digits(&self.coef, false).unwrap();
        let pb = PackedDec::from_digits(&b.coef, false).unwrap();
        let prod = pa.mul(&pb);
        let prod_dec = Self {
            neg: neg_prod,
            kind: Kind::Finite,
            coef: prod.digits,
            exp: self.exp.saturating_add(b.exp),
        };
        prod_dec.add_sub(c, false, ctx)
    }

    // ---- 単項 ----

    /// 文脈適用の正値（plus 演算）。`0 + x` の和として扱い、
    /// 零の符号は floor なら -0、それ以外は +0。
    #[must_use]
    pub fn plus(&self, ctx: &Ctx) -> (Self, u32) {
        if let Some(r) = propagate_nan(self, None, None, ctx) {
            return r;
        }
        let (mut d, f) = self.clone().finish(ctx);
        // オペランドが厳密に零なら結果の符号は丸めモード由来
        // （floor→-0、他は+0）。非零が零に丸まった場合は符号保持。
        if d.kind == Kind::Finite && d.is_zero() && self.is_zero() {
            d.neg = ctx.rm == Rm::Floor;
        }
        (d, f)
    }

    /// 符号反転して文脈適用。`0 - x` の差として扱い、
    /// 零の符号は floor なら -0、それ以外は +0。
    #[must_use]
    pub fn minus(&self, ctx: &Ctx) -> (Self, u32) {
        if let Some(r) = propagate_nan(self, None, None, ctx) {
            return r;
        }
        let mut d = self.clone();
        d.neg = !d.neg;
        let (mut d, f) = d.finish(ctx);
        if d.kind == Kind::Finite && d.is_zero() && self.is_zero() {
            d.neg = ctx.rm == Rm::Floor;
        }
        (d, f)
    }

    /// 絶対値にして文脈適用。
    #[must_use]
    pub fn abs(&self, ctx: &Ctx) -> (Self, u32) {
        if let Some(r) = propagate_nan(self, None, None, ctx) {
            return r;
        }
        let mut d = self.clone();
        d.neg = false;
        d.finish(ctx)
    }

    // ---- 比較 ----

    /// quiet 比較。等しければ 0、小さければ -1、大きければ 1。
    /// NaN があれば quiet は qNaN を伝播、sNaN は INVALID。
    #[must_use]
    pub fn compare(&self, other: &Self, ctx: &Ctx) -> (Self, u32) {
        if self.is_nan() || other.is_nan() {
            let (n, f) = propagate_nan(self, Some(other), None, ctx).unwrap();
            return (n, f);
        }
        let ord = self.total_cmp(other);
        let v: i8 = match ord {
            Ordering::Less => -1,
            Ordering::Equal => 0,
            Ordering::Greater => 1,
        };
        (Self::finite(v < 0, vec![v.unsigned_abs()], 0), 0)
    }

    /// signaling 比較。NaN があれば必ず INVALID。
    #[must_use]
    pub fn compare_sig(&self, other: &Self, ctx: &Ctx) -> (Self, u32) {
        if self.is_nan() || other.is_nan() {
            let (n, f) = propagate_nan(self, Some(other), None, ctx).unwrap();
            return (n, f | cond::INVALID);
        }
        self.compare(other, ctx)
    }

    /// 符号込みの大小比較（NaN なしが前提）。
    fn total_cmp(&self, other: &Self) -> Ordering {
        match (self.kind, other.kind) {
            (Kind::Inf, Kind::Inf) => {
                return if self.neg == other.neg {
                    Ordering::Equal
                } else if self.neg {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            (Kind::Inf, _) => {
                return if self.neg {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            (_, Kind::Inf) => {
                return if other.neg {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
            _ => {}
        }
        let za = self.is_zero();
        let zb = other.is_zero();
        if za && zb {
            return Ordering::Equal;
        }
        match (self.neg, other.neg) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        let ord = self.abs_cmp(other);
        if self.neg { ord.reverse() } else { ord }
    }

    /// 絶対値の比較（有限が前提）。
    fn abs_cmp(&self, other: &Self) -> Ordering {
        // 零はコーホートに関わらず等しく、非零は零より大。
        match (self.is_zero(), other.is_zero()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        // 調整済み指数で比べ、同じなら係数を位置合わせして比較。
        let n1 = dlen(&self.coef) as i64;
        let n2 = dlen(&other.coef) as i64;
        let adj1 = i64::from(self.exp) + n1 - 1;
        let adj2 = i64::from(other.exp) + n2 - 1;
        if adj1 != adj2 {
            return adj1.cmp(&adj2);
        }
        // 同じ adj。係数を同じ幅に揃えて辞書順比較。
        let w = n1.max(n2) as usize;
        let mut a = self.coef.clone();
        let mut b = other.coef.clone();
        a.resize(a.len() - n1 as usize + w, 0);
        b.resize(b.len() - n2 as usize + w, 0);
        a.cmp(&b)
    }

    /// 最小値（IEEE の minNum。片方だけ NaN なら他方を返す）。
    #[must_use]
    pub fn min_num(&self, other: &Self, ctx: &Ctx) -> (Self, u32) {
        minmax(self, other, false, ctx)
    }

    /// 最大値（IEEE の maxNum）。
    #[must_use]
    pub fn max_num(&self, other: &Self, ctx: &Ctx) -> (Self, u32) {
        minmax(self, other, true, ctx)
    }

    /// 絶対値の最大値。
    #[must_use]
    pub fn max_mag(&self, other: &Self, ctx: &Ctx) -> (Self, u32) {
        minmax_mag(self, other, true, ctx)
    }

    /// 絶対値の最小値。
    #[must_use]
    pub fn min_mag(&self, other: &Self, ctx: &Ctx) -> (Self, u32) {
        minmax_mag(self, other, false, ctx)
    }

    /// 量子化。他方の指数に合わせる。結果の係数が precision を
    /// 超えるときは INVALID。Underflow は立てない規則。
    #[must_use]
    pub fn quantize(&self, other: &Self, ctx: &Ctx) -> (Self, u32) {
        if let Some(r) = propagate_nan(self, Some(other), None, ctx) {
            return r;
        }
        if self.kind == Kind::Inf || other.kind == Kind::Inf {
            if self.kind == other.kind {
                return (Self::inf(self.neg), 0);
            }
            return (Self::nan(false), cond::INVALID);
        }
        let e = i64::from(other.exp);
        // 目標係数は c * 10^(self.exp - e)。shift>0 なら桁を足し、
        // shift<0 なら桁を捨てて丸める。
        let shift = i64::from(self.exp) - e;
        let mut d = self.clone();
        let mut flags = 0u32;
        if shift < 0 {
            // 係数から -shift 桁を捨てる。
            let n = dlen(&d.coef) as i64;
            let kf = d.coef.len() - n as usize;
            let drop = (-shift).min(i64::MAX - 1);
            if n == 0 {
                d.exp = other.exp;
            } else if drop >= n {
                // 全部落ちる。drop > n ならガードは最上位桁の上の
                // 仮想 0 で、係数全体が sticky。drop == n なら
                // ガードは最上位桁そのもの。
                let (guard, sticky) = if drop == n {
                    (d.coef[kf], d.coef[kf + 1..].iter().any(|&x| x != 0))
                } else {
                    (0, d.coef[kf..].iter().any(|&x| x != 0))
                };
                let up = round_up(ctx.rm, d.neg, guard, sticky, 0);
                d.coef = vec![u8::from(up)];
                d.exp = other.exp;
                flags |= cond::ROUNDED;
                if guard != 0 || sticky {
                    flags |= cond::INEXACT;
                }
            } else {
                let keep = (n - drop) as usize;
                let split = kf + keep;
                let guard = d.coef[split];
                let sticky = d.coef[split + 1..].iter().any(|&x| x != 0);
                let last = d.coef[split - 1];
                let up = round_up(ctx.rm, d.neg, guard, sticky, last);
                d.coef.truncate(split);
                d.exp = other.exp;
                flags |= cond::ROUNDED;
                if guard != 0 || sticky {
                    flags |= cond::INEXACT;
                }
                if up {
                    let mut i = d.coef.len();
                    loop {
                        if i == kf {
                            d.coef.insert(kf, 1);
                            break;
                        }
                        i -= 1;
                        if d.coef[i] < 9 {
                            d.coef[i] += 1;
                            break;
                        }
                        d.coef[i] = 0;
                    }
                }
            }
        } else if shift > 0 {
            // 係数に 0 を足して指数を下げる（零係数は桁数を増やさない）。
            let n = dlen(&d.coef);
            let add = shift.min(i64::MAX - 1) as usize;
            if n > 0 && n + add > ctx.prec as usize {
                return (Self::nan(false), cond::INVALID);
            }
            if n > 0 {
                for _ in 0..add {
                    d.coef.push(0);
                }
            }
            d.exp = other.exp;
        } else {
            d.exp = other.exp;
        }
        if d.digits() > ctx.prec {
            return (Self::nan(false), cond::INVALID);
        }
        // 結果が有限範囲内にあること。指数は etiny 以上、
        // 調整済み指数は emax 以下（零も対象）。
        let etiny = i64::from(ctx.emin) - i64::from(ctx.prec) + 1;
        if d.is_zero() {
            if i64::from(d.exp) < etiny || i64::from(d.exp) > i64::from(ctx.emax) {
                return (Self::nan(false), cond::INVALID);
            }
        } else if d.adj_exp() > i64::from(ctx.emax) || i64::from(d.exp) < etiny {
            return (Self::nan(false), cond::INVALID);
        }
        // quantize は非正規結果に Subnormal を立てる（Underflow は立てない）。
        if !d.is_zero() && d.adj_exp() < i64::from(ctx.emin) {
            flags |= cond::SUBNORMAL;
        }
        // なお、書式バインド（IEEE quantize）で結果指数が Etop を
        // 超える場合の Clamped は呼び出し側が付与する。
        (d, flags)
    }

    /// 同じ量子かどうか。真なら 1、偽なら 0、NaN/Inf なら INVALID。
    #[must_use]
    pub fn same_quantum(&self, other: &Self) -> (Self, u32) {
        // 述語なので NaN でも例外を立てない（sNaN でも 0）。
        if self.is_nan() || other.is_nan() {
            let eq = self.is_nan() && other.is_nan();
            return (Self::finite(false, vec![u8::from(eq)], 0), 0);
        }
        if self.kind == Kind::Inf || other.kind == Kind::Inf {
            let eq = self.kind == other.kind;
            return (Self::finite(false, vec![u8::from(eq)], 0), 0);
        }
        (
            Self::finite(false, vec![u8::from(self.exp == other.exp)], 0),
            0,
        )
    }

    /// 指数の再スケール（rescale）。`other` の値が目標指数。
    /// quantize と同じ丸めだが Subnormal を立てる点が異なる。
    #[must_use]
    pub fn rescale(&self, other: &Self, ctx: &Ctx) -> (Self, u32) {
        if let Some(r) = propagate_nan(self, Some(other), None, ctx) {
            return r;
        }
        // Inf は両辺のときだけ許す（結果は self の Inf）。
        // 片方だけなら Invalid_operation。
        if self.kind == Kind::Inf || other.kind == Kind::Inf {
            if self.kind == other.kind {
                return (Self::inf(self.neg), 0);
            }
            return (Self::nan(false), cond::INVALID);
        }
        // other は整数値でなければならない。
        let Some(new_exp) = other.int_value() else {
            return (Self::nan(false), cond::INVALID);
        };
        let t = Dec::finite(false, vec![1], new_exp);
        let (d, f) = self.quantize(&t, ctx);
        // rescale は Subnormal を立てる（quantize は立てない）。
        if f & cond::INVALID == 0
            && d.kind == Kind::Finite
            && !d.is_zero()
            && d.adj_exp() < i64::from(ctx.emin)
        {
            return (d, f | cond::SUBNORMAL);
        }
        (d, f)
    }

    /// 整数値としての値（exp<0 で割り切れないなら None）。
    fn int_value(&self) -> Option<i32> {
        if self.kind != Kind::Finite {
            return None;
        }
        let mut digits = self.coef.clone();
        let mut exp = i64::from(self.exp);
        // 係数末尾の 0 と exp の負分を相殺する。
        while exp < 0 {
            match digits.last() {
                Some(&0) => {
                    digits.pop();
                    exp += 1;
                }
                None => break,
                _ => return None,
            }
        }
        let mut v: i64 = 0;
        for &d in &digits {
            v = v * 10 + i64::from(d);
        }
        v = v.saturating_mul(10i64.saturating_pow(exp.min(18) as u32));
        if self.neg {
            v = -v;
        }
        i32::try_from(v).ok()
    }

    /// 係数の末尾 0 を削る（reduce/normalize）。
    #[must_use]
    pub fn reduce(&self, ctx: &Ctx) -> (Self, u32) {
        if let Some(r) = propagate_nan(self, None, None, ctx) {
            return r;
        }
        if self.kind == Kind::Inf {
            return (Self::inf(self.neg), 0);
        }
        // 先に文脈を適用（非正規の丸め込み）してから末尾 0 を削る。
        let (mut d, flags) = self.clone().finish(ctx);
        if d.is_zero() {
            // 零の reduce は指数 0 の正準形。
            d.exp = 0;
            return (d, flags);
        }
        // 末尾 0 を削る。ただし指数は Etop（emax - prec + 1）を
        // 超えられない。ddReduce の "origami" 例がこの上限を要求する。
        let etop = ctx.emax - ctx.prec as i32 + 1;
        while d.coef.last() == Some(&0) && d.exp < etop {
            d.coef.pop();
            d.exp = d.exp.saturating_add(1);
        }
        (d, flags)
    }

    /// 整数への丸め。exact なら Inexact/Rounded を立てる（tointegralx）。
    #[must_use]
    pub fn to_integral(&self, exact: bool, ctx: &Ctx) -> (Self, u32) {
        if let Some(r) = propagate_nan(self, None, None, ctx) {
            return r;
        }
        if self.kind == Kind::Inf {
            return (Self::inf(self.neg), 0);
        }
        if self.exp >= 0 {
            // すでに整数。指数を展開せずオペランドの量子のまま返す。
            return self.clone().finish(ctx);
        }
        // 小数部を削る。削る桁数 = -exp。
        let mut c = self.clone();
        let need = (-c.exp) as usize;
        let n = dlen(&c.coef);
        if n == 0 {
            // 零。指数は 0 に揃える。
            c.exp = 0;
            return c.finish(ctx);
        }
        let mut flags = 0u32;
        if need >= n {
            let kf = c.coef.len() - n;
            // 全桁が捨てられる。ガード桁は小数第 1 位なので、係数が
            // 小数点に届かない（need > n）ときガードは仮想の 0。
            let (g, st) = if need == n {
                (c.coef[kf], c.coef[kf + 1..].iter().any(|&d| d != 0))
            } else {
                (0, c.coef[kf..].iter().any(|&d| d != 0))
            };
            let up = round_up(ctx.rm, c.neg, g, st, 0);
            c.coef = vec![u8::from(up)];
            c.exp = 0;
            if exact {
                flags |= cond::ROUNDED;
                if g != 0 || st {
                    flags |= cond::INEXACT;
                }
            }
        } else {
            let kf = c.coef.len() - n;
            let split = kf + (n - need);
            let g = c.coef[split];
            let st = c.coef[split + 1..].iter().any(|&d| d != 0);
            let last = c.coef[split - 1];
            let up = round_up(ctx.rm, c.neg, g, st, last);
            c.coef.truncate(split);
            c.exp = 0;
            if exact {
                flags |= cond::ROUNDED;
                if g != 0 || st {
                    flags |= cond::INEXACT;
                }
            }
            if up {
                let mut i = c.coef.len();
                loop {
                    if i == kf {
                        c.coef.insert(kf, 1);
                        break;
                    }
                    i -= 1;
                    if c.coef[i] < 9 {
                        c.coef[i] += 1;
                        break;
                    }
                    c.coef[i] = 0;
                }
            }
        }
        let (r, f2) = c.finish(ctx);
        // tointegral（exact=false）は条件を立てない。
        // tointegralx（exact=true）は Rounded と、非零を捨てれば Inexact。
        (r, flags | f2)
    }

    /// 平方根。
    #[must_use]
    pub fn sqrt(&self, ctx: &Ctx) -> (Self, u32) {
        if let Some(r) = propagate_nan(self, None, None, ctx) {
            return r;
        }
        if self.kind == Kind::Inf {
            if self.neg {
                return (Self::nan(false), cond::INVALID);
            }
            return (Self::inf(false), 0);
        }
        if self.is_zero() {
            let mut d = self.clone();
            d.exp = self.exp.div_euclid(2);
            return d.finish(ctx);
        }
        if self.neg {
            return (Self::nan(false), cond::INVALID);
        }
        // 値 = c * 10^e。結果指数は floor(e/2)。
        let res_exp0 = self.exp.div_euclid(2);
        let odd = self.exp.rem_euclid(2);
        // sqrt(c * 10^odd) を求める。c を 10^(2m) 倍して整数平方根。
        let mut num = self.coef.clone();
        if odd == 1 {
            num.push(0);
        }
        let np = PackedDec::from_digits(&num, false).unwrap();
        // q の桁数 ≈ (nd + 2m)/2。prec+2 桁以上になるよう m を決める。
        let nd = np.digit_len() as i64;
        let m = ((2 * ctx.prec as i64 + 4 - nd + 1) / 2).max(0);
        let mut num2 = np.digits.clone();
        num2.resize(np.digits.len() + (2 * m).max(0) as usize, 0);
        let np2 = PackedDec::from_digits(&num2, false).unwrap();
        let (q, exact) = isqrt(&np2);
        let mut coef = q.digits;
        let mut exp = i64::from(res_exp0) - m;
        if exact {
            // パディング由来の 0 を除き preferred exponent = floor(e/2) へ。
            while m > 0 && coef.last() == Some(&0) && exp < i64::from(res_exp0) {
                coef.pop();
                exp += 1;
            }
        }
        let mut d = Self {
            neg: false,
            kind: Kind::Finite,
            coef,
            exp: i32::try_from(exp).unwrap_or(0),
        };
        dtrim(&mut d.coef);
        d.finish_st(ctx, !exact)
    }
}

// ---- 演算の内部 ----

/// IEEE minNum/maxNum。
fn minmax(a: &Dec, b: &Dec, want_max: bool, ctx: &Ctx) -> (Dec, u32) {
    if let Some(r) = nan_minmax(a, b, ctx) {
        return r;
    }
    let ord = a.total_cmp(b);
    let take_a = if want_max {
        ord == Ordering::Greater
    } else {
        ord == Ordering::Less
    };
    if ord == Ordering::Equal {
        // 同値。符号が違えば正を優先（max）/負を優先（min）。
        if a.neg != b.neg {
            let sel = if want_max { !a.neg } else { a.neg };
            let (d, f) = if sel {
                a.clone().finish(ctx)
            } else {
                b.clone().finish(ctx)
            };
            return (d, f);
        }
        // 同符号同値：指数が大きい方を max は選ぶ。負値は逆。
        let pick_larger_exp = want_max != a.neg;
        let sel = if a.exp == b.exp {
            true
        } else if pick_larger_exp {
            a.exp > b.exp
        } else {
            a.exp < b.exp
        };
        let (d, f) = if sel {
            a.clone().finish(ctx)
        } else {
            b.clone().finish(ctx)
        };
        return (d, f);
    }
    let (d, f) = if take_a {
        a.clone().finish(ctx)
    } else {
        b.clone().finish(ctx)
    };
    (d, f)
}

/// IEEE maxNumMag/minNumMag。
fn minmax_mag(a: &Dec, b: &Dec, want_max: bool, ctx: &Ctx) -> (Dec, u32) {
    if let Some(r) = nan_minmax(a, b, ctx) {
        return r;
    }
    // |x| の順序。Inf は全有限値より大。
    let ord = match (a.kind == Kind::Inf, b.kind == Kind::Inf) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => a.abs_cmp(b),
    };
    let take_a = if want_max {
        ord == Ordering::Greater
    } else {
        ord == Ordering::Less
    };
    if ord == Ordering::Equal {
        // 同じ絶対値。符号が違えば正を優先（max）/負を優先（min）。
        if a.neg != b.neg {
            let sel = if want_max { !a.neg } else { a.neg };
            let (d, f) = if sel {
                a.clone().finish(ctx)
            } else {
                b.clone().finish(ctx)
            };
            return (d, f);
        }
        // 同符号：指数の規則は max/min と同じ。
        let pick_larger_exp = want_max != a.neg;
        let sel = if a.exp == b.exp {
            true
        } else if pick_larger_exp {
            a.exp > b.exp
        } else {
            a.exp < b.exp
        };
        let (d, f) = if sel {
            a.clone().finish(ctx)
        } else {
            b.clone().finish(ctx)
        };
        return (d, f);
    }
    if take_a {
        a.clone().finish(ctx)
    } else {
        b.clone().finish(ctx)
    }
}

/// 整数平方根（ニュートン法）。戻り値は (商, 厳密か)。
fn isqrt(n: &PackedDec) -> (PackedDec, bool) {
    if n.is_zero() {
        return (PackedDec::from_digits(&[0], false).unwrap(), true);
    }
    // 初期値: 10^ceil(len/2)。
    let l = n.digit_len();
    let mut x = vec![0u8; 1 + l.div_ceil(2)];
    x[0] = 1;
    let mut xp = PackedDec::from_digits(&x, false).unwrap();
    loop {
        // x' = (x + n/x) / 2。
        let (q, _r) = n.divmod(&xp).unwrap();
        let s = xp.add(&q);
        // s / 2（桁列の半分）。
        let half = half_digits(&s.digits);
        let xn = PackedDec::from_digits(&half, false).unwrap();
        if xn.cmp(&xp) != Ordering::Less {
            // 収束。xp*xp <= n < (xp+1)^2 かを確かめる。
            let sq = xp.mul(&xp);
            let exact = sq.cmp(n) == Ordering::Equal;
            return (xp, exact);
        }
        xp = xn;
    }
}

/// 桁列を 2 で割る（繰り下がり処理）。
fn half_digits(d: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(d.len());
    let mut carry = 0u8;
    for &x in d {
        let v = carry * 10 + x;
        out.push(v / 2);
        carry = v % 2;
    }
    out
}
