// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 十進浮動小数点の型定義（`Dec`・`Ctx`・`Rm`・`Kind`・`cond`）と文脈適用（`finish`）および基本補助である。

use core::cmp::Ordering;

use crate::PackedDec;

/// 例外条件フラグのビット。GDA/decTest の並び。
pub mod cond {
    /// 指数を範囲に収めた（パディング・0 化を含む）。
    pub const CLAMPED: u32 = 1;
    /// 入力の文字列が構文として受理できない。
    pub const CONV_SYNTAX: u32 = 2;
    /// 零除算。
    pub const DIV_ZERO: u32 = 4;
    /// 整数除算・剰余の商が precision を超える。
    pub const DIV_IMPOSSIBLE: u32 = 8;
    /// 0/0。
    pub const DIV_UNDEFINED: u32 = 16;
    /// 結果が厳密でない。
    pub const INEXACT: u32 = 32;
    /// 入力の桁が収まらない（extended=0 の環境）。
    pub const INSUFF_STORAGE: u32 = 64;
    /// 不正な演算。
    pub const INVALID: u32 = 128;
    /// 入力で失われた桁。
    pub const LOST_DIGITS: u32 = 256;
    /// オーバーフロー。
    pub const OVERFLOW: u32 = 512;
    /// 桁が捨てられた（0 の桁でも立つ）。
    pub const ROUNDED: u32 = 1024;
    /// 結果がサブノーマル。
    pub const SUBNORMAL: u32 = 2048;
    /// サブノーマルかつ非厳密。
    pub const UNDERFLOW: u32 = 4096;
}

/// 丸めモード。decTest の rounding 指示名に対応する。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Rm {
    /// 0 方向（切り捨て）。
    Down,
    /// 絶対値大きい方向。
    Up,
    /// 最近接（同距離は上）。
    HalfUp,
    /// 最近接（同距離は下）。
    HalfDown,
    /// 最近接（同距離は偶数）。
    HalfEven,
    /// 正の無限大方向。
    Ceiling,
    /// 負の無限大方向。
    Floor,
    /// 残す最終桁が 0/5 のときだけ絶対値大きい方向。
    Up05,
}

/// 値の種別。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// 有限値。
    Finite,
    /// 無限大。
    Inf,
    /// quiet NaN。
    Qnan,
    /// signaling NaN。
    Snan,
}

/// 演算文脈。decTest の precision/maxExponent/minExponent/rounding/clamp
/// に対応する。指数範囲は `emin..=emax`（調整済み指数の閉区間）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ctx {
    /// 係数の最大桁数。
    pub prec: u32,
    /// 調整済み指数の最大。
    pub emax: i32,
    /// 調整済み指数の最小。
    pub emin: i32,
    /// 丸めモード。
    pub rm: Rm,
    /// IEEE 交換形式のクランプ規則を適用する。
    pub clamp: bool,
}

impl Ctx {
    /// decimal64 の既定文脈（テスト用の決定値）。
    pub const DEC64: Self = Self {
        prec: 16,
        emax: 384,
        emin: -383,
        rm: Rm::HalfEven,
        clamp: false,
    };
}

/// 十進浮動小数点の値。`neg` は符号、`kind` は種別、`coef` は
/// 最上位桁から並ぶ係数（各要素 0〜9、空なら [0] として扱う）、
/// `exp` は係数の小数点位置（値は `±coef * 10^exp`）。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Dec {
    /// 符号（NaN を含む全種別で意味を持つ）。
    pub neg: bool,
    /// 種別。
    pub kind: Kind,
    /// 係数の桁（最上位から）。有限値の桁数は `digits()` が返す。
    /// NaN では診断情報の桁として使う。
    pub coef: Vec<u8>,
    /// 指数。
    pub exp: i32,
}

// ---- 基本補助 ----

/// 係数の有効桁数（先頭の 0 を除いた桁数）。
pub(super) fn dlen(d: &[u8]) -> usize {
    let n = d.iter().take_while(|&&x| x == 0).count();
    d.len() - n
}

/// 先頭の 0 を削る。全 0 なら 1 桁残す。
pub(super) fn dtrim(d: &mut Vec<u8>) {
    let first = d.iter().position(|&x| x != 0).unwrap_or(d.len() - 1);
    d.drain(0..first);
}

/// 数字列を係数にする。全桁 0〜9 でなければ `None`。
pub(super) fn parse_digits(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() {
        return Some(Vec::new());
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(s.bytes().map(|b| b - b'0').collect())
}

/// 絶対値の加算（桁列同士）。
pub(super) fn abs_add(a: &[u8], b: &[u8]) -> Vec<u8> {
    let pa = PackedDec::from_digits(a, false).unwrap();
    let pb = PackedDec::from_digits(b, false).unwrap();
    pa.add(&pb).digits
}

/// 絶対値の減算（|a| >= |b| が前提）。
pub(super) fn abs_sub(a: &[u8], b: &[u8]) -> Vec<u8> {
    let pa = PackedDec::from_digits(a, false).unwrap();
    let pb = PackedDec::from_digits(b, false).unwrap();
    pa.sub(&pb).digits
}

/// 桁列の絶対値比較（先頭の 0 は無視）。
pub(super) fn abs_cmp(a: &[u8], b: &[u8]) -> Ordering {
    let pa = PackedDec::from_digits(a, false).unwrap();
    let pb = PackedDec::from_digits(b, false).unwrap();
    pa.cmp(&pb)
}

/// 係数を 10^s 倍する（末尾に 0 を足す）。
pub(super) fn scale_coef(coef: &[u8], s: i64) -> Vec<u8> {
    let mut v = coef.to_vec();
    v.resize(coef.len() + usize::try_from(s).unwrap_or(0), 0);
    v
}

/// 位置 p の桁。係数は最上位から並ぶので、最下位桁の位置が s なら
/// 位置 p の桁は `coef[len - 1 - (p - s)]`。
fn digit_at(coef: &[u8], s: i64, p: i64) -> u8 {
    let n = dlen(coef) as i64;
    if p < s || p >= s + n {
        0
    } else {
        coef[coef.len() - 1 - (p - s) as usize]
    }
}

/// `a * 10^sa` と `b * 10^sb` の絶対値比較。桁を素材化せず
/// 位置のスキャンで比べる（指数差が巨大でも桁数ぶんで済む）。
pub(super) fn cmp_sparse(a: &[u8], sa: i64, b: &[u8], sb: i64) -> Ordering {
    let na = dlen(a) as i64;
    let nb = dlen(b) as i64;
    // 0 は位置に関係なく最小。
    match (na == 0, nb == 0) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Less,
        (false, true) => return Ordering::Greater,
        _ => {}
    }
    let ta = sa + na;
    let tb = sb + nb;
    if ta != tb {
        return ta.cmp(&tb);
    }
    let mut p = ta - 1;
    let lo = sa.min(sb);
    while p >= lo {
        let da = digit_at(a, sa, p);
        let db = digit_at(b, sb, p);
        if da != db {
            return da.cmp(&db);
        }
        p -= 1;
    }
    Ordering::Equal
}

/// lo 部分（位置 < low）の加算の繰り上がりと sticky。
/// (carry_into_low, sticky_below_low) を返す。
pub(super) fn lo_add_carry(lo_a: &[u8], sa: i64, lo_b: &[u8], sb: i64, low: i64) -> (bool, bool) {
    // 位置を昇順に走査。両方の係数の非零位置の和集合を集める。
    let mut positions = Vec::new();
    for (coef, s) in [(lo_a, sa), (lo_b, sb)] {
        let n = dlen(coef) as i64;
        let base = coef.len() - n as usize;
        for (k, &d) in coef[base..].iter().enumerate() {
            if d != 0 {
                positions.push(s + n - 1 - k as i64);
            }
        }
    }
    positions.sort_unstable();
    positions.dedup();
    let mut carry = 0u8;
    let mut sticky = false;
    let mut prev: Option<i64> = None;
    for p in positions {
        if p >= low {
            break;
        }
        // 隙間に carry が残っていればその位置の桁は 1 → sticky になり
        // 繰り上がりは死ぬ。
        if let Some(q) = prev
            && p > q + 1
            && carry == 1
        {
            sticky = true;
            carry = 0;
        }
        let s = digit_at(lo_a, sa, p) + digit_at(lo_b, sb, p) + carry;
        if !s.is_multiple_of(10) {
            sticky = true;
        }
        carry = u8::from(s >= 10);
        prev = Some(p);
    }
    let carry_out = if carry == 1 {
        match prev {
            Some(q) if q + 1 == low => true,
            Some(q) if q + 1 < low => {
                sticky = true;
                false
            }
            _ => false,
        }
    } else {
        false
    };
    (carry_out, sticky)
}

/// 桁列の整数を 1 減らす（非零が前提。全零はそのまま）。
pub(super) fn dec1(v: &mut [u8]) {
    if v.iter().all(|&d| d == 0) {
        return;
    }
    let mut i = v.len();
    loop {
        i -= 1;
        if v[i] > 0 {
            v[i] -= 1;
            break;
        }
        v[i] = 9;
    }
}

/// 丸めの繰り上げ判定。guard は捨てる先頭桁、sticky はそれ以下に
/// 非零があるか、last は残す最終桁。
pub(super) fn round_up(rm: Rm, neg: bool, guard: u8, sticky: bool, last: u8) -> bool {
    match rm {
        Rm::Down => false,
        Rm::Up => guard != 0 || sticky,
        Rm::HalfUp => guard >= 5,
        Rm::HalfDown => guard > 5 || (guard == 5 && sticky),
        Rm::HalfEven => guard > 5 || (guard == 5 && (sticky || last % 2 == 1)),
        Rm::Ceiling => !neg && (guard != 0 || sticky),
        Rm::Floor => neg && (guard != 0 || sticky),
        // 05up: 0 か 5 のときだけ上げる。
        Rm::Up05 => (guard != 0 || sticky) && (last == 0 || last == 5),
    }
}

/// NaN 伝播。sNaN があれば INVALID を立てて quiet にした最初の sNaN、
/// なければ最初の qNaN を返す。ペイロードは precision に丸め、符号は保持する。
pub(super) fn propagate_nan(
    a: &Dec,
    b: Option<&Dec>,
    c: Option<&Dec>,
    ctx: &Ctx,
) -> Option<(Dec, u32)> {
    let mut flags = 0u32;
    let mut pick: Option<&Dec> = None;
    for d in [a, b.unwrap_or(a), c.unwrap_or(a)] {
        if d.kind == Kind::Snan {
            flags |= cond::INVALID;
            if pick.is_none() {
                pick = Some(d);
            }
        }
    }
    if flags != 0 {
        let src = pick.unwrap();
        let mut n = src.clone();
        n.kind = Kind::Qnan;
        // ペイロードは precision に収める（下位桁を残す）。
        if n.digits() > ctx.prec {
            let drop = n.coef.len() - ctx.prec as usize;
            n.coef.drain(0..drop);
        }
        return Some((n, flags));
    }
    for d in [a, b.unwrap_or(a), c.unwrap_or(a)] {
        if d.is_nan() {
            let mut n = d.clone();
            if n.digits() > ctx.prec {
                let drop = n.coef.len() - ctx.prec as usize;
                n.coef.drain(0..drop);
            }
            return Some((n, flags));
        }
    }
    None
}

/// IEEE minNum/maxNum の NaN 規則。片方だけ NaN なら他方を返す
/// （sNaN は INVALID 付き）。両方 NaN なら伝播。
pub(super) fn nan_minmax(a: &Dec, b: &Dec, ctx: &Ctx) -> Option<(Dec, u32)> {
    if !a.is_nan() && !b.is_nan() {
        return None;
    }
    // sNaN があれば常に quiet 化した NaN + INVALID。
    if a.kind == Kind::Snan || b.kind == Kind::Snan {
        let (n, f) = propagate_nan(a, Some(b), None, ctx).unwrap();
        return Some((n, f));
    }
    if a.is_nan() && b.is_nan() {
        let (n, f) = propagate_nan(a, Some(b), None, ctx).unwrap();
        return Some((n, f));
    }
    // qNaN だけなら他方のオペランドを返す（符号は保持）。
    let d = if a.is_nan() { b } else { a };
    let (r, fr) = d.clone().finish(ctx);
    Some((r, fr))
}

impl Dec {
    /// 有限値を作る。係数の先頭 0 は削る（全 0 なら [0]）。
    #[must_use]
    pub fn finite(neg: bool, coef: Vec<u8>, exp: i32) -> Self {
        let mut c = coef;
        if c.is_empty() {
            c.push(0);
        }
        dtrim(&mut c);
        Self {
            neg,
            kind: Kind::Finite,
            coef: c,
            exp,
        }
    }

    /// ゼロ。
    #[must_use]
    pub fn zero(neg: bool) -> Self {
        Self {
            neg,
            kind: Kind::Finite,
            coef: vec![0],
            exp: 0,
        }
    }

    /// 無限大。
    #[must_use]
    pub fn inf(neg: bool) -> Self {
        Self {
            neg,
            kind: Kind::Inf,
            coef: vec![0],
            exp: 0,
        }
    }

    /// NaN。signaling なら sNaN。
    #[must_use]
    pub fn nan(signaling: bool) -> Self {
        Self {
            neg: false,
            kind: if signaling { Kind::Snan } else { Kind::Qnan },
            coef: vec![0],
            exp: 0,
        }
    }

    /// NaN かどうか。
    #[must_use]
    pub fn is_nan(&self) -> bool {
        matches!(self.kind, Kind::Qnan | Kind::Snan)
    }

    /// ゼロかどうか（有限で係数が全 0）。
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.kind == Kind::Finite && self.coef.iter().all(|&d| d == 0)
    }

    /// 係数の桁数（先頭の 0 を除く）。
    #[must_use]
    pub fn digits(&self) -> u32 {
        dlen(&self.coef) as u32
    }

    /// 調整済み指数 `exp + digits - 1`。
    #[must_use]
    pub fn adj_exp(&self) -> i64 {
        i64::from(self.exp) + i64::from(self.digits()) - 1
    }

    // ---- 文脈の適用 ----

    /// 文脈を適用する。丸め・サブノーマル・オーバーフロー・クランプを
    /// ここで処理し、条件フラグを返す。
    pub fn finish(self, ctx: &Ctx) -> (Self, u32) {
        self.finish_st(ctx, false)
    }

    /// `finish` に加えて捨てた分の sticky を供給する。商や剰余の
    /// 下位に非零があることを丸め判定に伝えるために使う。
    pub(super) fn finish_st(mut self, ctx: &Ctx, sticky_in: bool) -> (Self, u32) {
        if self.kind != Kind::Finite {
            return (self, 0);
        }
        let mut flags = 0u32;
        let p = ctx.prec.max(1) as usize;
        let etiny = i64::from(ctx.emin) - i64::from(ctx.prec) + 1;
        let etop = i64::from(ctx.emax) - i64::from(ctx.prec) + 1;
        dtrim(&mut self.coef);
        if self.is_zero() {
            // 零。指数は [etiny, emax]、clamp=1 では [etiny, etop] に収める。
            self.coef.clear();
            self.coef.push(0);
            let hi = if ctx.clamp { etop } else { i64::from(ctx.emax) };
            if i64::from(self.exp) < etiny {
                self.exp = etiny as i32;
                flags |= cond::CLAMPED;
            } else if i64::from(self.exp) > hi {
                self.exp = hi as i32;
                flags |= cond::CLAMPED;
            }
            return (self, flags);
        }
        let n = dlen(&self.coef);
        let keep_from = self.coef.len() - n;
        let sub = self.adj_exp() < i64::from(ctx.emin);
        if sub {
            flags |= cond::SUBNORMAL;
        }
        // 捨てる桁数。precision 超過分と etiny 未満分の大きい方。
        let mut drop = n as i64 - p as i64;
        if sub {
            drop = drop.max(etiny - i64::from(self.exp));
        }
        if drop > 0 {
            let keep = n as i64 - drop; // 残る桁数（<= 0 なら全部落ちる）
            // ガード桁の位置は exp+drop-1。係数がそこまで届かなければ
            // guard=0 で sticky だけ見る。
            let (guard, sticky, last) = if keep < 0 {
                (
                    0u8,
                    self.coef[keep_from..].iter().any(|&d| d != 0) || sticky_in,
                    0u8,
                )
            } else {
                let keep = keep as usize;
                if keep == 0 {
                    (
                        self.coef[keep_from],
                        self.coef[keep_from + 1..].iter().any(|&d| d != 0) || sticky_in,
                        0u8,
                    )
                } else {
                    let split = keep_from + keep;
                    (
                        self.coef[split],
                        self.coef[split + 1..].iter().any(|&d| d != 0) || sticky_in,
                        self.coef[split - 1],
                    )
                }
            };
            let up = round_up(ctx.rm, self.neg, guard, sticky, last);
            self.coef.truncate(keep_from + keep.max(0) as usize);
            self.exp = (i64::from(self.exp) + drop).min(i64::from(i32::MAX)) as i32;
            flags |= cond::ROUNDED;
            if guard != 0 || sticky {
                flags |= cond::INEXACT;
            }
            if keep <= 0 {
                self.coef.clear();
                self.coef.push(u8::from(up));
            } else if up {
                let mut i = self.coef.len();
                loop {
                    if i == keep_from {
                        self.coef.insert(keep_from, 1);
                        break;
                    }
                    i -= 1;
                    if self.coef[i] < 9 {
                        self.coef[i] += 1;
                        break;
                    }
                    self.coef[i] = 0;
                }
                if self.coef.len() - keep_from > p {
                    self.coef.pop();
                    self.exp = self.exp.saturating_add(1);
                }
            }
            if self.is_zero() {
                // 係数が 0 になった。指数は etiny、Clamped を立てる。
                self.exp = etiny as i32;
                flags |= cond::CLAMPED;
            }
        }
        if flags & cond::SUBNORMAL != 0 && flags & cond::INEXACT != 0 {
            flags |= cond::UNDERFLOW;
        }
        if self.is_zero() {
            return (self, flags);
        }
        // オーバーフロー。調整済み指数が emax を超えた。
        if self.adj_exp() > i64::from(ctx.emax) {
            flags |= cond::OVERFLOW | cond::INEXACT | cond::ROUNDED;
            let to_inf = match ctx.rm {
                Rm::Down | Rm::Up05 => false,
                Rm::Ceiling => !self.neg,
                Rm::Floor => self.neg,
                _ => true,
            };
            if to_inf {
                return (Self::inf(self.neg), flags);
            }
            return (Self::finite(self.neg, vec![9; p], etop as i32), flags);
        }
        // クランプ。exp > etop なら係数に 0 を足して etop に合わせる。
        if ctx.clamp && i64::from(self.exp) > etop {
            let pad = (i64::from(self.exp) - etop) as usize;
            if dlen(&self.coef) + pad <= p {
                for _ in 0..pad {
                    self.coef.push(0);
                }
                self.exp = etop as i32;
                flags |= cond::CLAMPED;
            }
        }
        (self, flags)
    }
}
