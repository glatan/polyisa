// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Power（ppc64）の十進浮動小数点（DFP64）算術・比較・丸め・変換演算である。

use polyisa_sem::{Backend, Cmp, W64, W128};

use super::dfp_fmt::*;
use super::state::*;

/// 有限値同士の加減算の中核（exact + guard + sticky モデル）。
///
/// 戻り値は (係数 u64、指数 = バイアス付き u64、符号、ガード桁、sticky)。
/// 係数は 16 桁以下とは限らない（呼び出し側で丸める）。
#[allow(clippy::too_many_lines)]
#[allow(clippy::type_complexity)]
pub(super) fn d64_addsub_fin<B: Backend>(
    b: &mut B,
    x: &D64<B>,
    y: &D64<B>,
    sub: bool,
) -> (B::V<W64>, B::V<W64>, B::B, B::V<W64>, B::B) {
    let ys = if sub { bnot(b, y.sgn) } else { y.sgn };
    // 大きい指数側を hi に。
    let ahi = b.cmp(Cmp::GtU, x.be, y.be);
    let hco = b.select(ahi, x.cb, y.cb);
    let hbe = b.select(ahi, x.be, y.be);
    let hsg = bsel_b(b, ahi, x.sgn, ys);
    let lco = b.select(ahi, y.cb, x.cb);
    let lbe = b.select(ahi, y.be, x.be);
    let lsg = bsel_b(b, ahi, ys, x.sgn);
    let d = b.sub(hbe, lbe);
    // 同符号 → 加算、異符号 → |hi - lo|。
    let nh = bnot(b, hsg);
    let nl = bnot(b, lsg);
    let s1 = band(b, hsg, lsg);
    let s2 = band(b, nh, nl);
    let same = bor(b, s1, s2);
    // ---- d <= 22：u128 で厳密に C = |hi*10^d ± lo| ----
    let pw = pow10_128(b, d);
    let hco128 = b.zext::<W64, W128>(hco);
    let hc128 = b.mul(hco128, pw);
    let lc128 = b.zext::<W64, W128>(lco);
    let sum128 = b.add(hc128, lc128);
    let hge = b.cmp(Cmp::GeU, hc128, lc128);
    let dif1 = b.sub(hc128, lc128);
    let dif2 = b.sub(lc128, hc128);
    let dif128 = b.select::<W128>(hge, dif1, dif2);
    let c128 = b.select::<W128>(same, sum128, dif128);
    let n = ndig128(b, c128);
    // 上 16 桁 + ガード + sticky を取り出す。
    let c16 = k(b, 16);
    let big = b.cmp(Cmp::GtU, n, c16);
    let sh = {
        let s = b.sub(n, c16);
        let z = k(b, 0);
        b.select(big, s, z)
    };
    let pwsh = pow10_128(b, sh);
    let q128 = b.udiv(c128, pwsh);
    let r128 = b.urem(c128, pwsh);
    // guard = r / 10^(sh-1)、sticky = r mod 10^(sh-1) != 0。
    let one = k(b, 1);
    let shm1 = {
        let s = b.sub(sh, one);
        let z = k(b, 0);
        b.select(big, s, z)
    };
    let pwshm1 = pow10_128(b, shm1);
    let g128 = b.udiv(r128, pwshm1);
    let s128 = b.urem(r128, pwshm1);
    let z128 = k128(b, 0);
    let sticky_lo = b.cmp(Cmp::Ne, s128, z128);
    let g_small = b.trunc::<W128, W64>(g128);
    let q_small = b.trunc::<W128, W64>(q128);
    // 結果のバイアス付き指数：下位桁を sh 桁捨てたので be = lbe + sh。
    let be_small = b.add(lbe, sh);
    let sgn_dif = bsel_b(b, hge, hsg, lsg);
    let sgn_small = bsel_b(b, same, hsg, sgn_dif);
    // ---- d > 22：分岐 ----
    let d22 = k(b, 22);
    let far = b.cmp(Cmp::GtU, d, d22);
    let lo_nz = {
        let z = k(b, 0);
        b.cmp(Cmp::Ne, lco, z)
    };
    let hnd = ndig64(b, hco);
    let h_pos = {
        let t = b.add(d, hnd);
        b.sub(t, one)
    };
    // be = lbe + h_pos - 15（窓の最下位位置に合わせる）。
    let be_far_same = {
        let t = b.add(lbe, h_pos);
        let k15 = k(b, 15);
        b.sub(t, k15)
    };
    let k15v = k(b, 15);
    // 同符号で遠い → C = hi*10^d + lo（桁は混ざらない）。係数は
    // 位置 wbot_s..h_pos の 16 桁を組み立て、ガードは wbot_s-1、
    // それ未満に残る lo の桁が sticky（hi の桁は全て位置 d 以上）。
    let wbot_s = b.sub(h_pos, k15v);
    let gpos_s = b.sub(wbot_s, one);
    let dig_same = |b: &mut B, p: B::V<W64>| -> B::V<W64> {
        let pge = b.cmp(Cmp::GeU, p, d);
        let pd_d = b.sub(p, d);
        let d_hi = digit_at(b, hco, pd_d);
        let d_lo = digit_at(b, lco, p);
        b.select(pge, d_hi, d_lo)
    };
    let mut cbw_s = k(b, 0);
    let mut p10s = 1u64;
    for i in 0..16u64 {
        let iv = k(b, i);
        let p = b.add(wbot_s, iv);
        let dg = dig_same(b, p);
        let pv = k(b, p10s);
        let t = b.mul(dg, pv);
        cbw_s = b.add(cbw_s, t);
        p10s *= 10;
    }
    let g_far_same = dig_same(b, gpos_s);
    // sticky：ガード位置より下の lo の桁（pow10_64 は 10^19 で飽和し、
    // lo は 16 桁以下なので gpos_s >= 19 なら lo 全体が残る）。
    let pw_s = pow10_64(b, gpos_s);
    let lo_rem_s = b.urem(lco, pw_s);
    let zv_r = k(b, 0);
    let s_far_same = b.cmp(Cmp::Ne, lo_rem_s, zv_r);
    // 異符号で遠い → C = (hi-1)*10^d + (10^d - lo) の区分的な桁。
    // lo == 0 のとき C = hi*10^d そのもの（補数分解はしない）。
    // 最上位位置 h、係数の 16 桁を組み立てる。
    let c1m = {
        let t = k(b, 1);
        b.sub(hco, t)
    };
    let c1m_nz = {
        let z = k(b, 0);
        b.cmp(Cmp::Ne, c1m, z)
    };
    let nd1m = ndig64(b, c1m);
    // hi=1（c1m=0）のとき C = 10^d - lo で h = d-1。lo=0 なら hi の高さ。
    let h_diff = {
        let t = b.add(d, nd1m);
        let t = b.sub(t, one);
        let dm1 = b.sub(d, one);
        let sel_nz = b.select(c1m_nz, t, dm1);
        let t2 = b.add(d, hnd);
        let sel_z = b.sub(t2, one);
        b.select(lo_nz, sel_nz, sel_z)
    };
    let wbot = b.sub(h_diff, k15v); // ウィンドウの最下位
    let lz2 = low_nz_pos(b, lco);
    let lco_nz = lo_nz;
    // 位置 p の C の桁：p >= d → (hi-1) の桁（lo=0 なら hi の桁）、
    // p < d → 10^d - lo の補数桁（lo=0 なら 0）。
    let dig = |b: &mut B, p: B::V<W64>| -> B::V<W64> {
        // p >= d → digit(hi-1 or hi, p-d)
        let pge = b.cmp(Cmp::GeU, p, d);
        let pd_d = b.sub(p, d);
        let d_hi1 = digit_at(b, c1m, pd_d);
        let d_hi0 = digit_at(b, hco, pd_d);
        let d_hi = b.select(lco_nz, d_hi1, d_hi0);
        // p < d → 10^d - lo の桁：
        //   p < lz2 → 0、p == lz2 → 10 - lo[p]、p > lz2 → 9 - lo[p]
        let d2p = digit_at(b, lco, p);
        let eq_lz = b.cmp(Cmp::Eq, p, lz2);
        let gt_lz = b.cmp(Cmp::GtU, p, lz2);
        let ten = k(b, 10);
        let nine = k(b, 9);
        let at_lz = b.sub(ten, d2p);
        let above = b.sub(nine, d2p);
        let zv = k(b, 0);
        let comp0 = b.select(eq_lz, at_lz, zv);
        let comp = b.select(gt_lz, above, comp0);
        let lo_d = b.select(lco_nz, comp, zv);
        b.select(pge, d_hi, lo_d)
    };
    // 17 桁分（guard 含む）を集める。
    let mut cbw = k(b, 0);
    let mut p10 = 1u64;
    for i in 0..16u64 {
        let iv = k(b, i);
        let p = b.add(wbot, iv);
        let dg = dig(b, p);
        let pv = k(b, p10);
        let t = b.mul(dg, pv);
        cbw = b.add(cbw, t);
        p10 *= 10;
    }
    let gpos = b.sub(wbot, one);
    let g_far = dig(b, gpos);
    // sticky：ガード位置より下に残る桁。補数領域の低 gpos 桁の和は
    // (10^gpos - (lo mod 10^gpos)) mod 10^gpos で、非零 ⇔ lo mod 10^gpos != 0。
    // （lo != 0 であっても残りが全部 9 なら sticky は立たない）。
    let pw_d = pow10_64(b, gpos);
    let lo_rem_d = b.urem(lco, pw_d);
    let s_far_diff = b.cmp(Cmp::Ne, lo_rem_d, zv_r);
    let cb_far = b.select(same, cbw_s, cbw);
    let be_far = {
        let t = b.add(lbe, h_diff);
        let k15 = k(b, 15);
        let be_d = b.sub(t, k15);
        b.select(same, be_far_same, be_d)
    };
    let g_far2 = b.select(same, g_far_same, g_far);
    let s_far = bsel_b(b, same, s_far_same, s_far_diff);
    // 異符号の符号は hi の符号（|hi*10^d| > |lo|）。
    let sgn_far = hsg;
    // 退化ケース：片方の係数が 0 → 結果は他方のオペランドそのもの
    // （0E+大指数 + 小さい値 = 小さい値。同符号では lsg==hsg、
    // 異符号で hi=0 なら結果は -lo → lsg）。
    let hco_z = {
        let z = k(b, 0);
        b.cmp(Cmp::Eq, hco, z)
    };
    let nlo = bnot(b, lo_nz);
    let degen = bor(b, hco_z, nlo);
    let cb_deg = b.select(hco_z, lco, hco);
    let be_deg = b.select(hco_z, lbe, hbe);
    let sgn_deg = bsel_b(b, hco_z, lsg, hsg);
    let cb0 = b.select(far, cb_far, q_small);
    let be0 = b.select(far, be_far, be_small);
    let g0 = b.select(far, g_far2, g_small);
    let sgn0 = bsel_b(b, far, sgn_far, sgn_small);
    let cb = b.select(degen, cb_deg, cb0);
    let be = b.select(degen, be_deg, be0);
    let zg = k(b, 0);
    let g = b.select(degen, zg, g0);
    let st1 = band(b, far, s_far);
    let nfar = bnot(b, far);
    let st2 = band(b, nfar, sticky_lo);
    let st0 = bor(b, st1, st2);
    let ndegen = bnot(b, degen);
    let st = band(b, st0, ndegen);
    let sgn = bsel_b(b, degen, sgn_deg, sgn0);
    (cb, be, sgn, g, st)
}

/// 結果の仕上げ：丸め・指数境界・ゼロ正規化・エンコード。
/// 戻り値 (64 ビットの DFP 値, フラグ値)。
#[allow(clippy::too_many_lines)]
pub(super) fn d64_fin<B: Backend>(
    b: &mut B,
    sgn: B::B,
    cb_in: B::V<W64>,
    be_in: B::V<W64>,
    g_in: B::V<W64>,
    sticky_in: B::B,
    rm: B::V<W64>,
) -> (B::V<W64>, B::V<W64>) {
    // 1) 16 桁への丸め（carry で 10^15 + 指数+1）。
    let (cb0, carry) = round_coeff(b, cb_in, g_in, sticky_in, sgn, rm);
    let one = k(b, 1);
    let be1 = b.add(be_in, one);
    let mut be = b.select(carry, be1, be_in);
    let m15 = k(b, 1_000_000_000_000_000);
    let mut cb = b.select(carry, m15, cb0);
    let z = k(b, 0);
    let g0nz = b.cmp(Cmp::Ne, g_in, z);
    let inexact = bor(b, g0nz, sticky_in);
    // 2) be < 0 → 係数を右にずらして Etiny にクランプ。
    let neg = b.cmp(Cmp::LtS, be, z);
    let sh = {
        let s0 = b.sub(z, be); // -be
        let m34 = k(b, 34);
        let gt = b.cmp(Cmp::GtU, s0, m34);
        b.select(gt, m34, s0)
    };
    // sh 桁を落とす。落ちた最上位が新しいガード、残りと旧 g/sticky が sticky。
    let pw = pow10_128(b, sh);
    let cb128 = b.zext::<W64, W128>(cb);
    let q = b.udiv(cb128, pw);
    let r = b.urem(cb128, pw);
    let shm1 = b.sub(sh, one);
    let sh1v = b.cmp(Cmp::GeU, sh, one);
    let shm1c = b.select(sh1v, shm1, z);
    let pwm1 = pow10_128(b, shm1c);
    let g2v = b.udiv(r, pwm1);
    let s2v = b.urem(r, pwm1);
    let z128 = k128(b, 0);
    let s2b = b.cmp(Cmp::Ne, s2v, z128);
    let t1 = bor(b, g0nz, sticky_in);
    let t2 = bor(b, s2b, t1);
    let s_merged = bsel_b(b, sh1v, t2, sticky_in);
    let g2t = b.trunc::<W128, W64>(g2v);
    let g2 = b.select(sh1v, g2t, g_in);
    let cb2 = b.trunc::<W128, W64>(q);
    let (cb3, c3) = round_coeff(b, cb2, g2, s_merged, sgn, rm);
    let be2 = b.add(z, one);
    let cb3f = b.select(c3, m15, cb3);
    let be3 = b.select(c3, be2, z);
    let g2nz = b.cmp(Cmp::Ne, g2, z);
    let inex2 = bor(b, g2nz, s_merged);
    cb = b.select(neg, cb3f, cb);
    be = b.select(neg, be3, be);
    let inex_n = band(b, neg, inex2);
    let inexact2 = bor(b, inexact, inex_n);
    // UX：非正規化で桁が落ちて inexact になったとき（近似）。
    let ux = band(b, neg, inex2);
    // 3) be > 767 → 係数を左にずらしてクランプ、無理ならオーバーフロー。
    let m767 = k(b, 767);
    let over = b.cmp(Cmp::GtU, be, m767);
    let ndc = ndig64(b, cb);
    let k16v = k(b, 16);
    let room = b.sub(k16v, ndc);
    let excess = b.sub(be, m767);
    let shv = {
        let gt = b.cmp(Cmp::GtU, excess, room);
        b.select(gt, room, excess)
    };
    let pw2 = pow10_64(b, shv);
    let cb4 = b.mul(cb, pw2);
    let be4 = b.sub(be, shv);
    let be4o = b.cmp(Cmp::GtU, be4, m767);
    let still_over = band(b, over, be4o);
    let cb5 = b.select(over, cb4, cb);
    let be5 = b.select(over, be4, be);
    // オーバーフロー結果：rm による Inf/最大有限。
    let down = {
        let rm1 = b.cmp(Cmp::Eq, rm, one);
        let k2 = k(b, 2);
        let rm2 = b.cmp(Cmp::Eq, rm, k2);
        let k3 = k(b, 3);
        let rm3 = b.cmp(Cmp::Eq, rm, k3);
        let c2 = band(b, rm2, sgn);
        let nsgn = bnot(b, sgn);
        let f3 = band(b, rm3, nsgn);
        bor3(b, rm1, c2, f3)
    };
    let mfin = k(b, 9_999_999_999_999_999);
    let maxfin = d64_enc(b, sgn, m767, mfin);
    let infw = d64_inf(b, sgn);
    let ovres = b.select(down, maxfin, infw);
    // 4) ゼロ：指数を [0,767] にクランプした ±0。
    let z2 = k(b, 0);
    let cbz = b.cmp(Cmp::Eq, cb5, z2);
    let bez = {
        let lo = b.cmp(Cmp::LtS, be5, z2);
        let hi = b.cmp(Cmp::GtU, be5, m767);
        let c1 = b.select(hi, m767, be5);
        b.select(lo, z2, c1)
    };
    let zw = d64_enc(b, sgn, bez, z2);
    // 5) 合成。
    let w_fin = d64_enc(b, sgn, be5, cb5);
    let w1 = b.select(still_over, ovres, w_fin);
    let w = b.select(cbz, zw, w1);
    // フラグ：inexact → XX|FI、UX、オーバーフロー → OX|XX|FI。
    let xx = bsel64(b, inexact2, FPSCR_XX | FPSCR_FI, 0);
    let uxv = bsel64(b, ux, FPSCR_UX, 0);
    let oxv = bsel64(b, still_over, FPSCR_OX | FPSCR_XX | FPSCR_FI, 0);
    let f1 = b.or(xx, uxv);
    let flags = b.or(f1, oxv);
    (w, flags)
}

/// 加減算（dadd/dsub）。戻り値は結果ワード。FPSCR 更新込み。
#[allow(clippy::too_many_lines)]
pub(super) fn d64_addsub<B: Backend>(
    b: &mut B,
    xw: B::V<W64>,
    yw: B::V<W64>,
    sub: bool,
    rm: B::V<W64>,
) -> B::V<W64> {
    let x = d64_dec(b, xw);
    let y = d64_dec(b, yw);
    let ys = if sub { bnot(b, y.sgn) } else { y.sgn };
    let (cb, be, sgn, g, st) = d64_addsub_fin(b, &x, &y, sub);
    // 結果が零なら符号を規則で決める：両負か RDN なら -0。
    let z = k(b, 0);
    let is_z = b.cmp(Cmp::Eq, cb, z);
    let xsy = bxor(b, x.sgn, ys);
    let same_s = bnot(b, xsy);
    let k3 = k(b, 3);
    let rm3 = b.cmp(Cmp::Eq, rm, k3);
    let z1 = band(b, same_s, x.sgn);
    let nsame = bnot(b, same_s);
    let z2 = band(b, nsame, rm3);
    let zsgn = bor(b, z1, z2);
    let sgn_eff = bsel_b(b, is_z, zsgn, sgn);
    let (fw, ff) = d64_fin(b, sgn_eff, cb, be, g, st, rm);
    // 特殊値：NaN 伝播 → inf+(-inf) → inf の順。
    let anynan = bor(b, x.nan, y.nan);
    let xq = quiet64(b, xw);
    let yq = quiet64(b, yw);
    // sNaN を優先（quiet 化）：x.snan→xq、y.snan→yq、次に x の qNaN、
    // 最後に y の qNaN（SPEC-POWER-ISA のアクション表）。
    let nys = bnot(b, y.snan);
    let pxq = band(b, x.nan, nys);
    let px = bor(b, x.snan, pxq);
    let nanw = b.select(px, xq, yq);
    let sd = bxor(b, x.sgn, ys);
    let isi = band3(b, x.inf, y.inf, sd);
    let iw1 = d64_inf(b, x.sgn);
    let iw2 = d64_inf(b, ys);
    let infw = b.select(x.inf, iw1, iw2);
    let anyinf = bor(b, x.inf, y.inf);
    let w1 = b.select(anyinf, infw, fw);
    let qb = zero_b(b);
    let qnw = d64_qnan(b, qb);
    let w2 = b.select(isi, qnw, w1);
    let w = b.select(anynan, nanw, w2);
    // フラグ：NaN 系では sNaN のみ VX|VXSNAN（qNaN は無通知で伝播）、
    // isi → VXISI、それ以外は有限経路のフラグ。NaN 優先なので isi より先。
    let f_snan = k(b, FPSCR_VX | FPSCR_VXSNAN);
    let f_isi = k(b, FPSCR_VX | FPSCR_VXISI);
    let snan = bor(b, x.snan, y.snan);
    let f_nan = b.select(snan, f_snan, z);
    let f2 = b.select(isi, f_isi, ff);
    let flags = b.select(anynan, f_nan, f2);
    fpscr_raise_v(b, flags);
    let frf = d64_fprf(b, w);
    fpscr_set_fprf(b, frf);
    w
}

/// 乗算（dmul）。
pub(super) fn d64_mul<B: Backend>(
    b: &mut B,
    xw: B::V<W64>,
    yw: B::V<W64>,
    rm: B::V<W64>,
) -> B::V<W64> {
    let x = d64_dec(b, xw);
    let y = d64_dec(b, yw);
    let sgn = bxor(b, x.sgn, y.sgn);
    let xc = b.zext::<W64, W128>(x.cb);
    let yc = b.zext::<W64, W128>(y.cb);
    let p128 = b.mul(xc, yc);
    let n = ndig128(b, p128);
    let c16 = k(b, 16);
    let big = b.cmp(Cmp::GtU, n, c16);
    let sh = {
        let s = b.sub(n, c16);
        let z = k(b, 0);
        b.select(big, s, z)
    };
    let pw = pow10_128(b, sh);
    let q = b.udiv(p128, pw);
    let r = b.urem(p128, pw);
    let one = k(b, 1);
    let shm1 = {
        let s = b.sub(sh, one);
        let z = k(b, 0);
        b.select(big, s, z)
    };
    let pwm1 = pow10_128(b, shm1);
    let gv = b.udiv(r, pwm1);
    let sv = b.urem(r, pwm1);
    let z128 = k128(b, 0);
    let st = b.cmp(Cmp::Ne, sv, z128);
    let cb = b.trunc::<W128, W64>(q);
    let g = b.trunc::<W128, W64>(gv);
    let be = {
        let t = b.add(x.be, y.be);
        let k398 = k(b, 398);
        let t = b.sub(t, k398);
        b.add(t, sh)
    };
    let (fw, ff) = d64_fin(b, sgn, cb, be, g, st, rm);
    // 特殊。
    let anynan = bor(b, x.nan, y.nan);
    let xq = quiet64(b, xw);
    let yq = quiet64(b, yw);
    // sNaN 優先（d64_addsub と同じ規則）。
    let nys = bnot(b, y.snan);
    let pxq = band(b, x.nan, nys);
    let px = bor(b, x.snan, pxq);
    let nanw = b.select(px, xq, yq);
    let i1 = band(b, x.inf, y.zero);
    let i2 = band(b, y.inf, x.zero);
    let i12 = bor(b, i1, i2);
    let nnan = bnot(b, anynan);
    let imz = band(b, i12, nnan);
    let anyinf = bor(b, x.inf, y.inf);
    let infw = d64_inf(b, sgn);
    let w1 = b.select(anyinf, infw, fw);
    let qb = zero_b(b);
    let qnw = d64_qnan(b, qb);
    let w2 = b.select(imz, qnw, w1);
    let w = b.select(anynan, nanw, w2);
    let f_snan = k(b, FPSCR_VX | FPSCR_VXSNAN);
    let f_imz = k(b, FPSCR_VX | FPSCR_VXIMZ);
    let snan = bor(b, x.snan, y.snan);
    // qNaN の伝播は無通知（フラグなし）。sNaN のみ VX|VXSNAN。
    let zfl = k(b, 0);
    let f_nan = b.select(snan, f_snan, zfl);
    let fi = b.select(imz, f_imz, ff);
    let f1 = b.select(anynan, f_nan, fi);
    fpscr_raise_v(b, f1);
    let frf = d64_fprf(b, w);
    fpscr_set_fprf(b, frf);
    w
}

/// 除算（ddiv）。
#[allow(clippy::too_many_lines)]
pub(super) fn d64_div<B: Backend>(
    b: &mut B,
    xw: B::V<W64>,
    yw: B::V<W64>,
    rm: B::V<W64>,
) -> B::V<W64> {
    let x = d64_dec(b, xw);
    let y = d64_dec(b, yw);
    let sgn = bxor(b, x.sgn, y.sgn);
    // 両方を 15..16 桁に正規化。
    let c16 = k(b, 16);
    let s1 = b.sub(c16, x.nd);
    let s2 = b.sub(c16, y.nd);
    let pw1 = pow10_64(b, s1);
    let pw2 = pow10_64(b, s2);
    let c1n = b.mul(x.cb, pw1);
    let c2n = b.mul(y.cb, pw2);
    // q' = c1n*10^16 / c2n（u128 / u128）。
    let m16 = k128(b, 10_000_000_000_000_000);
    let c1z = b.zext::<W64, W128>(c1n);
    let num = b.mul(c1z, m16);
    let denz = {
        let z = k(b, 0);
        b.cmp(Cmp::Ne, c2n, z)
    };
    // 分母が 0 のとき安全側の値（特殊経路で上書きされる）。
    let one_v = k(b, 1);
    let den64 = b.select(denz, c2n, one_v);
    let den_safe = b.zext::<W64, W128>(den64);
    let qp = b.udiv(num, den_safe);
    let r = b.urem(num, den_safe);
    let nq = ndig128(b, qp);
    let big = b.cmp(Cmp::GtU, nq, c16);
    // 17 桁 → 1 桁捨てる。その桁がガード。
    let ten = k(b, 10);
    let qp64 = b.trunc::<W128, W64>(qp);
    let g_17 = b.urem(qp64, ten);
    let ten128 = b.zext::<W64, W128>(ten);
    let q17 = b.udiv(qp, ten128);
    // 16 桁以下 → 余りからガード桁を作る。
    let r10 = b.mul(r, ten128);
    let g_16 = b.udiv(r10, den_safe);
    let rest = b.urem(r10, den_safe);
    let z128 = k128(b, 0);
    let st16 = b.cmp(Cmp::Ne, rest, z128);
    let st17 = b.cmp(Cmp::Ne, r, z128);
    let g16t = b.trunc::<W128, W64>(g_16);
    let g = b.select(big, g_17, g16t);
    let st = bsel_b(b, big, st17, st16);
    let q17t = b.trunc::<W128, W64>(q17);
    let cb = b.select(big, q17t, qp64);
    let eadj = bsel64(b, big, 1, 0);
    // E_b = be1 - be2 + 398 - 16 + s2 - s1 + eadj。
    let be = {
        let t = b.sub(x.be, y.be);
        let k382 = k(b, 382);
        let t = b.add(t, k382);
        let t = b.add(t, s2);
        let t = b.sub(t, s1);
        b.add(t, eadj)
    };
    // 正確な商（余り 0 かつガード桁 0）→ 優先指数 e1-e2 を上限に
    // 末尾の 0 を削る（係数を精度までパディングしない）。
    let z = k(b, 0);
    let exact = {
        let rz = b.cmp(Cmp::Eq, r, z128);
        let gz = b.cmp(Cmp::Eq, g, z);
        band(b, rz, gz)
    };
    let pref_be = {
        let t = b.sub(x.be, y.be);
        let k398b = k(b, 398);
        b.add(t, k398b)
    };
    let one = k(b, 1);
    let mut cb_s = cb;
    let mut be_s = be;
    for _ in 0..16 {
        let lt = b.cmp(Cmp::LtU, be_s, pref_be);
        let rem = b.urem(cb_s, ten);
        let zv = b.cmp(Cmp::Eq, rem, z);
        let go = band3(b, exact, lt, zv);
        let q10 = b.udiv(cb_s, ten);
        let be1 = b.add(be_s, one);
        cb_s = b.select(go, q10, cb_s);
        be_s = b.select(go, be1, be_s);
    }
    let (fw, ff) = d64_fin(b, sgn, cb_s, be_s, g, st, rm);
    // 特殊。
    let anynan = bor(b, x.nan, y.nan);
    let xq = quiet64(b, xw);
    let yq = quiet64(b, yw);
    // sNaN 優先（d64_addsub と同じ規則）。
    let nys = bnot(b, y.snan);
    let pxq = band(b, x.nan, nys);
    let px = bor(b, x.snan, pxq);
    let nanw = b.select(px, xq, yq);
    let snan = bor(b, x.snan, y.snan);
    // 0/0 → VXZDZ、inf/inf → VXIDI、x/0 → ZX + inf。
    let zdz = band(b, x.zero, y.zero);
    let idi = band(b, x.inf, y.inf);
    let ysn0 = bor(b, y.inf, y.nan);
    let nysn = bnot(b, ysn0);
    let nxz = bnot(b, x.zero);
    let dza = band(b, y.zero, nxz);
    let dz0 = band(b, nysn, dza);
    let nxi = bnot(b, x.inf);
    let dz = band(b, dz0, nxi);
    let anyinf = bor(b, x.inf, y.inf);
    let infw = d64_inf(b, sgn);
    // 有限/inf → 真の零（係数 0・指数 Etiny=0、SPEC-POWER-ISA の
    // 除算アクション表の zt）。inf/有限 → ±inf。
    let z0 = k(b, 0);
    let zword = d64_enc(b, sgn, z0, z0);
    let w_inf = b.select(x.inf, infw, zword);
    let qn = d64_qnan(b, sgn);
    let w1 = b.select(anyinf, w_inf, fw);
    let w2 = b.select(dz, infw, w1);
    let zi = bor(b, zdz, idi);
    let w3 = b.select(zi, qn, w2);
    let w = b.select(anynan, nanw, w3);
    let f_snan = k(b, FPSCR_VX | FPSCR_VXSNAN);
    let f_dz = k(b, FPSCR_ZX);
    let f_oth = k(b, FPSCR_VX | FPSCR_VXZDZ);
    let f_idi = k(b, FPSCR_VX | FPSCR_VXIDI);
    let fd = b.select(dz, f_dz, ff);
    let fi = b.select(idi, f_idi, fd);
    let fz = b.select(zdz, f_oth, fi);
    // qNaN の伝播は無通知（フラグなし）。sNaN のみ VX|VXSNAN。
    let f_nan = b.select(snan, f_snan, z0);
    let f = b.select(anynan, f_nan, fz);
    fpscr_raise_v(b, f);
    let frf = d64_fprf(b, w);
    fpscr_set_fprf(b, frf);
    w
}

/// 比較（dcmpu/dcmpo）。戻り値は CRBF（4 ビット）。ordered=dcmpo では
/// 非順序のとき VXVC も立てる。
pub(super) fn d64_cmp<B: Backend>(
    b: &mut B,
    xw: B::V<W64>,
    yw: B::V<W64>,
    ordered: bool,
) -> B::V<W64> {
    let x = d64_dec(b, xw);
    let y = d64_dec(b, yw);
    let un = bor(b, x.nan, y.nan);
    // 有限・無限込みの大小比較。
    // inf の扱い：+inf > 全有限 > -inf。
    // 値の比較は符号別：
    //   両方正 → 大きい方が大きい、両方負 → 逆、異符号 → 負 < 正
    //   （±0 同士は等しい）。
    let xmg = d64_mag_cmp(b, &x, &y); // -1/0/1 as u64
    let sdiff = bxor(b, x.sgn, y.sgn);
    let bothz = band(b, x.zero, y.zero);
    // 有限の場合の順序：同符号 → 大小 = xmg（負なら逆）。
    let m1v = k(b, u64::MAX);
    let lt_mag = b.cmp(Cmp::Eq, xmg, m1v);
    let k1v = k(b, 1);
    let gt_mag = b.cmp(Cmp::Eq, xmg, k1v);
    let lt_s = bsel_b(b, x.sgn, gt_mag, lt_mag); // 負同士は逆
    let gt_s = bsel_b(b, x.sgn, lt_mag, gt_mag);
    // 異符号 → x が負なら lt（両方ゼロでなければ）。
    let lt = bsel_b(b, sdiff, x.sgn, lt_s);
    let gt = bsel_b(b, sdiff, y.sgn, gt_s);
    let nun = bnot(b, un);
    let lt = band(b, lt, nun);
    let gt = band(b, gt, nun);
    let nlt = bnot(b, lt);
    let ngt = bnot(b, gt);
    let eq = band3(b, nun, nlt, ngt);
    // bothz は eq に含める（符号が違っても ±0 同値）。
    let nbz = bnot(b, bothz);
    let lt = band(b, lt, nbz);
    let gt = band(b, gt, nbz);
    let zb = band(b, bothz, nun);
    let eq = bor(b, eq, zb);
    let cr = {
        let l = bsel64(b, lt, CR_LT, 0);
        let g = bsel64(b, gt, CR_GT, 0);
        let e = bsel64(b, eq, CR_EQ, 0);
        let u = bsel64(b, un, CR_SO, 0);
        let t1 = b.or(l, g);
        let t2 = b.or(e, u);
        b.or(t1, t2)
    };
    // フラグ：sNaN → VXSNAN、dcmpo で非順序 → VXVC。
    let snan = bor(b, x.snan, y.snan);
    let mut fl = k(b, 0);
    let fs = bsel64(b, snan, FPSCR_VX | FPSCR_VXSNAN, 0);
    fl = b.or(fl, fs);
    if ordered {
        let fu = bsel64(b, un, FPSCR_VX | FPSCR_VXVC, 0);
        fl = b.or(fl, fu);
    }
    fpscr_raise_v(b, fl);
    cr
}

/// 有限・無限を含む絶対値の大小比較。戻り値は u64 の -1/0/1。
pub(super) fn d64_mag_cmp<B: Backend>(b: &mut B, x: &D64<B>, y: &D64<B>) -> B::V<W64> {
    // 有限同士：値を u128 で比較（指数差 ≤ 20 のとき厳密、
    // それ以上は大きい指数側が大きい＝係数が非零の場合）。
    let lt_e = b.cmp(Cmp::LtU, x.be, y.be);
    let d1 = b.sub(y.be, x.be);
    let d2 = b.sub(x.be, y.be);
    let dd = b.select(lt_e, d1, d2);
    // 係数の一方が 0 → 値 0 は他の有限値より小さい。
    let xz = x.zero;
    let yz = y.zero;
    let k20 = k(b, 20);
    let d20 = b.cmp(Cmp::GtU, dd, k20);
    // 厳密比較：小さい指数側に合わせて u128 でスケール。
    // 係数 < 10^16 なので cb·10^dd（dd<=20）< 10^36 < 2^128 に必ず収まる。
    // W64 への切り詰めは溢れで壊れるため、比較は W128 のまま行う。
    let dcl = b.select(d20, k20, dd);
    let pw = pow10_128(b, dcl);
    // 大きい指数側をスケール。
    let xz128 = b.zext::<W64, W128>(x.cb);
    let xm = b.mul(xz128, pw);
    let xs = b.select(lt_e, xz128, xm);
    let yz128 = b.zext::<W64, W128>(y.cb);
    let ym = b.mul(yz128, pw);
    let ys = b.select(lt_e, ym, yz128);
    let mlt = b.cmp(Cmp::LtU, xs, ys);
    let mgt = b.cmp(Cmp::GtU, xs, ys);
    // 指数差が大きい → 大きい指数側（係数非零）が大きい。
    // ただし相手の係数がゼロ（±0）なら絶対値の大小は係数だけで決まり、
    // 非零側が必ず大きいので、両方が非零のときだけ指数差を使う。
    let nxz = bnot(b, xz);
    let nyz = bnot(b, yz);
    let far_lt = band3(b, lt_e, nxz, nyz); // x の指数が小さい→x が小さい
    let nlte = bnot(b, lt_e);
    let far_gt = band3(b, nlte, nyz, nxz);
    let l2 = bsel_b(b, d20, far_lt, mlt);
    let g2 = bsel_b(b, d20, far_gt, mgt);
    // 係数数ゼロの扱い：片方ゼロ → ゼロ側が小さい。
    let z1 = band(b, xz, nyz);
    let l3 = bor(b, l2, z1);
    let z2 = band(b, yz, nxz);
    let g3 = bor(b, g2, z2);
    // inf。
    let nxi = bnot(b, x.inf);
    let nyi = bnot(b, y.inf);
    let i1 = band(b, nxi, y.inf);
    let l4 = bor(b, l3, i1);
    let i2 = band(b, x.inf, nyi);
    let g4 = bor(b, g3, i2);
    let m1 = bsel64(b, l4, u64::MAX, 0);
    let p1 = bsel64(b, g4, 1, 0);
    let z = k(b, 0);
    let v1 = b.select(g4, p1, z);
    b.select(l4, m1, v1)
}

/// 量子化の共通部。`et_be` は目標のバイアス付き指数、yw は被変換値。
/// 戻り値は結果ワード（FPSCR 更新込み）。
#[allow(clippy::too_many_lines)]
pub(super) fn d64_quantize<B: Backend>(
    b: &mut B,
    et_be: B::V<W64>,
    yw: B::V<W64>,
    rm: B::V<W64>,
    raise_xx: bool,
) -> B::V<W64> {
    let y = d64_dec(b, yw);
    // 目標指数の範囲チェック（0..=767）。
    let z = k(b, 0);
    let m767 = k(b, 767);
    let et_lo = b.cmp(Cmp::LtS, et_be, z);
    let et_hi = b.cmp(Cmp::GtU, et_be, m767);
    let et_bad = bor(b, et_lo, et_hi);
    // diff > 0：目標指数が大きい → 係数を右にずらす。diff < 0：係数を増やす。
    let diff = b.sub(et_be, y.be);
    let dn = b.cmp(Cmp::GtS, diff, z);
    // diff < 0：係数×10^(-diff) が 16 桁に収まるか。
    let k16 = k(b, 16);
    let room = b.sub(k16, y.nd);
    let s_neg = b.sub(z, diff);
    let fits = b.cmp(Cmp::LeU, s_neg, room);
    let up = bnot(b, dn); // diff <= 0 → 係数を増やす方向
    let nfits = bnot(b, fits);
    let up_bad = band(b, up, nfits);
    let pw = pow10_64(b, s_neg);
    let cb_up = b.mul(y.cb, pw);
    // diff > 0：右にずらす。
    let sh = b.select(dn, diff, z);
    let m34 = k(b, 34);
    let sh_gt = b.cmp(Cmp::GtU, sh, m34);
    let shc = b.select(sh_gt, m34, sh);
    let pw128 = pow10_128(b, shc);
    let cb128 = b.zext::<W64, W128>(y.cb);
    let q = b.udiv(cb128, pw128);
    let r = b.urem(cb128, pw128);
    let one = k(b, 1);
    let shm1raw = b.sub(shc, one);
    let sh_ge = b.cmp(Cmp::GeU, shc, one);
    let shm1 = b.select(sh_ge, shm1raw, z);
    let pwm1 = pow10_128(b, shm1);
    let gv = b.udiv(r, pwm1);
    let sv = b.urem(r, pwm1);
    let z128 = k128(b, 0);
    let sh0 = b.cmp(Cmp::Ne, shc, z);
    let sv_nz = b.cmp(Cmp::Ne, sv, z128);
    let st = band(b, sv_nz, sh0);
    let gvt = b.trunc::<W128, W64>(gv);
    let g = b.select(sh0, gvt, z);
    let cb_dn = b.trunc::<W128, W64>(q);
    // diff < 0 側の丸め。
    let (cb2, c2) = round_coeff(b, cb_dn, g, st, y.sgn, rm);
    let m15 = k(b, 1_000_000_000_000_000);
    let cb2f = b.select(c2, m15, cb2);
    // 丸めで桁あふれ → 指数+1（量子化では通常発生しないが安全側）。
    let be2 = b.add(et_be, one);
    let be_dn = b.select(c2, be2, et_be);
    let gnz = b.cmp(Cmp::Ne, g, z);
    let inex0 = bor(b, gnz, st);
    let nup = bnot(b, up);
    let inex = band(b, inex0, nup);
    // 結果候補。
    let cb_r = b.select(up, cb_up, cb2f);
    let be_r = b.select(up, et_be, be_dn);
    let finw = d64_enc(b, y.sgn, be_r, cb_r);
    // 無効：目標が範囲外、または係数が溢れる。
    let bad = bor(b, et_bad, up_bad);
    // NaN/Inf の規則：y が NaN → quiet 化して伝播。y が Inf → Inf のまま。
    let qn = d64_qnan(b, y.sgn);
    let infw = d64_inf(b, y.sgn);
    let w_fin = b.select(bad, qn, finw);
    let w1 = b.select(y.inf, infw, w_fin);
    let yq = quiet64(b, yw);
    let w = b.select(y.nan, yq, w1);
    // フラグ。
    let f_bad = k(b, FPSCR_VX | FPSCR_VXCVI);
    let f_inex = if raise_xx {
        bsel64(b, inex, FPSCR_XX | FPSCR_FI, 0)
    } else {
        k(b, 0)
    };
    let f_snan = bsel64(b, y.snan, FPSCR_VX | FPSCR_VXSNAN, 0);
    let f0 = b.or(f_inex, f_snan);
    let f = b.select(bad, f_bad, f0);
    let f = b.or(f, f_snan);
    fpscr_raise_v(b, f);
    let frf = d64_fprf(b, w);
    fpscr_set_fprf(b, frf);
    w
}

/// dqua：A の指数を目標に量子化。A が特殊値のとき規則処理。
pub(super) fn d64_qua<B: Backend>(
    b: &mut B,
    xw: B::V<W64>,
    yw: B::V<W64>,
    rm: B::V<W64>,
) -> B::V<W64> {
    let x = d64_dec(b, xw);
    let y = d64_dec(b, yw);
    // 通常経路：quantize(y → x.be)。B の NaN は内部で処理される。
    let fw = d64_quantize(b, x.be, yw, rm, true);
    // A が特殊：A NaN → quiet 化して返す。A Inf → B Inf なら Inf、他は無効。
    let xq = quiet64(b, xw);
    let qn = d64_qnan(b, y.sgn);
    let yinfw = d64_inf(b, y.sgn);
    let w_ai = b.select(y.inf, yinfw, qn);
    let w_a = b.select(x.nan, xq, w_ai);
    let a_spec = bor(b, x.inf, x.nan);
    let w = b.select(a_spec, w_a, fw);
    // 特殊経路のフラグ。
    let nyi = bnot(b, y.inf);
    let bad_ai = band(b, x.inf, nyi);
    let snan = bor(b, x.snan, y.snan);
    let f_bad = k(b, FPSCR_VX | FPSCR_VXCVI);
    let f_sn = k(b, FPSCR_VX | FPSCR_VXSNAN);
    let z0 = k(b, 0);
    let f0 = b.select(bad_ai, f_bad, z0);
    let f1 = b.select(snan, f_sn, f0);
    let z1 = k(b, 0);
    let f = b.select(a_spec, f1, z1);
    fpscr_raise_v(b, f);
    let frf = d64_fprf(b, w);
    fpscr_set_fprf(b, frf);
    w
}

/// drintx/drintn：整数化（指数 ≥ 0）。raise_xx は drintx のみ。
pub(super) fn d64_rint<B: Backend>(
    b: &mut B,
    yw: B::V<W64>,
    rm: B::V<W64>,
    raise_xx: bool,
) -> B::V<W64> {
    let y = d64_dec(b, yw);
    let k398 = k(b, 398);
    let under = b.cmp(Cmp::LtU, y.be, k398);
    let et = b.select(under, k398, y.be);
    d64_quantize(b, et, yw, rm, raise_xx)
}

/// drrnd：参照桁数への再丸め。
pub(super) fn d64_rrnd<B: Backend>(
    b: &mut B,
    ref_sig: B::V<W64>,
    yw: B::V<W64>,
    rm: B::V<W64>,
) -> B::V<W64> {
    let y = d64_dec(b, yw);
    let z = k(b, 0);
    let k0 = b.cmp(Cmp::Eq, ref_sig, z);
    let fits = b.cmp(Cmp::LeU, y.nd, ref_sig);
    let noop = bor(b, k0, fits);
    // 目標のバイアス付き指数 = y.be + y.nd - ref_sig。
    let et = {
        let t = b.add(y.be, y.nd);
        b.sub(t, ref_sig)
    };
    let w = d64_quantize(b, et, yw, rm, true);
    b.select(noop, yw, w)
}

/// dtstdc/dtstdg：クラスマスクとの照合。戻り値は CRBF 4 ビット。
pub(super) fn d64_tstclass<B: Backend>(
    b: &mut B,
    xw: B::V<W64>,
    dcm: u32,
    group: bool,
) -> B::V<W64> {
    let x = d64_dec(b, xw);
    let nfin0 = bor(b, x.inf, x.nan);
    let fin = bnot(b, nfin0);
    let spec = bor(b, x.inf, x.nan);
    let k16 = k(b, 16);
    let sub0 = {
        let t = b.add(x.be, x.nd);
        b.cmp(Cmp::LtU, t, k16)
    };
    let nz = bnot(b, x.zero);
    let sub = band3(b, sub0, fin, nz);
    let nsub = bnot(b, sub);
    let normal = band3(b, fin, nsub, nz);
    let nsnan = bnot(b, x.snan);
    let qnan = band(b, x.nan, nsnan);
    let mut m = zero_b(b);
    let mc = |b: &mut B, bit: u32, cond: B::B, m: B::B| -> B::B {
        if dcm & bit != 0 { bor(b, m, cond) } else { m }
    };
    if !group {
        m = mc(b, 0x20, x.zero, m);
        m = mc(b, 0x10, sub, m);
        m = mc(b, 0x08, normal, m);
        m = mc(b, 0x04, x.inf, m);
        m = mc(b, 0x02, qnan, m);
        m = mc(b, 0x01, x.snan, m);
    } else {
        // 指数の両極（369 / -398）、左端非零（>= 10^15）。
        let m767 = k(b, 767);
        let z64 = k(b, 0);
        let exmax = b.cmp(Cmp::Eq, x.be, m767);
        let exmin = b.cmp(Cmp::Eq, x.be, z64);
        let extr = bor(b, exmax, exmin);
        let nextr = bnot(b, extr);
        let m15 = k(b, 1_000_000_000_000_000);
        let lmnz = b.cmp(Cmp::GeU, x.cb, m15);
        let nlmnz = bnot(b, lmnz);
        let nspec = bnot(b, spec);
        let z_ne = band(b, x.zero, nextr);
        let z_e = band(b, x.zero, extr);
        let ne = band(b, normal, extr);
        let s1 = bor(b, sub, ne);
        let n_ne = band3(b, normal, nextr, nlmnz);
        let n_e = band3(b, normal, nextr, lmnz);
        let _ = nspec;
        m = mc(b, 0x20, z_ne, m);
        m = mc(b, 0x10, z_e, m);
        m = mc(b, 0x08, s1, m);
        m = mc(b, 0x04, n_ne, m);
        m = mc(b, 0x02, n_e, m);
        m = mc(b, 0x01, spec, m);
    }
    // 負 → match ? 0xA : 0x8、正 → match ? 0x2 : 0x0。
    let neg = bsel64(b, m, 0xa, 0x8);
    let pos = bsel64(b, m, 0x2, 0x0);
    b.select(x.sgn, neg, pos)
}

/// dtstex：指数の比較。特殊値同士は型の一致で 0x1/0x2。
pub(super) fn d64_tstex<B: Backend>(b: &mut B, xw: B::V<W64>, yw: B::V<W64>) -> B::V<W64> {
    let x = d64_dec(b, xw);
    let y = d64_dec(b, yw);
    let xs = bor(b, x.inf, x.nan);
    let ys = bor(b, y.inf, y.nan);
    // atype: nan→4、inf→2、finite→1。
    let at = {
        let v4 = k(b, 4);
        let v2 = k(b, 2);
        let v1 = k(b, 1);
        let s = b.select(x.nan, v4, v2);
        b.select(xs, s, v1)
    };
    let bt = {
        let v4 = k(b, 4);
        let v2 = k(b, 2);
        let v1 = k(b, 1);
        let s = b.select(y.nan, v4, v2);
        b.select(ys, s, v1)
    };
    let atb = b.sub(at, bt);
    let z = k(b, 0);
    let neq = b.cmp(Cmp::Ne, atb, z);
    let k1v = k(b, 1);
    let k2v = k(b, 2);
    let crs = b.select(neq, k1v, k2v);
    // 有限同士 → 指数比較。
    let ltb = b.cmp(Cmp::LtU, x.be, y.be);
    let gtb = b.cmp(Cmp::GtU, x.be, y.be);
    let crf = {
        let l = bsel64(b, ltb, 8, 0);
        let g = bsel64(b, gtb, 4, 0);
        let e = {
            let nl = bnot(b, ltb);
            let ng = bnot(b, gtb);
            let both = band(b, nl, ng);
            bsel64(b, both, 2, 0)
        };
        let t1 = b.or(l, g);
        b.or(t1, e)
    };
    let anys = bor(b, xs, ys);
    b.select(anys, crs, crf)
}

/// dtstsf/dtstsfi：有効桁数テスト。`k6` は 6 ビットの参照桁数。
pub(super) fn d64_tstsf<B: Backend>(b: &mut B, k6: B::V<W64>, yw: B::V<W64>) -> B::V<W64> {
    let y = d64_dec(b, yw);
    let spec = bor(b, y.inf, y.nan);
    let z = k(b, 0);
    let k0 = b.cmp(Cmp::Eq, k6, z);
    // k < nsd → 8、k > nsd → 4、k == nsd → 2。
    let lt = b.cmp(Cmp::LtU, k6, y.nd);
    let gt = b.cmp(Cmp::GtU, k6, y.nd);
    let v_lt = k(b, 8);
    let v4 = k(b, 4);
    let v2 = k(b, 2);
    let v_eq = b.select(gt, v4, v2);
    let cr = b.select(lt, v_lt, v_eq);
    // k==0 または ゼロ値 → 4。
    let z_or_k0 = bor(b, k0, y.zero);
    let cr = b.select(z_or_k0, v4, cr);
    let v1 = k(b, 1);
    b.select(spec, v1, cr)
}

/// dscli/dscri：係数の十進シフト。SPEC-POWER-ISA：結果の指数は
/// ソースオペランドと同じで、シフトアウトした桁は失われる。
/// 左シフトでは 16 桁フィールドを超えた上位桁が捨てられる。
pub(super) fn d64_shift<B: Backend>(b: &mut B, xw: B::V<W64>, sh: u32, left: bool) -> B::V<W64> {
    let x = d64_dec(b, xw);
    // sh は 6 ビットフィールド（0..63）。16 を超えると全桁が落ちて
    // 係数は 0 になる。pow10_64 は 10^19 で飽和するので 19 に丸める。
    let shv = k(b, u64::from(sh.min(19)));
    let pw = pow10_64(b, shv);
    let cb2 = if left {
        // 係数×10^sh の上位 16 桁のあふれは捨てる。
        let p128 = {
            let c = b.zext::<W64, W128>(x.cb);
            let p = b.zext::<W64, W128>(pw);
            b.mul(c, p)
        };
        let m16 = k128(b, 10_000_000_000_000_000);
        let c2 = b.urem(p128, m16);
        b.trunc::<W128, W64>(c2)
    } else {
        b.udiv(x.cb, pw)
    };
    // 指数は変わらない。Inf/NaN はそのまま返す。
    let w = d64_enc(b, x.sgn, x.be, cb2);
    let inf_nan = bor(b, x.inf, x.nan);
    let fin = bnot(b, inf_nan);
    b.select(fin, w, xw)
}

/// dxex：バイアス付き指数（または特殊コード）を取り出す。
pub(super) fn d64_dxex<B: Backend>(b: &mut B, xw: B::V<W64>) -> B::V<W64> {
    let x = d64_dec(b, xw);
    let m1 = k(b, u64::MAX);
    let m3 = k(b, u64::MAX - 2);
    let m2 = k(b, u64::MAX - 1);
    let qv = b.select(x.snan, m3, m2);
    let iv = b.select(x.nan, qv, x.be);
    b.select(x.inf, m1, iv)
}

/// diex：FRA の指数（s64 として解釈）で FRB の指数を置き換える。
pub(super) fn d64_diex<B: Backend>(b: &mut B, xw: B::V<W64>, yw: B::V<W64>) -> B::V<W64> {
    let y = d64_dec(b, yw);
    let z = k(b, 0);
    let m767 = k(b, 767);
    let neg = b.cmp(Cmp::LtS, xw, z);
    let over = b.cmp(Cmp::GtU, xw, m767);
    let bad = bor(b, neg, over);
    // 良い経路：y の符号・係数を保持し指数を差し替え。
    let ok = d64_enc(b, y.sgn, xw, y.cb);
    // 悪い経路：y の下位を保持して最上位を inf/snan/qnan に。
    let keep = k(b, 0x8003_ffff_ffff_ffff);
    let base = b.and(yw, keep);
    let inf_t = k(b, 0x7800_0000_0000_0000);
    let snan_t = k(b, 0x7e00_0000_0000_0000);
    let qnan_t = k(b, 0x7c00_0000_0000_0000);
    let m1 = k(b, u64::MAX);
    let m3 = k(b, u64::MAX - 2);
    let is_m1 = b.cmp(Cmp::Eq, xw, m1);
    let is_m3 = b.cmp(Cmp::Eq, xw, m3);
    let top0 = b.select(is_m3, snan_t, qnan_t);
    let top = b.select(is_m1, inf_t, top0);
    let badw = b.or(base, top);
    b.select(bad, badw, ok)
}

/// ddedpd：係数桁をニブル BCD として取り出す。SP&2 で符号を付加
/// （負 → 0xD、正 → SP&1 ? 0xF : 0xC）。
pub(super) fn d64_dedpd<B: Backend>(b: &mut B, xw: B::V<W64>, sp: u32) -> B::V<W64> {
    let x = d64_dec(b, xw);
    let bcd = u64_to_bcd(b, x.cb);
    if sp & 2 == 0 {
        bcd
    } else {
        let sh4 = k(b, 4);
        let t = b.shl(bcd, sh4);
        let sgn = if sp & 1 != 0 {
            bsel64(b, x.sgn, 0xd, 0xf)
        } else {
            bsel64(b, x.sgn, 0xd, 0xc)
        };
        b.or(t, sgn)
    }
}

/// denbcd：ニブル BCD → decimal64（指数 0）。S=1 でニブル0 が符号。
/// 無効符号・無効桁で VXCVI + QNaN。
#[allow(clippy::too_many_lines)]
pub(super) fn d64_denbcd<B: Backend>(b: &mut B, xw: B::V<W64>, s: bool) -> B::V<W64> {
    let f = k(b, 0xf);
    let z = k(b, 0);
    let nine = k(b, 9);
    // 符号と桁数。
    let start = if s { 1u64 } else { 0u64 };
    let mut sgn = zero_b(b);
    let mut bad = zero_b(b);
    if s {
        let n = b.and(xw, f);
        // 負：0xD/0xB、正：0xC/0xF/0xA/0xE、それ以外は無効。
        let kd = k(b, 0xd);
        let kb = k(b, 0xb);
        let kc = k(b, 0xc);
        let kf = k(b, 0xf);
        let ka = k(b, 0xa);
        let ke = k(b, 0xe);
        let is_d = b.cmp(Cmp::Eq, n, kd);
        let is_b = b.cmp(Cmp::Eq, n, kb);
        let is_c = b.cmp(Cmp::Eq, n, kc);
        let is_f = b.cmp(Cmp::Eq, n, kf);
        let is_a = b.cmp(Cmp::Eq, n, ka);
        let is_e = b.cmp(Cmp::Eq, n, ke);
        let neg = bor(b, is_d, is_b);
        let pos1 = bor(b, is_c, is_f);
        let pos2 = bor(b, is_a, is_e);
        let pos = bor(b, pos1, pos2);
        let ok = bor(b, neg, pos);
        bad = bnot(b, ok);
        sgn = neg;
    }
    // 各桁を走査して係数を組み立てる。ニブル 15 が最上位桁。
    let mut cb = z;
    let ten = k(b, 10);
    for i in (start..16u64).rev() {
        let sh = k(b, i * 4);
        let v = b.shr_l(xw, sh);
        let dig = b.and(v, f);
        let gt9 = b.cmp(Cmp::GtU, dig, nine);
        bad = bor(b, bad, gt9);
        cb = b.mul(cb, ten);
        cb = b.add(cb, dig);
    }
    let k398 = k(b, 398);
    let w = d64_enc(b, sgn, k398, cb);
    let qb = zero_b(b);
    let qnw = d64_qnan(b, qb);
    let w = b.select(bad, qnw, w);
    let fv = bsel64(b, bad, FPSCR_VX | FPSCR_VXCVI, 0);
    fpscr_raise_v(b, fv);
    let frf = d64_fprf(b, w);
    fpscr_set_fprf(b, frf);
    w
}

/// dcffix：s64（二進整数）→ decimal64。
pub(super) fn d64_cffix<B: Backend>(b: &mut B, xw: B::V<W64>, rm: B::V<W64>) -> B::V<W64> {
    let z = k(b, 0);
    let sgn = b.cmp(Cmp::LtS, xw, z);
    let negv = b.sub(z, xw);
    let mag = b.select(sgn, negv, xw);
    let nd = ndig64(b, mag);
    let c16 = k(b, 16);
    let big = b.cmp(Cmp::GtU, nd, c16);
    let sh = {
        let s = b.sub(nd, c16);
        b.select(big, s, z)
    };
    let pw = pow10_64(b, sh);
    let q = b.udiv(mag, pw);
    let r = b.urem(mag, pw);
    // ガード＝捨てた最上位桁。
    let one = k(b, 1);
    let shm1 = {
        let s = b.sub(sh, one);
        let ge = b.cmp(Cmp::GeU, sh, one);
        b.select(ge, s, z)
    };
    let pwm1 = pow10_64(b, shm1);
    let gv = b.udiv(r, pwm1);
    let sv = b.urem(r, pwm1);
    let st = b.cmp(Cmp::Ne, sv, z);
    let sh0 = b.cmp(Cmp::Ne, sh, z);
    let g = b.select(sh0, gv, z);
    let st = band(b, st, sh0);
    let (cb2, carry) = round_coeff(b, q, g, st, sgn, rm);
    let m15 = k(b, 1_000_000_000_000_000);
    let cb = b.select(carry, m15, cb2);
    let be1 = {
        let k398 = k(b, 398);
        let t = b.add(k398, sh);
        b.add(t, one)
    };
    let k398 = k(b, 398);
    let be0 = b.add(k398, sh);
    let be = b.select(carry, be1, be0);
    let w = d64_enc(b, sgn, be, cb);
    let gnz = b.cmp(Cmp::Ne, g, z);
    let inex = bor(b, gnz, st);
    let fv = bsel64(b, inex, FPSCR_XX | FPSCR_FI, 0);
    fpscr_raise_v(b, fv);
    let frf = d64_fprf(b, w);
    fpscr_set_fprf(b, frf);
    w
}

/// dctfix：decimal64 → s64。特殊値・範囲外は飽和 + VXCVI。
#[allow(clippy::too_many_lines)]
pub(super) fn d64_ctfix<B: Backend>(b: &mut B, xw: B::V<W64>, rm: B::V<W64>) -> B::V<W64> {
    let x = d64_dec(b, xw);
    let z = k(b, 0);
    // 整数化：be < 398 → 右にずらして丸め（rm）。
    let k398 = k(b, 398);
    let under = b.cmp(Cmp::LtU, x.be, k398);
    let sh = {
        let s = b.sub(k398, x.be);
        b.select(under, s, z)
    };
    let m34 = k(b, 34);
    let sh_gt = b.cmp(Cmp::GtU, sh, m34);
    let shc = b.select(sh_gt, m34, sh);
    let pw = pow10_128(b, shc);
    let cb128 = b.zext::<W64, W128>(x.cb);
    let q = b.udiv(cb128, pw);
    let r = b.urem(cb128, pw);
    let one = k(b, 1);
    let shm1raw = b.sub(shc, one);
    let sh_ge = b.cmp(Cmp::GeU, shc, one);
    let shm1 = b.select(sh_ge, shm1raw, z);
    let pwm1 = pow10_128(b, shm1);
    let gv = b.udiv(r, pwm1);
    let sv = b.urem(r, pwm1);
    let z128 = k128(b, 0);
    let sh0 = b.cmp(Cmp::Ne, shc, z);
    let sv_nz = b.cmp(Cmp::Ne, sv, z128);
    let st = band(b, sv_nz, sh0);
    let gvt = b.trunc::<W128, W64>(gv);
    let g = b.select(sh0, gvt, z);
    let cb_dn = b.trunc::<W128, W64>(q);
    let (cb2, c2) = round_coeff(b, cb_dn, g, st, x.sgn, rm);
    let m15 = k(b, 1_000_000_000_000_000);
    let cb_i = b.select(c2, m15, cb2);
    // 指数 > 0 → 値を 10^(be-398) 倍。
    let over_e = b.cmp(Cmp::GtU, x.be, k398);
    let eu = {
        let s = b.sub(x.be, k398);
        b.select(over_e, s, z)
    };
    let eu_c = {
        let m20 = k(b, 20);
        let gt = b.cmp(Cmp::GtU, eu, m20);
        b.select(gt, m20, eu)
    };
    let pw2 = pow10_128(b, eu_c);
    let cv = b.zext::<W64, W128>(cb_i);
    let val = b.mul(cv, pw2);
    let val64 = b.trunc::<W128, W64>(val);
    let gnz = b.cmp(Cmp::Ne, g, z);
    let gs = bor(b, gnz, st);
    let inex = band(b, gs, under);
    // 範囲チェック：|val| が i64 に収まるか。
    // 正 → 2^63-1、負 → 2^63。
    let big_v = {
        let m20 = k(b, 20);
        let over20 = b.cmp(Cmp::GtU, eu, m20);
        // u128 側の溢れ
        let z0 = k128(b, 0);
        let sh64 = k128(b, 64);
        let h = b.shr_l(val, sh64);
        let hinz = b.cmp(Cmp::Ne, h, z0);
        bor(b, over20, hinz)
    };
    let lim_pos = k(b, 0x7fff_ffff_ffff_ffff);
    let lim_neg = k(b, 0x8000_0000_0000_0000);
    let opos = b.cmp(Cmp::GtU, val64, lim_pos);
    let oneg = b.cmp(Cmp::GtU, val64, lim_neg);
    let nxsgn = bnot(b, x.sgn);
    let o_pos = band(b, opos, nxsgn);
    let o_neg = band(b, oneg, x.sgn);
    let ov = bor3(b, big_v, o_pos, o_neg);
    // 結果：±val、または飽和、特殊値。
    let vmax = k(b, 0x7fff_ffff_ffff_ffff);
    let vmin = k(b, 0x8000_0000_0000_0000);
    let sat = b.select(x.sgn, vmin, vmax);
    let nv = b.sub(z, val64);
    let sv = b.select(x.sgn, nv, val64);
    let w_fin = b.select(ov, sat, sv);
    // 特殊：inf → ±飽和、nan → INT64_MIN。
    let w_inf = b.select(x.sgn, vmin, vmax);
    let wi = b.select(x.inf, w_inf, w_fin);
    let w1 = b.select(x.nan, vmin, wi);
    // フラグ。
    let f_bad = k(b, FPSCR_VX | FPSCR_VXCVI);
    let f_sn = k(b, FPSCR_VX | FPSCR_VXCVI | FPSCR_VXSNAN);
    let f_inex = bsel64(b, inex, FPSCR_XX | FPSCR_FI, 0);
    let bad = bor3(b, ov, x.inf, x.nan);
    let fs = b.select(x.snan, f_sn, f_bad);
    let f = b.select(bad, fs, f_inex);
    fpscr_raise_v(b, f);
    w1
}

/// decimal64 → decimal32（drsp）。結果は FPR の下位 32 ビットに置く
/// decimal32。戻り値は「FPR に格納する 64 ビット値」。
#[allow(clippy::too_many_lines)]
pub(super) fn d64_rsp<B: Backend>(b: &mut B, xw: B::V<W64>, rm: B::V<W64>) -> B::V<W64> {
    let x = d64_dec(b, xw);
    // 係数を 7 桁へ丸めて decimal32 へ。
    let c7 = k(b, 7);
    let over = b.cmp(Cmp::GtU, x.nd, c7);
    let sh = {
        let s = b.sub(x.nd, c7);
        let z = k(b, 0);
        b.select(over, s, z)
    };
    let pw = pow10_64(b, sh);
    let q = b.udiv(x.cb, pw);
    let r = b.urem(x.cb, pw);
    let one = k(b, 1);
    let z = k(b, 0);
    let shm1 = {
        let s = b.sub(sh, one);
        let ge = b.cmp(Cmp::GeU, sh, one);
        b.select(ge, s, z)
    };
    let pwm1 = pow10_64(b, shm1);
    let gv = b.udiv(r, pwm1);
    let sv = b.urem(r, pwm1);
    let sh0 = b.cmp(Cmp::Ne, sh, z);
    let sv_nz = b.cmp(Cmp::Ne, sv, z);
    let st = band(b, sv_nz, sh0);
    let g = b.select(sh0, gv, z);
    let (cb2, _c2x) = round_coeff(b, q, g, st, x.sgn, rm);
    // 7 桁への丸めあふれ：9999999+1 = 10^7 → 係数 10^6 で指数 +1。
    // （round_coeff の carry は 16 桁用なのでここでは直接比較する）。
    let m7v = k(b, 10_000_000);
    let c2 = b.cmp(Cmp::Eq, cb2, m7v);
    let m7 = k(b, 1_000_000);
    let cb = b.select(c2, m7, cb2);
    let be_t = b.add(x.be, sh);
    let be1 = b.add(be_t, one);
    let be = b.select(c2, be1, be_t);
    // decimal32 バイアスへ（be - 297）。e32 ∈ [-101, 90] ⇔ be32 ∈ [0, 191]。
    let k297 = k(b, 297);
    let be32 = b.sub(be, k297);
    let gnz = b.cmp(Cmp::Ne, g, z);
    let inex0 = bor(b, gnz, st);
    // ---- アンダーフロー：be32 < 0 → 係数を右にずらして be32=0 に
    // 非正規化し、落ちる桁で再度丸める（SPEC-POWER-ISA の drsp）。----
    let under = b.cmp(Cmp::LtS, be32, z);
    let sh2 = {
        let s0 = b.sub(z, be32); // -be32 = 297 - be（be<297 のとき）
        let m9 = k(b, 9); // 7 桁 + ガード + sticky → 9 で全部落ちる
        let gt = b.cmp(Cmp::GtU, s0, m9);
        b.select(gt, m9, s0)
    };
    let pw2 = pow10_64(b, sh2);
    let q2 = b.udiv(cb, pw2);
    let r2 = b.urem(cb, pw2);
    let sh2ge = b.cmp(Cmp::GeU, sh2, one);
    let sh2m1v = b.sub(sh2, one);
    let sh2m1 = b.select(sh2ge, sh2m1v, z);
    let pw2m1 = pow10_64(b, sh2m1);
    let g2v = b.udiv(r2, pw2m1);
    let s2v = b.urem(r2, pw2m1);
    let s2b = b.cmp(Cmp::Ne, s2v, z);
    let s2m = bor(b, s2b, inex0);
    let g2 = b.select(sh2ge, g2v, g);
    let (cb3, _c3x) = round_coeff(b, q2, g2, s2m, x.sgn, rm);
    let c3 = b.cmp(Cmp::Eq, cb3, m7v);
    let cb_u = b.select(c3, m7, cb3);
    let be32u = b.select(c3, one, z);
    let g2nz = b.cmp(Cmp::Ne, g2, z);
    let inex_u = bor(b, g2nz, s2m);
    // 非正規化＋非正確 → UX（d64_fin と同じ近似）。
    let ux = band(b, under, inex_u);
    let cb = b.select(under, cb_u, cb);
    let be32 = b.select(under, be32u, be32);
    let inex = bsel_b(b, under, inex_u, inex0);
    // ---- オーバーフロー：be32 > 191 → 係数に余地があれば左へずらし、
    // 収まらなければ ±Inf または最大有限（rm による）。----
    let k191 = k(b, 191);
    let nd2 = ndig64(b, cb);
    let room = b.sub(c7, nd2);
    let over = b.cmp(Cmp::GtU, be32, k191);
    let excess = b.sub(be32, k191);
    let ov_gt = b.cmp(Cmp::GtU, excess, room);
    let shv = b.select(ov_gt, room, excess);
    let pw_o = pow10_64(b, shv);
    let cb_o = b.mul(cb, pw_o);
    let be32o = b.sub(be32, shv);
    let cb = b.select(over, cb_o, cb);
    let be32 = b.select(over, be32o, be32);
    let cbnz = b.cmp(Cmp::Ne, cb, z);
    let still0 = b.cmp(Cmp::GtU, be32, k191);
    let still_over = band3(b, over, still0, cbnz);
    // rm：Rtz→常に最大有限、Rdn→負のみ最大有限、Rup→正のみ最大有限。
    let k1v = k(b, 1);
    let k2v = k(b, 2);
    let k3v = k(b, 3);
    let rm1 = b.cmp(Cmp::Eq, rm, k1v);
    let rm2 = b.cmp(Cmp::Eq, rm, k2v);
    let rm3 = b.cmp(Cmp::Eq, rm, k3v);
    let d2 = band(b, rm2, x.sgn);
    let nxsgn = bnot(b, x.sgn);
    let d3 = band(b, rm3, nxsgn);
    let d23 = bor(b, d2, d3);
    let down = bor(b, rm1, d23);
    let to_max = band(b, still_over, down);
    let ndown = bnot(b, down);
    let to_inf = band(b, still_over, ndown);
    let k9999999 = k(b, 9_999_999);
    let cb_f = b.select(to_max, k9999999, cb);
    let be32_f = b.select(to_max, k191, be32);
    // 係数 0（±0）なら指数欄は Etiny=0 にしておく。
    let cbz = bnot(b, cbnz);
    let be32_f = b.select(cbz, z, be32_f);
    // エンコード：符号|comb|exp6|2デクレット。
    let co = u64_to_bcd(b, cb_f);
    let sh24 = k(b, 24);
    let lv = b.shr_l(co, sh24);
    let mf = k(b, 0xf);
    let lead = b.and(lv, mf);
    let k7 = k(b, 7);
    let big = b.cmp(Cmp::GtU, lead, k7);
    let sh6 = k(b, 6);
    let et_v = b.shr_l(be32_f, sh6);
    let m3 = k(b, 3);
    let etop = b.and(et_v, m3);
    let m3f = k(b, 0x3f);
    let elo = b.and(be32_f, m3f);
    let et1 = b.shl(etop, one);
    let l1 = b.and(lead, one);
    let o1 = b.or(et1, l1);
    let k18 = k(b, 0b11000);
    let comb_big = b.or(o1, k18);
    let k3 = k(b, 3);
    let et3 = b.shl(etop, k3);
    let comb_s = b.or(et3, lead);
    let comb = b.select(big, comb_big, comb_s);
    let k26 = k(b, 26);
    let w0 = b.shl(comb, k26);
    let k20v = k(b, 20);
    let w1 = b.shl(elo, k20v);
    let mut w = b.or(w0, w1);
    for i in 0..2u64 {
        let bsh = k(b, 12 - 12 * i);
        let bv = b.shr_l(co, bsh);
        let mfff = k(b, 0xfff);
        let bcd3 = b.and(bv, mfff);
        let dl = dpd_enc(b, bcd3);
        let dsh = k(b, 10 - 10 * i);
        let ds = b.shl(dl, dsh);
        w = b.or(w, ds);
    }
    let sb = bsel64(b, x.sgn, 1 << 31, 0);
    let w32 = b.or(w, sb);
    // 特殊：inf → 0x78000000、nan → 0x7c000000(+sNaN bit25)。
    let winf = k(b, 0x7800_0000);
    let wqnan = k(b, 0x7c00_0000);
    let wsnan = k(b, 0x7e00_0000);
    let wnan = b.select(x.snan, wsnan, wqnan);
    let sb2 = bsel64(b, x.sgn, 1 << 31, 0);
    let winf2 = b.or(winf, sb2);
    let wnan2 = b.or(wnan, sb2);
    let wfin = b.select(to_inf, winf2, w32);
    let sp = bor(b, x.inf, x.nan);
    let wsp = b.select(x.nan, wnan2, winf2);
    let w = b.select(sp, wsp, wfin);
    // フラグ：inexact → XX|FI、非正規化+inexact → UX、
    // オーバーフロー → OX|XX|FI。sNaN は例外を起こさず sNaN32 へ
    // 変換される（drsp は移動系の変換なので VXSNAN は立たない）。
    let fx = bsel64(b, inex, FPSCR_XX | FPSCR_FI, 0);
    let fu = bsel64(b, ux, FPSCR_UX, 0);
    let fo = bsel64(b, still_over, FPSCR_OX | FPSCR_XX | FPSCR_FI, 0);
    let fxu = b.or(fx, fu);
    let fv = b.or(fxu, fo);
    fpscr_raise_v(b, fv);
    w
}
