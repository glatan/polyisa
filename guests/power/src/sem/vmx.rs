// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Power（ppc64）の AltiVec/VMX（op4）およびパック十進整数（BCD）命令の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64, W128};

use super::state::*;

// ---------------- op4（AltiVec/VMX） ----------------

/// VSR の IBM 要素 i（0 が最上位）を取り出す。sz はビット幅。
pub(super) fn lane<B: Backend>(b: &mut B, v: B::V<W128>, sz: u128, i: u128) -> B::V<W128> {
    let elems = 128 / sz;
    let off = (elems - 1 - i) * sz;
    let mask = if sz == 128 {
        u128::MAX
    } else {
        (1u128 << sz) - 1
    };
    let sh = k128(b, off);
    let e = b.shr_l(v, sh);
    let __h318 = k128(b, mask);
    b.and(e, __h318)
}

/// IBM 要素 i に値を置く。
pub(super) fn put_lane<B: Backend>(
    b: &mut B,
    acc: B::V<W128>,
    sz: u128,
    i: u128,
    e: B::V<W128>,
) -> B::V<W128> {
    let elems = 128 / sz;
    let off = (elems - 1 - i) * sz;
    let mask = if sz == 128 {
        u128::MAX
    } else {
        (1u128 << sz) - 1
    };
    let __h319 = k128(b, mask);
    let em = b.and(e, __h319);
    let __h320 = k128(b, off);
    let put = b.shl(em, __h320);
    b.or(acc, put)
}

/// 要素幅別の加減算（mod 演算、幅内で折り返す）。
fn lane_addsub<B: Backend>(
    b: &mut B,
    x: B::V<W128>,
    y: B::V<W128>,
    sz: u128,
    sub: bool,
) -> B::V<W128> {
    let elems = 128 / sz;
    let mask = if sz == 128 {
        u128::MAX
    } else {
        (1u128 << sz) - 1
    };
    let mut v = k128(b, 0);
    for i in 0..elems {
        let a = lane(b, x, sz, i);
        let c = lane(b, y, sz, i);
        let r = if sub { b.sub(a, c) } else { b.add(a, c) };
        let __h321 = k128(b, mask);
        let rm = b.and(r, __h321);
        v = put_lane(b, v, sz, i, rm);
    }
    v
}

/// 要素幅別の飽和加減算。signed で符号あり飽和。
fn lane_sat_addsub<B: Backend>(
    b: &mut B,
    x: B::V<W128>,
    y: B::V<W128>,
    sz: u128,
    sub: bool,
    signed: bool,
) -> B::V<W128> {
    let elems = 128 / sz;
    let mask = if sz == 128 {
        u128::MAX
    } else {
        (1u128 << sz) - 1
    };
    let (smax, smin): (u64, i64) = match sz {
        8 => (0x7f, -128),
        16 => (0x7fff, -32768),
        _ => (0x7fff_ffff, -0x8000_0000),
    };
    let mut v = k128(b, 0);
    for i in 0..elems {
        let a = lane(b, x, sz, i);
        let c = lane(b, y, sz, i);
        let a64 = b.trunc::<W128, W64>(a);
        let c64 = b.trunc::<W128, W64>(c);
        let (se, ce) = if sz == 8 {
            let as8 = b.trunc::<W64, W8>(a64);
            let cs8 = b.trunc::<W64, W8>(c64);
            (b.sext::<W8, W64>(as8), b.sext::<W8, W64>(cs8))
        } else if sz == 16 {
            let as16 = b.trunc::<W64, W16>(a64);
            let cs16 = b.trunc::<W64, W16>(c64);
            (b.sext::<W16, W64>(as16), b.sext::<W16, W64>(cs16))
        } else {
            let as32 = b.trunc::<W64, W32>(a64);
            let cs32 = b.trunc::<W64, W32>(c64);
            (b.sext::<W32, W64>(as32), b.sext::<W32, W64>(cs32))
        };
        let (ae, ce) = if signed { (se, ce) } else { (a64, c64) };
        let r = if sub { b.sub(ae, ce) } else { b.add(ae, ce) };
        let (hi_lim, lo_lim) = if signed {
            (smax as i64, smin)
        } else {
            ((1i64 << sz.min(63)) - 1, 0)
        };
        let __h322 = k(b, hi_lim as u64);
        let over = if signed {
            b.cmp(Cmp::GtS, r, __h322)
        } else {
            let __h323 = k(b, hi_lim as u64);
            b.cmp(Cmp::GtU, r, __h323)
        };
        let __h324 = k(b, lo_lim as u64);
        let under = if signed {
            b.cmp(Cmp::LtS, r, __h324)
        } else {
            // 符号なしの引き算での underflow: r の 64 ビットの負値。
            if sub {
                let __h325 = k(b, mask as u64);
                b.cmp(Cmp::GtU, r, __h325)
            } else {
                zero_b(b)
            }
        };
        let __h436 = k(b, lo_lim as u64 & mask as u64);
        let __h327 = b.select(under, __h436, r);
        let __h326 = k(b, hi_lim as u64 & mask as u64);
        let clipped = b.select(over, __h326, __h327);
        let c128 = b.zext::<W64, W128>(clipped);
        let __h328 = k128(b, mask);
        let cm = b.and(c128, __h328);
        v = put_lane(b, v, sz, i, cm);
    }
    v
}

/// 要素幅別の比較。戻り値は（結果ベクタ, 全要素成立, 全要素不成立）。
fn lane_cmp<B: Backend>(
    b: &mut B,
    x: B::V<W128>,
    y: B::V<W128>,
    sz: u128,
    mode: u8,
) -> (B::V<W128>, B::B, B::B) {
    let elems = 128 / sz;
    let mask = if sz == 128 {
        u128::MAX
    } else {
        (1u128 << sz) - 1
    };
    let mut v = k128(b, 0);
    let mut all_t = k(b, 1u64);
    let mut all_f = k(b, 1u64);
    let __h331 = k(b, 0);
    for i in 0..elems {
        let a = lane(b, x, sz, i);
        let c = lane(b, y, sz, i);
        let a64 = b.trunc::<W128, W64>(a);
        let c64 = b.trunc::<W128, W64>(c);
        // 符号付きは上位を埋めて比較する。
        let (as_, cs) = if sz == 8 {
            let as8 = b.trunc::<W64, W8>(a64);
            let cs8 = b.trunc::<W64, W8>(c64);
            (b.sext::<W8, W64>(as8), b.sext::<W8, W64>(cs8))
        } else if sz == 16 {
            let as16 = b.trunc::<W64, W16>(a64);
            let cs16 = b.trunc::<W64, W16>(c64);
            (b.sext::<W16, W64>(as16), b.sext::<W16, W64>(cs16))
        } else if sz == 32 {
            let as32 = b.trunc::<W64, W32>(a64);
            let cs32 = b.trunc::<W64, W32>(c64);
            (b.sext::<W32, W64>(as32), b.sext::<W32, W64>(cs32))
        } else {
            (a64, c64)
        };
        let hit = match mode {
            0 => b.cmp(Cmp::Eq, a64, c64),
            1 => b.cmp(Cmp::GtS, as_, cs),
            _ => b.cmp(Cmp::GtU, a64, c64),
        };
        let __h330 = k128(b, 0);
        let __h329 = k128(b, mask);
        let hitv = b.select(hit, __h329, __h330);
        v = put_lane(b, v, sz, i, hitv);
        let hv = bsel64(b, hit, 1, 0);
        all_t = b.and(all_t, hv);
        let nh = bnot(b, hit);
        let nhf = bsel64(b, nh, 1, 0);
        all_f = b.and(all_f, nhf);
    }
    let at = b.cmp(Cmp::Ne, all_t, __h331);
    let __h332 = k(b, 0);
    let af = b.cmp(Cmp::Ne, all_f, __h332);
    (v, at, af)
}

/// 要素幅別のシフト。右シフトは論理、arith で算術。量は各要素の下位 log2(sz) ビット。
fn lane_shift<B: Backend>(
    b: &mut B,
    x: B::V<W128>,
    y: B::V<W128>,
    sz: u128,
    left: bool,
    arith: bool,
) -> B::V<W128> {
    let elems = 128 / sz;
    let mask = if sz == 128 {
        u128::MAX
    } else {
        (1u128 << sz) - 1
    };
    let lgsz = sz - 1;
    let mut v = k128(b, 0);
    for i in 0..elems {
        let e = lane(b, x, sz, i);
        let s0 = lane(b, y, sz, i);
        let __h333 = k128(b, lgsz);
        let s = b.and(s0, __h333);
        let r = if left {
            b.shl(e, s)
        } else if arith {
            // 符号拡張して算術シフト（sz<64 のみ）。
            let e64 = b.trunc::<W128, W64>(e);
            let se = if sz == 8 {
                let w = b.trunc::<W64, W8>(e64);
                b.sext::<W8, W64>(w)
            } else if sz == 16 {
                let w = b.trunc::<W64, W16>(e64);
                b.sext::<W16, W64>(w)
            } else {
                let w = b.trunc::<W64, W32>(e64);
                b.sext::<W32, W64>(w)
            };
            let s64 = b.trunc::<W128, W64>(s);
            let sh = b.shr_a(se, s64);
            b.zext::<W64, W128>(sh)
        } else {
            b.shr_l(e, s)
        };
        let __h334 = k128(b, mask);
        let rm = b.and(r, __h334);
        v = put_lane(b, v, sz, i, rm);
    }
    v
}

/// 要素幅別の回転（vrlb/vrlh/vrlw）。
fn lane_rotl<B: Backend>(b: &mut B, x: B::V<W128>, y: B::V<W128>, sz: u128) -> B::V<W128> {
    let elems = 128 / sz;
    let mask = if sz == 128 {
        u128::MAX
    } else {
        (1u128 << sz) - 1
    };
    let lgsz = sz - 1;
    let mut v = k128(b, 0);
    for i in 0..elems {
        let e = lane(b, x, sz, i);
        let s0 = lane(b, y, sz, i);
        let __h335 = k128(b, lgsz);
        let n = b.and(s0, __h335);
        let l = b.shl(e, n);
        let __h336 = k128(b, sz);
        let inv = b.sub(__h336, n);
        let r = b.shr_l(e, inv);
        let rot = b.or(l, r);
        let __h337 = k128(b, mask);
        let rm = b.and(rot, __h337);
        v = put_lane(b, v, sz, i, rm);
    }
    v
}

/// 要素幅別の交差。`hi` なら各元の前半の要素（IBM 0..elems/2）。
fn lane_merge<B: Backend>(
    b: &mut B,
    x: B::V<W128>,
    y: B::V<W128>,
    sz: u128,
    hi: bool,
) -> B::V<W128> {
    let elems = 128 / sz;
    let half = elems / 2;
    let mut v = k128(b, 0);
    for i in 0..half {
        let src = if hi { i } else { i + half };
        let ex = lane(b, x, sz, src);
        let ey = lane(b, y, sz, src);
        v = put_lane(b, v, sz, 2 * i, ex);
        v = put_lane(b, v, sz, 2 * i + 1, ey);
    }
    v
}

/// 要素幅別の乗算（vmulo*/vmule*）。`sz` は結果の要素幅、奇偶は `odd`、
/// 符号は `signed`。
fn lane_mul<B: Backend>(
    b: &mut B,
    x: B::V<W128>,
    y: B::V<W128>,
    sz: u128,
    odd: bool,
    signed: bool,
) -> B::V<W128> {
    let src_sz = sz / 2;
    let n = 128 / sz;
    let mut v = k128(b, 0);
    for i in 0..n {
        let src = if odd { 2 * i + 1 } else { 2 * i };
        let ae = lane(b, x, src_sz, src);
        let ce = lane(b, y, src_sz, src);
        let a64 = b.trunc::<W128, W64>(ae);
        let c64 = b.trunc::<W128, W64>(ce);
        let (aa, cc) = match (src_sz, signed) {
            (8, true) => {
                let a8 = b.trunc::<W64, W8>(a64);
                let c8 = b.trunc::<W64, W8>(c64);
                (b.sext::<W8, W64>(a8), b.sext::<W8, W64>(c8))
            }
            (8, false) => (a64, c64),
            (16, true) => {
                let a16 = b.trunc::<W64, W16>(a64);
                let c16 = b.trunc::<W64, W16>(c64);
                (b.sext::<W16, W64>(a16), b.sext::<W16, W64>(c16))
            }
            (16, false) => (a64, c64),
            (32, true) => {
                let a32 = b.trunc::<W64, W32>(a64);
                let c32 = b.trunc::<W64, W32>(c64);
                (b.sext::<W32, W64>(a32), b.sext::<W32, W64>(c32))
            }
            _ => (a64, c64),
        };
        let p = b.mul(aa, cc);
        let __h338 = k(b, (1u64 << sz.min(63)) - 1);
        let pm = b.and(p, __h338);
        let p128 = b.zext::<W64, W128>(pm);
        v = put_lane(b, v, sz, i, p128);
    }
    v
}

/// vspltis* の即値複製を定数で返す。
fn splat_simm(kind: u32, simm: i32) -> u128 {
    let s = simm as i64 as u64;
    match kind {
        908 => {
            let w = (s & 0xffff_ffff) as u128;
            w << 96 | w << 64 | w << 32 | w
        }
        844 => {
            let h = (s & 0xffff) as u128;
            let mut v = 0u128;
            for i in 0..8u128 {
                v |= h << (i * 16);
            }
            v
        }
        _ => {
            let by = (s & 0xff) as u128;
            let mut v = 0u128;
            for i in 0..16u128 {
                v |= by << (i * 8);
            }
            v
        }
    }
}

/// 飽和パック（vpk*）。
fn lane_pack<B: Backend>(
    b: &mut B,
    x: B::V<W128>,
    y: B::V<W128>,
    ssz: u128,
    dsz: u128,
    src_unsigned: bool,
    dst_unsigned: bool,
) -> B::V<W128> {
    let n = 128 / ssz;
    let dmask = (1u64 << dsz) - 1;
    let smax_u = dmask;
    let smax_s = ((1i64 << (dsz - 1)) - 1) as u64;
    let smin_s = -((1i64) << (dsz - 1));
    let mut v = k128(b, 0);
    for (si, src) in [x, y].iter().enumerate() {
        for i in 0..n {
            let e = lane(b, *src, ssz, i);
            let e64 = b.trunc::<W128, W64>(e);
            let (se, ue) = if ssz == 16 {
                let e16 = b.trunc::<W64, W16>(e64);
                let __h339 = k(b, 0xffff);
                (b.sext::<W16, W64>(e16), b.and(e64, __h339))
            } else {
                let e32 = b.trunc::<W64, W32>(e64);
                let __h340 = k(b, 0xffff_ffff);
                (b.sext::<W32, W64>(e32), b.and(e64, __h340))
            };
            let __h341 = k(b, smax_u);
            let val = if src_unsigned {
                // u→u: min(ue, smax_u)。
                let big = b.cmp(Cmp::GtU, ue, __h341);
                let __h342 = k(b, smax_u);
                b.select(big, __h342, ue)
            } else if dst_unsigned {
                let __h343 = k(b, 0);
                // s→u: 負→0、>max→max。
                let neg = b.cmp(Cmp::LtS, se, __h343);
                let __h344 = k(b, smax_u);
                let big = b.cmp(Cmp::GtS, se, __h344);
                let m1 = bsel64(b, big, smax_u, 0);
                let __h345 = k(b, dmask);
                let m0 = b.and(ue, __h345);
                let __h437 = bnot_m(b, big);
                let __h346 = b.and(__h437, m0);
                let mid = b.or(m1, __h346);
                let __h347 = k(b, 0);
                b.select(neg, __h347, mid)
            } else {
                let __h348 = k(b, smin_s as u64);
                // s→s: [smin_s, smax_s] に飽和。
                let lo = b.cmp(Cmp::LtS, se, __h348);
                let __h349 = k(b, smax_s);
                let hi = b.cmp(Cmp::GtS, se, __h349);
                let mid = {
                    let __h350 = k(b, dmask);
                    let um = b.and(ue, __h350);
                    let __h351 = k(b, smax_s);
                    b.select(hi, __h351, um)
                };
                let __h352 = k(b, (smin_s as u64) & dmask);
                b.select(lo, __h352, mid)
            };
            let v128 = b.zext::<W64, W128>(val);
            v = put_lane(b, v, dsz, si as u128 * n + i, v128);
        }
    }
    v
}

/// 否定の補助（sel に使うだけの薄いもの）。
fn bnot_m<B: Backend>(b: &mut B, c: B::B) -> B::V<W64> {
    let __h353 = bnot(b, c);
    bsel64(b, __h353, 0xffff_ffff_ffff_ffff, 0)
}

// ---------------- BCD（パック十進整数） ----------------
// bcdadd./bcdsub. は VX 形式で、VSR 全体（128 ビット）がオペランド：
// 31 桁の BCD（bit4–127、ニブル 1–31）と符号ニブル（bit0–3）。
// 入力の符号は 0xB と 0xD が負、0xA 以上の残りが正で、0x9 以下の
// 符号ニブルと 9 を超える数字ニブルは無効である（SPEC-POWER-ISA の
// bcd_ADD/bcd_SUBTRACT）。出力の符号は結果が負なら常に 0xD、負で
// なければ PS=0 なら 0xC、PS=1 なら 0xF（優先符号コード）。結果の
// 条件コードは CR6 に書く。無効オペランドの結果は未定義だが、決定性
// のため桁をそのまま演算した値を返す。

/// 31 桁の BCD 加算。桁はニブル 1..31（bits 4..127）。ニブル 0 は
/// 符号で読みも書きもしない。戻り値は (31 桁の和, 32 桁目のキャリ)。
fn bcd_add31<B: Backend>(b: &mut B, x: B::V<W128>, y: B::V<W128>) -> (B::V<W128>, B::B) {
    let mut out = k128(b, 0);
    let mut carry = k128(b, 0);
    let f = k128(b, 0xf);
    let nine = k128(b, 9);
    let one = k128(b, 1);
    let z = k128(b, 0);
    let k10 = k128(b, 10);
    for i in 0..31u128 {
        let sh = k128(b, 4 + i * 4);
        let sx = b.shr_l(x, sh);
        let dx = b.and(sx, f);
        let sy = b.shr_l(y, sh);
        let dy = b.and(sy, f);
        let s0 = b.add(dx, dy);
        let s = b.add(s0, carry);
        // 桁が 9 を超えたら 10 を引いて次位に送る。
        let c = b.cmp(Cmp::GtU, s, nine);
        let ten = b.select(c, k10, z);
        let d0 = b.sub(s, ten);
        let d = b.and(d0, f);
        let ds = b.shl(d, sh);
        out = b.or(out, ds);
        carry = b.select(c, one, z);
    }
    (out, b.cmp(Cmp::Ne, carry, z))
}

/// 31 桁の BCD 減算（x の係数 >= y の係数を前提）。桁ごとに借りる。
/// 借りるときの補正は +10（基数 10）であって +16 ではない。
fn bcd_sub31<B: Backend>(b: &mut B, x: B::V<W128>, y: B::V<W128>) -> B::V<W128> {
    let mut out = k128(b, 0);
    let mut borrow = k128(b, 0);
    let f = k128(b, 0xf);
    let z = k128(b, 0);
    let one = k128(b, 1);
    let ten = k128(b, 10);
    for i in 0..31u128 {
        let sh = k128(b, 4 + i * 4);
        let sx = b.shr_l(x, sh);
        let dx = b.and(sx, f);
        let sy = b.shr_l(y, sh);
        let dy = b.and(sy, f);
        let t0 = b.sub(dx, dy);
        let t = b.sub(t0, borrow);
        // t < 0 なら 10 を足して借りる。
        let neg = b.cmp(Cmp::LtS, t, z);
        let adj = b.add(t, ten);
        let d = b.select(neg, adj, t);
        let ds = b.shl(d, sh);
        out = b.or(out, ds);
        borrow = b.select(neg, one, z);
    }
    out
}

/// bcdadd./bcdsub. の中核。オペランドは VSR 全体（31 桁＋符号）。
/// 戻り値は (結果の VSR 値, CR6 の 4 ビット)。
fn bcd_addsub<B: Backend>(
    b: &mut B,
    x: B::V<W128>,
    y: B::V<W128>,
    ps: bool,
    sub: bool,
) -> (B::V<W128>, B::V<W64>) {
    let f = k128(b, 0xf);
    let sx = b.and(x, f);
    let sy = b.and(y, f);
    let nb = k128(b, 0xb);
    let nd = k128(b, 0xd);
    let ex = b.cmp(Cmp::Eq, sx, nb);
    let ex2 = b.cmp(Cmp::Eq, sx, nd);
    let nx = bor(b, ex, ex2);
    let ey = b.cmp(Cmp::Eq, sy, nb);
    let ey2 = b.cmp(Cmp::Eq, sy, nd);
    let ny0 = bor(b, ey, ey2);
    let ny = if sub { bnot(b, ny0) } else { ny0 };
    // 符号ニブルが 0xA 未満か、数字ニブルが 9 を超えるかで無効。
    let ka = k128(b, 0xa);
    let nine = k128(b, 9);
    let bx = b.cmp(Cmp::LtU, sx, ka);
    let by = b.cmp(Cmp::LtU, sy, ka);
    let mut bad = bor(b, bx, by);
    for i in 0..31u128 {
        let sh = k128(b, 4 + i * 4);
        let vx = b.shr_l(x, sh);
        let dx = b.and(vx, f);
        let vy = b.shr_l(y, sh);
        let dy = b.and(vy, f);
        let g1 = b.cmp(Cmp::GtU, dx, nine);
        let g2 = b.cmp(Cmp::GtU, dy, nine);
        let g = bor(b, g1, g2);
        bad = bor(b, bad, g);
    }
    // 同符号なら絶対値の加算。異符号なら大きい方から小さい方を引く。
    let p1 = band(b, nx, ny);
    let nxn = bnot(b, nx);
    let nyn = bnot(b, ny);
    let p2 = band(b, nxn, nyn);
    let same = bor(b, p1, p2);
    let (add_mag, add_c) = bcd_add31(b, x, y);
    let sh4 = k128(b, 4);
    let mx = b.shr_l(x, sh4);
    let my = b.shr_l(y, sh4);
    let lt = b.cmp(Cmp::LtU, mx, my);
    let s_hi = bcd_sub31(b, y, x);
    let s_lo = bcd_sub31(b, x, y);
    let sub_mag = b.select(lt, s_hi, s_lo);
    let sub_neg = bsel_b(b, lt, ny, nx);
    let mag = b.select(same, add_mag, sub_mag);
    let neg_v = bsel_b(b, same, nx, sub_neg);
    let ovf = band(b, same, add_c);
    // 結果が零なら負にはならない（非負の優先符号を使う）。
    let z = k128(b, 0);
    let nz = b.cmp(Cmp::Ne, mag, z);
    // 符号と CR6 は切り詰め後の桁ではなく無制限の結果に基づく：
    // 桁あふれした和は、格納された桁がすべて 0 でも非零として扱う。
    let nz_ub = bor(b, nz, ovf);
    let neg_eff = band(b, neg_v, nz_ub);
    let negv = k128(b, 0xd);
    let posv = k128(b, if ps { 0xf } else { 0xc });
    let sc = b.select::<W128>(neg_eff, negv, posv);
    // 符号は最下位ニブル（mag のニブル 0 は常に 0）。
    let res = b.or(mag, sc);
    // CR6：負→LT、正の非零→GT、零→EQ、無効→SO のみ、桁あふれ→SO 追加。
    // （GT/LT/EQ は無制限の結果で判定する：SPEC-POWER-ISA）。
    let lt_f = band(b, neg_eff, nz_ub);
    let neg_n = bnot(b, neg_eff);
    let gt_f = band(b, neg_n, nz_ub);
    let c1 = bsel64(b, lt_f, CR_LT, 0);
    let c2 = bsel64(b, gt_f, CR_GT, 0);
    let mut cr = b.or(c1, c2);
    let nzn = bnot(b, nz_ub);
    let c3 = bsel64(b, nzn, CR_EQ, 0);
    cr = b.or(cr, c3);
    let so = bor(b, bad, ovf);
    let c4 = bsel64(b, so, CR_SO, 0);
    cr = b.or(cr, c4);
    let so_v = k(b, CR_SO);
    let crf = b.select(bad, so_v, cr);
    (res, crf)
}

/// op4。VX 形式（XO11 = bits10:0）と VA 形式（XO6 = bits5:0）。
#[allow(clippy::too_many_lines)]
pub fn x4<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    // opcode4 のベクタ命令は Altivec の VR 番号を持ち、VSR[32+n] を指す。
    // VSX 命令の XT|TX 6bit 拡張とは別系統なので +32 して使う。
    // （bcd 系は例外的に FPR 番号を使うため生のフィールドも残す）
    let t_raw = ((word >> 21) & 31) as u8;
    let a_raw = ((word >> 16) & 31) as u8;
    let bb_raw = ((word >> 11) & 31) as u8;
    let t = t_raw + 32;
    let a = a_raw + 32;
    let bb = bb_raw + 32;
    let xo11 = word & 0x7ff;
    // ---- BCD（パック十進、Z22 形式）----
    // xo10 = 512+256*ps が bcdadd.、544+256*ps が bcdsub.。
    // （VX-form の XO: bcdadd.=1、bcdsub.=65。Ref: SPEC-POWER-ISA Book I §6.15）
    if word & 1 == 1 {
        match (word >> 1) & 0x3ff {
            512 | 768 | 544 | 800 => {
                let ps = (word >> 9) & 1 == 1;
                let sub = (word >> 6) & 1 == 1;
                // オペランドと結果は VSR 全体（31 桁＋符号）、CC は CR6。
                let xa = vsr(b, a);
                let xb = vsr(b, bb);
                let (res, crf) = bcd_addsub(b, xa, xb, ps, sub);
                set_vsr(b, t, res);
                set_crf(b, 6, crf);
                return Ok(());
            }
            _ => {}
        }
    }
    // ---- VA 形式（XO6 = bits5:0）----
    match word & 0x3f {
        // vperm: T.byte[i] = C[i]&31<16 ? A[C[i]&31] : B[C[i]&31-16]。
        0x2b => {
            let c = (((word >> 6) & 31) as u8) + 32;
            let av = vsr(b, a);
            let bv = vsr(b, bb);
            let cv = vsr(b, c);
            let mut v = k128(b, 0);
            for i in 0..16u128 {
                let idx0 = lane(b, cv, 8, i);
                let __h354 = k128(b, 31);
                let idx = b.and(idx0, __h354);
                let __h355 = k128(b, 16);
                let is_a = b.cmp::<W128>(Cmp::LtU, idx, __h355);
                let src = b.select(is_a, av, bv);
                let __h356 = k128(b, 15);
                let inv = b.sub(__h356, idx);
                let __h357 = k128(b, 31);
                let inv31 = b.sub(__h357, idx);
                let __h358 = k128(b, 8);
                let sh_a = b.mul(inv, __h358);
                let __h359 = k128(b, 8);
                let sh_b = b.mul(inv31, __h359);
                let sh = b.select(is_a, sh_a, sh_b);
                let byte0 = b.shr_l(src, sh);
                let __h360 = k128(b, 0xff);
                let byte = b.and(byte0, __h360);
                v = put_lane(b, v, 8, i, byte);
            }
            set_vsr(b, t, v);
            return Ok(());
        }
        // vsel: T = (A & ~C) | (B & C)。
        0x2a => {
            let c = (((word >> 6) & 31) as u8) + 32;
            let x = vsr(b, a);
            let y = vsr(b, bb);
            let cc = vsr(b, c);
            let nc = b.not(cc);
            let lhs = b.and(x, nc);
            let rhs = b.and(y, cc);
            let v = b.or(lhs, rhs);
            set_vsr(b, t, v);
            return Ok(());
        }
        // vsldoi: concat(A,B) を SHB バイト左シフトして上位を取る。
        0x2c => {
            let shb = u128::from((word >> 6) & 0xf);
            let x = vsr(b, a);
            let y = vsr(b, bb);
            let sh = shb * 8;
            let v = if sh == 0 {
                x
            } else {
                let __h361 = k128(b, sh);
                let lo = b.shl(x, __h361);
                let __h362 = k128(b, 128 - sh);
                let hi = b.shr_l(y, __h362);
                b.or(lo, hi)
            };
            set_vsr(b, t, v);
            return Ok(());
        }
        _ => {}
    }
    match xo11 {
        // ---- 加減算（要素幅別、折り返し） ----
        0 | 64 | 128 | 192 | 256 => {
            let sz = match xo11 {
                0 => 8,
                64 => 16,
                128 => 32,
                192 => 64,
                _ => 128,
            };
            let __h364 = vsr(b, bb);
            let __h363 = vsr(b, a);
            let v = lane_addsub(b, __h363, __h364, sz, false);
            set_vsr(b, t, v);
            Ok(())
        }
        1024 | 1088 | 1152 | 1216 | 1280 => {
            let sz = match xo11 {
                1024 => 8,
                1088 => 16,
                1152 => 32,
                1216 => 64,
                _ => 128,
            };
            let __h366 = vsr(b, bb);
            let __h365 = vsr(b, a);
            let v = lane_addsub(b, __h365, __h366, sz, true);
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- 飽和加減算 ----
        512 | 576 | 640 | 768 | 832 | 896 | 1536 | 1600 | 1664 | 1792 | 1856 | 1920 => {
            let (sz, sub, signed) = match xo11 {
                512 => (8, false, false),
                576 => (16, false, false),
                640 => (32, false, false),
                768 => (8, false, true),
                832 => (16, false, true),
                896 => (32, false, true),
                1536 => (8, true, false),
                1600 => (16, true, false),
                1664 => (32, true, false),
                1792 => (8, true, true),
                1856 => (16, true, true),
                _ => (32, true, true),
            };
            let __h368 = vsr(b, bb);
            let __h367 = vsr(b, a);
            let v = lane_sat_addsub(b, __h367, __h368, sz, sub, signed);
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- 論理 ----
        1028 => {
            let __h370 = vsr(b, bb);
            let __h369 = vsr(b, a);
            let v = b.and(__h369, __h370);
            set_vsr(b, t, v);
            Ok(())
        }
        1092 => {
            let __h371 = vsr(b, bb);
            let ny = b.not(__h371);
            let __h372 = vsr(b, a);
            let v = b.and(__h372, ny);
            set_vsr(b, t, v);
            Ok(())
        }
        1156 => {
            let __h374 = vsr(b, bb);
            let __h373 = vsr(b, a);
            let v = b.or(__h373, __h374);
            set_vsr(b, t, v);
            Ok(())
        }
        1220 => {
            let __h376 = vsr(b, bb);
            let __h375 = vsr(b, a);
            let v = b.xor(__h375, __h376);
            set_vsr(b, t, v);
            Ok(())
        }
        1284 => {
            let __h378 = vsr(b, bb);
            let __h377 = vsr(b, a);
            let z = b.or(__h377, __h378);
            let v = b.not(z);
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- 要素シフト（vslb/vslh/vslw/vsrb/vsrh/vsrw/vsrab/vsrah/vsraw） ----
        260 | 324 | 388 | 516 | 580 | 644 | 772 | 836 | 900 => {
            let (sz, left, arith) = match xo11 {
                260 => (8, true, false),
                324 => (16, true, false),
                388 => (32, true, false),
                516 => (8, false, false),
                580 => (16, false, false),
                644 => (32, false, false),
                772 => (8, false, true),
                836 => (16, false, true),
                _ => (32, false, true),
            };
            let __h380 = vsr(b, bb);
            let __h379 = vsr(b, a);
            let v = lane_shift(b, __h379, __h380, sz, left, arith);
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- 要素回転（vrlb/vrlh/vrlw） ----
        4 | 68 | 132 => {
            let sz = if xo11 == 4 {
                8
            } else if xo11 == 68 {
                16
            } else {
                32
            };
            let __h382 = vsr(b, bb);
            let __h381 = vsr(b, a);
            let v = lane_rotl(b, __h381, __h382, sz);
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- 全体シフト（vsl=452, vsr=708。量は VRB 最後のバイトの下位 3 ビット） ----
        452 | 708 => {
            let y = vsr(b, bb);
            let __h383 = k128(b, 7);
            let s0 = b.and(y, __h383);
            let __h384 = vsr(b, a);
            let v = if xo11 == 452 {
                b.shl(__h384, s0)
            } else {
                let __h385 = vsr(b, a);
                b.shr_l(__h385, s0)
            };
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- オクテットシフト（vslo=1036, vsro=1100） ----
        1036 | 1100 => {
            let y = vsr(b, bb);
            // 量は VRB の最後のバイトの上位 4 ビット（オクテット数）。
            // 数値ビット 3–6 に位置するので、そのままビット数になる。
            let __h386 = k128(b, 127);
            let s0 = b.and(y, __h386);
            let __h387 = k128(b, 0x78);
            let bits = b.and(s0, __h387);
            let __h389 = vsr(b, a);
            let v = if xo11 == 1036 {
                b.shl(__h389, bits)
            } else {
                let __h390 = vsr(b, a);
                b.shr_l(__h390, bits)
            };
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- 即値複製（vspltisb=780, vspltish=844, vspltisw=908） ----
        780 | 844 | 908 => {
            let simm = ((word >> 16) & 31) as i32;
            let simm = (simm << 27) >> 27; // 5 ビット符号拡張
            let v = k128(b, splat_simm(xo11, simm));
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- レジスタ複製（vspltb=524, vsplth=588, vspltw=652） ----
        524 | 588 | 652 => {
            let sz = if xo11 == 524 {
                8
            } else if xo11 == 588 {
                16
            } else {
                32
            };
            let uim = u128::from((word >> 16) & 31) & (128 / sz - 1);
            let src = vsr(b, bb);
            let e = lane(b, src, sz, uim);
            let mut v = k128(b, 0);
            for i in 0..128 / sz {
                v = put_lane(b, v, sz, i, e);
            }
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- 符号拡張アンパック（vupkh*/vupkl*/vupkhsw/vupklsw） ----
        526 | 654 | 590 | 718 | 1614 | 1742 => {
            let (sz, hi) = match xo11 {
                526 => (8u128, true),
                654 => (8, false),
                590 => (16, true),
                718 => (16, false),
                1614 => (32, true),
                _ => (32, false),
            };
            let src_elems = 128 / sz;
            let half = src_elems / 2;
            let base = if hi { 0u128 } else { half };
            let mut v = k128(b, 0);
            for i in 0..half {
                let src = vsr(b, bb);
                let e = lane(b, src, sz, base + i);
                let e64 = b.trunc::<W128, W64>(e);
                let se = if sz == 8 {
                    let w = b.trunc::<W64, W8>(e64);
                    b.sext::<W8, W64>(w)
                } else if sz == 16 {
                    let w = b.trunc::<W64, W16>(e64);
                    b.sext::<W16, W64>(w)
                } else {
                    let w = b.trunc::<W64, W32>(e64);
                    b.sext::<W32, W64>(w)
                };
                let se128 = b.zext::<W64, W128>(se);
                v = put_lane(b, v, sz * 2, i, se128);
            }
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- ゼロ拡張アンパックは vpk* 系に含まず（vexts* は a フィールド別） ----
        // ---- 交差（vmrgh*/vmrgl*） ----
        12 | 76 | 140 | 268 | 332 | 396 => {
            let (sz, hi) = match xo11 {
                12 => (8u128, true),
                76 => (16, true),
                140 => (32, true),
                268 => (8, false),
                332 => (16, false),
                _ => (32, false),
            };
            let __h392 = vsr(b, bb);
            let __h391 = vsr(b, a);
            let v = lane_merge(b, __h391, __h392, sz, hi);
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- 語交差（vmrgew=1932, vmrgow=1676） ----
        1932 | 1676 => {
            let x = vsr(b, a);
            let y = vsr(b, bb);
            let base = if xo11 == 1932 { 0u128 } else { 1 };
            let mut v = k128(b, 0);
            for i in 0..2u128 {
                let src = base + 2 * i;
                let ex = lane(b, x, 32, src);
                let ey = lane(b, y, 32, src);
                v = put_lane(b, v, 32, 2 * i, ex);
                v = put_lane(b, v, 32, 2 * i + 1, ey);
            }
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- 乗算（奇・偶要素）----
        // vmuloub=8,vmulouh=72,vmulosb=264,vmulosh=328,
        // vmuleub=520,vmuleuh=584,vmulesb=776,vmulesh=840。
        8 | 72 | 264 | 328 | 520 | 584 | 776 | 840 => {
            let (sz, odd, signed) = match xo11 {
                8 => (16u128, true, false),
                72 => (32, true, false),
                264 => (16, true, true),
                328 => (32, true, true),
                520 => (16, false, false),
                584 => (32, false, false),
                776 => (16, false, true),
                _ => (32, false, true),
            };
            let __h394 = vsr(b, bb);
            let __h393 = vsr(b, a);
            let v = lane_mul(b, __h393, __h394, sz, odd, signed);
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- 乗算（vmuluwm=137, vmuluhs=73 等の同幅積） ----
        137 => {
            let x = vsr(b, a);
            let y = vsr(b, bb);
            let mut v = k128(b, 0);
            for i in 0..4u128 {
                let ex = lane(b, x, 32, i);
                let ey = lane(b, y, 32, i);
                let x64 = b.trunc::<W128, W64>(ex);
                let y64 = b.trunc::<W128, W64>(ey);
                let x32 = b.trunc::<W64, W32>(x64);
                let y32 = b.trunc::<W64, W32>(y64);
                let p = b.mul::<W32>(x32, y32);
                let p128 = b.zext::<W32, W128>(p);
                v = put_lane(b, v, 32, i, p128);
            }
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- 比較（eq=6,70,134,199 / ugt=518,582,646,711 / sgt=774,838,902,967。
        // fp=198,710。Rc 形は bit10=0x400 立ち） ----
        6 | 70 | 134 | 199 | 518 | 582 | 646 | 711 | 774 | 838 | 902 | 967 | 198 | 710 | 0x406
        | 0x446 | 0x486 | 0x4c7 | 0x606 | 0x646 | 0x686 | 0x6c7 | 0x706 | 0x746 | 0x786 | 0x7c7
        | 0x4c6 | 0x6c6 => {
            let base = xo11 & 0x3ff;
            let (sz, mode) = match base {
                6 => (8u128, 0u8),
                70 => (16, 0),
                134 => (32, 0),
                199 => (64, 0),
                198 => (32, 3),
                518 => (8, 2),
                582 => (16, 2),
                646 => (32, 2),
                711 => (64, 2),
                710 => (32, 4),
                774 => (8, 1),
                838 => (16, 1),
                902 => (32, 1),
                _ => (64, 1),
            };
            let __h396 = vsr(b, bb);
            let __h395 = vsr(b, a);
            let (v, all_t, all_f) = if mode < 3 {
                lane_cmp(b, __h395, __h396, sz, mode)
            } else {
                // FP 比較。32 ビット要素の f32 比較。
                let x = vsr(b, a);
                let y = vsr(b, bb);
                let mut vv = k128(b, 0);
                let mut at = k(b, 1u64);
                let mut af = k(b, 1u64);
                let __h400 = k(b, 0);
                let __h399 = k(b, 0);
                for i in 0..4u128 {
                    let sh = k128(b, 96 - i * 32);
                    let xw0 = b.shr_l(x, sh);
                    let xw = b.trunc::<W128, W32>(xw0);
                    let yw0 = b.shr_l(y, sh);
                    let yw = b.trunc::<W128, W32>(yw0);
                    let hit = if mode == 3 {
                        b.feq::<W32>(xw, yw)
                    } else {
                        b.flt::<W32>(yw, xw)
                    };
                    let __h398 = k128(b, 0);
                    let __h397 = k128(b, 0xffff_ffff);
                    let hv = b.select(hit, __h397, __h398);
                    vv = put_lane(b, vv, 32, i, hv);
                    let hf = bsel64(b, hit, 1, 0);
                    at = b.and(at, hf);
                    let nh = bnot(b, hit);
                    let nhf = bsel64(b, nh, 1, 0);
                    af = b.and(af, nhf);
                }
                (vv, b.cmp(Cmp::Ne, at, __h399), b.cmp(Cmp::Ne, af, __h400))
            };
            set_vsr(b, t, v);
            if xo11 & 0x400 != 0 {
                let lt = bsel64(b, all_t, CR_LT, 0);
                let eq = bsel64(b, all_f, CR_EQ, 0);
                let f = b.or(lt, eq);
                set_crf(b, 6, f);
            }
            Ok(())
        }
        // ---- 飽和パック（vpkuwum=78 は mod、vpkuwus=206/vpkswus=334/vpkswss=462
        // は w→hw。vpkuhus=142/vpkshus=270/vpkshss=398 は hw→b） ----
        142 | 270 | 398 | 206 | 334 | 462 | 78 => {
            let (ssz, dsz, src_unsigned, dst_unsigned, modulo) = match xo11 {
                142 => (16u128, 8u128, true, true, false),
                270 => (16, 8, false, true, false),
                398 => (16, 8, false, false, false),
                78 => (32, 16, true, true, true),
                206 => (32, 16, true, true, false),
                334 => (32, 16, false, true, false),
                _ => (32, 16, false, false, false),
            };
            if modulo {
                // vpkuwum: マスクで切るだけ。
                let mut v = k128(b, 0);
                for (si, src) in [vsr(b, a), vsr(b, bb)].iter().enumerate() {
                    for i in 0..4u128 {
                        let e = lane(b, *src, 32, i);
                        let e64 = b.trunc::<W128, W64>(e);
                        let __h401 = k(b, 0xffff);
                        let um = b.and(e64, __h401);
                        let e128 = b.zext::<W64, W128>(um);
                        v = put_lane(b, v, 16, si as u128 * 4 + i, e128);
                    }
                }
                set_vsr(b, t, v);
            } else {
                let __h403 = vsr(b, bb);
                let __h402 = vsr(b, a);
                let v = lane_pack(b, __h402, __h403, ssz, dsz, src_unsigned, dst_unsigned);
                set_vsr(b, t, v);
            }
            Ok(())
        }
        // ---- 平均（vavg*） ----
        1026 | 1090 | 1154 | 1282 | 1346 | 1410 => {
            let (sz, signed) = match xo11 {
                1026 => (8u128, false),
                1090 => (16, false),
                1154 => (32, false),
                1282 => (8, true),
                1346 => (16, true),
                _ => (32, true),
            };
            let x = vsr(b, a);
            let y = vsr(b, bb);
            let mut v = k128(b, 0);
            for i in 0..128 / sz {
                let ex = lane(b, x, sz, i);
                let ey = lane(b, y, sz, i);
                let x64 = b.trunc::<W128, W64>(ex);
                let y64 = b.trunc::<W128, W64>(ey);
                let (xs, ys) = if signed {
                    if sz == 8 {
                        let xs8 = b.trunc::<W64, W8>(x64);
                        let ys8 = b.trunc::<W64, W8>(y64);
                        (b.sext::<W8, W64>(xs8), b.sext::<W8, W64>(ys8))
                    } else if sz == 16 {
                        let xs16 = b.trunc::<W64, W16>(x64);
                        let ys16 = b.trunc::<W64, W16>(y64);
                        (b.sext::<W16, W64>(xs16), b.sext::<W16, W64>(ys16))
                    } else {
                        let xs32 = b.trunc::<W64, W32>(x64);
                        let ys32 = b.trunc::<W64, W32>(y64);
                        (b.sext::<W32, W64>(xs32), b.sext::<W32, W64>(ys32))
                    }
                } else {
                    (x64, y64)
                };
                let sum = b.add(xs, ys);
                let one = k(b, 1);
                let sum1 = b.add(sum, one);
                let avg = b.shr_l(sum1, one);
                let mask = (1u64 << sz) - 1;
                let __h404 = k(b, mask);
                let am = b.and(avg, __h404);
                let am128 = b.zext::<W64, W128>(am);
                v = put_lane(b, v, sz, i, am128);
            }
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- 最小・最大 ----
        2 | 66 | 130 | 258 | 322 | 386 | 514 | 578 | 642 | 770 | 834 | 898 => {
            let (sz, signed, max) = match xo11 {
                2 => (8u128, false, true),
                66 => (16, false, true),
                130 => (32, false, true),
                258 => (8, true, true),
                322 => (16, true, true),
                386 => (32, true, true),
                514 => (8, false, false),
                578 => (16, false, false),
                642 => (32, false, false),
                770 => (8, true, false),
                834 => (16, true, false),
                _ => (32, true, false),
            };
            let x = vsr(b, a);
            let y = vsr(b, bb);
            let mut v = k128(b, 0);
            for i in 0..128 / sz {
                let ex = lane(b, x, sz, i);
                let ey = lane(b, y, sz, i);
                let x64 = b.trunc::<W128, W64>(ex);
                let y64 = b.trunc::<W128, W64>(ey);
                let (xs, ys) = if signed {
                    if sz == 8 {
                        let xs8 = b.trunc::<W64, W8>(x64);
                        let ys8 = b.trunc::<W64, W8>(y64);
                        (b.sext::<W8, W64>(xs8), b.sext::<W8, W64>(ys8))
                    } else if sz == 16 {
                        let xs16 = b.trunc::<W64, W16>(x64);
                        let ys16 = b.trunc::<W64, W16>(y64);
                        (b.sext::<W16, W64>(xs16), b.sext::<W16, W64>(ys16))
                    } else {
                        let xs32 = b.trunc::<W64, W32>(x64);
                        let ys32 = b.trunc::<W64, W32>(y64);
                        (b.sext::<W32, W64>(xs32), b.sext::<W32, W64>(ys32))
                    }
                } else {
                    (x64, y64)
                };
                let gt = if signed {
                    b.cmp(Cmp::GtS, xs, ys)
                } else {
                    b.cmp(Cmp::GtU, x64, y64)
                };
                let pick = if max {
                    b.select(gt, ex, ey)
                } else {
                    b.select(gt, ey, ex)
                };
                v = put_lane(b, v, sz, i, pick);
            }
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- 単項・拡張（a フィールドで要素種別を分ける） ----
        // vextsb2w(a=16)/vextsh2w(a=17)/vextsw2d(a=26)/vctzd(a=31)/
        // vnegw(a=6)/vprtybw(a=8)。
        1538 => {
            let src = vsr(b, bb);
            let mut v = k128(b, 0);
            // この単項群は A フィールドを要素種別のサブopcode として使う。
            match a_raw {
                16 | 17 => {
                    // vextsb2w/vextsh2w: 各要素を w へ符号拡張。
                    let (ssz, n) = if a_raw == 16 { (8u128, 4u128) } else { (16, 4) };
                    let base = 128 / ssz - n;
                    for i in 0..n {
                        let e = lane(b, src, ssz, base + i);
                        let e64 = b.trunc::<W128, W64>(e);
                        let se = if ssz == 8 {
                            let w = b.trunc::<W64, W8>(e64);
                            b.sext::<W8, W64>(w)
                        } else {
                            let w = b.trunc::<W64, W16>(e64);
                            b.sext::<W16, W64>(w)
                        };
                        let se128 = b.zext::<W64, W128>(se);
                        v = put_lane(b, v, 32, i, se128);
                    }
                }
                26 => {
                    // vextsw2d。
                    let e = lane(b, src, 32, 3);
                    let e64 = b.trunc::<W128, W64>(e);
                    let e32 = b.trunc::<W64, W32>(e64);
                    let se = b.sext::<W32, W64>(e32);
                    let se128 = b.zext::<W64, W128>(se);
                    v = put_lane(b, v, 64, 1, se128);
                    let e = lane(b, src, 32, 2);
                    let e64 = b.trunc::<W128, W64>(e);
                    let e32 = b.trunc::<W64, W32>(e64);
                    let se = b.sext::<W32, W64>(e32);
                    let se128 = b.zext::<W64, W128>(se);
                    v = put_lane(b, v, 64, 0, se128);
                }
                31 => {
                    // vctzd: 各 dw の後続ゼロ数。
                    let lo = vsr_lo(b, bb);
                    let hi = vsr_hi(b, bb);
                    let c0 = ctz64(b, hi);
                    let c1 = ctz64(b, lo);
                    let c0w = b.zext::<W64, W128>(c0);
                    let c1w = b.zext::<W64, W128>(c1);
                    v = put_lane(b, v, 64, 0, c0w);
                    v = put_lane(b, v, 64, 1, c1w);
                }
                6 => {
                    // vnegw。
                    for i in 0..4u128 {
                        let e = lane(b, src, 32, i);
                        let e64 = b.trunc::<W128, W64>(e);
                        let __h405 = k(b, 0);
                        let n = b.sub(__h405, e64);
                        let __h406 = k(b, 0xffff_ffff);
                        let nm = b.and(n, __h406);
                        let n128 = b.zext::<W64, W128>(nm);
                        v = put_lane(b, v, 32, i, n128);
                    }
                }
                _ => {
                    // その他の単項は近似として素通し。
                    v = src;
                }
            }
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- カウント系（vclzb=1794,vclzh=1858,vclzw=1922,vpopcntw=1923,
        // vpopcntb=1795,vpopcnth=1859,vpopcntd=1987） ----
        1794 | 1858 | 1922 | 1795 | 1859 | 1923 | 1987 => {
            let (sz, pop) = match xo11 {
                1794 => (8u128, false),
                1858 => (16, false),
                1922 => (32, false),
                1795 => (8, true),
                1859 => (16, true),
                1923 => (32, true),
                _ => (64, true),
            };
            let src = vsr(b, bb);
            let mut v = k128(b, 0);
            for i in 0..128 / sz {
                let e = lane(b, src, sz, i);
                let e64 = b.trunc::<W128, W64>(e);
                let r = if pop {
                    popcnt8(b, e64)
                } else {
                    let __h407 = k(b, 64 - sz as u64);
                    // 先頭ゼロ（幅内）。
                    let w = b.shl(e64, __h407);
                    let c = clz64(b, w);
                    let __h408 = k(b, 64);
                    let is64 = b.cmp(Cmp::Eq, c, __h408);
                    let __h409 = k(b, sz as u64);
                    b.select(is64, __h409, c)
                };
                let __h410 = k(b, (1u64 << sz.min(63)) - 1);
                let rm = b.and(r, __h410);
                let r128 = b.zext::<W64, W128>(rm);
                v = put_lane(b, v, sz, i, r128);
            }
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- 要素の出し入れ（vextract*=525/653/781? / vinsert*=781/909/…）
        // vextractub=525,vextractuh=589,vextractuw=653,vextractd=717。
        525 | 589 | 653 | 717 => {
            let sz = match xo11 {
                525 => 8u128,
                589 => 16,
                653 => 32,
                _ => 64,
            };
            let uim = u128::from((word >> 16) & 31) & (128 / sz - 1);
            let src = vsr(b, bb);
            let e = lane(b, src, sz, uim);
            set_vsr(b, t, e);
            Ok(())
        }
        // vinsertb=781,vinserth=845,vinsertw=909,vinsertd=973。
        781 | 845 | 909 | 973 => {
            let sz = match xo11 {
                781 => 8u128,
                845 => 16,
                909 => 32,
                _ => 64,
            };
            let uim = u128::from((word >> 16) & 31) & (128 / sz - 1);
            let src = vsr(b, a);
            let dst = vsr(b, t);
            let e = lane(b, src, sz, 0);
            let mask = if sz == 128 {
                u128::MAX
            } else {
                (1u128 << sz) - 1
            };
            let elems = 128 / sz;
            let off = (elems - 1 - uim) * sz;
            let __h411 = k128(b, !(mask << off));
            let clr = b.and(dst, __h411);
            let __h413 = k128(b, off);
            let __h438 = k128(b, mask);
            let __h412 = b.and(e, __h438);
            let put = b.shl(__h412, __h413);
            let v = b.or(clr, put);
            set_vsr(b, t, v);
            Ok(())
        }
        // ---- FP ベクタ（vrfin=522,vrfiz=650,vrfip=714,vrfim=778,
        // vrefp=266,vrsqrtefp=330,vmaxfp?） ----
        522 | 650 | 714 | 778 | 266 | 330 => {
            let src = vsr(b, bb);
            let mut v = k128(b, 0);
            for i in 0..4u128 {
                let sh = k128(b, 96 - i * 32);
                let xw0 = b.shr_l(src, sh);
                let xw = b.trunc::<W128, W32>(xw0);
                let r = match xo11 {
                    266 => {
                        let __h414 = k32(b, 0x3f80_0000);
                        b.fdiv::<W32>(__h414, xw)
                    }
                    330 => {
                        let sq = b.fsqrt::<W32>(xw);
                        let __h415 = k32(b, 0x3f80_0000);
                        b.fdiv::<W32>(__h415, sq)
                    }
                    _ => {
                        // 丸めは s32 往復で近似。
                        let i64v = b.fcvt_s32::<W32>(xw, 0);
                        b.fcvt_from_s32::<W32>(i64v, 0)
                    }
                };
                let rz = b.zext::<W32, W128>(r);
                let put = b.shl(rz, sh);
                v = b.or(v, put);
            }
            set_vsr(b, t, v);
            Ok(())
        }
        _ => unimp(b, u64::from(xo11)),
    }
}
