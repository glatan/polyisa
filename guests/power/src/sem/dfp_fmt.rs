// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Power（ppc64）の十進浮動小数点（DFP64）形式変換・丸め・FPSCR 補助である。

use polyisa_sem::{Backend, Cmp, W64, W128};

use super::state::*;

// ---------------- DFP64（十進浮動小数点、SPEC-POWER-ISA / SPEC-DECIMAL-ARITH）----------------
//
// decimal64：符号 bit63、組合せフィールド bits58-62、指数継続 bits50-57、
// 係数継続（5 デクレット、DPD）bits0-49。係数はデコード後に二進整数
// （10^16 未未満）として扱い、エンコード時に 16 ニブル BCD 経由で DPD に戻す。
// 丸めは FPSCR DRN（bits30-31、LE では 0-1）と命令の RMC フィールドで決める。
//
// FPSCR フラグは IBM 番号（32 ビット）を LE 値に変換したもの：
//   FX=bit0→1<<31, VX=2→1<<29, OX=3→1<<28, UX=4→1<<27, ZX=5→1<<26,
//   XX=6→1<<25, VXSNAN=7→1<<24, VXISI=8→1<<23, VXIDI=9→1<<22,
//   VXZDZ=10→1<<21, VXIMZ=11→1<<20, VXVC=12→1<<19,
//   FR=13→1<<18, FI=14→1<<17, VXCVI=23→1<<8。
// FPCC は FPRF（IBM bits15-19、LE bits12-16）の下位 4 ビット（LE bits12-15）。

pub(super) const FPSCR_FX: u64 = 1 << 31;
pub(super) const FPSCR_VX: u64 = 1 << 29;
pub(super) const FPSCR_OX: u64 = 1 << 28;
pub(super) const FPSCR_UX: u64 = 1 << 27;
pub(super) const FPSCR_ZX: u64 = 1 << 26;
pub(super) const FPSCR_XX: u64 = 1 << 25;
pub(super) const FPSCR_VXSNAN: u64 = 1 << 24;
pub(super) const FPSCR_VXISI: u64 = 1 << 23;
pub(super) const FPSCR_VXIDI: u64 = 1 << 22;
pub(super) const FPSCR_VXZDZ: u64 = 1 << 21;
pub(super) const FPSCR_VXIMZ: u64 = 1 << 20;
pub(super) const FPSCR_VXVC: u64 = 1 << 19;
pub(super) const FPSCR_FI: u64 = 1 << 17;
pub(super) const FPSCR_VXCVI: u64 = 1 << 8;

pub(super) const D64_QNAN: u64 = 0x7c00_0000_0000_0000;
pub(super) const D64_INF: u64 = 0x7800_0000_0000_0000;

/// ビット n を B にする。
pub(super) fn bit_of<B: Backend>(b: &mut B, x: B::V<W64>, n: u32) -> B::B {
    let m = k(b, 1 << n);
    let v = b.and(x, m);
    let z = k(b, 0);
    b.cmp(Cmp::Ne, v, z)
}

pub(super) fn band3<B: Backend>(b: &mut B, x: B::B, y: B::B, z: B::B) -> B::B {
    let yz = band(b, y, z);
    band(b, x, yz)
}

pub(super) fn band4<B: Backend>(b: &mut B, x: B::B, y: B::B, z: B::B, w: B::B) -> B::B {
    let zw = band(b, z, w);
    band3(b, x, y, zw)
}

pub(super) fn band5<B: Backend>(b: &mut B, x: B::B, y: B::B, z: B::B, w: B::B, v: B::B) -> B::B {
    let wv = band(b, w, v);
    band4(b, x, y, z, wv)
}

pub(super) fn bor3<B: Backend>(b: &mut B, x: B::B, y: B::B, z: B::B) -> B::B {
    let yz = bor(b, y, z);
    bor(b, x, yz)
}

/// B のビットを V の bit n に置いて acc に OR する。
pub(super) fn put_bit<B: Backend>(b: &mut B, acc: B::V<W64>, c: B::B, n: u32) -> B::V<W64> {
    let v = bsel64(b, c, 1 << n, 0);
    b.or(acc, v)
}

/// DPD の 10 ビットデクレットを 12 ビット BCD に展開（SPEC-DECIMAL-ARITH）。
pub(super) fn dpd_dec<B: Backend>(b: &mut B, d: B::V<W64>) -> B::V<W64> {
    let p = bit_of(b, d, 9);
    let q = bit_of(b, d, 8);
    let r = bit_of(b, d, 7);
    let s = bit_of(b, d, 6);
    let t = bit_of(b, d, 5);
    let u = bit_of(b, d, 4);
    let v = bit_of(b, d, 3);
    let w = bit_of(b, d, 2);
    let x = bit_of(b, d, 1);
    let y = bit_of(b, d, 0);
    let nv = bnot(b, v);
    let nw = bnot(b, w);
    let nx = bnot(b, x);
    let ns = bnot(b, s);
    let nt = bnot(b, t);
    let m1 = bor3(b, ns, t, nx);
    let a = band3(b, v, w, m1);
    let m2 = band3(b, s, nt, x);
    let m3 = bor3(b, nv, nw, m2);
    let bb = band(b, p, m3);
    let c = band(b, q, m3);
    let e = {
        let t1 = band(b, nw, x);
        let t2 = band(b, nt, x);
        let t3 = band(b, s, x);
        let o = bor3(b, t1, t2, t3);
        band(b, v, o)
    };
    let f = {
        let v0 = bor(b, nv, nx);
        let t1 = band(b, s, v0);
        let t2 = band5(b, p, ns, t, v, w);
        let t2 = band(b, t2, x);
        bor(b, t1, t2)
    };
    let g = {
        let v0 = bor(b, nv, nx);
        let t1 = band(b, t, v0);
        let t2 = band4(b, q, ns, t, w);
        bor(b, t1, t2)
    };
    let i = {
        let t1 = band(b, nw, nx);
        let st = bor(b, s, t);
        let t2 = band3(b, w, x, st);
        let o = bor(b, t1, t2);
        band(b, v, o)
    };
    let j = {
        let t1 = band(b, nv, w);
        let t2 = band4(b, s, v, nw, x);
        let b1 = band(b, ns, nt);
        let inner = bor(b, nx, b1);
        let t3 = band3(b, p, w, inner);
        bor3(b, t1, t2, t3)
    };
    let kk = {
        let t1 = band(b, nv, x);
        let t2 = band3(b, t, nw, x);
        let b1 = band(b, ns, nt);
        let inner = bor(b, nx, b1);
        let t3 = band4(b, q, v, w, inner);
        bor3(b, t1, t2, t3)
    };
    let mut out = k(b, 0);
    out = put_bit(b, out, a, 11);
    out = put_bit(b, out, bb, 10);
    out = put_bit(b, out, c, 9);
    out = put_bit(b, out, r, 8);
    out = put_bit(b, out, e, 7);
    out = put_bit(b, out, f, 6);
    out = put_bit(b, out, g, 5);
    out = put_bit(b, out, u, 4);
    out = put_bit(b, out, i, 3);
    out = put_bit(b, out, j, 2);
    out = put_bit(b, out, kk, 1);
    put_bit(b, out, y, 0)
}

/// 12 ビット BCD を DPD の 10 ビットデクレットに圧縮。
pub(super) fn dpd_enc<B: Backend>(b: &mut B, x: B::V<W64>) -> B::V<W64> {
    let a = bit_of(b, x, 11);
    let bb = bit_of(b, x, 10);
    let c = bit_of(b, x, 9);
    let d = bit_of(b, x, 8);
    let e = bit_of(b, x, 7);
    let f = bit_of(b, x, 6);
    let g = bit_of(b, x, 5);
    let h = bit_of(b, x, 4);
    let i = bit_of(b, x, 3);
    let j = bit_of(b, x, 2);
    let kk = bit_of(b, x, 1);
    let m = bit_of(b, x, 0);
    let na = bnot(b, a);
    let ni = bnot(b, i);
    let ne = bnot(b, e);
    let p = {
        let t1 = band(b, a, j);
        let t2 = band3(b, a, f, i);
        bor3(b, bb, t1, t2)
    };
    let q = {
        let t1 = band(b, a, kk);
        let t2 = band3(b, a, g, i);
        bor3(b, c, t1, t2)
    };
    let s = {
        let v0 = bor(b, na, ni);
        let t1 = band(b, f, v0);
        let t2 = band3(b, na, e, j);
        let t3 = band(b, e, i);
        bor3(b, t1, t2, t3)
    };
    let t = {
        let t1 = band3(b, na, e, kk);
        let t2 = band(b, a, i);
        bor3(b, g, t1, t2)
    };
    let v = bor3(b, a, e, i);
    let w = {
        let t1 = band(b, e, i);
        let t2 = band(b, ne, j);
        bor3(b, a, t1, t2)
    };
    let xx = {
        let t1 = band(b, a, i);
        let t2 = band(b, na, kk);
        bor3(b, e, t1, t2)
    };
    let mut out = k(b, 0);
    out = put_bit(b, out, p, 9);
    out = put_bit(b, out, q, 8);
    out = put_bit(b, out, d, 7);
    out = put_bit(b, out, s, 6);
    out = put_bit(b, out, t, 5);
    out = put_bit(b, out, h, 4);
    out = put_bit(b, out, v, 3);
    out = put_bit(b, out, w, 2);
    out = put_bit(b, out, xx, 1);
    put_bit(b, out, m, 0)
}

/// 16 ニブル BCD の係数から有効桁数（0..16）。全ゼロなら 0。
pub(super) fn d64_ndig<B: Backend>(b: &mut B, co: B::V<W64>) -> B::V<W64> {
    let mut nd = k(b, 0);
    let f = k(b, 0xf);
    let z = k(b, 0);
    for i in 0..16u64 {
        let sh = k(b, i * 4);
        let v = b.shr_l(co, sh);
        let nib = b.and(v, f);
        let nz = b.cmp(Cmp::Ne, nib, z);
        let iv = k(b, i + 1);
        nd = b.select(nz, iv, nd);
    }
    nd
}

/// 16 ニブル BCD（ニブル0 = 最下位桁）→ 二進 u64。
pub(super) fn bcd_to_u64<B: Backend>(b: &mut B, co: B::V<W64>) -> B::V<W64> {
    let mut acc = k(b, 0);
    let f = k(b, 0xf);
    let mut pw = 1u64;
    for i in 0..16u64 {
        let sh = k(b, i * 4);
        let v = b.shr_l(co, sh);
        let nib = b.and(v, f);
        let pv = k(b, pw);
        let p = b.mul(nib, pv);
        acc = b.add(acc, p);
        pw = pw.saturating_mul(10);
    }
    acc
}

/// 二進 u64（10^16 未満）→ 16 ニブル BCD。
pub(super) fn u64_to_bcd<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let mut out = k(b, 0);
    let ten = k(b, 10);
    let mut cur = v;
    for i in 0..16u64 {
        let d = b.urem(cur, ten);
        cur = b.udiv(cur, ten);
        let sh = k(b, i * 4);
        let ds = b.shl(d, sh);
        out = b.or(out, ds);
    }
    out
}

/// デコード済み decimal64。
pub(super) struct D64<B: Backend> {
    pub(super) sgn: B::B,
    /// バイアス付き指数（0..767）。有限値のみ意味を持つ。
    pub(super) be: B::V<W64>,
    /// 係数の二進値（10^16 未満）。
    pub(super) cb: B::V<W64>,
    /// 有効桁数 0..16。
    pub(super) nd: B::V<W64>,
    pub(super) zero: B::B,
    pub(super) inf: B::B,
    pub(super) nan: B::B,
    pub(super) snan: B::B,
}

pub(super) fn d64_dec<B: Backend>(b: &mut B, w: B::V<W64>) -> D64<B> {
    let sgn = bit_of(b, w, 63);
    let g0 = bit_of(b, w, 62);
    let g1 = bit_of(b, w, 61);
    let g2 = bit_of(b, w, 60);
    let g3 = bit_of(b, w, 59);
    let g4 = bit_of(b, w, 58);
    // 11110 → ±Inf、11111 → NaN（bit57 = sNaN）。
    let ng4 = bnot(b, g4);
    let g34 = band(b, g3, ng4);
    let inf = band4(b, g0, g1, g2, g34);
    let nan = band5(b, g0, g1, g2, g3, g4);
    let b57 = bit_of(b, w, 57);
    let snan = band(b, nan, b57);
    let big = band(b, g0, g1);
    let sh58 = k(b, 58);
    let comb_v = b.shr_l(w, sh58);
    let m31 = k(b, 0x1f);
    let comb = b.and(comb_v, m31);
    let m7 = k(b, 7);
    let lead_n = b.and(comb, m7);
    let lead_8 = bsel64(b, g4, 9, 8);
    let lead = b.select(big, lead_8, lead_n);
    let one = k(b, 1);
    let et_sh = b.shr_l(comb, one);
    let m3 = k(b, 3);
    let et_big = b.and(et_sh, m3);
    let sh3 = k(b, 3);
    let et_sh2 = b.shr_l(comb, sh3);
    let et_s = b.and(et_sh2, m3);
    let etop = b.select(big, et_big, et_s);
    let sh50 = k(b, 50);
    let elo_v = b.shr_l(w, sh50);
    let mff = k(b, 0xff);
    let elo = b.and(elo_v, mff);
    let sh8v = k(b, 8);
    let et8 = b.shl(etop, sh8v);
    let be = b.or(et8, elo);
    // 係数：先頭桁 + 5 デクレット。
    let sh60v = k(b, 60);
    let mut co = b.shl(lead, sh60v);
    for i in 0..5u64 {
        let dsh = k(b, 40 - 10 * i);
        let dv = b.shr_l(w, dsh);
        let m3ff = k(b, 0x3ff);
        let dl = b.and(dv, m3ff);
        let bcd = dpd_dec(b, dl);
        let bsh = k(b, 48 - 12 * i);
        let bs = b.shl(bcd, bsh);
        co = b.or(co, bs);
    }
    let nd = d64_ndig(b, co);
    let cb = bcd_to_u64(b, co);
    let z = k(b, 0);
    let zero = b.cmp(Cmp::Eq, cb, z);
    D64 {
        sgn,
        be,
        cb,
        nd,
        zero,
        inf,
        nan,
        snan,
    }
}

/// 有限値をエンコード。`cb` は二進係数（< 10^16）、`be` はバイアス付き指数。
pub(super) fn d64_enc<B: Backend>(b: &mut B, sgn: B::B, be: B::V<W64>, cb: B::V<W64>) -> B::V<W64> {
    let co = u64_to_bcd(b, cb);
    let sh60 = k(b, 60);
    let lv = b.shr_l(co, sh60);
    let mf = k(b, 0xf);
    let lead = b.and(lv, mf);
    let k7 = k(b, 7);
    let big = b.cmp(Cmp::GtU, lead, k7);
    let sh8 = k(b, 8);
    let et_v = b.shr_l(be, sh8);
    let m3 = k(b, 3);
    let etop = b.and(et_v, m3);
    let mff = k(b, 0xff);
    let elo = b.and(be, mff);
    let one = k(b, 1);
    let et1 = b.shl(etop, one);
    let l1 = b.and(lead, one);
    let o1 = b.or(et1, l1);
    let k18 = k(b, 0b11000);
    let comb_big = b.or(o1, k18);
    let k3 = k(b, 3);
    let et3 = b.shl(etop, k3);
    let comb_s = b.or(et3, lead);
    let comb = b.select(big, comb_big, comb_s);
    let k58 = k(b, 58);
    let w0 = b.shl(comb, k58);
    let k50 = k(b, 50);
    let w1 = b.shl(elo, k50);
    let mut w = b.or(w0, w1);
    for i in 0..5u64 {
        let bsh = k(b, 48 - 12 * i);
        let bv = b.shr_l(co, bsh);
        let mfff = k(b, 0xfff);
        let bcd3 = b.and(bv, mfff);
        let dl = dpd_enc(b, bcd3);
        let dsh = k(b, 40 - 10 * i);
        let ds = b.shl(dl, dsh);
        w = b.or(w, ds);
    }
    let sb = bsel64(b, sgn, 1 << 63, 0);
    b.or(w, sb)
}

pub(super) fn d64_qnan<B: Backend>(b: &mut B, sgn: B::B) -> B::V<W64> {
    let base = k(b, D64_QNAN);
    let sb = bsel64(b, sgn, 1 << 63, 0);
    b.or(base, sb)
}

pub(super) fn d64_inf<B: Backend>(b: &mut B, sgn: B::B) -> B::V<W64> {
    let base = k(b, D64_INF);
    let sb = bsel64(b, sgn, 1 << 63, 0);
    b.or(base, sb)
}

/// FPSCR の FPCC（LE bits12-15）に crbf を書く。
pub(super) fn fpscr_set_fpcc<B: Backend>(b: &mut B, crbf: B::V<W64>) {
    let cur = b.get(fpscr_ref());
    let m = k(b, !0xf000u64);
    let keep = b.and(cur, m);
    let sh = k(b, 12);
    let put = b.shl(crbf, sh);
    let mf = k(b, 0xf000);
    let put = b.and(put, mf);
    let v = b.or(keep, put);
    b.set(fpscr_ref(), v);
}

/// FPSCR の FPRF（LE bits12-16、5 ビット）に値を書く。
pub(super) fn fpscr_set_fprf<B: Backend>(b: &mut B, fprf: B::V<W64>) {
    let cur = b.get(fpscr_ref());
    let m = k(b, !0x1f000u64);
    let keep = b.and(cur, m);
    let sh = k(b, 12);
    let put = b.shl(fprf, sh);
    let mf = k(b, 0x1f000);
    let put = b.and(put, mf);
    let v = b.or(keep, put);
    b.set(fpscr_ref(), v);
}

/// 丸めモードの内部表現。
/// 0=最も近い偶数、1=零方向、2=+∞、3=-∞、4=最も近い上、5=最も近い下、6=遠方。
/// FPSCR DRN は 0..3 と同じ意味。
pub(super) fn eff_rm_imm<B: Backend>(b: &mut B, rbit: u32, rmc: u32) -> B::V<W64> {
    // r=0: 0→RNE,1→DOWN,2→HALF_UP,3→FPSCR DRN。
    // r=1: 0→CEIL,1→FLOOR,2→UP,3→HALF_DOWN。
    if rbit == 0 {
        match rmc & 3 {
            0 => k(b, 0),
            1 => k(b, 1),
            2 => k(b, 4),
            _ => {
                let f = b.get(fpscr_ref());
                let m = k(b, 3);
                b.and(f, m)
            }
        }
    } else {
        k(b, [2, 3, 6, 5][(rmc & 3) as usize])
    }
}

/// 丸めの繰り上がり判定。`g` はガード桁、`sticky` はそれより下の非零。
pub(super) fn round_inc<B: Backend>(
    b: &mut B,
    g: B::V<W64>,
    sticky: B::B,
    lsb_odd: B::B,
    sgn: B::B,
    rm: B::V<W64>,
) -> B::B {
    let z = k(b, 0);
    let five = k(b, 5);
    let four = k(b, 4);
    let g5 = b.cmp(Cmp::GtU, g, five);
    let ge5 = b.cmp(Cmp::GtU, g, four);
    let g0 = b.cmp(Cmp::GtU, g, z);
    let any = bor(b, g0, sticky);
    let ge5_or = {
        let so = bor(b, sticky, lsb_odd);
        let ng5 = bnot(b, g5);
        let t1 = band(b, ng5, so);
        let t2 = band(b, ge5, t1);
        bor(b, g5, t2)
    };
    // ge5_or = g>5 || (g==5 && (sticky||lsb))（RNE の繰り上げ条件）
    let rne = ge5_or;
    let hup = ge5; // HALF_UP: g>=5
    let hdn = {
        let geq5 = b.cmp(Cmp::Eq, g, five);
        let t1 = band(b, geq5, sticky);
        bor(b, g5, t1)
    };
    let nsgn = bnot(b, sgn);
    let ceil = band(b, nsgn, any);
    let floor = band(b, sgn, any);
    let mut inc = zero_b(b);
    // rm を順に判定。
    let eq0 = b.cmp(Cmp::Eq, rm, z);
    let sel_inc = |b: &mut B, cond: B::B, v: B::B, acc: B::B| -> B::B {
        let cv = {
            let t = k(b, 1);
            let zz = k(b, 0);
            let s = b.select(cond, t, zz);
            b.cmp(Cmp::Ne, s, zz)
        };
        // acc = cond ? v : acc
        let _ = cv;
        let t1 = band(b, cond, v);
        let nc = bnot(b, cond);
        let t2 = band(b, nc, acc);
        bor(b, t1, t2)
    };
    inc = sel_inc(b, eq0, rne, inc);
    let one = k(b, 1);
    let eq1 = b.cmp(Cmp::Eq, rm, one);
    let zb0 = zero_b(b);
    inc = sel_inc(b, eq1, zb0, inc);
    let two = k(b, 2);
    let eq2 = b.cmp(Cmp::Eq, rm, two);
    inc = sel_inc(b, eq2, ceil, inc);
    let three = k(b, 3);
    let eq3 = b.cmp(Cmp::Eq, rm, three);
    inc = sel_inc(b, eq3, floor, inc);
    let eq4 = b.cmp(Cmp::Eq, rm, four);
    inc = sel_inc(b, eq4, hup, inc);
    let eq5 = b.cmp(Cmp::Eq, rm, five);
    inc = sel_inc(b, eq5, hdn, inc);
    let six = k(b, 6);
    let eq6 = b.cmp(Cmp::Eq, rm, six);
    sel_inc(b, eq6, any, inc)
}

/// u64 の係数（16 ニブル BCD ではなく二進）に丸めを適用。
/// (係数', 桁あふれ) を返す。桁あふれ時は呼び出し側で指数を +1 し
/// 係数を 10^15 にする。
pub(super) fn round_coeff<B: Backend>(
    b: &mut B,
    cb: B::V<W64>,
    g: B::V<W64>,
    sticky: B::B,
    sgn: B::B,
    rm: B::V<W64>,
) -> (B::V<W64>, B::B) {
    let one = k(b, 1);
    let lb = b.and(cb, one);
    let z = k(b, 0);
    let lsb = b.cmp(Cmp::Ne, lb, z);
    let inc = round_inc(b, g, sticky, lsb, sgn, rm);
    let cb1 = b.add(cb, one);
    let out = b.select(inc, cb1, cb);
    let m16 = k(b, 10_000_000_000_000_000);
    let carry = b.cmp(Cmp::Eq, out, m16);
    (out, carry)
}

/// u128 の桁数（1..=38。0 は 0）。
pub(super) fn ndig128<B: Backend>(b: &mut B, x: B::V<W128>) -> B::V<W64> {
    let mut n = 0u64;
    let mut p: u128 = 1;
    let mut out = k(b, 0);
    while p <= u128::MAX / 10 {
        p *= 10;
        n += 1;
        let pv = k128(b, p);
        let ge = b.cmp(Cmp::GeU, x, pv);
        // x >= 10^n → 桁数は n+1 以上。
        let nv = k(b, n + 1);
        out = b.select(ge, nv, out);
        if p > 100_000_000_000_000_000_000_000_000_000_000_000u128 {
            break;
        }
    }
    out
}

/// 10^i（i は 0..=38 の実行時値）を u128 で得る。i>38 でも飽和しないが
/// 呼び出し側が範囲を保証する。
pub(super) fn pow10_128<B: Backend>(b: &mut B, i: B::V<W64>) -> B::V<W128> {
    let mut acc = k128(b, 1);
    let k10 = k(b, 10);
    let ten = b.zext::<W64, W128>(k10);
    for n in 0..38u64 {
        let nn = k(b, n);
        let lt = b.cmp(Cmp::LtU, nn, i);
        let a10 = b.mul(acc, ten);
        acc = b.select::<W128>(lt, a10, acc);
    }
    acc
}

/// 10^i（i は 0..=19）を u64 で。
pub(super) fn pow10_64<B: Backend>(b: &mut B, i: B::V<W64>) -> B::V<W64> {
    let mut acc = k(b, 1);
    let ten = k(b, 10);
    for n in 0..19u64 {
        let nn = k(b, n);
        let lt = b.cmp(Cmp::LtU, nn, i);
        let a10 = b.mul(acc, ten);
        acc = b.select(lt, a10, acc);
    }
    acc
}

/// 二進係数 `cb`（< 10^16）の十進桁数（0..16）。cb=0 → 0。
pub(super) fn ndig64<B: Backend>(b: &mut B, cb: B::V<W64>) -> B::V<W64> {
    // cb != 0 なら最低 1 桁。cb >= 10^i → 桁数は i+1 以上。
    let z = k(b, 0);
    let nz = b.cmp(Cmp::Ne, cb, z);
    let mut nd = {
        let one = k(b, 1);
        b.select(nz, one, z)
    };
    let mut pw = 1u64;
    for i in 1..=16u64 {
        pw = pw.saturating_mul(10);
        let pv = k(b, pw);
        let ge = b.cmp(Cmp::GeU, cb, pv);
        let iv = k(b, i + 1);
        nd = b.select(ge, iv, nd);
    }
    nd
}

/// `cb` の位置 p の十進桁（0..9）。
pub(super) fn digit_at<B: Backend>(b: &mut B, cb: B::V<W64>, p: B::V<W64>) -> B::V<W64> {
    let pw = pow10_64(b, p);
    let q = b.udiv(cb, pw);
    let ten = k(b, 10);
    b.urem(q, ten)
}

/// `cb`（< 10^16）の最下位の非零桁位置。cb=0 では未定義（0 を返す）。
pub(super) fn low_nz_pos<B: Backend>(b: &mut B, cb: B::V<W64>) -> B::V<W64> {
    let z = k(b, 0);
    let mut p = z;
    let mut seen = zero_b(b);
    for i in 0..16u64 {
        let iv = k(b, i);
        let d = digit_at(b, cb, iv);
        let nz = b.cmp(Cmp::Ne, d, z);
        let nseen = bnot(b, seen);
        let is_first = band(b, nz, nseen);
        let iv2 = k(b, i);
        p = b.select(is_first, iv2, p);
        seen = bor(b, seen, nz);
    }
    p
}

/// decimal32 のデコード。d64_dec に準じるが 7 桁・バイアス 101。
/// 戻り値は D64 形式（be は decimal64 のバイアスに換算済み）。
pub(super) fn d32_dec<B: Backend>(b: &mut B, w: B::V<W64>) -> D64<B> {
    let sgn = bit_of(b, w, 31);
    let g0 = bit_of(b, w, 30);
    let g1 = bit_of(b, w, 29);
    let g2 = bit_of(b, w, 28);
    let g3 = bit_of(b, w, 27);
    let g4 = bit_of(b, w, 26);
    let ng4 = bnot(b, g4);
    let g34 = band(b, g3, ng4);
    let inf = band4(b, g0, g1, g2, g34);
    let nan = band5(b, g0, g1, g2, g3, g4);
    let b25 = bit_of(b, w, 25);
    let snan = band(b, nan, b25);
    let big = band(b, g0, g1);
    let sh26 = k(b, 26);
    let comb_v = b.shr_l(w, sh26);
    let m31 = k(b, 0x1f);
    let comb = b.and(comb_v, m31);
    let m7 = k(b, 7);
    let lead_n = b.and(comb, m7);
    let lead_8 = bsel64(b, g4, 9, 8);
    let lead = b.select(big, lead_8, lead_n);
    let one = k(b, 1);
    let et_sh = b.shr_l(comb, one);
    let m3 = k(b, 3);
    let et_big = b.and(et_sh, m3);
    let sh3 = k(b, 3);
    let et_sh2 = b.shr_l(comb, sh3);
    let et_s = b.and(et_sh2, m3);
    let etop = b.select(big, et_big, et_s);
    // decimal32 の指数継続は 6 ビット（bits20-25）。
    let sh20 = k(b, 20);
    let elo_v = b.shr_l(w, sh20);
    let m3f = k(b, 0x3f);
    let elo6 = b.and(elo_v, m3f);
    let sh6 = k(b, 6);
    let et8 = b.shl(etop, sh6);
    let be32 = b.or(et8, elo6);
    // 係数：先頭桁 + 2 デクレット（bits10-19, 0-9）。
    let sh24 = k(b, 24);
    let mut co = b.shl(lead, sh24);
    for i in 0..2u64 {
        let dsh = k(b, 10 - 10 * i);
        let dv = b.shr_l(w, dsh);
        let m3ff = k(b, 0x3ff);
        let dl = b.and(dv, m3ff);
        let bcd = dpd_dec(b, dl);
        let bsh = k(b, 12 - 12 * i);
        let bs = b.shl(bcd, bsh);
        co = b.or(co, bs);
    }
    let nd = d64_ndig(b, co);
    let cb = bcd_to_u64(b, co);
    let z = k(b, 0);
    let zero = b.cmp(Cmp::Eq, cb, z);
    // decimal64 バイアスへの換算（be32 - 101 + 398）。
    let k297 = k(b, 297);
    let be = b.add(be32, k297);
    D64 {
        sgn,
        be,
        cb,
        nd,
        zero,
        inf,
        nan,
        snan,
    }
}

pub(super) fn bxor<B: Backend>(b: &mut B, x: B::B, y: B::B) -> B::B {
    let ny = bnot(b, y);
    let p = band(b, x, ny);
    let nx = bnot(b, x);
    let q = band(b, nx, y);
    bor(b, p, q)
}

/// sNaN を quiet 化したワード（bit57 を落とす）。
pub(super) fn quiet64<B: Backend>(b: &mut B, w: B::V<W64>) -> B::V<W64> {
    let m = k(b, !(1u64 << 57));
    b.and(w, m)
}

/// FPSCR に実行時フラグ V を立てる（FX も）。
pub(super) fn fpscr_raise_v<B: Backend>(b: &mut B, flags: B::V<W64>) {
    let cur = b.get(fpscr_ref());
    let fx = k(b, FPSCR_FX);
    let f = b.or(flags, fx);
    let v = b.or(cur, f);
    b.set(fpscr_ref(), v);
}

/// 結果ワードの FPRF 5 ビット分類。
pub(super) fn d64_fprf<B: Backend>(b: &mut B, w: B::V<W64>) -> B::V<W64> {
    let d = d64_dec(b, w);
    // snan=0x01, qnan=0x11, -inf=0x09, -norm=0x08, -subnorm=0x18,
    // -zero=0x12, +zero=0x02, +subnorm=0x14, +norm=0x04, +inf=0x05。
    let nfin0 = bor(b, d.inf, d.nan);
    let fin = bnot(b, nfin0);
    let sub0 = {
        let t = b.add(d.be, d.nd);
        let k16 = k(b, 16);
        b.cmp(Cmp::LtU, t, k16)
    };
    let nz = bnot(b, d.zero);
    let sub = band3(b, sub0, fin, nz);
    let v_zero = bsel64(b, d.sgn, 0x12, 0x02);
    let v_sub = bsel64(b, d.sgn, 0x18, 0x14);
    let v_norm = bsel64(b, d.sgn, 0x08, 0x04);
    let v_inf = bsel64(b, d.sgn, 0x09, 0x05);
    let v_nan = bsel64(b, d.snan, 0x01, 0x11);
    let v_fin = {
        let s1 = b.select(sub, v_sub, v_norm);
        b.select(d.zero, v_zero, s1)
    };
    let w1 = b.select(d.inf, v_inf, v_fin);
    b.select(d.nan, v_nan, w1)
}
