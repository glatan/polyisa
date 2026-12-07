// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Power（ppc64）の op31（X 形式）固定小数点・シフト・SPR 命令の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64, W128};

use super::branch_imm::trap_if;
use super::load_store::{
    x31_bswap_ls, x31_fls, x31_larx, x31_ldx, x31_stcx, x31_string_ls, x31_stx, x31_velem_ls,
    x31_vsx_ls,
};
use super::state::*;

// ---------------- op31（X 形式） ----------------

/// 加減算（op1 + op2 + cin の形に正規化し、128 ビットで桁上がりを取る）。
fn x31_arith<B: Backend>(
    b: &mut B,
    _word: u32,
    xo: u32,
    t: u8,
    a: u8,
    bb: u8,
    rc_oe: (bool, bool),
) -> Flow<B> {
    let (rc, oe) = rc_oe;
    let x = g(b, a);
    let y = g(b, bb);
    let (op1, op2, cin): (B::V<W64>, B::V<W64>, B::V<W64>) = match xo {
        // subfc/subf: y + ~x + 1。
        8 | 40 => {
            let nx = b.not(x);
            (y, nx, k(b, 1))
        }
        // subfe: ~x + y + CA（RT = RA - RB + CA - 1 …… 実際は x + ~y + CA ではなく
        // rA - rB = rA + ~rB + 1 なので subfe は ~x + y + CA）。
        136 => {
            let nx = b.not(x);
            let c = ca(b);
            (nx, y, c)
        }
        // subfze: ~x + CA。
        200 => {
            let nx = b.not(x);
            let c = ca(b);
            (nx, k(b, 0), c)
        }
        // subfme: ~x + ~0 + CA = ~x - 1 + CA。
        232 => {
            let nx = b.not(x);
            let c = ca(b);
            (nx, k(b, !0u64), c)
        }
        // adde。
        138 => {
            let c = ca(b);
            (x, y, c)
        }
        // addze。
        202 => {
            let c = ca(b);
            (x, k(b, 0), c)
        }
        // addme。
        234 => {
            let c = ca(b);
            (x, k(b, !0u64), c)
        }
        // add/addc。
        266 | 10 => (x, y, k(b, 0)),
        // neg: 0 - x。
        _ => {
            let nx = b.not(x);
            (k(b, 0), nx, k(b, 1))
        }
    };
    let w1 = b.zext::<W64, W128>(op1);
    let w2 = b.zext::<W64, W128>(op2);
    let w3 = b.zext::<W64, W128>(cin);
    let s12 = b.add(w1, w2);
    let wide = b.add(s12, w3);
    let r = b.trunc::<W128, W64>(wide);
    let __h60 = k128(b, 64);
    let cy = b.shr_l(wide, __h60);
    let cy64 = b.trunc::<W128, W64>(cy);
    let __h61 = k(b, 0);
    let carry = b.cmp(Cmp::Ne, cy64, __h61);
    s(b, t, r);
    // CA を更新するのはキャリアウトを定義する形式だけ。
    // subf(40)・add(266) は CA を触らない（subfc/addc/e 系だけが書く）。
    if matches!(xo, 8 | 10 | 136 | 138 | 200 | 202 | 232 | 234) {
        set_ca(b, carry);
    }
    if oe {
        // subf 系は減算のオーバーフロー。
        let ov = if xo == 8 || xo == 40 {
            ov_sub(b, y, x, r)
        } else if matches!(xo, 104 | 200 | 202 | 232 | 234) {
            // 単項＋CA。ov はエッジ値と CA の組み合わせ。
            // neg: x=MIN / subfze: x=MIN&&CA / addze: x=MAX&&CA /
            // subfme: x=MAX&&!CA / addme: x=MIN&&!CA。
            let (v, edge, want_ca) = match xo {
                200 => (x, i64::MIN as u64, true),
                202 => (x, i64::MAX as u64, true),
                232 => (x, i64::MAX as u64, false),
                234 => (x, i64::MIN as u64, false),
                _ => (x, i64::MIN as u64, true),
            };
            let __h62 = k(b, edge);
            let at = b.cmp(Cmp::Eq, v, __h62);
            if xo == 104 {
                at
            } else {
                let __h64 = k(b, 0);
                let __h63 = ca(b);
                let cb = b.cmp(Cmp::Ne, __h63, __h64);
                let cb = if want_ca { cb } else { bnot(b, cb) };
                band(b, at, cb)
            }
        } else {
            // add/addc/adde/subfe: op2+cin を一つの項として近似。
            let c2 = b.add(op2, cin);
            ov_add(b, op1, c2, r)
        };
        set_ov(b, ov);
    }
    if rc {
        record_cr0(b, r);
    }
    Ok(())
}

/// 乗算（mulhw/mulhwu/mulhd/mulhdu/mulld/mullw）。OE は積が幅に
/// 収まらないことで判定する。
fn x31_mul<B: Backend>(b: &mut B, xo: u32, t: u8, a: u8, bb: u8, rc: bool, oe: bool) -> Flow<B> {
    let x = g(b, a);
    let y = g(b, bb);
    let r = match xo {
        75 => {
            // mulhw: 上位 32 ビット（符号付き）。
            let x32 = b.trunc::<W64, W32>(x);
            let y32 = b.trunc::<W64, W32>(y);
            let sx = b.sext::<W32, W64>(x32);
            let sy = b.sext::<W32, W64>(y32);
            let p = b.mul(sx, sy);
            let __h65 = k(b, 32);
            b.shr_a(p, __h65)
        }
        11 => {
            // mulhwu: 上位 32 ビット（符号なし）。
            let x32 = b.trunc::<W64, W32>(x);
            let y32 = b.trunc::<W64, W32>(y);
            let ux = b.zext::<W32, W64>(x32);
            let uy = b.zext::<W32, W64>(y32);
            let p = b.mul(ux, uy);
            let __h66 = k(b, 32);
            b.shr_l(p, __h66)
        }
        73 => b.mulh(x, y),
        9 => b.mulhu(x, y),
        233 => b.mul(x, y),
        _ => {
            // mullw: 下位 32 ビット積の符号拡張。
            let x32 = b.trunc::<W64, W32>(x);
            let y32 = b.trunc::<W64, W32>(y);
            let z = b.mul::<W32>(x32, y32);
            b.sext::<W32, W64>(z)
        }
    };
    s(b, t, r);
    if oe {
        let ov = match xo {
            // mulld: 128 ビット積の上位が下位の符号反復でなければ OV。
            233 => {
                let hi = b.mulh(x, y);
                let lo = b.mul(x, y);
                let __h67 = k(b, 63);
                let se = b.shr_a(lo, __h67);
                b.cmp(Cmp::Ne, hi, se)
            }
            // mullw: 32 ビット積に収まらなければ OV。
            235 => {
                let x32 = b.trunc::<W64, W32>(x);
                let y32 = b.trunc::<W64, W32>(y);
                let sx = b.sext::<W32, W64>(x32);
                let sy = b.sext::<W32, W64>(y32);
                let p = b.mul(sx, sy);
                let p32 = b.trunc::<W64, W32>(p);
                let back = b.sext::<W32, W64>(p32);
                b.cmp(Cmp::Ne, p, back)
            }
            _ => zero_b(b),
        };
        set_ov(b, ov);
    }
    if rc {
        record_cr0(b, r);
    }
    Ok(())
}

/// 除算・剰余（divd/divdu/divde/divdeu/divw/divwu/divwe/divweu/mod*）。
fn x31_div<B: Backend>(b: &mut B, xo: u32, t: u8, a: u8, bb: u8, rc: bool, oe: bool) -> Flow<B> {
    let x = g(b, a);
    let y = g(b, bb);
    let w = matches!(xo, 491 | 459 | 427 | 395 | 267);
    let signed = matches!(xo, 489 | 491 | 425 | 427 | 267);
    let rem = matches!(xo, 265 | 267);
    let (xa, xb) = if w {
        if signed {
            let a32 = b.trunc::<W64, W32>(x);
            let b32 = b.trunc::<W64, W32>(y);
            (b.sext::<W32, W64>(a32), b.sext::<W32, W64>(b32))
        } else {
            let a32 = b.trunc::<W64, W32>(x);
            let b32 = b.trunc::<W64, W32>(y);
            (b.zext::<W32, W64>(a32), b.zext::<W32, W64>(b32))
        }
    } else {
        (x, y)
    };
    let zero = k(b, 0);
    let dz = b.cmp(Cmp::Eq, xb, zero);
    let q = if rem {
        if signed {
            b.srem(xa, xb)
        } else {
            b.urem(xa, xb)
        }
    } else if signed {
        b.sdiv(xa, xb)
    } else {
        b.udiv(xa, xb)
    };
    // 0 除算・INT_MIN/-1 は未定義。0/値に寄せる。
    let q = b.select(dz, zero, q);
    let r = if w {
        let q32 = b.trunc::<W64, W32>(q);
        b.sext::<W32, W64>(q32)
    } else {
        q
    };
    s(b, t, r);
    if oe {
        // OE 形式は 0 除算と INT_MIN/-1 で OV を立てる。
        let dzv = bsel64(b, dz, 1, 0);
        let ov_v = if signed {
            let min = if w {
                k(b, u64::MAX << 31)
            } else {
                k(b, 1u64 << 63)
            };
            let m1 = k(b, u64::MAX);
            let is_min = b.cmp(Cmp::Eq, xa, min);
            let is_m1 = b.cmp(Cmp::Eq, xb, m1);
            let mn = bsel64(b, is_min, 1, 0);
            let mo = bsel64(b, is_m1, 1, 0);
            let both = b.and(mn, mo);
            b.or(dzv, both)
        } else {
            dzv
        };
        let zero = k(b, 0);
        let ovfl = b.cmp(Cmp::Ne, ov_v, zero);
        set_ov(b, ovfl);
    }
    if rc {
        record_cr0(b, r);
    }
    Ok(())
}

/// シフト・拡張・数え上げ系（XO の中の一群）。
#[allow(clippy::too_many_lines)]
fn x31_shift<B: Backend>(b: &mut B, word: u32, xo: u32, t: u8, a: u8, bb: u8, rc: bool) -> Flow<B> {
    let x = g(b, t);
    let y = g(b, bb);
    let __h68 = k(b, 63);
    let n6 = b.and(y, __h68);
    let r = match xo {
        24 => {
            let __h69 = k(b, 31);
            // slw: n>=32 は 0。32 ビット結果はゼロ拡張で置く。
            let n = b.and(y, __h69);
            let __h70 = k(b, 31);
            let big = b.cmp(Cmp::GtU, n6, __h70);
            let x32 = b.trunc::<W64, W32>(x);
            let __h71 = b.trunc::<W64, W32>(n);
            let z = b.shl::<W32>(x32, __h71);
            let res = b.zext::<W32, W64>(z);
            let __h72 = k(b, 0);
            b.select(big, __h72, res)
        }
        27 => {
            let big = {
                let __h73 = k(b, 64);
                let h = b.and(y, __h73);
                let __h74 = k(b, 0);
                b.cmp(Cmp::Ne, h, __h74)
            };
            let z = b.shl(x, n6);
            let __h75 = k(b, 0);
            b.select(big, __h75, z)
        }
        536 => {
            let __h76 = k(b, 31);
            // srw。
            let n = b.and(y, __h76);
            let __h77 = k(b, 31);
            let big = b.cmp(Cmp::GtU, n6, __h77);
            let x32 = b.trunc::<W64, W32>(x);
            let __h78 = b.trunc::<W64, W32>(n);
            let z = b.shr_l::<W32>(x32, __h78);
            let res = b.zext::<W32, W64>(z);
            let __h79 = k(b, 0);
            b.select(big, __h79, res)
        }
        539 => {
            // srd。
            let big = {
                let __h80 = k(b, 64);
                let h = b.and(y, __h80);
                let __h81 = k(b, 0);
                b.cmp(Cmp::Ne, h, __h81)
            };
            let z = b.shr_l(x, n6);
            let __h82 = k(b, 0);
            b.select(big, __h82, z)
        }
        792 => {
            let __h83 = k(b, 31);
            // sraw: 算術右シフト＋CA（負数で 1 が出たか）。
            let n = b.and(y, __h83);
            let __h84 = k(b, 31);
            let big = b.cmp(Cmp::GtU, n6, __h84);
            let x32 = b.trunc::<W64, W32>(x);
            let sa = b.sext::<W32, W64>(x32);
            let n32 = b.trunc::<W64, W32>(n);
            let sh = b.shr_a::<W32>(x32, n32);
            let one = k(b, 1);
            let shifted_one = b.shl(one, n6);
            let lost_mask = b.sub(shifted_one, one);
            let lost_bits = b.and(x, lost_mask);
            let __h85 = k(b, 0xffff_ffff);
            let lost_low = b.and(lost_bits, __h85);
            let __h86 = k(b, 0);
            let lost = b.cmp(Cmp::Ne, lost_low, __h86);
            let __h87 = k(b, 0);
            let neg = b.cmp(Cmp::LtS, sa, __h87);
            let lo = bor(b, lost, big);
            let c = band(b, neg, lo);
            set_ca(b, c);
            let __h88 = k(b, 31);
            let sat = b.shr_a(sa, __h88);
            let res = b.sext::<W32, W64>(sh);
            b.select(big, sat, res)
        }
        794 => {
            // srad。
            let big = {
                let __h89 = k(b, 64);
                let h = b.and(y, __h89);
                let __h90 = k(b, 0);
                b.cmp(Cmp::Ne, h, __h90)
            };
            let __h91 = k(b, 63);
            let sh = b.select(big, __h91, n6);
            let __h92 = k(b, 0);
            let neg = b.cmp(Cmp::LtS, x, __h92);
            let one = k(b, 1);
            let shifted_one = b.shl(one, n6);
            let lost_mask = b.sub(shifted_one, one);
            let lost_bits = b.and(x, lost_mask);
            let __h93 = k(b, 0);
            let lost = b.cmp(Cmp::Ne, lost_bits, __h93);
            let lo = bor(b, lost, big);
            let c = band(b, neg, lo);
            set_ca(b, c);
            b.shr_a(x, sh)
        }
        824 => {
            // srawi: 即値シフト（sh は bits11-15）。
            let n = u64::from((word >> 11) & 31);
            let x32 = b.trunc::<W64, W32>(x);
            let sa = b.sext::<W32, W64>(x32);
            let __h94 = k32(b, n as u32);
            let sh = b.shr_a::<W32>(x32, __h94);
            let lost_mask = (1u64 << n) - 1;
            let __h95 = k(b, lost_mask);
            let lost_bits = b.and(x, __h95);
            let __h96 = k(b, 0);
            let lost = b.cmp(Cmp::Ne, lost_bits, __h96);
            let __h97 = k(b, 0);
            let neg = b.cmp(Cmp::LtS, sa, __h97);
            let c = band(b, neg, lost);
            set_ca(b, c);
            b.sext::<W32, W64>(sh)
        }
        826 | 827 => {
            // sradi: sh = SH | (bit1 << 5)。bit1 が立つと XO10 は 827。
            let n = u64::from(((word >> 11) & 31) | (((word >> 1) & 1) << 5));
            let lost_mask = if n == 0 { 0 } else { (1u64 << n) - 1 };
            let __h98 = k(b, lost_mask);
            let lost_bits = b.and(x, __h98);
            let __h99 = k(b, 0);
            let lost = b.cmp(Cmp::Ne, lost_bits, __h99);
            let __h100 = k(b, 0);
            let neg = b.cmp(Cmp::LtS, x, __h100);
            let c = band(b, neg, lost);
            set_ca(b, c);
            let __h101 = k(b, n);
            b.shr_a(x, __h101)
        }
        26 => {
            let __h102 = k(b, 0xffff_ffff);
            // cntlzw: 32 ビット値の先頭ゼロ。
            let w = b.and(x, __h102);
            let __h103 = k(b, 32);
            let w2 = b.shl(w, __h103);
            let c = clz64(b, w2);
            let __h104 = k(b, 64);
            let is64 = b.cmp(Cmp::Eq, c, __h104);
            let __h105 = k(b, 32);
            b.select(is64, __h105, c)
        }
        58 => clz64(b, x),
        922 => {
            let w = b.trunc::<W64, W16>(x);
            b.sext::<W16, W64>(w)
        }
        954 => {
            let w = b.trunc::<W64, W8>(x);
            b.sext::<W8, W64>(w)
        }
        986 => {
            let w = b.trunc::<W64, W32>(x);
            b.sext::<W32, W64>(w)
        }
        122 => {
            // popcntb: 各バイトのポップカウント。
            let mut v = k(b, 0);
            for i in 0..8u64 {
                let __h106 = k(b, i * 8);
                let byte0 = b.shr_l(x, __h106);
                let __h107 = k(b, 0xff);
                let byte = b.and(byte0, __h107);
                let c = popcnt8(b, byte);
                let __h108 = k(b, i * 8);
                let put = b.shl(c, __h108);
                v = b.or(v, put);
            }
            v
        }
        378 => {
            let __h109 = k(b, 0xffff_ffff);
            // popcntw: 各ワードのポップカウント。
            let lo = b.and(x, __h109);
            let w0 = popcnt8x4(b, lo);
            let __h110 = k(b, 32);
            let hi0 = b.shr_l(x, __h110);
            let w1 = popcnt8x4(b, hi0);
            let __h111 = k(b, 32);
            let hi = b.shl(w1, __h111);
            b.or(w0, hi)
        }
        506 => popcnt8x8(b, x),
        508 => {
            // cmpb: バイトごとの等価比較。
            let mut v = k(b, 0);
            for i in 0..8u64 {
                let __h112 = k(b, i * 8);
                let bx0 = b.shr_l(x, __h112);
                let __h113 = k(b, 0xff);
                let bx = b.and(bx0, __h113);
                let __h114 = k(b, i * 8);
                let by0 = b.shr_l(y, __h114);
                let __h115 = k(b, 0xff);
                let by = b.and(by0, __h115);
                let eq = b.cmp(Cmp::Eq, bx, by);
                let ff = bsel64(b, eq, 0xff, 0);
                let __h116 = k(b, i * 8);
                let put = b.shl(ff, __h116);
                v = b.or(v, put);
            }
            v
        }
        224 => {
            // cmpeqb: RA の最下位バイトが RB のいずれかのバイトに一致すれば
            // CR[bf] の GT ビットを立てる。SO は XER.SO から。
            let ra_v = g(b, a);
            let rb_v = g(b, bb);
            let __h117 = k(b, 0xff);
            let bx = b.and(ra_v, __h117);
            let mut any = k(b, 0u64);
            let __h120 = k(b, 0);
            for i in 0..8u64 {
                let __h118 = k(b, i * 8);
                let by0 = b.shr_l(rb_v, __h118);
                let __h119 = k(b, 0xff);
                let by = b.and(by0, __h119);
                let hit = b.cmp(Cmp::Eq, bx, by);
                let hv = bsel64(b, hit, 1, 0);
                any = b.or(any, hv);
            }
            let found = b.cmp(Cmp::Ne, any, __h120);
            let f1 = bsel64(b, found, CR_GT, 0);
            let __h121 = xer_so(b);
            let f = b.or(f1, __h121);
            set_crf(b, ((word >> 23) & 7) as u8, f);
            return Ok(());
        }
        128 => {
            // setb: LT→-1、GT→1、他→0。
            let f = crf(b, ((word >> 23) & 7) as u8);
            let lt = {
                let __h122 = k(b, CR_LT);
                let m = b.and(f, __h122);
                let __h123 = k(b, 0);
                b.cmp(Cmp::Ne, m, __h123)
            };
            let gt = {
                let __h124 = k(b, CR_GT);
                let m = b.and(f, __h124);
                let __h125 = k(b, 0);
                b.cmp(Cmp::Ne, m, __h125)
            };
            let __h127 = bsel64(b, gt, 1, 0);
            let __h126 = k(b, !0u64);
            let v = b.select(lt, __h126, __h127);
            s(b, t, v);
            return Ok(());
        }
        156 | 188 => {
            // pdepd: RS の下位ビットを RB マスクの立った位置へ展開。
            // pextd: RB マスク位置のビットを下位へ集める。
            // 64 回の逐語展開で書く。
            let mut v = k(b, 0);
            let mut pos = k(b, 0);
            for i in 0..64u64 {
                let __h128 = k(b, i);
                let m0 = b.shr_l(y, __h128);
                let __h129 = k(b, 1);
                let sel = b.and(m0, __h129);
                let __h130 = k(b, 63);
                let bit = if xo == 156 {
                    // pdep: 次の入力ビットを mask 位置 i へ。
                    let safe = b.and(pos, __h130);
                    let s0 = b.shr_l(x, safe);
                    let __h131 = k(b, 1);
                    let sb = b.and(s0, __h131);
                    b.and(sb, sel)
                } else {
                    let __h132 = k(b, i);
                    // pext: mask 位置 i のビットを次の出力位置へ。
                    let s0 = b.shr_l(x, __h132);
                    let __h133 = k(b, 1);
                    let sb = b.and(s0, __h133);
                    b.and(sb, sel)
                };
                let sh = if xo == 156 {
                    k(b, i)
                } else {
                    let __h134 = k(b, 63);
                    b.and(pos, __h134)
                };
                let put = b.shl(bit, sh);
                v = b.or(v, put);
                pos = b.add(pos, sel);
            }
            v
        }
        252 => {
            // bpermd: RS の各バイトを添字として RB のビットを拾う。
            // byte[i] が 0–63 なら RB の当該ビット、64–127 なら 0。
            let mut v = k(b, 0);
            for i in 0..8u64 {
                let __h135 = k(b, i * 8);
                let idx0 = b.shr_l(x, __h135);
                let __h136 = k(b, 0x7f);
                let idx = b.and(idx0, __h136);
                let __h137 = k(b, 64);
                let inr = b.cmp(Cmp::LtU, idx, __h137);
                let __h138 = k(b, 63);
                let inv = b.sub(__h138, idx);
                let __h139 = k(b, 63);
                // inv は負の場合がある（idx>63）が inr で後から捨てる。
                let safe = b.and(inv, __h139);
                let bit0 = b.shr_l(y, safe);
                let __h140 = k(b, 1);
                let bit = b.and(bit0, __h140);
                let __h141 = k(b, 0);
                let got = b.select(inr, bit, __h141);
                let __h142 = k(b, i * 8);
                let put = b.shl(got, __h142);
                v = b.or(v, put);
            }
            v
        }
        538 => {
            let __h143 = k(b, 0xffff_ffff);
            // cnttzw: 32 ビット値の後続ゼロ。
            let w = b.and(x, __h143);
            let c = ctz64(b, w);
            let __h144 = k(b, 64);
            let is64 = b.cmp(Cmp::Eq, c, __h144);
            let __h145 = k(b, 32);
            b.select(is64, __h145, c)
        }
        570 => ctz64(b, x),
        _ => return unimp(b, u64::from(xo)),
    };
    s(b, a, r);
    if rc {
        record_cr0(b, r);
    }
    Ok(())
}

/// VSR ↔ GPR（VX 形式。mtvsrd/mfvsrd/mtvsrwa/mfvsrwz/mtvsrwz/mtvsrdd/mfvsrld）。
/// mt/mf 系の拡張ビットはともに命令の最下位ビット（IBM bit31。TX/SX）。
/// GPR 側は常に RA 欄。
fn x31_vsr_gpr<B: Backend>(b: &mut B, word: u32, xo: u32, t: u8, a: u8) -> Flow<B> {
    let xt = (u64::from(t) | (u64::from(word & 1) << 5)) as u8;
    // mf 系の拡張ビット SX も TX と同じく命令の最下位ビット（IBM bit31）。
    let xs = (u64::from(t) | (u64::from(word & 1) << 5)) as u8;
    match xo {
        179 => {
            // mtvsrd: GPR[ra] → VSR[xt].dw0。
            let v = g(b, a);
            let w = put_dw0(b, v);
            set_vsr(b, xt, w);
        }
        51 => {
            // mfvsrd: VSR[xs].dw0 → GPR[ra]。
            let hi = vsr_hi(b, xs);
            s(b, a, hi);
        }
        211 => {
            // mtvsrwa: GPR[ra].w0 を符号拡張で VSR[xt].dw0 へ。
            let v = g(b, a);
            let w32 = b.trunc::<W64, W32>(v);
            let s = b.sext::<W32, W64>(w32);
            let w = put_dw0(b, s);
            set_vsr(b, xt, w);
        }
        115 => {
            // mfvsrwz: VSR[xs].w1（dw0 下位ワード）をゼロ拡張で GPR[ra] へ。
            let hi = vsr_hi(b, xs);
            let __h164 = k(b, 0xffff_ffff);
            let v = b.and(hi, __h164);
            s(b, a, v);
        }
        243 => {
            // mtvsrwz: GPR[ra].w0 をゼロ拡張で VSR[xt].dw0 へ。
            let v = g(b, a);
            let __h165 = k(b, 0xffff_ffff);
            let w = b.and(v, __h165);
            let w2 = put_dw0(b, w);
            set_vsr(b, xt, w2);
        }
        435 => {
            // mtvsrdd: GPR[ra]+GPR[rb] → 両 dw。
            let hi = g(b, a);
            let lo = g(b, ((word >> 11) & 31) as u8);
            let v = vsr_pack(b, hi, lo);
            set_vsr(b, xt, v);
        }
        307 => {
            // mfvsrld: VSR[xs].dw1 → GPR[ra]。
            let lo = vsr_lo(b, xs);
            s(b, a, lo);
        }
        _ => return unimp(b, u64::from(xo)),
    }
    Ok(())
}

/// SPR・CR の移動（mfspr/mtspr/mfcr/mtcrf/mcrxr/mcrxrx）。
fn x31_spr<B: Backend>(b: &mut B, word: u32, xo: u32, t: u8) -> Flow<B> {
    match xo {
        339 => {
            // mfspr。sprn は bits15-11 が上位 5、bits20-16 が下位 5。
            let sprn = ((word >> 11) & 0x1f) << 5 | ((word >> 16) & 0x1f);
            let v = match sprn {
                8 => b.get(lr_ref()),
                9 => b.get(ctr_ref()),
                1 => b.get(xer_ref()),
                287 => b.get(pvr_ref()),
                268 | 269 => {
                    // TB/TBU。実行ごとに増える単調値を返す。
                    let tb0 = b.get(tb_ref());
                    let __h166 = k(b, 16);
                    let tb = b.add(tb0, __h166);
                    b.set(tb_ref(), tb);
                    if sprn == 269 {
                        let __h167 = k(b, 32);
                        b.shr_l(tb, __h167)
                    } else {
                        tb
                    }
                }
                _ => k(b, 0),
            };
            s(b, t, v);
            Ok(())
        }
        467 => {
            // mtspr（sprn の並びは mfspr と同じ）。
            let sprn = ((word >> 11) & 0x1f) << 5 | ((word >> 16) & 0x1f);
            let v = g(b, t);
            match sprn {
                8 => b.set(lr_ref(), v),
                9 => b.set(ctr_ref(), v),
                1 => b.set(xer_ref(), v),
                _ => {}
            }
            Ok(())
        }
        19 => {
            // mfcr / mfocrf（bit20=1 で単一フィールド）。
            // mfocrf は FXM(bits12-19) の単一セットビットが選択する
            // CR フィールド i を Rt の同じフィールド位置にコピーする
            // （残りビットは 0）。FXM の bit(0x80>>i) がフィールド i。
            let cr = b.get(cr_ref());
            let v = if word & 0x10_0000 != 0 {
                let fxm = (word >> 12) & 0xff;
                let bf = if fxm == 0 {
                    0
                } else {
                    7 - fxm.trailing_zeros()
                };
                let sh = 28 - 4 * u64::from(bf);
                let __h168 = k(b, sh);
                let f = b.shr_l(cr, __h168);
                let __h169 = k(b, 0xf);
                let f4 = b.and(f, __h169);
                let __h170 = k(b, sh);
                b.shl(f4, __h170)
            } else {
                cr
            };
            s(b, t, v);
            Ok(())
        }
        144 => {
            // mtcrf/mtocrf: FXM(8bit) で指定したフィールドを rs で上書き。
            let fxm = ((word >> 12) & 0xff) as u64;
            let mut mask = 0u64;
            for i in 0..8u64 {
                if fxm & (0x80 >> i) != 0 {
                    mask |= 0xf << (28 - 4 * i);
                }
            }
            let rv = g(b, t);
            let __h171 = k(b, mask);
            let ins = b.and(rv, __h171);
            let cr = b.get(cr_ref());
            let __h172 = k(b, !mask);
            let keep = b.and(cr, __h172);
            let v = b.or(ins, keep);
            b.set(cr_ref(), v);
            Ok(())
        }
        512 => {
            // mcrxr: CR[bf] = XER[31:28]、XER[31:28] = 0。
            let x = b.get(xer_ref());
            let __h173 = k(b, 28);
            let f = b.shr_l(x, __h173);
            set_crf(b, ((word >> 23) & 7) as u8, f);
            let __h174 = k(b, 0x0fff_ffff);
            let nx = b.and(x, __h174);
            b.set(xer_ref(), nx);
            Ok(())
        }
        576 => Ok(()), // mcrxrx: 近似 NOP。
        _ => unimp(b, u64::from(xo)),
    }
}

/// isel（XO = 15 + 32*BC）。
fn x31_isel<B: Backend>(b: &mut B, word: u32, t: u8, a: u8, bb: u8) -> Flow<B> {
    let bc = (((word >> 1) & 0x3ff) >> 5) as u8;
    let c = cr_bit(b, bc);
    let x = ra(b, a);
    let y = g(b, bb);
    let v = b.select(c, x, y);
    s(b, t, v);
    Ok(())
}

/// op31（X 形式）の振り分け。`le` はデータアクセスのエンディアン。
#[allow(clippy::too_many_lines)]
pub fn x31<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let xo = (word >> 1) & 0x3ff;
    let t = ((word >> 21) & 31) as u8;
    let a = ((word >> 16) & 31) as u8;
    let bb = ((word >> 11) & 31) as u8;
    let rc = word & 1 != 0;
    let oe = word & 0x400 != 0;
    match xo {
        // ---- 比較 ----
        0 => {
            let bf = ((word >> 23) & 7) as u8;
            let l = word & 0x20_0000 != 0;
            let x = g(b, a);
            let y = g(b, bb);
            do_cmp(b, bf, l, false, x, y);
            return Ok(());
        }
        32 => {
            let bf = ((word >> 23) & 7) as u8;
            let l = word & 0x20_0000 != 0;
            let x = g(b, a);
            let y = g(b, bb);
            do_cmp(b, bf, l, true, x, y);
            return Ok(());
        }
        // ---- 論理（RS→RA）----
        28 | 60 | 316 | 284 | 476 | 124 | 444 | 412 => {
            let x = g(b, t);
            let y = g(b, bb);
            let v = match xo {
                28 => b.and(x, y),
                60 => {
                    let ny = b.not(y);
                    b.and(x, ny)
                }
                316 => b.xor(x, y),
                284 => {
                    let z = b.xor(x, y);
                    b.not(z)
                }
                476 => {
                    let z = b.and(x, y);
                    b.not(z)
                }
                124 => {
                    let z = b.or(x, y);
                    b.not(z)
                }
                444 => b.or(x, y),
                _ => {
                    let ny = b.not(y);
                    b.or(x, ny)
                }
            };
            s(b, a, v);
            if rc {
                record_cr0(b, v);
            }
            return Ok(());
        }
        // ---- 加減算 ----
        // OE 付き形式は XO[9]（語ビット 10）を立てる。基底 XO で照合する。
        x if matches!(
            x & 0x1ff,
            8 | 10 | 40 | 136 | 138 | 200 | 202 | 232 | 234 | 266 | 104
        ) =>
        {
            return x31_arith(b, word, x & 0x1ff, t, a, bb, (rc, oe));
        }
        // ---- 乗算 ----
        x if matches!(x & 0x1ff, 11 | 75 | 9 | 73 | 233 | 235) => {
            return x31_mul(b, x & 0x1ff, t, a, bb, rc, oe);
        }
        // ---- 除算・剰余 ----
        x if matches!(
            x & 0x1ff,
            393 | 395 | 425 | 427 | 457 | 459 | 489 | 491 | 265 | 267
        ) =>
        {
            return x31_div(b, x & 0x1ff, t, a, bb, rc, oe);
        }
        // ---- シフト・拡張・数え上げ ----
        24 | 27 | 536 | 539 | 792 | 824 | 826 | 827 | 26 | 58 | 922 | 954 | 986 | 122 | 378
        | 506 | 508 | 224 | 128 | 252 | 538 | 570 | 156 | 188 => {
            return x31_shift(b, word, xo, t, a, bb, rc);
        }
        // ---- isel ----
        15 | 47 | 79 | 111 | 143 | 175 | 207 | 239 | 271 | 303 | 335 | 367 | 399 | 431 | 463
        | 495 | 527 | 559 | 591 | 623 | 655 | 687 | 719 | 751 | 783 | 815 | 847 | 879 | 911
        | 943 | 975 | 1007 => return x31_isel(b, word, t, a, bb),
        // ---- トラップ ----
        4 | 68 => {
            // tw/td。TO は bits25-21。
            let to = t;
            let x = g(b, a);
            let y = g(b, bb);
            return trap_if(b, to, xo == 68, x, y);
        }
        _ => {}
    }

    match xo {
        // ---- 整数 X-indexed ロード ----
        87 | 119 | 279 | 311 | 343 | 375 | 23 | 55 | 341 | 373 | 21 | 53 => {
            x31_ldx(b, xo, t, a, bb, le)
        }
        // ---- 整数 X-indexed ストア ----
        215 | 247 | 407 | 439 | 151 | 183 | 149 | 181 => x31_stx(b, xo, t, a, bb, le),
        // ---- バイト反転 ----
        534 | 790 | 662 | 918 | 532 | 660 => x31_bswap_ls(b, xo, t, a, bb, le),
        // ---- 予約 ----
        20 | 84 | 52 | 116 => x31_larx(b, xo, t, a, bb, le),
        150 | 214 | 694 | 726 => x31_stcx(b, xo, t, a, bb, le),
        // ---- SPR/CR ----
        339 | 467 | 19 | 144 | 512 | 576 => x31_spr(b, word, xo, t),
        // ---- FP ロード・ストア ----
        535 | 567 | 599 | 631 | 663 | 695 | 727 | 759 | 855 | 887 | 983 => {
            x31_fls(b, xo, t, a, bb, le)
        }
        // ---- VSX/AltiVec ロード・ストア ----
        588 | 716 | 844 | 972 | 332 | 103 | 231 | 268 | 396 | 780 | 908 | 812 | 876 | 524 | 652
        | 140 | 76 | 12 | 269 | 301 | 397 | 429 | 940 | 1004 | 13 | 45 | 77 | 109 | 141 | 173
        | 205 | 237 | 364 => x31_vsx_ls(b, word, xo, t, a, bb, le),
        // ---- VSR ↔ GPR ----
        179 | 51 | 211 | 115 | 243 | 435 | 307 => x31_vsr_gpr(b, word, xo, t, a),
        // ---- ベクタ要素ロード・ストア（lvebx/lvehx/lvewx/stvebx/…） ----
        7 | 39 | 71 | 135 | 167 | 199 | 6 | 38 => x31_velem_ls(b, xo, t, a, bb, le),
        // ---- 文字列転送（lswi/stswi/lswx/stswx） ----
        597 | 725 | 533 | 661 => x31_string_ls(b, word, xo, t, a, bb, le),
        // ---- システム ----
        598 => Ok(()), // sync/lwsync/ptesync。
        854 => Ok(()), // eieio。
        982 => Ok(()), // icbi。
        86 => Ok(()),  // dcbf。
        54 => Ok(()),  // dcbst。
        1014 => {
            // dcbz/dcbzl: キャッシュライン 128 バイトをゼロクリア。
            let accw = data_acc(le, false);
            let base = ra(b, a);
            let __h175 = g(b, bb);
            let ea = b.add(base, __h175);
            let __h176 = k(b, !127u64);
            let ea0 = b.and(ea, __h176);
            let z = k(b, 0);
            for i in 0..16u64 {
                let __h177 = k(b, i * 8);
                let a2 = b.add(ea0, __h177);
                b.store::<W64>(a2, z, accw)?;
            }
            Ok(())
        }
        278 => Ok(()), // dcbt。
        246 => Ok(()), // dcbtst。
        30 => Ok(()),  // wait（共有終了待ち。単実行なので素通し）。
        338 => Ok(()), // slbsync。
        230 => Ok(()), // icblc。
        302 => {
            let __h178 = k(b, 0);
            // mfbhrbe: 分岐履歴は持たないので 0 を返す。
            s(b, t, __h178);
            Ok(())
        }
        430 => Ok(()), // clrbhrb。
        755 => {
            // darn: 擬似乱数。l=bits20:16 の 0/1/2 で 32/16/8 ビット。
            // TB とアドレスを混ぜた決定的な値で返す。
            let l = (word >> 16) & 3;
            let tb0 = b.get(tb_ref());
            let __h179 = g(b, t);
            let x0 = b.xor(tb0, __h179);
            let __h180 = k(b, 0x9e37_79b9_7f4a_7c15);
            let x1 = b.xor(x0, __h180);
            let __h181 = k(b, 0x2545_f491_4f6c_dd1d);
            let x2 = b.mul(x1, __h181);
            let v = match l {
                0 => {
                    let __h182 = k(b, 0xffff_ffff);
                    b.and(x2, __h182)
                }
                1 => {
                    let __h183 = k(b, 0xffff);
                    b.and(x2, __h183)
                }
                _ => {
                    let __h184 = k(b, 0xff);
                    b.and(x2, __h184)
                }
            };
            s(b, t, v);
            Ok(())
        }
        _ => unimp(b, u64::from(xo)),
    }
}
