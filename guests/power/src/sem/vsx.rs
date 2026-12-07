// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Power（ppc64）の VSX（op60 XX 形式）ベクタ・スカラー演算の意味論である。

use polyisa_sem::{Backend, Flow, W16, W32, W64, W128};

use super::fp::do_fcmp;
use super::state::*;
use super::vmx::{lane, put_lane};

// ---------------- op60（XX 形式） ----------------

/// XX 形式の VSR 番号の拡張ビットを畳む。
/// T(25:21)+TX(bit0), A(20:16)+AX(bit2), B(15:11)+BX(bit1)。
fn xx_regs(word: u32) -> (u8, u8, u8) {
    let t = (((word >> 21) & 31) | ((word & 1) << 5)) as u8;
    let a = (((word >> 16) & 31) | (((word >> 2) & 1) << 5)) as u8;
    let bb = (((word >> 11) & 31) | (((word >> 1) & 1) << 5)) as u8;
    (t, a, bb)
}

/// FMA の (m0, m1, ad, mode) 選択の戻り。
type FmaSel<V> = (V, V, V, u8);

/// XX3 の madd 系。variant: 0=madd-ad,1=madd-md,2=msub-ad,3=msub-md,
/// 4=nmadd-ad,5=nmadd-md,6=nmsub-ad,7=nmsub-md。
/// ad 形は a*b+t、md 形は t*a+b、sub は加数を引く、n は結果を反転。
#[allow(clippy::too_many_arguments)]
fn xvmadd<B: Backend>(
    b: &mut B,
    t: u8,
    a: u8,
    bb: u8,
    variant: u8,
    mode_sel: u8, // 0=dp ベクタ、1=sp スカラー、2=sp ベクタ、3=dp スカラー
) -> B::V<W128> {
    // (m0, m1, ad, mode) mode: 0=+、1=sub、2=neg-add、3=neg-sub。
    let pick = |x: B::V<W64>, y: B::V<W64>, z: B::V<W64>| -> FmaSel<B::V<W64>> {
        match variant {
            0 => (x, y, z, 0),
            1 => (z, x, y, 0),
            2 => (x, y, z, 1),
            3 => (z, x, y, 1),
            4 => (x, y, z, 2),
            5 => (z, x, y, 2),
            6 => (x, y, z, 3),
            _ => (z, x, y, 3),
        }
    };
    let one = |b: &mut B, m0: B::V<W64>, m1: B::V<W64>, ad: B::V<W64>, mode: u8| -> B::V<W64> {
        let z0 = k(b, 0);
        let p = b.fmadd::<W64>(m0, m1, z0);
        match mode {
            0 => b.fadd::<W64>(p, ad),
            1 => b.fsub::<W64>(p, ad),
            2 => {
                let s = b.fadd::<W64>(p, ad);
                b.fsub::<W64>(z0, s)
            }
            _ => b.fsub::<W64>(ad, p),
        }
    };
    if mode_sel == 1 {
        // f32 先頭ワードのスカラー演算。結果は dw0 の両ワードに複製。
        let f = |b: &mut B, i: u8| -> B::V<W64> {
            let v = vsr(b, i);
            let __h273 = k128(b, 96);
            let hi = b.shr_l(v, __h273);
            let w = b.trunc::<W128, W32>(hi);
            // f32 値を f64 に変換して共通ルートへ。
            b.fcvt_ff::<W32, W64>(w, 0)
        };
        let x = f(b, a);
        let y = f(b, bb);
        let z = f(b, t);
        let (m0, m1, ad, mode) = pick(x, y, z);
        let r = one(b, m0, m1, ad, mode);
        let rw = b.fcvt_ff::<W64, W32>(r, 0);
        let r64 = b.zext::<W32, W64>(rw);
        let __h422 = k(b, 32);
        let __h274 = b.shl(r64, __h422);
        let d = b.or(r64, __h274);
        put_dw0(b, d)
    } else if mode_sel == 2 {
        // f32 4 要素のベクタ演算。
        let f = |b: &mut B, i: u8, j: u128| -> B::V<W64> {
            let v = vsr(b, i);
            let __h275 = k128(b, 96 - j * 32);
            let w0 = b.shr_l(v, __h275);
            let w = b.trunc::<W128, W32>(w0);
            b.fcvt_ff::<W32, W64>(w, 0)
        };
        let mut v = k128(b, 0);
        for j in 0..4u128 {
            let x = f(b, a, j);
            let y = f(b, bb, j);
            let z = f(b, t, j);
            let (m0, m1, ad, mode) = pick(x, y, z);
            let r = one(b, m0, m1, ad, mode);
            let rw = b.fcvt_ff::<W64, W32>(r, 0);
            let rz = b.zext::<W32, W128>(rw);
            let __h276 = k128(b, 96 - j * 32);
            let put = b.shl(rz, __h276);
            v = b.or(v, put);
        }
        v
    } else if mode_sel == 3 {
        // f64 スカラー（dw0 のみ）。
        let (x, y, z) = (vsr_hi(b, a), vsr_hi(b, bb), vsr_hi(b, t));
        let (m0, m1, ad, mode) = pick(x, y, z);
        let r = one(b, m0, m1, ad, mode);
        put_dw0(b, r)
    } else {
        let (x0, y0, z0) = (vsr_hi(b, a), vsr_hi(b, bb), vsr_hi(b, t));
        let (x1, y1, z1) = (vsr_lo(b, a), vsr_lo(b, bb), vsr_lo(b, t));
        let (m0a, m1a, ada, ma) = pick(x0, y0, z0);
        let (m0b, m1b, adb, mb) = pick(x1, y1, z1);
        let ra = one(b, m0a, m1a, ada, ma);
        let rb_ = one(b, m0b, m1b, adb, mb);
        vsr_pack(b, ra, rb_)
    }
}

/// op60。XX3（XO8 = bits10:3）と XX2（XO9 = bits10:2）を振り分ける。
#[allow(clippy::too_many_lines)]
pub fn x60<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let (t, a, bb) = xx_regs(word);
    let xo9 = (word >> 2) & 0x1ff;
    let xo8 = (word >> 3) & 0xff;
    // ---- XX2（XO9）----
    let unary: Option<B::V<W128>> = match xo9 {
        345 => {
            // xsabsdp。
            let v = vsr(b, bb);
            let m = k128(b, !(1u128 << 127));
            Some(b.and(v, m))
        }
        361 => {
            // xsnabsdp。
            let v = vsr(b, bb);
            let m = k128(b, 1u128 << 127);
            Some(b.or(v, m))
        }
        377 => {
            // xsnegdp。
            let v = vsr(b, bb);
            let m = k128(b, 1u128 << 127);
            Some(b.xor(v, m))
        }
        473 => {
            // xvabsdp: 両 dw の符号ビットを消す。
            let m = k128(
                b,
                !(0x8000_0000_0000_0000u128 << 64 | 0x8000_0000_0000_0000),
            );
            let v = vsr(b, bb);
            Some(b.and(v, m))
        }
        489 => {
            // xvnabsdp。
            let m = k128(b, 0x8000_0000_0000_0000u128 << 64 | 0x8000_0000_0000_0000);
            let v = vsr(b, bb);
            Some(b.or(v, m))
        }
        505 => {
            // xvnegdp。
            let m = k128(b, 0x8000_0000_0000_0000u128 << 64 | 0x8000_0000_0000_0000);
            let v = vsr(b, bb);
            Some(b.xor(v, m))
        }
        75 => {
            // xssqrtdp: dw0 のスカラー sqrt。
            let x = vsr_hi(b, bb);
            let v = b.fsqrt::<W64>(x);
            Some(put_dw0(b, v))
        }
        11 => {
            // xssqrtsp: 先頭ワードの f32 sqrt を両ワードに複製。
            let v = vsr(b, bb);
            let __h277 = k128(b, 96);
            let hi = b.shr_l(v, __h277);
            let x = b.trunc::<W128, W32>(hi);
            let sq = b.fsqrt::<W32>(x);
            let r64 = b.zext::<W32, W64>(sq);
            let __h423 = k(b, 32);
            let __h278 = b.shl(r64, __h423);
            let d = b.or(r64, __h278);
            Some(put_dw0(b, d))
        }
        90 => {
            // xsredp: 1/x の近似。除算で計算。
            let x = vsr_hi(b, bb);
            let __h279 = k(b, 0x3ff0_0000_0000_0000);
            let v = b.fdiv::<W64>(__h279, x);
            Some(put_dw0(b, v))
        }
        74 => {
            // xsrsqrtedp: 1/sqrt の近似。
            let x = vsr_hi(b, bb);
            let sq = b.fsqrt::<W64>(x);
            let __h280 = k(b, 0x3ff0_0000_0000_0000);
            let v = b.fdiv::<W64>(__h280, sq);
            Some(put_dw0(b, v))
        }
        26 => {
            // xsresp。
            let v = vsr(b, bb);
            let __h281 = k128(b, 96);
            let hi = b.shr_l(v, __h281);
            let x = b.trunc::<W128, W32>(hi);
            let __h282 = k32(b, 0x3f80_0000);
            let r = b.fdiv::<W32>(__h282, x);
            let r64 = b.zext::<W32, W64>(r);
            let __h424 = k(b, 32);
            let __h283 = b.shl(r64, __h424);
            let d = b.or(r64, __h283);
            Some(put_dw0(b, d))
        }
        10 => {
            // xsrsqrtesp。
            let v = vsr(b, bb);
            let __h284 = k128(b, 96);
            let hi = b.shr_l(v, __h284);
            let x = b.trunc::<W128, W32>(hi);
            let sq = b.fsqrt::<W32>(x);
            let __h285 = k32(b, 0x3f80_0000);
            let r = b.fdiv::<W32>(__h285, sq);
            let r64 = b.zext::<W32, W64>(r);
            let __h425 = k(b, 32);
            let __h286 = b.shl(r64, __h425);
            let d = b.or(r64, __h286);
            Some(put_dw0(b, d))
        }
        // ---- 丸め（xsrdpi 系）。s64 往復で近似。----
        73 | 89 | 105 | 107 | 121 => {
            let x = vsr_hi(b, bb);
            let i = b.fcvt_s64::<W64>(x, 0);
            let v = b.fcvt_from_s64::<W64>(i, 0);
            Some(put_dw0(b, v))
        }
        // ---- 変換 ----
        267 => {
            // xscvdpspn: dw0 の f64 を f32 ビット列へ（先頭ワード）。
            let x = vsr_hi(b, bb);
            let w = b.fcvt_ff::<W64, W32>(x, 0);
            let wz = b.zext::<W32, W128>(w);
            let __h287 = k128(b, 96);
            Some(b.shl(wz, __h287))
        }
        331 => {
            // xscvspdpn: 先頭ワードの f32 ビット列を f64 へ。
            let v = vsr(b, bb);
            let __h288 = k128(b, 96);
            let hi = b.shr_l(v, __h288);
            let w = b.trunc::<W128, W32>(hi);
            let x = b.fcvt_ff::<W32, W64>(w, 0);
            Some(put_dw0(b, x))
        }
        265 => {
            // xscvdpsp: dw0 f64 → f32→f64 へ丸める。
            let x = vsr_hi(b, bb);
            let w = b.fcvt_ff::<W64, W32>(x, 0);
            let v = b.fcvt_ff::<W32, W64>(w, 0);
            Some(put_dw0(b, v))
        }
        281 => {
            // xsrsp: 同上（f32 精度への丸め）。
            let x = vsr_hi(b, bb);
            let w = b.fcvt_ff::<W64, W32>(x, 0);
            let v = b.fcvt_ff::<W32, W64>(w, 0);
            Some(put_dw0(b, v))
        }
        344 => {
            // xscvdpsxds: dw0 f64 → s64。
            let x = vsr_hi(b, bb);
            let v = b.fcvt_s64::<W64>(x, 1);
            Some(put_dw0(b, v))
        }
        88 => {
            // xscvdpsxws: dw0 f64 → s32。結果は dw0 の両ワードに複製。
            let x = vsr_hi(b, bb);
            let w = b.fcvt_s32::<W64>(x, 1);
            let v = b.sext::<W32, W64>(w);
            let __h426 = k(b, 32);
            let __h289 = b.shl(v, __h426);
            let d = b.or(v, __h289);
            Some(put_dw0(b, d))
        }
        328 => {
            // xscvdpuxds。
            let x = vsr_hi(b, bb);
            let v = b.fcvt_u64::<W64>(x, 1);
            Some(put_dw0(b, v))
        }
        72 => {
            // xscvdpuxws。
            let x = vsr_hi(b, bb);
            let w = b.fcvt_u32::<W64>(x, 1);
            let v = b.zext::<W32, W64>(w);
            let __h427 = k(b, 32);
            let __h290 = b.shl(v, __h427);
            let d = b.or(v, __h290);
            Some(put_dw0(b, d))
        }
        296 => {
            // xscvuxdsp: dw0 u64 → f32（先頭ワードの f32 ビット）。
            let x = vsr_hi(b, bb);
            let v = b.fcvt_from_u64::<W64>(x, 0);
            let w = b.fcvt_ff::<W64, W32>(v, 0);
            let wz = b.zext::<W32, W128>(w);
            let __h291 = k128(b, 96);
            Some(b.shl(wz, __h291))
        }
        376 => {
            // xscvsxddp。
            let x = vsr_hi(b, bb);
            let v = b.fcvt_from_s64::<W64>(x, 0);
            Some(put_dw0(b, v))
        }
        360 => {
            // xscvuxddp。
            let x = vsr_hi(b, bb);
            let v = b.fcvt_from_u64::<W64>(x, 0);
            Some(put_dw0(b, v))
        }
        312 => {
            // xscvsxdsp。
            let x = vsr_hi(b, bb);
            let v = b.fcvt_from_s64::<W64>(x, 0);
            let w = b.fcvt_ff::<W64, W32>(v, 0);
            let wz = b.zext::<W32, W128>(w);
            let __h292 = k128(b, 96);
            Some(b.shl(wz, __h292))
        }
        // ---- XX2 の混ぜ・抜き出し ----
        164 => {
            // xxspltw: ワード複製。UIM=bits17:16。
            let uim = u128::from((word >> 16) & 3);
            let v0 = vsr(b, bb);
            let sh = k128(b, 96 - uim * 32);
            let w0 = b.shr_l(v0, sh);
            let w = b.trunc::<W128, W32>(w0);
            let w128 = b.zext::<W32, W128>(w);
            let __h293 = k128(b, 32);
            let s1 = b.shl(w128, __h293);
            let __h294 = k128(b, 64);
            let s2 = b.shl(w128, __h294);
            let __h295 = k128(b, 96);
            let s3 = b.shl(w128, __h295);
            let m01 = b.or(w128, s1);
            let m23 = b.or(s2, s3);
            Some(b.or(m01, m23))
        }
        165 => {
            // xxextractuw: ワード UIM を右端（IBM word3=LSB 側）へ。
            let uim = u128::from((word >> 16) & 3);
            let v0 = vsr(b, bb);
            let sh = k128(b, 96 - uim * 32);
            let w0 = b.shr_l(v0, sh);
            let w = b.trunc::<W128, W32>(w0);
            Some(b.zext::<W32, W128>(w))
        }
        // ---- ベクタの sp↔dp・int↔fp 変換 ----
        393 => {
            // xvcvdpsp: dw0=[f32(hi),f32(lo)]、dw1=0。
            let x0 = vsr_hi(b, bb);
            let x1 = vsr_lo(b, bb);
            let f0 = b.fcvt_ff::<W64, W32>(x0, 0);
            let f1 = b.fcvt_ff::<W64, W32>(x1, 0);
            let z0 = b.zext::<W32, W64>(f0);
            let z1 = b.zext::<W32, W64>(f1);
            let __h296 = k(b, 32);
            let sh = b.shl(z0, __h296);
            let hi = b.or(sh, z1);
            let __h297 = k(b, 0);
            Some(vsr_pack(b, hi, __h297))
        }
        457 => {
            // xvcvspdp: dw[i] = f64(偶数ワード i*2)。
            let v = vsr(b, bb);
            let __h428 = k128(b, 96);
            let __h298 = b.shr_l(v, __h428);
            let w0 = b.trunc::<W128, W32>(__h298);
            let __h429 = k128(b, 32);
            let __h299 = b.shr_l(v, __h429);
            let w1 = b.trunc::<W128, W32>(__h299);
            let f0 = b.fcvt_ff::<W32, W64>(w0, 0);
            let f1 = b.fcvt_ff::<W32, W64>(w1, 0);
            Some(vsr_pack(b, f0, f1))
        }
        248 | 232 => {
            // xvcvsxwdp/xvcvuxwdp: 偶数ワードの符号(なし)付き→f64。
            let v = vsr(b, bb);
            let __h430 = k128(b, 96);
            let __h300 = b.shr_l(v, __h430);
            let w0 = b.trunc::<W128, W32>(__h300);
            let __h431 = k128(b, 32);
            let __h301 = b.shr_l(v, __h431);
            let w1 = b.trunc::<W128, W32>(__h301);
            let (f0, f1) = if xo9 == 248 {
                let i0 = b.sext::<W32, W64>(w0);
                let i1 = b.sext::<W32, W64>(w1);
                (b.fcvt_from_s64::<W64>(i0, 0), b.fcvt_from_s64::<W64>(i1, 0))
            } else {
                let i0 = b.zext::<W32, W64>(w0);
                let i1 = b.zext::<W32, W64>(w1);
                (b.fcvt_from_u64::<W64>(i0, 0), b.fcvt_from_u64::<W64>(i1, 0))
            };
            Some(vsr_pack(b, f0, f1))
        }
        216 | 200 => {
            // xvcvdpsxws/xvcvdpuxws: dw→s32/u32。偶数ワードに結果、
            // 奇数ワードは 0。
            let x0 = vsr_hi(b, bb);
            let x1 = vsr_lo(b, bb);
            let (w0, w1) = if xo9 == 216 {
                (b.fcvt_s32::<W64>(x0, 1), b.fcvt_s32::<W64>(x1, 1))
            } else {
                (b.fcvt_u32::<W64>(x0, 1), b.fcvt_u32::<W64>(x1, 1))
            };
            let z0 = b.zext::<W32, W128>(w0);
            let z1 = b.zext::<W32, W128>(w1);
            let __h302 = k128(b, 96);
            let p0 = b.shl(z0, __h302);
            let __h303 = k128(b, 32);
            let p1 = b.shl(z1, __h303);
            Some(b.or(p0, p1))
        }
        408 | 392 => {
            // xvcvspsxds/xvcvspuxds: ワードの f32 → s64/u64。
            let v = vsr(b, bb);
            let __h432 = k128(b, 96);
            let __h304 = b.shr_l(v, __h432);
            let w0 = b.trunc::<W128, W32>(__h304);
            let __h433 = k128(b, 32);
            let __h305 = b.shr_l(v, __h433);
            let w1 = b.trunc::<W128, W32>(__h305);
            let (i0, i1) = if xo9 == 408 {
                (b.fcvt_s64::<W32>(w0, 1), b.fcvt_s64::<W32>(w1, 1))
            } else {
                (b.fcvt_u64::<W32>(w0, 1), b.fcvt_u64::<W32>(w1, 1))
            };
            Some(vsr_pack(b, i0, i1))
        }
        184 | 168 => {
            // xvcvsxwsp/xvcvuxwsp: ワード整数→f32（そのまま）。
            let v = vsr(b, bb);
            let mut vv = k128(b, 0);
            for i in 0..4u128 {
                let __h434 = k128(b, 96 - i * 32);
                let __h306 = b.shr_l(v, __h434);
                let w = b.trunc::<W128, W32>(__h306);
                let f = if xo9 == 184 {
                    let s = b.sext::<W32, W64>(w);
                    let f64 = b.fcvt_from_s64::<W64>(s, 0);
                    b.fcvt_ff::<W64, W32>(f64, 0)
                } else {
                    let u = b.zext::<W32, W64>(w);
                    let f64 = b.fcvt_from_u64::<W64>(u, 0);
                    b.fcvt_ff::<W64, W32>(f64, 0)
                };
                let fz = b.zext::<W32, W128>(f);
                let __h307 = k128(b, 96 - i * 32);
                let put = b.shl(fz, __h307);
                vv = b.or(vv, put);
            }
            Some(vv)
        }
        440 | 424 => {
            // xvcvsxdsp/xvcvuxdsp: dw 整数→f32 を先頭ワードへ。
            let x0 = vsr_hi(b, bb);
            let x1 = vsr_lo(b, bb);
            let (f0, f1) = if xo9 == 440 {
                (b.fcvt_from_s64::<W64>(x0, 0), b.fcvt_from_s64::<W64>(x1, 0))
            } else {
                (b.fcvt_from_u64::<W64>(x0, 0), b.fcvt_from_u64::<W64>(x1, 0))
            };
            let w0 = b.fcvt_ff::<W64, W32>(f0, 0);
            let w1 = b.fcvt_ff::<W64, W32>(f1, 0);
            let z0 = b.zext::<W32, W128>(w0);
            let z1 = b.zext::<W32, W128>(w1);
            let __h308 = k128(b, 96);
            let p0 = b.shl(z0, __h308);
            let __h309 = k128(b, 64);
            let p1 = b.shl(z1, __h309);
            Some(b.or(p0, p1))
        }
        // ---- ベクタ変換（両 dw）----
        472 => {
            // xvcvdpsxds。
            let x0 = vsr_hi(b, bb);
            let x1 = vsr_lo(b, bb);
            let v0 = b.fcvt_s64::<W64>(x0, 1);
            let v1 = b.fcvt_s64::<W64>(x1, 1);
            Some(vsr_pack(b, v0, v1))
        }
        456 => {
            // xvcvdpuxds。
            let x0 = vsr_hi(b, bb);
            let x1 = vsr_lo(b, bb);
            let v0 = b.fcvt_u64::<W64>(x0, 1);
            let v1 = b.fcvt_u64::<W64>(x1, 1);
            Some(vsr_pack(b, v0, v1))
        }
        504 => {
            // xvcvsxddp。
            let x0 = vsr_hi(b, bb);
            let x1 = vsr_lo(b, bb);
            let v0 = b.fcvt_from_s64::<W64>(x0, 0);
            let v1 = b.fcvt_from_s64::<W64>(x1, 0);
            Some(vsr_pack(b, v0, v1))
        }
        488 => {
            // xvcvuxddp。
            let x0 = vsr_hi(b, bb);
            let x1 = vsr_lo(b, bb);
            let v0 = b.fcvt_from_u64::<W64>(x0, 0);
            let v1 = b.fcvt_from_u64::<W64>(x1, 0);
            Some(vsr_pack(b, v0, v1))
        }
        475 => {
            // xxbrd/xxbrw/xxbrh: 要素幅は a フィールド（7=hw,15=w,23=dw）。
            let sz = match a {
                7 => 16u128,
                15 => 32,
                _ => 64,
            };
            let v = vsr(b, bb);
            let elems = 128 / sz;
            let mut r = k128(b, 0);
            for i in 0..elems {
                let e = lane(b, v, sz, i);
                let e64 = b.trunc::<W128, W64>(e);
                let sw = match sz {
                    16 => {
                        let w = b.trunc::<W64, W16>(e64);
                        let r = bswap16(b, w);
                        b.zext::<W16, W64>(r)
                    }
                    32 => {
                        let w = b.trunc::<W64, W32>(e64);
                        let r = bswap32(b, w);
                        b.zext::<W32, W64>(r)
                    }
                    _ => bswap64(b, e64),
                };
                let sw128 = b.zext::<W64, W128>(sw);
                r = put_lane(b, r, sz, i, sw128);
            }
            Some(r)
        }
        _ => None,
    };
    if let Some(v) = unary {
        set_vsr(b, t, v);
        return Ok(());
    }
    // ---- XX4（xxsel: XO8 の下位 3 ビットが 6）----
    if xo8 & 7 == 6 {
        let c = (((word >> 6) & 31) | (((word >> 3) & 1) << 5)) as u8;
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
    // ---- XX3（XO8）----
    // スカラー dp 演算。
    let scalar: Option<B::V<W64>> = match xo8 {
        32 => {
            let x = vsr_hi(b, a);
            let y = vsr_hi(b, bb);
            Some(b.fadd::<W64>(x, y))
        }
        40 => {
            let x = vsr_hi(b, a);
            let y = vsr_hi(b, bb);
            Some(b.fsub::<W64>(x, y))
        }
        48 => {
            let x = vsr_hi(b, a);
            let y = vsr_hi(b, bb);
            Some(b.fmul::<W64>(x, y))
        }
        56 => {
            let x = vsr_hi(b, a);
            let y = vsr_hi(b, bb);
            Some(b.fdiv::<W64>(x, y))
        }
        160 | 144 => {
            // xsmaxdp/xsmaxjdp（NaN 規則の差は近似で無視）。
            let x = vsr_hi(b, a);
            let y = vsr_hi(b, bb);
            Some(b.fmax::<W64>(x, y))
        }
        168 | 152 => {
            // xsmindp/xsminjdp。
            let x = vsr_hi(b, a);
            let y = vsr_hi(b, bb);
            Some(b.fmin::<W64>(x, y))
        }
        _ => None,
    };
    if let Some(v) = scalar {
        set_fpr(b, t, v);
        return Ok(());
    }
    // 単精度スカラー（xsaddsp/xssubsp/xsmulsp/xsdivsp）。
    if matches!(xo8, 0 | 8 | 16 | 24) {
        let f = |b: &mut B, i: u8| -> B::V<W32> {
            let v = vsr(b, i);
            let __h310 = k128(b, 96);
            let hi = b.shr_l(v, __h310);
            b.trunc::<W128, W32>(hi)
        };
        let (x, y) = (f(b, a), f(b, bb));
        let r = match xo8 {
            0 => b.fadd::<W32>(x, y),
            8 => b.fsub::<W32>(x, y),
            16 => b.fmul::<W32>(x, y),
            24 => b.fdiv::<W32>(x, y),
            144 => b.fmax::<W32>(x, y),
            _ => b.fmin::<W32>(x, y),
        };
        let r64 = b.zext::<W32, W64>(r);
        let __h435 = k(b, 32);
        let __h311 = b.shl(r64, __h435);
        let d = b.or(r64, __h311);
        set_fpr(b, t, d);
        return Ok(());
    }
    // madd 系（dp=XX3 xo8、sp=さらに -32）。
    match xo8 {
        33 | 41 | 49 | 57 | 161 | 169 | 177 | 185 => {
            let variant = match xo8 {
                33 => 0,
                41 => 1,
                49 => 2,
                57 => 3,
                161 => 4,
                169 => 5,
                177 => 6,
                _ => 7,
            };
            let v = xvmadd(b, t, a, bb, variant, 3);
            set_vsr(b, t, v);
            return Ok(());
        }
        1 | 9 | 17 | 25 | 129 | 137 | 145 | 153 => {
            let variant = match xo8 {
                1 => 0,
                9 => 1,
                17 => 2,
                25 => 3,
                129 => 4,
                137 => 5,
                145 => 6,
                _ => 7,
            };
            let v = xvmadd(b, t, a, bb, variant, 1);
            set_vsr(b, t, v);
            return Ok(());
        }
        _ => {}
    }
    // xxpermdi/xxspltd/xxswapd（DM は bits9:8）。
    if matches!(xo8, 10 | 42 | 74 | 106) {
        let dm = (word >> 8) & 3;
        let s0 = if dm & 2 != 0 {
            vsr_lo(b, a)
        } else {
            vsr_hi(b, a)
        };
        let s1 = if dm & 1 != 0 {
            vsr_lo(b, bb)
        } else {
            vsr_hi(b, bb)
        };
        let v = vsr_pack(b, s0, s1);
        set_vsr(b, t, v);
        return Ok(());
    }
    // xxsldwi（SHW は bits9:8）。
    if matches!(xo8, 2 | 34 | 66 | 98) {
        let shw = u128::from((word >> 8) & 3) * 32;
        let x = vsr(b, a);
        let y = vsr(b, bb);
        let v = if shw == 0 {
            x
        } else {
            let sh = k128(b, shw);
            let lo = b.shl(x, sh);
            let inv = k128(b, 128 - shw);
            let hi = b.shr_l(y, inv);
            b.or(lo, hi)
        };
        set_vsr(b, t, v);
        return Ok(());
    }
    match xo8 {
        // ベクタ dw 演算。
        96 | 104 | 112 | 120 | 224 | 232 => {
            let a0 = vsr_hi(b, a);
            let a1 = vsr_lo(b, a);
            let b0 = vsr_hi(b, bb);
            let b1 = vsr_lo(b, bb);
            let (r0, r1) = match xo8 {
                96 => (b.fadd::<W64>(a0, b0), b.fadd::<W64>(a1, b1)),
                104 => (b.fsub::<W64>(a0, b0), b.fsub::<W64>(a1, b1)),
                112 => (b.fmul::<W64>(a0, b0), b.fmul::<W64>(a1, b1)),
                120 => (b.fdiv::<W64>(a0, b0), b.fdiv::<W64>(a1, b1)),
                224 => (b.fmax::<W64>(a0, b0), b.fmax::<W64>(a1, b1)),
                _ => (b.fmin::<W64>(a0, b0), b.fmin::<W64>(a1, b1)),
            };
            let v = vsr_pack(b, r0, r1);
            set_vsr(b, t, v);
            Ok(())
        }
        // ベクタ単精度（xvaddsp 等）。各ワードの f32 同士。
        64 | 72 | 80 | 88 | 192 | 200 => {
            let x = vsr(b, a);
            let y = vsr(b, bb);
            let mut v = k128(b, 0);
            for i in 0..4u128 {
                let sh = k128(b, 96 - i * 32);
                let xw0 = b.shr_l(x, sh);
                let xw = b.trunc::<W128, W32>(xw0);
                let yw0 = b.shr_l(y, sh);
                let yw = b.trunc::<W128, W32>(yw0);
                let r = match xo8 {
                    64 => b.fadd::<W32>(xw, yw),
                    72 => b.fsub::<W32>(xw, yw),
                    80 => b.fmul::<W32>(xw, yw),
                    88 => b.fdiv::<W32>(xw, yw),
                    192 => b.fmax::<W32>(xw, yw),
                    _ => b.fmin::<W32>(xw, yw),
                };
                let rz = b.zext::<W32, W128>(r);
                let put = b.shl(rz, sh);
                v = b.or(v, put);
            }
            set_vsr(b, t, v);
            Ok(())
        }
        // 論理（XX3 ビット演算）。
        130 | 138 | 146 | 154 | 162 | 170 | 178 | 186 => {
            let x = vsr(b, a);
            let y = vsr(b, bb);
            let v = match xo8 {
                130 => b.and(x, y),
                138 => {
                    let ny = b.not(y);
                    b.and(x, ny)
                }
                146 => b.or(x, y),
                154 => b.xor(x, y),
                162 => {
                    let z = b.or(x, y);
                    b.not(z)
                }
                170 => {
                    let ny = b.not(y);
                    b.or(x, ny)
                }
                178 => {
                    let z = b.and(x, y);
                    b.not(z)
                }
                _ => {
                    let z = b.xor(x, y);
                    b.not(z)
                }
            };
            set_vsr(b, t, v);
            Ok(())
        }
        // xvcpsgndp（xvmovdp は a==b の別名）。
        240 => {
            let x = vsr(b, a);
            let y = vsr(b, bb);
            let smask = k128(b, 0x8000_0000_0000_0000u128 << 64 | 0x8000_0000_0000_0000);
            let nmask = k128(
                b,
                !(0x8000_0000_0000_0000u128 << 64 | 0x8000_0000_0000_0000),
            );
            let sign = b.and(x, smask);
            let mag = b.and(y, nmask);
            let v = b.or(sign, mag);
            set_vsr(b, t, v);
            Ok(())
        }
        // xxmrghw/xxmrglw: ワードの交差。
        18 | 50 => {
            let x = vsr(b, a);
            let y = vsr(b, bb);
            let mut v = k128(b, 0);
            for i in 0..4u128 {
                let sel = if xo8 == 18 { i / 2 } else { i / 2 + 2 };
                let src = if i % 2 == 0 { x } else { y };
                let sh = k128(b, 96 - sel * 32);
                let w0 = b.shr_l(src, sh);
                let w = b.trunc::<W128, W32>(w0);
                let wz = b.zext::<W32, W128>(w);
                let __h312 = k128(b, 96 - i * 32);
                let put = b.shl(wz, __h312);
                v = b.or(v, put);
            }
            set_vsr(b, t, v);
            Ok(())
        }
        // xxinsertw: VSR[A] の word UIM を B の右端ワードで置く。
        90 => {
            let uim = u128::from((word >> 16) & 3);
            let av = vsr(b, a);
            let bv = vsr(b, bb);
            let __h313 = k128(b, 0xffff_ffff);
            let e = b.and(bv, __h313);
            let mask = 0xffff_ffffu128;
            let off = 96 - uim * 32;
            let __h314 = k128(b, !(mask << off));
            let clr = b.and(av, __h314);
            let __h315 = k128(b, off);
            let put = b.shl(e, __h315);
            let v = b.or(clr, put);
            set_vsr(b, t, v);
            Ok(())
        }
        // xscmpudp/xscmpeqdp/xscmpgtdp/xscmpgedp（CR bf への FP 比較）。
        3 | 11 | 19 | 35 => {
            let bf = ((word >> 23) & 7) as u8;
            let x = vsr_hi(b, a);
            let y = vsr_hi(b, bb);
            do_fcmp(b, bf, x, y);
            Ok(())
        }
        // xvsqrtdp（近似: 各 dw の sqrt）。
        101 => {
            let __h316 = vsr_hi(b, bb);
            let v0 = b.fsqrt::<W64>(__h316);
            let __h317 = vsr_lo(b, bb);
            let v1 = b.fsqrt::<W64>(__h317);
            let v = vsr_pack(b, v0, v1);
            set_vsr(b, t, v);
            Ok(())
        }
        // xvmadd*dp（xvmaddadp=97, xvmaddmdp=105 等）。
        97 | 105 | 113 | 121 | 225 | 233 | 241 | 249 => {
            let variant = match xo8 {
                97 => 0,
                105 => 1,
                113 => 2,
                121 => 3,
                225 => 4,
                233 => 5,
                241 => 6,
                _ => 7,
            };
            let v = xvmadd(b, t, a, bb, variant, 0);
            set_vsr(b, t, v);
            Ok(())
        }
        // xvmadd*sp。
        65 | 73 | 81 | 89 | 193 | 201 | 209 | 217 => {
            let variant = match xo8 {
                65 => 0,
                73 => 1,
                81 => 2,
                89 => 3,
                193 => 4,
                201 => 5,
                209 => 6,
                _ => 7,
            };
            let v = xvmadd(b, t, a, bb, variant, 2);
            set_vsr(b, t, v);
            Ok(())
        }
        _ => unimp(b, u64::from(xo8)),
    }
}
