// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! FMA3・AMD XOP・F16C 命令（`vfma`・`vfma4`・`vpcmov`・`vfrcz`・`vcvtph2ps` 等）の意味論である。

use polyisa_sem::{Backend, Cmp, W16, W32, W64, W128, Width};

use super::sse_avx_fp::{RM_RNE, flane32, flane64, put_flane32, put_flane64};
use super::sse_avx_move::{eqz, lane128, nez, put_lane128, reg_x, rx, rx_hi, vvv_x, wx};
use super::xsave::bool_k;
use crate::MapDec;
use crate::decode::Rm;
use crate::sem::{self, Xmm};

/// パック浮動小数点レーンの取り出し/書き戻しの関数型。
type FLaneGet<B, F> = fn(&mut B, <B as Backend>::V<W128>, u32) -> <B as Backend>::V<F>;

type FLanePut<B, F> =
    fn(&mut B, <B as Backend>::V<W128>, <B as Backend>::V<F>, u32) -> <B as Backend>::V<W128>;

/// 128 ビットチャンクのレーンごと FMA。`ord` は積和へのオペランド
/// 割り当て（0=132: dst·src+vvvv、1=213: vvvv·dst+src、
/// 2=231: vvvv·src+dst）。`op`: 0=fmadd 1=fmsub 2=fnmadd
/// 3=fnmsub 4=fmaddsub（偶数レーン引き算）5=fmsubadd（偶数レーン足し算）。
#[allow(clippy::too_many_arguments)]
fn vfma128<B: Backend, F: Width>(
    b: &mut B,
    op: u8,
    ord: u8,
    lanes: u32,
    dv: B::V<W128>,
    hv: B::V<W128>,
    sv: B::V<W128>,
    get: FLaneGet<B, F>,
    put: FLanePut<B, F>,
) -> B::V<W128> {
    let sign = b.konst::<F>(F::from_u128(1u128 << (F::BITS - 1)));
    let neg = |b: &mut B, v: B::V<F>| b.xor::<F>(v, sign);
    let mut acc = b.konst::<W128>(0);
    for i in 0..lanes {
        let dl = get(b, dv, i);
        let hl = get(b, hv, i);
        let sl = get(b, sv, i);
        let (a, m, c) = match ord {
            0 => (dl, sl, hl),
            1 => (hl, dl, sl),
            _ => (hl, sl, dl),
        };
        let (a, c) = match op {
            1 => (a, neg(b, c)),
            2 => (neg(b, a), c),
            3 => {
                let na = neg(b, a);
                (na, neg(b, c))
            }
            4 if i % 2 == 0 => (a, neg(b, c)),
            5 if i % 2 == 1 => (a, neg(b, c)),
            _ => (a, c),
        };
        let r = b.fmadd::<F>(a, m, c);
        acc = put(b, acc, r, i);
    }
    acc
}

/// VEX FMA（VFMADD/VFMSUB/VFNMADD/VFNMSUB/VFMADDSUB/VFMSUBADD の
/// 132・213・231 形）。`pd` は倍精度、`scalar` は SS/SD。スカラ形
/// の上位ビットは vvvv（SRC1）由来で、VEX.128 のみ。
pub fn vfma<B: Backend>(
    b: &mut B,
    pd: bool,
    scalar: bool,
    op: u8,
    ord: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    use polyisa_sem::{F32, F64};
    let dst = reg_x(d);
    let fbits = if pd { 64 } else { 32 };
    let dv: B::V<W128> = b.get(sem::xmm_ref(dst));
    let hv: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let sv = rx(b, ea, if scalar { fbits } else { 128 })?;
    let lo = if pd {
        let lanes = if scalar { 1 } else { 2 };
        vfma128::<B, F64>(b, op, ord, lanes, dv, hv, sv, flane64, put_flane64)
    } else {
        let lanes = if scalar { 1 } else { 4 };
        vfma128::<B, F32>(b, op, ord, lanes, dv, hv, sv, flane32, put_flane32)
    };
    if scalar {
        let out = put_lane128(b, hv, lo, 0, fbits);
        b.set(sem::xmm_ref(dst), out);
        let z = b.konst::<W128>(0);
        b.set(sem::ymm_hi_ref(dst), z);
        sem::clear_zmm_hi(b, (dst).0);
        return Ok(());
    }
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let dhi: B::V<W128> = b.get(sem::ymm_hi_ref(dst));
        let hhi: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        let shi = rx_hi(b, ea)?;
        if pd {
            vfma128::<B, F64>(b, op, ord, 2, dhi, hhi, shi, flane64, put_flane64)
        } else {
            vfma128::<B, F32>(b, op, ord, 4, dhi, hhi, shi, flane32, put_flane32)
        }
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// imm8[7:4] が選ぶ XMM（is4 オペランド）。
fn is4_x(d: &MapDec) -> Xmm {
    Xmm(((d.imm >> 4) & 0xF) as u8)
}

/// FMA4（XOP.8 / 66 0F 3A + is4）。`dest = src1·src2 + src3`
/// で src1=vvvv。W=0 は src2=r/m・src3=is4、W=1 は逆。
/// `op` は vfma128 と同じ（0=fmadd 1=fmsub 2=fnmadd 3=fnmsub
/// 4=fmaddsub 5=fmsubadd）。スカラ形の上位は src1（vvvv）由来。
pub fn vfma4<B: Backend>(
    b: &mut B,
    pd: bool,
    scalar: bool,
    op: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    use polyisa_sem::{F32, F64};
    let dst = reg_x(d);
    let fbits = if pd { 64 } else { 32 };
    let hv: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let rmv = rx(b, ea, if scalar { fbits } else { 128 })?;
    let iv: B::V<W128> = b.get(sem::xmm_ref(is4_x(d)));
    // ord=1 は (hv·dv)+sv を計算するので、dv=s2・sv=s3 を渡す。
    let (s2, s3) = if d.vex_w { (iv, rmv) } else { (rmv, iv) };
    let lo = if pd {
        let lanes = if scalar { 1 } else { 2 };
        vfma128::<B, F64>(b, op, 1, lanes, s2, hv, s3, flane64, put_flane64)
    } else {
        let lanes = if scalar { 1 } else { 4 };
        vfma128::<B, F32>(b, op, 1, lanes, s2, hv, s3, flane32, put_flane32)
    };
    if scalar {
        // FMA4 スカラ形は dest のレーン 0 以外を 0 クリアする
        // （src1 上位の継承はしない。APM vol.6 各命令ページ）。
        b.set(sem::xmm_ref(dst), lo);
        let z = b.konst::<W128>(0);
        b.set(sem::ymm_hi_ref(dst), z);
        sem::clear_zmm_hi(b, (dst).0);
        return Ok(());
    }
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let hhi: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        let rhi = rx_hi(b, ea)?;
        let ihi: B::V<W128> = b.get(sem::ymm_hi_ref(is4_x(d)));
        let (s2h, s3h) = if d.vex_w { (ihi, rhi) } else { (rhi, ihi) };
        if pd {
            vfma128::<B, F64>(b, op, 1, 2, s2h, hhi, s3h, flane64, put_flane64)
        } else {
            vfma128::<B, F32>(b, op, 1, 4, s2h, hhi, s3h, flane32, put_flane32)
        }
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VPCMOV dest, src1(vvvv), src2, src3:
/// dest = (src1 & src3) | (src2 & ~src3)。W=0 は src2=r/m・
/// src3=is4、W=1 は逆。L=1 は ymm 上位も同じ処理。
pub fn vpcmov<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let rmv = rx(b, ea, 128)?;
    let iv: B::V<W128> = b.get(sem::xmm_ref(is4_x(d)));
    let (s2, s3) = if d.vex_w { (iv, rmv) } else { (rmv, iv) };
    let t = b.and::<W128>(s1, s3);
    let n = b.not::<W128>(s3);
    let o = b.and::<W128>(s2, n);
    let lo = b.or::<W128>(t, o);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h1: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        let rh = rx_hi(b, ea)?;
        let ih: B::V<W128> = b.get(sem::ymm_hi_ref(is4_x(d)));
        let (h2, h3) = if d.vex_w { (ih, rh) } else { (rh, ih) };
        let t = b.and::<W128>(h1, h3);
        let n = b.not::<W128>(h3);
        let o = b.and::<W128>(h2, n);
        b.or::<W128>(t, o)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VPERMIL2PS/PD の 128 ビットレーン内演算。`s1`/`s2` がデータ
/// ソース、`ctrl` が選択子。選択はレーン内に閉じ、M2Z で 0 を
/// 選べる。
fn vpermil2_val<B: Backend>(
    b: &mut B,
    fbits: u32,
    m2z: u8,
    s1: B::V<W128>,
    s2: B::V<W128>,
    ctrl: B::V<W128>,
) -> B::V<W128> {
    let idx_bits = if fbits == 32 { 2 } else { 1 };
    let idx_at = if fbits == 32 { 0 } else { 1 };
    let shmul = b.konst::<W128>(u128::from(fbits.trailing_zeros()));
    let maskv = b.konst::<W128>((1u128 << fbits) - 1);
    let zv = b.konst::<W128>(0);
    let mut acc = b.konst::<W128>(0);
    for i in 0..(128 / fbits) {
        let base = i * fbits;
        let idx = lane128(b, ctrl, base + idx_at, idx_bits);
        let sh = b.shl::<W128>(idx, shmul);
        let ashift = b.shr_l::<W128>(s1, sh);
        let a = b.and::<W128>(ashift, maskv);
        let cshift = b.shr_l::<W128>(s2, sh);
        let c = b.and::<W128>(cshift, maskv);
        let sb = lane128(b, ctrl, base + 2, 1);
        let use_s2 = nez::<B, W128>(b, sb);
        let mut v = b.select::<W128>(use_s2, c, a);
        let mb = lane128(b, ctrl, base + 3, 1);
        let zero = match m2z & 3 {
            2 => nez::<B, W128>(b, mb),
            3 => eqz::<B, W128>(b, mb),
            _ => bool_k(b, false),
        };
        v = b.select::<W128>(zero, zv, v);
        acc = put_lane128(b, acc, v, base, fbits);
    }
    acc
}

/// VPERMIL2PS/PD。src1=vvvv。W=0 は src2=r/m・選択子=is4、
/// W=1 は逆。
pub fn vpermil2<B: Backend>(
    b: &mut B,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let m2z = (d.imm & 3) as u8;
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let rmv = rx(b, ea, 128)?;
    let iv: B::V<W128> = b.get(sem::xmm_ref(is4_x(d)));
    let (s2, ctrl) = if d.vex_w { (iv, rmv) } else { (rmv, iv) };
    let lo = vpermil2_val(b, fbits, m2z, s1, s2, ctrl);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h1: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        let rh = rx_hi(b, ea)?;
        let ih: B::V<W128> = b.get(sem::ymm_hi_ref(is4_x(d)));
        let (h2, hc) = if d.vex_w { (ih, rh) } else { (rh, ih) };
        vpermil2_val(b, fbits, m2z, h1, h2, hc)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// 丸めのなじまない大きい値はそのまま返す frint のジェネリック版
/// （frint_f32/frint_f64 と同じ近似）。rm は softfloat 値
/// （0=RNE 1=RTZ 2=RDN 3=RUP 4=RMM）。
fn frint_g<B: Backend, F: Width>(b: &mut B, a: B::V<F>, rm: u8) -> B::V<F> {
    let lim = b.konst::<F>(F::from_u128(if F::BITS == 32 {
        0x5f00_0000
    } else {
        0x43e0_0000_0000_0000
    }));
    let kz = b.konst::<F>(F::from_u128(0));
    let abs = b.fsgnjx::<F>(a, a);
    let small = b.flt::<F>(abs, lim);
    let i = b.fcvt_s64::<F>(a, rm);
    let r = b.fcvt_from_s64::<F>(i, RM_RNE);
    let via_int = b.select::<F>(small, r, a);
    let ordered = b.feq::<F>(a, a);
    let nan_passthru = b.select::<F>(ordered, via_int, a);
    let is_zero = b.feq::<F>(nan_passthru, kz);
    let signed_zero = b.fsgnj::<F>(kz, a);
    b.select::<F>(is_zero, signed_zero, nan_passthru)
}

/// VFRCZ の 128 ビットチャンク — 各レーン `v - trunc(v)`。
fn vfrcz128<B: Backend, F: Width>(
    b: &mut B,
    lanes: u32,
    sv: B::V<W128>,
    get: FLaneGet<B, F>,
    put: FLanePut<B, F>,
) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    for i in 0..lanes {
        let f = get(b, sv, i);
        let t = frint_g::<B, F>(b, f, 1); // RTZ = ゼロ方向
        let r = b.fsub::<F>(f, t);
        acc = put(b, acc, r, i);
    }
    acc
}

/// VFRCZPD/PS/SD/SS。dst = v - trunc(v)（小数部抽出）。
/// スカラ形はレーン 0 のみ計算して上位は 0 クリア。L=1 は
/// ymm も処理する（パック形のみ）。
pub fn vfrcz<B: Backend>(
    b: &mut B,
    pd: bool,
    scalar: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    use polyisa_sem::{F32, F64};
    let dst = reg_x(d);
    let fbits = if pd { 64 } else { 32 };
    let sv = rx(b, ea, if scalar { fbits } else { 128 })?;
    let lo = if pd {
        vfrcz128::<B, F64>(b, if scalar { 1 } else { 2 }, sv, flane64, put_flane64)
    } else {
        vfrcz128::<B, F32>(b, if scalar { 1 } else { 4 }, sv, flane32, put_flane32)
    };
    if scalar {
        b.set(sem::xmm_ref(dst), lo);
        let z = b.konst::<W128>(0);
        b.set(sem::ymm_hi_ref(dst), z);
        sem::clear_zmm_hi(b, (dst).0);
        return Ok(());
    }
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let sh = rx_hi(b, ea)?;
        if pd {
            vfrcz128::<B, F64>(b, 2, sh, flane64, put_flane64)
        } else {
            vfrcz128::<B, F32>(b, 4, sh, flane32, put_flane32)
        }
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// XOP パックシフト/ローテートの 128 ビットチャンク。カウントは
/// vvvv の対応レーン下位 8 ビット（符号付き: 正=左/左ローテート、
/// 負=右）。kind: 0=算術(vpsha)、1=論理(vpshl)、2=ローテート(vprot)。
fn vpsh_chunk<B: Backend>(
    b: &mut B,
    kind: u8,
    ebits: u32,
    sv: B::V<W128>,
    cv: B::V<W128>,
) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    let lanes = 128 / ebits;
    for i in 0..lanes {
        let off = i * ebits;
        let sh = b.konst::<W128>(off as u128);
        let lm = b.konst::<W128>((1u128 << ebits) - 1);
        let sl = b.shr_l::<W128>(sv, sh);
        let lane = b.and::<W128>(sl, lm);
        let csh = b.konst::<W128>(off as u128);
        let cl = b.shr_l::<W128>(cv, csh);
        let mff = b.konst::<W128>(0xFF);
        let cb = b.and::<W128>(cl, mff);
        let zero = b.konst::<W128>(0);
        let r = if kind == 2 {
            // ローテート量 = raw byte & (w-1)。負カウントの右回転は
            // (byte & mask) の左回転と同値（w が 256 を割るため）。
            let wk = b.konst::<W128>((ebits - 1) as u128);
            let n = b.and::<W128>(cb, wk);
            let wl = b.konst::<W128>(ebits as u128);
            let nr = b.sub::<W128>(wl, n);
            let lo = b.shl::<W128>(lane, n);
            let hi = b.shr_l::<W128>(lane, nr);
            let both = b.or::<W128>(lo, hi);
            b.and::<W128>(both, lm)
        } else {
            // 符号付きシフト: >=128 は負（右シフト）。
            let half = b.konst::<W128>(128);
            let neg = b.cmp::<W128>(Cmp::GeU, cb, half);
            let bk = b.konst::<W128>(256);
            let mag = b.sub::<W128>(bk, cb);
            let cmag = b.select::<W128>(neg, mag, cb);
            let sl2 = b.shl::<W128>(lane, cmag);
            let left = b.and::<W128>(sl2, lm);
            let base = b.shr_l::<W128>(lane, cmag);
            // 算術右シフトの符号繰り返し。cmag>=w では全 1。
            let top = b.konst::<W128>(1u128 << (ebits - 1));
            let tb = b.and::<W128>(lane, top);
            let sbit = b.cmp::<W128>(Cmp::Ne, tb, zero);
            let wv = b.konst::<W128>(ebits as u128);
            let big = b.cmp::<W128>(Cmp::GeU, cmag, wv);
            let sc = b.select::<W128>(big, wv, cmag);
            let rem = b.sub::<W128>(wv, sc);
            let fsh = b.shl::<W128>(lm, rem);
            let fill = b.and::<W128>(fsh, lm);
            let right = if kind == 0 {
                let f = b.select::<W128>(sbit, fill, zero);
                b.or::<W128>(base, f)
            } else {
                base
            };
            b.select::<W128>(neg, right, left)
        };
        let pos = b.konst::<W128>(off as u128);
        let pr = b.shl::<W128>(r, pos);
        acc = b.or::<W128>(acc, pr);
    }
    acc
}

/// VPSHA*/VPSHL*/VPROT*。dest=reg。W=0 は src=r/m・cnt=vvvv、
/// W=1 は src=vvvv・cnt=r/m（APM vol.6 Table 1-4 の 3 オペランド
/// 配置）。kind: 0=算術右(vpsha)、1=論理(vpshl)、2=ローテート(vprot)。
pub fn vpsh<B: Backend>(
    b: &mut B,
    kind: u8,
    ebits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let rmv = rx(b, ea, 128)?;
    let hv: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let (sv, cv) = if d.vex_w { (hv, rmv) } else { (rmv, hv) };
    let lo = vpsh_chunk::<B>(b, kind, ebits, sv, cv);
    b.set(sem::xmm_ref(dst), lo);
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(dst), z);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VPCOM* — 各レーン src1(vvvv) と src2(r/m) を imm8[2:0] の述語で
/// 比較し、真なら全 1・偽なら全 0 を書く。`ebits` は要素幅、
/// `sgn` は符号付き比較か。述語: 0=lt 1=le 2=gt 3=ge 4=eq 5=ne
/// 6=false 7=true。
pub fn vpcom<B: Backend>(
    b: &mut B,
    ebits: u32,
    sgn: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let hv: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let sv = rx(b, ea, 128)?;
    let pred = (d.imm & 7) as u8;
    let mut acc = b.konst::<W128>(0);
    let lanes = 128 / ebits;
    for i in 0..lanes {
        let off = i * ebits;
        let sh = b.konst::<W128>(off as u128);
        let lm = b.konst::<W128>((1u128 << ebits) - 1);
        let a1 = b.shr_l::<W128>(hv, sh);
        let a = b.and::<W128>(a1, lm);
        let s1 = b.shr_l::<W128>(sv, sh);
        let c = b.and::<W128>(s1, lm);
        // 符号比較は符号ビットを反転した上で符号なし比較に帰着する。
        let (a, c) = if sgn {
            let sign = b.konst::<W128>(1u128 << (ebits - 1));
            (b.xor::<W128>(a, sign), b.xor::<W128>(c, sign))
        } else {
            (a, c)
        };
        let lz = b.konst::<W128>(0);
        let lane = match pred {
            0 => {
                let t = b.cmp::<W128>(Cmp::LtU, a, c);
                b.select::<W128>(t, lm, lz)
            }
            1 => {
                let t = b.cmp::<W128>(Cmp::GtU, a, c);
                b.select::<W128>(t, lz, lm)
            }
            2 => {
                let t = b.cmp::<W128>(Cmp::GtU, a, c);
                b.select::<W128>(t, lm, lz)
            }
            3 => {
                let t = b.cmp::<W128>(Cmp::LtU, a, c);
                b.select::<W128>(t, lz, lm)
            }
            4 => {
                let t = b.cmp::<W128>(Cmp::Eq, a, c);
                b.select::<W128>(t, lm, lz)
            }
            5 => {
                let t = b.cmp::<W128>(Cmp::Ne, a, c);
                b.select::<W128>(t, lm, lz)
            }
            6 => lz,
            _ => lm,
        };
        let pos = b.konst::<W128>(off as u128);
        let pr = b.shl::<W128>(lane, pos);
        acc = b.or::<W128>(acc, pr);
    }
    b.set(sem::xmm_ref(dst), acc);
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(dst), z);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// x86 の RC フィールド（0=RNE 1=RDN 2=RUP 3=RTZ）を softfloat
/// の丸め値（0=RNE 1=RTZ 2=RDN 3=RUP 4=RMM）へ写す。
pub(super) fn x86_rm(rc: u64) -> u8 {
    [0u8, 2, 3, 1, 0, 0, 0, 0][(rc & 7) as usize]
}

/// F32 値を F16 へ変換する。`mx` が Some なら MXCSR の全値で、
/// RC（bits 14:13）に従って 4 候補を選ぶ。None なら `rm` 固定。
fn cvtps2ph_one<B: Backend>(
    b: &mut B,
    f: B::V<polyisa_sem::F32>,
    mx: Option<B::V<W32>>,
    rm: u8,
) -> B::V<polyisa_sem::F16> {
    use polyisa_sem::{F16, F32};
    let Some(mx) = mx else {
        return b.fcvt_ff::<F32, F16>(f, rm);
    };
    let sh = b.konst::<W32>(13);
    let m = b.konst::<W32>(3);
    let shr = b.shr_l::<W32>(mx, sh);
    let rc = b.and::<W32>(shr, m);
    // x86 RC 順（RNE/RDN/RUP/RTZ）に候補を並べて select する。
    let rms = [0u8, 2, 3, 1];
    let mut g = b.fcvt_ff::<F32, F16>(f, rms[0]);
    for (k, r) in rms.iter().enumerate().skip(1) {
        let cand = b.fcvt_ff::<F32, F16>(f, *r);
        let kk = b.konst::<W32>(k as u32);
        let is = b.cmp::<W32>(Cmp::Eq, rc, kk);
        g = b.select::<F16>(is, cand, g);
    }
    g
}

/// VCVTPH2PS xmm/ymm, xmm/m64|m128。半精度を単精度へ展開する。
/// VEX.128 は下位 64 ビットの 4 要素、VEX.256 は全 128 ビットの
/// 8 要素を変換する。
pub fn vcvtph2ps<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    use polyisa_sem::{F16, F32};
    let dst = reg_x(d);
    let s = rx(b, ea, if d.vex_l { 128 } else { 64 })?;
    let n = if d.vex_l { 8 } else { 4 };
    let mut lo = b.konst::<W128>(0);
    let mut hi = b.konst::<W128>(0);
    for i in 0..n {
        let l = lane128(b, s, i * 16, 16);
        let h: B::V<W16> = b.trunc::<W128, W16>(l);
        let f = b.trunc::<W16, F16>(h);
        let g = b.fcvt_ff::<F16, F32>(f, 0);
        let w = b.trunc::<F32, W32>(g);
        let w128 = b.zext::<W32, W128>(w);
        if i < 4 {
            lo = put_lane128(b, lo, w128, i * 32, 32);
        } else {
            hi = put_lane128(b, hi, w128, (i - 4) * 32, 32);
        }
    }
    b.set(sem::xmm_ref(dst), lo);
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VCVTPS2PH xmm/m64|m128, xmm/ymm, imm8。単精度を半精度へ縮める。
/// 丸めは imm8[1:0]（x86 RC）、imm8[2]=1 なら MXCSR.RC を使う。
/// 宛先は Ev（VEX.128 では xmm/m64、VEX.256 では xmm/m128）。
pub fn vcvtps2ph<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    use polyisa_sem::{F16, F32};
    // SDM Table 5-12: imm8[1:0]=RC、imm8[2]=1 で MXCSR.RC を使う。
    // imm8[7:3] は無視。
    let (mx, rm) = if d.imm & 0x04 != 0 {
        (Some(b.get::<W32>(sem::mxcsr_ref())), 0)
    } else {
        (None, x86_rm(d.imm & 3))
    };
    let src = reg_x(d);
    let n = if d.vex_l { 8 } else { 4 };
    let mut out = b.konst::<W128>(0);
    for i in 0..n {
        let chunk: B::V<W128> = if i < 4 {
            b.get(sem::xmm_ref(src))
        } else {
            b.get(sem::ymm_hi_ref(src))
        };
        let l = lane128(b, chunk, (i % 4) * 32, 32);
        let w: B::V<W32> = b.trunc::<W128, W32>(l);
        let f = b.trunc::<W32, F32>(w);
        let g = cvtps2ph_one(b, f, mx, rm);
        let h = b.trunc::<F16, W16>(g);
        let h128 = b.zext::<W16, W128>(h);
        out = put_lane128(b, out, h128, i * 16, 16);
    }
    wx(b, ea, if d.vex_l { 128 } else { 64 }, out)?;
    if let Rm::Reg(g) = ea {
        let z = b.konst::<W128>(0);
        b.set(sem::ymm_hi_ref(Xmm(g.0)), z);
        sem::clear_zmm_hi(b, (Xmm(g.0)).0);
    }
    Ok(())
}
