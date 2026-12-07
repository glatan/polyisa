// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MMX・3DNow!・64 ビット MMX 拡張命令（`mint`・`dnow`・`emms`・`pshufb64` 等）の意味論である。

use polyisa_sem::{Backend, Cmp, F32, Flow, W8, W16, W32, W64, W128, Width};

use super::sse_avx_fp::{RM_RNE, RM_RTZ};
use super::sse_avx_int::{Iop, Psh, iop_op, sat_add_s, sat_sub_s};
use super::sse_avx_move::{k0, lane128, nez, put_lane128, reg_x, rx};
use crate::MapDec;
use crate::decode::{self, Rm};
use crate::sem::{self, Gpr, eflags_ref, pick};

/// ModRM.reg の MMX 番号。
fn reg_m(d: &MapDec) -> usize {
    (decode::reg(d).0 & 7) as usize
}

/// ModRM.r/m がレジスタ形のときの MMX 番号（mod=11 でのみ使う）。
fn rm_m(d: &MapDec) -> usize {
    (decode::rm_reg(d).0 & 7) as usize
}

/// mm/m64 を読む。
fn rq<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>) -> Result<B::V<W64>, B::Exit> {
    match ea {
        Rm::Reg(g) => Ok(b.get(sem::st_sig_ref((g.0 & 7) as usize))),
        Rm::Mem { a, .. } => b.load::<W64>(*a, sem::DATA_READ),
    }
}

/// 64 ビット値の `at` ビットから `bits` 幅を取り出してゼロ拡張する。
fn lane64<B: Backend>(b: &mut B, v: B::V<W64>, at: u32, bits: u32) -> B::V<W64> {
    let sh = b.konst::<W64>(u64::from(at));
    let shifted = b.shr_l::<W64>(v, sh);
    let mask = b.konst::<W64>((1u64 << bits) - 1);
    b.and::<W64>(shifted, mask)
}

/// `dst` の `at` ビットから `bits` 幅を `v` の下位で置き換える。
fn put_lane64<B: Backend>(
    b: &mut B,
    dst: B::V<W64>,
    v: B::V<W64>,
    at: u32,
    bits: u32,
) -> B::V<W64> {
    let mask = b.konst::<W64>((1u64 << bits) - 1);
    let lo = b.and::<W64>(v, mask);
    let sh = b.konst::<W64>(u64::from(at));
    let part = b.shl::<W64>(lo, sh);
    let hole = b.shl::<W64>(mask, sh);
    let nhole = b.not::<W64>(hole);
    let keep = b.and::<W64>(dst, nhole);
    b.or::<W64>(keep, part)
}

/// パック整数の要素ごとの演算の MMX 形（`lane_bin` の 64 ビット版）。
fn lane_bin64<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    mut f: impl FnMut(&mut B, B::V<W>, B::V<W>) -> B::V<W>,
) -> Result<(), B::Exit> {
    let dst = reg_m(d);
    let a: B::V<W64> = b.get(sem::st_sig_ref(dst));
    let c = rq(b, ea)?;
    let mut acc = b.konst::<W64>(0);
    let n = 64 / W::BITS;
    for i in 0..n {
        let al = lane64(b, a, i * W::BITS, W::BITS);
        let cl = lane64(b, c, i * W::BITS, W::BITS);
        let a_w: B::V<W> = b.trunc::<W64, W>(al);
        let c_w: B::V<W> = b.trunc::<W64, W>(cl);
        let r = f(b, a_w, c_w);
        let r64 = b.zext::<W, W64>(r);
        acc = put_lane64(b, acc, r64, i * W::BITS, W::BITS);
    }
    b.set(sem::st_sig_ref(dst), acc);
    Ok(())
}

/// `pint` の MMX 形。PADD/PSUB/PMULLW/飽和/平均/min/max/PCMPEQ/PCMPGT。
pub fn mint<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    kind: Iop,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    lane_bin64::<B, W>(b, d, ea, |b, a, c| iop_op::<B, W>(b, kind, a, c))
}

/// PAND/PANDN/POR/PXOR の MMX 形（64 ビット全体の論理）。
pub fn mlogic<B: Backend>(
    b: &mut B,
    kind: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_m(d);
    let a: B::V<W64> = b.get(sem::st_sig_ref(dst));
    let c = rq(b, ea)?;
    let v = match kind {
        0 => b.and::<W64>(a, c),
        1 => {
            let na = b.not::<W64>(a);
            b.and::<W64>(na, c)
        }
        2 => b.or::<W64>(a, c),
        _ => b.xor::<W64>(a, c),
    };
    b.set(sem::st_sig_ref(dst), v);
    Ok(())
}

/// PUNPCKL*/PUNPCKH* の MMX 形。`bits` は要素幅（8/16/32）。
/// 64 ビットの下半分（high なら上半分）を交互に詰める。
pub fn mpunpck<B: Backend>(
    b: &mut B,
    bits: u32,
    high: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_m(d);
    let a: B::V<W64> = b.get(sem::st_sig_ref(dst));
    let c = rq(b, ea)?;
    let half = 32 / bits;
    let base = if high { half } else { 0 };
    let mut acc = b.konst::<W64>(0);
    for i in 0..half {
        let al = lane64(b, a, (base + i) * bits, bits);
        let cl = lane64(b, c, (base + i) * bits, bits);
        acc = put_lane64(b, acc, al, (2 * i) * bits, bits);
        acc = put_lane64(b, acc, cl, (2 * i + 1) * bits, bits);
    }
    b.set(sem::st_sig_ref(dst), acc);
    Ok(())
}

/// PACKSSWB/W の MMX 形。`W` 要素を半分の幅に飽和変換して詰める
/// （dst が下位、src が上位）。`unsig` は packuswb（出力が符号なし飽和、
/// 入力は符号付き読み）。
pub fn mpack<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    unsig: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_m(d);
    let a: B::V<W64> = b.get(sem::st_sig_ref(dst));
    let c = rq(b, ea)?;
    let mut acc = b.konst::<W64>(0);
    let n = 64 / W::BITS;
    let (lo, hi) = if unsig {
        (0u128, (1u128 << (W::BITS / 2)) - 1)
    } else {
        let h = W::BITS / 2;
        let mag = 1u128 << (h - 1);
        ((1u128 << W::BITS) - mag, mag - 1)
    };
    for (src_i, s) in [a, c].into_iter().enumerate() {
        for i in 0..n {
            let l = lane64(b, s, i * W::BITS, W::BITS);
            let v: B::V<W> = b.trunc::<W64, W>(l);
            let klo = b.konst::<W>(W::from_u128(lo));
            let khi = b.konst::<W>(W::from_u128(hi));
            let under = b.cmp::<W>(Cmp::LtS, v, klo);
            let over = b.cmp::<W>(Cmp::GtS, v, khi);
            let r = b.select::<W>(under, klo, v);
            let r = b.select::<W>(over, khi, r);
            let r64 = b.zext::<W, W64>(r);
            acc = put_lane64(
                b,
                acc,
                r64,
                (src_i as u32 * n + i) * (W::BITS / 2),
                W::BITS / 2,
            );
        }
    }
    b.set(sem::st_sig_ref(dst), acc);
    Ok(())
}

/// PSRL/PSRA/PSLL の MMX 形。
fn mshift_impl<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    dir: Psh,
    cnt: B::V<W64>,
    dst: usize,
) -> Flow<B> {
    let a: B::V<W64> = b.get(sem::st_sig_ref(dst));
    // カウントが幅以上なら結果は 0（PSRA は符号拡張）。
    let bits_k = b.konst::<W64>(u64::from(W::BITS));
    let over = b.cmp::<W64>(Cmp::GeU, cnt, bits_k);
    let cnt_w: B::V<W> = b.trunc::<W64, W>(cnt);
    let mut acc = b.konst::<W64>(0);
    let n = 64 / W::BITS;
    for i in 0..n {
        let al = lane64(b, a, i * W::BITS, W::BITS);
        let a_w: B::V<W> = b.trunc::<W64, W>(al);
        let r = match dir {
            Psh::L => b.shl::<W>(a_w, cnt_w),
            Psh::A => b.shr_a::<W>(a_w, cnt_w),
            Psh::R => b.shr_l::<W>(a_w, cnt_w),
        };
        let r = if matches!(dir, Psh::A) {
            let sign_sh = b.konst::<W>(W::from_u128((W::BITS - 1) as u128));
            let sg = b.shr_l::<W>(a_w, sign_sh);
            let wz2 = b.konst::<W>(W::from_u128(0));
            let neg = b.cmp::<W>(Cmp::Ne, sg, wz2);
            let ones = b.konst::<W>(W::from_u128((1u128 << W::BITS) - 1));
            let z = b.konst::<W>(W::from_u128(0));
            let ext = b.select::<W>(neg, ones, z);
            b.select::<W>(over, ext, r)
        } else {
            let z = b.konst::<W>(W::from_u128(0));
            b.select::<W>(over, z, r)
        };
        let r64 = b.zext::<W, W64>(r);
        acc = put_lane64(b, acc, r64, i * W::BITS, W::BITS);
    }
    b.set(sem::st_sig_ref(dst), acc);
    Ok(())
}

/// 2 被演算子形（mm, mm/m64）：dst は ModRM.reg、カウントは被演算子全体。
pub fn mshift<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    dir: Psh,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Flow<B> {
    let cnt = rq(b, ea)?;
    mshift_impl::<B, W>(b, dir, cnt, reg_m(d))
}

/// グループ即値形（mm, imm8）：dst は ModRM.r/m。
pub fn mshift_i<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    dir: Psh,
    imm: u8,
    d: &MapDec,
) -> Flow<B> {
    let c = b.konst::<W64>(u64::from(imm));
    mshift_impl::<B, W>(b, dir, c, rm_m(d))
}

/// PSHUFW。4 つの word を imm の 2 ビットずつで並べ替える。
pub fn mshufw<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let s = rq(b, ea)?;
    let mut acc = b.konst::<W64>(0);
    for i in 0..4u32 {
        let sel = u32::from((imm >> (2 * i)) & 3);
        let l = lane64(b, s, sel * 16, 16);
        acc = put_lane64(b, acc, l, i * 16, 16);
    }
    b.set(sem::st_sig_ref(reg_m(d)), acc);
    Ok(())
}

/// PMULHW/PMULHUW。16×16→32 の上位 16（`unsigned` は符号なし掛け）。
pub fn mmulh<B: Backend>(
    b: &mut B,
    unsigned: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_m(d);
    let a: B::V<W64> = b.get(sem::st_sig_ref(dst));
    let c = rq(b, ea)?;
    let mut acc = b.konst::<W64>(0);
    for i in 0..4u32 {
        let al = lane64(b, a, i * 16, 16);
        let cl = lane64(b, c, i * 16, 16);
        let a16: B::V<W16> = b.trunc::<W64, W16>(al);
        let c16: B::V<W16> = b.trunc::<W64, W16>(cl);
        let av = if unsigned {
            b.zext::<W16, W32>(a16)
        } else {
            b.sext::<W16, W32>(a16)
        };
        let cv = if unsigned {
            b.zext::<W16, W32>(c16)
        } else {
            b.sext::<W16, W32>(c16)
        };
        let p = b.mul::<W32>(av, cv);
        let sh = b.konst::<W32>(16);
        let hi = b.shr_l::<W32>(p, sh);
        let hi64 = b.zext::<W32, W64>(hi);
        acc = put_lane64(b, acc, hi64, i * 16, 16);
    }
    b.set(sem::st_sig_ref(dst), acc);
    Ok(())
}

/// PMADDWD。隣接 s16 ペア同士の積の和を s32 にする。
pub fn mmaddwd<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_m(d);
    let a: B::V<W64> = b.get(sem::st_sig_ref(dst));
    let c = rq(b, ea)?;
    let mut acc = b.konst::<W64>(0);
    for i in 0..2u32 {
        let mut sum = b.konst::<W32>(0);
        for j in 0..2u32 {
            let al = lane64(b, a, (2 * i + j) * 16, 16);
            let cl = lane64(b, c, (2 * i + j) * 16, 16);
            let a16: B::V<W16> = b.trunc::<W64, W16>(al);
            let c16: B::V<W16> = b.trunc::<W64, W16>(cl);
            let av = b.sext::<W16, W32>(a16);
            let cv = b.sext::<W16, W32>(c16);
            let p = b.mul::<W32>(av, cv);
            sum = b.add::<W32>(sum, p);
        }
        let s64 = b.zext::<W32, W64>(sum);
        acc = put_lane64(b, acc, s64, i * 32, 32);
    }
    b.set(sem::st_sig_ref(dst), acc);
    Ok(())
}

/// PMULUDQ（MMX 形）。下位 u32 同士の積がそのまま 64 ビットの結果。
pub fn mmuludq<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let a: B::V<W64> = b.get(sem::st_sig_ref(reg_m(d)));
    let c = rq(b, ea)?;
    let a32: B::V<W32> = b.trunc::<W64, W32>(a);
    let c32: B::V<W32> = b.trunc::<W64, W32>(c);
    let av = b.zext::<W32, W64>(a32);
    let cv = b.zext::<W32, W64>(c32);
    let p = b.mul::<W64>(av, cv);
    b.set(sem::st_sig_ref(reg_m(d)), p);
    Ok(())
}

/// PSADBW。8 バイトの絶対差の和を下位 16 ビットへ（上位は 0）。
pub fn msadbw<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let a: B::V<W64> = b.get(sem::st_sig_ref(reg_m(d)));
    let c = rq(b, ea)?;
    let mut acc = b.konst::<W64>(0);
    for i in 0..8u32 {
        let al = lane64(b, a, i * 8, 8);
        let cl = lane64(b, c, i * 8, 8);
        let lt = b.cmp::<W64>(Cmp::LtU, al, cl);
        let d1 = b.sub::<W64>(al, cl);
        let d2 = b.sub::<W64>(cl, al);
        let diff = b.select::<W64>(lt, d2, d1);
        acc = b.add::<W64>(acc, diff);
    }
    b.set(sem::st_sig_ref(reg_m(d)), acc);
    Ok(())
}

/// MOVD/MOVQ mm, r/m。`w` が 64 なら movq、さもなくば movd（ゼロ拡張）。
pub fn movd_pv_ev<B: Backend>(
    b: &mut B,
    w: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let v = if w == 64 {
        decode::rd::<B, W64>(b, ea, d)?
    } else {
        let v32: B::V<W32> = decode::rd::<B, W32>(b, ea, d)?;
        b.zext::<W32, W64>(v32)
    };
    b.set(sem::st_sig_ref(reg_m(d)), v);
    Ok(())
}

/// MOVD/MOVQ r/m, mm。`w` が 64 なら 64 ビット、さもなくば下位 32。
pub fn movd_ev_pv<B: Backend>(
    b: &mut B,
    w: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let v: B::V<W64> = b.get(sem::st_sig_ref(reg_m(d)));
    if w == 64 {
        decode::wr::<B, W64>(b, ea, d, v)
    } else {
        let v32: B::V<W32> = b.trunc::<W64, W32>(v);
        decode::wr::<B, W32>(b, ea, d, v32)
    }
}

/// MOVQ mm, mm/m64。
pub fn movq_pv_qv<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let v = rq(b, ea)?;
    b.set(sem::st_sig_ref(reg_m(d)), v);
    Ok(())
}

/// MOVQ mm/m64, mm（MOVNTQ も同じ経路。nt ヒントは効果なし）。
pub fn movq_qv_pv<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let v: B::V<W64> = b.get(sem::st_sig_ref(reg_m(d)));
    match ea {
        Rm::Reg(g) => {
            b.set(sem::st_sig_ref((g.0 & 7) as usize), v);
            Ok(())
        }
        Rm::Mem { a, .. } => b.store::<W64>(*a, v, sem::DATA_WRITE),
    }
}

/// CVTPI2PS xmm, mm/m64。2 個の s32 を f32 にして下位 64 へ
/// 書く。上位 64 は従来値のまま。
pub fn cvtpi2ps<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let v = rq(b, ea)?;
    let mut conv = b.konst::<W64>(0);
    for i in 0..2u32 {
        let l = lane64(b, v, i * 32, 32);
        let x = b.trunc::<W64, W32>(l);
        let f = b.fcvt_from_s32::<polyisa_sem::F32>(x, RM_RNE);
        let bits = b.trunc::<polyisa_sem::F32, W32>(f);
        let z = b.zext::<W32, W64>(bits);
        conv = put_lane64(b, conv, z, i * 32, 32);
    }
    let old: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let conv128 = b.zext::<W64, W128>(conv);
    let out = put_lane128(b, old, conv128, 0, 64);
    b.set(sem::xmm_ref(reg_x(d)), out);
    Ok(())
}

/// CVTPI2PD xmm, mm/m64。2 個の s32 を f64 にして xmm 全体へ書く。
pub fn cvtpi2pd<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let v = rq(b, ea)?;
    let mut out = b.konst::<W128>(0);
    for i in 0..2u32 {
        let l = lane64(b, v, i * 32, 32);
        let x = b.trunc::<W64, W32>(l);
        let f = b.fcvt_from_s32::<polyisa_sem::F64>(x, RM_RNE);
        let bits = b.trunc::<polyisa_sem::F64, W64>(f);
        let z = b.zext::<W64, W128>(bits);
        out = put_lane128(b, out, z, i * 64, 64);
    }
    b.set(sem::xmm_ref(reg_x(d)), out);
    Ok(())
}

/// CVTPS2PI/CVTTPS2PI mm, xmm/m64。下位 2 個の f32 を s32 にする。
pub fn cvtps2pi<B: Backend>(
    b: &mut B,
    trunc: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let v128 = rx(b, ea, 64)?;
    let mut out = b.konst::<W64>(0);
    let rm = if trunc { RM_RTZ } else { RM_RNE };
    for i in 0..2u32 {
        let l = lane128(b, v128, i * 32, 32);
        let bits = b.trunc::<W128, W32>(l);
        let f = b.trunc::<W32, polyisa_sem::F32>(bits);
        let x = b.fcvt_s32::<polyisa_sem::F32>(f, rm);
        let z = b.zext::<W32, W64>(x);
        out = put_lane64(b, out, z, i * 32, 32);
    }
    b.set(sem::st_sig_ref(reg_m(d)), out);
    Ok(())
}

/// CVTPD2PI/CVTTPD2PI mm, xmm/m128。2 個の f64 を s32 にする。
pub fn cvtpd2pi<B: Backend>(
    b: &mut B,
    trunc: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let v128 = rx(b, ea, 128)?;
    let mut out = b.konst::<W64>(0);
    let rm = if trunc { RM_RTZ } else { RM_RNE };
    for i in 0..2u32 {
        let l = lane128(b, v128, i * 64, 64);
        let bits = b.trunc::<W128, W64>(l);
        let f = b.trunc::<W64, polyisa_sem::F64>(bits);
        let x = b.fcvt_s32::<polyisa_sem::F64>(f, rm);
        let z = b.zext::<W32, W64>(x);
        out = put_lane64(b, out, z, i * 32, 32);
    }
    b.set(sem::st_sig_ref(reg_m(d)), out);
    Ok(())
}

/// MOVDQ2Q mm, xmm。xmm の下位 64 ビットを mm へ写す。
pub fn movdq2q<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let x = rx(b, ea, 128)?;
    let v = lane128(b, x, 0, 64);
    let v64 = b.trunc::<W128, W64>(v);
    b.set(sem::st_sig_ref(reg_m(d)), v64);
    Ok(())
}

/// MOVQ2DQ xmm, mm。mm を下位 64 ビットへ写し上位を 0 にする。
pub fn movq2dq<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let v = rq(b, ea)?;
    let out = b.zext::<W64, W128>(v);
    b.set(sem::xmm_ref(reg_x(d)), out);
    Ok(())
}

/// PINSRW mm, r32/m16, imm8。imm の下位 2 ビットの word を置き換える。
pub fn mpinsrw<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_m(d);
    let a: B::V<W64> = b.get(sem::st_sig_ref(dst));
    let w16: B::V<W16> = decode::rd16(b, ea)?;
    let w64 = b.zext::<W16, W64>(w16);
    let v = put_lane64(b, a, w64, u32::from(imm & 3) * 16, 16);
    b.set(sem::st_sig_ref(dst), v);
    Ok(())
}

/// PEXTRW r, mm, imm8。imm の下位 2 ビットの word を GPR に書く。
pub fn mpextrw<B: Backend>(
    b: &mut B,
    imm: u8,
    ea: &Rm<B::V<W64>>,
    dst: Gpr,
) -> Result<(), B::Exit> {
    let s = rq(b, ea)?;
    let l = lane64(b, s, u32::from(imm & 3) * 16, 16);
    let l16: B::V<W16> = b.trunc::<W64, W16>(l);
    let v = b.zext::<W16, W64>(l16);
    sem::write64(b, dst, v);
    Ok(())
}

/// PMOVMSKB（MMX 形）。8 バイトの符号ビットを 8 ビットに集める。
pub fn mmovmskb<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, dst: Gpr) -> Result<(), B::Exit> {
    let s = rq(b, ea)?;
    let mut acc = b.konst::<W64>(0);
    for i in 0..8u32 {
        let l = lane64(b, s, i * 8 + 7, 1);
        let sh = b.konst::<W64>(u64::from(i));
        let placed = b.shl::<W64>(l, sh);
        acc = b.or::<W64>(acc, placed);
    }
    sem::write64(b, dst, acc);
    Ok(())
}

/// MASKMOVQ。マスク mm の各バイトの MSB が立つ要素だけ
/// データ mm を DS:(E)DI へ書く。
pub fn maskmovq<B: Backend>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    seg: u64,
) -> Result<(), B::Exit> {
    let src: B::V<W64> = b.get(sem::st_sig_ref(reg_m(d)));
    let mask = rq(b, ea)?;
    let src128: B::V<W128> = b.zext::<W64, W128>(src);
    let mask128: B::V<W128> = b.zext::<W64, W128>(mask);
    maskmov_store(b, d, seg, src128, mask128, 8)
}

/// MASKMOVDQU（66 0F F7）。xmm のマスク上位ビットで選択した
/// バイトを DS:(E)DI に書き込む（16 バイト）。
pub fn maskmovdqu<B: Backend>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    seg: u64,
) -> Result<(), B::Exit> {
    let src: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let mask = rx(b, ea, 128)?;
    maskmov_store(b, d, seg, src, mask, 16)
}

/// マスク付きバイト列を DS:(E)DI に書き込む共有部。
fn maskmov_store<B: Backend>(
    b: &mut B,
    d: &MapDec,
    seg: u64,
    src: B::V<W128>,
    mask: B::V<W128>,
    n: u32,
) -> Result<(), B::Exit> {
    let di = sem::read64(b, Gpr(7));
    // (E)DI はアドレスサイズで折り返してから DS 基底を足す。
    let off = match d.asize {
        16 => {
            let m16 = b.konst::<W64>(0xffff);
            b.and::<W64>(di, m16)
        }
        32 => {
            let m32 = b.konst::<W64>(0xffff_ffff);
            b.and::<W64>(di, m32)
        }
        _ => di,
    };
    let sb = b.konst::<W64>(seg);
    let base = b.add::<W64>(off, sb);
    for i in 0..n {
        let m = lane128(b, mask, i * 8 + 7, 1);
        let m8: B::V<W8> = b.trunc::<W128, W8>(m);
        let z8 = b.konst::<W8>(0);
        let en = b.cmp::<W8>(Cmp::Ne, m8, z8);
        let byte = lane128(b, src, i * 8, 8);
        let b8: B::V<W8> = b.trunc::<W128, W8>(byte);
        let koff = b.konst::<W64>(u64::from(i));
        let a = b.add::<W64>(base, koff);
        b.if_then(en, |b| b.store::<W8>(a, b8, sem::DATA_WRITE))?;
    }
    Ok(())
}

/// EMMS。全 x87 タグを empty にする。
pub fn emms<B: Backend>(b: &mut B) -> Flow<B> {
    let empty_tags = b.konst::<W16>(0xffff);
    b.set(sem::ftw_ref(), empty_tags);
    Ok(())
}

/// W64 中の `i` 番目の 32 ビットを f32 として取り出す。
fn flane32_64<B: Backend>(b: &mut B, v: B::V<W64>, i: u32) -> B::V<F32> {
    let l = lane64(b, v, i * 32, 32);
    let w: B::V<W32> = b.trunc::<W64, W32>(l);
    b.trunc::<W32, F32>(w)
}

/// f32 を `dst`（W64）のレーン `i` へ書く。
fn put_flane32_64<B: Backend>(b: &mut B, dst: B::V<W64>, v: B::V<F32>, i: u32) -> B::V<W64> {
    let w: B::V<W32> = b.trunc::<F32, W32>(v);
    let w64 = b.zext::<W32, W64>(w);
    put_lane64(b, dst, w64, i * 32, 32)
}

/// W32 の符号比較で `lo`/`hi` に飽和させる。
fn clamp_w32<B: Backend>(b: &mut B, v: B::V<W32>, lo: u32, hi: u32) -> B::V<W32> {
    let hv = b.konst::<W32>(hi);
    let ge_hi = b.cmp::<W32>(Cmp::GtS, v, hv);
    let lv = b.konst::<W32>(lo);
    let lt_lo = b.cmp::<W32>(Cmp::LtS, v, lv);
    let t = b.select::<W32>(ge_hi, hv, v);
    b.select::<W32>(lt_lo, lv, t)
}

/// 3DNow! の操作種別。
#[derive(Clone, Copy)]
pub enum Dop {
    /// レーンごとの二項演算。Subr は c-a。
    Add,
    Sub,
    Subr,
    Mul,
    Min,
    Max,
    /// 比較（成立で全 1、さもなければ 0）。
    CmpEq,
    CmpGe,
    CmpGt,
    /// 横方向の累積。dst 側を畳んで下位、src 側を畳んで
    /// 上位に置く。Acc は両側が加算、Nacc は両側が
    /// lo-hi、Pnacc は dst 側が lo-hi・src 側が加算。
    Acc,
    Nacc,
    Pnacc,
    /// レーン交換（src のみ）。
    Swap,
    /// 逆数系。近似命令は正確値で代用。
    Rcp,
    Rsqrt,
    /// Newton-Raphson の第 1 補正。RcpIt1 は 2-a*c、
    /// RsqrtIt1 は (3-a*c)/2、RcpIt2 は最終乗算 a*c。
    RcpIt1,
    RsqrtIt1,
    RcpIt2,
    /// 変換。F2* は f32→符号付き整数（切り捨て・飽和）、
    /// I2* は符号付き整数→f32。
    F2Id,
    F2Iw,
    I2Fd,
    I2Fw,
    /// PAVGUSB（バイトの丸め付き平均）と PMULHRW
    /// （符号付きワード乗算の上位+丸め）。
    AvgUsb,
    MulHrw,
}

/// 3DNow! の共通実装。dst = mm（ModRM.reg）、src = mm/m64。
pub fn dnow<B: Backend>(b: &mut B, op: Dop, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    use polyisa_sem::F32;
    let dst = reg_m(d);
    let a: B::V<W64> = b.get(sem::st_sig_ref(dst));
    let c = rq(b, ea)?;
    let mut acc = b.konst::<W64>(0);
    match op {
        Dop::Acc | Dop::Nacc | Dop::Pnacc => {
            let a0 = flane32_64(b, a, 0);
            let a1 = flane32_64(b, a, 1);
            let c0 = flane32_64(b, c, 0);
            let c1 = flane32_64(b, c, 1);
            // dst（第 1 オペランド）側を畳んで下位に置く:
            // Acc は加算、Nacc/Pnacc は lo-hi。
            let lo = if matches!(op, Dop::Acc) {
                b.fadd::<F32>(a0, a1)
            } else {
                b.fsub::<F32>(a0, a1)
            };
            // src（第 2 オペランド）側を畳んで上位に置く:
            // Nacc は lo-hi、Acc/Pnacc は加算。
            let hi = if matches!(op, Dop::Nacc) {
                b.fsub::<F32>(c0, c1)
            } else {
                b.fadd::<F32>(c0, c1)
            };
            acc = put_flane32_64(b, acc, lo, 0);
            acc = put_flane32_64(b, acc, hi, 1);
        }
        Dop::Swap => {
            let c0 = flane32_64(b, c, 0);
            let c1 = flane32_64(b, c, 1);
            acc = put_flane32_64(b, acc, c1, 0);
            acc = put_flane32_64(b, acc, c0, 1);
        }
        Dop::CmpEq | Dop::CmpGe | Dop::CmpGt => {
            let ones = b.konst::<W32>(0xffff_ffff);
            let zero = b.konst::<W32>(0);
            for i in 0..2 {
                let af = flane32_64(b, a, i);
                let cf = flane32_64(b, c, i);
                let hit = match op {
                    Dop::CmpEq => b.feq::<F32>(af, cf),
                    Dop::CmpGe => b.fle::<F32>(cf, af),
                    _ => b.flt::<F32>(cf, af),
                };
                let w = b.select::<W32>(hit, ones, zero);
                let w64 = b.zext::<W32, W64>(w);
                acc = put_lane64(b, acc, w64, i * 32, 32);
            }
        }
        Dop::F2Id => {
            for i in 0..2 {
                let af = flane32_64(b, c, i);
                let w: B::V<W32> = b.fcvt_s32::<F32>(af, RM_RTZ);
                let w64 = b.zext::<W32, W64>(w);
                acc = put_lane64(b, acc, w64, i * 32, 32);
            }
        }
        Dop::F2Iw => {
            for i in 0..2 {
                let af = flane32_64(b, c, i);
                let w: B::V<W32> = b.fcvt_s32::<F32>(af, RM_RTZ);
                let w = clamp_w32(b, w, 0xffff_8000, 0x0000_7fff);
                let w64 = b.zext::<W32, W64>(w);
                acc = put_lane64(b, acc, w64, i * 32, 32);
            }
        }
        Dop::I2Fd => {
            for i in 0..2 {
                let l = lane64(b, c, i * 32, 32);
                let w: B::V<W32> = b.trunc::<W64, W32>(l);
                let f = b.fcvt_from_s32::<F32>(w, RM_RNE);
                acc = put_flane32_64(b, acc, f, i);
            }
        }
        Dop::I2Fw => {
            for i in 0..2 {
                let l = lane64(b, c, i * 32, 16);
                let w16: B::V<W16> = b.trunc::<W64, W16>(l);
                let w: B::V<W32> = b.sext::<W16, W32>(w16);
                let f = b.fcvt_from_s32::<F32>(w, RM_RNE);
                acc = put_flane32_64(b, acc, f, i);
            }
        }
        Dop::AvgUsb => {
            for i in 0..8 {
                let al64 = lane64(b, a, i * 8, 8);
                let cl64 = lane64(b, c, i * 8, 8);
                let al = b.trunc::<W64, W32>(al64);
                let cl = b.trunc::<W64, W32>(cl64);
                let one = b.konst::<W32>(1);
                let s = b.add::<W32>(al, cl);
                let s = b.add::<W32>(s, one);
                let r = b.shr_l::<W32>(s, one);
                let r64 = b.zext::<W32, W64>(r);
                acc = put_lane64(b, acc, r64, i * 8, 8);
            }
        }
        Dop::MulHrw => {
            for i in 0..4 {
                let al64 = lane64(b, a, i * 16, 16);
                let cl64 = lane64(b, c, i * 16, 16);
                let al: B::V<W16> = b.trunc::<W64, W16>(al64);
                let cl: B::V<W16> = b.trunc::<W64, W16>(cl64);
                let a32 = b.sext::<W16, W32>(al);
                let c32 = b.sext::<W16, W32>(cl);
                let p = b.mul::<W32>(a32, c32);
                let rnd = b.konst::<W32>(0x8000);
                let p = b.add::<W32>(p, rnd);
                let sh = b.konst::<W32>(16);
                let r = b.shr_a::<W32>(p, sh);
                let r64 = b.zext::<W32, W64>(r);
                acc = put_lane64(b, acc, r64, i * 16, 16);
            }
        }
        // 残りは全てレーンごとの f32 演算。
        _ => {
            for i in 0..2 {
                let af = flane32_64(b, a, i);
                let cf = flane32_64(b, c, i);
                let rf = match op {
                    Dop::Add => b.fadd::<F32>(af, cf),
                    Dop::Sub => b.fsub::<F32>(af, cf),
                    Dop::Subr => b.fsub::<F32>(cf, af),
                    Dop::Mul => b.fmul::<F32>(af, cf),
                    Dop::Min => b.fmin::<F32>(af, cf),
                    Dop::Max => b.fmax::<F32>(af, cf),
                    Dop::Rcp => {
                        let one = b.konst::<F32>(0x3f80_0000);
                        b.fdiv::<F32>(one, cf)
                    }
                    Dop::Rsqrt => {
                        let one = b.konst::<F32>(0x3f80_0000);
                        let sq = b.fsqrt::<F32>(cf);
                        b.fdiv::<F32>(one, sq)
                    }
                    Dop::RcpIt1 => {
                        let two = b.konst::<F32>(0x4000_0000);
                        let p = b.fmul::<F32>(af, cf);
                        b.fsub::<F32>(two, p)
                    }
                    Dop::RsqrtIt1 => {
                        let three = b.konst::<F32>(0x4040_0000);
                        let two = b.konst::<F32>(0x4000_0000);
                        let p = b.fmul::<F32>(af, cf);
                        let s = b.fsub::<F32>(three, p);
                        b.fdiv::<F32>(s, two)
                    }
                    // RcpIt2 は近似値と補正係数の最終乗算。
                    _ => b.fmul::<F32>(af, cf),
                };
                acc = put_flane32_64(b, acc, rf, i);
            }
        }
    }
    b.set(sem::st_sig_ref(dst), acc);
    Ok(())
}

/// FEMMS。MMX 状態の解放（EMMS と同じく全 x87 tag を empty にする）。
pub fn femms<B: Backend>(b: &mut B) -> Flow<B> {
    emms(b)
}

/// EMMS 以外の MMX 命令が成功したときの x87 状態遷移。
/// SDM Vol.1 Chapter 9/10: TOP=0、全 tag は valid。MMX レジスタへの
/// 書き込みでは、対応する x87 80 ビットレジスタの上位 16 ビットが
/// 全 1 になる。
pub fn mmx_entry<B: Backend>(b: &mut B) {
    let z16 = b.konst::<W16>(0);
    b.set(sem::top_ref(), z16);
    b.set(sem::ftw_ref(), z16);
}

/// MMX レジスタ write に伴う exponent/sign 部の更新。
pub fn mmx_written<B: Backend>(b: &mut B, slot: usize) {
    let ones = b.konst::<W16>(0xffff);
    b.set(sem::st_exp_ref(slot), ones);
}

pub(super) fn cat64<B: Backend>(b: &mut B, lo: B::V<W64>, hi: B::V<W64>) -> B::V<W128> {
    let lo128 = b.zext::<W64, W128>(lo);
    let hi128 = b.zext::<W64, W128>(hi);
    let __h19 = b.konst::<W128>(64);
    let hi_sh = b.shl::<W128>(hi128, __h19);
    b.or::<W128>(lo128, hi_sh)
}

pub(super) fn cat32<B: Backend>(b: &mut B, lo: B::V<W32>, hi: B::V<W32>) -> B::V<W64> {
    let lo64 = b.zext::<W32, W64>(lo);
    let hi64 = b.zext::<W32, W64>(hi);
    let __h20 = b.konst::<W64>(32);
    let hi_sh = b.shl::<W64>(hi64, __h20);
    b.or::<W64>(lo64, hi_sh)
}

/// ZF を `eq` で置き換える。
pub(super) fn set_zf<B: Backend>(b: &mut B, eq: B::B) {
    let f: B::V<W32> = b.get(eflags_ref());
    let __h21 = b.konst::<W32>(!sem::FLAG_ZF);
    let kept = b.and::<W32>(f, __h21);
    let __h24 = pick(b, eq, sem::FLAG_ZF);
    let v = b.or::<W32>(kept, __h24);
    b.set(eflags_ref(), v);
}

/// PSHUFB の MMX 形。制御バイトの MSB が立つ位置は 0、下位 3 ビットで
/// シャッフルする。
pub fn pshufb64<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_m(d);
    let a: B::V<W64> = b.get(sem::st_sig_ref(dst));
    let c = rq(b, ea)?;
    let mut acc = b.konst::<W64>(0);
    for i in 0..8u32 {
        let ctrl = lane64(b, c, i * 8, 8);
        let c8: B::V<W8> = b.trunc::<W64, W8>(ctrl);
        let __h22 = b.konst::<W8>(0x07);
        let idx = b.and::<W8>(c8, __h22);
        let idx64 = b.zext::<W8, W64>(idx);
        let __h23 = b.konst::<W64>(3);
        let sh = b.shl::<W64>(idx64, __h23);
        let __h25 = b.shr_l::<W64>(a, sh);
        let __h24 = b.konst::<W64>(0xFF);
        let byte = b.and::<W64>(__h25, __h24);
        let __h26 = b.konst::<W8>(0x80);
        let msb = b.and::<W8>(c8, __h26);
        let kill = nez::<B, W8>(b, msb);
        let __h27 = b.konst::<W64>(0);
        let v = b.select::<W64>(kill, __h27, byte);
        acc = put_lane64(b, acc, v, i * 8, 8);
    }
    b.set(sem::st_sig_ref(dst), acc);
    Ok(())
}

/// PHADD/PHSUB の MMX 形。
pub fn phaddsub64<B: Backend, W: Width>(
    b: &mut B,
    sub: bool,
    sat: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_m(d);
    let a: B::V<W64> = b.get(sem::st_sig_ref(dst));
    let c = rq(b, ea)?;
    let bits = W::BITS;
    let half = 32 / bits;
    let mut acc = b.konst::<W64>(0);
    for (src_i, s) in [a, c].into_iter().enumerate() {
        for i in 0..half {
            let l0 = lane64(b, s, 2 * i * bits, bits);
            let l1 = lane64(b, s, (2 * i + 1) * bits, bits);
            let w0: B::V<W> = b.trunc::<W64, W>(l0);
            let w1: B::V<W> = b.trunc::<W64, W>(l1);
            let r = match (sub, sat) {
                (true, true) => sat_sub_s::<B, W>(b, w0, w1),
                (true, false) => b.sub::<W>(w0, w1),
                (false, true) => sat_add_s::<B, W>(b, w0, w1),
                (false, false) => b.add::<W>(w0, w1),
            };
            let r64 = b.zext::<W, W64>(r);
            acc = put_lane64(b, acc, r64, (src_i as u32 * half + i) * bits, bits);
        }
    }
    b.set(sem::st_sig_ref(dst), acc);
    Ok(())
}

/// PMADDUBSW の MMX 形。
pub fn pmaddubsw64<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_m(d);
    let a: B::V<W64> = b.get(sem::st_sig_ref(dst));
    let c = rq(b, ea)?;
    let mut acc = b.konst::<W64>(0);
    for i in 0..4u32 {
        let mut sum = k0::<B, W32>(b);
        for j in 0..2u32 {
            let at = i * 16 + j * 8;
            let al = lane64(b, a, at, 8);
            let cl = lane64(b, c, at, 8);
            let a8: B::V<W8> = b.trunc::<W64, W8>(al);
            let c8: B::V<W8> = b.trunc::<W64, W8>(cl);
            let ab = b.zext::<W8, W32>(a8);
            let cb = b.sext::<W8, W32>(c8);
            let p = b.mul::<W32>(ab, cb);
            sum = b.add::<W32>(sum, p);
        }
        let s16 = sat_s32_s16(b, sum);
        let s64 = b.zext::<W16, W64>(s16);
        acc = put_lane64(b, acc, s64, i * 16, 16);
    }
    b.set(sem::st_sig_ref(dst), acc);
    Ok(())
}

/// i32 を i16 飽和する。
fn sat_s32_s16<B: Backend>(b: &mut B, v: B::V<W32>) -> B::V<W16> {
    let kmax = b.konst::<W32>(0x7FFF);
    let kmin = b.konst::<W32>(0xFFFF_8000);
    let k16max = b.konst::<W32>(0x7FFF);
    let k16min = b.konst::<W32>(0x8000);
    let hi = b.cmp::<W32>(Cmp::GtS, v, kmax);
    let v = b.select::<W32>(hi, k16max, v);
    let lo = b.cmp::<W32>(Cmp::LtS, v, kmin);
    let v = b.select::<W32>(lo, k16min, v);
    b.trunc::<W32, W16>(v)
}

/// PMULHRSW の MMX 形。(a*c*2 + 0x8000) >> 16。
pub fn pmulhrsw64<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_m(d);
    let a: B::V<W64> = b.get(sem::st_sig_ref(dst));
    let c = rq(b, ea)?;
    let mut acc = b.konst::<W64>(0);
    for i in 0..4u32 {
        let al = lane64(b, a, i * 16, 16);
        let cl = lane64(b, c, i * 16, 16);
        let a16: B::V<W16> = b.trunc::<W64, W16>(al);
        let c16: B::V<W16> = b.trunc::<W64, W16>(cl);
        let a32 = b.sext::<W16, W32>(a16);
        let c32 = b.sext::<W16, W32>(c16);
        let p = b.mul::<W32>(a32, c32);
        let __h28 = b.konst::<W32>(1);
        let p2 = b.shl::<W32>(p, __h28);
        let __h29 = b.konst::<W32>(0x8000);
        let r = b.add::<W32>(p2, __h29);
        let __h30 = b.konst::<W32>(16);
        let r = b.shr_a::<W32>(r, __h30);
        let r16: B::V<W16> = b.trunc::<W32, W16>(r);
        let r64 = b.zext::<W16, W64>(r16);
        acc = put_lane64(b, acc, r64, i * 16, 16);
    }
    b.set(sem::st_sig_ref(dst), acc);
    Ok(())
}

/// PSIGN の MMX 形。c の符号で a を正・零・負にする。
pub fn psign64<B: Backend, W: Width>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    lane_bin64::<B, W>(b, d, ea, |b, a, c| {
        let z = k0::<B, W>(b);
        let neg = b.cmp::<W>(Cmp::LtS, c, z);
        let zero = b.cmp::<W>(Cmp::Eq, c, z);
        let nega = b.sub::<W>(z, a);
        let inner = b.select::<W>(zero, z, a);
        b.select::<W>(neg, nega, inner)
    })
}

/// PABS の MMX 形。
pub fn pabs64<B: Backend, W: Width>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    lane_bin64::<B, W>(b, d, ea, |b, _a, c| {
        let z = k0::<B, W>(b);
        let neg = b.cmp::<W>(Cmp::LtS, c, z);
        let negc = b.sub::<W>(z, c);
        b.select::<W>(neg, negc, c)
    })
}

/// PALIGNR の MMX 形。128 ビット連結の右シフトを 64 ビットで行う。
pub fn palignr64<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_m(d);
    let a: B::V<W64> = b.get(sem::st_sig_ref(dst));
    let c = rq(b, ea)?;
    let sh = u32::from(imm) * 8;
    let v = if sh == 0 {
        c
    } else if sh < 64 {
        let klo = b.konst::<W64>(u64::from(sh));
        let lo = b.shr_l::<W64>(c, klo);
        let khi = b.konst::<W64>(u64::from(64 - sh));
        let hi = b.shl::<W64>(a, khi);
        b.or::<W64>(lo, hi)
    } else if sh < 128 {
        let ksh = b.konst::<W64>(u64::from(sh - 64));
        b.shr_l::<W64>(a, ksh)
    } else {
        b.konst::<W64>(0)
    };
    b.set(sem::st_sig_ref(dst), v);
    Ok(())
}
