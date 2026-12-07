// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SSE/AVX/SSSE3/SSE4 のパック整数演算・シフト・文字列比較命令（`pint`・`pshift`・`vpdp`・`pxstr` 等）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64, W128};

use super::gpr_alu::{grd_w, gwr_w};
use super::sse_avx_move::{
    band32, bor32, eqz, k0, lane128, ltu_k, nez, put_lane128, reg_x, rm_x, rx, rx_hi, vvv_x, zext_b,
};
use crate::MapDec;
use crate::decode::{self, Rm};
use crate::sem::{self, Gpr, Xmm, eflags_ref, pick};

/// 2 つの 128 ビット値のレーンごとに `f` を適用する。
fn plane_bin<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    a: B::V<W128>,
    c: B::V<W128>,
    mut f: impl FnMut(&mut B, B::V<W>, B::V<W>) -> B::V<W>,
) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    let n = 128 / W::BITS;
    for i in 0..n {
        let al = lane128(b, a, i * W::BITS, W::BITS);
        let cl = lane128(b, c, i * W::BITS, W::BITS);
        let a_w: B::V<W> = b.trunc::<W128, W>(al);
        let c_w: B::V<W> = b.trunc::<W128, W>(cl);
        let r = f(b, a_w, c_w);
        let r128 = b.zext::<W, W128>(r);
        acc = put_lane128(b, acc, r128, i * W::BITS, W::BITS);
    }
    acc
}

fn lane_bin<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    f: impl FnMut(&mut B, B::V<W>, B::V<W>) -> B::V<W>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let acc = plane_bin::<B, W>(b, a, c, f);
    b.set(sem::xmm_ref(dst), acc);
    Ok(())
}

/// 符号なし飽和加算（a+b が溢れたら全 1）。
fn sat_add_u<B: Backend, W: polyisa_sem::Width>(b: &mut B, a: B::V<W>, c: B::V<W>) -> B::V<W> {
    let s = b.add::<W>(a, c);
    let ovf = b.cmp::<W>(Cmp::LtU, s, a);
    let max = b.konst::<W>(W::from_u128((1u128 << W::BITS) - 1));
    b.select::<W>(ovf, max, s)
}

/// 符号付き飽和加算。
pub(super) fn sat_add_s<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    a: B::V<W>,
    c: B::V<W>,
) -> B::V<W> {
    let s = b.add::<W>(a, c);
    let sign = b.konst::<W>(W::from_u128(1u128 << (W::BITS - 1)));
    let sa = b.and::<W>(a, sign);
    let sc = b.and::<W>(c, sign);
    let ss = b.and::<W>(s, sign);
    let same = b.cmp::<W>(Cmp::Eq, sa, sc);
    let diff = b.cmp::<W>(Cmp::Ne, ss, sa);
    let ovf = sem::bit_and(b, same, diff);
    let wzero = b.konst::<W>(W::from_u128(0));
    let neg = b.cmp::<W>(Cmp::Ne, sa, wzero);
    let min = sign;
    let max = b.konst::<W>(W::from_u128((1u128 << (W::BITS - 1)) - 1));
    let sat = b.select::<W>(neg, min, max);
    b.select::<W>(ovf, sat, s)
}

/// 符号なし飽和減算（a<b なら 0）。
fn sat_sub_u<B: Backend, W: polyisa_sem::Width>(b: &mut B, a: B::V<W>, c: B::V<W>) -> B::V<W> {
    let lt = b.cmp::<W>(Cmp::LtU, a, c);
    let s = b.sub::<W>(a, c);
    let z = b.konst::<W>(W::from_u128(0));
    b.select::<W>(lt, z, s)
}

/// 符号付き飽和減算。
pub(super) fn sat_sub_s<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    a: B::V<W>,
    c: B::V<W>,
) -> B::V<W> {
    let s = b.sub::<W>(a, c);
    let sign = b.konst::<W>(W::from_u128(1u128 << (W::BITS - 1)));
    let sa = b.and::<W>(a, sign);
    let sc = b.and::<W>(c, sign);
    let ss = b.and::<W>(s, sign);
    let diff = b.cmp::<W>(Cmp::Ne, sa, sc);
    let wrong = b.cmp::<W>(Cmp::Ne, ss, sa);
    let ovf = sem::bit_and(b, diff, wrong);
    let wzero = b.konst::<W>(W::from_u128(0));
    let neg = b.cmp::<W>(Cmp::Ne, sa, wzero);
    let min = sign;
    let max = b.konst::<W>(W::from_u128((1u128 << (W::BITS - 1)) - 1));
    let sat = b.select::<W>(neg, min, max);
    b.select::<W>(ovf, sat, s)
}

/// 全 1 マスクの生成（要素比較用）。
fn lane_mask<B: Backend, W: polyisa_sem::Width>(b: &mut B, cond: B::B) -> B::V<W> {
    let ones = b.konst::<W>(W::from_u128((1u128 << W::BITS) - 1));
    let z = b.konst::<W>(W::from_u128(0));
    b.select::<W>(cond, ones, z)
}

/// パック整数の算術・比較。`kind` で演算を選ぶ。
#[derive(Clone, Copy)]
pub enum Iop {
    Add,
    Sub,
    MulLo,
    AddSatU,
    AddSatS,
    SubSatU,
    SubSatS,
    Avg,
    MinU,
    MaxU,
    MinS,
    MaxS,
    CmpEq,
    CmpGtS,
    MulHiU,
    MulHiS,
    Sign,
}

/// `Iop` のレーン演算本体。xmm の `pint` と mm の `mint` で共有する。
pub(super) fn iop_op<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    kind: Iop,
    a: B::V<W>,
    c: B::V<W>,
) -> B::V<W> {
    match kind {
        Iop::Add => b.add::<W>(a, c),
        Iop::Sub => b.sub::<W>(a, c),
        Iop::MulLo => b.mul::<W>(a, c),
        Iop::AddSatU => sat_add_u::<B, W>(b, a, c),
        Iop::AddSatS => sat_add_s::<B, W>(b, a, c),
        Iop::SubSatU => sat_sub_u::<B, W>(b, a, c),
        Iop::SubSatS => sat_sub_s::<B, W>(b, a, c),
        Iop::Avg => {
            // (a + b + 1) >> 1 をオーバーフローなしで: (a>>1)+(b>>1)+((a|b)&1)
            let one = b.konst::<W>(W::from_u128(1));
            let ah = b.shr_l::<W>(a, one);
            let ch = b.shr_l::<W>(c, one);
            let sum = b.add::<W>(ah, ch);
            let ab = b.or::<W>(a, c);
            let lsb = b.and::<W>(ab, one);
            b.add::<W>(sum, lsb)
        }
        Iop::MinU => {
            let lt = b.cmp::<W>(Cmp::LtU, a, c);
            b.select::<W>(lt, a, c)
        }
        Iop::MaxU => {
            let gt = b.cmp::<W>(Cmp::GtU, a, c);
            b.select::<W>(gt, a, c)
        }
        Iop::MinS => {
            let lt = b.cmp::<W>(Cmp::LtS, a, c);
            b.select::<W>(lt, a, c)
        }
        Iop::MaxS => {
            let gt = b.cmp::<W>(Cmp::GtS, a, c);
            b.select::<W>(gt, a, c)
        }
        Iop::CmpEq => {
            let eq = b.cmp::<W>(Cmp::Eq, a, c);
            lane_mask::<B, W>(b, eq)
        }
        Iop::CmpGtS => {
            let gt = b.cmp::<W>(Cmp::GtS, a, c);
            lane_mask::<B, W>(b, gt)
        }
        Iop::MulHiU => mul_hi::<B, W>(b, true, a, c),
        Iop::MulHiS => mul_hi::<B, W>(b, false, a, c),
        // PSIGN: c<0 なら -a、c=0 なら 0、それ以外は a。
        Iop::Sign => {
            let z = b.konst::<W>(W::from_u128(0));
            let eq0 = b.cmp::<W>(Cmp::Eq, c, z);
            let neg = b.cmp::<W>(Cmp::LtS, c, z);
            let na = b.sub::<W>(z, a);
            let r = b.select::<W>(neg, na, a);
            b.select::<W>(eq0, z, r)
        }
    }
}

/// 拡幅乗算の上位 `W` ビット（PMULHUW/PMULHW のレーン本体）。
fn mul_hi<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    unsigned: bool,
    a: B::V<W>,
    c: B::V<W>,
) -> B::V<W> {
    let a128 = if unsigned {
        b.zext::<W, W128>(a)
    } else {
        b.sext::<W, W128>(a)
    };
    let c128 = if unsigned {
        b.zext::<W, W128>(c)
    } else {
        b.sext::<W, W128>(c)
    };
    let p = b.mul::<W128>(a128, c128);
    let sh = b.konst::<W128>(u128::from(W::BITS));
    let hi = b.shr_l::<W128>(p, sh);
    b.trunc::<W128, W>(hi)
}

pub fn pint<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    kind: Iop,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    lane_bin::<B, W>(b, d, ea, |b, a, c| iop_op::<B, W>(b, kind, a, c))
}

/// VEX の 3 オペランド・パック整数演算。第 1 ソースは vvvv、
/// 第 2 ソースは xmm/m128（L=0）または ymm/m256（L=1）。
/// L=0 では YMM 上位をゼロクリアする。
pub fn vpint<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    kind: Iop,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s2 = rx(b, ea, 128)?;
    let lo = plane_bin::<B, W>(b, s1, s2, |b, a, c| iop_op::<B, W>(b, kind, a, c));
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h1: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        let h2 = rx_hi(b, ea)?;
        plane_bin::<B, W>(b, h1, h2, |b, a, c| iop_op::<B, W>(b, kind, a, c))
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// PSRL/PSRA/PSLL のパックシフト。カウントは xmm/m128 の下位 64 または即値。
#[derive(Clone, Copy)]
pub enum Psh {
    L,
    A,
    R,
}

/// 128 ビット値 `a` の各 `W` レーンを `cnt` でシフトする。
pub(super) fn pshift_val<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    dir: Psh,
    cnt: B::V<W64>,
    a: B::V<W128>,
) -> B::V<W128> {
    // カウントが幅以上なら結果は 0（PSRA は符号拡張）。
    let bits_k = b.konst::<W64>(u64::from(W::BITS));
    let over = b.cmp::<W64>(Cmp::GeU, cnt, bits_k);
    let cnt_w: B::V<W> = b.trunc::<W64, W>(cnt);
    let mut acc = b.konst::<W128>(0);
    let n = 128 / W::BITS;
    for i in 0..n {
        let al = lane128(b, a, i * W::BITS, W::BITS);
        let a_w: B::V<W> = b.trunc::<W128, W>(al);
        let r = match dir {
            Psh::L => b.shl::<W>(a_w, cnt_w),
            Psh::A => b.shr_a::<W>(a_w, cnt_w),
            Psh::R => b.shr_l::<W>(a_w, cnt_w),
        };
        // オーバーシフト: L/R は 0、A は符号ビットの繰り返し。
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
        let r128 = b.zext::<W, W128>(r);
        acc = put_lane128(b, acc, r128, i * W::BITS, W::BITS);
    }
    acc
}

fn pshift_impl<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    dir: Psh,
    cnt: B::V<W64>,
    dst: Xmm,
) -> Flow<B> {
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let r = pshift_val::<B, W>(b, dir, cnt, a);
    b.set(sem::xmm_ref(dst), r);
    Ok(())
}

/// 2 被演算子形（xmm, xmm/m64）：dst は ModRM.reg。
pub fn pshift<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    dir: Psh,
    cnt: B::V<W64>,
    d: &MapDec,
) -> Flow<B> {
    pshift_impl::<B, W>(b, dir, cnt, reg_x(d))
}

/// グループ即値形（xmm, imm8）：dst は ModRM.r/m。
pub fn pshift_i<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    dir: Psh,
    imm: u8,
    d: &MapDec,
) -> Flow<B> {
    let c = b.konst::<W64>(u64::from(imm));
    pshift_impl::<B, W>(b, dir, c, rm_x(d))
}

/// VEX の 3 オペランド・パックシフト（カウントは xmm/m128 の
/// 下位 64 ビット）。第 1 ソースは vvvv、L=1 では上位 128 も
/// 同じカウントでシフトする。
pub fn vpshift<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    dir: Psh,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let s2 = rx(b, ea, 128)?;
    let lo64 = lane128(b, s2, 0, 64);
    let cnt = b.trunc::<W128, W64>(lo64);
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let lo = pshift_val::<B, W>(b, dir, cnt, s1);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h1: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        pshift_val::<B, W>(b, dir, cnt, h1)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VPSLLV/VPSRLV/VPSRAV の 128 ビットレーン内演算。各要素を
/// 同じ位置のカウント要素でシフトする。Backend のシフトは幅
/// 以上を全域化しているので、VPSLLV/VPSRLV は 0、VPSRAV は
/// 符号埋めとそのまま一致する。
pub(super) fn pvshift_val<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    dir: Psh,
    a: B::V<W128>,
    c: B::V<W128>,
) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    for i in 0..(128 / W::BITS) {
        let at = i * W::BITS;
        let al = lane128(b, a, at, W::BITS);
        let cl = lane128(b, c, at, W::BITS);
        let a_w: B::V<W> = b.trunc::<W128, W>(al);
        let c_w: B::V<W> = b.trunc::<W128, W>(cl);
        let r = match dir {
            Psh::L => b.shl::<W>(a_w, c_w),
            Psh::A => b.shr_a::<W>(a_w, c_w),
            Psh::R => b.shr_l::<W>(a_w, c_w),
        };
        let r128 = b.zext::<W, W128>(r);
        acc = put_lane128(b, acc, r128, at, W::BITS);
    }
    acc
}

/// VPSLLVD/VPSLLVQ/VPSRLVD/VPSRLVQ/VPSRAVD。
pub fn vpshiftv<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    dir: Psh,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vbin2(b, d, ea, |b, a, c| pvshift_val::<B, W>(b, dir, a, c))
}

/// VEX のグループ即値シフト（Op/En B：vvvv が宛先）。
/// ソースは r/m。L=1 では r/m の YMM 上位も処理する。
pub fn vpshift_i<B: Backend, W: polyisa_sem::Width>(b: &mut B, dir: Psh, d: &MapDec) -> Flow<B> {
    let cnt = b.konst::<W64>(u64::from(d.imm as u8));
    let src = rm_x(d);
    let dst = vvv_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(src));
    let lo = pshift_val::<B, W>(b, dir, cnt, a);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h: B::V<W128> = b.get(sem::ymm_hi_ref(src));
        pshift_val::<B, W>(b, dir, cnt, h)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// 128 ビット値 `a` を `imm` バイトずらす。
fn byteshift_val<B: Backend>(b: &mut B, left: bool, imm: u8, a: B::V<W128>) -> B::V<W128> {
    let bits = u32::from(imm).min(16) * 8;
    let sh = b.konst::<W128>(u128::from(bits));
    if imm >= 16 {
        b.konst::<W128>(0)
    } else if left {
        b.shl::<W128>(a, sh)
    } else {
        b.shr_l::<W128>(a, sh)
    }
}

/// PSRLDQ/PSLLDQ。128 ビット全体を imm バイトずらす。
pub fn byteshift<B: Backend>(b: &mut B, left: bool, imm: u8, d: &MapDec) -> Flow<B> {
    let dst = rm_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let v = byteshift_val(b, left, imm, a);
    b.set(sem::xmm_ref(dst), v);
    Ok(())
}

/// VEX の VPSRLDQ/VPSLLDQ（Op/En B：vvvv が宛先）。
/// L=1 では 128 ビットレーンごとに独立にずらす。
pub fn vbyteshift<B: Backend>(b: &mut B, left: bool, d: &MapDec) -> Flow<B> {
    let imm = d.imm as u8;
    let src = rm_x(d);
    let dst = vvv_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(src));
    let lo = byteshift_val(b, left, imm, a);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h: B::V<W128> = b.get(sem::ymm_hi_ref(src));
        byteshift_val(b, left, imm, h)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// 2 オペランド値関数 `f` を src1（vvvv）と src2（r/m）に適用する
/// VEX ラッパー。L=1 は上位 128 ビットにも同じ関数を適用する。
pub(super) fn vbin2<B: Backend>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    f: impl Fn(&mut B, B::V<W128>, B::V<W128>) -> B::V<W128>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s2 = rx(b, ea, 128)?;
    let lo = f(b, s1, s2);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h1: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        let h2 = rx_hi(b, ea)?;
        f(b, h1, h2)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VPMADD52LUQ/HUQ の 128 ビットレーン内演算。qword ごとに
/// 下位 52 ビット同士の 104 ビット積を作り、下位/上位 52 ビットを
/// 既存の dest へ足す。
fn vpmadd52_val<B: Backend>(
    b: &mut B,
    high: bool,
    acc: B::V<W128>,
    s1: B::V<W128>,
    s2: B::V<W128>,
) -> B::V<W128> {
    let m52 = b.konst::<W128>((1u128 << 52) - 1);
    let k52 = b.konst::<W128>(52);
    let mut r = b.konst::<W128>(0);
    for i in 0..2u32 {
        let x0 = lane128(b, s1, i * 64, 64);
        let y0 = lane128(b, s2, i * 64, 64);
        let x = b.and::<W128>(x0, m52);
        let y = b.and::<W128>(y0, m52);
        let prod = b.mul::<W128>(x, y);
        let part = if high {
            let h = b.shr_l::<W128>(prod, k52);
            b.and::<W128>(h, m52)
        } else {
            b.and::<W128>(prod, m52)
        };
        let a = lane128(b, acc, i * 64, 64);
        let sum = b.add::<W128>(a, part);
        r = put_lane128(b, r, sum, i * 64, 64);
    }
    r
}

/// VPMADD52LUQ/HUQ。dest は入力の累算器でもある。
pub fn vpmadd52<B: Backend>(
    b: &mut B,
    high: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let acc: B::V<W128> = b.get(sem::xmm_ref(dst));
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s2 = rx(b, ea, 128)?;
    let lo = vpmadd52_val(b, high, acc, s1, s2);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let ah: B::V<W128> = b.get(sem::ymm_hi_ref(dst));
        let h1: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        let h2 = rx_hi(b, ea)?;
        vpmadd52_val(b, high, ah, h1, h2)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// 8/16 ビット要素を必要に応じて符号拡張する。`v` は lane128 で
/// 下位へ取り出した値。
fn vnni_elem<B: Backend>(b: &mut B, bits: u32, signed: bool, v: B::V<W128>) -> B::V<W128> {
    if !signed {
        return v;
    }
    if bits == 8 {
        let x = b.trunc::<W128, W8>(v);
        b.sext::<W8, W128>(x)
    } else {
        let x = b.trunc::<W128, W16>(v);
        b.sext::<W16, W128>(x)
    }
}

#[derive(Clone, Copy)]
struct VnniOp {
    bits: u32,
    s1signed: bool,
    s2signed: bool,
    sat: bool,
}

/// AVX-VNNI のドット積の 128 ビットレーン内演算。`bits` は 8 か 16。
/// 積とそのグループ内合計は常に正確に計算し、dest への加算だけを
/// 32 ビットで折り返すか符号飽和する。
fn vpdp_val<B: Backend>(
    b: &mut B,
    op: VnniOp,
    acc: B::V<W128>,
    s1: B::V<W128>,
    s2: B::V<W128>,
) -> B::V<W128> {
    let VnniOp {
        bits,
        s1signed,
        s2signed,
        sat,
    } = op;
    let max = b.konst::<W128>(0x7fff_ffff);
    let min = b.konst::<W128>(u128::MAX - ((1u128 << 31) - 1));
    let mut r = b.konst::<W128>(0);
    for dword in 0..4u32 {
        let mut sum = b.konst::<W128>(0);
        for j in 0..(32 / bits) {
            let at = dword * 32 + j * bits;
            let x0 = lane128(b, s1, at, bits);
            let y0 = lane128(b, s2, at, bits);
            let x = vnni_elem(b, bits, s1signed, x0);
            let y = vnni_elem(b, bits, s2signed, y0);
            let p = b.mul::<W128>(x, y);
            sum = b.add::<W128>(sum, p);
        }
        let a0 = lane128(b, acc, dword * 32, 32);
        let a32 = b.trunc::<W128, W32>(a0);
        let a = b.sext::<W32, W128>(a32);
        let mut total = b.add::<W128>(a, sum);
        if sat {
            let hi = b.cmp::<W128>(Cmp::GtS, total, max);
            total = b.select::<W128>(hi, max, total);
            let lo = b.cmp::<W128>(Cmp::LtS, total, min);
            total = b.select::<W128>(lo, min, total);
        }
        r = put_lane128(b, r, total, dword * 32, 32);
    }
    r
}

/// AVX-VNNI のドット積。dest は入力の累算器でもある。
pub fn vpdp<B: Backend>(
    b: &mut B,
    bits: u32,
    s1signed: bool,
    s2signed: bool,
    sat: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let acc: B::V<W128> = b.get(sem::xmm_ref(dst));
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s2 = rx(b, ea, 128)?;
    let op = VnniOp {
        bits,
        s1signed,
        s2signed,
        sat,
    };
    let lo = vpdp_val(b, op, acc, s1, s2);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let ah: B::V<W128> = b.get(sem::ymm_hi_ref(dst));
        let h1: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        let h2 = rx_hi(b, ea)?;
        vpdp_val(b, op, ah, h1, h2)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// 単項値関数 `f` を r/m に適用する VEX ラッパー（VPABS 等）。
pub(super) fn vun2<B: Backend>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    f: impl Fn(&mut B, B::V<W128>) -> B::V<W128>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s2 = rx(b, ea, 128)?;
    let lo = f(b, s2);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h2 = rx_hi(b, ea)?;
        f(b, h2)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VPHADDW/D/SW・VPHSUBW/D/SW。
pub fn vphaddsub<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    sub: bool,
    sat: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vbin2(b, d, ea, |b, a, c| phaddsub_val::<B, W>(b, sub, sat, a, c))
}

/// VPMADDUBSW。
pub fn vpmaddubsw<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    vbin2(b, d, ea, pmaddubsw_val)
}

/// VPMULHRSW。
pub fn vpmulhrsw<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    vbin2(b, d, ea, pmulhrsw_val)
}

/// VPABSB/W/D。
pub fn vpabs<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vun2(b, d, ea, |b, s| pabs_val::<B, W>(b, s))
}

/// PMADDWD。s16 の隣接ペア積和を s32 にする（値関数）。
fn pmaddwd_val<B: Backend>(b: &mut B, a: B::V<W128>, c: B::V<W128>) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    for i in 0..4u32 {
        let l0 = lane128(b, a, i * 32, 16);
        let l1 = lane128(b, a, i * 32 + 16, 16);
        let m0 = lane128(b, c, i * 32, 16);
        let m1 = lane128(b, c, i * 32 + 16, 16);
        let a0: B::V<W16> = b.trunc::<W128, W16>(l0);
        let a1: B::V<W16> = b.trunc::<W128, W16>(l1);
        let c0: B::V<W16> = b.trunc::<W128, W16>(m0);
        let c1: B::V<W16> = b.trunc::<W128, W16>(m1);
        let a0w = b.sext::<W16, W32>(a0);
        let a1w = b.sext::<W16, W32>(a1);
        let c0w = b.sext::<W16, W32>(c0);
        let c1w = b.sext::<W16, W32>(c1);
        let p0 = b.mul::<W32>(a0w, c0w);
        let p1 = b.mul::<W32>(a1w, c1w);
        let sum = b.add::<W32>(p0, p1);
        let r128 = b.zext::<W32, W128>(sum);
        acc = put_lane128(b, acc, r128, i * 32, 32);
    }
    acc
}

/// PMULUDQ。偶数 u32 レーンの積を u64 にする（値関数）。
fn pmuludq_val<B: Backend>(b: &mut B, a: B::V<W128>, c: B::V<W128>) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    for i in 0..2u32 {
        let l = lane128(b, a, i * 64, 32);
        let m = lane128(b, c, i * 64, 32);
        let a32: B::V<W32> = b.trunc::<W128, W32>(l);
        let c32: B::V<W32> = b.trunc::<W128, W32>(m);
        let aw = b.zext::<W32, W64>(a32);
        let cw = b.zext::<W32, W64>(c32);
        let p = b.mul::<W64>(aw, cw);
        let r128 = b.zext::<W64, W128>(p);
        acc = put_lane128(b, acc, r128, i * 64, 64);
    }
    acc
}

/// PSADBW。各 qword 内の 8 バイトの絶対差分和を u16 にする（値関数）。
fn psadbw_val<B: Backend>(b: &mut B, a: B::V<W128>, c: B::V<W128>) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    for i in 0..2u32 {
        let mut sum = b.konst::<W32>(0);
        for j in 0..8u32 {
            let l = lane128(b, a, i * 64 + j * 8, 8);
            let m = lane128(b, c, i * 64 + j * 8, 8);
            let a8: B::V<W8> = b.trunc::<W128, W8>(l);
            let c8: B::V<W8> = b.trunc::<W128, W8>(m);
            let av = b.zext::<W8, W32>(a8);
            let cv = b.zext::<W8, W32>(c8);
            let gt = b.cmp::<W32>(Cmp::GtU, av, cv);
            let d1 = b.sub::<W32>(av, cv);
            let d2 = b.sub::<W32>(cv, av);
            let dv = b.select::<W32>(gt, d1, d2);
            sum = b.add::<W32>(sum, dv);
        }
        let r128 = b.zext::<W32, W128>(sum);
        acc = put_lane128(b, acc, r128, i * 64, 16);
    }
    acc
}

/// `dst = f(dst, rm)` 形の 128 ビット演算（レガシー xmm 形）。
fn pdst_val<B: Backend>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    mut f: impl FnMut(&mut B, B::V<W128>, B::V<W128>) -> B::V<W128>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let v = f(b, a, c);
    b.set(sem::xmm_ref(dst), v);
    Ok(())
}

/// PMADDWD / PMULUDQ / PSADBW のレガシー xmm 形。
pub fn pmaddwd<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    pdst_val(b, d, ea, pmaddwd_val)
}

pub fn pmuludq<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    pdst_val(b, d, ea, pmuludq_val)
}

pub fn psadbw<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    pdst_val(b, d, ea, psadbw_val)
}

/// VPMADDWD / VPMULUDQ / VPSADBW。
pub fn vpmaddwd<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    vbin2(b, d, ea, pmaddwd_val)
}

pub fn vpmuludq<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    vbin2(b, d, ea, pmuludq_val)
}

pub fn vpsadbw<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    vbin2(b, d, ea, psadbw_val)
}

/// VPTEST。L=1 は YMM 上位も判定に含める。
pub fn vptest<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Flow<B> {
    let a: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let c = rx(b, ea, 128)?;
    let mut t1 = b.and::<W128>(a, c);
    let na = b.not::<W128>(a);
    let mut t2 = b.and::<W128>(na, c);
    if d.vex_l {
        let ah: B::V<W128> = b.get(sem::ymm_hi_ref(reg_x(d)));
        let ch = rx_hi(b, ea)?;
        let nah = b.not::<W128>(ah);
        let t1h = b.and::<W128>(ah, ch);
        let t2h = b.and::<W128>(nah, ch);
        t1 = b.or::<W128>(t1, t1h);
        t2 = b.or::<W128>(t2, t2h);
    }
    ptest_flags(b, t1, t2)
}

/// VTESTPS/VTESTPD。VPTEST と違い各浮動要素の符号ビットだけを
/// AND して ZF/CF を判定する（SDM: sign bits のみ検査）。
pub fn vtestf<B: Backend>(
    b: &mut B,
    d: &MapDec,
    esz: u32,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let a: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let c = rx(b, ea, 128)?;
    let na = b.not::<W128>(a);
    let mut t1 = b.and::<W128>(a, c);
    let mut t2 = b.and::<W128>(na, c);
    if d.vex_l {
        let ah: B::V<W128> = b.get(sem::ymm_hi_ref(reg_x(d)));
        let ch = rx_hi(b, ea)?;
        let nah = b.not::<W128>(ah);
        let t1h = b.and::<W128>(ah, ch);
        let t2h = b.and::<W128>(nah, ch);
        t1 = b.or::<W128>(t1, t1h);
        t2 = b.or::<W128>(t2, t2h);
    }
    let smask = b.konst::<W128>(if esz == 64 {
        0x8000_0000_0000_0000_8000_0000_0000_0000
    } else {
        0x8000_0000_8000_0000_8000_0000_8000_0000
    });
    let t1s = b.and::<W128>(t1, smask);
    let t2s = b.and::<W128>(t2, smask);
    ptest_flags(b, t1s, t2s)
}

/// VPHMINPOSUW。レガシーと同じ変換に YMM 上位のゼロクリアを足す。
pub fn vphminposuw<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    phminposuw(b, d, ea)?;
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(reg_x(d)), z);
    sem::clear_zmm_hi(b, (reg_x(d)).0);
    Ok(())
}

/// VMPSADBW。ymm 形は上位レーンが imm8[5:3]（下位は imm8[2:0]）。
pub fn vmpsadbw<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s2 = rx(b, ea, 128)?;
    let lo = mpsadbw_val(b, imm, s1, s2);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h1: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        let h2 = rx_hi(b, ea)?;
        mpsadbw_val(b, imm >> 3, h1, h2)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// EXTRQ/INSERTQ のフィールドマスク（値）。length が 0 のとき
/// 64（全ビット）を意味する。
fn extrq_mask<B: Backend>(b: &mut B, len: B::V<W64>) -> B::V<W64> {
    let zero = b.konst::<W64>(0);
    let is0 = b.cmp::<W64>(Cmp::Eq, len, zero);
    let one = b.konst::<W64>(1);
    let sh = b.shl::<W64>(one, len);
    let m = b.sub::<W64>(sh, one);
    let all = b.konst::<W64>(u64::MAX);
    b.select::<W64>(is0, all, m)
}

/// EXTRQ（imm 形）。r/m 宛先の下位 64 ビットから index 位置・
/// length 幅のフィールドを抽出して下位に置く。index+length が
/// 64 を超えるとき結果は不定（Zen では単純な右シフト結果に
/// なった観測値）だが、ここでは `(src >> idx) & mask(len)` で
/// 求める。上位 64 ビットは不定 → 0。
pub fn extrqi<B: Backend>(b: &mut B, len: u8, idx: u8, d: &MapDec) -> Flow<B> {
    let dst = rm_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let lo: B::V<W64> = b.trunc::<W128, W64>(a);
    let n = u64::from(len & 0x3F);
    let p = u64::from(idx & 0x3F);
    let mask = if n == 0 { u64::MAX } else { (1u64 << n) - 1 };
    let kp = b.konst::<W64>(p);
    let sh = b.shr_l::<W64>(lo, kp);
    let km = b.konst::<W64>(mask);
    let v = b.and::<W64>(sh, km);
    let v128 = b.zext::<W64, W128>(v);
    b.set(sem::xmm_ref(dst), v128);
    Ok(())
}

/// EXTRQ（reg 形）。reg 宛先の下位 64 ビットから、r/m ソースの
/// b[0]=length・b[1]=index で指定されるフィールドを抽出。
pub fn extrqr<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Flow<B> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let lo: B::V<W64> = b.trunc::<W128, W64>(a);
    let c = rx(b, ea, 128)?;
    let c64: B::V<W64> = b.trunc::<W128, W64>(c);
    let k63 = b.konst::<W64>(0x3F);
    let len = b.and::<W64>(c64, k63);
    let k8 = b.konst::<W64>(8);
    let idxb = b.shr_l::<W64>(c64, k8);
    let idx = b.and::<W64>(idxb, k63);
    let mask = extrq_mask(b, len);
    let sh = b.shr_l::<W64>(lo, idx);
    let v = b.and::<W64>(sh, mask);
    let v128 = b.zext::<W64, W128>(v);
    b.set(sem::xmm_ref(dst), v128);
    Ok(())
}

/// INSERTQ の挿入合成（値）。`dlo` の index 位置に `slo` の
/// 下位 length ビットを挿入する。index+length が 64 を超えて
/// はみ出る上位ビットは失われる（Zen 観測値と同じ単純シフト）。
fn insertq_val<B: Backend>(
    b: &mut B,
    dlo: B::V<W64>,
    slo: B::V<W64>,
    len: B::V<W64>,
    idx: B::V<W64>,
) -> B::V<W64> {
    let mask = extrq_mask(b, len);
    let msh = b.shl::<W64>(mask, idx);
    let nm = b.not::<W64>(msh);
    let keep = b.and::<W64>(dlo, nm);
    let bits = b.and::<W64>(slo, mask);
    let ins = b.shl::<W64>(bits, idx);
    b.or::<W64>(keep, ins)
}

/// INSERTQ（imm 形）。reg 宛先に r/m ソースの下位 length ビットを
/// index 位置へ挿入。ib は（length, index）の順。上位 64 ビットは
/// 不定 → 0。
pub fn insertqi<B: Backend>(
    b: &mut B,
    len: u8,
    idx: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let dlo: B::V<W64> = b.trunc::<W128, W64>(a);
    let c = rx(b, ea, 64)?;
    let slo: B::V<W64> = b.trunc::<W128, W64>(c);
    let lenc = b.konst::<W64>(u64::from(len & 0x3F));
    let idxc = b.konst::<W64>(u64::from(idx & 0x3F));
    let v = insertq_val(b, dlo, slo, lenc, idxc);
    let v128 = b.zext::<W64, W128>(v);
    b.set(sem::xmm_ref(dst), v128);
    Ok(())
}

/// INSERTQ（reg 形）。r/m ソースの下位 64 ビットを reg 宛先へ
/// 挿入。制御はソース xmm の b[8]=length・b[9]=index。
pub fn insertqr<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Flow<B> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let dlo: B::V<W64> = b.trunc::<W128, W64>(a);
    let c = rx(b, ea, 128)?;
    let k64 = b.konst::<W128>(64);
    let hi128 = b.shr_l::<W128>(c, k64);
    let hi: B::V<W64> = b.trunc::<W128, W64>(hi128);
    let k63 = b.konst::<W64>(0x3F);
    let len = b.and::<W64>(hi, k63);
    let k8 = b.konst::<W64>(8);
    let idxb = b.shr_l::<W64>(hi, k8);
    let idx = b.and::<W64>(idxb, k63);
    let slo: B::V<W64> = b.trunc::<W128, W64>(c);
    let v = insertq_val(b, dlo, slo, len, idx);
    let v128 = b.zext::<W64, W128>(v);
    b.set(sem::xmm_ref(dst), v128);
    Ok(())
}

/// PSHUFB の 128 ビット処理（値関数）。制御バイトの MSB が立つ要素は
/// 0、下位 4 ビットが選ぶバイト。a がデータ、c が制御。
pub(super) fn pshufb_val<B: Backend>(b: &mut B, a: B::V<W128>, c: B::V<W128>) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    for i in 0..16u32 {
        let ctrl = lane128(b, c, i * 8, 8);
        let c8: B::V<W8> = b.trunc::<W128, W8>(ctrl);
        let k0f = b.konst::<W8>(0x0F);
        let idx = b.and::<W8>(c8, k0f);
        let idx128 = b.zext::<W8, W128>(idx);
        let k3 = b.konst::<W128>(3);
        let sh = b.shl::<W128>(idx128, k3);
        let kff = b.konst::<W128>(0xFF);
        let shifted = b.shr_l::<W128>(a, sh);
        let byte = b.and::<W128>(shifted, kff);
        let k80 = b.konst::<W8>(0x80);
        let m = b.and::<W8>(c8, k80);
        let z8 = b.konst::<W8>(0);
        let msb = b.cmp::<W8>(Cmp::Ne, m, z8);
        let z128 = b.konst::<W128>(0);
        let v = b.select::<W128>(msb, z128, byte);
        acc = put_lane128(b, acc, v, i * 8, 8);
    }
    acc
}

/// PSHUFB。
pub fn pshufb<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let acc = pshufb_val(b, a, c);
    b.set(sem::xmm_ref(dst), acc);
    Ok(())
}

/// PHADDW/PHADDD/PHADDSW/PHSUBW/PHSUBD/PHSUBSW。
/// 隣接ペアを加減算し、dst 側ペアを下位 64・src 側ペアを上位 64 に詰める。
fn phaddsub_val<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    sub: bool,
    sat: bool,
    a: B::V<W128>,
    c: B::V<W128>,
) -> B::V<W128> {
    let bits = W::BITS;
    let half = 64 / bits;
    let mut acc = b.konst::<W128>(0);
    for (src_i, s) in [a, c].into_iter().enumerate() {
        for i in 0..half {
            let l0 = lane128(b, s, 2 * i * bits, bits);
            let l1 = lane128(b, s, (2 * i + 1) * bits, bits);
            let w0: B::V<W> = b.trunc::<W128, W>(l0);
            let w1: B::V<W> = b.trunc::<W128, W>(l1);
            let r = match (sub, sat) {
                (true, true) => sat_sub_s::<B, W>(b, w0, w1),
                (true, false) => b.sub::<W>(w0, w1),
                (false, true) => sat_add_s::<B, W>(b, w0, w1),
                (false, false) => b.add::<W>(w0, w1),
            };
            let r128 = b.zext::<W, W128>(r);
            acc = put_lane128(b, acc, r128, (src_i as u32 * half + i) * bits, bits);
        }
    }
    acc
}

/// レガシーの PHADD/PHSUB。dst レジスタが第 1 ソース。
pub fn phaddsub<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    sub: bool,
    sat: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let acc = phaddsub_val::<B, W>(b, sub, sat, a, c);
    b.set(sem::xmm_ref(dst), acc);
    Ok(())
}

/// PSIGNB/W/D。`c < 0` なら `-a`、`c == 0` なら 0、それ以外は `a`。
pub fn psign<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    lane_bin::<B, W>(b, d, ea, |b, a, c| {
        let z = b.konst::<W>(W::from_u128(0));
        let neg = b.cmp::<W>(Cmp::LtS, c, z);
        let zero = b.cmp::<W>(Cmp::Eq, c, z);
        let nega = b.sub::<W>(z, a);
        let inner = b.select::<W>(zero, z, a);
        b.select::<W>(neg, nega, inner)
    })
}

/// PMADDUBSW。符号なし a バイトと符号付き c バイトの積を、隣接ペアで
/// s16 飽和の和にする。
fn pmaddubsw_val<B: Backend>(b: &mut B, a: B::V<W128>, c: B::V<W128>) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    for i in 0..8u32 {
        let mut sum = b.konst::<W32>(0);
        for j in 0..2u32 {
            let at = i * 16 + j * 8;
            let al = lane128(b, a, at, 8);
            let cl = lane128(b, c, at, 8);
            let a8: B::V<W8> = b.trunc::<W128, W8>(al);
            let c8: B::V<W8> = b.trunc::<W128, W8>(cl);
            let ab = b.zext::<W8, W32>(a8);
            let cb = b.sext::<W8, W32>(c8);
            let p = b.mul::<W32>(ab, cb);
            sum = b.add::<W32>(sum, p);
        }
        // s16 飽和。
        let kmin = b.konst::<W32>(0xFFFF_8000);
        let kmax = b.konst::<W32>(0x7FFF);
        let lo = b.cmp::<W32>(Cmp::LtS, sum, kmin);
        let hi = b.cmp::<W32>(Cmp::GtS, sum, kmax);
        let r = b.select::<W32>(lo, kmin, sum);
        let r = b.select::<W32>(hi, kmax, r);
        let r128 = b.zext::<W32, W128>(r);
        acc = put_lane128(b, acc, r128, i * 16, 16);
    }
    acc
}

/// レガシーの PMADDUBSW。dst レジスタが第 1 ソース。
pub fn pmaddubsw<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let acc = pmaddubsw_val(b, a, c);
    b.set(sem::xmm_ref(dst), acc);
    Ok(())
}

/// PMULHRSW。`((a*c*2) + 0x8000) >> 16` を s16 飽和にする。
fn pmulhrsw_val<B: Backend>(b: &mut B, a: B::V<W128>, c: B::V<W128>) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    for i in 0..8u32 {
        let al = lane128(b, a, i * 16, 16);
        let cl = lane128(b, c, i * 16, 16);
        let a16: B::V<W16> = b.trunc::<W128, W16>(al);
        let c16: B::V<W16> = b.trunc::<W128, W16>(cl);
        let av = b.sext::<W16, W32>(a16);
        let cv = b.sext::<W16, W32>(c16);
        let p = b.mul::<W32>(av, cv);
        let k1 = b.konst::<W32>(1);
        let k8000 = b.konst::<W32>(0x8000);
        let p2 = b.shl::<W32>(p, k1);
        let t = b.add::<W32>(p2, k8000);
        let k16 = b.konst::<W32>(16);
        let r = b.shr_a::<W32>(t, k16);
        let r128 = b.zext::<W32, W128>(r);
        acc = put_lane128(b, acc, r128, i * 16, 16);
    }
    acc
}

/// レガシーの PMULHRSW。dst レジスタが第 1 ソース。
pub fn pmulhrsw<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let acc = pmulhrsw_val(b, a, c);
    b.set(sem::xmm_ref(dst), acc);
    Ok(())
}

/// PABSB/W/D。`|src[i]|`。
pub(super) fn pabs_val<B: Backend, W: polyisa_sem::Width>(b: &mut B, s: B::V<W128>) -> B::V<W128> {
    let bits = W::BITS;
    let mut acc = b.konst::<W128>(0);
    for i in 0..(128 / bits) {
        let l = lane128(b, s, i * bits, bits);
        let v: B::V<W> = b.trunc::<W128, W>(l);
        let z = b.konst::<W>(W::from_u128(0));
        let neg = b.cmp::<W>(Cmp::LtS, v, z);
        let nega = b.sub::<W>(z, v);
        let r = b.select::<W>(neg, nega, v);
        let r128 = b.zext::<W, W128>(r);
        acc = put_lane128(b, acc, r128, i * bits, bits);
    }
    acc
}

/// レガシーの PABS。2 オペランドの単項形。
pub fn pabs<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s = rx(b, ea, 128)?;
    let acc = pabs_val::<B, W>(b, s);
    b.set(sem::xmm_ref(dst), acc);
    Ok(())
}

/// PTEST 系の状況旗書き込み。ZF = `t1` が 0、CF = `t2` が 0。
/// 他の状況旗はクリア。
fn ptest_flags<B: Backend>(b: &mut B, t1: B::V<W128>, t2: B::V<W128>) -> Flow<B> {
    let z = b.konst::<W128>(0);
    let zf = b.cmp::<W128>(Cmp::Eq, t1, z);
    let cf = b.cmp::<W128>(Cmp::Eq, t2, z);
    let f: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(
        sem::FLAG_ZF | sem::FLAG_PF | sem::FLAG_CF | sem::FLAG_OF | sem::FLAG_SF | sem::FLAG_AF,
    );
    let nmask = b.not::<W32>(mask);
    let kept = b.and::<W32>(f, nmask);
    let zf_v = pick(b, zf, sem::FLAG_ZF);
    let cf_v = pick(b, cf, sem::FLAG_CF);
    let v = b.or::<W32>(kept, zf_v);
    let v = b.or::<W32>(v, cf_v);
    b.set(eflags_ref(), v);
    Ok(())
}

/// PTEST。ZF = (a & c) == 0、CF = (c & !a) == 0。
pub fn ptest<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Flow<B> {
    let a: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let c = rx(b, ea, 128)?;
    let t1 = b.and::<W128>(a, c);
    let na = b.not::<W128>(a);
    let t2 = b.and::<W128>(na, c);
    ptest_flags(b, t1, t2)
}

/// `from` ビット整数を `to` ビットへ拡張する（`signed` で符号拡張）。
fn ext_int<B: Backend>(b: &mut B, v: B::V<W128>, from: u32, to: u32, signed: bool) -> B::V<W128> {
    macro_rules! e {
        ($f:ty, $t:ty) => {{
            let x: B::V<$f> = b.trunc::<W128, $f>(v);
            let r = if signed {
                b.sext::<$f, $t>(x)
            } else {
                b.zext::<$f, $t>(x)
            };
            b.zext::<$t, W128>(r)
        }};
    }
    match (from, to) {
        (8, 16) => e!(W8, W16),
        (8, 32) => e!(W8, W32),
        (8, 64) => e!(W8, W64),
        (16, 32) => e!(W16, W32),
        (16, 64) => e!(W16, W64),
        (32, 64) => e!(W32, W64),
        _ => v,
    }
}

/// PMOVSX/PMOVZX の拡張。`s` の `base` から `from` ビット要素を
/// `to` ビットへ拡張する。
pub(super) fn pmovx_val<B: Backend>(
    b: &mut B,
    from: u32,
    to: u32,
    signed: bool,
    s: B::V<W128>,
    base: u32,
) -> B::V<W128> {
    let n = 128 / to;
    let mut acc = b.konst::<W128>(0);
    for i in 0..n {
        let l = lane128(b, s, (base + i) * from, from);
        let e = ext_int(b, l, from, to, signed);
        acc = put_lane128(b, acc, e, i * to, to);
    }
    acc
}

/// PMOVSX/PMOVZX。
pub fn pmovx<B: Backend>(
    b: &mut B,
    from: u32,
    to: u32,
    signed: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let n = 128 / to;
    let s = rx(b, ea, n * from)?;
    let r = pmovx_val(b, from, to, signed, s, 0);
    b.set(sem::xmm_ref(reg_x(d)), r);
    Ok(())
}

/// PMULDQ の 128 ビットレーン内演算。偶数 i32 レーンの符号付き
/// 積を i64 で 2 本得る。
fn pmuldq_val<B: Backend>(b: &mut B, a: B::V<W128>, c: B::V<W128>) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    for i in 0..2u32 {
        let al = lane128(b, a, i * 64, 32);
        let cl = lane128(b, c, i * 64, 32);
        let a32: B::V<W32> = b.trunc::<W128, W32>(al);
        let c32: B::V<W32> = b.trunc::<W128, W32>(cl);
        let av = b.sext::<W32, W64>(a32);
        let cv = b.sext::<W32, W64>(c32);
        let p = b.mul::<W64>(av, cv);
        let p128 = b.zext::<W64, W128>(p);
        acc = put_lane128(b, acc, p128, i * 64, 64);
    }
    acc
}

/// PMULDQ。
pub fn pmuldq<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    pdst_val(b, d, ea, pmuldq_val)
}

/// VPMULDQ。
pub fn vpmuldq<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    vbin2(b, d, ea, pmuldq_val)
}

/// PACKSS*/PACKUS* の 128 ビット処理（値関数）。`W` 要素を半分の
/// 幅に飽和変換して詰める（a が下位、c が上位）。`unsig` なら出力は
/// 符号なし飽和（入力は符号付き読み）。
pub(super) fn pack_val<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    unsig: bool,
    a: B::V<W128>,
    c: B::V<W128>,
) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    let n = 128 / W::BITS;
    let (lo, hi) = if unsig {
        (0u128, (1u128 << (W::BITS / 2)) - 1)
    } else {
        let h = W::BITS / 2;
        let mag = 1u128 << (h - 1);
        ((1u128 << W::BITS) - mag, mag - 1)
    };
    for (src_i, s) in [a, c].into_iter().enumerate() {
        for i in 0..n {
            let l = lane128(b, s, i * W::BITS, W::BITS);
            let v: B::V<W> = b.trunc::<W128, W>(l);
            let klo = b.konst::<W>(W::from_u128(lo));
            let khi = b.konst::<W>(W::from_u128(hi));
            let under = b.cmp::<W>(Cmp::LtS, v, klo);
            let over = b.cmp::<W>(Cmp::GtS, v, khi);
            let r = b.select::<W>(under, klo, v);
            let r = b.select::<W>(over, khi, r);
            let r128 = b.zext::<W, W128>(r);
            acc = put_lane128(
                b,
                acc,
                r128,
                (src_i as u32 * n + i) * (W::BITS / 2),
                W::BITS / 2,
            );
        }
    }
    acc
}

/// PACKSSWB/W・PACKUSWB/DW のレガシー xmm 形。
pub fn ppack<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    unsig: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    pdst_val(b, d, ea, |b, a, c| pack_val::<B, W>(b, unsig, a, c))
}

/// PACKUSDW（SSE4.1、0F38 2B）。
pub fn packusdw<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    ppack::<B, W32>(b, true, d, ea)
}

/// PALIGNR の 128 ビットレーン内演算。`(a:c)` の 256 ビット連結を
/// imm バイト右にずらし下位 128 ビットを取る。
fn palignr_val<B: Backend>(b: &mut B, imm: u8, a: B::V<W128>, c: B::V<W128>) -> B::V<W128> {
    let sh = u32::from(imm) * 8;
    if sh == 0 {
        c
    } else if sh < 128 {
        let ksh = b.konst::<W128>(u128::from(sh));
        let lo = b.shr_l::<W128>(c, ksh);
        let ksh2 = b.konst::<W128>(u128::from(128 - sh));
        let hi = b.shl::<W128>(a, ksh2);
        b.or::<W128>(lo, hi)
    } else if sh < 256 {
        let ksh = b.konst::<W128>(u128::from(sh - 128));
        b.shr_l::<W128>(a, ksh)
    } else {
        b.konst::<W128>(0)
    }
}

/// PALIGNR。
pub fn palignr<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let v = palignr_val(b, imm, a, c);
    b.set(sem::xmm_ref(dst), v);
    Ok(())
}

/// VPALIGNR。VEX.256 でも連結は 128 ビットレーンごとに閉じる。
pub fn vpalignr<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vbin2(b, d, ea, |b, a, c| palignr_val(b, imm, a, c))
}

/// VPBLENDD。imm のビットは ymm 全体の dword レーンに対応する
/// ため、上位 128 ビットでは imm[7:4] を使う。
pub fn vpblendd<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s2 = rx(b, ea, 128)?;
    let lo = blendp_val(b, 32, imm, s1, s2);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h1: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        let h2 = rx_hi(b, ea)?;
        blendp_val(b, 32, imm >> 4, h1, h2)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// BLENDPS/BLENDPD/PBLENDW。imm の各ビットで `c` のレーンを選ぶ
/// （0 は `a` を維持）。`bits` は 16/32/64。
/// BLENDPS/BLENDPD/PBLENDW の選択マージ（imm の各ビットで a/c を選ぶ）。
pub(super) fn blendp_val<B: Backend>(
    b: &mut B,
    bits: u32,
    imm: u8,
    a: B::V<W128>,
    c: B::V<W128>,
) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    for i in 0..(128 / bits) {
        let l = if imm >> i & 1 == 1 {
            lane128(b, c, i * bits, bits)
        } else {
            lane128(b, a, i * bits, bits)
        };
        acc = put_lane128(b, acc, l, i * bits, bits);
    }
    acc
}

/// BLENDPS/BLENDPD/PBLENDW。imm の各ビットで a/c を選ぶ。
pub fn blendp<B: Backend>(
    b: &mut B,
    bits: u32,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let r = blendp_val(b, bits, imm, a, c);
    b.set(sem::xmm_ref(dst), r);
    Ok(())
}

/// PEXTRB/PEXTRW/PEXTRD/PEXTRQ/EXTRACTPS。`bits` 幅のレーンを取り出して
/// Ea 先へ書く。mod=11（GPR）はゼロ拡張して 32/64 ビットに書く。
pub fn pextrx<B: Backend>(
    b: &mut B,
    bits: u32,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let s: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let n = 128 / bits;
    let sel = u32::from(imm) & (n - 1);
    let l = lane128(b, s, sel * bits, bits);
    match ea {
        Rm::Reg(g) => {
            let v: B::V<W64> = b.trunc::<W128, W64>(l);
            sem::write64(b, *g, v);
            Ok(())
        }
        Rm::Mem { a, .. } => {
            let a = *a;
            match bits {
                8 => {
                    let v: B::V<W8> = b.trunc::<W128, W8>(l);
                    b.store::<W8>(a, v, sem::DATA_WRITE)
                }
                16 => {
                    let v: B::V<W16> = b.trunc::<W128, W16>(l);
                    b.store::<W16>(a, v, sem::DATA_WRITE)
                }
                32 => {
                    let v: B::V<W32> = b.trunc::<W128, W32>(l);
                    b.store::<W32>(a, v, sem::DATA_WRITE)
                }
                _ => {
                    let v: B::V<W64> = b.trunc::<W128, W64>(l);
                    b.store::<W64>(a, v, sem::DATA_WRITE)
                }
            }
        }
    }
}

/// PINSRB/PINSRD/PINSRQ。Ea の `bits` 幅を `sel` のレーンへ挿入する。
pub fn pinsrx<B: Backend>(
    b: &mut B,
    bits: u32,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let a: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let v: B::V<W64> = match bits {
        8 => {
            let x: B::V<W8> = decode::rd8(b, ea, d)?;
            b.zext::<W8, W64>(x)
        }
        16 => {
            let x: B::V<W16> = decode::rd16(b, ea)?;
            b.zext::<W16, W64>(x)
        }
        32 => {
            let x: B::V<W32> = decode::rd32(b, ea)?;
            b.zext::<W32, W64>(x)
        }
        _ => decode::rd64(b, ea)?,
    };
    let v128: B::V<W128> = b.zext::<W64, W128>(v);
    let n = 128 / bits;
    let sel = u32::from(imm) & (n - 1);
    let r = put_lane128(b, a, v128, sel * bits, bits);
    b.set(sem::xmm_ref(reg_x(d)), r);
    Ok(())
}

/// INSERTPS。mod=11 は src xmm の `count_s` レーン、メモリは m32 を、
/// `count_d` レーンへ挿入する。`zmask` のビットが立つレーンは 0 にする。
pub fn insertps<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let a: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let s = if d.modrm >= 0xC0 {
        let src: B::V<W128> = b.get(sem::xmm_ref(rm_x(d)));
        lane128(b, src, u32::from(imm >> 6 & 3) * 32, 32)
    } else {
        rx(b, ea, 32)?
    };
    let r = insertps_val(b, imm, a, s);
    b.set(sem::xmm_ref(reg_x(d)), r);
    Ok(())
}

/// INSERTPS のマージ。`a` の imm[5:4] レーンを `s` で置き換え、
/// imm[3:0] のレーンを 0 にする。
pub(super) fn insertps_val<B: Backend>(
    b: &mut B,
    imm: u8,
    a: B::V<W128>,
    s: B::V<W128>,
) -> B::V<W128> {
    let mut v = put_lane128(b, a, s, u32::from(imm >> 4 & 3) * 32, 32);
    for i in 0..4u32 {
        if imm >> i & 1 == 1 {
            let z = b.konst::<W128>(0);
            v = put_lane128(b, v, z, i * 32, 32);
        }
    }
    v
}

/// PBLENDVB。XMM0 の各バイトの MSB で `c` のバイトを選ぶ（0 は `a`）。
/// マスク `m` の各要素 MSB で `a`/`c` を選ぶ（PBLENDVB/BLENDVPS/PD 共通）。
/// `elt` は要素のビット幅（8/32/64）。
pub(super) fn blendv_val<B: Backend>(
    b: &mut B,
    elt: u32,
    a: B::V<W128>,
    c: B::V<W128>,
    m: B::V<W128>,
) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    for i in 0..128u32 / elt {
        let mb = lane128(b, m, i * elt + elt - 1, 1);
        let al = lane128(b, a, i * elt, elt);
        let cl = lane128(b, c, i * elt, elt);
        let m8: B::V<W8> = b.trunc::<W128, W8>(mb);
        let sel = nez::<B, W8>(b, m8);
        let l = b.select::<W128>(sel, cl, al);
        acc = put_lane128(b, acc, l, i * elt, elt);
    }
    acc
}

/// PBLENDVB。XMM0 の各バイトの MSB で `c` のバイトを選ぶ。
pub fn pblendvb<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let mask: B::V<W128> = b.get(sem::xmm_ref(sem::Xmm(0)));
    let r = blendv_val(b, 8, a, c, mask);
    b.set(sem::xmm_ref(dst), r);
    Ok(())
}

/// BLENDVPS/BLENDVPD。XMM0 の各要素の MSB で `c` の要素を選ぶ。
/// `elt` は要素のビット幅（32/64）。
pub fn blendv<B: Backend>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    elt: u32,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let mask: B::V<W128> = b.get(sem::xmm_ref(sem::Xmm(0)));
    let r = blendv_val(b, elt, a, c, mask);
    b.set(sem::xmm_ref(dst), r);
    Ok(())
}

/// MPSADBW。a（第1被演算子）の imm[2] ブロックと、c（第2被演算子）の imm[1:0] ブロックから
/// 選んだ位置からずらした 4 バイト列の絶対差和を 8 本の u16 で返す。
fn mpsadbw_val<B: Backend>(b: &mut B, imm: u8, a: B::V<W128>, c: B::V<W128>) -> B::V<W128> {
    let a_off = u32::from(imm >> 2 & 1) * 4;
    let c_off = u32::from(imm & 3) * 4;
    let mut acc = b.konst::<W128>(0);
    for i in 0..8u32 {
        let mut sum = k0::<B, W32>(b);
        for j in 0..4u32 {
            let al = lane128(b, a, (a_off + i + j) * 8, 8);
            let cl = lane128(b, c, (c_off + j) * 8, 8);
            let a8: B::V<W8> = b.trunc::<W128, W8>(al);
            let c8: B::V<W8> = b.trunc::<W128, W8>(cl);
            let a32 = b.zext::<W8, W32>(a8);
            let c32 = b.zext::<W8, W32>(c8);
            let diff = b.sub::<W32>(a32, c32);
            let __h4 = k0::<B, W32>(b);
            let neg = b.cmp::<W32>(Cmp::LtS, diff, __h4);
            let z = k0::<B, W32>(b);
            let negd = b.sub::<W32>(z, diff);
            let adiff = b.select::<W32>(neg, negd, diff);
            sum = b.add::<W32>(sum, adiff);
        }
        let s128 = b.zext::<W32, W128>(sum);
        acc = put_lane128(b, acc, s128, i * 16, 16);
    }
    acc
}

/// MPSADBW。a（dst 側）と c（src 側）の絶対差和を 8 本の u16 で返す。
pub fn mpsadbw<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let r = mpsadbw_val(b, imm, a, c);
    b.set(sem::xmm_ref(dst), r);
    Ok(())
}

/// PHMINPOSUW。8 本の u16 の最小値とその添え字を下位ワードに書く。
pub fn phminposuw<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let c = rx(b, ea, 128)?;
    let mut min = lane128(b, c, 0, 16);
    let mut idx = b.konst::<W128>(0);
    for i in 1..8u32 {
        let v = lane128(b, c, i * 16, 16);
        let v16: B::V<W16> = b.trunc::<W128, W16>(v);
        let m16: B::V<W16> = b.trunc::<W128, W16>(min);
        let smaller = b.cmp::<W16>(Cmp::LtU, v16, m16);
        let i128 = b.konst::<W128>(u128::from(i));
        idx = b.select::<W128>(smaller, i128, idx);
        min = b.select::<W128>(smaller, v, min);
    }
    let __h0 = b.konst::<W128>(0);
    let res = put_lane128(b, __h0, idx, 16, 16);
    let res = put_lane128(b, res, min, 0, 16);
    b.set(sem::xmm_ref(dst), res);
    Ok(())
}

/// バイト列の長を求める。`explicit` なら `len`（EAX/EDX 由来、16 で
/// 頭打ち）、さもなくば先頭の NUL まで（16 以下）。
fn xstrlen<B: Backend>(b: &mut B, v: B::V<W128>, explicit: bool, len: B::V<W32>) -> B::V<W32> {
    if explicit {
        // EAX/EDX は符号付きの絶対値として読み、16 で頭打ちにする。
        let k31 = b.konst::<W32>(31);
        let mask = b.shr_a::<W32>(len, k31);
        let x = b.xor::<W32>(len, mask);
        let abs = b.sub::<W32>(x, mask);
        let k16 = b.konst::<W32>(16);
        let over = b.cmp::<W32>(Cmp::GtU, abs, k16);
        b.select::<W32>(over, k16, abs)
    } else {
        let mut out = b.konst::<W32>(16);
        let mut seen = k0::<B, W32>(b);
        for i in 0..16u32 {
            let l = lane128(b, v, i * 8, 8);
            let b8: B::V<W8> = b.trunc::<W128, W8>(l);
            let isz = eqz::<B, W8>(b, b8);
            let isz32 = zext_b::<B, W32>(b, isz);
            let not_seen = eqz::<B, W32>(b, seen);
            let __h5 = zext_b::<B, W32>(b, not_seen);
            let take = b.and::<W32>(__h5, isz32);
            let take_it = nez::<B, W32>(b, take);
            let iv = b.konst::<W32>(i);
            out = b.select::<W32>(take_it, iv, out);
            seen = b.or::<W32>(seen, isz32);
        }
        out
    }
}

/// PCMPxSTRy 系の集約結果を IntRes1 として 16 ビットへ畳む。
/// `agg` は imm[3:2]（equal any / ranges / equal each / equal ordered）。
fn str_agg<B: Backend>(
    b: &mut B,
    agg: u8,
    i: u32,
    a: B::V<W128>,
    c: B::V<W128>,
    len_a: B::V<W32>,
    len_c: B::V<W32>,
) -> B::V<W32> {
    let ci = lane128(b, c, i * 8, 8);
    let ci8: B::V<W8> = b.trunc::<W128, W8>(ci);
    match agg {
        // equal any。c[i] が a のどれかの有効バイトと等しい。
        0 => {
            let mut any = k0::<B, W32>(b);
            for j in 0..16u32 {
                let aj = lane128(b, a, j * 8, 8);
                let aj8: B::V<W8> = b.trunc::<W128, W8>(aj);
                let jvalid = str_valid(b, len_a, j);
                let eq = b.cmp::<W8>(Cmp::Eq, ci8, aj8);
                let __h6 = zext_b::<B, W32>(b, eq);
                let __h7 = band32(b, __h6, jvalid);
                any = bor32(b, any, __h7);
            }
            let __h8 = str_valid(b, len_c, i);
            band32(b, any, __h8)
        }
        // ranges。a の偶奇ペア [a[2j], a[2j+1]] の範囲に c[i] が入る。
        1 => {
            let mut any = k0::<B, W32>(b);
            for j in 0..8u32 {
                let lo = lane128(b, a, 2 * j * 8, 8);
                let hi = lane128(b, a, (2 * j + 1) * 8, 8);
                let lo8: B::V<W8> = b.trunc::<W128, W8>(lo);
                let hi8: B::V<W8> = b.trunc::<W128, W8>(hi);
                let lv = str_valid(b, len_a, 2 * j);
                let hv = str_valid(b, len_a, 2 * j + 1);
                let __h1 = b.cmp::<W8>(Cmp::GeU, ci8, lo8);
                let ge = zext_b::<B, W32>(b, __h1);
                let __h2 = b.cmp::<W8>(Cmp::LeU, ci8, hi8);
                let le = zext_b::<B, W32>(b, __h2);
                let inr = band32(b, ge, le);
                let __h9 = band32(b, lv, hv);
                let __h10 = band32(b, inr, __h9);
                any = bor32(b, any, __h10);
            }
            let __h11 = str_valid(b, len_c, i);
            band32(b, any, __h11)
        }
        // equal each。両方無効なら強制的に真（SDM のオーバーライド表）。
        2 => {
            let ai = lane128(b, a, i * 8, 8);
            let ai8: B::V<W8> = b.trunc::<W128, W8>(ai);
            let __h3 = b.cmp::<W8>(Cmp::Eq, ci8, ai8);
            let eq = zext_b::<B, W32>(b, __h3);
            let iv = str_valid(b, len_a, i);
            let cv_i = str_valid(b, len_c, i);
            let iv_cv = band32(b, iv, cv_i);
            let hit = band32(b, eq, iv_cv);
            let one = b.konst::<W32>(1);
            let niv = b.xor::<W32>(iv, one);
            let ncv = b.xor::<W32>(cv_i, one);
            let both_invalid = band32(b, niv, ncv);
            bor32(b, hit, both_invalid)
        }
        // equal ordered。第1被演算子 a が needle（len_a バイトの
        // パターン）、第2被演算子 c が haystack。res1[i] は c の位置
        // i に a[0..len_a) が現れるとき 1。i+j >= 16 のパターン
        // バイトは比較しない（パターンが haystack の終端を
        // 越えても一致する建築上の仕様）。
        _ => {
            let mut all = b.konst::<W32>(1);
            for j in 0..16u32 {
                let ij = i + j;
                // パターンの j バイト目が haystack の範囲内にある
                // 時だけ比較する。j >= len_a ならスキップ。
                let jge = ltu_k::<B, W32>(b, len_a, u128::from(j + 1));
                let skip = zext_b::<B, W32>(b, jge);
                let ok = if in_range16(ij) {
                    let cij = lane128(b, c, ij * 8, 8);
                    let cij8: B::V<W8> = b.trunc::<W128, W8>(cij);
                    let aj = lane128(b, a, j * 8, 8);
                    let aj8: B::V<W8> = b.trunc::<W128, W8>(aj);
                    let e = b.cmp::<W8>(Cmp::Eq, cij8, aj8);
                    let eq = zext_b::<B, W32>(b, e);
                    bor32(b, eq, skip)
                } else {
                    // レジスタ端を越えるバイトは比較しない。
                    b.konst::<W32>(1)
                };
                all = band32(b, all, ok);
            }
            // ForceFalseIfInvalid: i >= len_c（haystack の長）なら 0。
            let cv = str_valid(b, len_c, i);
            band32(b, all, cv)
        }
    }
}

const fn in_range16(i: u32) -> bool {
    i < 16
}

/// `i < len`（i が有効バイト範囲内）を 0/1 整数で返す。
fn str_valid<B: Backend>(b: &mut B, len: B::V<W32>, i: u32) -> B::V<W32> {
    let ki = b.konst::<W32>(i);
    let gt = b.cmp::<W32>(Cmp::GtU, len, ki);
    zext_b::<B, W32>(b, gt)
}

/// PCMPxSTRy。集約（imm[3:2]）→極性（imm[5:4]）→出力（imm[6]）の
/// 三段で IntRes2 を求め、index 形は ECX、mask 形は XMM0 に書く。
/// フラグは CF/ZF/SF/OF を更新し AF/PF は 0 にする。
pub fn pxstr<B: Backend>(
    b: &mut B,
    explicit: bool,
    index: bool,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let a: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let c = rx(b, ea, 128)?;
    let len_a = if explicit {
        let eax32 = grd_w::<B, W32>(b, Gpr(0), d);
        xstrlen(b, a, true, eax32)
    } else {
        let __h17 = k0::<B, W32>(b);
        xstrlen(b, a, false, __h17)
    };
    let len_c = if explicit {
        let edx32 = grd_w::<B, W32>(b, Gpr(2), d);
        xstrlen(b, c, true, edx32)
    } else {
        let __h18 = k0::<B, W32>(b);
        xstrlen(b, c, false, __h18)
    };
    // IntRes1 を 16 ビットへ畳む。
    let mut res1 = k0::<B, W32>(b);
    for i in 0..16u32 {
        // imm[1:0]（要素の幅と符号）はバイト・符号なしのみを仮定する。
        let r = str_agg(b, (imm >> 2) & 3, i, a, c, len_a, len_c);
        let __h5 = b.konst::<W32>(i);
        let sh = b.shl::<W32>(r, __h5);
        res1 = b.or::<W32>(res1, sh);
    }
    // 極性。imm[5:4]: 00/10 正、01 反転、11 有効バイトで反転。
    let res2 = match (imm >> 4) & 3 {
        1 => {
            let inv = b.not::<W32>(res1);
            let __h6 = b.konst::<W32>(0xFFFF);
            b.and::<W32>(inv, __h6)
        }
        3 => {
            let mut m = k0::<B, W32>(b);
            for i in 0..16u32 {
                let valid = str_valid(b, len_c, i);
                let __h7 = b.konst::<W32>(i);
                let sh = b.shl::<W32>(valid, __h7);
                m = b.or::<W32>(m, sh);
            }
            b.xor::<W32>(res1, m)
        }
        _ => res1,
    };
    // 出力とフラグ。
    let cf = nez::<B, W32>(b, res2);
    if index {
        // ECX に添え字。imm[6]=0 は最小、=1 は最大の立ちビット。
        let mut out = b.konst::<W32>(16);
        let range: &[u32] = if imm & 0x40 == 0 {
            &[15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0]
        } else {
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        };
        for &i in range {
            let bit = str_bit(b, res2, i);
            let iv = b.konst::<W32>(i);
            out = b.select::<W32>(bit, iv, out);
        }
        gwr_w::<B, W32>(b, Gpr(1), d, out);
    } else {
        // XMM0 にマスク。imm[6]=0 は 16 ビットマスク、=1 はバイトマスク。
        let res: B::V<W128> = if imm & 0x40 == 0 {
            b.zext::<W32, W128>(res2)
        } else {
            let mut m = b.konst::<W128>(0);
            for i in 0..16u32 {
                let bit = str_bit(b, res2, i);
                let ff = b.konst::<W128>(0xFF);
                let zz = b.konst::<W128>(0);
                let fb = b.select::<W128>(bit, ff, zz);
                m = put_lane128(b, m, fb, i * 8, 8);
            }
            m
        };
        b.set(sem::xmm_ref(sem::Xmm(0)), res);
    }
    // フラグ: CF=res2!=0、ZF=len_c<16、SF=len_a<16、OF=res2 bit0。
    // AF/PF は 0。
    let zf = ltu_k::<B, W32>(b, len_c, 16);
    let sf = ltu_k::<B, W32>(b, len_a, 16);
    let __h8 = b.konst::<W32>(1);
    let bit0 = b.and::<W32>(res2, __h8);
    let of = nez::<B, W32>(b, bit0);
    let f: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(
        sem::FLAG_CF | sem::FLAG_ZF | sem::FLAG_SF | sem::FLAG_OF | sem::FLAG_AF | sem::FLAG_PF,
    );
    let __h9 = b.not::<W32>(mask);
    let kept = b.and::<W32>(f, __h9);
    let mut v = kept;
    let __h19 = pick(b, cf, sem::FLAG_CF);
    v = b.or::<W32>(v, __h19);
    let __h20 = pick(b, zf, sem::FLAG_ZF);
    v = b.or::<W32>(v, __h20);
    let __h21 = pick(b, sf, sem::FLAG_SF);
    v = b.or::<W32>(v, __h21);
    let __h22 = pick(b, of, sem::FLAG_OF);
    v = b.or::<W32>(v, __h22);
    b.set(eflags_ref(), v);
    Ok(())
}

/// `v` のビット `i`。
fn str_bit<B: Backend>(b: &mut B, v: B::V<W32>, i: u32) -> B::B {
    let __h10 = b.konst::<W32>(i);
    let sh = b.shr_l::<W32>(v, __h10);
    let __h11 = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, __h11);
    nez::<B, W32>(b, bit)
}
