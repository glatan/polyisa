// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SSE/AVX のスカラおよびパック浮動小数点演算・比較・型変換・丸め命令（`sfloat`・`pfloat`・`ucomis`・`vcvtp` 等）の意味論である。

use polyisa_sem::{Backend, F32, F64, W16, W32, W64, W128, Width};

use super::sse_avx_int::{vbin2, vun2};
use super::sse_avx_move::{lane128, put_lane128, reg_x, rx, rx_hi, vvv_x};
use crate::MapDec;
use crate::decode::{self, Rm};
use crate::sem::{self, Gpr, eflags_ref, pick};

/// VEX のスカラ浮動小数点（VADDSS 等）。下位 `fbits` を
/// src1(vvvv) と src2(r/m) で演算し、128 ビット内の残りは
/// src1 からコピー。YMM 上位はゼロクリア。
pub fn vsfloat<B: Backend>(
    b: &mut B,
    op: Fop,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s2 = rx(b, ea, fbits)?;
    let res = if fbits == 64 {
        let a64: B::V<W64> = b.trunc::<W128, W64>(s1);
        let c64: B::V<W64> = b.trunc::<W128, W64>(s2);
        let af = b.trunc::<W64, polyisa_sem::F64>(a64);
        let cf = b.trunc::<W64, polyisa_sem::F64>(c64);
        let v64 = match op {
            Fop::Cmp(p) => {
                let m = fcmp_pred::<B, polyisa_sem::F64>(b, p, true, af, cf);
                let ones = b.konst::<W64>(u64::MAX);
                let zero = b.konst::<W64>(0);
                b.select::<W64>(m, ones, zero)
            }
            _ => {
                let v = fop64(b, op, af, cf);
                b.trunc::<polyisa_sem::F64, W64>(v)
            }
        };
        b.zext::<W64, W128>(v64)
    } else {
        let a32: B::V<W32> = b.trunc::<W128, W32>(s1);
        let c32: B::V<W32> = b.trunc::<W128, W32>(s2);
        let af = b.trunc::<W32, polyisa_sem::F32>(a32);
        let cf = b.trunc::<W32, polyisa_sem::F32>(c32);
        let v32 = match op {
            Fop::Cmp(p) => {
                let m = fcmp_pred::<B, polyisa_sem::F32>(b, p, true, af, cf);
                let ones = b.konst::<W32>(u32::MAX);
                let zero = b.konst::<W32>(0);
                b.select::<W32>(m, ones, zero)
            }
            _ => {
                let v = fop32(b, op, af, cf);
                b.trunc::<polyisa_sem::F32, W32>(v)
            }
        };
        b.zext::<W32, W128>(v32)
    };
    let out = put_lane128(b, s1, res, 0, fbits);
    b.set(sem::xmm_ref(dst), out);
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(dst), z);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VEX のパック浮動小数点。レーンごとに src1(vvvv) と src2(r/m)
/// を演算する。VEX.256 形は上位 128 ビットにも同じ演算を適用し、
/// VEX.128 形は上位をゼロクリアする。
pub fn vpfloat<B: Backend>(
    b: &mut B,
    op: Fop,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s2 = rx(b, ea, 128)?;
    let lo = pfloat_lane(b, op, fbits, true, s1, s2);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h1: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        let h2 = rx_hi(b, ea)?;
        pfloat_lane(b, op, fbits, true, h1, h2)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// 浮動小数点演算の種別。
#[derive(Clone, Copy)]
pub enum Fop {
    Add,
    Sub,
    Mul,
    Div,
    Min,
    Max,
    Sqrt,
    Cmp(u8),
}

fn fop64<B: Backend>(
    b: &mut B,
    op: Fop,
    a: B::V<polyisa_sem::F64>,
    c: B::V<polyisa_sem::F64>,
) -> B::V<polyisa_sem::F64> {
    use polyisa_sem::F64;
    match op {
        Fop::Add => b.fadd::<F64>(a, c),
        Fop::Sub => b.fsub::<F64>(a, c),
        Fop::Mul => b.fmul::<F64>(a, c),
        Fop::Div => b.fdiv::<F64>(a, c),
        Fop::Min => b.fmin::<F64>(a, c),
        Fop::Max => b.fmax::<F64>(a, c),
        // SQRT 系は 2 オペランド（dst = sqrt(src)）なので
        // src1（`a`）ではなく r/m 側の `c` を取る。
        Fop::Sqrt => b.fsqrt::<F64>(c),
        Fop::Cmp(_) => a,
    }
}

pub(super) fn fop32<B: Backend>(
    b: &mut B,
    op: Fop,
    a: B::V<polyisa_sem::F32>,
    c: B::V<polyisa_sem::F32>,
) -> B::V<polyisa_sem::F32> {
    use polyisa_sem::F32;
    match op {
        Fop::Add => b.fadd::<F32>(a, c),
        Fop::Sub => b.fsub::<F32>(a, c),
        Fop::Mul => b.fmul::<F32>(a, c),
        Fop::Div => b.fdiv::<F32>(a, c),
        Fop::Min => b.fmin::<F32>(a, c),
        Fop::Max => b.fmax::<F32>(a, c),
        Fop::Sqrt => b.fsqrt::<F32>(c),
        Fop::Cmp(_) => a,
    }
}

/// スカラ浮動小数点（addsd/subsd/mulsd/divsd/minsd/maxsd/sqrtsd と
/// 単精度形）。`fbits` は 32 または 64。上位は dst のまま。
pub fn sfloat<B: Backend>(
    b: &mut B,
    op: Fop,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a128: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c128 = rx(b, ea, fbits)?;
    let res = if fbits == 64 {
        let a64: B::V<W64> = b.trunc::<W128, W64>(a128);
        let c64: B::V<W64> = b.trunc::<W128, W64>(c128);
        let af = b.trunc::<W64, polyisa_sem::F64>(a64);
        let cf = b.trunc::<W64, polyisa_sem::F64>(c64);
        let v = fop64(b, op, af, cf);
        let v64 = b.trunc::<polyisa_sem::F64, W64>(v);
        b.zext::<W64, W128>(v64)
    } else {
        let a32: B::V<W32> = b.trunc::<W128, W32>(a128);
        let c32: B::V<W32> = b.trunc::<W128, W32>(c128);
        let af = b.trunc::<W32, polyisa_sem::F32>(a32);
        let cf = b.trunc::<W32, polyisa_sem::F32>(c32);
        let v = fop32(b, op, af, cf);
        let v32 = b.trunc::<polyisa_sem::F32, W32>(v);
        b.zext::<W32, W128>(v32)
    };
    let out = put_lane128(b, a128, res, 0, fbits);
    b.set(sem::xmm_ref(dst), out);
    Ok(())
}

/// パック浮動小数点（addps/addpd 等の 4×f32 / 2×f64 の全要素）。
pub fn pfloat<B: Backend>(
    b: &mut B,
    op: Fop,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a128: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c128 = rx(b, ea, 128)?;
    let acc = pfloat_lane(b, op, fbits, false, a128, c128);
    b.set(sem::xmm_ref(dst), acc);
    Ok(())
}

/// 128 ビットレーンのパック浮動小数点（レガシー形の `pfloat` と
/// VEX 形の `vpfloat` が共有する要素演算）。
fn pfloat_lane<B: Backend>(
    b: &mut B,
    op: Fop,
    fbits: u32,
    wide: bool,
    a128: B::V<W128>,
    c128: B::V<W128>,
) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    let n = 128 / fbits;
    for i in 0..n {
        let al = lane128(b, a128, i * fbits, fbits);
        let cl = lane128(b, c128, i * fbits, fbits);
        let res = if fbits == 64 {
            let a64: B::V<W64> = b.trunc::<W128, W64>(al);
            let c64: B::V<W64> = b.trunc::<W128, W64>(cl);
            let af = b.trunc::<W64, polyisa_sem::F64>(a64);
            let cf = b.trunc::<W64, polyisa_sem::F64>(c64);
            let v = match op {
                Fop::Cmp(p) => {
                    let m = fcmp_pred::<B, polyisa_sem::F64>(b, p, wide, af, cf);
                    let ones = b.konst::<W64>(u64::MAX);
                    let zero = b.konst::<W64>(0);
                    b.select::<W64>(m, ones, zero)
                }
                _ => {
                    let v = fop64(b, op, af, cf);
                    b.trunc::<polyisa_sem::F64, W64>(v)
                }
            };
            b.zext::<W64, W128>(v)
        } else {
            let a32: B::V<W32> = b.trunc::<W128, W32>(al);
            let c32: B::V<W32> = b.trunc::<W128, W32>(cl);
            let af = b.trunc::<W32, polyisa_sem::F32>(a32);
            let cf = b.trunc::<W32, polyisa_sem::F32>(c32);
            let v = match op {
                Fop::Cmp(p) => {
                    let m = fcmp_pred::<B, polyisa_sem::F32>(b, p, wide, af, cf);
                    let ones = b.konst::<W32>(u32::MAX);
                    let zero = b.konst::<W32>(0);
                    b.select::<W32>(m, ones, zero)
                }
                _ => {
                    let v = fop32(b, op, af, cf);
                    b.trunc::<polyisa_sem::F32, W32>(v)
                }
            };
            b.zext::<W32, W128>(v)
        };
        acc = put_lane128(b, acc, res, i * fbits, fbits);
    }
    acc
}

/// RCP/RSQRT の 1 要素。近似命令だが、正確な商/逆平方根も
/// 許容される近似として計算する。
fn rcp_rs_elem<B: Backend>(b: &mut B, rsqrt: bool, x: B::V<W32>) -> B::V<W32> {
    use polyisa_sem::F32;
    let onebits = b.konst::<W32>(0x3f80_0000);
    let one = b.trunc::<W32, F32>(onebits);
    let f = b.trunc::<W32, F32>(x);
    let den = if rsqrt { b.fsqrt::<F32>(f) } else { f };
    let q = b.fdiv::<F32>(one, den);
    b.trunc::<F32, W32>(q)
}

/// RCPPS/RSQRTPS の 128 ビット処理。
fn rcp_rs_val<B: Backend>(b: &mut B, rsqrt: bool, v: B::V<W128>) -> B::V<W128> {
    let mut r = b.konst::<W128>(0);
    for i in 0..4u32 {
        let x128 = lane128(b, v, i * 32, 32);
        let x = b.trunc::<W128, W32>(x128);
        let q = rcp_rs_elem(b, rsqrt, x);
        let q128 = b.zext::<W32, W128>(q);
        r = put_lane128(b, r, q128, i * 32, 32);
    }
    r
}

/// RCPPS/RSQRTPS（レガシー）。
pub fn rcp_rs<B: Backend>(
    b: &mut B,
    rsqrt: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let v = rx(b, ea, 128)?;
    let r = rcp_rs_val(b, rsqrt, v);
    b.set(sem::xmm_ref(reg_x(d)), r);
    Ok(())
}

/// RCPSS/RSQRTSS（レガシー）。下位だけを更新する。
pub fn rcp_rs_s<B: Backend>(
    b: &mut B,
    rsqrt: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let old: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let v = rx(b, ea, 32)?;
    let x = b.trunc::<W128, W32>(v);
    let q = rcp_rs_elem(b, rsqrt, x);
    let q128 = b.zext::<W32, W128>(q);
    let r = put_lane128(b, old, q128, 0, 32);
    b.set(sem::xmm_ref(reg_x(d)), r);
    Ok(())
}

/// VRCPPS/VRSQRTPS。
pub fn vrcp_rs<B: Backend>(
    b: &mut B,
    rsqrt: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vun2(b, d, ea, |b, x| rcp_rs_val(b, rsqrt, x))
}

/// VRCPSS/VRSQRTSS。下位は src2 から計算し、128 ビット内の
/// 残りは src1（vvvv）を継承する。
pub fn vrcp_rs_s<B: Backend>(
    b: &mut B,
    rsqrt: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let old: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let v = rx(b, ea, 32)?;
    let x = b.trunc::<W128, W32>(v);
    let q = rcp_rs_elem(b, rsqrt, x);
    let q128 = b.zext::<W32, W128>(q);
    let r = put_lane128(b, old, q128, 0, 32);
    b.set(sem::xmm_ref(dst), r);
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(dst), z);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// CMPPS/CMPPD と VEX の VCMPPS/VCMPPD の判定。`wide` が真なら
/// VEX の 32 述語（pred&0x1F）、偽ならレガシーの 8 述語（pred&7）。
/// _S/_Q の signal 差は例外をモデル化しないので同一視する。
pub(super) fn fcmp_pred<B: Backend, F: polyisa_sem::Width>(
    b: &mut B,
    pred: u8,
    wide: bool,
    a: B::V<F>,
    c: B::V<F>,
) -> B::B {
    let nan_a = {
        let eq = b.feq::<F>(a, a);
        sem::bit_not(b, eq)
    };
    let nan_c = {
        let eq = b.feq::<F>(c, c);
        sem::bit_not(b, eq)
    };
    let unord = sem::bit_or(b, nan_a, nan_c);
    let ord = sem::bit_not(b, unord);
    let eq = b.feq::<F>(a, c);
    let lt = b.flt::<F>(a, c);
    let le = b.fle::<F>(a, c);
    let ge = b.fle::<F>(c, a);
    let gt = b.flt::<F>(c, a);
    let neq = sem::bit_not(b, eq);
    let lt_o = sem::bit_not(b, lt);
    let nlt = sem::bit_or(b, unord, lt_o);
    let le_o = sem::bit_not(b, le);
    let nle = sem::bit_or(b, unord, le_o);
    let neq_u = sem::bit_or(b, unord, neq);
    if !wide {
        return match pred & 7 {
            0 => eq,
            1 => lt,
            2 => le,
            3 => unord,
            4 => neq_u,
            5 => nlt,
            6 => nle,
            _ => ord,
        };
    }
    let ueq = sem::bit_or(b, unord, eq);
    let nge = sem::bit_or(b, unord, lt);
    let ngt = sem::bit_or(b, unord, le);
    let neq_o = sem::bit_and(b, ord, neq);
    // ordered ∧ unordered は常に偽、∨ は常に真。
    let f = sem::bit_and(b, ord, unord);
    let t = sem::bit_or(b, unord, ord);
    match pred & 0x1F {
        0x00 | 0x10 => eq,
        0x01 | 0x11 => lt,
        0x02 | 0x12 => le,
        0x03 | 0x13 => unord,
        0x04 | 0x14 => neq_u,
        0x05 | 0x15 => nlt,
        0x06 | 0x16 => nle,
        0x07 | 0x17 => ord,
        0x08 | 0x18 => ueq,
        0x09 | 0x19 => nge,
        0x0A | 0x1A => ngt,
        0x0B | 0x1B => f,
        0x0C | 0x1C => neq_o,
        0x0D | 0x1D => ge,
        0x0E | 0x1E => gt,
        _ => t,
    }
}

/// CMPSS/CMPSD。下位のみ判定マスク、上位は dst のまま。
pub fn scmp<B: Backend>(
    b: &mut B,
    fbits: u32,
    pred: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a128: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c128 = rx(b, ea, fbits)?;
    let res = if fbits == 64 {
        let a64: B::V<W64> = b.trunc::<W128, W64>(a128);
        let c64: B::V<W64> = b.trunc::<W128, W64>(c128);
        let af = b.trunc::<W64, polyisa_sem::F64>(a64);
        let cf = b.trunc::<W64, polyisa_sem::F64>(c64);
        let m = fcmp_pred::<B, polyisa_sem::F64>(b, pred, false, af, cf);
        let ones = b.konst::<W64>(u64::MAX);
        let zero = b.konst::<W64>(0);
        let m64 = b.select::<W64>(m, ones, zero);
        b.zext::<W64, W128>(m64)
    } else {
        let a32: B::V<W32> = b.trunc::<W128, W32>(a128);
        let c32: B::V<W32> = b.trunc::<W128, W32>(c128);
        let af = b.trunc::<W32, polyisa_sem::F32>(a32);
        let cf = b.trunc::<W32, polyisa_sem::F32>(c32);
        let m = fcmp_pred::<B, polyisa_sem::F32>(b, pred, false, af, cf);
        let ones = b.konst::<W32>(u32::MAX);
        let zero = b.konst::<W32>(0);
        let m32 = b.select::<W32>(m, ones, zero);
        b.zext::<W32, W128>(m32)
    };
    let out = put_lane128(b, a128, res, 0, fbits);
    b.set(sem::xmm_ref(dst), out);
    Ok(())
}

/// UCOMISS/UCOMISD（COMISS/COMISD も同じ旗の規則）。
/// 結果は ZF/PF/CF に書き、OF/SF/AF は 0。
pub fn ucomis<B: Backend>(
    b: &mut B,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let a128: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let c128 = rx(b, ea, fbits)?;
    let (unord, eq, lt) = if fbits == 64 {
        let a64: B::V<W64> = b.trunc::<W128, W64>(a128);
        let c64: B::V<W64> = b.trunc::<W128, W64>(c128);
        let af = b.trunc::<W64, polyisa_sem::F64>(a64);
        let cf = b.trunc::<W64, polyisa_sem::F64>(c64);
        let na = {
            let e = b.feq::<polyisa_sem::F64>(af, af);
            sem::bit_not(b, e)
        };
        let nc = {
            let e = b.feq::<polyisa_sem::F64>(cf, cf);
            sem::bit_not(b, e)
        };
        (
            sem::bit_or(b, na, nc),
            b.feq::<polyisa_sem::F64>(af, cf),
            b.flt::<polyisa_sem::F64>(af, cf),
        )
    } else {
        let a32: B::V<W32> = b.trunc::<W128, W32>(a128);
        let c32: B::V<W32> = b.trunc::<W128, W32>(c128);
        let af = b.trunc::<W32, polyisa_sem::F32>(a32);
        let cf = b.trunc::<W32, polyisa_sem::F32>(c32);
        let na = {
            let e = b.feq::<polyisa_sem::F32>(af, af);
            sem::bit_not(b, e)
        };
        let nc = {
            let e = b.feq::<polyisa_sem::F32>(cf, cf);
            sem::bit_not(b, e)
        };
        (
            sem::bit_or(b, na, nc),
            b.feq::<polyisa_sem::F32>(af, cf),
            b.flt::<polyisa_sem::F32>(af, cf),
        )
    };
    let zf = sem::bit_or(b, unord, eq);
    let cf_out = sem::bit_or(b, unord, lt);
    let f: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(
        sem::FLAG_ZF | sem::FLAG_PF | sem::FLAG_CF | sem::FLAG_OF | sem::FLAG_SF | sem::FLAG_AF,
    );
    let nmask = b.not::<W32>(mask);
    let kept = b.and::<W32>(f, nmask);
    let zf_v = pick(b, zf, sem::FLAG_ZF);
    let pf_v = pick(b, unord, sem::FLAG_PF);
    let cf_v = pick(b, cf_out, sem::FLAG_CF);
    let mut v = b.or::<W32>(kept, zf_v);
    v = b.or::<W32>(v, pf_v);
    v = b.or::<W32>(v, cf_v);
    b.set(eflags_ref(), v);
    Ok(())
}

/// AVX10.2 の enhanced scalar compare。OF/SF/ZF/PF/CF を関係ごとの
/// 5 ビットパターンへ置き、AF を 0 にする。comx/ucomx の invalid
/// 例外強度差は MXCSR 例外生成の未モデルとして残る。
fn comx_parts<B: Backend, F: Width>(b: &mut B, a: B::V<F>, c: B::V<F>) -> (B::B, B::B, B::B) {
    let na = {
        let e = b.feq::<F>(a, a);
        sem::bit_not(b, e)
    };
    let nc = {
        let e = b.feq::<F>(c, c);
        sem::bit_not(b, e)
    };
    (sem::bit_or(b, na, nc), b.feq::<F>(a, c), b.flt::<F>(a, c))
}

/// VCOMXSS/SD/SH と VUCOMXSS/SD/SH。
pub fn vcomx<B: Backend>(
    b: &mut B,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let a128: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let c128 = rx(b, ea, fbits)?;
    let (unord, eq, lt) = if fbits == 64 {
        let aw: B::V<W64> = b.trunc::<W128, W64>(a128);
        let cw: B::V<W64> = b.trunc::<W128, W64>(c128);
        let af = b.trunc::<W64, polyisa_sem::F64>(aw);
        let cf = b.trunc::<W64, polyisa_sem::F64>(cw);
        comx_parts::<B, polyisa_sem::F64>(b, af, cf)
    } else if fbits == 32 {
        let aw: B::V<W32> = b.trunc::<W128, W32>(a128);
        let cw: B::V<W32> = b.trunc::<W128, W32>(c128);
        let af = b.trunc::<W32, polyisa_sem::F32>(aw);
        let cf = b.trunc::<W32, polyisa_sem::F32>(cw);
        comx_parts::<B, polyisa_sem::F32>(b, af, cf)
    } else {
        let aw: B::V<W16> = b.trunc::<W128, W16>(a128);
        let cw: B::V<W16> = b.trunc::<W128, W16>(c128);
        let af = b.trunc::<W16, polyisa_sem::F16>(aw);
        let cf = b.trunc::<W16, polyisa_sem::F16>(cw);
        comx_parts::<B, polyisa_sem::F16>(b, af, cf)
    };
    let eq_or_lt = sem::bit_or(b, eq, lt);
    let not_gt = sem::bit_or(b, unord, eq_or_lt);
    let gt = sem::bit_not(b, not_gt);
    // OF,SF,ZF,PF,CF は unordered=11011、greater=00000、
    // less=10001、equal=11100。AF=0。他旗は保存する。
    let of_v = sem::bit_not(b, gt);
    let sf_v = sem::bit_or(b, unord, eq);
    let zf_v = eq;
    let pf_v = unord;
    let cf_v = sem::bit_or(b, unord, lt);
    let f: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(
        sem::FLAG_ZF | sem::FLAG_PF | sem::FLAG_CF | sem::FLAG_OF | sem::FLAG_SF | sem::FLAG_AF,
    );
    let nmask = b.not::<W32>(mask);
    let kept = b.and::<W32>(f, nmask);
    let of_b = pick(b, of_v, sem::FLAG_OF);
    let sf_b = pick(b, sf_v, sem::FLAG_SF);
    let zf_b = pick(b, zf_v, sem::FLAG_ZF);
    let pf_b = pick(b, pf_v, sem::FLAG_PF);
    let cf_b = pick(b, cf_v, sem::FLAG_CF);
    let mut v = b.or::<W32>(kept, of_b);
    v = b.or::<W32>(v, sf_b);
    v = b.or::<W32>(v, zf_b);
    v = b.or::<W32>(v, pf_b);
    v = b.or::<W32>(v, cf_b);
    b.set(eflags_ref(), v);
    Ok(())
}

/// CVTSI2SD/CVTSI2SS の変換値（ゼロ拡張された 128 ビット）。
fn cvtsi_val<B: Backend>(
    b: &mut B,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<B::V<W128>, B::Exit> {
    let res = if d.rex & 8 != 0 {
        let i64v = decode::rd64(b, ea)?;
        let f = if fbits == 64 {
            let f = b.fcvt_from_s64::<polyisa_sem::F64>(i64v, 0);
            b.trunc::<polyisa_sem::F64, W64>(f)
        } else {
            let f = b.fcvt_from_s64::<polyisa_sem::F32>(i64v, 0);
            let f32 = b.trunc::<polyisa_sem::F32, W32>(f);
            b.zext::<W32, W64>(f32)
        };
        b.zext::<W64, W128>(f)
    } else {
        let i32v = decode::rd32(b, ea)?;
        if fbits == 64 {
            let f = b.fcvt_from_s32::<polyisa_sem::F64>(i32v, 0);
            let f64 = b.trunc::<polyisa_sem::F64, W64>(f);
            b.zext::<W64, W128>(f64)
        } else {
            let f = b.fcvt_from_s32::<polyisa_sem::F32>(i32v, 0);
            let f32 = b.trunc::<polyisa_sem::F32, W32>(f);
            b.zext::<W32, W128>(f32)
        }
    };
    Ok(res)
}

/// `base` の下位 `fbits` を `res` で置き換える。
fn cvt_merge<B: Backend>(b: &mut B, base: B::V<W128>, res: B::V<W128>, fbits: u32) -> B::V<W128> {
    put_lane128(b, base, res, 0, fbits)
}

/// CVTSI2SD/CVTSI2SS。整数を浮動小数点にして下位に書く。上位は dst のまま。
pub fn cvtsi<B: Backend>(
    b: &mut B,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a128: B::V<W128> = b.get(sem::xmm_ref(dst));
    let res = cvtsi_val(b, fbits, d, ea)?;
    let out = cvt_merge(b, a128, res, fbits);
    b.set(sem::xmm_ref(dst), out);
    Ok(())
}

/// CVTTSD2SI/CVTTSS2SI（rm=1 切り捨て）と CVTSD2SI/CVTSS2SI（rm=0 最近接）。
/// dst は GPR（V 幅）。`trunc_rm` が真で切り捨て。
pub fn cvtf2i<B: Backend>(
    b: &mut B,
    fbits: u32,
    trunc_rm: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    dst: Gpr,
) -> Result<(), B::Exit> {
    let s = rx(b, ea, fbits)?;
    let rm = if trunc_rm { 1 } else { 0 };
    // 範囲外・NaN・Inf の応答は整数 indefinite（32bit なら 0x80000000、
    // 64bit ならその 64bit 版）で、飽和ではない。softfloat の汎用変換は
    // 飽和するので、indefinite の条件をこちらで検出して選択する。
    // 32bit 出力では i64 への変換が全パターンを正確に保持する
    // （丸めは整数への丸めで同じ、範囲だけ広い）ため、整数域の
    // 範囲検査で NaN/Inf/範囲外を一律に検出できる。
    // 64bit 出力では入力を境界浮動小数と比較する。f64/f32 では
    // ±2^63 の近傍に丸めのタイが生じうる中間値が存在しないため、
    // `input < 2^63 かつ -2^63 <= input` が正確な有効条件になる
    // （NaN では両比較が偽になり invalid へ落ちる）。
    let v = if fbits == 64 {
        let s64: B::V<W64> = b.trunc::<W128, W64>(s);
        let f = b.trunc::<W64, polyisa_sem::F64>(s64);
        if d.rex & 8 != 0 {
            let wide = b.fcvt_s64::<polyisa_sem::F64>(f, rm);
            let pos_i = b.konst::<W64>(0x43e0_0000_0000_0000);
            let pos = b.trunc::<W64, polyisa_sem::F64>(pos_i);
            let neg_i = b.konst::<W64>(0xc3e0_0000_0000_0000);
            let neg = b.trunc::<W64, polyisa_sem::F64>(neg_i);
            let lt = b.flt::<polyisa_sem::F64>(f, pos);
            let ge = b.fle::<polyisa_sem::F64>(neg, f);
            let one = b.konst::<W64>(1);
            let zero = b.konst::<W64>(0);
            let i1 = b.select::<W64>(lt, one, zero);
            let i2 = b.select::<W64>(ge, one, zero);
            let both = b.and::<W64>(i1, i2);
            let valid = b.cmp::<W64>(polyisa_sem::Cmp::Ne, both, zero);
            let indef = b.konst::<W64>(0x8000_0000_0000_0000);
            b.select::<W64>(valid, wide, indef)
        } else {
            let wide = b.fcvt_s64::<polyisa_sem::F64>(f, rm);
            let lo = b.konst::<W64>(0xffff_ffff_8000_0000);
            let hi = b.konst::<W64>(0x0000_0000_7fff_ffff);
            let ge = b.cmp::<W64>(polyisa_sem::Cmp::GeS, wide, lo);
            let le = b.cmp::<W64>(polyisa_sem::Cmp::LeS, wide, hi);
            let one = b.konst::<W64>(1);
            let zero = b.konst::<W64>(0);
            let i1 = b.select::<W64>(ge, one, zero);
            let i2 = b.select::<W64>(le, one, zero);
            let both = b.and::<W64>(i1, i2);
            let valid = b.cmp::<W64>(polyisa_sem::Cmp::Ne, both, zero);
            let indef = b.konst::<W64>(0xffff_ffff_8000_0000);
            b.select::<W64>(valid, wide, indef)
        }
    } else {
        let s32: B::V<W32> = b.trunc::<W128, W32>(s);
        let f = b.trunc::<W32, polyisa_sem::F32>(s32);
        if d.rex & 8 != 0 {
            let wide = b.fcvt_s64::<polyisa_sem::F32>(f, rm);
            let pos_i = b.konst::<W32>(0x5f00_0000);
            let pos = b.trunc::<W32, polyisa_sem::F32>(pos_i);
            let neg_i = b.konst::<W32>(0xdf00_0000);
            let neg = b.trunc::<W32, polyisa_sem::F32>(neg_i);
            let lt = b.flt::<polyisa_sem::F32>(f, pos);
            let ge = b.fle::<polyisa_sem::F32>(neg, f);
            let one = b.konst::<W64>(1);
            let zero = b.konst::<W64>(0);
            let i1 = b.select::<W64>(lt, one, zero);
            let i2 = b.select::<W64>(ge, one, zero);
            let both = b.and::<W64>(i1, i2);
            let valid = b.cmp::<W64>(polyisa_sem::Cmp::Ne, both, zero);
            let indef = b.konst::<W64>(0x8000_0000_0000_0000);
            b.select::<W64>(valid, wide, indef)
        } else {
            let wide = b.fcvt_s64::<polyisa_sem::F32>(f, rm);
            let lo = b.konst::<W64>(0xffff_ffff_8000_0000);
            let hi = b.konst::<W64>(0x0000_0000_7fff_ffff);
            let ge = b.cmp::<W64>(polyisa_sem::Cmp::GeS, wide, lo);
            let le = b.cmp::<W64>(polyisa_sem::Cmp::LeS, wide, hi);
            let one = b.konst::<W64>(1);
            let zero = b.konst::<W64>(0);
            let i1 = b.select::<W64>(ge, one, zero);
            let i2 = b.select::<W64>(le, one, zero);
            let both = b.and::<W64>(i1, i2);
            let valid = b.cmp::<W64>(polyisa_sem::Cmp::Ne, both, zero);
            let indef = b.konst::<W64>(0xffff_ffff_8000_0000);
            b.select::<W64>(valid, wide, indef)
        }
    };
    if d.rex & 8 != 0 {
        sem::write64(b, dst, v);
    } else {
        let v32: B::V<W32> = b.trunc::<W64, W32>(v);
        let cleared = b.zext::<W32, W64>(v32);
        sem::write64(b, dst, cleared);
    }
    Ok(())
}

/// CVTPS2PD / CVTPD2PS / CVTSS2SD / CVTSD2SS。
/// `to64` で F32→F64、`keep_hi` でスカラ形（上位を dst のまま）。
pub fn cvtff<B: Backend>(
    b: &mut B,
    to64: bool,
    keep_hi: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    use polyisa_sem::{F32, F64};
    let dst = reg_x(d);
    let a128: B::V<W128> = b.get(sem::xmm_ref(dst));
    let src_bits = if to64 { 64 } else { 128 };
    let s = rx(b, ea, src_bits)?;
    let out = if to64 {
        if keep_hi {
            // CVTSS2SD: lo32 → lo64
            let s32: B::V<W32> = b.trunc::<W128, W32>(s);
            let f = b.trunc::<W32, F32>(s32);
            let v = b.fcvt_ff::<F32, F64>(f, 0);
            let v64 = b.trunc::<F64, W64>(v);
            let v128 = b.zext::<W64, W128>(v64);
            put_lane128(b, a128, v128, 0, 64)
        } else {
            // CVTPS2PD: lane0/lane1 の f32 → 2 つの f64。
            // 上位入力は lane1（bits 32-63）なので 32 シフトで引く。
            let lo32: B::V<W32> = b.trunc::<W128, W32>(s);
            let s32k = b.konst::<W128>(32);
            let s_hi = b.shr_l::<W128>(s, s32k);
            let hi32: B::V<W32> = b.trunc::<W128, W32>(s_hi);
            let fl = b.trunc::<W32, F32>(lo32);
            let fh = b.trunc::<W32, F32>(hi32);
            let vl = b.fcvt_ff::<F32, F64>(fl, 0);
            let vh = b.fcvt_ff::<F32, F64>(fh, 0);
            let vl64 = b.trunc::<F64, W64>(vl);
            let vh64 = b.trunc::<F64, W64>(vh);
            let lo = b.zext::<W64, W128>(vl64);
            let vh128 = b.zext::<W64, W128>(vh64);
            put_lane128(b, lo, vh128, 64, 64)
        }
    } else if keep_hi {
        // CVTSD2SS: lo64 → lo32
        let s64: B::V<W64> = b.trunc::<W128, W64>(s);
        let f = b.trunc::<W64, F64>(s64);
        let v = b.fcvt_ff::<F64, F32>(f, 0);
        let v32 = b.trunc::<F32, W32>(v);
        let v128 = b.zext::<W32, W128>(v32);
        put_lane128(b, a128, v128, 0, 32)
    } else {
        // CVTPD2PS: 2 つの f64 → lo64 の 2 つの f32、hi64 は 0
        let lo64: B::V<W64> = b.trunc::<W128, W64>(s);
        let k64c = b.konst::<W128>(64);
        let hi64v = b.shr_l::<W128>(s, k64c);
        let hi64: B::V<W64> = b.trunc::<W128, W64>(hi64v);
        let fl = b.trunc::<W64, F64>(lo64);
        let fh = b.trunc::<W64, F64>(hi64);
        let vl = b.fcvt_ff::<F64, F32>(fl, 0);
        let vh = b.fcvt_ff::<F64, F32>(fh, 0);
        let vl32 = b.trunc::<F32, W32>(vl);
        let vh32 = b.trunc::<F32, W32>(vh);
        let lo = b.zext::<W32, W128>(vl32);
        let vh128 = b.zext::<W32, W128>(vh32);
        put_lane128(b, lo, vh128, 32, 32)
    };
    b.set(sem::xmm_ref(dst), out);
    Ok(())
}

/// VEX パック CVT の変換方向。
#[derive(Clone, Copy)]
pub enum CvtK {
    /// VCVTPS2PD。f32 → f64（拡大）。
    Ps2Pd,
    /// VCVTPD2PS。f64 → f32（縮小、dst は常に xmm）。
    Pd2Ps,
    /// VCVTPD2DQ。f64 → s32（最近接丸め、dst は常に xmm）。
    Pd2Dq,
    /// VCVTTPD2DQ。f64 → s32（切り捨て、dst は常に xmm）。
    TPd2Dq,
    /// VCVTPS2DQ。f32 → s32（最近接丸め、同幅）。
    Ps2Dq,
    /// VCVTTPS2DQ。f32 → s32（切り捨て、同幅）。
    TPs2Dq,
    /// VCVTDQ2PD。s32 → f64（拡大）。
    Dq2Pd,
    /// VCVTDQ2PS。s32 → f32（同幅）。
    Dq2Ps,
}

/// s の `base` から 2 つの 32 ビット要素を f64 に変換して
/// 0/64 ビットに置く（ps2pd/dq2pd の各 128 ビット出力）。
fn cvt_widen_lane<B: Backend>(b: &mut B, int: bool, s: B::V<W128>, base: u32) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    for i in 0..2u32 {
        let l = lane128(b, s, (base + i) * 32, 32);
        let v32: B::V<W32> = b.trunc::<W128, W32>(l);
        let v64: B::V<W64> = if int {
            let f = b.fcvt_from_s32::<polyisa_sem::F64>(v32, 0);
            b.trunc::<polyisa_sem::F64, W64>(f)
        } else {
            let f = b.trunc::<W32, polyisa_sem::F32>(v32);
            let g = b.fcvt_ff::<polyisa_sem::F32, polyisa_sem::F64>(f, 0);
            b.trunc::<polyisa_sem::F64, W64>(g)
        };
        let v128 = b.zext::<W64, W128>(v64);
        acc = put_lane128(b, acc, v128, i * 64, 64);
    }
    acc
}

/// s の 2 つの f64 を 32 ビット要素に変換して下位 64 ビットに置く
/// （pd2ps/pd2dq の各 128 ビットソース）。
fn cvt_narrow_lane<B: Backend>(b: &mut B, kind: CvtK, s: B::V<W128>) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    for i in 0..2u32 {
        let l = lane128(b, s, i * 64, 64);
        let v64: B::V<W64> = b.trunc::<W128, W64>(l);
        let f = b.trunc::<W64, polyisa_sem::F64>(v64);
        let r32: B::V<W32> = match kind {
            CvtK::Pd2Ps => {
                let g = b.fcvt_ff::<polyisa_sem::F64, polyisa_sem::F32>(f, 0);
                b.trunc::<polyisa_sem::F32, W32>(g)
            }
            CvtK::Pd2Dq => b.fcvt_s32::<polyisa_sem::F64>(f, 0),
            _ => b.fcvt_s32::<polyisa_sem::F64>(f, 1),
        };
        let r128 = b.zext::<W32, W128>(r32);
        acc = put_lane128(b, acc, r128, i * 32, 32);
    }
    acc
}

/// s の 4 つの 32 ビット要素を同幅で相互変換する
/// （dq2ps/ps2dq/tps2dq の各 128 ビットレーン）。
fn cvt_same_lane<B: Backend>(b: &mut B, kind: CvtK, s: B::V<W128>) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    for i in 0..4u32 {
        let l = lane128(b, s, i * 32, 32);
        let v32: B::V<W32> = b.trunc::<W128, W32>(l);
        let r32: B::V<W32> = match kind {
            CvtK::Dq2Ps => {
                let f = b.fcvt_from_s32::<polyisa_sem::F32>(v32, 0);
                b.trunc::<polyisa_sem::F32, W32>(f)
            }
            CvtK::Ps2Dq => {
                let f = b.trunc::<W32, polyisa_sem::F32>(v32);
                b.fcvt_s32::<polyisa_sem::F32>(f, 0)
            }
            _ => {
                let f = b.trunc::<W32, polyisa_sem::F32>(v32);
                b.fcvt_s32::<polyisa_sem::F32>(f, 1)
            }
        };
        let r128 = b.zext::<W32, W128>(r32);
        acc = put_lane128(b, acc, r128, i * 32, 32);
    }
    acc
}

/// VEX のパック変換。L=1 での読み・書き幅は `kind` ごとに決まる。
pub fn vcvtp<B: Backend>(
    b: &mut B,
    kind: CvtK,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    match kind {
        CvtK::Dq2Ps | CvtK::Ps2Dq | CvtK::TPs2Dq => {
            let s = rx(b, ea, 128)?;
            let lo = cvt_same_lane(b, kind, s);
            b.set(sem::xmm_ref(dst), lo);
            let hi = if d.vex_l {
                let h = rx_hi(b, ea)?;
                cvt_same_lane(b, kind, h)
            } else {
                b.konst::<W128>(0)
            };
            b.set(sem::ymm_hi_ref(dst), hi);
            sem::clear_zmm_hi(b, (dst).0);
        }
        CvtK::Ps2Pd | CvtK::Dq2Pd => {
            // 読み幅 = dst/2（L=0 は 64、L=1 は 128）。
            let s = rx(b, ea, if d.vex_l { 128 } else { 64 })?;
            let int = matches!(kind, CvtK::Dq2Pd);
            let lo = cvt_widen_lane(b, int, s, 0);
            b.set(sem::xmm_ref(dst), lo);
            let hi = if d.vex_l {
                cvt_widen_lane(b, int, s, 2)
            } else {
                b.konst::<W128>(0)
            };
            b.set(sem::ymm_hi_ref(dst), hi);
            sem::clear_zmm_hi(b, (dst).0);
        }
        CvtK::Pd2Ps | CvtK::Pd2Dq | CvtK::TPd2Dq => {
            // 出力は常に xmm。L=1 は上位 128 ソースの変換結果を
            // 下位の結果の後ろに並べる。
            let s = rx(b, ea, 128)?;
            let mut out = cvt_narrow_lane(b, kind, s);
            if d.vex_l {
                let h = rx_hi(b, ea)?;
                let h2 = cvt_narrow_lane(b, kind, h);
                out = put_lane128(b, out, h2, 64, 64);
            }
            b.set(sem::xmm_ref(dst), out);
            let z = b.konst::<W128>(0);
            b.set(sem::ymm_hi_ref(dst), z);
            sem::clear_zmm_hi(b, (dst).0);
        }
    }
    Ok(())
}

/// レガシー xmm 形のパック CVT（0F 5B/E6）。dst を丸ごと上書きする。
pub fn pcvtp<B: Backend>(
    b: &mut B,
    kind: CvtK,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let v = match kind {
        CvtK::Dq2Ps | CvtK::Ps2Dq | CvtK::TPs2Dq => {
            let s = rx(b, ea, 128)?;
            cvt_same_lane(b, kind, s)
        }
        CvtK::Ps2Pd | CvtK::Dq2Pd => {
            let s = rx(b, ea, 64)?;
            cvt_widen_lane(b, matches!(kind, CvtK::Dq2Pd), s, 0)
        }
        CvtK::Pd2Ps | CvtK::Pd2Dq | CvtK::TPd2Dq => {
            let s = rx(b, ea, 128)?;
            cvt_narrow_lane(b, kind, s)
        }
    };
    b.set(sem::xmm_ref(dst), v);
    Ok(())
}

/// VCVTSS2SD/VCVTSD2SS。下位のみ変換し、残りは vvvv ソースとマージ。
pub fn vcvtsf<B: Backend>(
    b: &mut B,
    to64: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    // ソースは m32（ss2sd）または m64（sd2ss）のみを読む。
    let s = rx(b, ea, if to64 { 32 } else { 64 })?;
    let res = if to64 {
        let l = lane128(b, s, 0, 32);
        let v32: B::V<W32> = b.trunc::<W128, W32>(l);
        let f = b.trunc::<W32, polyisa_sem::F32>(v32);
        let g = b.fcvt_ff::<polyisa_sem::F32, polyisa_sem::F64>(f, 0);
        let v64 = b.trunc::<polyisa_sem::F64, W64>(g);
        b.zext::<W64, W128>(v64)
    } else {
        let l = lane128(b, s, 0, 64);
        let v64: B::V<W64> = b.trunc::<W128, W64>(l);
        let f = b.trunc::<W64, polyisa_sem::F64>(v64);
        let g = b.fcvt_ff::<polyisa_sem::F64, polyisa_sem::F32>(f, 0);
        let v32 = b.trunc::<polyisa_sem::F32, W32>(g);
        b.zext::<W32, W128>(v32)
    };
    let out = cvt_merge(b, s1, res, if to64 { 64 } else { 32 });
    b.set(sem::xmm_ref(dst), out);
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(dst), z);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VCVTSI2SS/SD。レガシーと同じ変換を vvvv ソースへマージする。
pub fn vcvtsi<B: Backend>(
    b: &mut B,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let res = cvtsi_val(b, fbits, d, ea)?;
    let out = cvt_merge(b, s1, res, fbits);
    b.set(sem::xmm_ref(dst), out);
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(dst), z);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VCVTUSI2SS/SD。unsigned 整数を浮動小数点に変換し、src1 の上位と
/// マージする。整数幅は vex_w（0=32、1=64）。
pub fn ecvtusi<B: Backend>(
    b: &mut B,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = decode::reg_x5(d);
    let s1: B::V<W128> = b.get(sem::zreg_ref(d.vex_v, 0));
    let res = if d.vex_w {
        let i64v = decode::rd64(b, ea)?;
        if fbits == 64 {
            let f = b.fcvt_from_u64::<polyisa_sem::F64>(i64v, 0);
            let f64 = b.trunc::<polyisa_sem::F64, W64>(f);
            b.zext::<W64, W128>(f64)
        } else {
            let f = b.fcvt_from_u64::<polyisa_sem::F32>(i64v, 0);
            let f32 = b.trunc::<polyisa_sem::F32, W32>(f);
            let f64 = b.zext::<W32, W64>(f32);
            b.zext::<W64, W128>(f64)
        }
    } else {
        let i32v = decode::rd32(b, ea)?;
        if fbits == 64 {
            let f = b.fcvt_from_u32::<polyisa_sem::F64>(i32v, 0);
            let f64 = b.trunc::<polyisa_sem::F64, W64>(f);
            b.zext::<W64, W128>(f64)
        } else {
            let f = b.fcvt_from_u32::<polyisa_sem::F32>(i32v, 0);
            let f32 = b.trunc::<polyisa_sem::F32, W32>(f);
            let f64 = b.zext::<W32, W64>(f32);
            b.zext::<W64, W128>(f64)
        }
    };
    let out = cvt_merge(b, s1, res, fbits);
    b.set(sem::zreg_ref(dst, 0), out);
    let zero = b.konst::<W128>(W128::from_u128(0));
    for p in 1..4 {
        b.set(sem::zreg_ref(dst, p), zero);
    }
    Ok(())
}

/// VCVTTSS2USI/SD2USI。浮動小数点を unsigned 整数に truncate 変換して
/// GPR に書く。整数幅は vex_w（0=32、1=64）。範囲外・NaN は全ビット 1 の
/// 不定値になる。
pub fn ecvttusi<B: Backend>(
    b: &mut B,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    dst: Gpr,
) -> Result<(), B::Exit> {
    let s = rx(b, ea, fbits)?;
    let wide = if fbits == 64 {
        let s64: B::V<W64> = b.trunc::<W128, W64>(s);
        let f = b.trunc::<W64, polyisa_sem::F64>(s64);
        b.fcvt_u64::<polyisa_sem::F64>(f, 1)
    } else {
        let s32: B::V<W32> = b.trunc::<W128, W32>(s);
        let f = b.trunc::<W32, polyisa_sem::F32>(s32);
        b.fcvt_u64::<polyisa_sem::F32>(f, 1)
    };
    // 範囲検査: 入力が [0, 2^32) / [0, 2^64) に無いときは不定値。負入力は
    // truncate 結果が 0 にならない限り範囲外。NaN も範囲外。
    let v = if d.vex_w {
        wide
    } else {
        let hi = b.konst::<W64>(0x1_0000_0000);
        let lt = b.cmp::<W64>(polyisa_sem::Cmp::LtU, wide, hi);
        let one = b.konst::<W64>(1);
        let zero = b.konst::<W64>(0);
        let i = b.select::<W64>(lt, one, zero);
        let valid = b.cmp::<W64>(polyisa_sem::Cmp::Ne, i, zero);
        let indef = b.konst::<W64>(0xffff_ffff);
        b.select::<W64>(valid, wide, indef)
    };
    if d.vex_w {
        sem::write64(b, dst, v);
    } else {
        let v32: B::V<W32> = b.trunc::<W64, W32>(v);
        let cleared = b.zext::<W32, W64>(v32);
        sem::write64(b, dst, cleared);
    }
    Ok(())
}

/// VDPPS（レーン単位）/VDPPD。
pub fn vdpp<B: Backend>(
    b: &mut B,
    fbits: u32,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vbin2(b, d, ea, |b, a, c| dpp_val(b, fbits, imm, a, c))
}

/// VROUNDPS/VROUNDPD。
pub fn vroundp<B: Backend>(
    b: &mut B,
    fbits: u32,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vun2(b, d, ea, |b, s| round_p_val(b, fbits, round_rm(imm), s))
}

/// VROUNDSS/VROUNDSD。下位のみ丸め、残りは vvvv ソースとマージ。
pub fn vrounds<B: Backend>(
    b: &mut B,
    fbits: u32,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let c = rx(b, ea, fbits)?;
    let z128 = b.konst::<W128>(0);
    let res = if fbits == 64 {
        let __h0 = flane64(b, c, 0);
        let r = frint_f64(b, __h0, round_rm(imm));
        put_flane64(b, z128, r, 0)
    } else {
        let __h1 = flane32(b, c, 0);
        let r = frint_f32(b, __h1, round_rm(imm));
        put_flane32(b, z128, r, 0)
    };
    let out = cvt_merge(b, s1, res, fbits);
    b.set(sem::xmm_ref(dst), out);
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(dst), z);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// fcvt の丸めモード（aarch64 sem と同じ値域）。
pub(super) const RM_RNE: u8 = 0;

pub(super) const RM_RTZ: u8 = 1;

const RM_RDN: u8 = 2;

const RM_RUP: u8 = 3;

/// 32 ビット浮動小数点レーンを取り出す。
pub(super) fn flane32<B: Backend>(b: &mut B, v: B::V<W128>, i: u32) -> B::V<F32> {
    let l = lane128(b, v, i * 32, 32);
    let w: B::V<W32> = b.trunc::<W128, W32>(l);
    b.trunc::<W32, F32>(w)
}

/// 64 ビット浮動小数点レーンを取り出す。
pub(super) fn flane64<B: Backend>(b: &mut B, v: B::V<W128>, i: u32) -> B::V<F64> {
    let l = lane128(b, v, i * 64, 64);
    let w: B::V<W64> = b.trunc::<W128, W64>(l);
    b.trunc::<W64, F64>(w)
}

/// 浮動小数点値を `dst` のレーン `i` へ書く。
pub(super) fn put_flane32<B: Backend>(
    b: &mut B,
    dst: B::V<W128>,
    v: B::V<F32>,
    i: u32,
) -> B::V<W128> {
    let w: B::V<W32> = b.trunc::<F32, W32>(v);
    let w128 = b.zext::<W32, W128>(w);
    put_lane128(b, dst, w128, i * 32, 32)
}

pub(super) fn put_flane64<B: Backend>(
    b: &mut B,
    dst: B::V<W128>,
    v: B::V<F64>,
    i: u32,
) -> B::V<W128> {
    let w: B::V<W64> = b.trunc::<F64, W64>(v);
    let w128 = b.zext::<W64, W128>(w);
    put_lane128(b, dst, w128, i * 64, 64)
}

/// 浮動小数点値を整数丸めする。|a| >= 2^63 や NaN/Inf はそのまま返す
/// （aarch64 の frint と同じ近似）。
fn frint_f32<B: Backend>(b: &mut B, a: B::V<F32>, rm: u8) -> B::V<F32> {
    let lim = b.konst::<F32>(0x5f00_0000);
    let kz = b.konst::<F32>(0);
    // |a|。fsgnjx は符号ビットの XOR なので a,a を渡すと符号は 0 に
    // なる（+0 と XOR すると元の符号が残るので abs にならない）。
    let abs = b.fsgnjx::<F32>(a, a);
    let small = b.flt::<F32>(abs, lim);
    let i = b.fcvt_s64::<F32>(a, rm);
    let r = b.fcvt_from_s64::<F32>(i, RM_RNE);
    let via_int = b.select::<F32>(small, r, a);
    let ordered = b.feq::<F32>(a, a);
    let nan_passthru = b.select::<F32>(ordered, via_int, a);
    // 整数経由の丸めは ±0 の符号を失う。結果が 0 のとき符号は入力に
    // 倣う（roundss は「結果が 0 なら入力と同じ符号」）。fsgnj で a の
    // 符号を 0 に載せる。
    let is_zero = b.feq::<F32>(nan_passthru, kz);
    let signed_zero = b.fsgnj::<F32>(kz, a);
    b.select::<F32>(is_zero, signed_zero, nan_passthru)
}

fn frint_f64<B: Backend>(b: &mut B, a: B::V<F64>, rm: u8) -> B::V<F64> {
    let lim = b.konst::<F64>(0x43e0_0000_0000_0000);
    let kz = b.konst::<F64>(0);
    let abs = b.fsgnjx::<F64>(a, a);
    let small = b.flt::<F64>(abs, lim);
    let i = b.fcvt_s64::<F64>(a, rm);
    let r = b.fcvt_from_s64::<F64>(i, RM_RNE);
    let via_int = b.select::<F64>(small, r, a);
    let ordered = b.feq::<F64>(a, a);
    let nan_passthru = b.select::<F64>(ordered, via_int, a);
    let is_zero = b.feq::<F64>(nan_passthru, kz);
    let signed_zero = b.fsgnj::<F64>(kz, a);
    b.select::<F64>(is_zero, signed_zero, nan_passthru)
}

/// HADDPD/HADDPS/HSUBPD/HSUBPS の 128 ビットレーン内演算。
/// 隣接ペアを加減算し、src1 側ペアを下位、src2 側ペアを上位に
/// 詰める（phaddsub の浮動小数点版）。
fn phaddsub_f_val<B: Backend>(
    b: &mut B,
    sub: bool,
    fbits: u32,
    a: B::V<W128>,
    c: B::V<W128>,
) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    let n = 64 / fbits;
    for (src_i, s) in [a, c].into_iter().enumerate() {
        for i in 0..n {
            let at = (src_i as u32 * n + i) * fbits;
            if fbits == 64 {
                let x = flane64(b, s, 2 * i);
                let y = flane64(b, s, 2 * i + 1);
                let r = if sub {
                    b.fsub::<F64>(x, y)
                } else {
                    b.fadd::<F64>(x, y)
                };
                acc = put_flane64(b, acc, r, at / 64);
            } else {
                let x = flane32(b, s, 2 * i);
                let y = flane32(b, s, 2 * i + 1);
                let r = if sub {
                    b.fsub::<F32>(x, y)
                } else {
                    b.fadd::<F32>(x, y)
                };
                acc = put_flane32(b, acc, r, at / 32);
            }
        }
    }
    acc
}

/// HADDPD/HADDPS/HSUBPD/HSUBPS。
pub fn phaddsub_f<B: Backend>(
    b: &mut B,
    sub: bool,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let acc = phaddsub_f_val(b, sub, fbits, a, c);
    b.set(sem::xmm_ref(dst), acc);
    Ok(())
}

/// VHADDPD/VHADDPS/VHSUBPD/VHSUBPS。VEX.256 も 128 ビット
/// レーンごとの独立演算なので `vbin2` で上下に展開する。
pub fn vphaddsub_f<B: Backend>(
    b: &mut B,
    sub: bool,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vbin2(b, d, ea, |b, a, c| phaddsub_f_val(b, sub, fbits, a, c))
}

/// ADDSUBPD/ADDSUBPS の 128 ビットレーン内演算。偶数レーンは
/// 減算、奇数レーンは加算。
fn addsub_val<B: Backend>(b: &mut B, fbits: u32, a: B::V<W128>, c: B::V<W128>) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    for i in 0..(128 / fbits) {
        let sub = i % 2 == 0;
        if fbits == 64 {
            let x = flane64(b, a, i);
            let y = flane64(b, c, i);
            let r = if sub {
                b.fsub::<F64>(x, y)
            } else {
                b.fadd::<F64>(x, y)
            };
            acc = put_flane64(b, acc, r, i);
        } else {
            let x = flane32(b, a, i);
            let y = flane32(b, c, i);
            let r = if sub {
                b.fsub::<F32>(x, y)
            } else {
                b.fadd::<F32>(x, y)
            };
            acc = put_flane32(b, acc, r, i);
        }
    }
    acc
}

/// ADDSUBPD/ADDSUBPS。
pub fn addsub<B: Backend>(
    b: &mut B,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let acc = addsub_val(b, fbits, a, c);
    b.set(sem::xmm_ref(dst), acc);
    Ok(())
}

/// VADDSUBPD/VADDSUBPS。
pub fn vaddsub<B: Backend>(
    b: &mut B,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vbin2(b, d, ea, |b, a, c| addsub_val(b, fbits, a, c))
}

/// DPPS/DPPD のレーン計算。imm[7:4] が掛けるレーン、imm[3:0] が結果を書くレーン。
fn dpp_val<B: Backend>(b: &mut B, fbits: u32, imm: u8, a: B::V<W128>, c: B::V<W128>) -> B::V<W128> {
    let lanes = 128 / fbits;
    let mut acc = b.konst::<W128>(0);
    if fbits == 64 {
        let mut sum = b.konst::<F64>(0);
        for i in 0..lanes {
            if imm >> (4 + i) & 1 == 1 {
                let x = flane64(b, a, i);
                let y = flane64(b, c, i);
                let p = b.fmul::<F64>(x, y);
                sum = b.fadd::<F64>(sum, p);
            }
        }
        for i in 0..lanes {
            if imm >> i & 1 == 1 {
                acc = put_flane64(b, acc, sum, i);
            }
        }
    } else {
        let mut sum = b.konst::<F32>(0);
        for i in 0..lanes {
            if imm >> (4 + i) & 1 == 1 {
                let x = flane32(b, a, i);
                let y = flane32(b, c, i);
                let p = b.fmul::<F32>(x, y);
                sum = b.fadd::<F32>(sum, p);
            }
        }
        for i in 0..lanes {
            if imm >> i & 1 == 1 {
                acc = put_flane32(b, acc, sum, i);
            }
        }
    }
    acc
}

/// DPPS/DPPD。imm[7:4] が掛けるレーン、imm[3:0] が結果を書くレーン。
pub fn dpp<B: Backend>(
    b: &mut B,
    fbits: u32,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let r = dpp_val(b, fbits, imm, a, c);
    b.set(sem::xmm_ref(dst), r);
    Ok(())
}

/// ROUNDPS/ROUNDPD。全レーンを imm[1:0] の丸めモードで整数丸めする。
/// MXCSR の例外マスク・フラグ反映と imm[3] の MXCSR 参照は未対応。
fn round_rm(imm: u8) -> u8 {
    match imm & 3 {
        1 => RM_RDN,
        2 => RM_RUP,
        3 => RM_RTZ,
        _ => RM_RNE,
    }
}

/// ROUNDPS/ROUNDPD の全レーン丸め。
fn round_p_val<B: Backend>(b: &mut B, fbits: u32, rm: u8, c: B::V<W128>) -> B::V<W128> {
    let mut acc = b.konst::<W128>(0);
    for i in 0..(128 / fbits) {
        if fbits == 64 {
            let __h0 = flane64(b, c, i);
            let r = frint_f64(b, __h0, rm);
            acc = put_flane64(b, acc, r, i);
        } else {
            let __h1 = flane32(b, c, i);
            let r = frint_f32(b, __h1, rm);
            acc = put_flane32(b, acc, r, i);
        }
    }
    acc
}

/// ROUNDPS/ROUNDPD。全レーンを imm[1:0] の丸めモードで整数丸めする。
pub fn round_p<B: Backend>(
    b: &mut B,
    fbits: u32,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let c = rx(b, ea, 128)?;
    let r = round_p_val(b, fbits, round_rm(imm), c);
    b.set(sem::xmm_ref(dst), r);
    Ok(())
}

/// ROUNDSS/ROUNDSD。下位レーンのみ丸め、上位は dst のまま。
pub fn round_s<B: Backend>(
    b: &mut B,
    fbits: u32,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let rm = match imm & 3 {
        1 => RM_RDN,
        2 => RM_RUP,
        3 => RM_RTZ,
        _ => RM_RNE,
    };
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, fbits)?;
    let acc = if fbits == 64 {
        let __h2 = flane64(b, c, 0);
        let r = frint_f64(b, __h2, rm);
        put_flane64(b, a, r, 0)
    } else {
        let __h3 = flane32(b, c, 0);
        let r = frint_f32(b, __h3, rm);
        put_flane32(b, a, r, 0)
    };
    b.set(sem::xmm_ref(dst), acc);
    Ok(())
}

/// LDMXCSR。m32 を MXCSR へ読み込む。
pub fn ldmxcsr<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    if let Rm::Mem { a, .. } = ea {
        let v: B::V<W32> = b.load::<W32>(*a, sem::DATA_READ)?;
        b.set(sem::mxcsr_ref(), v);
    }
    Ok(())
}

/// STMXCSR。MXCSR を m32 へ書く。
pub fn stmxcsr<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    if let Rm::Mem { a, .. } = ea {
        let a = *a;
        let v: B::V<W32> = b.get(sem::mxcsr_ref());
        b.store::<W32>(a, v, sem::DATA_WRITE)?;
    }
    Ok(())
}
