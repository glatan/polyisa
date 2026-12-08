// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC の浮動小数点演算・変換・比較・FP ロード/ストアである。

use polyisa_sem::{Backend, Cmp, F32, F64, Flow, W32, W64, Width};

use super::control::{cond_val_cc, cond_val_f, rcond_cmp, unimp};
use super::mem::eff_addr;
use super::state::{
    DATA_READ, DATA_WRITE, Fpr, Gpr, Src2, fprs_ref, fsr_ref, inv_b, psr_ref, read, tstate_ref,
    tt_ref,
};

/// FP が有効か確かめる。V7/V8 は PSR.EF（ビット 12）、V9 は
/// PSTATE.PEF（PSTATE 桁のビット 4、TSTATE ではビット 12）を見る。
/// 無効なら fp_disabled トラップ（V8 の 0x04、V9 の 0x20）。
/// FSR の cexc/aexc/tem による IEEE 例外機構は持たない。
/// Ref: SPEC-SPARC-V8 (Version 8) §The Floating-point Unit;
/// SPEC-SPARC-V9 §PSTATE, §Trap Type.
pub(super) fn fp_check<B: Backend>(b: &mut B) -> Flow<B> {
    let v9 = b.param::<super::super::Word64Param>();
    let en = if v9 {
        // PEF（TSTATE bit12）と FPRS.FEF（bit2）の両方が要る。
        let ts = b.get(tstate_ref());
        let sh = b.konst::<W64>(12);
        let s = b.shr_l::<W64>(ts, sh);
        let one = b.konst::<W64>(1);
        let m = b.and::<W64>(s, one);
        let zero = b.konst::<W64>(0);
        let pef = b.cmp::<W64>(Cmp::Ne, m, zero);
        let fprs = b.get(fprs_ref());
        let fm = b.konst::<W64>(0b100);
        let f = b.and::<W64>(fprs, fm);
        let fef = b.cmp::<W64>(Cmp::Ne, f, zero);
        // FEF=0 なら fp_disabled。
        let fef_dis = inv_b(b, fef);
        b.if_then(fef_dis, |bb| {
            let tt = bb.konst::<W64>(0x20);
            bb.set(tt_ref(), tt);
            Err(bb.raise(polyisa_sem::GuestException {
                kind: polyisa_sem::ExceptionKind::Trap,
                code: 0x20,
                addr: None,
                in_delay_slot: false,
            }))
        })?;
        pef
    } else {
        let psr = b.get(psr_ref());
        let m = b.konst::<W32>(1 << 12);
        let masked = b.and::<W32>(psr, m);
        let zero = b.konst::<W32>(0);
        b.cmp::<W32>(Cmp::Ne, masked, zero)
    };
    let dis = inv_b(b, en);
    let code = if v9 { 0x20 } else { 0x04 };
    b.if_then(dis, |bb| {
        let tt = bb.konst::<W64>(code);
        bb.set(tt_ref(), tt);
        Err(bb.raise(polyisa_sem::GuestException {
            kind: polyisa_sem::ExceptionKind::Trap,
            code,
            addr: None,
            in_delay_slot: false,
        }))
    })?;
    Ok(())
}

/// d 形命令の rd/rs 桁を f 配列のスロット番号に写す。
/// f 配列は 32 個の倍精度スロットを持ち、V9 では命令桁の bit0 が
/// レジスタ番号の bit5 を担う（%f32-%f62 偶数は bit0=1 の
/// rd=1,3,...,31）。6 ビット番号は (x&0x1e)|((x&1)<<5) なので、
/// スロット番号はその半分の (x>>1)|((x&1)<<4)。V8 は 16 スロット
/// のみ有効。
/// Ref: SPEC-SPARC-V9 §Floating-Point Register Number Encoding.
fn dreg_num<B: Backend>(b: &mut B, x: u8) -> u8 {
    if b.param::<super::super::Word64Param>() {
        (x >> 1) | ((x & 1) << 4)
    } else {
        (x >> 1) & 0xf
    }
}

/// 単精度 %fN の読み出し。スロット N>>1 の半分（N 偶数=上位
/// 32 ビット、奇数=下位 32 ビット）をゼロ拡張して返す。
/// 偶数 %fN が倍精度レジスタの上位半分を成すエイリアスは
/// Ref: SPEC-SPARC-V9 §Floating-Point Registers（単精度と倍精度の
///      レジスタ配置図）。
pub(super) fn fget_single<B: Backend>(b: &mut B, n: u8) -> Result<B::V<W64>, B::Exit> {
    let v: B::V<W64> = b.get(Fpr(n >> 1).state());
    if n & 1 == 0 {
        let sh = b.konst::<W64>(32);
        Ok(b.shr_l::<W64>(v, sh))
    } else {
        let m = b.konst::<W64>(0xffff_ffff);
        Ok(b.and::<W64>(v, m))
    }
}

/// f レジスタへの書き込みで FPRS の dirty ビットを立てる。
/// 変更が下半分（%f0-%f31 とエイリアスするスロット 0-15）に及ぶ
/// とき DL（bit0）、上半分（%f32-%f62、スロット 16-31）に及ぶとき
/// DU（bit1）を立てる。引数は書き込みが及ぶスロット番号の両端。
/// Ref: SPEC-SPARC-V9 §FPRS_dirty_lower, §FPRS_dirty_upper.
pub(super) fn fprs_dirty<B: Backend>(b: &mut B, lo: u8, hi: u8) {
    let f = b.get(fprs_ref());
    let mut bits = 0u64;
    if lo < 16 {
        bits |= 0b01;
    }
    if hi >= 16 {
        bits |= 0b10;
    }
    let bit = b.konst::<W64>(bits);
    let f = b.or::<W64>(f, bit);
    b.set(fprs_ref(), f);
}

/// d 形命令の 64 ビット読み出し。`x` は rd/rs 桁の生の値。
/// Ref: SPEC-SPARC-V9 §Floating-Point Data Types.
pub(super) fn fgetw64<B: Backend>(b: &mut B, x: u8) -> Result<B::V<W64>, B::Exit> {
    let d = dreg_num::<B>(b, x);
    Ok(b.get(Fpr(d).state()))
}

pub(super) fn fputw64<B: Backend>(b: &mut B, x: u8, v: B::V<W64>) -> Result<(), B::Exit> {
    let d = dreg_num::<B>(b, x);
    b.set(Fpr(d).state(), v);
    fprs_dirty(b, d, d);
    Ok(())
}

/// 単精度 %fN の書き込み。スロット N>>1 の半分だけを差し替える
/// （N 偶数=上位、奇数=下位）。単精度は %f0-%f31（下半分）だけを
/// 指すので FPRS.DL（bit0）を立てる。
/// Ref: SPEC-SPARC-V9 §Floating-Point Registers, §FPRS_dirty_lower.
pub(super) fn fput_slot<B: Backend>(b: &mut B, n: u8, v: B::V<W64>) {
    let old = b.get(Fpr(n >> 1).state());
    let m32 = b.konst::<W64>(0xffff_ffff);
    let v32 = b.and::<W64>(v, m32);
    let (keep, hi) = if n & 1 == 0 {
        (0xffff_ffffu64, true)
    } else {
        (0xffff_ffff_0000_0000u64, false)
    };
    let kk = b.konst::<W64>(keep);
    let kept = b.and::<W64>(old, kk);
    let vv = if hi {
        let sh = b.konst::<W64>(32);
        b.shl::<W64>(v32, sh)
    } else {
        v32
    };
    let w = b.or::<W64>(kept, vv);
    b.set(Fpr(n >> 1).state(), w);
    fprs_dirty(b, n >> 1, n >> 1);
}

/// f レジスタの読み出し。F32 は単精度 %fN の半分、F64 は
/// d 形の番号変換を通したスロット全体。
fn fget<B: Backend, F: Width>(b: &mut B, r: u8) -> Result<B::V<F>, B::Exit> {
    if F::BITS == 32 {
        let v = fget_single::<B>(b, r)?;
        Ok(b.trunc::<W64, F>(v))
    } else {
        let v = fgetw64(b, r)?;
        Ok(b.trunc::<W64, F>(v))
    }
}

fn fput<B: Backend, F: Width>(b: &mut B, r: u8, v: B::V<F>) -> Result<(), B::Exit> {
    let w = b.zext::<F, W64>(v);
    if F::BITS == 32 {
        fput_slot(b, r, w);
        Ok(())
    } else {
        fputw64(b, r, w)
    }
}

/// FCMP。fcc（eq=0, lt=1, gt=2, unordered=3）を FSR の fccN に
/// 書く。`sel` は V9 の fcc 番号（0-3）。V8 で sel が 0 でなければ
/// illegal instruction（fccn 桁は V8 では予約）。
/// fcmpE は unordered のとき fp_exception を起こすが、本モデルは
/// 例外フラグを持たないので fcc=3 を書くだけに畳む。
/// Ref: SPEC-SPARC-V8 (Version 8) §FCMP, §FCMPE; SPEC-SPARC-V9 §FCMP.
pub(super) fn fcmp_common<B: Backend, F: Width>(b: &mut B, fs1: u8, fs2: u8, sel: u8) -> Flow<B> {
    if !b.param::<super::super::Word64Param>() && sel != 0 {
        return Err(unimp(b, 0));
    }
    fp_check(b)?;
    let a = fget::<B, F>(b, fs1)?;
    let c = fget::<B, F>(b, fs2)?;
    let eq = b.feq::<F>(a, c);
    let le = b.fle::<F>(a, c);
    let ge = b.fle::<F>(c, a);
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let two = b.konst::<W64>(2);
    let three = b.konst::<W64>(3);
    // fcc = le ? (eq ? 0 : 1) : (ge ? 2 : 3)
    let lo = b.select::<W64>(eq, zero, one);
    let hi = b.select::<W64>(ge, two, three);
    let fcc = b.select::<W64>(le, lo, hi);
    // 書き込み位置。fcc0 は FSR ビット 10-11、V9 の fccN は
    // 30+2N（fcc1=32-33, fcc2=34-35, fcc3=36-37）。
    let pos = if b.param::<super::super::Word64Param>() && sel != 0 {
        u64::from(sel) * 2 + 30
    } else {
        10
    };
    let fsr = b.get(fsr_ref());
    let pm = b.konst::<W64>(0b11 << pos);
    let npm = b.not::<W64>(pm);
    let cleared = b.and::<W64>(fsr, npm);
    let pk = b.konst::<W64>(pos);
    let ins = b.shl::<W64>(fcc, pk);
    let m = b.or::<W64>(cleared, ins);
    b.set(fsr_ref(), m);
    Ok(())
}

/// 二項 FP 演算の選択肢。
#[derive(Clone, Copy)]
pub(super) enum Fp3 {
    Add,
    Sub,
    Mul,
    Div,
}

/// FADDS/FADDD/FSUBS/FSUBD/FMULS/FMULD/FDIVS/FDIVD の共通処理。
/// 丸めはバックエンドの最近接偶数固定（FSR.RD の動的丸めは
/// バックエンドが静的な rm しか取れないため畳む）。
/// Ref: SPEC-SPARC-V8 (Version 8) §Floating-Point Add/Subtract/
/// Multiply/Divide.
pub(super) fn fp3<B: Backend, F: Width>(b: &mut B, rd: u8, rs1: u8, rs2: u8, op: Fp3) -> Flow<B> {
    fp_check(b)?;
    let a = fget::<B, F>(b, rs1)?;
    let c = fget::<B, F>(b, rs2)?;
    let v = match op {
        Fp3::Add => b.fadd::<F>(a, c),
        Fp3::Sub => b.fsub::<F>(a, c),
        Fp3::Mul => b.fmul::<F>(a, c),
        Fp3::Div => b.fdiv::<F>(a, c),
    };
    fput::<B, F>(b, rd, v)?;
    Ok(())
}

/// FMOVS。単精度 %fN の 32 ビットをそのままコピーする。
/// Ref: SPEC-SPARC-V8 (Version 8) §FMOVS.
pub(super) fn fmovs<B: Backend>(b: &mut B, rd: u8, rs2: u8) -> Flow<B> {
    fp_check(b)?;
    let v = fget_single::<B>(b, rs2)?;
    fput_slot(b, rd, v);
    Ok(())
}

/// FMOVD（V9）。スロット 2 個をコピーする。
/// Ref: SPEC-SPARC-V9 §FMOV.
pub(super) fn fmovd<B: Backend>(b: &mut B, rd: u8, rs2: u8) -> Flow<B> {
    fp_check(b)?;
    let v = fgetw64(b, rs2)?;
    fputw64(b, rd, v)?;
    Ok(())
}

/// FNEGS/FABSS（`double`=false）と FNEGD/FABSD（`double`=true）。
/// 符号ビットは単精度なら値のビット 31、倍精度ならスロットの
/// ビット 63。`neg` なら反転、さもなくば消去。
/// Ref: SPEC-SPARC-V8 (Version 8) §FNEGS, §FABSS; SPEC-SPARC-V9 §FNEG, §FABS.
pub(super) fn fsgn<B: Backend>(b: &mut B, rd: u8, rs2: u8, neg: bool, double: bool) -> Flow<B> {
    fp_check(b)?;
    if double {
        let v = fgetw64(b, rs2)?;
        let s = b.konst::<W64>(0x8000_0000_0000_0000);
        let w = if neg {
            b.xor::<W64>(v, s)
        } else {
            let n = b.not::<W64>(s);
            b.and::<W64>(v, n)
        };
        fputw64(b, rd, w)
    } else {
        let v = fget_single::<B>(b, rs2)?;
        let s = b.konst::<W64>(0x8000_0000);
        let w = if neg {
            b.xor::<W64>(v, s)
        } else {
            let n = b.not::<W64>(s);
            b.and::<W64>(v, n)
        };
        fput_slot(b, rd, w);
        Ok(())
    }
}

/// FSQRTS/FSQRTD。
/// Ref: SPEC-SPARC-V8 (Version 8) §FSQRTS, §FSQRTD.
pub(super) fn fsqrt<B: Backend, F: Width>(b: &mut B, rd: u8, rs2: u8) -> Flow<B> {
    fp_check(b)?;
    let a = fget::<B, F>(b, rs2)?;
    let v = b.fsqrt::<F>(a);
    fput::<B, F>(b, rd, v)?;
    Ok(())
}

/// 整数→浮動小数点（fitos/fitod/fxtos/fxtod）。ソースは f レジスタの
/// 生の整数値。FSR.RD の動的丸めはバックエンドの制約で
/// 最近接偶数に畳む。
/// Ref: SPEC-SPARC-V8 (Version 8) §Convert Integer to Floating;
/// SPEC-SPARC-V9 §Convert Integer to Floating.
pub(super) fn i2f_common<B: Backend, F: Width>(b: &mut B, rd: u8, rs2: u8, wide: bool) -> Flow<B> {
    fp_check(b)?;
    let v = if wide {
        let w = fgetw64(b, rs2)?;
        b.fcvt_from_s64::<F>(w, 0)
    } else {
        let x = fget_single::<B>(b, rs2)?;
        let x32 = b.trunc::<W64, W32>(x);
        b.fcvt_from_s32::<F>(x32, 0)
    };
    fput::<B, F>(b, rd, v)
}

/// 浮動小数点→整数（fstoi/fdtoi/fstox/fdtox）。常に 0 方向丸め。
/// Ref: SPEC-SPARC-V8 (Version 8) §Convert Floating to Integer;
/// SPEC-SPARC-V9 §Convert Floating to Integer.
pub(super) fn f2i_common<B: Backend, F: Width>(b: &mut B, rd: u8, rs2: u8, wide: bool) -> Flow<B> {
    fp_check(b)?;
    let a = fget::<B, F>(b, rs2)?;
    if wide {
        let v = b.fcvt_s64::<F>(a, 1);
        fputw64(b, rd, v)?;
    } else {
        let v = b.fcvt_s32::<F>(a, 1);
        let w = b.zext::<W32, W64>(v);
        fput_slot(b, rd, w);
    }
    Ok(())
}

/// 浮動小数点間変換（fstod/fdtos）。FSR.RD は最近接偶数に畳む。
/// Ref: SPEC-SPARC-V8 (Version 8) §Convert Between Floating-Point Formats.
pub(super) fn f2f_common<B: Backend, F: Width, T: Width>(b: &mut B, rd: u8, rs2: u8) -> Flow<B> {
    fp_check(b)?;
    let a = fget::<B, F>(b, rs2)?;
    let v = b.fcvt_ff::<F, T>(a, 0);
    fput::<B, T>(b, rd, v)?;
    Ok(())
}

/// FSMULD。単精度同士の積を倍精度で返す（精度ロスなし）。
/// Ref: SPEC-SPARC-V8 (Version 8) §FsMULd.
pub(super) fn fsmuld<B: Backend>(b: &mut B, rd: u8, rs1: u8, rs2: u8) -> Flow<B> {
    fp_check(b)?;
    let a = fget::<B, F32>(b, rs1)?;
    let c = fget::<B, F32>(b, rs2)?;
    let a64 = b.fcvt_ff::<F32, F64>(a, 0);
    let c64 = b.fcvt_ff::<F32, F64>(c, 0);
    let v = b.fmul::<F64>(a64, c64);
    fput::<B, F64>(b, rd, v)?;
    Ok(())
}

/// 条件付き f レジスタコピーの共通処理。`t` が真なら rs2 の値を
/// rd に写し、偽なら rd を保つ。
fn fsel<B: Backend, F: Width>(b: &mut B, rd: u8, rs2: u8, t: B::B) -> Result<(), B::Exit> {
    let y = fget::<B, F>(b, rs2)?;
    let cur = fget::<B, F>(b, rd)?;
    let v = b.select::<F>(t, y, cur);
    fput::<B, F>(b, rd, v)
}

/// FMOVscc/FMOVdcc。整数条件コード（xcc=0 で ICC、1 で XCC）で
/// 条件評価して転送する。
/// Ref: SPEC-SPARC-V9 §FMOVcc.
pub(super) fn fmovcc_common<B: Backend, F: Width>(
    b: &mut B,
    rd: u8,
    cond: u8,
    xcc: u8,
    rs2: u8,
) -> Flow<B> {
    fp_check(b)?;
    let val = cond_val_cc(b, cond, xcc != 0);
    let zero = b.konst::<W64>(0);
    let t = b.cmp::<W64>(Cmp::Ne, val, zero);
    fsel::<B, F>(b, rd, rs2, t)
}

/// FMOVsfcc/FMOVdfcc。浮動小数点条件コードで評価して転送する。
/// Ref: SPEC-SPARC-V9 §FMOVfcc.
pub(super) fn fmovfcc_common<B: Backend, F: Width>(
    b: &mut B,
    rd: u8,
    fcond: u8,
    fcc: u8,
    rs2: u8,
) -> Flow<B> {
    fp_check(b)?;
    let val = cond_val_f(b, fcond, fcc);
    let zero = b.konst::<W64>(0);
    let t = b.cmp::<W64>(Cmp::Ne, val, zero);
    fsel::<B, F>(b, rd, rs2, t)
}

/// FMOVrs/FMOVrd。整数レジスタ rs1 を rcond で 0 と比較して転送する。
/// Ref: SPEC-SPARC-V9 §FMOVr.
pub(super) fn fmovr_common<B: Backend, F: Width>(
    b: &mut B,
    rd: u8,
    rs1: u8,
    rcond: u8,
    rs2: u8,
) -> Flow<B> {
    fp_check(b)?;
    let x = read(b, Gpr(rs1));
    let t = rcond_cmp(b, x, rcond);
    fsel::<B, F>(b, rd, rs2, t)
}

/// LDF。32 ビットを f レジスタへ読む。
/// Ref: SPEC-SPARC-V8 (Version 8) §LDF.
pub(super) fn ldf<B: Backend>(b: &mut B, fd: u8, rs1: Gpr, s: Src2) -> Flow<B> {
    fp_check(b)?;
    let addr = eff_addr(b, rs1, s);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let w = b.zext::<W32, W64>(v);
    fput_slot(b, fd, w);
    Ok(())
}

/// LDDF。64 ビットを読み、上位ワードを偶数側（fd）、下位を fd+1
/// のスロットへ置く。
/// Ref: SPEC-SPARC-V8 (Version 8) §LDDF.
pub(super) fn lddf<B: Backend>(b: &mut B, fd: u8, rs1: Gpr, s: Src2) -> Flow<B> {
    fp_check(b)?;
    let addr = eff_addr(b, rs1, s);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    fputw64(b, fd, v)
}

/// STF。f レジスタの下位 32 ビットを書き出す。
/// Ref: SPEC-SPARC-V8 (Version 8) §STF.
pub(super) fn stf<B: Backend>(b: &mut B, fs: u8, rs1: Gpr, s: Src2) -> Flow<B> {
    fp_check(b)?;
    let addr = eff_addr(b, rs1, s);
    let v = fget_single::<B>(b, fs)?;
    let w = b.trunc::<W64, W32>(v);
    b.store::<W32>(addr, w, DATA_WRITE)?;
    Ok(())
}

/// STDF。スロット 2 個を連結した 64 ビットを書き出す。
/// Ref: SPEC-SPARC-V8 (Version 8) §STDF.
pub(super) fn stdf<B: Backend>(b: &mut B, fs: u8, rs1: Gpr, s: Src2) -> Flow<B> {
    fp_check(b)?;
    let addr = eff_addr(b, rs1, s);
    let v = fgetw64(b, fs)?;
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// LDFSR/LDXFSR。メモリから FSR を読む（ldfsr は 32 ビット、
/// V9 の ldxfsr は 64 ビット）。
/// Ref: SPEC-SPARC-V8 (Version 8) §LDFSR; SPEC-SPARC-V9 §LDXFSR.
pub(super) fn ldfsr<B: Backend>(b: &mut B, rs1: Gpr, s: Src2, wide: bool) -> Flow<B> {
    fp_check(b)?;
    let addr = eff_addr(b, rs1, s);
    if wide {
        let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
        b.set(fsr_ref(), v);
    } else {
        let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
        let w = b.zext::<W32, W64>(v);
        // V9 の LDFSR は FSR[63:32]（fcc1-fcc3）を更新しない。
        let val = if b.param::<super::super::Word64Param>() {
            let cur = b.get(fsr_ref());
            let keep = b.konst::<W64>(0xffff_ffff_0000_0000);
            let upper = b.and::<W64>(cur, keep);
            b.or::<W64>(w, upper)
        } else {
            w
        };
        b.set(fsr_ref(), val);
    }
    Ok(())
}

/// STFSR/STXFSR。FSR をメモリへ書く。
/// Ref: SPEC-SPARC-V8 (Version 8) §STFSR; SPEC-SPARC-V9 §STXFSR.
pub(super) fn stfsr<B: Backend>(b: &mut B, rs1: Gpr, s: Src2, wide: bool) -> Flow<B> {
    fp_check(b)?;
    let addr = eff_addr(b, rs1, s);
    let v = b.get(fsr_ref());
    if wide {
        b.store::<W64>(addr, v, DATA_WRITE)?;
    } else {
        let w = b.trunc::<W64, W32>(v);
        b.store::<W32>(addr, w, DATA_WRITE)?;
    }
    Ok(())
}
