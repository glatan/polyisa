// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 FPU のロード/ストア・整数変換・算術・比較・超越/補助関数（`fld`・`fst`・`farith`・`fcom`・`fprem` 等）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W16, W32, W64, W128};

use crate::MapDec;
use crate::decode::{self, Rm};
use crate::sem::{self, eflags_ref};

/// ST(i) のスロット番号を値ドメインで返す。i はホスト既知。
pub(super) fn st_slot<B: Backend>(b: &mut B, i: u8) -> B::V<W16> {
    let top = b.get(sem::top_ref());
    let ii = b.konst::<W16>(u16::from(i));
    let summed = b.add::<W16>(top, ii);
    let seven = b.konst::<W16>(7);
    b.and::<W16>(summed, seven)
}

/// FLD m32/m64/m80。m80 は仮数 8 バイト + 指数 2 バイト。
pub fn fld_m<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, bits: u32) -> Result<(), B::Exit> {
    match ea {
        Rm::Reg(_) => Ok(()),
        Rm::Mem { a, wseg } => {
            let a = *a;
            match bits {
                32 => {
                    let v: B::V<W32> = decode::mem_load::<B, W32>(b, a, *wseg)?;
                    sem::push_f32(b, v)
                }
                80 => {
                    let sig: B::V<W64> = decode::mem_load::<B, W64>(b, a, *wseg)?;
                    let a8 = b.konst::<W64>(8);
                    let a2 = b.add::<W64>(a, a8);
                    let exp: B::V<W16> = decode::mem_load::<B, W16>(b, a2, *wseg)?;
                    sem::push_ext(b, sig, exp)
                }
                _ => {
                    let v: B::V<W64> = decode::mem_load::<B, W64>(b, a, *wseg)?;
                    sem::push_f64(b, v)
                }
            }
        }
    }
}

/// FST/FSTP m32/m64/m80。pop でスタックを一つ捨てる。
pub fn fst_m<B: Backend>(
    b: &mut B,
    ea: &Rm<B::V<W64>>,
    bits: u32,
    pop: bool,
) -> Result<(), B::Exit> {
    let top = b.get(sem::top_ref());
    let (sig, exp, fault) = sem::read_st_source(b, top);
    let commit0 = sem::x87_commit_after_fault(b, fault);
    // m32/m64 への store は整数 bit 演算で target precision へ丸める。
    // unmasked overflow/underflow では memory と TOP を変えない。m80 は
    // 変換を伴わないので numeric fault 応答を持たない。
    let zero64 = b.konst::<W64>(0);
    let no_numeric_block = sem::bool_false(b);
    let (converted, numeric_block) = if bits == 32 {
        sem::x87_ext_to_ieee_bits(b, sig, exp, 24, 23, 127, 0xff)
    } else if bits == 64 {
        sem::x87_ext_to_ieee_bits(b, sig, exp, 53, 52, 1023, 0x7ff)
    } else {
        (zero64, no_numeric_block)
    };
    let not_numeric_block = sem::bit_not(b, numeric_block);
    let commit = sem::bit_and(b, commit0, not_numeric_block);
    if let Rm::Mem { a, wseg } = ea {
        let a = *a;
        let wseg = *wseg;
        b.if_then(commit, |b| {
            match bits {
                32 => {
                    let store32 = b.trunc::<W64, W32>(converted);
                    decode::mem_store::<B, W32>(b, a, wseg, store32)?;
                }
                80 => {
                    decode::mem_store::<B, W64>(b, a, wseg, sig)?;
                    let a8 = b.konst::<W64>(8);
                    let a2 = b.add::<W64>(a, a8);
                    decode::mem_store::<B, W16>(b, a2, wseg, exp)?;
                }
                _ => {
                    decode::mem_store::<B, W64>(b, a, wseg, converted)?;
                }
            }
            if pop {
                sem::pop_st(b, top)?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// FST/FSTP ST(i)（DD D0/D8+i）。
pub fn fst_sti<B: Backend>(b: &mut B, i: u8, pop: bool) -> Flow<B> {
    let top = b.get(sem::top_ref());
    let (sig, exp, fault) = sem::read_st_source(b, top);
    let commit = sem::x87_commit_after_fault(b, fault);
    let dst = st_slot(b, i);
    b.if_then(commit, |b| {
        sem::write_st(b, dst, sig, exp);
        if pop {
            sem::pop_st(b, top)?;
        }
        Ok(())
    })
}

/// FILD m16/m32/m64。
pub fn fild_m<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, bits: u32) -> Result<(), B::Exit> {
    if let Rm::Mem { a, wseg } = ea {
        let a = *a;
        match bits {
            16 => {
                let v: B::V<W16> = decode::mem_load::<B, W16>(b, a, *wseg)?;
                let v32 = b.sext::<W16, W32>(v);
                sem::push_i32(b, v32)
            }
            32 => {
                let v: B::V<W32> = decode::mem_load::<B, W32>(b, a, *wseg)?;
                sem::push_i32(b, v)
            }
            _ => {
                let v: B::V<W64> = decode::mem_load::<B, W64>(b, a, *wseg)?;
                sem::push_i64(b, v)
            }
        }
    } else {
        Ok(())
    }
}

/// FIST 系の整数化。丸めで値が変われば PE、NaN/無限大や
/// 出力幅に入らない値なら IE を立てる。denormal 入力では DE も立てる。
fn fist_apply_exceptions<B: Backend>(
    b: &mut B,
    sig: B::V<W64>,
    exp: B::V<W16>,
    bits: u32,
    v: B::V<W64>,
    inexact: B::B,
    bad64: B::B,
) -> (B::V<W64>, B::B) {
    use polyisa_sem::{Cmp, W16, W64};
    let z64 = b.konst::<W64>(0);
    let one64 = b.konst::<W64>(1);
    let false0 = b.cmp::<W64>(Cmp::Eq, z64, one64);
    let mut width_bad = false0;
    if bits == 16 {
        let max = b.konst::<W64>(0x7fff);
        let min = b.konst::<W64>(0xffff_ffff_ffff_8000);
        let pos = b.cmp::<W64>(Cmp::GtS, v, max);
        let neg = b.cmp::<W64>(Cmp::LtS, v, min);
        width_bad = sem::bit_or(b, pos, neg);
    } else if bits == 32 {
        let max = b.konst::<W64>(0x7fff_ffff);
        let min = b.konst::<W64>(0xffff_ffff_8000_0000);
        let pos = b.cmp::<W64>(Cmp::GtS, v, max);
        let neg = b.cmp::<W64>(Cmp::LtS, v, min);
        width_bad = sem::bit_or(b, pos, neg);
    }
    let invalid = sem::bit_or(b, bad64, width_bad);
    sem::x87_exception_flag(b, invalid, 1);
    sem::x87_exception_flag(b, inexact, 1 << 5);

    let exp64 = b.zext::<W16, W64>(exp);
    let mask15 = b.konst::<W64>(0x7fff);
    let ea = b.and::<W64>(exp64, mask15);
    let exp_zero = b.cmp::<W64>(Cmp::Eq, ea, z64);
    let sig_nz = b.cmp::<W64>(Cmp::Ne, sig, z64);
    let denormal = sem::bit_and(b, exp_zero, sig_nz);
    sem::x87_exception_flag(b, denormal, 1 << 1);
    let indef = match bits {
        16 => b.konst::<W64>(0x8000),
        32 => b.konst::<W64>(0x8000_0000),
        _ => b.konst::<W64>(1u64 << 63),
    };
    (b.select::<W64>(invalid, indef, v), invalid)
}

fn fist_convert<B: Backend>(
    b: &mut B,
    sig: B::V<W64>,
    exp: B::V<W16>,
    bits: u32,
) -> (B::V<W64>, B::B) {
    let (v, inexact, bad64) = sem::f80_to_i64_occ(b, sig, exp);
    fist_apply_exceptions(b, sig, exp, bits, v, inexact, bad64)
}

/// FIST 系の整数値を出力幅でメモリへ書く。
fn fist_store_at<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
    bits: u32,
    v: B::V<W64>,
) -> Result<(), B::Exit> {
    match bits {
        16 => {
            let v16: B::V<W16> = b.trunc::<W64, W16>(v);
            decode::mem_store::<B, W16>(b, a, wseg, v16)
        }
        32 => {
            let v32: B::V<W32> = b.trunc::<W64, W32>(v);
            decode::mem_store::<B, W32>(b, a, wseg, v32)
        }
        _ => decode::mem_store::<B, W64>(b, a, wseg, v),
    }
}

/// FIST/FISTP m16/m32/m64。
pub fn fist_m<B: Backend>(
    b: &mut B,
    ea: &Rm<B::V<W64>>,
    bits: u32,
    pop: bool,
) -> Result<(), B::Exit> {
    let top = b.get(sem::top_ref());
    let (sig, exp, fault) = sem::read_st_source(b, top);
    let commit = sem::x87_commit_after_fault(b, fault);
    if let Rm::Mem { a, wseg } = ea {
        let a = *a;
        let wseg = *wseg;
        b.if_then(commit, |b| {
            b.if_then_else(
                fault,
                |b| {
                    let indef = match bits {
                        16 => b.konst::<W64>(0x8000),
                        32 => b.konst::<W64>(0x8000_0000),
                        _ => b.konst::<W64>(1u64 << 63),
                    };
                    fist_store_at(b, a, wseg, bits, indef)?;
                    if pop {
                        sem::pop_st(b, top)?;
                    }
                    Ok(())
                },
                |b| {
                    let (v, invalid) = fist_convert(b, sig, exp, bits);
                    let ie_masked = sem::x87_ie_masked(b);
                    let no_invalid = sem::bit_not(b, invalid);
                    let write_ok = sem::bit_or(b, no_invalid, ie_masked);
                    b.if_then(write_ok, |b| {
                        fist_store_at(b, a, wseg, bits, v)?;
                        if pop {
                            sem::pop_st(b, top)?;
                        }
                        Ok(())
                    })
                },
            )
        })?;
    }
    Ok(())
}

/// FISTTP 用の切り捨て変換。FISTTP は FCW の RC に関係なく
/// 常に truncation なので、丸め制御だけを一時的に切り捨てへ
/// 合わせて共通変換を使う。
fn f80_to_i64_trunc_occ<B: Backend>(
    b: &mut B,
    sig: B::V<W64>,
    exp: B::V<W16>,
) -> (B::V<W64>, B::B, B::B) {
    let old = b.get(sem::fcw_ref());
    let keep = b.konst::<W16>(!0x0c00u16);
    let base = b.and::<W16>(old, keep);
    let trunc = b.konst::<W16>(0x0c00);
    let cw = b.or::<W16>(base, trunc);
    b.set(sem::fcw_ref(), cw);
    let r = sem::f80_to_i64_occ(b, sig, exp);
    b.set(sem::fcw_ref(), old);
    r
}

/// FISTTP m16/m32/m64。常に切り捨てで整数化し、pop する。
pub fn fisttp_m<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, bits: u32) -> Result<(), B::Exit> {
    let top = b.get(sem::top_ref());
    let (sig, exp, fault) = sem::read_st_source(b, top);
    let commit = sem::x87_commit_after_fault(b, fault);
    if let Rm::Mem { a, wseg } = ea {
        let a = *a;
        let wseg = *wseg;
        b.if_then(commit, |b| {
            b.if_then_else(
                fault,
                |b| {
                    let indef = match bits {
                        16 => b.konst::<W64>(0x8000),
                        32 => b.konst::<W64>(0x8000_0000),
                        _ => b.konst::<W64>(1u64 << 63),
                    };
                    fist_store_at(b, a, wseg, bits, indef)?;
                    sem::pop_st(b, top)
                },
                |b| {
                    let (v, inexact, bad64) = f80_to_i64_trunc_occ(b, sig, exp);
                    let (v, invalid) = fist_apply_exceptions(b, sig, exp, bits, v, inexact, bad64);
                    let ie_masked = sem::x87_ie_masked(b);
                    let no_invalid = sem::bit_not(b, invalid);
                    let write_ok = sem::bit_or(b, no_invalid, ie_masked);
                    b.if_then(write_ok, |b| {
                        fist_store_at(b, a, wseg, bits, v)?;
                        sem::pop_st(b, top)
                    })
                },
            )
        })?;
    }
    Ok(())
}

/// x87 のメモリ二項演算（fadd/fmul/fsub/fsubr/fdiv/fdivr）。
/// `rev` で被演算子の順序を反転（fsubr/fdivr）。
#[derive(Clone, Copy)]
pub enum FAr {
    Add,
    Sub,
    SubR,
    Mul,
    Div,
    DivR,
}

fn ext_arith<B: Backend>(
    b: &mut B,
    op: FAr,
    s0: B::V<W64>,
    e0: B::V<W16>,
    s1: B::V<W64>,
    e1: B::V<W16>,
) -> (B::V<W64>, B::V<W16>, B::B) {
    let sign_mask = b.konst::<W16>(0x8000);
    match op {
        FAr::Add => sem::add_ext(b, s0, e0, s1, e1),
        FAr::Sub => {
            let ne = b.xor::<W16>(e1, sign_mask);
            sem::add_ext_nan(b, s0, e0, s1, ne, e0, e1)
        }
        FAr::SubR => {
            let ne = b.xor::<W16>(e0, sign_mask);
            sem::add_ext_nan(b, s1, e1, s0, ne, e1, e0)
        }
        FAr::Mul => sem::mul_ext(b, s0, e0, s1, e1),
        FAr::Div => sem::div_ext(b, s0, e0, s1, e1),
        FAr::DivR => sem::div_ext(b, s1, e1, s0, e0),
    }
}

/// x87 の m32/m64 二項演算。ST(0) = ST(0) op m。
pub fn farith_m<B: Backend>(
    b: &mut B,
    op: FAr,
    ea: &Rm<B::V<W64>>,
    fbits: u32,
) -> Result<(), B::Exit> {
    if let Rm::Mem { a, wseg } = ea {
        let a = *a;
        let wseg = *wseg;
        let top = b.get(sem::top_ref());
        let (s0, e0, fault) = sem::read_st_source(b, top);
        let commit = sem::x87_commit_after_fault(b, fault);
        b.if_then(commit, |b| {
            let indef_sig = b.konst::<W64>(0xC000_0000_0000_0000);
            let indef_exp = b.konst::<W16>(0xffff);
            b.if_then_else(
                fault,
                |b| {
                    sem::write_st(b, top, indef_sig, indef_exp);
                    Ok(())
                },
                |b| {
                    let (sm, em) = if fbits == 32 {
                        let v: B::V<W32> = decode::mem_load::<B, W32>(b, a, wseg)?;
                        let denormal = sem::f32_denormal(b, v);
                        sem::x87_exception_flag(b, denormal, 1 << 1);
                        sem::f32_to_ext(b, v)
                    } else {
                        let v: B::V<W64> = decode::mem_load::<B, W64>(b, a, wseg)?;
                        let denormal = sem::f64_denormal(b, v);
                        sem::x87_exception_flag(b, denormal, 1 << 1);
                        sem::f64_to_ext(b, v)
                    };
                    let (sr, er, invalid) = ext_arith(b, op, s0, e0, sm, em);
                    let commit = sem::x87_arith_result_commit(b, invalid);
                    b.if_then(commit, |b| {
                        sem::write_st(b, top, sr, er);
                        Ok(())
                    })
                },
            )
        })?;
    }
    Ok(())
}

/// x87 の整数二項演算（fiadd/fimul/fisub/fisubr/fidiv/fidivr）m16/m32。
pub fn fiarith_m<B: Backend>(
    b: &mut B,
    op: FAr,
    ea: &Rm<B::V<W64>>,
    bits: u32,
) -> Result<(), B::Exit> {
    if let Rm::Mem { a, wseg } = ea {
        let a = *a;
        let wseg = *wseg;
        let top = b.get(sem::top_ref());
        let (s0, e0, fault) = sem::read_st_source(b, top);
        let commit = sem::x87_commit_after_fault(b, fault);
        b.if_then(commit, |b| {
            let indef_sig = b.konst::<W64>(0xC000_0000_0000_0000);
            let indef_exp = b.konst::<W16>(0xffff);
            b.if_then_else(
                fault,
                |b| {
                    sem::write_st(b, top, indef_sig, indef_exp);
                    Ok(())
                },
                |b| {
                    let v64 = if bits == 16 {
                        let v: B::V<W16> = decode::mem_load::<B, W16>(b, a, wseg)?;
                        b.sext::<W16, W64>(v)
                    } else {
                        let v: B::V<W32> = decode::mem_load::<B, W32>(b, a, wseg)?;
                        b.sext::<W32, W64>(v)
                    };
                    let (sm, em) = sem::i64_to_ext(b, v64);
                    let (sr, er, invalid) = ext_arith(b, op, s0, e0, sm, em);
                    let commit = sem::x87_arith_result_commit(b, invalid);
                    b.if_then(commit, |b| {
                        sem::write_st(b, top, sr, er);
                        Ok(())
                    })
                },
            )
        })?;
    }
    Ok(())
}

/// x87 の ST(i) 二項演算。`rev` は ST(i) 側を結果の書き先にする
/// DC 形（st(i) = st(i) op st(0) の順、sub/div は反転済みの FAr を渡す）。
/// `pop` で ST(0) を捨てる（DE 形）。
pub fn farith_st<B: Backend>(b: &mut B, op: FAr, i: u8, rev: bool, pop: bool) -> Flow<B> {
    let top = b.get(sem::top_ref());
    let (s0, e0, fault0) = sem::read_st_source(b, top);
    let slot = st_slot(b, i);
    let (s1, e1, fault1) = sem::read_st_source(b, slot);
    let fault = sem::bit_or(b, fault0, fault1);
    let commit = sem::x87_commit_after_fault(b, fault);
    let dst = if rev { slot } else { top };
    b.if_then(commit, |b| {
        let indef_sig = b.konst::<W64>(0xC000_0000_0000_0000);
        let indef_exp = b.konst::<W16>(0xffff);
        b.if_then_else(
            fault,
            |b| {
                sem::write_st(b, dst, indef_sig, indef_exp);
                if pop {
                    sem::pop_st(b, top)?;
                }
                Ok(())
            },
            |b| {
                let (sr, er, invalid) = if rev {
                    ext_arith(b, op, s1, e1, s0, e0)
                } else {
                    ext_arith(b, op, s0, e0, s1, e1)
                };
                let commit = sem::x87_arith_result_commit(b, invalid);
                b.if_then(commit, |b| {
                    sem::write_st(b, dst, sr, er);
                    if pop {
                        sem::pop_st(b, top)?;
                    }
                    Ok(())
                })
            },
        )
    })
}

/// FCMOVcc。cond が真なら ST(0) = ST(i)。
/// code: 0=B 1=E 2=BE 3=U 4=NB 5=NE 6=NBE 7=NU（DA/DB のグループ順）。
pub fn fcmov_cc<B: Backend>(b: &mut B, code: u8, i: u8) -> Flow<B> {
    let f: B::V<W32> = b.get(eflags_ref());
    let bit = |b: &mut B, m: u32| {
        let mk = b.konst::<W32>(m);
        let masked = b.and::<W32>(f, mk);
        let z = b.konst::<W32>(0);
        b.cmp::<W32>(Cmp::Ne, masked, z)
    };
    let cond = match code & 7 {
        0 => bit(b, 0x1),
        1 => bit(b, 0x40),
        2 => {
            let cf = bit(b, 0x1);
            let zf = bit(b, 0x40);
            sem::bit_or(b, cf, zf)
        }
        3 => bit(b, 0x4),
        4 => {
            let cf = bit(b, 0x1);
            sem::bit_not(b, cf)
        }
        5 => {
            let zf = bit(b, 0x40);
            sem::bit_not(b, zf)
        }
        6 => {
            let cf = bit(b, 0x1);
            let zf = bit(b, 0x40);
            let be = sem::bit_or(b, cf, zf);
            sem::bit_not(b, be)
        }
        _ => {
            let pf = bit(b, 0x4);
            sem::bit_not(b, pf)
        }
    };
    fcmov(b, cond, i)
}

/// FCMOVcc。cond が真なら ST(0) = ST(i)。
pub fn fcmov<B: Backend>(b: &mut B, cond: B::B, i: u8) -> Flow<B> {
    let top = b.get(sem::top_ref());
    let (_s0, _e0, fault0) = sem::read_st_source(b, top);
    let slot = st_slot(b, i);
    let (s1, e1, fault1) = sem::read_st_source(b, slot);
    let fault = sem::bit_or(b, fault0, fault1);
    let commit = sem::x87_commit_after_fault(b, fault);
    b.if_then(commit, |b| {
        let indef_sig = b.konst::<W64>(0xC000_0000_0000_0000);
        let indef_exp = b.konst::<W16>(0xffff);
        b.if_then_else(
            fault,
            |b| {
                sem::write_st(b, top, indef_sig, indef_exp);
                Ok(())
            },
            |b| {
                b.if_then(cond, |b| {
                    sem::write_st(b, top, s1, e1);
                    Ok(())
                })
            },
        )
    })
}

/// FCHS（符号反転）/FABS（符号クリア）。
pub fn fchs_abs<B: Backend>(b: &mut B, abs: bool) -> Flow<B> {
    let top = b.get(sem::top_ref());
    let (sig, exp, fault) = sem::read_st_source(b, top);
    let commit = sem::x87_commit_after_fault(b, fault);
    b.if_then(commit, |b| {
        let new_exp = if abs {
            let m = b.konst::<W16>(0x7fff);
            b.and::<W16>(exp, m)
        } else {
            let m = b.konst::<W16>(0x8000);
            b.xor::<W16>(exp, m)
        };
        let indef_sig = b.konst::<W64>(0xC000_0000_0000_0000);
        let indef_exp = b.konst::<W16>(0xffff);
        let sig_out = b.select::<W64>(fault, indef_sig, sig);
        let exp_out = b.select::<W16>(fault, indef_exp, new_exp);
        sem::write_st(b, top, sig_out, exp_out);
        Ok(())
    })
}

/// FLD1/FLDZ/FLDPI/FLDL2T/FLDL2E/FLDLG2/FLDLN2。
pub fn fld_const<B: Backend>(b: &mut B, which: u8) -> Flow<B> {
    let (sig, exp): (u64, u16) = match which {
        0 => (0x8000_0000_0000_0000, 0x3fff), // 1.0
        1 => (0xD49A_784B_CD1B_8AFE, 0x4000), // log2(10)
        2 => (0xB8AA_3B29_5C17_F0BC, 0x3fff), // log2(e)
        3 => (0xC90F_DAA2_2168_C235, 0x4000), // pi
        4 => (0x9A20_9A84_FBCF_F799, 0x3ffd), // log10(2)
        5 => (0xB172_17F7_D1CF_79AC, 0x3ffe), // ln(2)
        _ => (0, 0),                          // 0.0
    };
    let s = b.konst::<W64>(sig);
    let e = b.konst::<W16>(exp);
    sem::push_ext(b, s, e)
}

/// FSQRT。有限正数は 128 ビット整数平方根から 64 ビット仮数へ丸める。
/// denormal 入力は正規化して扱い、NaN・無限大・符号付き零と負数の
/// invalid operation を x87 の規則にそろえる。
pub fn fsqrt_st<B: Backend>(b: &mut B) -> Flow<B> {
    let top = b.get(sem::top_ref());
    let (sig, exp, fault) = sem::read_st_source(b, top);
    let commit = sem::x87_commit_after_fault(b, fault);
    b.if_then(commit, |b| {
        let indef_sig = b.konst::<W64>(0xC000_0000_0000_0000);
        let indef_exp = b.konst::<W16>(0xffff);
        b.if_then_else(
            fault,
            |b| {
                sem::write_st(b, top, indef_sig, indef_exp);
                Ok(())
            },
            |b| {
                let zero = b.konst::<W64>(0);
                let one = b.konst::<W64>(1);
                let mask15 = b.konst::<W64>(0x7fff);
                let special = mask15;
                let s15 = b.konst::<W64>(15);
                let bias = b.konst::<W64>(16383);
                let int_bit = b.konst::<W64>(1u64 << 63);
                let exp64 = b.zext::<W16, W64>(exp);
                let ea = b.and::<W64>(exp64, mask15);
                let sign = b.shr_l::<W64>(exp64, s15);
                let neg = b.cmp::<W64>(Cmp::Eq, sign, one);
                let exp_zero = b.cmp::<W64>(Cmp::Eq, ea, zero);
                let sig_zero = b.cmp::<W64>(Cmp::Eq, sig, zero);
                let sig_nz = b.cmp::<W64>(Cmp::Ne, sig, zero);
                let is_zero = sem::bit_and(b, exp_zero, sig_zero);
                let denormal = sem::bit_and(b, exp_zero, sig_nz);
                let sp = b.cmp::<W64>(Cmp::Eq, ea, special);
                let frac_mask = b.konst::<W64>((1u64 << 63) - 1);
                let frac = b.and::<W64>(sig, frac_mask);
                let frac_nz = b.cmp::<W64>(Cmp::Ne, frac, zero);
                let frac_z = sem::bit_not(b, frac_nz);
                let is_nan = sem::bit_and(b, sp, frac_nz);
                let is_inf = sem::bit_and(b, sp, frac_z);
                let qbit = b.konst::<W64>(1u64 << 62);
                let qbits = b.and::<W64>(sig, qbit);
                let qbit_set = b.cmp::<W64>(Cmp::Ne, qbits, zero);
                let qbit_clear = sem::bit_not(b, qbit_set);
                let snan = sem::bit_and(b, is_nan, qbit_clear);
                let nonzero = sem::bit_not(b, is_zero);
                let not_nan = sem::bit_not(b, is_nan);
                let neg_nonzero = sem::bit_and(b, neg, nonzero);
                let invalid_neg = sem::bit_and(b, neg_nonzero, not_nan);
                let unsupported = sem::x87_unsupported_format(b, sig, exp);
                let invalid0 = sem::bit_or(b, invalid_neg, unsupported);
                let invalid = sem::bit_or(b, invalid0, snan);
                sem::x87_exception_flag(b, invalid, 1);
                let higher_den0 = sem::bit_or(b, is_nan, invalid);
                let higher_den = sem::bit_not(b, higher_den0);
                let denormal_report = sem::bit_and(b, denormal, higher_den);
                sem::x87_exception_flag(b, denormal_report, 1 << 1);

                // sqrt(sig * 2^u) を整数平方根で求める。u が偶数なら
                // sqrt(sig << 63)、奇数なら sqrt(sig << 64) が目的の
                // 64 ビット仮数になる。指数は floor(u/2)+bias。
                let (sig_norm, ea_eff) = sem::x87_normalize_denormal_operand(b, sig, ea);
                let unb = b.sub::<W64>(ea_eff, bias);
                let odd_bit = b.and::<W64>(unb, one);
                let odd = b.cmp::<W64>(Cmp::Eq, odd_bit, one);
                let k63 = b.konst::<W64>(63);
                let k64 = b.konst::<W64>(64);
                let nshift = b.select::<W64>(odd, k64, k63);
                let sig128 = b.zext::<W64, W128>(sig_norm);
                let nshift128 = b.zext::<W64, W128>(nshift);
                let n = b.shl::<W128>(sig128, nshift128);
                let root = sem::isqrt128_floor(b, n);
                let root128 = b.zext::<W64, W128>(root);
                let root_sq = b.mul::<W128>(root128, root128);
                let low_diff = b.sub::<W128>(n, root_sq);
                let z128 = b.konst::<W128>(0);
                let inexact128 = b.cmp::<W128>(Cmp::Ne, low_diff, z128);
                let root_plus = b.add::<W64>(root, one);
                let root_plus128 = b.zext::<W64, W128>(root_plus);
                let plus_sq = b.mul::<W128>(root_plus128, root_plus128);
                let high_diff = b.sub::<W128>(plus_sq, n);
                let high_closer = b.cmp::<W128>(Cmp::LtU, high_diff, low_diff);
                let tie = b.cmp::<W128>(Cmp::Eq, high_diff, low_diff);
                let lsb = b.and::<W64>(root, one);
                let lsb_set = b.cmp::<W64>(Cmp::Eq, lsb, one);
                let tie_up = sem::bit_and(b, tie, lsb_set);
                let nearest_up0 = sem::bit_or(b, high_closer, tie_up);
                let nearest_up_pre = sem::bit_and(b, nearest_up0, inexact128);

                let fcw = b.get(sem::fcw_ref());
                let fcw64 = b.zext::<W16, W64>(fcw);
                let ten = b.konst::<W64>(10);
                let three = b.konst::<W64>(3);
                let rc0 = b.shr_l::<W64>(fcw64, ten);
                let rc = b.and::<W64>(rc0, three);
                let two = b.konst::<W64>(2);
                let nearest_mode = b.cmp::<W64>(Cmp::Eq, rc, zero);
                let nearest_up = sem::bit_and(b, nearest_up_pre, nearest_mode);
                let ceil = b.cmp::<W64>(Cmp::Eq, rc, two);
                let ceil_up = sem::bit_and(b, ceil, inexact128);
                let do_up = sem::bit_or(b, nearest_up, ceil_up);
                let numeric0 = sem::bit_not(b, sp);
                let numeric1 = sem::bit_not(b, invalid);
                let numeric = sem::bit_and(b, numeric0, numeric1);
                // FCW.PC が 24/53 のときは 64 ビットへ丸めてから落とす
                // 二段丸めをせず、exact root と剰余から PC 幅へ一度だけ
                // 丸める。round/sticky は root の落ちる bit から取り、
                // 剰余の非零は最終 sticky として畳み込む。
                let eight = b.konst::<W64>(8);
                let pc_sh = b.shr_l::<W64>(fcw64, eight);
                let pc = b.and::<W64>(pc_sh, three);
                let pc24 = b.cmp::<W64>(Cmp::Eq, pc, zero);
                let pc53 = b.cmp::<W64>(Cmp::Eq, pc, two);
                let pc_active = sem::bit_or(b, pc24, pc53);
                let k40 = b.konst::<W64>(40);
                let k11 = b.konst::<W64>(11);
                let pc_drop = b.select::<W64>(pc24, k40, k11);
                let sign_z = b.konst::<W64>(0);
                let (pc_low, pc_inexact) =
                    sem::x87_round_shift64_tail(b, root, pc_drop, sign_z, inexact128);
                let k64b = b.konst::<W64>(64);
                let pc_bits = b.sub::<W64>(k64b, pc_drop);
                let pc_limit = b.shl::<W64>(one, pc_bits);
                let pc_carry = b.cmp::<W64>(Cmp::Eq, pc_low, pc_limit);
                let pc_aligned = b.shl::<W64>(pc_low, pc_drop);
                let pc_sig = b.select::<W64>(pc_carry, int_bit, pc_aligned);
                let pc_carry_v = b.select::<W64>(pc_carry, one, zero);
                // 指数は floor(unb/2)+bias で、繰り上がり時だけ +1。
                // out_e0 は後段と同じ式をここで独立に計算する。
                let pc_half = b.shr_a::<W64>(unb, one);
                let pc_e0 = b.add::<W64>(pc_half, bias);
                let pc_e = b.add::<W64>(pc_e0, pc_carry_v);
                let inexact_eff = sem::bit_select(b, pc_active, pc_inexact, inexact128);
                let inexact_numeric = sem::bit_and(b, inexact_eff, numeric);
                sem::x87_exception_flag(b, inexact_numeric, 1 << 5);

                let root_inc = b.select::<W64>(do_up, root_plus, root);
                let root_carry = b.cmp::<W64>(Cmp::Eq, root_inc, zero);
                let root_fin64 = b.select::<W64>(root_carry, int_bit, root_inc);
                let half = b.shr_a::<W64>(unb, one);
                let out_e0 = b.add::<W64>(half, bias);
                let carry_v = b.select::<W64>(root_carry, one, zero);
                let out_e64 = b.add::<W64>(out_e0, carry_v);
                let root_fin = b.select::<W64>(pc_active, pc_sig, root_fin64);
                let out_e = b.select::<W64>(pc_active, pc_e, out_e64);
                // 特殊値と zero を優先し、有限正数だけ整数平方根の結果を使う。
                let inf_sig = b.select::<W64>(is_inf, int_bit, root_fin);
                let inf_exp = b.select::<W64>(is_inf, special, out_e);
                let zero_sig = b.select::<W64>(is_zero, sig, inf_sig);
                let zero_exp64 = b.select::<W64>(is_zero, exp64, inf_exp);
                let bad_nan0 = sem::bit_or(b, is_nan, invalid_neg);
                let bad_nan = sem::bit_or(b, bad_nan0, unsupported);
                let nan_prop_sig = b.or::<W64>(sig, qbit);
                let nan_or_indef = b.select::<W64>(is_nan, nan_prop_sig, indef_sig);
                let final_sig = b.select::<W64>(bad_nan, nan_or_indef, zero_sig);
                let indef_exp64 = b.konst::<W64>(0xffff);
                let nan_exp64 = b.select::<W64>(is_nan, exp64, indef_exp64);
                let exp_word64 = b.select::<W64>(bad_nan, nan_exp64, zero_exp64);
                let exp_word = b.trunc::<W64, W16>(exp_word64);
                let (sr, er) = sem::x87_apply_precision(b, final_sig, exp_word);
                let invalid_um = sem::x87_unmasked_exception(b, invalid, 1);
                let denormal_um = sem::x87_unmasked_exception(b, denormal_report, 1 << 1);
                let suppress = sem::bit_or(b, invalid_um, denormal_um);
                let commit_result = sem::x87_arith_result_commit(b, suppress);
                b.if_then(commit_result, |b| {
                    sem::write_st(b, top, sr, er);
                    Ok(())
                })
            },
        )
    })
}

/// FRNDINT。80 ビット整数変換を使い FCW の RC に従う。
/// |x| >= 2^63・無限大・NaN は整数化しても値が変わらないので入力を保つ。
pub fn frndint_st<B: Backend>(b: &mut B) -> Flow<B> {
    let top = b.get(sem::top_ref());
    let (sig, exp, fault) = sem::read_st_source(b, top);
    let commit = sem::x87_commit_after_fault(b, fault);
    b.if_then(commit, |b| {
        let indef_sig = b.konst::<W64>(0xC000_0000_0000_0000);
        let indef_exp = b.konst::<W16>(0xffff);
        b.if_then_else(
            fault,
            |b| {
                sem::write_st(b, top, indef_sig, indef_exp);
                Ok(())
            },
            |b| {
                let (iv, inexact, _bad) = sem::f80_to_i64_occ(b, sig, exp);
                sem::x87_exception_flag(b, inexact, 1 << 5);
                let (isig, mut iexp) = sem::i64_to_ext(b, iv);
                // 入力が負で結果整数が 0 のときは -0 を保つ。
                let z64 = b.konst::<W64>(0);
                let zero_i = b.cmp::<W64>(Cmp::Eq, iv, z64);
                let e64 = b.zext::<W16, W64>(exp);
                let s15 = b.konst::<W64>(15);
                let sign = b.shr_l::<W64>(e64, s15);
                let one64 = b.konst::<W64>(1);
                let neg = b.cmp::<W64>(Cmp::Eq, sign, one64);
                let neg_zero = sem::bit_and(b, zero_i, neg);
                let signbit = b.konst::<W16>(0x8000);
                let iexp_signed = b.or::<W16>(iexp, signbit);
                iexp = b.select::<W16>(neg_zero, iexp_signed, iexp);
                // 指数が 63 以上なら整数化で値は変わらない。NaN/Inf の
                // 0x7fff もこの条件に含まれる。
                let exp64 = b.zext::<W16, W64>(exp);
                let mask15 = b.konst::<W64>(0x7fff);
                let ea = b.and::<W64>(exp64, mask15);
                let lim = b.konst::<W64>(16383 + 63);
                let small = b.cmp::<W64>(Cmp::LtU, ea, lim);
                let sr0 = b.select::<W64>(small, isig, sig);
                let er0 = b.select::<W16>(small, iexp, exp);
                let zero64 = b.konst::<W64>(0);
                let exp_is_zero = b.cmp::<W64>(Cmp::Eq, ea, zero64);
                let sig_nz = b.cmp::<W64>(Cmp::Ne, sig, zero64);
                let denormal = sem::bit_and(b, exp_is_zero, sig_nz);
                sem::x87_exception_flag(b, denormal, 1 << 1);
                let special = b.konst::<W64>(0x7fff);
                let is_special = b.cmp::<W64>(Cmp::Eq, ea, special);
                let frac_mask = b.konst::<W64>((1u64 << 63) - 1);
                let frac = b.and::<W64>(sig, frac_mask);
                let frac_nz = b.cmp::<W64>(Cmp::Ne, frac, zero64);
                let int_bit64 = b.konst::<W64>(1u64 << 63);
                let ib = b.and::<W64>(sig, int_bit64);
                let ib_set = b.cmp::<W64>(Cmp::Ne, ib, zero64);
                let nan0 = sem::bit_and(b, is_special, frac_nz);
                let is_nan = sem::bit_and(b, nan0, ib_set);
                let qbit = b.konst::<W64>(1u64 << 62);
                let qbits = b.and::<W64>(sig, qbit);
                let qbit_set = b.cmp::<W64>(Cmp::Ne, qbits, zero64);
                let qbit_clear = sem::bit_not(b, qbit_set);
                let snan = sem::bit_and(b, is_nan, qbit_clear);
                let unsupported = sem::x87_unsupported_format(b, sig, exp);
                let invalid = sem::bit_or(b, unsupported, snan);
                sem::x87_exception_flag(b, invalid, 1);
                let nan_sig = b.or::<W64>(sig, qbit);
                let sr_nan = b.select::<W64>(is_nan, nan_sig, sr0);
                let er_nan = b.select::<W16>(is_nan, exp, er0);
                let sr = b.select::<W64>(unsupported, indef_sig, sr_nan);
                let er = b.select::<W16>(unsupported, indef_exp, er_nan);
                let invalid_um = sem::x87_unmasked_exception(b, invalid, 1);
                let commit_result = sem::x87_arith_result_commit(b, invalid_um);
                b.if_then(commit_result, |b| {
                    sem::write_st(b, top, sr, er);
                    Ok(())
                })
            },
        )
    })
}

/// FCOM 系の C ビット位置（fsw の bit8,9,10,14）。
const X87_C0: u16 = 0x0100;

const X87_C1: u16 = 0x0200;

const X87_C2: u16 = 0x0400;

const X87_C3: u16 = 0x4000;

const X87_C_MASK: u16 = X87_C0 | X87_C2 | X87_C3;

const X87_CC_MASK: u16 = X87_C_MASK | X87_C1;

/// ST(0) と (sig,exp) を比較して fsw の C0/C2/C3 を更新する。
/// `pop` で 1 段捨てる（FCOMP/FICOMP）。
fn fcom_ext<B: Backend>(b: &mut B, sig: B::V<W64>, exp: B::V<W16>, pop: bool) -> Flow<B> {
    let no_fault = sem::bool_false(b);
    fcom_ext_with_fault(b, sig, exp, pop, no_fault, true)
}

/// `src_fault` は ST(i) source operand の empty 検査。ST(0) と合わせ、
/// unmasked では C ビットとスタックを変えない。masked response は
/// indefinite による unordered 比較となり、pop 形では pop する。
fn fcom_ext_with_fault<B: Backend>(
    b: &mut B,
    sig: B::V<W64>,
    exp: B::V<W16>,
    pop: bool,
    src_fault: B::B,
    ordered: bool,
) -> Flow<B> {
    let top = b.get(sem::top_ref());
    let (s0, e0, fault0) = sem::read_st_source(b, top);
    let fault = sem::bit_or(b, fault0, src_fault);
    let invalid = sem::x87_cmp_invalid(b, s0, e0, sig, exp, ordered);
    let invalid_commit = sem::x87_compare_commit(b, invalid);
    let fault_commit = sem::x87_commit_after_fault(b, fault);
    let commit = sem::bit_and(b, fault_commit, invalid_commit);
    b.if_then(commit, |b| {
        let (zf0, unord0, cf0) = sem::cmp_f80(b, s0, e0, sig, exp);
        let zf = sem::bit_or(b, zf0, invalid);
        let unord = sem::bit_or(b, unord0, invalid);
        let cf = sem::bit_or(b, cf0, invalid);
        let old: B::V<W16> = b.get(sem::fsw_ref());
        // FCOM 系は C1 も 0 にする（C1=1 はスタックフォルト時のみ）。
        let keep = b.konst::<W16>(!X87_CC_MASK);
        let cleared = b.and::<W16>(old, keep);
        let k0 = b.konst::<W16>(0);
        let kc0 = b.konst::<W16>(X87_C0);
        let kc2 = b.konst::<W16>(X87_C2);
        let kc3 = b.konst::<W16>(X87_C3);
        let c0 = b.select::<W16>(cf, kc0, k0);
        let c2 = b.select::<W16>(unord, kc2, k0);
        let c3 = b.select::<W16>(zf, kc3, k0);
        let c02 = b.or::<W16>(c0, c2);
        let cbits = b.or::<W16>(c02, c3);
        let nv = b.or::<W16>(cleared, cbits);
        b.set(sem::fsw_ref(), nv);
        if pop {
            sem::pop_st(b, top)?;
        }
        Ok(())
    })
}

/// FCOM/FCOMP m32/m64（bits で読み幅）。mod=11 では ST(i) との比較。
pub fn fcom_m<B: Backend>(
    b: &mut B,
    bits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    pop: bool,
) -> Flow<B> {
    if d.modrm >= 0xC0 {
        let i = (d.modrm & 7) as u32;
        let top = b.get(sem::top_ref());
        let ii = b.konst::<W16>(i as u16);
        let summed = b.add::<W16>(top, ii);
        let seven = b.konst::<W16>(7);
        let slot = b.and::<W16>(summed, seven);
        let (s1, e1, fault) = sem::read_st_source(b, slot);
        return fcom_ext_with_fault(b, s1, e1, pop, fault, true);
    }
    let (sig, exp) = match ea {
        Rm::Mem { a, wseg } => {
            let a = *a;
            if bits == 64 {
                let v = decode::mem_load::<B, W64>(b, a, *wseg)?;
                let denormal = sem::f64_denormal(b, v);
                sem::x87_exception_flag(b, denormal, 1 << 1);
                sem::f64_to_ext(b, v)
            } else {
                let v = decode::mem_load::<B, W32>(b, a, *wseg)?;
                let denormal = sem::f32_denormal(b, v);
                sem::x87_exception_flag(b, denormal, 1 << 1);
                sem::f32_to_ext(b, v)
            }
        }
        Rm::Reg(_) => return Ok(()),
    };
    fcom_ext(b, sig, exp, pop)
}

/// FICOM/FICOMP m16int。
pub fn ficom_m16<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, pop: bool) -> Flow<B> {
    let v = decode::rd16(b, ea)?;
    let v64 = b.sext::<W16, W64>(v);
    let (sig, exp) = sem::i64_to_ext(b, v64);
    fcom_ext(b, sig, exp, pop)
}

/// FCOM/FUCOM 系の st(i) 形。ST(0) と ST(i) を比較して C ビットを更新する。
pub fn fcom_sti<B: Backend>(b: &mut B, i: u8, pop: bool) -> Flow<B> {
    let top = b.get(sem::top_ref());
    let ii = b.konst::<W16>(u16::from(i & 7));
    let summed = b.add::<W16>(top, ii);
    let seven = b.konst::<W16>(7);
    let slot = b.and::<W16>(summed, seven);
    let (s1, e1, fault) = sem::read_st_source(b, slot);
    fcom_ext_with_fault(b, s1, e1, pop, fault, true)
}

/// FUCOM/FUCOMP st(i)。QNaN では #IA を立てず、SNaN だけを invalid とする。
pub fn fucom_sti<B: Backend>(b: &mut B, i: u8, pop: bool) -> Flow<B> {
    let top = b.get(sem::top_ref());
    let ii = b.konst::<W16>(u16::from(i & 7));
    let summed = b.add::<W16>(top, ii);
    let seven = b.konst::<W16>(7);
    let slot = b.and::<W16>(summed, seven);
    let (s1, e1, fault) = sem::read_st_source(b, slot);
    fcom_ext_with_fault(b, s1, e1, pop, fault, false)
}

/// FCOMPP。ST(0) と ST(1) を比較して C ビットを更新し、2 段ポップする。
pub fn fcompp_st<B: Backend>(b: &mut B) -> Flow<B> {
    fcompp_impl(b, true)
}

/// FUCOMPP。QNaN では #IA を立てず、SNaN だけを invalid とする。
pub fn fucompp_st<B: Backend>(b: &mut B) -> Flow<B> {
    fcompp_impl(b, false)
}

fn fcompp_impl<B: Backend>(b: &mut B, ordered: bool) -> Flow<B> {
    let top = b.get(sem::top_ref());
    let (s0, e0, fault0) = sem::read_st_source(b, top);
    let slot = st_slot(b, 1);
    let (s1, e1, fault1) = sem::read_st_source(b, slot);
    let fault = sem::bit_or(b, fault0, fault1);
    let invalid = sem::x87_cmp_invalid(b, s0, e0, s1, e1, ordered);
    let invalid_commit = sem::x87_compare_commit(b, invalid);
    let fault_commit = sem::x87_commit_after_fault(b, fault);
    let commit = sem::bit_and(b, fault_commit, invalid_commit);
    b.if_then(commit, |b| {
        let (zf0, unord0, cf0) = sem::cmp_f80(b, s0, e0, s1, e1);
        let zf = sem::bit_or(b, zf0, invalid);
        let unord = sem::bit_or(b, unord0, invalid);
        let cf = sem::bit_or(b, cf0, invalid);
        let old: B::V<W16> = b.get(sem::fsw_ref());
        let keep = b.konst::<W16>(!X87_CC_MASK);
        let cleared = b.and::<W16>(old, keep);
        let k0 = b.konst::<W16>(0);
        let kc0 = b.konst::<W16>(X87_C0);
        let kc2 = b.konst::<W16>(X87_C2);
        let kc3 = b.konst::<W16>(X87_C3);
        let c0 = b.select::<W16>(cf, kc0, k0);
        let c2 = b.select::<W16>(unord, kc2, k0);
        let c3 = b.select::<W16>(zf, kc3, k0);
        let c02 = b.or::<W16>(c0, c2);
        let cbits = b.or::<W16>(c02, c3);
        let nv = b.or::<W16>(cleared, cbits);
        b.set(sem::fsw_ref(), nv);
        let one = b.konst::<W16>(1);
        let inc = b.add::<W16>(top, one);
        let seven = b.konst::<W16>(7);
        let top1 = b.and::<W16>(inc, seven);
        sem::pop_st(b, top)?;
        sem::pop_st(b, top1)?;
        Ok(())
    })
}

/// FTST。ST(0) と +0.0 を比較して C ビットを更新する（ポップなし）。
pub fn ftst_st<B: Backend>(b: &mut B) -> Flow<B> {
    let zs = b.konst::<W64>(0);
    let ze = b.konst::<W16>(0);
    fcom_ext(b, zs, ze, false)
}

/// FXAM。ST(0) を分類して C1=符号、C3/C2/C0=クラスを書く。
/// クラス: 0=未対応(unnormal) 1=NaN 2=正規 3=無限 4=ゼロ 5=空 6=非正規。
/// タグが empty のスロットは値ビットに関係なく Empty(5) に分類する。
pub fn fxam_st<B: Backend>(b: &mut B) -> Flow<B> {
    let top = b.get(sem::top_ref());
    let (sig, exp) = sem::read_st(b, top);
    let e64 = b.zext::<W16, W64>(exp);
    let m7fff = b.konst::<W64>(0x7fff);
    let eb = b.and::<W64>(e64, m7fff);
    let z64 = b.konst::<W64>(0);
    let ibit = b.konst::<W64>(1u64 << 63);
    let ez = b.cmp::<W64>(Cmp::Eq, eb, z64);
    let ef = b.cmp::<W64>(Cmp::Eq, eb, m7fff);
    let sz = b.cmp::<W64>(Cmp::Eq, sig, z64);
    let snz = b.cmp::<W64>(Cmp::Ne, sig, z64);
    let sib = b.cmp::<W64>(Cmp::Eq, sig, ibit);
    let s63 = b.konst::<W64>(63);
    let topbit = b.shr_l::<W64>(sig, s63);
    let one64 = b.konst::<W64>(1);
    let int_set = b.cmp::<W64>(Cmp::Eq, topbit, one64);
    let not_int = sem::bit_not(b, int_set);
    let not_ez = sem::bit_not(b, ez);
    let not_ef = sem::bit_not(b, ef);
    let range = sem::bit_and(b, not_ez, not_ef);
    let not_sib = sem::bit_not(b, sib);
    let nan_shape = sem::bit_and(b, not_sib, int_set);
    let is_nan = sem::bit_and(b, ef, nan_shape);
    let is_inf = sem::bit_and(b, ef, sib);
    let is_zero = sem::bit_and(b, ez, sz);
    let is_den = sem::bit_and(b, ez, snz);
    let nonzero_exp = sem::bit_or(b, range, ef);
    let is_unn = sem::bit_and(b, nonzero_exp, not_int);
    let mut class = b.konst::<W16>(2);
    let z16 = b.konst::<W16>(0);
    let k0 = b.konst::<W16>(0);
    let k1 = b.konst::<W16>(1);
    let k3 = b.konst::<W16>(3);
    let k4 = b.konst::<W16>(4);
    let k6 = b.konst::<W16>(6);
    class = b.select::<W16>(is_unn, k0, class);
    class = b.select::<W16>(is_nan, k1, class);
    class = b.select::<W16>(is_inf, k3, class);
    class = b.select::<W16>(is_zero, k4, class);
    class = b.select::<W16>(is_den, k6, class);
    let tag = sem::x87_read_tag(b, top);
    let empty_tag = b.konst::<W16>(3);
    let is_empty = b.cmp::<W16>(Cmp::Eq, tag, empty_tag);
    let k5 = b.konst::<W16>(5);
    class = b.select::<W16>(is_empty, k5, class);
    let four = b.konst::<W16>(4);
    let two = b.konst::<W16>(2);
    let c3f = b.cmp::<W16>(Cmp::GeU, class, four);
    let c2v = b.and::<W16>(class, two);
    let c2f = b.cmp::<W16>(Cmp::Ne, c2v, z16);
    let c0v = b.and::<W16>(class, k1);
    let c0f = b.cmp::<W16>(Cmp::Ne, c0v, z16);
    let s15 = b.konst::<W64>(15);
    let sgn = b.shr_l::<W64>(e64, s15);
    let c1f = b.cmp::<W64>(Cmp::Eq, sgn, one64);
    let old: B::V<W16> = b.get(sem::fsw_ref());
    let keep = b.konst::<W16>(!X87_CC_MASK);
    let cleared = b.and::<W16>(old, keep);
    let kc0 = b.konst::<W16>(X87_C0);
    let kc1 = b.konst::<W16>(X87_C1);
    let kc2 = b.konst::<W16>(X87_C2);
    let kc3 = b.konst::<W16>(X87_C3);
    let c0 = b.select::<W16>(c0f, kc0, z16);
    let c1 = b.select::<W16>(c1f, kc1, z16);
    let c2 = b.select::<W16>(c2f, kc2, z16);
    let c3 = b.select::<W16>(c3f, kc3, z16);
    let c01 = b.or::<W16>(c0, c1);
    let c23 = b.or::<W16>(c2, c3);
    let cbits = b.or::<W16>(c01, c23);
    let nv = b.or::<W16>(cleared, cbits);
    b.set(sem::fsw_ref(), nv);
    Ok(())
}

/// FPREM/FPREM1。指数差が 64 未満なら剰余を完全に求め、
/// 64 以上なら上位 63 ビット分だけ正確に減算して C2=1 とする。
/// FPREM は商を trunc、FPREM1 は最近接偶数へ丸める。結果は exact。
pub fn fprem_st<B: Backend>(b: &mut B, prem1: bool) -> Flow<B> {
    let top = b.get(sem::top_ref());
    let (s0, e0, fault0) = sem::read_st_source(b, top);
    let slot = st_slot(b, 1);
    let (s1, e1, fault1) = sem::read_st_source(b, slot);
    let fault = sem::bit_or(b, fault0, fault1);
    let commit = sem::x87_commit_after_fault(b, fault);
    let nofault = sem::bit_not(b, fault);

    // 非正規入力や特殊値に対する既存の倍精度近似。通常の有限入力では
    // 下の整数経路が優先される。
    let b0 = sem::f80_to_f64(b, s0, e0);
    let b1 = sem::f80_to_f64(b, s1, e1);
    let f0 = b.trunc::<W64, polyisa_sem::F64>(b0);
    let f1 = b.trunc::<W64, polyisa_sem::F64>(b1);
    let qf64 = b.fdiv::<polyisa_sem::F64>(f0, f1);
    let rm: u8 = if prem1 { 0 } else { 1 };
    let qi_f = b.fcvt_s64::<polyisa_sem::F64>(qf64, rm);
    let qff = b.fcvt_from_s64::<polyisa_sem::F64>(qi_f, 0);
    let prod = b.fmul::<polyisa_sem::F64>(qff, f1);
    let rf = b.fsub::<polyisa_sem::F64>(f0, prod);
    let r64 = b.trunc::<polyisa_sem::F64, W64>(rf);
    let (sr_f, er_f) = sem::f64_to_ext(b, r64);

    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let mask15 = b.konst::<W64>(0x7fff);
    let special = b.konst::<W64>(0x7fff);
    let s15 = b.konst::<W64>(15);
    let e064 = b.zext::<W16, W64>(e0);
    let e164 = b.zext::<W16, W64>(e1);
    let ea = b.and::<W64>(e064, mask15);
    let eb = b.and::<W64>(e164, mask15);
    let sign0 = b.shr_l::<W64>(e064, s15);
    let sign1 = b.shr_l::<W64>(e164, s15);
    let sp0 = b.cmp::<W64>(Cmp::Eq, ea, special);
    let sp1 = b.cmp::<W64>(Cmp::Eq, eb, special);
    let ez0 = b.cmp::<W64>(Cmp::Eq, ea, zero);
    let ez1 = b.cmp::<W64>(Cmp::Eq, eb, zero);
    let sz0 = b.cmp::<W64>(Cmp::Eq, s0, zero);
    let sz1 = b.cmp::<W64>(Cmp::Eq, s1, zero);
    let snz0 = sem::bit_not(b, sz0);
    let snz1 = sem::bit_not(b, sz1);
    let den0 = sem::bit_and(b, ez0, snz0);
    let den1 = sem::bit_and(b, ez1, snz1);
    let denormal_in0 = sem::bit_or(b, den0, den1);

    let frac_mask = b.konst::<W64>((1u64 << 63) - 1);
    let frac0 = b.and::<W64>(s0, frac_mask);
    let frac1 = b.and::<W64>(s1, frac_mask);
    let f0nz = b.cmp::<W64>(Cmp::Ne, frac0, zero);
    let f1nz = b.cmp::<W64>(Cmp::Ne, frac1, zero);
    let f0zero = sem::bit_not(b, f0nz);
    let f1zero = sem::bit_not(b, f1nz);
    let inf0 = sem::bit_and(b, sp0, f0zero);
    let inf1 = sem::bit_and(b, sp1, f1zero);
    let zero0 = sem::bit_and(b, ez0, sz0);
    let zero1 = sem::bit_and(b, ez1, sz1);
    let nan_sel = sem::x87_nan_select2(b, s0, e0, s1, e1);
    let nan_input = nan_sel.any;
    let snan_invalid = nan_sel.snan_invalid;
    let nan_prop_sig = nan_sel.sig;
    let nan_prop_sign = nan_sel.sign;
    let uns0 = sem::x87_unsupported_format(b, s0, e0);
    let uns1 = sem::x87_unsupported_format(b, s1, e1);
    let unsupported = sem::bit_or(b, uns0, uns1);
    let invalid_zi0 = sem::bit_or(b, inf0, zero1);
    let not_nan_zi = sem::bit_not(b, nan_input);
    let invalid_zi = sem::bit_and(b, invalid_zi0, not_nan_zi);
    let invalid_nan = sem::bit_or(b, invalid_zi, snan_invalid);
    let invalid_raw = sem::bit_or(b, invalid_nan, unsupported);
    let invalid0 = sem::bit_and(b, invalid_raw, nofault);
    sem::x87_exception_flag(b, invalid0, 1);
    // invalid は denormal より優先される。invalid 側だけを処理するときは
    // DE を立てず、unmasked DE による停止ともしない。
    let no_invalid0 = sem::bit_not(b, invalid_raw);
    let no_nan_den = sem::bit_not(b, nan_input);
    let no_invalid_raw = sem::bit_and(b, no_invalid0, no_nan_den);
    let denormal_report0 = sem::bit_and(b, denormal_in0, no_invalid_raw);
    let denormal_in = sem::bit_and(b, denormal_report0, nofault);
    sem::x87_exception_flag(b, denormal_in, 1 << 1);

    // 有限入力では、denormal も正規化した実効指数で整数の筆算だけを行う。
    let z0n = sem::bit_not(b, zero0);
    let z1n = sem::bit_not(b, zero1);
    let sp0n = sem::bit_not(b, sp0);
    let sp1n = sem::bit_not(b, sp1);
    let n0a = sem::bit_and(b, z0n, sp0n);
    let n1a = sem::bit_and(b, z1n, sp1n);
    let normal_inputs = sem::bit_and(b, n0a, n1a);
    let (sn0, ea_eff) = sem::x87_normalize_denormal_operand(b, s0, ea);
    let (sn1, eb_eff) = sem::x87_normalize_denormal_operand(b, s1, eb);

    let diff = b.sub::<W64>(ea_eff, eb_eff);
    let dneg = b.cmp::<W64>(Cmp::LtS, diff, zero);
    let k64lim = b.konst::<W64>(64);
    let partial = b.cmp::<W64>(Cmp::GeS, diff, k64lim);
    let partial_n = sem::bit_not(b, partial);
    let dneg_n = sem::bit_not(b, dneg);
    let dpos = sem::bit_and(b, partial_n, dneg_n);
    let shift_c = b.select::<W64>(dpos, diff, zero);

    // 完全減算: floor((sig0 << D) / sig1)。FPREM1 は剰余と
    // 半分の比較から商を最近接偶数へ丸める。
    let sig0z = b.zext::<W64, W128>(sn0);
    let sig1z = b.zext::<W64, W128>(sn1);
    let one128 = b.konst::<W128>(1);
    let den_safe = b.select::<W128>(sz1, one128, sig1z);
    let shift_c128 = b.zext::<W64, W128>(shift_c);
    let num_c = b.shl::<W128>(sig0z, shift_c128);
    let quot_c128 = b.udiv::<W128>(num_c, den_safe);
    let rem_c128 = b.urem::<W128>(num_c, den_safe);
    let quot_floor = b.trunc::<W128, W64>(quot_c128);
    let rem_floor = b.trunc::<W128, W64>(rem_c128);
    let false_b = b.cmp::<W64>(Cmp::Ne, zero, zero);
    // exponent 差 -1 では筆算の桁合わせ上 0.5 倍ちょうどになる。
    // FPREM1 の quotient は最近接偶数なので、sig0 > sig1 のときだけ
    // quotient 1 へ丸まる。このとき剰余の大きさは
    // (2*sig1-sig0)/2 で、sig0 > sig1 なら桁あふれ前に
    // sig1-(sig0-sig1) として 64 ビットで求められる。
    let minus_one = b.konst::<W64>(u64::MAX);
    let diff_m1 = b.cmp::<W64>(Cmp::Eq, diff, minus_one);
    let sig0_gt_sig1 = b.cmp::<W64>(Cmp::GtU, sn0, sn1);
    let special_half_up0 = sem::bit_and(b, diff_m1, sig0_gt_sig1);
    let special_half_up = if prem1 { special_half_up0 } else { false_b };
    let (qmag_c, rem_mag_c, signflip) = if prem1 {
        let rem2 = b.shl::<W128>(rem_c128, one128);
        let gt_half = b.cmp::<W128>(Cmp::GtU, rem2, den_safe);
        let eq_half = b.cmp::<W128>(Cmp::Eq, rem2, den_safe);
        let qlow = b.and::<W64>(quot_floor, one);
        let floor_odd = b.cmp::<W64>(Cmp::Eq, qlow, one);
        let tie_up = sem::bit_and(b, eq_half, floor_odd);
        let roundup_pos = sem::bit_or(b, gt_half, tie_up);
        let dneg_n = sem::bit_not(b, dneg);
        let roundup_normal = sem::bit_and(b, roundup_pos, dneg_n);
        let roundup = sem::bit_or(b, roundup_normal, special_half_up);
        let upv = b.select::<W64>(roundup, one, zero);
        let qround = b.add::<W64>(quot_floor, upv);
        let deficit = b.sub::<W64>(sn1, rem_floor);
        let sig_delta = b.sub::<W64>(sn0, sn1);
        let deficit_m1 = b.sub::<W64>(sn1, sig_delta);
        let roundup_deficit = b.select::<W64>(special_half_up, deficit_m1, deficit);
        let remmag = b.select::<W64>(roundup, roundup_deficit, rem_floor);
        (qround, remmag, roundup)
    } else {
        (quot_floor, rem_floor, false_b)
    };

    // 部分減算。一回で落とせる exponent は n=(D&31)|32 で、
    // 32..63 の範囲に抑える。これは実機が一度に消費する商桁数の
    // 上限を真似るためで、固定 63 ビットでは部分剰余の指数がずれる。
    let k31 = b.konst::<W64>(31);
    let k32 = b.konst::<W64>(32);
    let diff_low = b.and::<W64>(diff, k31);
    let partial_n = b.or::<W64>(diff_low, k32);
    let partial_n128 = b.zext::<W64, W128>(partial_n);
    let num_p = b.shl::<W128>(sig0z, partial_n128);
    let quot_p128 = b.udiv::<W128>(num_p, den_safe);
    let rem_p128 = b.urem::<W128>(num_p, den_safe);
    let qmag_p = b.trunc::<W128, W64>(quot_p128);
    let rem_mag_p = b.trunc::<W128, W64>(rem_p128);

    // 完全経路の正規化。remainder = rem * 2^(eb-bias-63)。
    let lz_c = sem::clz64(b, rem_mag_c);
    let sig_c_norm = b.shl::<W64>(rem_mag_c, lz_c);
    let eb_eff_m1 = b.sub::<W64>(eb_eff, one);
    let eb_rem_base = b.select::<W64>(special_half_up, eb_eff_m1, eb_eff);
    let eraw_c = b.sub::<W64>(eb_rem_base, lz_c);
    let rem_c_zero = b.cmp::<W64>(Cmp::Eq, rem_mag_c, zero);
    let sig_c_nonzero = b.select::<W64>(rem_c_zero, zero, sig_c_norm);
    let er_c_nonzero = b.select::<W64>(rem_c_zero, zero, eraw_c);
    // D<0 で quotient が 0 に留まるときは被除数がそのまま残る。
    // exponent 差 -1 から FPREM1 の quotient 1 へ丸まったときは、
    // 上で求めた符号反転済み剰余を使う。
    let signflip_n = sem::bit_not(b, signflip);
    let dneg_keep = sem::bit_and(b, dneg, signflip_n);
    let sig_c = b.select::<W64>(dneg_keep, sn0, sig_c_nonzero);
    let er_c_mag = b.select::<W64>(dneg_keep, ea_eff, er_c_nonzero);

    // 部分経路では rem_p が n 桁だけ進んだ商に対応する剰余なので、
    // 正規化 exponent は ea-n-lz。
    let lz_p = sem::clz64(b, rem_mag_p);
    let sig_p_norm = b.shl::<W64>(rem_mag_p, lz_p);
    let eraw_p0 = b.sub::<W64>(ea_eff, partial_n);
    let eraw_p = b.sub::<W64>(eraw_p0, lz_p);
    let rem_p_zero = b.cmp::<W64>(Cmp::Eq, rem_mag_p, zero);
    let sig_p = b.select::<W64>(rem_p_zero, zero, sig_p_norm);
    let er_p_mag = b.select::<W64>(rem_p_zero, zero, eraw_p);

    let sig_exact_mag = b.select::<W64>(partial, sig_p, sig_c);
    let er_exact = b.select::<W64>(partial, er_p_mag, er_c_mag);
    // FPREM1 で商を上げたときだけ剰余の符号が被除数と反転する。
    // 零の剰余は被除数の符号を保つ。
    let flipv = b.select::<W64>(signflip, one, zero);
    let sign_flip = b.xor::<W64>(sign0, flipv);
    let sign_exact = b.select::<W64>(rem_c_zero, sign0, sign_flip);
    let sign_exact = b.select::<W64>(partial, sign0, sign_exact);
    let sign_exact = b.select::<W64>(dneg_keep, sign0, sign_exact);
    let (sig_exact_enc, er_exact16) =
        sem::x87_encode_normalized(b, sig_exact_mag, er_exact, sign_exact);

    // 特殊値の優先順位: NaN/invalid、無限 divisor または零 dividend では
    // ST0 不変、通常有限では整数経路、残りは倍精度近似。
    let any_nan = nan_input;
    let unchanged0 = sem::bit_or(b, inf1, zero0);
    let use_nan0 = sem::bit_or(b, any_nan, invalid0);
    let use_nan = sem::bit_or(b, use_nan0, unsupported);
    let nan_sig = b.konst::<W64>(0xC000_0000_0000_0000);
    let nan_mag64 = b.konst::<W64>(0x7fff);
    let indef_exp64 = b.konst::<W64>(0xffff);
    let not_unsupported = sem::bit_not(b, unsupported);
    let propagate_nan = sem::bit_and(b, nan_input, not_unsupported);
    let nan_out_sig = b.select::<W64>(propagate_nan, nan_prop_sig, nan_sig);
    let nan_sign = b.shl::<W64>(nan_prop_sign, s15);
    let nan_prop_exp = b.or::<W64>(nan_mag64, nan_sign);
    let nan_exp_sel64 = b.select::<W64>(propagate_nan, nan_prop_exp, indef_exp64);
    let nan_exp = b.trunc::<W64, W16>(nan_exp_sel64);
    let sig_sel0 = b.select::<W64>(normal_inputs, sig_exact_enc, sr_f);
    let er_sel0 = b.select::<W16>(normal_inputs, er_exact16, er_f);
    let (den_norm_sig, den_norm_exp) = sem::x87_encode_normalized(b, sn0, ea_eff, sign0);
    let inf_denorm0 = sem::bit_and(b, inf1, den0);
    let unchanged_sig = b.select::<W64>(inf_denorm0, den_norm_sig, s0);
    let unchanged_exp = b.select::<W16>(inf_denorm0, den_norm_exp, e0);
    let sig_sel1 = b.select::<W64>(unchanged0, unchanged_sig, sig_sel0);
    let er_sel1 = b.select::<W16>(unchanged0, unchanged_exp, er_sel0);
    let sig_out0 = b.select::<W64>(use_nan, nan_out_sig, sig_sel1);
    let er_out0 = b.select::<W16>(use_nan, nan_exp, er_sel1);
    let indef_sig = b.konst::<W64>(0xC000_0000_0000_0000);
    let indef_exp = b.konst::<W16>(0xffff);
    let sig_out = b.select::<W64>(fault, indef_sig, sig_out0);
    let er_out = b.select::<W16>(fault, indef_exp, er_out0);

    // 商の符号を反映した低 3 ビット。完全時は C0=Q2/C3=Q1/C1=Q0、
    // 部分時は C2=1、C0=C3=0 で C1 だけ商の bit0。
    let qmag_cp = b.select::<W64>(partial, qmag_p, qmag_c);
    let qmag_all = b.select::<W64>(dneg_keep, zero, qmag_cp);
    let qxor = b.xor::<W64>(sign0, sign1);
    let qnegf = b.cmp::<W64>(Cmp::Ne, qxor, zero);
    let qneg = b.sub::<W64>(zero, qmag_all);
    let qsigned = b.select::<W64>(qnegf, qneg, qmag_all);
    let qi16 = b.trunc::<W64, W16>(qsigned);
    let z16 = b.konst::<W16>(0);
    let one16 = b.konst::<W16>(1);
    let two16 = b.konst::<W16>(2);
    let four16 = b.konst::<W16>(4);
    let q0v = b.and::<W16>(qi16, one16);
    let q1v = b.and::<W16>(qi16, two16);
    let q2v = b.and::<W16>(qi16, four16);
    let q0f = b.cmp::<W16>(Cmp::Ne, q0v, z16);
    let q1f0 = b.cmp::<W16>(Cmp::Ne, q1v, z16);
    let q2f0 = b.cmp::<W16>(Cmp::Ne, q2v, z16);
    let complete = sem::bit_not(b, partial);
    let q1f = sem::bit_and(b, q1f0, complete);
    let q2f = sem::bit_and(b, q2f0, complete);
    let old: B::V<W16> = b.get(sem::fsw_ref());
    let keep = b.konst::<W16>(!X87_CC_MASK);
    let cleared = b.and::<W16>(old, keep);
    let kc0 = b.konst::<W16>(X87_C0);
    let kc1 = b.konst::<W16>(X87_C1);
    let kc2 = b.konst::<W16>(X87_C2);
    let kc3 = b.konst::<W16>(X87_C3);
    let c0 = b.select::<W16>(q2f, kc0, z16);
    let c1 = b.select::<W16>(q0f, kc1, z16);
    let c2 = b.select::<W16>(partial, kc2, z16);
    let c3 = b.select::<W16>(q1f, kc3, z16);
    let c01 = b.or::<W16>(c0, c1);
    let c23 = b.or::<W16>(c2, c3);
    let cbits = b.or::<W16>(c01, c23);
    let exact_cc = b.or::<W16>(cleared, cbits);
    let nv_normal = b.select::<W16>(normal_inputs, exact_cc, old);
    // stack fault の masked response では indefinite を置き、C ビットは
    // 不定なので 0 側へ揃える。unmasked ではこのブロック自体が走らない。
    let nv = b.select::<W16>(fault, cleared, nv_normal);
    let invalid_um = sem::x87_unmasked_exception(b, invalid0, 1);
    let denormal_um = sem::x87_unmasked_exception(b, denormal_in, 1 << 1);
    let suppress0 = sem::bit_or(b, invalid_um, denormal_um);
    let result_commit = sem::x87_arith_result_commit(b, suppress0);
    let commit_result = sem::bit_and(b, commit, result_commit);
    b.if_then(commit_result, |b| {
        sem::write_st(b, top, sig_out, er_out);
        b.set(sem::fsw_ref(), nv);
        Ok(())
    })
}

/// FSCALE。ST(0) = ST(0) * 2^trunc(ST(1))。整数化は 80 ビットから直接行い、
/// 仮数は変えず指数に整数を加える。denormal 入力は正規化し、結果の
/// gradual underflow では FCW.RC に従って丸める。
pub fn fscale_st<B: Backend>(b: &mut B) -> Flow<B> {
    let top = b.get(sem::top_ref());
    let (s0, e0, fault0) = sem::read_st_source(b, top);
    let slot = st_slot(b, 1);
    let (s1, e1, fault1) = sem::read_st_source(b, slot);
    let fault = sem::bit_or(b, fault0, fault1);
    let commit = sem::x87_commit_after_fault(b, fault);
    let nofault = sem::bit_not(b, fault);
    let n = f80_to_i64_trunc_occ(b, s1, e1).0;
    // ±50000 までは正確な scale を保つ。これを超えると、最小/最大の
    // finite exponent を考えても最終的な overflow/underflow 側だけが
    // 残るので、飽和させても結果は変わらない。
    let hi = b.konst::<W64>(0xc350);
    let lo = b.konst::<W64>(0xffff_ffff_ffff_3cb0);
    let nhi = b.cmp::<W64>(Cmp::GtS, n, hi);
    let nlo = b.cmp::<W64>(Cmp::LtS, n, lo);
    let n1 = b.select::<W64>(nhi, hi, n);
    let n2 = b.select::<W64>(nlo, lo, n1);

    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let mask15 = b.konst::<W64>(0x7fff);
    let special = mask15;
    let s15 = b.konst::<W64>(15);
    let e64 = b.zext::<W16, W64>(e0);
    let eb = b.and::<W64>(e64, mask15);
    let sign = b.shr_l::<W64>(e64, s15);
    let ez0 = b.cmp::<W64>(Cmp::Eq, eb, zero);
    let sz0 = b.cmp::<W64>(Cmp::Eq, s0, zero);
    let snz0 = sem::bit_not(b, sz0);
    let is_zero = sem::bit_and(b, ez0, sz0);
    let denormal0 = sem::bit_and(b, ez0, snz0);
    let sp = b.cmp::<W64>(Cmp::Eq, eb, special);
    let e1_64 = b.zext::<W16, W64>(e1);
    let eb1 = b.and::<W64>(e1_64, mask15);
    let ez1 = b.cmp::<W64>(Cmp::Eq, eb1, zero);
    let sz1 = b.cmp::<W64>(Cmp::Eq, s1, zero);
    let snz1 = sem::bit_not(b, sz1);
    let denormal1 = sem::bit_and(b, ez1, snz1);
    let denormal_in0 = sem::bit_or(b, denormal0, denormal1);
    let denormal_in = sem::bit_and(b, denormal_in0, nofault);
    let sp1 = b.cmp::<W64>(Cmp::Eq, eb1, special);
    let frac_mask = b.konst::<W64>((1u64 << 63) - 1);
    let frac1 = b.and::<W64>(s1, frac_mask);
    let frac1_nz = b.cmp::<W64>(Cmp::Ne, frac1, zero);
    let frac1_z = sem::bit_not(b, frac1_nz);
    let is_inf1 = sem::bit_and(b, sp1, frac1_z);
    let sign1 = b.shr_l::<W64>(e1_64, s15);
    let sign1_set = b.cmp::<W64>(Cmp::Eq, sign1, one);
    let neg_inf1 = sem::bit_and(b, is_inf1, sign1_set);
    let not_sign1 = sem::bit_not(b, sign1_set);
    let pos_inf1 = sem::bit_and(b, is_inf1, not_sign1);
    let pass = sem::bit_or(b, sp, is_zero);

    let nan_sel = sem::x87_nan_select2(b, s0, e0, s1, e1);
    let nan_input = nan_sel.any;
    let snan_invalid = nan_sel.snan_invalid;
    let uns0 = sem::x87_unsupported_format(b, s0, e0);
    let uns1 = sem::x87_unsupported_format(b, s1, e1);
    let unsupported = sem::bit_or(b, uns0, uns1);
    // zero × 2^-inf は zero × 0 なので zero のまま有効だが、
    // zero × 2^+inf は zero × infinity で invalid である。
    let zero_times_infscale = sem::bit_and(b, pos_inf1, is_zero);
    let inf_times_zero_scale0 = sem::bit_and(b, neg_inf1, sp);
    let not_nan_scale = sem::bit_not(b, nan_input);
    let inf_times_zero_scale = sem::bit_and(b, inf_times_zero_scale0, not_nan_scale);
    let invalid_scale0 = sem::bit_or(b, zero_times_infscale, inf_times_zero_scale);
    let invalid_scale = sem::bit_and(b, invalid_scale0, nofault);
    let invalid_pre = sem::bit_or(b, snan_invalid, unsupported);
    let invalid = sem::bit_or(b, invalid_pre, invalid_scale);
    sem::x87_exception_flag(b, invalid, 1);
    let higher_den0 = sem::bit_or(b, nan_input, invalid);
    let higher_den = sem::bit_not(b, higher_den0);
    let denormal = sem::bit_and(b, denormal_in, higher_den);
    sem::x87_exception_flag(b, denormal, 1 << 1);
    let not_nan_input = sem::bit_not(b, nan_input);
    let not_invalid = sem::bit_not(b, invalid);
    let numeric_input0 = sem::bit_and(b, not_nan_input, not_invalid);
    let numeric_input = sem::bit_and(b, numeric_input0, nofault);
    // 整数化が i64 indefinite へ潰れる ±2^63 以上の scale は、
    // 符号だけを保存して結果が変わらない ±50000 へ飽和させる。
    let scale_lim = b.konst::<W64>(16383 + 63);
    let scale_large = b.cmp::<W64>(Cmp::GeU, eb1, scale_lim);
    let scale_neg = b.cmp::<W64>(Cmp::Eq, sign1, one);
    let huge_pos = b.konst::<W64>(0xc350);
    let huge_neg = b.konst::<W64>(0xffff_ffff_ffff_3cb0);
    let huge_signed = b.select::<W64>(scale_neg, huge_neg, huge_pos);
    let n3 = b.select::<W64>(scale_large, huge_signed, n2);

    let (sig_norm, ea_eff) = sem::x87_normalize_denormal_operand(b, s0, eb);
    let sum = b.add::<W64>(ea_eff, n3);
    let over_raw = b.cmp::<W64>(Cmp::GeS, sum, special);
    let under_raw = b.cmp::<W64>(Cmp::LeS, sum, zero);
    let not_pass = sem::bit_not(b, pass);
    let not_inf1 = sem::bit_not(b, is_inf1);
    let scale_active00 = sem::bit_and(b, not_pass, numeric_input);
    let scale_active0 = sem::bit_and(b, scale_active00, not_inf1);
    let over = sem::bit_and(b, over_raw, scale_active0);
    let under = sem::bit_and(b, under_raw, scale_active0);

    // exponent 0 以下では、正規化 significand を FCW.RC で丸めながら
    // denormal へ落とす。shift が 64 以上なら結果は零だが、shift=64
    // では元の integer bit が round bit になる。
    let shift0 = b.sub::<W64>(one, sum);
    let tail_any = sem::bool_false(b);
    let (sig_den, inexact0) = sem::x87_round_shift64_tail(b, sig_norm, shift0, sign, tail_any);
    let int_bit = b.konst::<W64>(1u64 << 63);
    let den_to_normal = b.cmp::<W64>(Cmp::Eq, sig_den, int_bit);
    let denormal_exp0 = b.select::<W64>(den_to_normal, one, zero);
    let sig_under = b.select::<W64>(under, sig_den, sig_norm);
    let exp_under = b.select::<W64>(under, denormal_exp0, sum);
    let inexact = sem::bit_and(b, inexact0, under);
    sem::x87_exception_flag(b, inexact, 1 << 5);

    let (sig_ovm, exp_ovm) = sem::x87_overflow_masked_response(b, sign);
    let sig_scaled = b.select::<W64>(over, sig_ovm, sig_under);
    let exp_scaled = b.select::<W64>(over, exp_ovm, exp_under);
    sem::x87_exception_flag(b, over, 1 << 3);
    sem::x87_exception_flag(b, over, 1 << 5);

    let fcw = b.get(sem::fcw_ref());
    let umask_bit = b.konst::<W16>(1 << 4);
    let umask = b.and::<W16>(fcw, umask_bit);
    let z16 = b.konst::<W16>(0);
    let umasked = b.cmp::<W16>(Cmp::Ne, umask, z16);
    let uunmasked = sem::bit_not(b, umasked);
    let unf_tiny = sem::bit_or(b, inexact, uunmasked);
    let unf = sem::bit_and(b, under, unf_tiny);
    sem::x87_exception_flag(b, unf, 1 << 4);

    let sig_p = b.select::<W64>(pass, s0, sig_scaled);
    let exp_p = b.select::<W64>(pass, e64, exp_scaled);
    let sign_bit = b.shl::<W64>(sign, s15);
    let exp_signed = b.or::<W64>(exp_p, sign_bit);
    // pass した NaN/Inf/zero は入力の符号・指数をそのまま使う。
    let exp_sel = b.select::<W64>(pass, e64, exp_signed);
    let exp16 = b.trunc::<W64, W16>(exp_sel);
    let indef_sig = b.konst::<W64>(0xC000_0000_0000_0000);
    let indef_exp = b.konst::<W16>(0xffff);
    // ST(1) が ±inf のとき、有限非零の ST(0) は例外なしで
    // 符号付き ±inf/+0 になる。NaN は payload と符号を伝播し、
    // unsupported format は負の indefinite になる。
    let int_bit64 = b.konst::<W64>(1u64 << 63);
    let not_sp0 = sem::bit_not(b, sp);
    let nonzero0 = sem::bit_not(b, is_zero);
    let finite0 = sem::bit_and(b, not_sp0, nonzero0);
    let inf_scale0 = sem::bit_and(b, is_inf1, finite0);
    let inf_scale = sem::bit_and(b, inf_scale0, numeric_input);
    let zero_sig64 = b.konst::<W64>(0);
    let infscale_sig = b.select::<W64>(neg_inf1, zero_sig64, int_bit64);
    let infscale_mag = b.select::<W64>(neg_inf1, zero, special);
    let infscale_exp64 = b.or::<W64>(infscale_mag, sign_bit);
    let infscale_exp = b.trunc::<W64, W16>(infscale_exp64);
    let sig_inf = b.select::<W64>(inf_scale, infscale_sig, sig_p);
    let exp_inf = b.select::<W16>(inf_scale, infscale_exp, exp16);
    let not_unsupported = sem::bit_not(b, unsupported);
    let propagate_nan = sem::bit_and(b, nan_input, not_unsupported);
    let nan_sig64 = b.select::<W64>(propagate_nan, nan_sel.sig, indef_sig);
    let nan_sign_bit = b.shl::<W64>(nan_sel.sign, s15);
    let nan_mag = b.or::<W64>(special, nan_sign_bit);
    let nan_prop_exp = b.trunc::<W64, W16>(nan_mag);
    let nan_exp = b.select::<W16>(propagate_nan, nan_prop_exp, indef_exp);
    let sig_nan = b.select::<W64>(nan_input, nan_sig64, sig_inf);
    let exp_nan = b.select::<W16>(nan_input, nan_exp, exp_inf);
    let invalid_response = sem::bit_or(b, unsupported, invalid_scale);
    let sig_uns = b.select::<W64>(invalid_response, indef_sig, sig_nan);
    let exp_uns = b.select::<W16>(invalid_response, indef_exp, exp_nan);
    let sig_out0 = b.select::<W64>(fault, indef_sig, sig_uns);
    let exp_out0 = b.select::<W16>(fault, indef_exp, exp_uns);
    let (sig_out, exp_out) = (sig_out0, exp_out0);
    let invalid_um = sem::x87_unmasked_exception(b, invalid, 1);
    let result_commit = sem::x87_arith_result_commit(b, invalid_um);
    let commit = sem::bit_and(b, commit, result_commit);
    b.if_then(commit, |b| {
        sem::write_st(b, top, sig_out, exp_out);
        Ok(())
    })
}

/// FXTRACT。ST(0) を指数・仮数に分け、結果は ST(0)=仮数（指数 0x3fff、
/// 符号保持）、ST(1)=指数（実数化）。±0/±inf/NaN の各クラス結果は近似。
pub fn fxtract_st<B: Backend>(b: &mut B) -> Flow<B> {
    let top = b.get(sem::top_ref());
    let fsw0 = b.get(sem::fsw_ref());
    let keep_c1 = b.konst::<W16>(!(1u16 << 9));
    let fsw_c1c = b.and::<W16>(fsw0, keep_c1);
    b.set(sem::fsw_ref(), fsw_c1c);
    let (sig, exp, underflow) = sem::read_st_source(b, top);
    let e64 = b.zext::<W16, W64>(exp);
    let m7fff = b.konst::<W64>(0x7fff);
    let eb = b.and::<W64>(e64, m7fff);
    let bias = b.konst::<W64>(0x3fff);
    let zero64 = b.konst::<W64>(0);
    let sig_zero = b.cmp::<W64>(Cmp::Eq, sig, zero64);
    let exp_zero = b.cmp::<W64>(Cmp::Eq, eb, zero64);
    let sig_nz = sem::bit_not(b, sig_zero);
    let is_zero = sem::bit_and(b, exp_zero, sig_zero);
    let denormal0 = sem::bit_and(b, exp_zero, sig_nz);
    let sp = b.cmp::<W64>(Cmp::Eq, eb, m7fff);
    let frac_mask = b.konst::<W64>((1u64 << 63) - 1);
    let frac = b.and::<W64>(sig, frac_mask);
    let frac_nz = b.cmp::<W64>(Cmp::Ne, frac, zero64);
    let is_nan = sem::bit_and(b, sp, frac_nz);
    let frac_z = sem::bit_not(b, frac_nz);
    let is_inf = sem::bit_and(b, sp, frac_z);
    let (sig_norm, ea_eff) = sem::x87_normalize_denormal_operand(b, sig, eb);
    let t = b.sub::<W64>(ea_eff, bias);
    let (es_finite, ee_finite) = sem::i64_to_ext(b, t);
    let m8000 = b.konst::<W16>(0x8000);
    let sgn = b.and::<W16>(exp, m8000);
    let k3fff = b.konst::<W16>(0x3fff);
    let finite_mant_e = b.or::<W16>(sgn, k3fff);
    let int_bit = b.konst::<W64>(1u64 << 63);
    let pinf_e = b.konst::<W16>(0x7fff);
    let ninf_e = b.konst::<W16>(0xffff);
    let zero_mant_e = b.and::<W16>(exp, m8000);
    // zero は ZE で exponent=-inf/significand=signed zero、infinity は
    // exponent=+inf/significand=signed infinity。NaN は両方へ同じ値を置く。
    sem::x87_exception_flag(b, is_zero, 1 << 2);
    let nan_sel = sem::x87_nan_select2(b, sig, exp, sig, exp);
    let snan_invalid = nan_sel.snan_invalid;
    let unsupported = sem::x87_unsupported_format(b, sig, exp);
    let invalid = sem::bit_or(b, snan_invalid, unsupported);
    sem::x87_exception_flag(b, invalid, 1);
    // invalid と zero-divide は denormal より優先される。
    let high0 = sem::bit_or(b, invalid, is_zero);
    let no_high = sem::bit_not(b, high0);
    let denormal = sem::bit_and(b, denormal0, no_high);
    sem::x87_exception_flag(b, denormal, 1 << 1);
    let es_inf = b.select::<W64>(is_inf, int_bit, es_finite);
    let ee_inf = b.select::<W16>(is_inf, pinf_e, ee_finite);
    let es_zero = b.select::<W64>(is_zero, int_bit, es_inf);
    let ee_zero = b.select::<W16>(is_zero, ninf_e, ee_inf);
    let es0 = b.select::<W64>(is_nan, sig, es_zero);
    let ee0 = b.select::<W16>(is_nan, exp, ee_zero);
    let mant_sig_inf = b.select::<W64>(is_inf, int_bit, sig_norm);
    let mant_exp_inf = b.select::<W16>(is_inf, exp, finite_mant_e);
    let mant_sig_zero = b.select::<W64>(is_zero, sig, mant_sig_inf);
    let mant_exp_zero = b.select::<W16>(is_zero, zero_mant_e, mant_exp_inf);
    let new_e0 = b.select::<W16>(is_nan, exp, mant_exp_zero);
    let sig0 = b.select::<W64>(is_nan, sig, mant_sig_zero);
    let indef_sig0 = b.konst::<W64>(0xC000_0000_0000_0000);
    let indef_exp0 = b.konst::<W16>(0xffff);
    let es = b.select::<W64>(invalid, indef_sig0, es0);
    let ee = b.select::<W16>(invalid, indef_exp0, ee0);
    let new_e = b.select::<W16>(invalid, indef_exp0, new_e0);
    let sig = b.select::<W64>(invalid, indef_sig0, sig0);

    let one16 = b.konst::<W16>(1);
    let dec = b.sub::<W16>(top, one16);
    let seven = b.konst::<W16>(7);
    let new_top = b.and::<W16>(dec, seven);
    let target_tag = sem::x87_read_tag(b, new_top);
    let empty_tag = b.konst::<W16>(3);
    let target_empty = b.cmp::<W16>(Cmp::Eq, target_tag, empty_tag);
    let target_occupied = sem::bit_not(b, target_empty);
    let no_underflow = sem::bit_not(b, underflow);
    let overflow = sem::bit_and(b, target_occupied, no_underflow);
    sem::x87_stack_fault(b, overflow, true);

    let fault = sem::bit_or(b, underflow, overflow);
    let fault_commit = sem::x87_commit_after_fault(b, fault);
    let invalid_um = sem::x87_unmasked_exception(b, invalid, 1);
    let zero_um = sem::x87_unmasked_exception(b, is_zero, 1 << 2);
    let denormal_um = sem::x87_unmasked_exception(b, denormal, 1 << 1);
    let suppress0 = sem::bit_or(b, invalid_um, zero_um);
    let suppress = sem::bit_or(b, suppress0, denormal_um);
    let result_commit = sem::x87_arith_result_commit(b, suppress);
    let commit = sem::bit_and(b, fault_commit, result_commit);
    let indef_sig = b.konst::<W64>(0xC000_0000_0000_0000);
    let indef_exp = b.konst::<W16>(0xffff);
    let exp_sig_w = b.select::<W64>(fault, indef_sig, es);
    let exp_exp_w = b.select::<W16>(fault, indef_exp, ee);
    let mant_sig_w = b.select::<W64>(fault, indef_sig, sig);
    let mant_exp_w = b.select::<W16>(fault, indef_exp, new_e);
    b.if_then(commit, |b| {
        sem::write_st(b, top, exp_sig_w, exp_exp_w);
        b.set(sem::top_ref(), new_top);
        sem::write_st(b, new_top, mant_sig_w, mant_exp_w);
        Ok(())
    })
}
