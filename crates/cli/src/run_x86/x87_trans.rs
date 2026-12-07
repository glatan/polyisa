// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 FPU 超越関数および拡張精度補助演算の具体実行である。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::InterpExit;
use polyisa_sem::{Backend, ExceptionKind};

/// x87 拡張精度ビットを f64 へ落とす。53 ビットを超える精度と
/// f64 の範囲を外れる値は近似だが、超越関数の実装には十分な
/// 入力精度を持つ。exp_word は符号(bit15)+biased exponent、sig は
/// integer bit(bit63)付きの 64 ビット仮数。
fn x87_ext_to_f64(sig: u64, exp_word: u16) -> f64 {
    let neg = exp_word & 0x8000 != 0;
    let exp = i32::from(exp_word & 0x7fff);
    let sign = if neg { -1.0 } else { 1.0 };
    if exp == 0 {
        return if neg { -0.0 } else { 0.0 };
    }
    if exp == 0x7fff {
        if sig & !(1u64 << 63) != 0 {
            return f64::NAN;
        }
        return sign * f64::INFINITY;
    }
    // 先に 64 ビット仮数を [1,2) へスケールする。指数側を先に
    // 評価すると、f64 の正規数として表せる入力でも係数が先に
    // underflow して 0 になる。
    let frac = (sig as f64) * 2f64.powi(-63);
    sign * frac * 2f64.powi(exp - 16383)
}

/// f64 を x87 拡張精度ビットへ変換する。f64 で表せる値は拡張精度へ
/// 正確に写せる（丸め誤差は先行する transcendental 評価側に残る）。
fn x87_f64_to_ext(v: f64) -> (u64, u16) {
    let bits = v.to_bits();
    let sign = ((bits >> 63) as u16) << 15;
    let exp11 = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1u64 << 52) - 1);
    if exp11 == 0x7ff {
        let sig = if frac == 0 {
            1u64 << 63
        } else {
            0xC000_0000_0000_0000
        };
        return (sig, sign | 0x7fff);
    }
    if exp11 == 0 && frac == 0 {
        return (0, sign);
    }
    if exp11 == 0 {
        // f64 非正規化数: frac * 2^-1074。最高位を integer bit へ
        // 揃え、指数はその位置に応じる。
        let p = 63 - frac.leading_zeros() as i32;
        let sig = frac << (63 - p);
        let exp = (p - 1074 + 16383) as u16;
        (sig, sign | exp)
    } else {
        let sig = (1u64 << 63) | (frac << 11);
        let exp = (exp11 - 1023 + 16383) as u16;
        (sig, sign | exp)
    }
}

fn x87_st_index(env: &mut BareEnv, logical: u16) -> usize {
    let top: u16 = env.backend.get(polyisa_guest_x86::sem::top_ref());
    usize::from((top + logical) & 7)
}

fn x87_read_st(env: &mut BareEnv, logical: u16) -> (u64, u16) {
    let i = x87_st_index(env, logical);
    (
        env.backend.get(polyisa_guest_x86::sem::st_sig_ref(i)),
        env.backend.get(polyisa_guest_x86::sem::st_exp_ref(i)),
    )
}

fn x87_logical_tag(env: &mut BareEnv, logical: u16) -> u16 {
    let i = x87_st_index(env, logical);
    let ftw: u16 = env.backend.get(polyisa_guest_x86::sem::ftw_ref());
    (ftw >> (i * 2)) & 3
}

fn x87_tag_from_value_scalar(sig: u64, exp: u16) -> u16 {
    let ef = exp & 0x7fff;
    if ef == 0 && sig == 0 {
        1
    } else if ef != 0 && ef != 0x7fff && sig & (1u64 << 63) != 0 {
        0
    } else {
        2
    }
}

fn x87_write_tag_scalar(env: &mut BareEnv, physical: usize, tag: u16) {
    let old: u16 = env.backend.get(polyisa_guest_x86::sem::ftw_ref());
    let shift = physical * 2;
    let nv = (old & !(3u16 << shift)) | ((tag & 3) << shift);
    env.backend.set(polyisa_guest_x86::sem::ftw_ref(), nv);
}

fn x87_write_st(env: &mut BareEnv, logical: u16, value: (u64, u16)) {
    let i = x87_st_index(env, logical);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(i), value.0);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(i), value.1);
    x87_write_tag_scalar(env, i, x87_tag_from_value_scalar(value.0, value.1));
}

fn x87_scalar_exception_flag(env: &mut BareEnv, bit: u16) {
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
    let mut nv = fsw | bit;
    if fcw & bit != bit {
        nv |= 0x8080;
    }
    env.backend.set(polyisa_guest_x86::sem::fsw_ref(), nv);
}

fn x87_scalar_stack_fault(env: &mut BareEnv, overflow: bool) {
    x87_scalar_exception_flag(env, 1);
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    let mut nv = fsw | (1 << 6);
    if overflow {
        nv |= 1 << 9;
    } else {
        nv &= !(1u16 << 9);
    }
    env.backend.set(polyisa_guest_x86::sem::fsw_ref(), nv);
}

fn x87_push(env: &mut BareEnv, value: (u64, u16)) {
    let top: u16 = env.backend.get(polyisa_guest_x86::sem::top_ref());
    let nt = top.wrapping_sub(1) & 7;
    let ftw: u16 = env.backend.get(polyisa_guest_x86::sem::ftw_ref());
    let tag = (ftw >> (usize::from(nt) * 2)) & 3;
    // FLD 系と同じく、成功した push では C1=0、overflow では 1。
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    env.backend
        .set(polyisa_guest_x86::sem::fsw_ref(), fsw & !(1u16 << 9));
    if tag != 3 {
        x87_scalar_stack_fault(env, true);
        let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
        if fcw & 1 == 0 {
            return;
        }
    }
    let value = if tag != 3 {
        (0xC000_0000_0000_0000, 0xffff)
    } else {
        value
    };
    env.backend.set(polyisa_guest_x86::sem::top_ref(), nt);
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(usize::from(nt)), value.0);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(usize::from(nt)), value.1);
    x87_write_tag_scalar(
        env,
        usize::from(nt),
        x87_tag_from_value_scalar(value.0, value.1),
    );
}

fn x87_pop(env: &mut BareEnv) {
    let top: u16 = env.backend.get(polyisa_guest_x86::sem::top_ref());
    x87_write_tag_scalar(env, usize::from(top), 3);
    env.backend
        .set(polyisa_guest_x86::sem::top_ref(), (top + 1) & 7);
}

fn x87_set_c2(env: &mut BareEnv, on: bool) {
    let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
    let nv = if on { fsw | 0x0400 } else { fsw & !0x0400 };
    env.backend.set(polyisa_guest_x86::sem::fsw_ref(), nv);
}

fn x87_norm_finite(sig: u64, exp: u16) -> (u64, i32) {
    if sig == 0 {
        return (0, 0);
    }
    let lz = sig.leading_zeros() as i32;
    let raw = i32::from(exp & 0x7fff);
    let effective = if raw == 0 { 1 - lz } else { raw - lz };
    (sig << lz, effective)
}

/// register destination で unmasked underflow になった結果の
/// significand を normal precision へ揃え、exponent を 24576 だけ持ち上げる。
/// masked では gradual underflow の値をそのまま返す。
fn x87_scalar_underflow_response(env: &mut BareEnv, value: (u64, u16)) -> (u64, u16) {
    let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
    if fcw & (1 << 4) != 0 || value.0 == 0 {
        return value;
    }
    let sign = value.1 & 0x8000;
    let (sig, effective) = x87_norm_finite(value.0, value.1);
    let mag = (effective as u16).wrapping_add(24576) & 0x7fff;
    (sig, mag | sign)
}

/// transcendental の通常経路で得られた tiny 結果に #U を記録する。
/// unmasked では denormal quantum で丸めた値ではなく、normal precision で
/// 丸めた significand と exponent+24576 を register response として返す。
fn x87_scalar_tiny_meta(
    env: &mut BareEnv,
    meta: polyisa_guest_x86::x87_trans::ExtRounded,
) -> (u64, u16) {
    if !meta.tiny || meta.sig == 0 {
        return (meta.sig, meta.exp);
    }
    x87_scalar_exception_flag(env, 1 << 4);
    let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
    if fcw & (1 << 4) != 0 {
        return (meta.sig, meta.exp);
    }
    let sign = meta.exp & 0x8000;
    let mag = (meta.normal_exp as u16).wrapping_add(24576) & 0x7fff;
    (meta.normal_sig, mag | sign)
}

/// trig/tan の一次項近似が 64 bit の結果を完全に決めるほど入力が小さいか。
/// この域では x^3 項は extended precision の丸めに影響しない。
fn x87_trans_linear_input(sig: u64, exp: u16) -> bool {
    if (exp & 0x7fff) == 0x7fff || sig == 0 {
        return false;
    }
    let (_, input_exp) = polyisa_guest_x86::x87_trans::ext_mantissa_exp_dd(sig, exp);
    input_exp <= -70
}

fn x87_trans_write_result(env: &mut BareEnv, op: u8, value: (u64, u16)) {
    match op {
        0xFE | 0xFF | 0xF0 => x87_write_st(env, 0, value),
        0xFB | 0xF2 => {
            x87_write_st(env, 0, value);
            x87_push(env, value);
        }
        0xF1 | 0xF3 | 0xF9 => {
            x87_write_st(env, 1, value);
            x87_pop(env);
        }
        _ => unreachable!(),
    }
}

fn x87_scalar_unsupported(sig: u64, exp: u16) -> bool {
    let ef = exp & 0x7fff;
    if ef == 0 || ef == 0x7fff {
        // exponent 0 は pseudo-denormal だけが unsupported。special では
        // integer bit なしが pseudo-NaN/Inf。
        if ef == 0 {
            sig & (1u64 << 63) != 0
        } else {
            sig & (1u64 << 63) == 0
        }
    } else {
        sig & (1u64 << 63) == 0
    }
}

fn x87_scalar_nan(sig: u64, exp: u16) -> bool {
    (exp & 0x7fff) == 0x7fff && sig & (1u64 << 63) != 0 && sig & ((1u64 << 63) - 1) != 0
}

fn x87_scalar_snan(sig: u64, exp: u16) -> bool {
    x87_scalar_nan(sig, exp) && sig & (1u64 << 62) == 0
}

fn x87_quiet_nan(mut v: (u64, u16)) -> (u64, u16) {
    v.0 |= 1u64 << 62;
    v
}

fn x87_zero(sig: u64, exp: u16) -> bool {
    (exp & 0x7fff) == 0 && sig == 0
}

fn x87_inf(sig: u64, exp: u16) -> bool {
    (exp & 0x7fff) == 0x7fff && sig == 1u64 << 63
}

fn x87_denormal(sig: u64, exp: u16) -> bool {
    (exp & 0x7fff) == 0 && sig != 0 && sig & (1u64 << 63) == 0
}

fn x87_one(sig: u64, exp: u16) -> bool {
    sig == 1u64 << 63 && exp == 0x3fff
}

/// tiny な y/x を denormal quantum 単位の整数除算として丸める。
/// 2^16445 倍した商が 64 bit へ収まる領域だけを対象にする。
fn x87_tiny_ratio_ext(
    ysig0: u64,
    yexp0: u16,
    xsig0: u64,
    xexp0: u16,
    rc: u16,
    neg: bool,
) -> Option<(u64, u16)> {
    let (ysig, ey) = x87_norm_finite(ysig0, yexp0);
    let (xsig, ex) = x87_norm_finite(xsig0, xexp0);
    let scale = ey - ex + 16445;
    if !(-63..=63).contains(&scale) {
        return None;
    }
    let (num, den) = if scale >= 0 {
        ((u128::from(ysig)) << scale, u128::from(xsig))
    } else {
        (u128::from(ysig), u128::from(xsig) << (-scale))
    };
    let q = num / den;
    let rem = num % den;
    let up = match rc {
        1 => neg && rem != 0,
        2 => !neg && rem != 0,
        3 => false,
        _ => rem * 2 > den || (rem * 2 == den && q & 1 != 0),
    };
    let units = q + u128::from(up);
    if units == 0 {
        return Some((0, if neg { 0x8000 } else { 0 }));
    }
    if units >= 1u128 << 64 {
        return None;
    }
    let exp = if units >= 1u128 << 63 { 1u16 } else { 0u16 };
    Some((units as u64, exp | if neg { 0x8000 } else { 0 }))
}

fn x87_transcendental_exec(env: &mut BareEnv, op: u8) {
    let empty0 = x87_logical_tag(env, 0) == 3;
    let binary = matches!(op, 0xF1 | 0xF3 | 0xF9);
    let empty1 = binary && x87_logical_tag(env, 1) == 3;
    if empty0 || empty1 {
        if matches!(op, 0xFB | 0xF2 | 0xFE | 0xFF) {
            x87_set_c2(env, false);
        }
        x87_scalar_stack_fault(env, false);
        let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
        if fcw & 1 == 0 {
            return;
        }
        let indef = (0xC000_0000_0000_0000u64, 0xffffu16);
        match op {
            // 単一結果命令は ST(0) へ indefinite を返す。
            0xFE | 0xFF | 0xF0 => x87_write_st(env, 0, indef),
            // push 系は旧 ST(0) と push 側の両方が indefinite。
            0xFB | 0xF2 => {
                x87_write_st(env, 0, indef);
                let top: u16 = env.backend.get(polyisa_guest_x86::sem::top_ref());
                let nt = top.wrapping_sub(1) & 7;
                env.backend.set(polyisa_guest_x86::sem::top_ref(), nt);
                x87_write_st(env, 0, indef);
            }
            // 二項命令は ST(1) へ結果を置いて pop する。
            0xF1 | 0xF3 | 0xF9 => {
                x87_write_st(env, 1, indef);
                x87_pop(env);
            }
            _ => unreachable!(),
        }
        return;
    }
    let (s0, e0) = x87_read_st(env, 0);
    let (s1, e1) = if matches!(op, 0xF1 | 0xF3 | 0xF9) {
        x87_read_st(env, 1)
    } else {
        (0, 0)
    };
    let binary = matches!(op, 0xF1 | 0xF3 | 0xF9);
    // pseudo-denormal（exponent 0・整数 bit セット）は unsupported
    // ではない。SDM Vol.1 8.3.2: 387 以降は生成しないが、operand と
    // して現れた場合は biased exponent を 1 とみなして denormal と
    // して正しく扱い、denormal 例外を生成する。exponent を 1 に
    // 書き換えると同一 significand の最小正規数と数値が一致するので、
    // その encoding に直して計算する。Ref: SPEC-X86-INTEL-SDM (v093)。
    let pseudo = |sig: u64, exp: u16| (exp & 0x7fff) == 0 && sig & (1u64 << 63) != 0;
    let pseudo0 = pseudo(s0, e0);
    let pseudo1 = binary && pseudo(s1, e1);
    let fix = |sig: u64, exp: u16, is_pseudo: bool| {
        if is_pseudo {
            (sig, (exp & 0x8000) | 1)
        } else {
            (sig, exp)
        }
    };
    let (s0, e0) = fix(s0, e0, pseudo0);
    let (s1, e1) = fix(s1, e1, pseudo1);
    let unsupported = x87_scalar_unsupported(s0, e0) || (binary && x87_scalar_unsupported(s1, e1));
    let nan0 = x87_scalar_nan(s0, e0);
    let nan1 = binary && x87_scalar_nan(s1, e1);
    let snan = x87_scalar_snan(s0, e0) || (binary && x87_scalar_snan(s1, e1));
    if unsupported || nan0 || nan1 {
        if unsupported || snan {
            x87_scalar_exception_flag(env, 1);
        }
        let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
        if fcw & 1 == 0 {
            return;
        }
        let indef = (0xC000_0000_0000_0000u64, 0xffffu16);
        let value = if unsupported {
            indef
        } else if nan0 && (!(nan1) || (s0 & (1u64 << 62) != 0)) {
            x87_quiet_nan((s0, e0))
        } else {
            x87_quiet_nan((s1, e1))
        };
        x87_trans_write_result(env, op, value);
        return;
    }
    // FYL2X の対数入力に対する invalid/zero-divide。NaN は上で
    // 処理済みなので、ここでは有限/inf の符号と zero だけを見る。
    if op == 0xF1 {
        let sign0 = e0 & 0x8000 != 0;
        let sign1 = e1 & 0x8000 != 0;
        let ef0 = e0 & 0x7fff;
        let zero0 = ef0 == 0 && s0 == 0;
        let inf0 = ef0 == 0x7fff && s0 == 1u64 << 63;
        let zero1 = (e1 & 0x7fff) == 0 && s1 == 0;
        let negative0 = sign0 && !zero0;
        let invalid = negative0 || ((zero0 || inf0) && zero1) || (inf0 && sign0);
        if invalid {
            x87_scalar_exception_flag(env, 1);
            let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
            if fcw & 1 != 0 {
                x87_trans_write_result(env, op, (0xC000_0000_0000_0000, 0xffff));
            }
            return;
        }
        if zero0 || inf0 {
            if zero0 {
                x87_scalar_exception_flag(env, 4);
            }
            // log2(+0)=-inf、log2(+inf)=+inf。乗数 ST1 の符号と
            // 掛け合わせた infinity を返す。
            let negative = if zero0 { !sign1 } else { sign1 };
            let exp = if negative { 0xffff } else { 0x7fff };
            x87_trans_write_result(env, op, (1u64 << 63, exp));
            return;
        }
    }
    // FYL2XP1 の log2(1+x) domain。x=-1 は log2(0)、x<-1 と
    // -inf は invalid。+inf は乗数の符号を持つ infinity になる。
    if op == 0xF9 {
        let sign0 = e0 & 0x8000 != 0;
        let sign1 = e1 & 0x8000 != 0;
        let ef0 = e0 & 0x7fff;
        let intbit = 1u64 << 63;
        let minus_one = sign0 && ef0 == 0x3fff && s0 == intbit;
        let below_minus_one =
            sign0 && ef0 != 0x7fff && (ef0 > 0x3fff || (ef0 == 0x3fff && s0 > intbit));
        let neg_inf = sign0 && ef0 == 0x7fff && s0 == intbit;
        let pos_inf = !sign0 && ef0 == 0x7fff && s0 == intbit;
        let zero1 = (e1 & 0x7fff) == 0 && s1 == 0;
        let invalid = below_minus_one || neg_inf || (minus_one && zero1) || (pos_inf && zero1);
        if invalid {
            x87_scalar_exception_flag(env, 1);
            let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
            if fcw & 1 != 0 {
                x87_trans_write_result(env, op, (0xC000_0000_0000_0000, 0xffff));
            }
            return;
        }
        if minus_one || pos_inf {
            if minus_one {
                x87_scalar_exception_flag(env, 4);
            }
            let negative = if minus_one { !sign1 } else { sign1 };
            let exp = if negative { 0xffff } else { 0x7fff };
            x87_trans_write_result(env, op, (intbit, exp));
            return;
        }
    }
    // denormal operand は pre-operation exception。NaN/unsupported と
    // domain invalid を先に処理し、masked でなければ結果を commit しない。
    let denormal_operand =
        x87_denormal(s0, e0) || (binary && x87_denormal(s1, e1)) || pseudo0 || pseudo1;
    if denormal_operand {
        x87_scalar_exception_flag(env, 2);
        let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
        if fcw & 2 == 0 {
            return;
        }
    }
    // push 系は range 判定より先に full-stack overflow を検査する。
    if matches!(op, 0xFB | 0xF2) {
        let top: u16 = env.backend.get(polyisa_guest_x86::sem::top_ref());
        let nt = top.wrapping_sub(1) & 7;
        let ftw: u16 = env.backend.get(polyisa_guest_x86::sem::ftw_ref());
        let target_tag = (ftw >> (usize::from(nt) * 2)) & 3;
        if target_tag != 3 {
            x87_scalar_stack_fault(env, true);
            let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
            if fcw & 1 != 0 {
                let indef = (0xC000_0000_0000_0000u64, 0xffffu16);
                x87_write_st(env, 0, indef);
                env.backend.set(polyisa_guest_x86::sem::top_ref(), nt);
                x87_write_st(env, 0, indef);
            }
            return;
        }
    }
    let finite_input = (e0 & 0x7fff) != 0x7fff;
    let nonzero_input = (e0 & 0x7fff) != 0 || s0 != 0;
    let inexact_unary_transcendental = finite_input && nonzero_input;
    // trig 系で infinity は invalid。finite な NaN は上で処理済み。
    if matches!(op, 0xFB | 0xF2 | 0xFE | 0xFF) && (e0 & 0x7fff) == 0x7fff && s0 == 1u64 << 63 {
        x87_scalar_exception_flag(env, 1);
        let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
        if fcw & 1 != 0 {
            x87_trans_write_result(env, op, (0xC000_0000_0000_0000, 0xffff));
        }
        return;
    }
    // FSIN/FCOS/FSINCOS/FPTAN の有限入力は |x| < 2^63。範囲外では
    // C2=1、ST(0) 不変で、push 系も push しない。`exp` は bias 付き
    // なので 2^63 は 16383+63=16446。Infinity/NaN の invalid-operation
    // 面は host f64 近似に残るが、少なくとも有限大角度の制御規則は
    // ここで再現する。
    if matches!(op, 0xFB | 0xF2 | 0xFE | 0xFF) {
        let exp = i32::from(e0 & 0x7fff);
        let finite = exp != 0x7fff;
        if finite && exp >= 16446 {
            x87_set_c2(env, true);
            return;
        }
        x87_set_c2(env, false);
    }
    if op == 0xF3 {
        let xzero = x87_zero(s0, e0);
        let yzero = x87_zero(s1, e1);
        let xinf = x87_inf(s0, e0);
        let yinf = x87_inf(s1, e1);
        if xzero || yzero || xinf || yinf {
            let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
            let rc = (fcw >> 10) & 3;
            let xneg = e0 & 0x8000 != 0;
            let yneg = e1 & 0x8000 != 0;
            let half = polyisa_guest_x86::x87_trans::Dd::from_f64(0.5);
            let three_quarter = polyisa_guest_x86::x87_trans::Dd::from_f64(0.75);
            let (angle, exact) = if yzero {
                if xneg {
                    (polyisa_guest_x86::x87_trans::PI, false)
                } else {
                    (polyisa_guest_x86::x87_trans::Dd::from_f64(0.0), true)
                }
            } else if xzero {
                (polyisa_guest_x86::x87_trans::PI2, false)
            } else if yinf {
                let angle = if xinf {
                    if xneg {
                        polyisa_guest_x86::x87_trans::PI.mul(three_quarter)
                    } else {
                        polyisa_guest_x86::x87_trans::PI2.mul(half)
                    }
                } else {
                    polyisa_guest_x86::x87_trans::PI2
                };
                (angle, false)
            } else if xinf {
                if xneg {
                    (polyisa_guest_x86::x87_trans::PI, false)
                } else {
                    (polyisa_guest_x86::x87_trans::Dd::from_f64(0.0), true)
                }
            } else {
                unreachable!()
            };
            let signed = if yneg { angle.neg() } else { angle };
            if !exact {
                x87_scalar_exception_flag(env, 1 << 5);
            }
            x87_write_st(env, 1, polyisa_guest_x86::x87_trans::dd_to_ext(signed, rc));
            x87_pop(env);
            return;
        }
    }
    if op == 0xF3 && e0 & 0x8000 == 0 {
        let (_, ey) = x87_norm_finite(s1, e1);
        let (_, ex) = x87_norm_finite(s0, e0);
        if ey - ex < -16380 {
            let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
            let rc = (fcw >> 10) & 3;
            let neg = e1 & 0x8000 != 0;
            if let Some(v) = x87_tiny_ratio_ext(s1, e1, s0, e0, rc, neg) {
                x87_scalar_exception_flag(env, (1 << 4) | (1 << 5));
                let adjusted = x87_scalar_underflow_response(env, v);
                x87_write_st(env, 1, adjusted);
                x87_pop(env);
                return;
            }
        }
    }
    if op == 0xF0 {
        if x87_zero(s0, e0) {
            x87_write_st(env, 0, (s0, e0));
            return;
        }
        if x87_inf(s0, e0) {
            let value = if e0 & 0x8000 != 0 {
                (1u64 << 63, 0xbfff)
            } else {
                (1u64 << 63, 0x7fff)
            };
            x87_write_st(env, 0, value);
            return;
        }
    }
    // extended の denormal 域は f64 では表せないため、線形項が高次項を
    // 完全に支配する tiny input だけを整数 significand で処理する。
    if x87_denormal(s0, e0) {
        let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
        let rc = (fcw >> 10) & 3;
        let neg = e0 & 0x8000 != 0;
        if matches!(op, 0xFE | 0xFB) {
            x87_scalar_exception_flag(env, (1 << 4) | (1 << 5));
            let value = x87_scalar_underflow_response(env, (s0, e0));
            x87_write_st(env, 0, value);
            if op == 0xFB {
                x87_push(env, (1u64 << 63, 0x3fff));
            }
            return;
        }
        if op == 0xF2 {
            x87_scalar_exception_flag(env, (1 << 4) | (1 << 5));
            let value = x87_scalar_underflow_response(env, (s0, e0));
            x87_write_st(env, 0, value);
            x87_push(env, (1u64 << 63, 0x3fff));
            return;
        }
        if op == 0xFF {
            x87_scalar_exception_flag(env, 1 << 5);
            x87_write_st(env, 0, (1u64 << 63, 0x3fff));
            return;
        }
        if op == 0xF0 {
            // 2^x-1 ≈ x ln2。ln2 の 64 bit significand は exponent -1
            // なので 2^64 で割る。
            let units = polyisa_guest_x86::x87_trans::mul_denormal_units(
                s0,
                0xb172_17f7_d1cf_79ab,
                64,
                rc,
                neg,
            );
            x87_scalar_exception_flag(env, (1 << 4) | (1 << 5));
            let value = polyisa_guest_x86::x87_trans::denormal_units_to_ext(units, neg);
            let adjusted = x87_scalar_underflow_response(env, value);
            x87_write_st(env, 0, adjusted);
            return;
        }
    }
    if op == 0xF3 && x87_denormal(s1, e1) && x87_one(s0, e0) {
        x87_scalar_exception_flag(env, (1 << 4) | (1 << 5));
        let value = x87_scalar_underflow_response(env, (s1, e1));
        x87_write_st(env, 1, value);
        x87_pop(env);
        return;
    }
    if op == 0xF9 && x87_denormal(s0, e0) && x87_one(s1, e1) {
        let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
        let rc = (fcw >> 10) & 3;
        let neg = e0 & 0x8000 != 0;
        // log2(1+x) ≈ x/ln2。log2(e) は exponent 0 の 64 bit
        // significand なので 2^63 で割る。
        let units = polyisa_guest_x86::x87_trans::mul_denormal_units(
            s0,
            0xb8aa_3b29_5c17_f0bc,
            63,
            rc,
            neg,
        );
        x87_scalar_exception_flag(env, (1 << 4) | (1 << 5));
        let value = polyisa_guest_x86::x87_trans::denormal_units_to_ext(units, neg);
        let adjusted = x87_scalar_underflow_response(env, value);
        x87_write_st(env, 1, adjusted);
        x87_pop(env);
        return;
    }
    let x = x87_ext_to_f64(s0, e0);
    match op {
        // FSIN/FCOS は ST(0) を置き換える。
        0xFE | 0xFF => {
            let small_linear = x87_trans_linear_input(s0, e0);
            let y = if small_linear {
                None
            } else if op == 0xFE {
                Some(polyisa_guest_x86::x87_trans::sin_reduced_ext(s0, e0))
            } else {
                Some(polyisa_guest_x86::x87_trans::cos_reduced_ext(s0, e0))
            };
            let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
            let rc = (fcw >> 10) & 3;
            if inexact_unary_transcendental {
                x87_scalar_exception_flag(env, 1 << 5);
            }
            let value = if small_linear {
                if op == 0xFE {
                    (s0, e0)
                } else {
                    (1u64 << 63, 0x3fff)
                }
            } else {
                let meta = polyisa_guest_x86::x87_trans::dd_to_ext_scaled_meta(y.unwrap(), 0, rc);
                x87_scalar_tiny_meta(env, meta)
            };
            x87_write_st(env, 0, value);
        }
        // FSINCOS は ST(0) に sin、cos を新しい ST(0) として push する。
        0xFB => {
            let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
            let rc = (fcw >> 10) & 3;
            if inexact_unary_transcendental {
                x87_scalar_exception_flag(env, 1 << 5);
            }
            let small_linear = x87_trans_linear_input(s0, e0);
            let sin_value = if small_linear {
                (s0, e0)
            } else {
                let sin_meta = polyisa_guest_x86::x87_trans::dd_to_ext_scaled_meta(
                    polyisa_guest_x86::x87_trans::sin_reduced_ext(s0, e0),
                    0,
                    rc,
                );
                x87_scalar_tiny_meta(env, sin_meta)
            };
            x87_write_st(env, 0, sin_value);
            let cos_value = if small_linear {
                (1u64 << 63, 0x3fff)
            } else {
                polyisa_guest_x86::x87_trans::dd_to_ext(
                    polyisa_guest_x86::x87_trans::cos_reduced_ext(s0, e0),
                    rc,
                )
            };
            x87_push(env, cos_value);
        }
        // F2XM1 は 2^x-1。FPTAN は tan の後に 1.0 を push する。
        0xF0 => {
            let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
            let rc = (fcw >> 10) & 3;
            if inexact_unary_transcendental {
                x87_scalar_exception_flag(env, 1 << 5);
            }
            let (mantissa, input_exp) = polyisa_guest_x86::x87_trans::ext_mantissa_exp_dd(s0, e0);
            let meta = if input_exp <= -70 {
                // |x| が十分小さいときは x^2 項が 64 bit の丸めへ影響せず、
                // 2^x-1 = x ln2 の一次項だけを exponent 分離のまま丸める。
                // これにより f64 の exponent 範囲より小さい extended 入力でも
                // 0 へ潰れない。
                let linear = mantissa.mul(polyisa_guest_x86::x87_trans::LN2);
                polyisa_guest_x86::x87_trans::dd_to_ext_scaled_meta(linear, input_exp, rc)
            } else {
                let input = polyisa_guest_x86::x87_trans::ext_to_dd(s0, e0);
                let y = polyisa_guest_x86::x87_trans::expm1_small(input);
                polyisa_guest_x86::x87_trans::dd_to_ext_scaled_meta(y, 0, rc)
            };
            let adjusted = x87_scalar_tiny_meta(env, meta);
            x87_write_st(env, 0, adjusted);
        }
        0xF2 => {
            let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
            let rc = (fcw >> 10) & 3;
            if inexact_unary_transcendental {
                x87_scalar_exception_flag(env, 1 << 5);
            }
            let small_linear = x87_trans_linear_input(s0, e0);
            let tan_value = if small_linear {
                (s0, e0)
            } else {
                let sin = polyisa_guest_x86::x87_trans::sin_reduced_ext(s0, e0);
                let cos = polyisa_guest_x86::x87_trans::cos_reduced_ext(s0, e0);
                let tan_meta =
                    polyisa_guest_x86::x87_trans::dd_to_ext_scaled_meta(sin.div(cos), 0, rc);
                x87_scalar_tiny_meta(env, tan_meta)
            };
            x87_write_st(env, 0, tan_value);
            x87_push(env, x87_f64_to_ext(1.0));
        }
        // FPATAN: atan(ST1/ST0)、FYL2X系: ST1*log2(ST0[+1])。
        // いずれも結果を ST1 へ書いて pop する。
        0xF1 | 0xF3 | 0xF9 => {
            let x1 = x87_ext_to_f64(s1, e1);
            let y = match op {
                0xF3 => x1.atan2(x),
                0xF1 => x1 * x.log2(),
                _ => x1 * (x.ln_1p() / std::f64::consts::LN_2),
            };
            if op == 0xF3 {
                // atan2 の非零結果は有限 binary rational 入力からは
                // exact に表せない。分子 zero かつ分母 positive の
                // signed zero だけが exact。
                let num_zero = (e1 & 0x7fff) == 0 && s1 == 0;
                let den_positive = e0 & 0x8000 == 0;
                if !(num_zero && den_positive) {
                    x87_scalar_exception_flag(env, 1 << 5);
                }
            } else if matches!(op, 0xF1 | 0xF9) {
                let y_zero = (e1 & 0x7fff) == 0 && s1 == 0;
                let y_inf = (e1 & 0x7fff) == 0x7fff && s1 == 1u64 << 63;
                // 実機は transcendental approximation を通るため、整数倍が
                // 数学的に exact に表せる nonzero 結果でも PE を立てる。
                // exact になるのは zero multiplier/logarithm による zero と、
                // infinite multiplier による infinity だけ。
                let log_zero = if op == 0xF1 {
                    (e0 & 0x7fff) == 0x3fff && s0 == 1u64 << 63
                } else {
                    (e0 & 0x7fff) == 0 && s0 == 0
                };
                let exact = y_zero || y_inf || (log_zero && !y_inf);
                if !exact {
                    x87_scalar_exception_flag(env, 1 << 5);
                }
            }
            let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
            let rc = (fcw >> 10) & 3;
            if matches!(op, 0xF1 | 0xF9) {
                let y_zero = (e1 & 0x7fff) == 0 && s1 == 0;
                let log_zero = if op == 0xF1 {
                    (e0 & 0x7fff) == 0x3fff && s0 == 1u64 << 63
                } else {
                    (e0 & 0x7fff) == 0 && s0 == 0
                };
                let y_inf = (e1 & 0x7fff) == 0x7fff && s1 == 1u64 << 63;
                let exact = y_zero || y_inf || (log_zero && !y_inf);
                if y_inf {
                    if log_zero {
                        x87_scalar_exception_flag(env, 1);
                        if fcw & 1 != 0 {
                            x87_write_st(env, 1, (0xC000_0000_0000_0000, 0xffff));
                            x87_pop(env);
                        }
                        return;
                    }
                    let log_negative = if op == 0xF1 {
                        // 正の有限 x について log2(x) の符号は x<1 のとき負。
                        let (_, xe) = x87_norm_finite(s0, e0);
                        xe < 0x4000
                    } else {
                        e0 & 0x8000 != 0
                    };
                    let negative = (e1 & 0x8000 != 0) ^ log_negative;
                    x87_write_st(env, 1, (1u64 << 63, if negative { 0xffff } else { 0x7fff }));
                    x87_pop(env);
                    return;
                }
                let xin = polyisa_guest_x86::x87_trans::ext_to_dd(s0, e0);
                let (ymant, yexp) = polyisa_guest_x86::x87_trans::ext_mantissa_exp_dd(s1, e1);
                let logv = if op == 0xF1 {
                    polyisa_guest_x86::x87_trans::log2_positive_ext(s0, e0)
                } else {
                    polyisa_guest_x86::x87_trans::log2_near_one(
                        xin.add(polyisa_guest_x86::x87_trans::Dd::from_f64(1.0)),
                    )
                };
                let result = ymant.mul(logv);
                let meta = polyisa_guest_x86::x87_trans::dd_to_ext_scaled_meta(result, yexp, rc);
                let mut rounded = (meta.sig, meta.exp);
                let negative = meta.exp & 0x8000 != 0;
                if meta.normal_exp >= 0x7fff {
                    x87_scalar_exception_flag(env, (1 << 3) | (1 << 5));
                    if fcw & (1 << 3) != 0 {
                        let use_inf = match rc {
                            0 => true,
                            1 => negative,
                            2 => !negative,
                            _ => false,
                        };
                        rounded = if use_inf {
                            (1u64 << 63, 0x7fff | if negative { 0x8000 } else { 0 })
                        } else {
                            (u64::MAX, 0x7ffe | if negative { 0x8000 } else { 0 })
                        };
                    } else {
                        // unmasked overflow では 64 bit significand へ通常どおり
                        // 丸め、exponent から 24576 を引いた値を残す。
                        let mag = (meta.normal_exp as u16).wrapping_sub(24576) & 0x7fff;
                        rounded = (meta.normal_sig, mag | if negative { 0x8000 } else { 0 });
                    }
                } else if meta.tiny && !exact {
                    x87_scalar_exception_flag(env, 1 << 4);
                    if fcw & (1 << 4) == 0 {
                        // unmasked underflow では gradual underflow を使わず、
                        // normal precision へ丸めた significand と exponent+24576
                        // を残す。
                        let mag = (meta.normal_exp as u16).wrapping_add(24576) & 0x7fff;
                        rounded = (meta.normal_sig, mag | if negative { 0x8000 } else { 0 });
                    }
                }
                x87_write_st(env, 1, rounded);
            } else if op == 0xF3 {
                let result = polyisa_guest_x86::x87_trans::atan2_ext(s1, e1, s0, e0);
                let meta = polyisa_guest_x86::x87_trans::dd_to_ext_scaled_meta(result, 0, rc);
                let value = x87_scalar_tiny_meta(env, meta);
                x87_write_st(env, 1, value);
            } else {
                x87_write_st(env, 1, x87_f64_to_ext(y));
            }
            x87_pop(env);
        }
        _ => unreachable!(),
    }
}

pub(super) fn x87_transcendental_step(
    env: &mut BareEnv,
    md: &polyisa_guest_x86::MapDec,
    mode: u8,
    eip: u32,
) -> Option<Result<(), InterpExit>> {
    use polyisa_guest_x86::Insn;
    if mode == 16 {
        // 実モードでは FPU 有無と ESC 例外の世代差を dispatch_map が
        // 扱う。ここで先取りするとその規則を bypass する。
        return None;
    }
    if md.modrm < 0xC0 {
        return None;
    }
    let op = md.modrm;
    let hit = match md.insn {
        Insn::X87d96 => matches!(op, 0xF0..=0xF3),
        Insn::FnstcwM16 => matches!(op, 0xF9 | 0xFB | 0xFE | 0xFF),
        _ => false,
    };
    if hit {
        // 超越関数の concrete hook は dispatch_map より先に走るので、
        // 次の x87 命令に遅延する unmasked 例外の検査もここで行う。
        let fsw: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
        let fcw: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
        if (fsw & !fcw & 0x3f) != 0 {
            return Some(Err(InterpExit::Exception(polyisa_sem::GuestException {
                kind: ExceptionKind::Fp,
                code: 16,
                addr: Some(u64::from(eip)),
                in_delay_slot: false,
            })));
        }
        let fsw_before: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
        x87_transcendental_exec(env, op);
        env.backend
            .set(polyisa_guest_x86::sem::fip_ref(), u64::from(eip));
        let cs: u16 = env.backend.get(polyisa_guest_x86::sem::sreg_ref(1));
        env.backend.set(polyisa_guest_x86::sem::fcs_ref(), cs);
        let fsw_after: u16 = env.backend.get(polyisa_guest_x86::sem::fsw_ref());
        let fcw_after: u16 = env.backend.get(polyisa_guest_x86::sem::fcw_ref());
        if (fsw_after & !fsw_before & !fcw_after & 0x3f) != 0 {
            let fop = (u16::from(md.opcode & 7) << 8) | u16::from(md.modrm);
            env.backend.set(polyisa_guest_x86::sem::fop_ref(), fop);
        }
        Some(Ok(()))
    } else {
        None
    }
}
