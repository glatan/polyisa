// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 二進浮動小数点の正規化・丸め・例外フラグ符号化である。

use crate::bigint::{big_add, big_bitlen, big_cmp, big_shifted, big_shl};
use crate::{Binary, FP_NX, FP_OF, FP_UF, Rm};

/// 指数部と仮数部を、符号なし指数と整数の仮数（隠れビット付き）にほどく。
/// 非正規数は指数を emin、隠れビットなしとして扱う。
pub(crate) fn expand(exp: u32, frac: u64, m_bits: u32, bias: i64) -> (i64, u128) {
    if exp == 0 {
        (1 - bias, u128::from(frac))
    } else {
        (i64::from(exp) - bias, u128::from(frac) | (1u128 << m_bits))
    }
}

/// 正規化。窓 [2^(M+3), 2^(M+4)) に寄せ、emin を下回る分は jam で寄せる。
/// 戻り値は更新後の sticky である。`m == 0` では何もしない。
/// 正確な値 `acc * 2^base` について、SoftFloat/RISC-V の
/// underflow で使う精度丸め後の tininess を判定する。境界付近では
/// 丸め増分を足しても最小正規数へ届かないかを、丸めモードに応じた
/// 増分で比較する。
pub(crate) fn tiny_after_rounding_exact<const E: u32, const M: u32>(
    acc: &[u64],
    base: i64,
    neg: bool,
    rm: Rm,
) -> bool {
    let bias = (1i64 << (E - 1)) - 1;
    let emin = 1 - bias;
    let msb_exp = base + big_bitlen(acc) as i64 - 1;
    if msb_exp < emin - 1 {
        return true;
    }
    if msb_exp >= emin {
        return false;
    }
    // 増分は下側ビナーデの ulp 単位。方向丸めでは Berkeley
    // SoftFloat と同じく ulp の 127/128 を使い、最近接では 1/2 を使う。
    let inc256 = match rm {
        Rm::Rtz => 0,
        Rm::Rdn => u32::from(neg) * 254,
        Rm::Rup => u32::from(!neg) * 254,
        Rm::Rne | Rm::Rmm => 128,
    };
    if inc256 == 0 {
        return true;
    }
    let ulp_exp = emin - 1 - M as i64;
    let unit_exp = ulp_exp - 8;
    let low = base.min(unit_exp);
    let x = big_shl(acc, (base - low) as usize);
    let inc = big_shifted(inc256 as u128, (unit_exp - low) as usize);
    let lhs = big_add(&x, &inc);
    let boundary = big_shifted(1, (emin - low) as usize);
    big_cmp(&lhs, &boundary) == core::cmp::Ordering::Less
}

pub(crate) fn normalize_window<const E: u32, const M: u32>(
    e: &mut i64,
    m: &mut u128,
    sticky: i8,
) -> i8 {
    let emin = 1 - Binary::<E, M>::bias();
    let mut s = sticky;
    while *m >= (1u128 << (M + 4)) {
        if *m & 1 == 1 {
            s = 1;
        }
        *m >>= 1;
        *e += 1;
    }
    while *m != 0 && *m < (1u128 << (M + 3)) {
        *m <<= 1;
        *e -= 1;
    }
    if *m != 0 && *e < emin {
        let d = (emin - *e) as u32;
        // 落ちたビットがあれば正の端数になる。なければ符号を引き継ぐ。
        s = if shr_jam(m, d) { 1 } else { s };
        *e = emin;
    }
    s
}

/// 丸めと符号化。`m` は下位 3 ビットを GRS とし、`sticky` を S に畳む。
/// 不変条件：値は `m * 2^(e-M-3)` である（丸めで下位 3 ビットを落とす）。
/// 戻り値は（値、例外フラグ）である。NX は不正確、UF は微小かつ不正確、
/// OF はオーバーフローを表す。OF のとき NX も立つ。
pub(crate) fn finish<const E: u32, const M: u32>(
    neg: bool,
    e: &mut i64,
    m: &mut u128,
    sticky: i8,
    rm: Rm,
) -> (Binary<E, M>, u8) {
    let bias = Binary::<E, M>::bias();
    // tie（下位 3 ビットが 100）のときだけ端数の符号が要る。
    // 正の端数は切り上げ、負の端数は切り捨て、なければ偶数丸めである。
    let r0 = *m & 0b111;
    let up = match rm {
        Rm::Rne => (r0 > 4) || (r0 == 4 && (sticky > 0 || (sticky == 0 && ((*m >> 3) & 1 == 1)))),
        Rm::Rtz => false,
        Rm::Rdn => neg && (r0 != 0 || sticky != 0),
        Rm::Rup => !neg && (r0 != 0 || sticky != 0),
        Rm::Rmm => r0 >= 4,
    };
    // tininess は精度丸め後の値で判定する。方向丸めの交付値が
    // 最小正規数でも、最近接丸めでは非正規化数へ留まる場合は tiny
    // なので UF が立つ。逆に、最近接丸めで最小正規数へ入る場合は立たない。
    let rne_up = (r0 > 4) || (r0 == 4 && (sticky > 0 || (sticky == 0 && ((*m >> 3) & 1 == 1))));
    let tiny = ((*m >> 3) + u128::from(rne_up)) < (1u128 << M);
    let mut sig = (*m >> 3) + u128::from(up);
    let mut exp = *e;
    if sig >= (1u128 << (M + 1)) {
        sig >>= 1;
        exp += 1;
    }
    let mut flags = if r0 != 0 || sticky != 0 { FP_NX } else { 0 };
    let biased = exp + bias;
    let exp_max = (1i64 << E) - 1;
    if biased >= exp_max {
        // オーバーフロー。丸め方向により inf か最大有限値になる。
        let to_inf = match rm {
            Rm::Rtz => false,
            Rm::Rdn => neg,
            Rm::Rup => !neg,
            Rm::Rne | Rm::Rmm => true,
        };
        if to_inf {
            return (Binary::inf(neg), flags | FP_OF | FP_NX);
        }
        let frac = ((1u128 << M) - 1) as u64;
        let v = Binary::from_bits(((neg as u64) << (E + M)) | (((exp_max - 1) as u64) << M) | frac);
        return (v, flags | FP_OF | FP_NX);
    }
    if tiny && flags & FP_NX != 0 {
        flags |= FP_UF;
    }
    // 隠れビットがなければ非正規数であり、指数部は 0 とする。
    // 正規化の保証により、この場合は exp == emin である。
    if sig >= (1u128 << M) {
        debug_assert!(biased >= 1);
        let frac = (sig & ((1u128 << M) - 1)) as u64;
        let v = Binary::from_bits(((neg as u64) << (E + M)) | ((biased as u64) << M) | frac);
        (v, flags)
    } else {
        debug_assert!(exp == 1 - bias);
        (
            Binary::from_bits(((neg as u64) << (E + M)) | sig as u64),
            flags,
        )
    }
}

pub(crate) fn shr_jam(m: &mut u128, d: u32) -> bool {
    if d == 0 {
        return false;
    }
    if d >= 128 {
        let s = *m != 0;
        *m = 0;
        return s;
    }
    let dropped = *m & ((1u128 << d) - 1);
    *m >>= d;
    dropped != 0
}
