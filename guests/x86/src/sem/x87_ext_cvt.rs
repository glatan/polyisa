// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 80 ビット拡張倍精度と IEEE 浮動小数点・整数の相互変換である。

use polyisa_sem::{Backend, Cmp, W16, W32, W64};

use super::state::fcw_ref;
use super::x87_ext_round_norm::{bit_and, bit_not, bit_or};
/// binary32 のビットを 80 ビットへ伸ばし、TOP を 1 減らしてから ST(0) へ書く。
pub(crate) fn f32_to_ext<B: Backend>(b: &mut B, bits: B::V<W32>) -> (B::V<W64>, B::V<W16>) {
    let s31 = b.konst::<W32>(31);
    let sign = b.shr_l::<W32>(bits, s31);
    let s23 = b.konst::<W32>(23);
    let shifted = b.shr_l::<W32>(bits, s23);
    let m8 = b.konst::<W32>(0xff);
    let exp8 = b.and::<W32>(shifted, m8);
    let mfrac = b.konst::<W32>(0x7f_ffff);
    let frac = b.and::<W32>(bits, mfrac);
    let zero32 = b.konst::<W32>(0);
    let exp_zero = b.cmp::<W32>(Cmp::Eq, exp8, zero32);
    let max_exp = b.konst::<W32>(0xff);
    let exp_max = b.cmp::<W32>(Cmp::Eq, exp8, max_exp);
    let frac_zero = b.cmp::<W32>(Cmp::Eq, frac, zero32);
    let bias = b.konst::<W32>(0x3f80);
    let exp_norm = b.add::<W32>(exp8, bias);
    let exp_special = b.konst::<W32>(0x7fff);
    let exp_or_special = b.select::<W32>(exp_max, exp_special, exp_norm);
    let exp_field = b.select::<W32>(exp_zero, zero32, exp_or_special);
    let frac64 = b.zext::<W32, W64>(frac);
    let sh40 = b.konst::<W64>(40);
    let frac_shifted = b.shl::<W64>(frac64, sh40);
    let int_bit = b.konst::<W64>(1u64 << 63);
    let sig_norm = b.or::<W64>(int_bit, frac_shifted);
    let zero64 = b.konst::<W64>(0);
    let sig = b.select::<W64>(exp_zero, zero64, sig_norm);
    // 非正規化数は bit22 が立つまで左へ寄せ、指数をその分下げる。
    let mut v = frac;
    let mut n = zero32;
    for (k, mask) in [
        (16u32, 0x7f_ff80u32),
        (8, 0x7f_8000),
        (4, 0x78_0000),
        (2, 0x60_0000),
        (1, 0x40_0000),
    ] {
        let m = b.konst::<W32>(mask);
        let high = b.and::<W32>(v, m);
        let empty = b.cmp::<W32>(Cmp::Eq, high, zero32);
        let kk = b.konst::<W32>(k);
        let shifted_v = b.shl::<W32>(v, kk);
        v = b.select::<W32>(empty, shifted_v, v);
        let n2 = b.add::<W32>(n, kk);
        n = b.select::<W32>(empty, n2, n);
    }
    let den_bias = b.konst::<W32>(16256);
    let den_exp = b.sub::<W32>(den_bias, n);
    let m22 = b.konst::<W32>(0x3f_ffff);
    let frac22 = b.and::<W32>(v, m22);
    let frac22_64 = b.zext::<W32, W64>(frac22);
    let sh41 = b.konst::<W64>(41);
    let frac22_sh = b.shl::<W64>(frac22_64, sh41);
    let den_sig = b.or::<W64>(int_bit, frac22_sh);
    let exp_if_sub = b.select::<W32>(frac_zero, zero32, den_exp);
    let sig_if_sub = b.select::<W64>(frac_zero, zero64, den_sig);
    let exp_final = b.select::<W32>(exp_zero, exp_if_sub, exp_field);
    let sig_final = b.select::<W64>(exp_zero, sig_if_sub, sig);
    let s15 = b.konst::<W32>(15);
    let sign_bit = b.shl::<W32>(sign, s15);
    let exp_word32 = b.or::<W32>(exp_final, sign_bit);
    let exp_word: B::V<W16> = b.trunc::<W32, W16>(exp_word32);
    (sig_final, exp_word)
}

pub(crate) fn f32_denormal<B: Backend>(b: &mut B, bits: B::V<W32>) -> B::B {
    let s23 = b.konst::<W32>(23);
    let shifted = b.shr_l::<W32>(bits, s23);
    let m8 = b.konst::<W32>(0xff);
    let exp8 = b.and::<W32>(shifted, m8);
    let mfrac = b.konst::<W32>(0x7f_ffff);
    let frac = b.and::<W32>(bits, mfrac);
    let zero32 = b.konst::<W32>(0);
    let exp_zero = b.cmp::<W32>(Cmp::Eq, exp8, zero32);
    let frac_zero = b.cmp::<W32>(Cmp::Eq, frac, zero32);
    let frac_nonzero = bit_not(b, frac_zero);
    bit_and(b, exp_zero, frac_nonzero)
}

pub(crate) fn f64_denormal<B: Backend>(b: &mut B, bits: B::V<W64>) -> B::B {
    let s52 = b.konst::<W64>(52);
    let exp_raw = b.shr_l::<W64>(bits, s52);
    let exp_mask = b.konst::<W64>(0x7ff);
    let ea = b.and::<W64>(exp_raw, exp_mask);
    let frac_mask = b.konst::<W64>((1u64 << 52) - 1);
    let frac = b.and::<W64>(bits, frac_mask);
    let zero64 = b.konst::<W64>(0);
    let exp_zero = b.cmp::<W64>(Cmp::Eq, ea, zero64);
    let frac_zero = b.cmp::<W64>(Cmp::Eq, frac, zero64);
    let frac_nonzero = bit_not(b, frac_zero);
    bit_and(b, exp_zero, frac_nonzero)
}

/// 符号付き 64 ビット整数を 80 ビットへ伸ばしてスタックへ載せる。
/// 符号付き 64 ビット整数を 80 ビットへ変換する。
pub(crate) fn i64_to_ext<B: Backend>(b: &mut B, bits: B::V<W64>) -> (B::V<W64>, B::V<W16>) {
    let s63 = b.konst::<W64>(63);
    let sign = b.shr_l::<W64>(bits, s63);
    let one64 = b.konst::<W64>(1);
    let neg_flag = b.cmp::<W64>(Cmp::Eq, sign, one64);
    let zero64 = b.konst::<W64>(0);
    let neg = b.sub::<W64>(zero64, bits);
    let mag = b.select::<W64>(neg_flag, neg, bits);
    let m63 = b.konst::<W64>(0x7fff_ffff_ffff_ffff);
    let mag63 = b.and::<W64>(mag, m63);
    let min_bits = b.konst::<W64>(1u64 << 63);
    let is_min = b.cmp::<W64>(Cmp::Eq, bits, min_bits);
    let mag_zero = b.cmp::<W64>(Cmp::Eq, mag63, zero64);
    let mut v = mag63;
    let mut n = zero64;
    for (k, mask) in [
        (32u64, 0x7fff_ffff_8000_0000u64),
        (16, 0x7fff_0000_0000_0000),
        (8, 0x7f80_0000_0000_0000),
        (4, 0x7800_0000_0000_0000),
        (2, 0x6000_0000_0000_0000),
        (1, 0x4000_0000_0000_0000),
    ] {
        let m = b.konst::<W64>(mask);
        let high = b.and::<W64>(v, m);
        let empty = b.cmp::<W64>(Cmp::Eq, high, zero64);
        let kk = b.konst::<W64>(k);
        let shifted = b.shl::<W64>(v, kk);
        v = b.select::<W64>(empty, shifted, v);
        let n2 = b.add::<W64>(n, kk);
        n = b.select::<W64>(empty, n2, n);
    }
    let bias = b.konst::<W64>(16445);
    let exp_norm = b.sub::<W64>(bias, n);
    let mfrac = b.konst::<W64>(0x3fff_ffff_ffff_ffff);
    let frac = b.and::<W64>(v, mfrac);
    let sh1 = b.konst::<W64>(1);
    let frac_sh = b.shl::<W64>(frac, sh1);
    let int_bit = b.konst::<W64>(1u64 << 63);
    let sig_norm = b.or::<W64>(int_bit, frac_sh);
    let min_exp = b.konst::<W64>(16446);
    let exp_or_min = b.select::<W64>(is_min, min_exp, exp_norm);
    let sig_or_min = b.select::<W64>(is_min, int_bit, sig_norm);
    let exp_if_zero = b.select::<W64>(is_min, min_exp, zero64);
    let sig_if_zero = b.select::<W64>(is_min, int_bit, zero64);
    let exp_final = b.select::<W64>(mag_zero, exp_if_zero, exp_or_min);
    let sig_final = b.select::<W64>(mag_zero, sig_if_zero, sig_or_min);
    let s15 = b.konst::<W64>(15);
    let sign_bit = b.shl::<W64>(sign, s15);
    let exp_word64 = b.or::<W64>(exp_final, sign_bit);
    let exp_word: B::V<W16> = b.trunc::<W64, W16>(exp_word64);
    (sig_final, exp_word)
}

/// 倍精度を 80 ビットへ伸ばす。非正規化数は正規化する。
pub(crate) fn f64_to_ext<B: Backend>(b: &mut B, bits: B::V<W64>) -> (B::V<W64>, B::V<W16>) {
    let s63 = b.konst::<W64>(63);
    let sign = b.shr_l::<W64>(bits, s63);
    let s52 = b.konst::<W64>(52);
    let exp_raw = b.shr_l::<W64>(bits, s52);
    let exp_mask = b.konst::<W64>(0x7ff);
    let ea = b.and::<W64>(exp_raw, exp_mask);
    let frac_mask = b.konst::<W64>((1u64 << 52) - 1);
    let frac = b.and::<W64>(bits, frac_mask);
    let zero64 = b.konst::<W64>(0);
    let exp_zero = b.cmp::<W64>(Cmp::Eq, ea, zero64);
    let frac_zero = b.cmp::<W64>(Cmp::Eq, frac, zero64);
    let special = b.konst::<W64>(0x7ff);
    let is_special = b.cmp::<W64>(Cmp::Eq, ea, special);
    let int_bit = b.konst::<W64>(1u64 << 63);
    let sh11 = b.konst::<W64>(11);
    let frac_sh = b.shl::<W64>(frac, sh11);
    let sig_norm = b.or::<W64>(int_bit, frac_sh);
    let bias_add = b.konst::<W64>(15360);
    let exp_norm = b.add::<W64>(ea, bias_add);
    let mut v = frac;
    let mut n = zero64;
    for (k, mask) in [
        (32u64, 0x000f_ffff_fff0_0000u64),
        (16, 0x000f_fff0_0000_0000),
        (8, 0x000f_f000_0000_0000),
        (4, 0x000f_0000_0000_0000),
        (2, 0x000c_0000_0000_0000),
        (1, 0x0008_0000_0000_0000),
    ] {
        let m = b.konst::<W64>(mask);
        let high = b.and::<W64>(v, m);
        let empty = b.cmp::<W64>(Cmp::Eq, high, zero64);
        let kk = b.konst::<W64>(k);
        let shifted = b.shl::<W64>(v, kk);
        v = b.select::<W64>(empty, shifted, v);
        let n2 = b.add::<W64>(n, kk);
        n = b.select::<W64>(empty, n2, n);
    }
    let den_bias = b.konst::<W64>(15360);
    let den_exp = b.sub::<W64>(den_bias, n);
    let m51 = b.konst::<W64>((1u64 << 51) - 1);
    let frac51 = b.and::<W64>(v, m51);
    let sh12 = b.konst::<W64>(12);
    let frac51_sh = b.shl::<W64>(frac51, sh12);
    let den_sig = b.or::<W64>(int_bit, frac51_sh);
    let exp_if_sub = b.select::<W64>(frac_zero, zero64, den_exp);
    let sig_if_sub = b.select::<W64>(frac_zero, zero64, den_sig);
    let exp_num = b.select::<W64>(exp_zero, exp_if_sub, exp_norm);
    let sig_num = b.select::<W64>(exp_zero, sig_if_sub, sig_norm);
    let special_exp = b.konst::<W64>(0x7fff);
    let nan_payload = b.or::<W64>(int_bit, frac_sh);
    let inf_sig = int_bit;
    let sig_special = b.select::<W64>(frac_zero, inf_sig, nan_payload);
    let exp_final = b.select::<W64>(is_special, special_exp, exp_num);
    let sig_final = b.select::<W64>(is_special, sig_special, sig_num);
    let s15 = b.konst::<W64>(15);
    let sign_bit = b.shl::<W64>(sign, s15);
    let exp_word64 = b.or::<W64>(exp_final, sign_bit);
    let exp_word: B::V<W16> = b.trunc::<W64, W16>(exp_word64);
    (sig_final, exp_word)
}

/// 80 ビットを倍精度へ丸める。非正規化数はゼロにする。
pub(crate) fn f80_to_f64<B: Backend>(b: &mut B, sig: B::V<W64>, exp: B::V<W16>) -> B::V<W64> {
    let exp64 = b.zext::<W16, W64>(exp);
    let mask15 = b.konst::<W64>(0x7fff);
    let ea = b.and::<W64>(exp64, mask15);
    let s15 = b.konst::<W64>(15);
    let sign = b.shr_l::<W64>(exp64, s15);
    let s63 = b.konst::<W64>(63);
    let sign_bit = b.shl::<W64>(sign, s63);
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let special = b.konst::<W64>(0x7fff);
    let is_special = b.cmp::<W64>(Cmp::Eq, ea, special);
    let is_zero = b.cmp::<W64>(Cmp::Eq, ea, zero);
    let s11 = b.konst::<W64>(11);
    let kept = b.shr_l::<W64>(sig, s11);
    let m52 = b.konst::<W64>((1u64 << 52) - 1);
    let s10 = b.konst::<W64>(10);
    let sig_r = b.shr_l::<W64>(sig, s10);
    let round_bit = b.and::<W64>(sig_r, one);
    let sticky_mask = b.konst::<W64>((1u64 << 10) - 1);
    let sticky_bits = b.and::<W64>(sig, sticky_mask);
    let sticky = b.cmp::<W64>(Cmp::Ne, sticky_bits, zero);
    let lsb = b.and::<W64>(kept, one);
    let sticky_n = b.select::<W64>(sticky, one, zero);
    let tie = b.or::<W64>(sticky_n, lsb);
    let round_set = b.cmp::<W64>(Cmp::Eq, round_bit, one);
    let up_n = b.select::<W64>(round_set, tie, zero);
    let do_up = b.cmp::<W64>(Cmp::Ne, up_n, zero);
    let kept_plus = b.add::<W64>(kept, one);
    let kept_r = b.select::<W64>(do_up, kept_plus, kept);
    let s53 = b.konst::<W64>(53);
    let ov_bit = b.shr_l::<W64>(kept_r, s53);
    let round_ov = b.cmp::<W64>(Cmp::Eq, ov_bit, one);
    let frac_raw = b.and::<W64>(kept_r, m52);
    let frac = b.select::<W64>(round_ov, zero, frac_raw);
    let bias_delta = b.konst::<W64>(15360);
    let exp_base = b.sub::<W64>(ea, bias_delta);
    let exp_plus = b.add::<W64>(exp_base, one);
    let exp_f = b.select::<W64>(round_ov, exp_plus, exp_base);
    let under = b.cmp::<W64>(Cmp::LtU, ea, bias_delta);
    let exp_is_zero = b.cmp::<W64>(Cmp::Eq, exp_f, zero);
    let under_n = b.select::<W64>(under, one, zero);
    let exp0_n = b.select::<W64>(exp_is_zero, one, zero);
    let under_or = b.or::<W64>(under_n, exp0_n);
    let is_under = b.cmp::<W64>(Cmp::Ne, under_or, zero);
    let exp_max = b.konst::<W64>(2047);
    let over = b.cmp::<W64>(Cmp::GeU, exp_f, exp_max);
    let s52 = b.konst::<W64>(52);
    let exp_shift = b.shl::<W64>(exp_f, s52);
    let bits_num = b.or::<W64>(exp_shift, frac);
    let inf_exp = b.shl::<W64>(exp_max, s52);
    let bits_over = b.select::<W64>(over, inf_exp, bits_num);
    let bits_fin = b.select::<W64>(is_under, zero, bits_over);
    let bits_zero = b.select::<W64>(is_zero, zero, bits_fin);
    let frac80 = b.konst::<W64>((1u64 << 63) - 1);
    let frac_bits = b.and::<W64>(sig, frac80);
    let is_nan = b.cmp::<W64>(Cmp::Ne, frac_bits, zero);
    let nan_bits = b.konst::<W64>(0x7ff8_0000_0000_0000);
    let bits_special = b.select::<W64>(is_nan, nan_bits, inf_exp);
    let bits_mag = b.select::<W64>(is_special, bits_special, bits_zero);
    b.or::<W64>(bits_mag, sign_bit)
}

/// 80 ビットを符号付き 64 ビット整数へ丸める。丸め方向は FCW の RC。
/// 入らない値と非数は不定整数 0x8000_0000_0000_0000。
pub(crate) fn f80_to_i64_occ<B: Backend>(
    b: &mut B,
    sig: B::V<W64>,
    exp: B::V<W16>,
) -> (B::V<W64>, B::B, B::B) {
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let mask15 = b.konst::<W64>(0x7fff);
    let special = b.konst::<W64>(0x7fff);
    let s15 = b.konst::<W64>(15);
    let s63 = b.konst::<W64>(63);
    let s10 = b.konst::<W64>(10);
    let bias = b.konst::<W64>(16383);
    let lim = b.konst::<W64>(16446);
    let indef = b.konst::<W64>(1u64 << 63);
    let rc_mask = b.konst::<W64>(3);

    let fcw = b.get(fcw_ref());
    let fcw64 = b.zext::<W16, W64>(fcw);
    let rc_sh = b.shr_l::<W64>(fcw64, s10);
    let rc = b.and::<W64>(rc_sh, rc_mask);
    let nearest = b.cmp::<W64>(Cmp::Eq, rc, zero);
    let floor = b.cmp::<W64>(Cmp::Eq, rc, one);
    let two = b.konst::<W64>(2);
    let ceil = b.cmp::<W64>(Cmp::Eq, rc, two);

    let exp64 = b.zext::<W16, W64>(exp);
    let ea = b.and::<W64>(exp64, mask15);
    let sign = b.shr_l::<W64>(exp64, s15);
    let is_sign = b.cmp::<W64>(Cmp::Eq, sign, one);
    let not_sign = bit_not(b, is_sign);
    let is_special = b.cmp::<W64>(Cmp::Eq, ea, special);
    let is_zero_exp = b.cmp::<W64>(Cmp::Eq, ea, zero);
    let ge_one = b.cmp::<W64>(Cmp::GeU, ea, bias);
    let lt_ovf = b.cmp::<W64>(Cmp::LtU, ea, lim);
    let in_norm = bit_and(b, ge_one, lt_ovf);
    let at_63 = b.cmp::<W64>(Cmp::Eq, ea, lim);
    let above = b.cmp::<W64>(Cmp::GtU, ea, lim);

    let unb_raw = b.sub::<W64>(ea, bias);
    let unb = b.select::<W64>(ge_one, unb_raw, zero);
    let shift_raw = b.sub::<W64>(s63, unb);
    let shift = b.select::<W64>(in_norm, shift_raw, zero);
    let trunc = b.shr_l::<W64>(sig, shift);
    let one_sh = b.shl::<W64>(one, shift);
    let rem_mask = b.sub::<W64>(one_sh, one);
    let rem = b.and::<W64>(sig, rem_mask);
    let shift_nz = b.cmp::<W64>(Cmp::Ne, shift, zero);
    let shift_m1_raw = b.sub::<W64>(shift, one);
    let sh_m1 = b.select::<W64>(shift_nz, shift_m1_raw, zero);
    let round_src = b.shr_l::<W64>(rem, sh_m1);
    let round_bit = b.and::<W64>(round_src, one);
    let round_on = b.cmp::<W64>(Cmp::Eq, round_bit, one);
    let one_sticky = b.shl::<W64>(one, sh_m1);
    let sticky_mask = b.sub::<W64>(one_sticky, one);
    let sticky_bits = b.and::<W64>(rem, sticky_mask);
    let sticky = b.cmp::<W64>(Cmp::Ne, sticky_bits, zero);
    let any_frac = bit_or(b, round_on, sticky);
    let lsb = b.and::<W64>(trunc, one);
    let lsb_on = b.cmp::<W64>(Cmp::Eq, lsb, one);
    let tie = bit_or(b, sticky, lsb_on);
    let near_round = bit_and(b, nearest, round_on);
    let nearest_up = bit_and(b, near_round, tie);
    let floor_sign = bit_and(b, floor, is_sign);
    let floor_up = bit_and(b, floor_sign, any_frac);
    let ceil_pos = bit_and(b, ceil, not_sign);
    let ceil_up = bit_and(b, ceil_pos, any_frac);
    let up_nf = bit_or(b, nearest_up, floor_up);
    let up_raw = bit_or(b, up_nf, ceil_up);
    let do_up = bit_and(b, up_raw, in_norm);
    let mag_base = b.select::<W64>(in_norm, trunc, zero);
    let mag_plus = b.add::<W64>(mag_base, one);
    let mag_norm = b.select::<W64>(do_up, mag_plus, mag_base);
    let eq_min = b.cmp::<W64>(Cmp::Eq, mag_norm, indef);
    let ovf_norm = bit_and(b, eq_min, not_sign);

    let exact_min = b.cmp::<W64>(Cmp::Eq, sig, indef);
    let at_and_exact = bit_and(b, at_63, exact_min);
    let ok_min = bit_and(b, at_and_exact, is_sign);
    let not_ok_min = bit_not(b, ok_min);
    let ovf_63 = bit_and(b, at_63, not_ok_min);

    let not_ge = bit_not(b, ge_one);
    let not_special = bit_not(b, is_special);
    let sig_is_zero = b.cmp::<W64>(Cmp::Eq, sig, zero);
    let zero_input = bit_and(b, is_zero_exp, sig_is_zero);
    let not_zero_input = bit_not(b, zero_input);
    let below = bit_and(b, not_ge, not_zero_input);
    let frac = bit_and(b, below, not_special);
    let k_raw = b.sub::<W64>(bias, ea);
    let k = b.select::<W64>(frac, k_raw, zero);
    let k_is_1 = b.cmp::<W64>(Cmp::Eq, k, one);
    let only_int = b.cmp::<W64>(Cmp::Eq, sig, indef);
    let not_only = bit_not(b, only_int);
    let gt_half = bit_and(b, k_is_1, not_only);
    let near_one = bit_and(b, nearest, gt_half);
    let floor_one = bit_and(b, floor, is_sign);
    let ceil_one = bit_and(b, ceil, not_sign);
    let frac_mode = bit_or(b, near_one, floor_one);
    let frac_mode = bit_or(b, frac_mode, ceil_one);
    let frac_one = bit_and(b, frac, frac_mode);
    let mag_frac = b.select::<W64>(frac_one, one, zero);

    let mag_or_norm = b.select::<W64>(frac, mag_frac, mag_norm);
    let mag = b.select::<W64>(ok_min, indef, mag_or_norm);
    let neg = b.sub::<W64>(zero, mag);
    let signed = b.select::<W64>(is_sign, neg, mag);
    let bad_hi = bit_or(b, is_special, above);
    let bad_ovf = bit_or(b, ovf_63, ovf_norm);
    let bad = bit_or(b, bad_hi, bad_ovf);
    let value = b.select::<W64>(bad, indef, signed);
    // 整数化で値が変われば precision exception。指数部 0 の
    // denormal でも仮数が非零なら小数であり、1 未満の有限値も同様。
    let sig_nz = b.cmp::<W64>(Cmp::Ne, sig, zero);
    let finite_nz = bit_and(b, sig_nz, not_special);
    let small = bit_and(b, finite_nz, not_ge);
    let norm_frac = bit_and(b, any_frac, in_norm);
    let inexact = bit_or(b, small, norm_frac);
    (value, inexact, bad)
}

/// 80 ビットを符号付き 64 ビット整数へ丸める。例外発生の有無を
/// 必要としない呼び出し側向け。
pub(crate) fn f80_to_i64<B: Backend>(b: &mut B, sig: B::V<W64>, exp: B::V<W16>) -> B::V<W64> {
    f80_to_i64_occ(b, sig, exp).0
}
