// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 80 ビット拡張倍精度の加減算である。

use polyisa_sem::{Backend, Cmp, W16, W64};

use super::state::fcw_ref;
use super::x87_ext_round_norm::{
    bit_and, bit_not, bit_or, bit_select, clz64, x87_apply_precision,
    x87_normalize_denormal_operand, x87_overflow_masked_response, x87_precision_drop,
    x87_round_shift64_tail, x87_round_up,
};
use super::x87_ext_status_tag::{
    x87_exception_flag, x87_nan_select2, x87_unmasked_exception, x87_unsupported_format,
};
/// 正規化済み 80 ビット同士の加算。最近接偶数へ丸め、ゼロと無限大だけ特別扱いする。
/// 非正規化数はゼロとみなす。仮数の 128 ビットより下は sticky に潰す。
pub(crate) fn add_ext<B: Backend>(
    b: &mut B,
    sig_a: B::V<W64>,
    exp_a: B::V<W16>,
    sig_b: B::V<W64>,
    exp_b: B::V<W16>,
) -> (B::V<W64>, B::V<W16>, B::B) {
    add_ext_nan(b, sig_a, exp_a, sig_b, exp_b, exp_a, exp_b)
}

/// `add_ext` と同じ演算をしながら、NaN 伝播の符号だけは
/// 算術用に反転する前の exponent から取る。subtraction は右項の符号を
/// 反転して加算へ帰着するが、NaN の符号は反転しないためである。
pub(crate) fn add_ext_nan<B: Backend>(
    b: &mut B,
    sig_a: B::V<W64>,
    exp_a: B::V<W16>,
    sig_b: B::V<W64>,
    exp_b: B::V<W16>,
    nan_exp_a: B::V<W16>,
    nan_exp_b: B::V<W16>,
) -> (B::V<W64>, B::V<W16>, B::B) {
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let mask15 = b.konst::<W64>(0x7fff);
    let special = b.konst::<W64>(0x7fff);
    let s15 = b.konst::<W64>(15);
    let s63 = b.konst::<W64>(63);
    let s64 = b.konst::<W64>(64);
    let int_bit = b.konst::<W64>(1u64 << 63);
    let nan_sig = b.konst::<W64>(0xC000_0000_0000_0000);
    let m63 = b.konst::<W64>((1u64 << 63) - 1);
    let max64 = b.konst::<W64>(u64::MAX);

    let exp_a64 = b.zext::<W16, W64>(exp_a);
    let exp_b64 = b.zext::<W16, W64>(exp_b);
    let ea = b.and::<W64>(exp_a64, mask15);
    let eb = b.and::<W64>(exp_b64, mask15);
    let sign_a = b.shr_l::<W64>(exp_a64, s15);
    let sign_b = b.shr_l::<W64>(exp_b64, s15);

    let sp_a = b.cmp::<W64>(Cmp::Eq, ea, special);
    let sp_b = b.cmp::<W64>(Cmp::Eq, eb, special);
    let ez_a = b.cmp::<W64>(Cmp::Eq, ea, zero);
    let ez_b = b.cmp::<W64>(Cmp::Eq, eb, zero);
    let any_sp = bit_or(b, sp_a, sp_b);
    let sig_a_nz = b.cmp::<W64>(Cmp::Ne, sig_a, zero);
    let sig_b_nz = b.cmp::<W64>(Cmp::Ne, sig_b, zero);
    let sig_a_z = bit_not(b, sig_a_nz);
    let sig_b_z = bit_not(b, sig_b_nz);
    let z_a = bit_and(b, ez_a, sig_a_z);
    let z_b = bit_and(b, ez_b, sig_b_z);
    let den_a = bit_and(b, ez_a, sig_a_nz);
    let den_b = bit_and(b, ez_b, sig_b_nz);
    let denormal_in = bit_or(b, den_a, den_b);
    let unsupported_in_a = x87_unsupported_format(b, sig_a, exp_a);
    let unsupported_in_b = x87_unsupported_format(b, sig_b, exp_b);
    let unsupported_in = bit_or(b, unsupported_in_a, unsupported_in_b);
    let not_unsupported_in = bit_not(b, unsupported_in);
    let (sig_na, ea_eff) = x87_normalize_denormal_operand(b, sig_a, ea);
    let (sig_nb, eb_eff) = x87_normalize_denormal_operand(b, sig_b, eb);

    let exp_gt = b.cmp::<W64>(Cmp::GtS, ea_eff, eb_eff);
    let exp_eq = b.cmp::<W64>(Cmp::Eq, ea_eff, eb_eff);
    let sig_ge = b.cmp::<W64>(Cmp::GeU, sig_na, sig_nb);
    let eq_and_ge = bit_and(b, exp_eq, sig_ge);
    let a_is_big = bit_or(b, exp_gt, eq_and_ge);
    let sig_big = b.select::<W64>(a_is_big, sig_na, sig_nb);
    let sig_small = b.select::<W64>(a_is_big, sig_nb, sig_na);
    let exp_big = b.select::<W64>(a_is_big, ea_eff, eb_eff);
    let exp_small = b.select::<W64>(a_is_big, eb_eff, ea_eff);
    let sign_big = b.select::<W64>(a_is_big, sign_a, sign_b);
    let sign_small = b.select::<W64>(a_is_big, sign_b, sign_a);
    let same_sign = b.cmp::<W64>(Cmp::Eq, sign_big, sign_small);
    let diff = b.sub::<W64>(exp_big, exp_small);

    let d_lt64 = b.cmp::<W64>(Cmp::LtU, diff, s64);
    let d_lt128_lim = b.konst::<W64>(128);
    let d_lt128 = b.cmp::<W64>(Cmp::LtU, diff, d_lt128_lim);
    let d_ge64 = bit_not(b, d_lt64);
    let d_mid = bit_and(b, d_ge64, d_lt128);
    let d_ge128 = bit_not(b, d_lt128);

    let diff_from_64 = b.sub::<W64>(s64, diff);
    let sh_down = b.select::<W64>(d_lt64, diff_from_64, zero);
    let hi_lt = b.shr_l::<W64>(sig_small, diff);
    let lo_lt_raw = b.shl::<W64>(sig_small, sh_down);
    let lo_lt = b.select::<W64>(d_lt64, lo_lt_raw, zero);

    let diff_minus_64 = b.sub::<W64>(diff, s64);
    let sh_mid = b.select::<W64>(d_ge64, diff_minus_64, zero);
    let lo_mid_raw = b.shr_l::<W64>(sig_small, sh_mid);
    let lo_mid = b.select::<W64>(d_mid, lo_mid_raw, zero);
    let k_pos = b.cmp::<W64>(Cmp::Ne, sh_mid, zero);
    let k_from_64 = b.sub::<W64>(s64, sh_mid);
    let sh_sticky = b.select::<W64>(k_pos, k_from_64, s64);
    let dropped = b.shl::<W64>(sig_small, sh_sticky);
    let dropped_nz = b.cmp::<W64>(Cmp::Ne, dropped, zero);
    let mid_and_k = bit_and(b, d_mid, k_pos);
    let sticky_mid = bit_and(b, mid_and_k, dropped_nz);
    let small_nz = b.cmp::<W64>(Cmp::Ne, sig_small, zero);
    let sticky_far = bit_and(b, d_ge128, small_nz);

    let hi_s = b.select::<W64>(d_lt64, hi_lt, zero);
    let lo_s = b.select::<W64>(d_lt64, lo_lt, lo_mid);
    let sticky_s = bit_or(b, sticky_mid, sticky_far);

    let sum = b.add::<W64>(sig_big, hi_s);
    let carry = b.cmp::<W64>(Cmp::LtU, sum, sig_big);
    let lo_bit0 = b.and::<W64>(lo_s, one);
    let hi_bit0 = b.and::<W64>(sum, one);
    let lo_shr = b.shr_l::<W64>(lo_s, one);
    let hi_into_lo = b.shl::<W64>(hi_bit0, s63);
    let add_lo_c = b.or::<W64>(lo_shr, hi_into_lo);
    let sum_shr = b.shr_l::<W64>(sum, one);
    let add_hi_c = b.or::<W64>(sum_shr, int_bit);
    let add_hi = b.select::<W64>(carry, add_hi_c, sum);
    let add_lo = b.select::<W64>(carry, add_lo_c, lo_s);
    let fell = b.cmp::<W64>(Cmp::Eq, lo_bit0, one);
    let fell_on_carry = bit_and(b, carry, fell);
    let sticky_add = bit_or(b, sticky_s, fell_on_carry);
    let exp_plus = b.add::<W64>(exp_big, one);
    let exp_add = b.select::<W64>(carry, exp_plus, exp_big);

    let lo_nz = b.cmp::<W64>(Cmp::Ne, lo_s, zero);
    let neg_lo = b.sub::<W64>(zero, lo_s);
    let sub_lo0 = b.select::<W64>(lo_nz, neg_lo, zero);
    let hi_minus = b.sub::<W64>(sig_big, hi_s);
    let hi_minus_b = b.sub::<W64>(hi_minus, one);
    let sub_hi0 = b.select::<W64>(lo_nz, hi_minus_b, hi_minus);
    // 減算では 128 ビットより下へ落ちた被減数の bit は正の量として
    // 引かれる。truncated 128 bit だけを引くと epsilon だけ大きい
    // 結果になるので、sticky があるときは 128 bit 幅の差をさらに 1
    // 下げる。これをしないと directed rounding で 1 ulp 逆へ丸まる。
    let sub_lo_m1 = b.sub::<W64>(sub_lo0, one);
    let sub_lo_is_zero = b.cmp::<W64>(Cmp::Eq, sub_lo0, zero);
    let sub_hi_m1 = b.sub::<W64>(sub_hi0, one);
    let sub_hi_b = b.select::<W64>(sub_lo_is_zero, sub_hi_m1, sub_hi0);
    let sub_lo = b.select::<W64>(sticky_s, sub_lo_m1, sub_lo0);
    let sub_hi = b.select::<W64>(sticky_s, sub_hi_b, sub_hi0);

    let hi0 = b.select::<W64>(same_sign, add_hi, sub_hi);
    let lo0 = b.select::<W64>(same_sign, add_lo, sub_lo);
    let sticky_add_n = b.select::<W64>(sticky_add, one, zero);
    let sticky_sub_n = b.select::<W64>(sticky_s, one, zero);
    let sticky0 = b.select::<W64>(same_sign, sticky_add_n, sticky_sub_n);
    let sticky0_b = b.cmp::<W64>(Cmp::Ne, sticky0, zero);
    let exp0 = b.select::<W64>(same_sign, exp_add, exp_big);

    let hi_zero = b.cmp::<W64>(Cmp::Eq, hi0, zero);
    let lo_zero = b.cmp::<W64>(Cmp::Eq, lo0, zero);
    let both_zero = bit_and(b, hi_zero, lo_zero);
    let clz_hi = clz64(b, hi0);
    let clz_lo = clz64(b, lo0);
    let sh_comp = b.sub::<W64>(s64, clz_hi);
    let hi_shl = b.shl::<W64>(hi0, clz_hi);
    let lo_into_hi = b.shr_l::<W64>(lo0, sh_comp);
    let hi_norm = b.or::<W64>(hi_shl, lo_into_hi);
    let lo_norm = b.shl::<W64>(lo0, clz_hi);
    let hi_from_lo = b.shl::<W64>(lo0, clz_lo);
    let hi_n_src = b.select::<W64>(hi_zero, hi_from_lo, hi_norm);
    let lo_n_src = b.select::<W64>(hi_zero, zero, lo_norm);
    let hi_n = b.select::<W64>(both_zero, zero, hi_n_src);
    let lo_n = b.select::<W64>(both_zero, zero, lo_n_src);
    let shift_lo = b.add::<W64>(s64, clz_lo);
    let shift = b.select::<W64>(hi_zero, shift_lo, clz_hi);
    // 正規化で exponent が負へ落ちても、ここでは two's-complement の
    // 符号付き指数のまま保持する。denormal への桁落としは丸め後に行う。
    let exp_subbed = b.sub::<W64>(exp0, shift);
    let exp_n = b.select::<W64>(both_zero, zero, exp_subbed);

    let round_bit = b.shr_l::<W64>(lo_n, s63);
    let rest = b.and::<W64>(lo_n, m63);
    let rest_nz = b.cmp::<W64>(Cmp::Ne, rest, zero);
    let sticky_f = bit_or(b, sticky0_b, rest_nz);
    let lsb = b.and::<W64>(hi_n, one);
    let lsb_set = b.cmp::<W64>(Cmp::Eq, lsb, one);
    let round_set = b.cmp::<W64>(Cmp::Eq, round_bit, one);
    let inexact_raw = bit_or(b, round_set, sticky_f);
    let round_up = x87_round_up(b, sign_big, round_set, sticky_f, lsb_set);
    let exp_live = b.cmp::<W64>(Cmp::Ne, exp_n, zero);
    let do_up = bit_and(b, round_up, exp_live);
    let hi_up = b.add::<W64>(hi_n, one);
    let at_max = b.cmp::<W64>(Cmp::Eq, hi_n, max64);
    let ov = bit_and(b, do_up, at_max);
    let hi_rounded_raw = b.select::<W64>(do_up, hi_up, hi_n);
    let hi_rounded64 = b.select::<W64>(ov, int_bit, hi_rounded_raw);
    // PC=24/53 でも 64 ビットへの丸めを経由せず、normalized exact
    // sum hi_n:lo_n と sticky から target precision へ一度だけ丸める。
    let (pc_drop, pc_active) = x87_precision_drop(b);
    let (pc_low, pc_inexact_raw) = x87_round_shift64_tail(b, hi_n, pc_drop, sign_big, inexact_raw);
    let pc_bits0 = b.sub::<W64>(s64, pc_drop);
    let pc_bits = b.select::<W64>(pc_active, pc_bits0, one);
    let pc_limit = b.shl::<W64>(one, pc_bits);
    let pc_carry0 = b.cmp::<W64>(Cmp::Eq, pc_low, pc_limit);
    let pc_carry = bit_and(b, pc_carry0, exp_live);
    let pc_aligned = b.shl::<W64>(pc_low, pc_drop);
    let pc_sig_carry = b.select::<W64>(pc_carry, int_bit, pc_aligned);
    let pc_sig_live = b.select::<W64>(exp_live, pc_sig_carry, hi_n);
    let hi_rounded = b.select::<W64>(pc_active, pc_sig_live, hi_rounded64);
    let round_any_ov = bit_select(b, pc_active, pc_carry, ov);
    let pc_inexact_live = bit_and(b, pc_inexact_raw, exp_live);
    let inexact_eff = bit_select(b, pc_active, pc_inexact_live, inexact_raw);
    let exp_up = b.add::<W64>(exp_n, one);
    let exp_rounded = b.select::<W64>(round_any_ov, exp_up, exp_n);
    let exp_under = b.cmp::<W64>(Cmp::LeS, exp_rounded, zero);
    let exp_ovf = b.cmp::<W64>(Cmp::GeS, exp_rounded, special);
    // exponent 0 以下の有限結果は x87 denormal として右へ揃える。
    // 上位 64 ビットへ丸めた hi_rounded を再度落とすのではなく、
    // normalized exact sum hi_n と 128 ビット以下の sticky から最終
    // quantum へ一度だけ丸める。PC=24/53 では target precision の
    // drop も同じ丸めへ畳み込む。
    let one_minus_exp = b.sub::<W64>(one, exp_rounded);
    let pc_extra = b.select::<W64>(pc_active, pc_drop, zero);
    let den_shift = b.add::<W64>(one_minus_exp, pc_extra);
    let (sig_den_low, den_round_inexact) =
        x87_round_shift64_tail(b, hi_n, den_shift, sign_big, inexact_raw);
    let sig_den_exact = b.shl::<W64>(sig_den_low, pc_extra);
    let den_inexact = bit_and(b, exp_under, den_round_inexact);
    let sig_den = b.select::<W64>(both_zero, zero, sig_den_exact);
    // unmasked overflow/underflow の register response では exponent を
    // 24576 だけ bias し、masked response では RC 依存値または gradual
    // underflow を使う。
    let fcw = b.get(fcw_ref());
    let z16 = b.konst::<W16>(0);
    let scale_bias = b.konst::<W64>(24576);
    let omask_bit = b.konst::<W16>(1 << 3);
    let omask = b.and::<W16>(fcw, omask_bit);
    let omasked = b.cmp::<W16>(Cmp::Ne, omask, z16);
    let (sig_ovm, exp_ovm) = x87_overflow_masked_response(b, sign_big);
    let exp_ovu = b.sub::<W64>(exp_rounded, scale_bias);
    let sig_over = b.select::<W64>(omasked, sig_ovm, hi_rounded);
    let exp_over = b.select::<W64>(omasked, exp_ovm, exp_ovu);
    let umask_bit = b.konst::<W16>(1 << 4);
    let umask = b.and::<W16>(fcw, umask_bit);
    let umasked = b.cmp::<W16>(Cmp::Ne, umask, z16);
    let exp_unfu = b.add::<W64>(exp_rounded, scale_bias);
    let sig_unf = b.select::<W64>(umasked, sig_den, hi_rounded);
    let den_to_normal = b.cmp::<W64>(Cmp::Eq, sig_den, int_bit);
    let exp_den_masked = b.select::<W64>(den_to_normal, one, zero);
    let exp_unf = b.select::<W64>(umasked, exp_den_masked, exp_unfu);
    let sig_or_inf = b.select::<W64>(exp_ovf, sig_over, hi_rounded);
    let sig_under_sel0 = b.select::<W64>(exp_under, sig_unf, sig_or_inf);
    let sig_mag = b.select::<W64>(both_zero, zero, sig_under_sel0);
    let exp_over_sel = b.select::<W64>(exp_ovf, exp_over, exp_rounded);
    let exp_under0 = b.select::<W64>(exp_under, exp_unf, exp_over_sel);
    let exp_mag = b.select::<W64>(both_zero, zero, exp_under0);
    let sign_num = b.select::<W64>(both_zero, zero, sign_big);

    let not_zb = bit_not(b, z_b);
    let use_b = bit_and(b, z_a, not_zb);
    let not_za = bit_not(b, z_a);
    let use_a = bit_and(b, z_b, not_za);
    let both_z = bit_and(b, z_a, z_b);
    let sig_zero_b = b.select::<W64>(use_b, sig_b, zero);
    let sig_zero_case = b.select::<W64>(use_a, sig_a, sig_zero_b);
    // exponent 0 で integer bit 1 の pseudo-denormal は、数値としては
    // exponent 1 の denormal である。zero との加減で値をそのまま返す
    // 経路でも、arithmetically normalized な exponent 1 へ正規化する。
    let ib_a = b.and::<W64>(sig_a, int_bit);
    let ib_a_set = b.cmp::<W64>(Cmp::Ne, ib_a, zero);
    let pseudo_a = bit_and(b, ez_a, ib_a_set);
    let ib_b = b.and::<W64>(sig_b, int_bit);
    let ib_b_set = b.cmp::<W64>(Cmp::Ne, ib_b, zero);
    let pseudo_b = bit_and(b, ez_b, ib_b_set);
    let ea_canon = b.select::<W64>(pseudo_a, one, ea);
    let eb_canon = b.select::<W64>(pseudo_b, one, eb);
    let exp_zero_b = b.select::<W64>(use_b, eb_canon, zero);
    let exp_zero_case = b.select::<W64>(use_a, ea_canon, exp_zero_b);
    let sign_and = b.and::<W64>(sign_a, sign_b);
    // +0 と -0 の和が exact zero になるときは、round-toward--∞ だけ
    // -0、それ以外では +0 になる。同符号の zero 同士ではその符号を保つ。
    let fcw_z: B::V<W16> = b.get(fcw_ref());
    let fcw_z64 = b.zext::<W16, W64>(fcw_z);
    let s10z = b.konst::<W64>(10);
    let rc_z0 = b.shr_l::<W64>(fcw_z64, s10z);
    let three_z = b.konst::<W64>(3);
    let rc_z = b.and::<W64>(rc_z0, three_z);
    let floor_z = b.cmp::<W64>(Cmp::Eq, rc_z, one);
    let signs_differ_z = b.cmp::<W64>(Cmp::Ne, sign_a, sign_b);
    let floor_neg_z = bit_and(b, floor_z, signs_differ_z);
    let floor_neg_w = b.select::<W64>(floor_neg_z, one, zero);
    let zero_sign = b.or::<W64>(sign_and, floor_neg_w);
    let sign_zero_b = b.select::<W64>(use_b, sign_b, zero_sign);
    let sign_zero_case = b.select::<W64>(use_a, sign_a, sign_zero_b);
    let use_ab = bit_or(b, use_a, use_b);
    let use_zero_raw = bit_or(b, use_ab, both_z);
    let not_sp = bit_not(b, any_sp);
    let use_zero = bit_and(b, use_zero_raw, not_sp);
    let nonzero_path = bit_not(b, use_zero);
    let finite_path0 = bit_and(b, not_sp, nonzero_path);
    let finite_path = bit_and(b, finite_path0, not_unsupported_in);
    let not_cancel_zero = bit_not(b, both_zero);
    let unf_raw = bit_and(b, exp_under, not_cancel_zero);
    let ovf_occur = bit_and(b, exp_ovf, finite_path);
    x87_exception_flag(b, ovf_occur, 1 << 3);
    x87_exception_flag(b, ovf_occur, 1 << 5);
    let inexact_pre_den = bit_or(b, inexact_eff, den_inexact);
    let inexact = bit_and(b, inexact_pre_den, finite_path);
    x87_exception_flag(b, inexact, 1 << 5);
    let fcw = b.get(fcw_ref());
    let umask_bit = b.konst::<W16>(1 << 4);
    let umask = b.and::<W16>(fcw, umask_bit);
    let z16 = b.konst::<W16>(0);
    let umasked = b.cmp::<W16>(Cmp::Ne, umask, z16);
    let uunmasked = bit_not(b, umasked);
    let unf_tiny = bit_or(b, inexact, uunmasked);
    let unf_tiny = bit_and(b, unf_raw, unf_tiny);
    let unf_occur = bit_and(b, unf_tiny, finite_path);
    x87_exception_flag(b, unf_occur, 1 << 4);
    let sig_after_z = b.select::<W64>(use_zero, sig_zero_case, sig_mag);
    let exp_after_z = b.select::<W64>(use_zero, exp_zero_case, exp_mag);
    let sign_after_z = b.select::<W64>(use_zero, sign_zero_case, sign_num);

    let signs_differ = b.cmp::<W64>(Cmp::Ne, sign_a, sign_b);
    let frac_mask = b.konst::<W64>((1u64 << 63) - 1);
    let frac_a = b.and::<W64>(sig_a, frac_mask);
    let frac_b = b.and::<W64>(sig_b, frac_mask);
    let frac_a_z = b.cmp::<W64>(Cmp::Eq, frac_a, zero);
    let frac_b_z = b.cmp::<W64>(Cmp::Eq, frac_b, zero);
    let inf_a = bit_and(b, sp_a, frac_a_z);
    let inf_b = bit_and(b, sp_b, frac_b_z);
    let both_inf = bit_and(b, inf_a, inf_b);
    let inf_cancel = bit_and(b, both_inf, signs_differ);
    let nan_sel = x87_nan_select2(b, sig_a, nan_exp_a, sig_b, nan_exp_b);
    let nan_input = nan_sel.any;
    let snan_invalid = nan_sel.snan_invalid;
    let nan_prop_sig = nan_sel.sig;
    let nan_prop_sign = nan_sel.sign;
    let unsupported_a = x87_unsupported_format(b, sig_a, exp_a);
    let unsupported_b = x87_unsupported_format(b, sig_b, exp_b);
    let unsupported = bit_or(b, unsupported_a, unsupported_b);
    let not_unsupported = bit_not(b, unsupported);
    let nan_priority = bit_and(b, nan_input, not_unsupported);
    let invalid_arith = bit_or(b, inf_cancel, snan_invalid);
    let invalid_any = bit_or(b, invalid_arith, unsupported);
    x87_exception_flag(b, invalid_any, 1);
    let higher_den0 = bit_or(b, nan_input, invalid_any);
    let higher_den = bit_not(b, higher_den0);
    let denormal_report = bit_and(b, denormal_in, higher_den);
    x87_exception_flag(b, denormal_report, 1 << 1);
    let nan_case0 = bit_or(b, nan_input, inf_cancel);
    let nan_case = bit_or(b, nan_case0, unsupported);
    let nan_prop_out = b.select::<W64>(nan_input, nan_prop_sig, nan_sig);
    let nan_out_sig = b.select::<W64>(unsupported, nan_sig, nan_prop_out);
    let sp_sig = b.select::<W64>(nan_case, nan_out_sig, int_bit);
    let inf_sign = b.select::<W64>(sp_a, sign_a, sign_b);
    // 入力 NaN は選択した payload の符号を使う。inf同士の cancel や
    // unsupported format が作る indefinite は負の QNaN indefinite である。
    let nan_sign = b.select::<W64>(nan_priority, nan_prop_sign, one);
    let sp_sign = b.select::<W64>(nan_case, nan_sign, inf_sign);
    let special_out = bit_or(b, any_sp, unsupported);
    let sig_final = b.select::<W64>(special_out, sp_sig, sig_after_z);
    let exp_final = b.select::<W64>(special_out, special, exp_after_z);
    let sign_final = b.select::<W64>(special_out, sp_sign, sign_after_z);

    let sign_bit = b.shl::<W64>(sign_final, s15);
    let packed = b.or::<W64>(exp_final, sign_bit);
    let exp_word = b.trunc::<W64, W16>(packed);
    let (rs, re) = x87_apply_precision(b, sig_final, exp_word);
    let invalid_um = x87_unmasked_exception(b, invalid_any, 1);
    let denormal_um = x87_unmasked_exception(b, denormal_report, 1 << 1);
    let suppress = bit_or(b, invalid_um, denormal_um);
    (rs, re, suppress)
}
