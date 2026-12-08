// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 80 ビット拡張倍精度の乗除算である。

use polyisa_sem::{Backend, Cmp, W16, W64, W128};

use super::state::fcw_ref;
use super::x87_ext_round_norm::{
    bit_and, bit_not, bit_or, bit_select, x87_apply_precision, x87_normalize_denormal_operand,
    x87_overflow_masked_response, x87_precision_drop, x87_round_shift64_tail, x87_round_up,
};
use super::x87_ext_status_tag::{
    x87_exception_flag, x87_nan_select2, x87_unmasked_exception, x87_unsupported_format,
};
/// 正規化済み 80 ビット同士の乗算。FCW.RC に従って丸め、ゼロと無限大を特別扱いする。
pub(crate) fn mul_ext<B: Backend>(
    b: &mut B,
    sig_a: B::V<W64>,
    exp_a: B::V<W16>,
    sig_b: B::V<W64>,
    exp_b: B::V<W16>,
) -> (B::V<W64>, B::V<W16>, B::B) {
    let exp_a64 = b.zext::<W16, W64>(exp_a);
    let exp_b64 = b.zext::<W16, W64>(exp_b);
    let mask15 = b.konst::<W64>(0x7fff);
    let ea = b.and::<W64>(exp_a64, mask15);
    let eb = b.and::<W64>(exp_b64, mask15);
    let s15 = b.konst::<W64>(15);
    let sign_a = b.shr_l::<W64>(exp_a64, s15);
    let sign_b = b.shr_l::<W64>(exp_b64, s15);
    let sign = b.xor::<W64>(sign_a, sign_b);
    let sign_bit = b.shl::<W64>(sign, s15);
    let zero64 = b.konst::<W64>(0);
    let one64 = b.konst::<W64>(1);
    let special_exp = b.konst::<W64>(0x7fff);
    let sp_a = b.cmp::<W64>(Cmp::Eq, ea, special_exp);
    let sp_b = b.cmp::<W64>(Cmp::Eq, eb, special_exp);
    let sp_a_n = b.select::<W64>(sp_a, one64, zero64);
    let sp_b_n = b.select::<W64>(sp_b, one64, zero64);
    let sp_or = b.or::<W64>(sp_a_n, sp_b_n);
    let is_special = b.cmp::<W64>(Cmp::Ne, sp_or, zero64);
    let ez_a = b.cmp::<W64>(Cmp::Eq, ea, zero64);
    let ez_b = b.cmp::<W64>(Cmp::Eq, eb, zero64);
    let sig_a_nz = b.cmp::<W64>(Cmp::Ne, sig_a, zero64);
    let sig_b_nz = b.cmp::<W64>(Cmp::Ne, sig_b, zero64);
    let sig_a_z = bit_not(b, sig_a_nz);
    let sig_b_z = bit_not(b, sig_b_nz);
    let z_a = bit_and(b, ez_a, sig_a_z);
    let z_b = bit_and(b, ez_b, sig_b_z);
    let z_a_n = b.select::<W64>(z_a, one64, zero64);
    let z_b_n = b.select::<W64>(z_b, one64, zero64);
    let z_or = b.or::<W64>(z_a_n, z_b_n);
    let is_zero = b.cmp::<W64>(Cmp::Ne, z_or, zero64);
    let den_a = bit_and(b, ez_a, sig_a_nz);
    let den_b = bit_and(b, ez_b, sig_b_nz);
    let denormal_in = bit_or(b, den_a, den_b);
    let unsupported_in_a = x87_unsupported_format(b, sig_a, exp_a);
    let unsupported_in_b = x87_unsupported_format(b, sig_b, exp_b);
    let unsupported_in = bit_or(b, unsupported_in_a, unsupported_in_b);
    let not_unsupported_in = bit_not(b, unsupported_in);
    let not_special_in = bit_not(b, is_special);
    let not_zero_input = bit_not(b, is_zero);
    let finite_input0 = bit_and(b, not_special_in, not_zero_input);
    let finite_input = bit_and(b, finite_input0, not_unsupported_in);
    let (sig_na, ea_eff) = x87_normalize_denormal_operand(b, sig_a, ea);
    let (sig_nb, eb_eff) = x87_normalize_denormal_operand(b, sig_b, eb);
    let lo = b.mul::<W64>(sig_na, sig_nb);
    let hi = b.mulhu::<W64>(sig_na, sig_nb);
    let s63 = b.konst::<W64>(63);
    let hi_top = b.shr_l::<W64>(hi, s63);
    let ge = b.cmp::<W64>(Cmp::Eq, hi_top, one64);
    let hi_sh = b.shl::<W64>(hi, one64);
    let lo_top = b.shr_l::<W64>(lo, s63);
    let sig_narrow = b.or::<W64>(hi_sh, lo_top);
    let sig_raw = b.select::<W64>(ge, hi, sig_narrow);
    let s62 = b.konst::<W64>(62);
    let rb_wide = b.and::<W64>(lo_top, one64);
    let lo_r = b.shr_l::<W64>(lo, s62);
    let rb_narrow = b.and::<W64>(lo_r, one64);
    let round_bit = b.select::<W64>(ge, rb_wide, rb_narrow);
    let m63 = b.konst::<W64>((1u64 << 63) - 1);
    let m62 = b.konst::<W64>((1u64 << 62) - 1);
    let st_wide = b.and::<W64>(lo, m63);
    let st_narrow = b.and::<W64>(lo, m62);
    let sticky_bits = b.select::<W64>(ge, st_wide, st_narrow);
    let sticky = b.cmp::<W64>(Cmp::Ne, sticky_bits, zero64);
    let lsb = b.and::<W64>(sig_raw, one64);
    let lsb_set = b.cmp::<W64>(Cmp::Eq, lsb, one64);
    let round_set = b.cmp::<W64>(Cmp::Eq, round_bit, one64);
    let inexact_raw = bit_or(b, round_set, sticky);
    let do_up = x87_round_up(b, sign, round_set, sticky, lsb_set);
    let sig_plus = b.add::<W64>(sig_raw, one64);
    let sig_rounded = b.select::<W64>(do_up, sig_plus, sig_raw);
    let max64 = b.konst::<W64>(u64::MAX);
    let at_max = b.cmp::<W64>(Cmp::Eq, sig_raw, max64);
    let at_max_n = b.select::<W64>(at_max, one64, zero64);
    let ov_n = b.select::<W64>(do_up, at_max_n, zero64);
    let round_ov = b.cmp::<W64>(Cmp::Ne, ov_n, zero64);
    let int_bit = b.konst::<W64>(1u64 << 63);
    let sig_norm64 = b.select::<W64>(round_ov, int_bit, sig_rounded);
    // PC=24/53 では 64 ビットへ丸めてから精度を落とすと double rounding
    // になる。exact product の 128 ビットを sig_raw + round/sticky tail
    // として保持しているので、PC target precision へ一度だけ丸める。
    let (pc_drop, pc_active) = x87_precision_drop(b);
    let (pc_low, pc_inexact) = x87_round_shift64_tail(b, sig_raw, pc_drop, sign, inexact_raw);
    let s64 = b.konst::<W64>(64);
    let pc_bits0 = b.sub::<W64>(s64, pc_drop);
    let pc_bits = b.select::<W64>(pc_active, pc_bits0, one64);
    let pc_limit = b.shl::<W64>(one64, pc_bits);
    let pc_carry = b.cmp::<W64>(Cmp::Eq, pc_low, pc_limit);
    let pc_aligned = b.shl::<W64>(pc_low, pc_drop);
    let pc_sig0 = b.select::<W64>(pc_carry, int_bit, pc_aligned);
    let sig_norm = b.select::<W64>(pc_active, pc_sig0, sig_norm64);
    let round_any_ov = bit_select(b, pc_active, pc_carry, round_ov);
    let inexact_eff = bit_select(b, pc_active, pc_inexact, inexact_raw);
    let inexact_base = bit_and(b, inexact_eff, finite_input);
    let adj0 = b.select::<W64>(ge, one64, zero64);
    let adj1 = b.add::<W64>(adj0, one64);
    let adj = b.select::<W64>(round_any_ov, adj1, adj0);
    let exp_sum0 = b.add::<W64>(ea_eff, eb_eff);
    let exp_sum = b.add::<W64>(exp_sum0, adj);
    let bias = b.konst::<W64>(16383);
    let under = b.cmp::<W64>(Cmp::LeS, exp_sum, bias);
    let biased = b.sub::<W64>(exp_sum, bias);
    let ov_lim = b.konst::<W64>(16383 + 0x7fff);
    let over = b.cmp::<W64>(Cmp::GeS, exp_sum, ov_lim);
    let finite_in = finite_input;
    let ovf_occur = bit_and(b, over, finite_in);
    x87_exception_flag(b, ovf_occur, 1 << 3);
    x87_exception_flag(b, ovf_occur, 1 << 5);
    // underflow した正規化結果は exponent 0 の denormal として右へ
    // 揃える。shift が 64 を超える入力は 0 または丸め上がりの 1 になる。
    let one_minus_e = b.sub::<W64>(one64, biased);
    // masked gradual underflow は 64 ビットへ丸めた値をさらに切り捨てる
    // のではなく、正規化前の exact product から target quantum へ一度だけ
    // 丸める。exact tail は round/sticky をまとめた inexact_raw で渡す。
    let pc_extra = b.select::<W64>(pc_active, pc_drop, zero64);
    let den_shift = b.add::<W64>(one_minus_e, pc_extra);
    let (sig_den_low, den_exact_inexact) =
        x87_round_shift64_tail(b, sig_raw, den_shift, sign, inexact_raw);
    let sig_den = b.shl::<W64>(sig_den_low, pc_extra);
    // subnormal へ落とすときに捨てる bit も precision exception の
    // 対象。masked underflow は tiny かつ inexact のときだけ UE を立て、
    // unmasked では exact tiny でも報告する。
    let den_inexact0 = bit_and(b, under, den_exact_inexact);
    let inexact = bit_or(b, inexact_base, den_inexact0);
    x87_exception_flag(b, inexact, 1 << 5);
    let fcw = b.get(fcw_ref());
    let z16 = b.konst::<W16>(0);
    let umask_bit = b.konst::<W16>(1 << 4);
    let umask = b.and::<W16>(fcw, umask_bit);
    let umasked = b.cmp::<W16>(Cmp::Ne, umask, z16);
    let uunmasked = bit_not(b, umasked);
    let unf_tiny = bit_or(b, inexact, uunmasked);
    let unf_tiny = bit_and(b, under, unf_tiny);
    let unf_occur = bit_and(b, unf_tiny, finite_in);
    x87_exception_flag(b, unf_occur, 1 << 4);
    // unmasked overflow/underflow で register destination のときは、
    // significand を通常どおり丸めて exponent を 24576 だけ bias する。
    // masked overflow は RC 依存応答、masked underflow は gradual
    // underflow を使う。
    let scale_bias = b.konst::<W64>(24576);
    let omask_bit = b.konst::<W16>(1 << 3);
    let omask = b.and::<W16>(fcw, omask_bit);
    let omasked = b.cmp::<W16>(Cmp::Ne, omask, z16);
    let (sig_ovm, exp_ovm) = x87_overflow_masked_response(b, sign);
    let exp_ovu = b.sub::<W64>(biased, scale_bias);
    let sig_over = b.select::<W64>(omasked, sig_ovm, sig_norm);
    let exp_over = b.select::<W64>(omasked, exp_ovm, exp_ovu);
    let exp_unfu = b.add::<W64>(biased, scale_bias);
    let sig_unf = b.select::<W64>(umasked, sig_den, sig_norm);
    let den_to_normal = b.cmp::<W64>(Cmp::Eq, sig_den, int_bit);
    let exp_den_masked = b.select::<W64>(den_to_normal, one64, zero64);
    let exp_unf = b.select::<W64>(umasked, exp_den_masked, exp_unfu);
    let sig_ov_sel = b.select::<W64>(over, sig_over, sig_norm);
    let exp_ov_sel = b.select::<W64>(over, exp_over, biased);
    let sig_num = b.select::<W64>(under, sig_unf, sig_ov_sel);
    let exp_num = b.select::<W64>(under, exp_unf, exp_ov_sel);
    let exp_fin = b.select::<W64>(is_zero, zero64, exp_num);
    let sig_fin = b.select::<W64>(is_zero, zero64, sig_num);
    // 特殊値。NaN 入力と inf×0 は NaN、inf×非零は符号を
    // 畳んだ inf、zero×有限は既存の zero 経路に残す。
    let frac_mask = b.konst::<W64>((1u64 << 63) - 1);
    let frac_a = b.and::<W64>(sig_a, frac_mask);
    let frac_b = b.and::<W64>(sig_b, frac_mask);
    let frac_a_nz = b.cmp::<W64>(Cmp::Ne, frac_a, zero64);
    let frac_b_nz = b.cmp::<W64>(Cmp::Ne, frac_b, zero64);
    let frac_a_z = bit_not(b, frac_a_nz);
    let frac_b_z = bit_not(b, frac_b_nz);
    let inf_a = bit_and(b, sp_a, frac_a_z);
    let inf_b = bit_and(b, sp_b, frac_b_z);
    let inf_a_zb = bit_and(b, inf_a, z_b);
    let inf_b_za = bit_and(b, inf_b, z_a);
    let invalid_inf_zero = bit_or(b, inf_a_zb, inf_b_za);
    let nan_sel = x87_nan_select2(b, sig_a, exp_a, sig_b, exp_b);
    let nan_input = nan_sel.any;
    let snan_invalid = nan_sel.snan_invalid;
    let nan_prop_sig = nan_sel.sig;
    let nan_prop_sign = nan_sel.sign;
    let unsupported_a = x87_unsupported_format(b, sig_a, exp_a);
    let unsupported_b = x87_unsupported_format(b, sig_b, exp_b);
    let unsupported = bit_or(b, unsupported_a, unsupported_b);
    let not_unsupported = bit_not(b, unsupported);
    let nan_priority = bit_and(b, nan_input, not_unsupported);
    let invalid_arith = bit_or(b, invalid_inf_zero, snan_invalid);
    let invalid_any = bit_or(b, invalid_arith, unsupported);
    x87_exception_flag(b, invalid_any, 1);
    // NaN operand は例外ではなくても下位例外より優先され、unsupported
    // format を含む invalid も denormal より先に処理される。
    let higher_den0 = bit_or(b, nan_input, invalid_any);
    let higher_den = bit_not(b, higher_den0);
    let denormal_report = bit_and(b, denormal_in, higher_den);
    x87_exception_flag(b, denormal_report, 1 << 1);
    let result_nan0 = bit_or(b, nan_input, invalid_inf_zero);
    let result_nan = bit_or(b, result_nan0, unsupported);
    let inf_in = bit_or(b, inf_a, inf_b);
    let not_nan = bit_not(b, result_nan);
    let result_inf = bit_and(b, inf_in, not_nan);
    let int_bit64 = b.konst::<W64>(1u64 << 63);
    let nan_sig = b.konst::<W64>(0xC000_0000_0000_0000);
    let nan_prop_out = b.select::<W64>(nan_input, nan_prop_sig, nan_sig);
    let nan_out_sig = b.select::<W64>(unsupported, nan_sig, nan_prop_out);
    let special_sig = b.select::<W64>(result_inf, int_bit64, nan_out_sig);
    let special_out = bit_or(b, is_special, unsupported);
    let exp_mag = b.select::<W64>(special_out, special_exp, exp_fin);
    let sig_out = b.select::<W64>(special_out, special_sig, sig_fin);
    let nan_sign_bit = b.shl::<W64>(nan_prop_sign, s15);
    let nan_sign0 = b.select::<W64>(nan_priority, nan_sign_bit, sign_bit);
    let not_nan_priority = bit_not(b, nan_priority);
    let nan_generated = bit_and(b, result_nan, not_nan_priority);
    let neg_nan_sign = b.konst::<W64>(0x8000);
    let special_sign = b.select::<W64>(nan_generated, neg_nan_sign, nan_sign0);
    let out_sign = b.select::<W64>(special_out, special_sign, sign_bit);
    let exp_word64 = b.or::<W64>(exp_mag, out_sign);
    let exp_word = b.trunc::<W64, W16>(exp_word64);
    let (rs, re) = x87_apply_precision(b, sig_out, exp_word);
    let invalid_um = x87_unmasked_exception(b, invalid_any, 1);
    let denormal_um = x87_unmasked_exception(b, denormal_report, 1 << 1);
    let suppress = bit_or(b, invalid_um, denormal_um);
    (rs, re, suppress)
}

/// 正規化済み 80 ビット同士の除算（a / b）。指数の差と 128 ビットの
/// 仮数商で組み立て、商は切り捨て（仮数 64 ビットの丸めは後の段階）。
/// ゼロ除算は無限大、0/0 と inf/inf は非数。非正規化数はゼロとみなす。
pub(crate) fn div_ext<B: Backend>(
    b: &mut B,
    sig_a: B::V<W64>,
    exp_a: B::V<W16>,
    sig_b: B::V<W64>,
    exp_b: B::V<W16>,
) -> (B::V<W64>, B::V<W16>, B::B) {
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let mask15 = b.konst::<W64>(0x7fff);
    let special = b.konst::<W64>(0x7fff);
    let s15 = b.konst::<W64>(15);
    let bias = b.konst::<W64>(16383);
    let int_bit = b.konst::<W64>(1u64 << 63);
    let nan_sig = b.konst::<W64>(0xC000_0000_0000_0000);
    let nan_exp = b.konst::<W64>(0x7fff);

    let exp_a64 = b.zext::<W16, W64>(exp_a);
    let exp_b64 = b.zext::<W16, W64>(exp_b);
    let ea = b.and::<W64>(exp_a64, mask15);
    let eb = b.and::<W64>(exp_b64, mask15);
    let sign_a = b.shr_l::<W64>(exp_a64, s15);
    let sign_b = b.shr_l::<W64>(exp_b64, s15);
    let sign_r = b.xor::<W64>(sign_a, sign_b);
    let sp_a = b.cmp::<W64>(Cmp::Eq, ea, special);
    let sp_b = b.cmp::<W64>(Cmp::Eq, eb, special);
    let ez_a = b.cmp::<W64>(Cmp::Eq, ea, zero);
    let ez_b = b.cmp::<W64>(Cmp::Eq, eb, zero);
    // 非数判定: 指数が全 1 で仮数の小数部が非零。
    let frac_mask = b.konst::<W64>((1u64 << 63) - 1);
    let fa = b.and::<W64>(sig_a, frac_mask);
    let fb = b.and::<W64>(sig_b, frac_mask);
    let fa_nz = b.cmp::<W64>(Cmp::Ne, fa, zero);
    let fb_nz = b.cmp::<W64>(Cmp::Ne, fb, zero);
    let nan_a = bit_and(b, sp_a, fa_nz);
    let nan_b = bit_and(b, sp_b, fb_nz);
    let fa_z = bit_not(b, fa_nz);
    let fb_z = bit_not(b, fb_nz);
    let inf_a = bit_and(b, sp_a, fa_z);
    let inf_b = bit_and(b, sp_b, fb_z);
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
    let any_sp_input = bit_or(b, sp_a, sp_b);
    let not_sp_input = bit_not(b, any_sp_input);
    let not_z_input0 = bit_and(b, not_sp_input, not_unsupported_in);
    let za_n = bit_not(b, z_a);
    let zb_n = bit_not(b, z_b);
    let numeric_input0 = bit_and(b, not_z_input0, za_n);
    let numeric_input = bit_and(b, numeric_input0, zb_n);
    let (sig_na, ea_eff) = x87_normalize_denormal_operand(b, sig_a, ea);
    let (sig_nb, eb_eff) = x87_normalize_denormal_operand(b, sig_b, eb);

    // 通常経路: q = (sig_a << 64) / sig_b ∈ [2^63, 2^65)。
    let num = {
        let a128 = b.zext::<W64, W128>(sig_na);
        let k64 = b.konst::<W128>(64);
        b.shl::<W128>(a128, k64)
    };
    let den = b.zext::<W64, W128>(sig_nb);
    let q128 = b.udiv::<W128>(num, den);
    let r128 = b.urem::<W128>(num, den);
    let q = b.trunc::<W128, W64>(q128);
    let k64c = b.konst::<W128>(64);
    let q_hi128 = b.shr_l::<W128>(q128, k64c);
    let q_hi = b.trunc::<W128, W64>(q_hi128);
    let q_ge = b.cmp::<W64>(Cmp::Ne, q_hi, zero);
    // ratio >= 1 なら仮数を 1 ビット下げて指数をそのまま、未満なら指数を -1。
    // 除算の剰余から丸めビットを作る。q>=2^64 では q bit0 が
    // 0.5 ulp 相当、そうでなければ remainder/denominator を
    // 1/2 と比較する。
    let sig_sh0 = b.shr_l::<W64>(q, one);
    // q の bit 64 は u64 へ truncate すると落ちる。正規化後の
    // significand ではその bit が integer bit になるので復元する。
    let sig_sh = b.or::<W64>(sig_sh0, int_bit);
    let sig_trunc = b.select::<W64>(q_ge, sig_sh, q);
    let q_bit0 = b.and::<W64>(q, one);
    let q_half = b.cmp::<W64>(Cmp::Eq, q_bit0, one);
    let rzero128 = b.konst::<W128>(0);
    let r_nz128 = b.cmp::<W128>(Cmp::Ne, r128, rzero128);
    let one128 = b.konst::<W128>(1);
    let r2 = b.shl::<W128>(r128, one128);
    let rem_gt_half = b.cmp::<W128>(Cmp::GtU, r2, den);
    let rem_eq_half = b.cmp::<W128>(Cmp::Eq, r2, den);
    let rem_half = bit_or(b, rem_gt_half, rem_eq_half);
    let not_rem_eq = bit_not(b, rem_eq_half);
    let rem_nz = bit_and(b, r_nz128, not_rem_eq);
    let q_ge_n = bit_not(b, q_ge);
    let round_ge = bit_and(b, q_ge, q_half);
    let round_lt = bit_and(b, q_ge_n, rem_half);
    let round_set = bit_or(b, round_ge, round_lt);
    let sticky_ge = bit_and(b, q_ge, r_nz128);
    let sticky_lt = bit_and(b, q_ge_n, rem_nz);
    let sticky = bit_or(b, sticky_ge, sticky_lt);
    let inexact_raw = bit_or(b, round_set, sticky);
    let lsb = b.and::<W64>(sig_trunc, one);
    let lsb_set = b.cmp::<W64>(Cmp::Eq, lsb, one);
    let do_up = x87_round_up(b, sign_r, round_set, sticky, lsb_set);
    let sig_plus = b.add::<W64>(sig_trunc, one);
    let max64 = b.konst::<W64>(u64::MAX);
    let at_max = b.cmp::<W64>(Cmp::Eq, sig_trunc, max64);
    let round_ov = bit_and(b, do_up, at_max);
    let sig_round = b.select::<W64>(do_up, sig_plus, sig_trunc);
    let sig_norm64 = b.select::<W64>(round_ov, int_bit, sig_round);
    // PC=24/53 でも 64 ビット quotient への丸めを経由せず、
    // truncate 前の significand と remainder 由来の exact tail から
    // target precision へ一度だけ丸める。
    let (pc_drop, pc_active) = x87_precision_drop(b);
    let (pc_low, pc_inexact) = x87_round_shift64_tail(b, sig_trunc, pc_drop, sign_r, inexact_raw);
    let k64 = b.konst::<W64>(64);
    let pc_bits0 = b.sub::<W64>(k64, pc_drop);
    let pc_bits = b.select::<W64>(pc_active, pc_bits0, one);
    let pc_limit = b.shl::<W64>(one, pc_bits);
    let pc_carry = b.cmp::<W64>(Cmp::Eq, pc_low, pc_limit);
    let pc_aligned = b.shl::<W64>(pc_low, pc_drop);
    let pc_sig0 = b.select::<W64>(pc_carry, int_bit, pc_aligned);
    let sig_norm = b.select::<W64>(pc_active, pc_sig0, sig_norm64);
    let round_any_ov = bit_select(b, pc_active, pc_carry, round_ov);
    let inexact_eff = bit_select(b, pc_active, pc_inexact, inexact_raw);
    let inexact = bit_and(b, inexact_eff, numeric_input);
    let ediff = b.sub::<W64>(ea_eff, eb_eff);
    let em1 = b.sub::<W64>(ediff, one);
    let eraw0 = b.select::<W64>(q_ge, ediff, em1);
    let eraw_plus = b.add::<W64>(eraw0, one);
    let eraw = b.select::<W64>(round_any_ov, eraw_plus, eraw0);
    let e_norm = b.add::<W64>(eraw, bias);
    // overflow は FCW.RC の masked response、underflow は exponent 0 の
    // denormal へ右へ揃える。
    let e_ovf = b.cmp::<W64>(Cmp::GeS, e_norm, special);
    let e_under = b.cmp::<W64>(Cmp::LeS, e_norm, zero);
    let one_minus_e = b.sub::<W64>(one, e_norm);
    // 除算でも 64 ビット quotient を二度丸めせず、truncate 前の
    // normalized quotient と remainder 由来の exact tail から denormal
    // quantum へ一度だけ丸める。
    let pc_extra = b.select::<W64>(pc_active, pc_drop, zero);
    let den_shift = b.add::<W64>(one_minus_e, pc_extra);
    let (sig_den_low, den_round_inexact) =
        x87_round_shift64_tail(b, sig_trunc, den_shift, sign_r, inexact_raw);
    let sig_den = b.shl::<W64>(sig_den_low, pc_extra);
    let den_inexact0 = bit_and(b, e_under, den_round_inexact);
    let den_inexact = bit_and(b, den_inexact0, numeric_input);
    let inexact_total = bit_or(b, inexact, den_inexact);
    x87_exception_flag(b, inexact_total, 1 << 5);
    let fcw = b.get(fcw_ref());
    let z16 = b.konst::<W16>(0);
    let scale_bias = b.konst::<W64>(24576);
    let omask_bit = b.konst::<W16>(1 << 3);
    let omask = b.and::<W16>(fcw, omask_bit);
    let omasked = b.cmp::<W16>(Cmp::Ne, omask, z16);
    let (sig_ovm, exp_ovm) = x87_overflow_masked_response(b, sign_r);
    let e_ovu = b.sub::<W64>(e_norm, scale_bias);
    let sig_over = b.select::<W64>(omasked, sig_ovm, sig_norm);
    let e_over = b.select::<W64>(omasked, exp_ovm, e_ovu);
    let umask_bit = b.konst::<W16>(1 << 4);
    let umask = b.and::<W16>(fcw, umask_bit);
    let umasked = b.cmp::<W16>(Cmp::Ne, umask, z16);
    let e_unfu = b.add::<W64>(e_norm, scale_bias);
    let sig_unf = b.select::<W64>(umasked, sig_den, sig_norm);
    let den_to_normal = b.cmp::<W64>(Cmp::Eq, sig_den, int_bit);
    let e_den_masked = b.select::<W64>(den_to_normal, one, zero);
    let e_unf = b.select::<W64>(umasked, e_den_masked, e_unfu);
    let e_inf = b.select::<W64>(e_ovf, e_over, e_norm);
    let sig_fin = b.select::<W64>(e_ovf, sig_over, sig_norm);
    let e_under_z = b.select::<W64>(e_under, e_unf, e_inf);
    let sig_under = b.select::<W64>(e_under, sig_unf, sig_fin);

    let finite_div = numeric_input;
    let ovf_occur = bit_and(b, e_ovf, finite_div);
    x87_exception_flag(b, ovf_occur, 1 << 3);
    x87_exception_flag(b, ovf_occur, 1 << 5);
    let uunmasked = bit_not(b, umasked);
    let unf_tiny = bit_or(b, inexact_total, uunmasked);
    let unf_tiny = bit_and(b, e_under, unf_tiny);
    let unf_occur = bit_and(b, unf_tiny, finite_div);
    x87_exception_flag(b, unf_occur, 1 << 4);

    // 特殊値の規則:
    //   nan が絡む → nan
    //   inf / inf または 0 / 0 → nan
    //   inf / 有限 → inf、有限 / inf → 0、x / 0 → inf
    let any_nan = bit_or(b, nan_a, nan_b);
    let inf_inf = bit_and(b, inf_a, inf_b);
    let z_z = bit_and(b, z_a, z_b);
    let invalid_div = bit_or(b, inf_inf, z_z);
    let nan_sel = x87_nan_select2(b, sig_a, exp_a, sig_b, exp_b);
    let nan_input = nan_sel.any;
    let snan_invalid = nan_sel.snan_invalid;
    let nan_prop_sig = nan_sel.sig;
    let nan_prop_sign = nan_sel.sign;
    let unsupported_a = x87_unsupported_format(b, sig_a, exp_a);
    let unsupported_b = x87_unsupported_format(b, sig_b, exp_b);
    let unsupported = bit_or(b, unsupported_a, unsupported_b);
    let invalid_arith = bit_or(b, invalid_div, snan_invalid);
    let invalid_any = bit_or(b, invalid_arith, unsupported);
    x87_exception_flag(b, invalid_any, 1);
    // 有限非零の 0 除算は zero-divide。0/0 は invalid、
    // inf/0 は規則上 inf で zero-divide ではない。zero-divide は
    // denormal より優先されるので、同時には DE を報告しない。
    let not_za = bit_not(b, z_a);
    let not_infa = bit_not(b, inf_a);
    let not_nana = bit_not(b, nan_a);
    let fin_nz_a = bit_and(b, not_za, not_infa);
    let fin_nz_a = bit_and(b, fin_nz_a, not_nana);
    let zero_div = bit_and(b, z_b, fin_nz_a);
    x87_exception_flag(b, zero_div, 1 << 2);
    let higher_den1 = bit_or(b, nan_input, invalid_any);
    let higher_den0 = bit_or(b, higher_den1, zero_div);
    let higher_den = bit_not(b, higher_den0);
    let denormal_report = bit_and(b, denormal_in, higher_den);
    x87_exception_flag(b, denormal_report, 1 << 1);
    let bad0 = bit_or(b, any_nan, inf_inf);
    let bad1 = bit_or(b, bad0, z_z);
    let bad = bit_or(b, bad1, unsupported);
    let res_inf = bit_or(b, inf_a, z_b);
    let res_zero = bit_or(b, inf_b, z_a);

    // inf/inf と 0/0 は res_inf/res_zero の条件も満たすが、
    // invalid NaN の方が優先される。まず zero/inf の通常応答を選び、
    // 最後に bad で上書きする。
    let e_out = b.select::<W64>(res_zero, zero, e_under_z);
    let s_out = b.select::<W64>(res_zero, zero, sig_under);
    let e_out = b.select::<W64>(res_inf, special, e_out);
    let s_out = b.select::<W64>(res_inf, int_bit, s_out);
    let nan_prop_out = b.select::<W64>(nan_input, nan_prop_sig, nan_sig);
    let nan_out_sig = b.select::<W64>(unsupported, nan_sig, nan_prop_out);
    let e_out = b.select::<W64>(bad, nan_exp, e_out);
    let s_out = b.select::<W64>(bad, nan_out_sig, s_out);
    // 入力 NaN は符号も伝播する。算術 invalid や unsupported format が
    // 作る indefinite は負の QNaN indefinite である。
    let sign_bit = b.shl::<W64>(sign_r, s15);
    let nan_sign_bit = b.shl::<W64>(nan_prop_sign, s15);
    let not_unsupported_pri = bit_not(b, unsupported);
    let nan_priority = bit_and(b, nan_input, not_unsupported_pri);
    let neg_nan_sign = b.shl::<W64>(one, s15);
    let nan_bad_sign = b.select::<W64>(nan_priority, nan_sign_bit, neg_nan_sign);
    let bad_sign = b.select::<W64>(unsupported, neg_nan_sign, nan_bad_sign);
    let sign_sel = b.select::<W64>(bad, bad_sign, sign_bit);
    let e_word = b.or::<W64>(e_out, sign_sel);
    let exp_word = b.trunc::<W64, W16>(e_word);
    let (rs, re) = x87_apply_precision(b, s_out, exp_word);
    let invalid_um = x87_unmasked_exception(b, invalid_any, 1);
    let denormal_um = x87_unmasked_exception(b, denormal_report, 1 << 1);
    let zero_um = x87_unmasked_exception(b, zero_div, 1 << 2);
    let suppress0 = bit_or(b, invalid_um, denormal_um);
    let suppress = bit_or(b, suppress0, zero_um);
    (rs, re, suppress)
}
