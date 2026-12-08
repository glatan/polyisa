// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 80 ビット拡張倍精度の丸め・正規化・ビット補助演算である。

use polyisa_sem::{Backend, Cmp, W16, W64, W128};

use super::state::{fcw_ref, fsw_ref};
use super::x87_ext_status_tag::x87_exception_flag;
/// backend 上の false 定数。
pub(crate) fn bool_false<B: Backend>(b: &mut B) -> B::B {
    let z16 = b.konst::<W16>(0);
    b.cmp::<W16>(Cmp::Ne, z16, z16)
}

/// x87 の FCW.RC に従って、仮数を 1 ulp 繰り上げるか決める。
/// `round_set` は捨てる部分の最上位、`sticky` は残りの非零、
/// `lsb_set` は切り捨て結果の最下位。sign は 0/1。
pub(crate) fn x87_round_up<B: Backend>(
    b: &mut B,
    sign: B::V<W64>,
    round_set: B::B,
    sticky: B::B,
    lsb_set: B::B,
) -> B::B {
    let fcw = b.get(fcw_ref());
    let fcw64 = b.zext::<W16, W64>(fcw);
    let s10 = b.konst::<W64>(10);
    let rc_sh = b.shr_l::<W64>(fcw64, s10);
    let three = b.konst::<W64>(3);
    let rc = b.and::<W64>(rc_sh, three);
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let two = b.konst::<W64>(2);
    let nearest = b.cmp::<W64>(Cmp::Eq, rc, zero);
    let floor = b.cmp::<W64>(Cmp::Eq, rc, one);
    let ceil = b.cmp::<W64>(Cmp::Eq, rc, two);
    let any = bit_or(b, round_set, sticky);
    let tie_or_lsb = bit_or(b, sticky, lsb_set);
    let nearest_half = bit_and(b, nearest, round_set);
    let nearest_up = bit_and(b, nearest_half, tie_or_lsb);
    let negative = b.cmp::<W64>(Cmp::Eq, sign, one);
    let positive = bit_not(b, negative);
    let floor_mag = bit_and(b, floor, negative);
    let floor_up = bit_and(b, floor_mag, any);
    let ceil_mag = bit_and(b, ceil, positive);
    let ceil_up = bit_and(b, ceil_mag, any);
    let up = bit_or(b, nearest_up, floor_up);
    bit_or(b, up, ceil_up)
}

/// `sig` を `shift` ビット右へ落として FCW.RC で丸める。
/// shift が 64 を超えるときは商 0、round bit 0、sticky は入力の非零で
/// 表す。返り値は丸め後の整数と、捨てた bit があったかである。
pub(crate) fn x87_round_shift64<B: Backend>(
    b: &mut B,
    sig: B::V<W64>,
    shift: B::V<W64>,
    sign: B::V<W64>,
) -> (B::V<W64>, B::B) {
    let no_tail = bool_false(b);
    x87_round_shift64_tail(b, sig, shift, sign, no_tail)
}

/// `x87_round_shift64` に、kept significand の下位へ続く exact tail の
/// 有無を追加した版。乗算の 128 ビット積のように、64 ビットへ切り出す
/// 前から確定している捨て bit を gradual underflow の丸めへ含める。
/// FCW.PC から 64 ビット extended significand 基準の追加 drop bit 数を返す。
/// PC=24 は 40、PC=53 は 11、PC=64（および reserved）は 0。
pub(super) fn x87_precision_drop<B: Backend>(b: &mut B) -> (B::V<W64>, B::B) {
    let fcw = b.get(fcw_ref());
    let eight = b.konst::<W16>(8);
    let pc_shifted = b.shr_l::<W16>(fcw, eight);
    let three = b.konst::<W16>(3);
    let pc = b.and::<W16>(pc_shifted, three);
    let z16 = b.konst::<W16>(0);
    let is24 = b.cmp::<W16>(Cmp::Eq, pc, z16);
    let two = b.konst::<W16>(2);
    let is53 = b.cmp::<W16>(Cmp::Eq, pc, two);
    let d24 = b.konst::<W16>(40);
    let d53 = b.konst::<W16>(11);
    let d0 = b.konst::<W16>(0);
    let drop53 = b.select::<W16>(is53, d53, d0);
    let drop16 = b.select::<W16>(is24, d24, drop53);
    let active = b.cmp::<W16>(Cmp::Ne, drop16, z16);
    (b.zext::<W16, W64>(drop16), active)
}

pub(crate) fn x87_round_shift64_tail<B: Backend>(
    b: &mut B,
    sig: B::V<W64>,
    shift: B::V<W64>,
    sign: B::V<W64>,
    tail_any: B::B,
) -> (B::V<W64>, B::B) {
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let k64 = b.konst::<W64>(64);
    let sh_zero = b.cmp::<W64>(Cmp::Eq, shift, zero);
    let sh_gt64 = b.cmp::<W64>(Cmp::GtU, shift, k64);
    let sh_cap = b.select::<W64>(sh_gt64, k64, shift);
    let sh_m1 = b.sub::<W64>(sh_cap, one);
    let round_sh = b.select::<W64>(sh_zero, zero, sh_m1);
    let round_raw = b.shr_l::<W64>(sig, round_sh);
    let round_raw_bit = b.and::<W64>(round_raw, one);
    let round0 = b.select::<W64>(sh_zero, zero, round_raw_bit);
    let round1 = b.select::<W64>(sh_gt64, zero, round0);
    let round_set = b.cmp::<W64>(Cmp::Eq, round1, one);
    let one_round = b.shl::<W64>(one, round_sh);
    let sticky_mask = b.sub::<W64>(one_round, one);
    let sticky_bits = b.and::<W64>(sig, sticky_mask);
    let sticky_nz0 = b.cmp::<W64>(Cmp::Ne, sticky_bits, zero);
    let sig_nz = b.cmp::<W64>(Cmp::Ne, sig, zero);
    let sticky_far = bit_and(b, sh_gt64, sig_nz);
    let sticky0 = bit_or(b, sticky_nz0, sticky_far);
    let sticky0 = bit_or(b, sticky0, tail_any);
    let sh_nonzero = bit_not(b, sh_zero);
    let sticky = bit_and(b, sticky0, sh_nonzero);
    let kept = b.shr_l::<W64>(sig, sh_cap);
    let lsb = b.and::<W64>(kept, one);
    let lsb_set = b.cmp::<W64>(Cmp::Eq, lsb, one);
    let up = x87_round_up(b, sign, round_set, sticky, lsb_set);
    let inc = b.select::<W64>(up, one, zero);
    let rounded = b.add::<W64>(kept, inc);
    let inexact = bit_or(b, round_set, sticky);
    (rounded, inexact)
}

/// 80 ビット拡張値を単精度または倍精度の IEEE bit 列へ変換する。
/// 丸めは FCW.RC に従い、PE/OE/UE をここで立てる。memory destination で
/// OM/UM が外れている fault 応答になるときは第二返り値が true で、
/// 呼び出し側は store と pop を抑止しなければならない。
pub(crate) fn x87_ext_to_ieee_bits<B: Backend>(
    b: &mut B,
    sig_in: B::V<W64>,
    exp_in: B::V<W16>,
    precision: u32,
    frac_bits: u32,
    bias: u32,
    max_exp: u32,
) -> (B::V<W64>, B::B) {
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let e64 = b.zext::<W16, W64>(exp_in);
    let mask15 = b.konst::<W64>(0x7fff);
    let mag = b.and::<W64>(e64, mask15);
    let s15 = b.konst::<W64>(15);
    let sign = b.shr_l::<W64>(e64, s15);
    let exp_bits = if frac_bits == 23 { 8u32 } else { 11u32 };
    let sign_pos = b.konst::<W64>((frac_bits + exp_bits) as u64);
    let sign_bit = b.shl::<W64>(sign, sign_pos);
    let exp_max = b.konst::<W64>(max_exp as u64);
    let frac_mask_t = b.konst::<W64>((1u64 << frac_bits) - 1);
    let frac_bits64 = b.konst::<W64>(frac_bits as u64);
    let exp_field_max = b.shl::<W64>(exp_max, frac_bits64);
    let sig_zero = b.cmp::<W64>(Cmp::Eq, sig_in, zero);
    let exp_zero = b.cmp::<W64>(Cmp::Eq, mag, zero);
    let is_zero = bit_and(b, exp_zero, sig_zero);
    let is_special = b.cmp::<W64>(Cmp::Eq, mag, mask15);
    let frac80_mask = b.konst::<W64>((1u64 << 63) - 1);
    let frac80 = b.and::<W64>(sig_in, frac80_mask);
    let frac80_nz = b.cmp::<W64>(Cmp::Ne, frac80, zero);
    let is_nan = bit_and(b, is_special, frac80_nz);
    let payload_shift = b.konst::<W64>((63 - frac_bits) as u64);
    let payload0 = b.shr_l::<W64>(frac80, payload_shift);
    let quiet = b.konst::<W64>(1u64 << (frac_bits - 1));
    let payload = b.or::<W64>(payload0, quiet);
    let nan_bits0 = b.or::<W64>(exp_field_max, payload);
    let nan_bits = b.or::<W64>(nan_bits0, sign_bit);
    let inf_bits0 = exp_field_max;
    let inf_bits = b.or::<W64>(inf_bits0, sign_bit);
    let zero_bits = sign_bit;

    // denormal 入力を内部正規形へ直す。ea_eff は符号付き exponent field を
    // u64 の two's-complement で持つ。
    let (sig_norm, ea_eff) = x87_normalize_denormal_operand(b, sig_in, mag);
    let x87_bias = b.konst::<W64>(16383);
    let bias64 = b.konst::<W64>(bias as u64);
    let et0 = b.add::<W64>(ea_eff, bias64);
    let et_pre = b.sub::<W64>(et0, x87_bias);
    let drop_n = b.konst::<W64>((64 - precision) as u64);
    let normal_path = b.cmp::<W64>(Cmp::GtS, et_pre, zero);

    // 正規数域では precision bits へ丸め、carry なら exponent を一つ上げる。
    let (q_norm0, inexact_norm) = x87_round_shift64(b, sig_norm, drop_n, sign);
    let p_bits = b.konst::<W64>(1u64 << precision);
    let carry_norm = b.cmp::<W64>(Cmp::Eq, q_norm0, p_bits);
    let q_norm1 = b.shr_l::<W64>(q_norm0, one);
    let q_norm = b.select::<W64>(carry_norm, q_norm1, q_norm0);
    let et_plus = b.add::<W64>(et_pre, one);
    let et_norm = b.select::<W64>(carry_norm, et_plus, et_pre);
    let ovf_norm0 = b.cmp::<W64>(Cmp::GeU, et_norm, exp_max);
    let ovf_norm = bit_and(b, ovf_norm0, normal_path);
    let q_frac_mask = b.konst::<W64>((1u64 << (precision - 1)) - 1);
    let q_frac = b.and::<W64>(q_norm, q_frac_mask);
    let et_store = b.and::<W64>(et_norm, exp_max);
    let et_shifted = b.shl::<W64>(et_store, frac_bits64);
    let norm_bits0 = b.or::<W64>(et_shifted, q_frac);

    // subnormal 域では target の最小 subnormal を単位に丸める。
    // shift = (64-precision) + (1-et)。et<=0 では正になる。
    let one_minus_et = b.sub::<W64>(one, et_pre);
    let sh_sub = b.add::<W64>(drop_n, one_minus_et);
    let (q_sub, inexact_sub) = x87_round_shift64(b, sig_norm, sh_sub, sign);
    let min_norm_q = b.konst::<W64>(1u64 << (precision - 1));
    let reaches_normal = b.cmp::<W64>(Cmp::Eq, q_sub, min_norm_q);
    let min_norm_exp = b.shl::<W64>(one, frac_bits64);
    let sub_frac = b.and::<W64>(q_sub, frac_mask_t);
    let sub_bits_norm = b.select::<W64>(reaches_normal, min_norm_exp, sub_frac);
    let tiny_pre = bit_not(b, normal_path);
    let inexact = bool_or_select(b, normal_path, inexact_norm, inexact_sub);

    // overflow masked response は RC 依存で infinity または最大有限値。
    let fcw = b.get(fcw_ref());
    let fcw64 = b.zext::<W16, W64>(fcw);
    let ten = b.konst::<W64>(10);
    let three = b.konst::<W64>(3);
    let rc_shifted = b.shr_l::<W64>(fcw64, ten);
    let rc = b.and::<W64>(rc_shifted, three);
    let two = b.konst::<W64>(2);
    let nearest = b.cmp::<W64>(Cmp::Eq, rc, zero);
    let floor = b.cmp::<W64>(Cmp::Eq, rc, one);
    let ceil = b.cmp::<W64>(Cmp::Eq, rc, two);
    let negative = b.cmp::<W64>(Cmp::Eq, sign, one);
    let positive = bit_not(b, negative);
    let inf_floor = bit_and(b, floor, negative);
    let inf_ceil = bit_and(b, ceil, positive);
    let use_inf0 = bit_or(b, nearest, inf_floor);
    let use_inf = bit_or(b, use_inf0, inf_ceil);
    let max_finite_exp = b.konst::<W64>((max_exp - 1) as u64);
    let max_finite_ebits = b.shl::<W64>(max_finite_exp, frac_bits64);
    let max_finite0 = b.or::<W64>(max_finite_ebits, frac_mask_t);
    let ovf_mag_bits = b.select::<W64>(use_inf, inf_bits0, max_finite0);

    let non_finite_in = bit_or(b, is_zero, is_special);
    let finite_in = bit_not(b, non_finite_in);
    let ovf = bit_and(b, ovf_norm, finite_in);
    x87_exception_flag(b, ovf, 1 << 3);

    let z16 = b.konst::<W16>(0);
    let umask_bit = b.konst::<W16>(1 << 4);
    let umask = b.and::<W16>(fcw, umask_bit);
    let umasked = b.cmp::<W16>(Cmp::Ne, umask, z16);
    let uunmasked = bit_not(b, umasked);
    let tiny_inexact = bit_and(b, tiny_pre, inexact);
    let tiny_unmasked = bit_and(b, tiny_pre, uunmasked);
    let unf0 = bit_or(b, tiny_inexact, tiny_unmasked);
    let unf = bit_and(b, unf0, finite_in);
    x87_exception_flag(b, unf, 1 << 4);

    let omask_bit = b.konst::<W16>(1 << 3);
    let omask = b.and::<W16>(fcw, omask_bit);
    let omasked = b.cmp::<W16>(Cmp::Ne, omask, z16);
    let oumasked = bit_not(b, omasked);
    let ovf_pe = bit_and(b, ovf, omasked);
    x87_exception_flag(b, ovf_pe, 1 << 5);
    let block_o = bit_and(b, ovf, oumasked);
    let block_u = bit_and(b, unf, uunmasked);
    let block = bit_or(b, block_o, block_u);
    // memory destination で unmasked overflow/underflow になるときは
    // store を抑止し、inexact-result condition は報告しない。C1 も
    // クリアする。
    let not_block = bit_not(b, block);
    let pe_report = bit_and(b, inexact, not_block);
    x87_exception_flag(b, pe_report, 1 << 5);
    let fsw0 = b.get(fsw_ref());
    let keep_c1 = b.konst::<W16>(!(1u16 << 9));
    let keep_all = b.konst::<W16>(u16::MAX);
    let c1_mask = b.select::<W16>(block, keep_c1, keep_all);
    let fsw_c1 = b.and::<W16>(fsw0, c1_mask);
    b.set(fsw_ref(), fsw_c1);

    let normal_or_sub = b.select::<W64>(normal_path, norm_bits0, sub_bits_norm);
    let finite_no_ovf = b.or::<W64>(normal_or_sub, sign_bit);
    let ovf_signed_bits = b.or::<W64>(ovf_mag_bits, sign_bit);
    let finite_bits = b.select::<W64>(ovf, ovf_signed_bits, finite_no_ovf);
    let special_sel = b.select::<W64>(is_nan, nan_bits, inf_bits);
    let nonzero_bits = b.select::<W64>(is_special, special_sel, finite_bits);
    let bits = b.select::<W64>(is_zero, zero_bits, nonzero_bits);
    (bits, block)
}

pub(super) fn bool_or_select<B: Backend>(b: &mut B, sel: B::B, a: B::B, c: B::B) -> B::B {
    // Backend の bool select がないため、ビット幅 1 の整数へ寄せず、
    // `(sel && a) || (!sel && c)` で選ぶ。
    let ns = bit_not(b, sel);
    let aa = bit_and(b, sel, a);
    let cc = bit_and(b, ns, c);
    bit_or(b, aa, cc)
}

/// FCW.PC が単精度または倍精度のとき、有限の 80 ビット結果を
/// その仮数幅へ丸める。PC=01 は reserved なので拡張精度として扱う。
/// 既に 64 ビットへ丸めた結果へ適用するため、丸め境界が重なる
/// 稀な入力では double rounding の近似が残る。
pub(crate) fn x87_apply_precision<B: Backend>(
    b: &mut B,
    sig_in: B::V<W64>,
    exp_in: B::V<W16>,
) -> (B::V<W64>, B::V<W16>) {
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let mask15 = b.konst::<W64>(0x7fff);
    let special = b.konst::<W64>(0x7fff);
    let exp64 = b.zext::<W16, W64>(exp_in);
    let mag = b.and::<W64>(exp64, mask15);
    let s15 = b.konst::<W64>(15);
    let sign = b.shr_l::<W64>(exp64, s15);
    let exp_zero = b.cmp::<W64>(Cmp::Eq, mag, zero);
    let sig_zero = b.cmp::<W64>(Cmp::Eq, sig_in, zero);
    let input_zero = bit_and(b, exp_zero, sig_zero);
    let input_special = b.cmp::<W64>(Cmp::Eq, mag, special);
    let non_finite = bit_or(b, input_zero, input_special);

    let fcw = b.get(fcw_ref());
    let fcw64 = b.zext::<W16, W64>(fcw);
    let s8 = b.konst::<W64>(8);
    let pc_sh = b.shr_l::<W64>(fcw64, s8);
    let three = b.konst::<W64>(3);
    let pc = b.and::<W64>(pc_sh, three);
    let two = b.konst::<W64>(2);
    let pc24 = b.cmp::<W64>(Cmp::Eq, pc, zero);
    let pc53 = b.cmp::<W64>(Cmp::Eq, pc, two);
    let pc_active0 = bit_or(b, pc24, pc53);
    let finite = bit_not(b, non_finite);
    let active = bit_and(b, pc_active0, finite);

    let k40 = b.konst::<W64>(40);
    let k11 = b.konst::<W64>(11);
    let drop_pc = b.select::<W64>(pc24, k40, k11);
    // precision control は extended significand の integer bit 位置を
    // 基準にした桁数を削る。denormal の leading zero もその桁位置に
    // 含まれるため、exponent 0 でも drop 幅は正規数と同じである。
    let drop_pc_eff = drop_pc;
    let drop = b.select::<W64>(active, drop_pc_eff, one);
    let sh_round = b.sub::<W64>(drop, one);
    let one_sh = b.shl::<W64>(one, drop);
    let inc = one_sh;
    let low_mask = b.sub::<W64>(inc, one);
    let low = b.and::<W64>(sig_in, low_mask);
    let round_val = b.shr_l::<W64>(sig_in, sh_round);
    let round_bit = b.and::<W64>(round_val, one);
    let round_set = b.cmp::<W64>(Cmp::Eq, round_bit, one);
    let round_one = b.shl::<W64>(one, sh_round);
    let sticky_mask = b.sub::<W64>(round_one, one);
    let sticky_bits = b.and::<W64>(sig_in, sticky_mask);
    let sticky = b.cmp::<W64>(Cmp::Ne, sticky_bits, zero);
    let kept_val = b.shr_l::<W64>(sig_in, drop);
    let lsb = b.and::<W64>(kept_val, one);
    let lsb_set = b.cmp::<W64>(Cmp::Eq, lsb, one);
    let round_up0 = x87_round_up(b, sign, round_set, sticky, lsb_set);
    let do_up = bit_and(b, round_up0, active);
    let low_nz = b.cmp::<W64>(Cmp::Ne, low, zero);
    let inexact = bit_and(b, low_nz, active);
    x87_exception_flag(b, inexact, 1 << 5);
    // precision control の丸めで精度を失う true denormal は tiny かつ
    // inexact なので underflow も報告する。exponent 0 で integer bit を
    // 持つ pseudo-denormal は数値として最小正規数側なので対象外である。
    let ibit_pc = b.konst::<W64>(1u64 << 63);
    let ibit_set0 = b.and::<W64>(sig_in, ibit_pc);
    let ibit_clear = b.cmp::<W64>(Cmp::Eq, ibit_set0, zero);
    let sig_nonzero_pc = b.cmp::<W64>(Cmp::Ne, sig_in, zero);
    let true_den0 = bit_and(b, exp_zero, sig_nonzero_pc);
    let true_den = bit_and(b, true_den0, ibit_clear);
    let den_unf = bit_and(b, true_den, inexact);
    x87_exception_flag(b, den_unf, 1 << 4);

    let max64 = b.konst::<W64>(u64::MAX);
    let inv_mask = b.xor::<W64>(max64, low_mask);
    let base = b.and::<W64>(sig_in, inv_mask);
    let sig_plus = b.add::<W64>(base, inc);
    let carry0 = b.cmp::<W64>(Cmp::LtU, sig_plus, base);
    let carry = bit_and(b, carry0, do_up);
    let sig_round = b.select::<W64>(do_up, sig_plus, base);
    let int_bit = b.konst::<W64>(1u64 << 63);
    let sig_norm = b.select::<W64>(carry, int_bit, sig_round);
    let mag_plus = b.add::<W64>(mag, one);
    let mag_round = b.select::<W64>(carry, mag_plus, mag);
    let mag_ovf = b.cmp::<W64>(Cmp::GeU, mag_round, special);
    let ovf = bit_and(b, mag_ovf, active);
    x87_exception_flag(b, ovf, 1 << 3);
    x87_exception_flag(b, ovf, 1 << 5);
    let (sig_ovm, exp_ovm) = x87_overflow_masked_response(b, sign);
    let sig_pc0 = b.select::<W64>(ovf, sig_ovm, sig_norm);
    let mag_pc0 = b.select::<W64>(ovf, exp_ovm, mag_round);
    let sig_pc = b.select::<W64>(active, sig_pc0, sig_in);
    let mag_pc = b.select::<W64>(active, mag_pc0, mag);
    let sign_bit = b.shl::<W64>(sign, s15);
    let packed = b.or::<W64>(mag_pc, sign_bit);
    let exp64_out = b.select::<W64>(active, packed, exp64);
    (sig_pc, b.trunc::<W64, W16>(exp64_out))
}

/// u128 の floor square root を 64 ビットで返す。入力は 2^128 未満、
/// 出力は 2^64 未満に収まる。ビットごとの試行なので除算は使わない。
pub(crate) fn isqrt128_floor<B: Backend>(b: &mut B, n: B::V<W128>) -> B::V<W64> {
    let mut res = b.konst::<W64>(0);
    for bit in (0..64).rev() {
        let bitv = b.konst::<W64>(1u64 << bit);
        let cand = b.or::<W64>(res, bitv);
        let cand128 = b.zext::<W64, W128>(cand);
        let sq = b.mul::<W128>(cand128, cand128);
        let le = b.cmp::<W128>(Cmp::LeU, sq, n);
        res = b.select::<W64>(le, cand, res);
    }
    res
}

/// 有限の 80 ビット入力を乗算・除算の内部で使う正規形へ直す。
/// 指数 0 の非零 denormal だけを扱い、正規化後の指数は符号付き整数として
/// u64 の2の補数に乗せる。zero・unsupported/unnormal・special は呼び出し側が
/// 別経路で処理する。
pub(crate) fn x87_normalize_denormal_operand<B: Backend>(
    b: &mut B,
    sig: B::V<W64>,
    exp15: B::V<W64>,
) -> (B::V<W64>, B::V<W64>) {
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let sig_nz = b.cmp::<W64>(Cmp::Ne, sig, zero);
    let exp_zero = b.cmp::<W64>(Cmp::Eq, exp15, zero);
    let denormal = bit_and(b, exp_zero, sig_nz);
    let lz = clz64(b, sig);
    let sig_norm = b.shl::<W64>(sig, lz);
    // denormal: value = sig * 2^-63 * 2^-16382。
    // sig << lz にすると exponent field は 1-lz になる。
    let exp_den = b.sub::<W64>(one, lz);
    let sig_out = b.select::<W64>(denormal, sig_norm, sig);
    let exp_out = b.select::<W64>(denormal, exp_den, exp15);
    (sig_out, exp_out)
}

/// 内部の正規形 (significand, 符号付き exponent field) を x87 の
/// 80 ビット形式へ戻す。exponent field が 1 未満なら exponent 0 の
/// denormal へ右へ揃える。捨てられる bit の丸めは呼び出し側の責務。
pub(crate) fn x87_encode_normalized<B: Backend>(
    b: &mut B,
    sig: B::V<W64>,
    eraw: B::V<W64>,
    sign: B::V<W64>,
) -> (B::V<W64>, B::V<W16>) {
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let s15 = b.konst::<W64>(15);
    let k63 = b.konst::<W64>(63);
    let under = b.cmp::<W64>(Cmp::LeS, eraw, zero);
    let shift0 = b.sub::<W64>(one, eraw);
    let too_big = b.cmp::<W64>(Cmp::GtU, shift0, k63);
    let shift = b.select::<W64>(too_big, k63, shift0);
    let den_raw = b.shr_l::<W64>(sig, shift);
    let den = b.select::<W64>(too_big, zero, den_raw);
    let sig_out = b.select::<W64>(under, den, sig);
    let exp_out = b.select::<W64>(under, zero, eraw);
    let sign_bit = b.shl::<W64>(sign, s15);
    let packed = b.or::<W64>(exp_out, sign_bit);
    (sig_out, b.trunc::<W64, W16>(packed))
}

pub(super) fn bool_or_select_impl<B: Backend>(b: &mut B, sel: B::B, a: B::B, c: B::B) -> B::B {
    let ns = bit_not(b, sel);
    let aa = bit_and(b, sel, a);
    let cc = bit_and(b, ns, c);
    bit_or(b, aa, cc)
}

/// overflow した x87 結果の masked response。RC によって無限大か
/// 最大有限値を選ぶ。返す指数は符号なしの magnitude 部分だけ。
pub(crate) fn x87_overflow_masked_response<B: Backend>(
    b: &mut B,
    sign: B::V<W64>,
) -> (B::V<W64>, B::V<W64>) {
    let fcw = b.get(fcw_ref());
    let fcw64 = b.zext::<W16, W64>(fcw);
    let ten = b.konst::<W64>(10);
    let three = b.konst::<W64>(3);
    let rc_sh = b.shr_l::<W64>(fcw64, ten);
    let rc = b.and::<W64>(rc_sh, three);
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let two = b.konst::<W64>(2);
    let nearest = b.cmp::<W64>(Cmp::Eq, rc, zero);
    let floor = b.cmp::<W64>(Cmp::Eq, rc, one);
    let ceil = b.cmp::<W64>(Cmp::Eq, rc, two);
    let negative = b.cmp::<W64>(Cmp::Eq, sign, one);
    let positive = bit_not(b, negative);
    let inf_nearest = nearest;
    let inf_floor = bit_and(b, floor, negative);
    let inf_ceil = bit_and(b, ceil, positive);
    let inf01 = bit_or(b, inf_nearest, inf_floor);
    let use_inf = bit_or(b, inf01, inf_ceil);
    let int_bit = b.konst::<W64>(1u64 << 63);
    let max_sig = b.konst::<W64>(u64::MAX);
    let inf_exp = b.konst::<W64>(0x7fff);
    let max_exp = b.konst::<W64>(0x7ffe);
    (
        b.select::<W64>(use_inf, int_bit, max_sig),
        b.select::<W64>(use_inf, inf_exp, max_exp),
    )
}

pub(crate) fn bit_or<B: Backend>(b: &mut B, x: B::B, y: B::B) -> B::B {
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let xn = b.select::<W64>(x, one, zero);
    let yn = b.select::<W64>(y, one, zero);
    let combined = b.or::<W64>(xn, yn);
    b.cmp::<W64>(Cmp::Ne, combined, zero)
}

pub(crate) fn bit_and<B: Backend>(b: &mut B, x: B::B, y: B::B) -> B::B {
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let xn = b.select::<W64>(x, one, zero);
    let yn = b.select::<W64>(y, one, zero);
    let combined = b.and::<W64>(xn, yn);
    b.cmp::<W64>(Cmp::Ne, combined, zero)
}

pub(crate) fn bit_select<B: Backend>(b: &mut B, c: B::B, x: B::B, y: B::B) -> B::B {
    let cx = bit_and(b, c, x);
    let nc = bit_not(b, c);
    let ny = bit_and(b, nc, y);
    bit_or(b, cx, ny)
}

pub(crate) fn bit_not<B: Backend>(b: &mut B, x: B::B) -> B::B {
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let xn = b.select::<W64>(x, zero, one);
    b.cmp::<W64>(Cmp::Ne, xn, zero)
}

/// 0 のとき 64。上位から見て最初の 1 までのゼロの数。
pub(crate) fn clz64<B: Backend>(b: &mut B, x: B::V<W64>) -> B::V<W64> {
    let zero = b.konst::<W64>(0);
    let n32 = b.konst::<W64>(32);
    let n16 = b.konst::<W64>(16);
    let n8 = b.konst::<W64>(8);
    let n4 = b.konst::<W64>(4);
    let n2 = b.konst::<W64>(2);
    let n1 = b.konst::<W64>(1);
    let n64 = b.konst::<W64>(64);
    let s32 = b.konst::<W64>(32);
    let s48 = b.konst::<W64>(48);
    let s56 = b.konst::<W64>(56);
    let s60 = b.konst::<W64>(60);
    let s62 = b.konst::<W64>(62);
    let s63 = b.konst::<W64>(63);

    let hi32 = b.shr_l::<W64>(x, s32);
    let z32 = b.cmp::<W64>(Cmp::Eq, hi32, zero);
    let n = b.select::<W64>(z32, n32, zero);
    let x32 = b.shl::<W64>(x, s32);
    let y = b.select::<W64>(z32, x32, x);

    let hi16 = b.shr_l::<W64>(y, s48);
    let z16 = b.cmp::<W64>(Cmp::Eq, hi16, zero);
    let add16 = b.select::<W64>(z16, n16, zero);
    let n = b.add::<W64>(n, add16);
    let y16 = b.shl::<W64>(y, n16);
    let y = b.select::<W64>(z16, y16, y);

    let hi8 = b.shr_l::<W64>(y, s56);
    let z8 = b.cmp::<W64>(Cmp::Eq, hi8, zero);
    let add8 = b.select::<W64>(z8, n8, zero);
    let n = b.add::<W64>(n, add8);
    let y8 = b.shl::<W64>(y, n8);
    let y = b.select::<W64>(z8, y8, y);

    let hi4 = b.shr_l::<W64>(y, s60);
    let z4 = b.cmp::<W64>(Cmp::Eq, hi4, zero);
    let add4 = b.select::<W64>(z4, n4, zero);
    let n = b.add::<W64>(n, add4);
    let y4 = b.shl::<W64>(y, n4);
    let y = b.select::<W64>(z4, y4, y);

    let hi2 = b.shr_l::<W64>(y, s62);
    let z2 = b.cmp::<W64>(Cmp::Eq, hi2, zero);
    let add2 = b.select::<W64>(z2, n2, zero);
    let n = b.add::<W64>(n, add2);
    let y2 = b.shl::<W64>(y, n2);
    let y = b.select::<W64>(z2, y2, y);

    let hi1 = b.shr_l::<W64>(y, s63);
    let z1 = b.cmp::<W64>(Cmp::Eq, hi1, zero);
    let add1 = b.select::<W64>(z1, n1, zero);
    let n = b.add::<W64>(n, add1);
    let is_zero = b.cmp::<W64>(Cmp::Eq, x, zero);
    b.select::<W64>(is_zero, n64, n)
}
