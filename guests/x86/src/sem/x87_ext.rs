// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 80 ビット拡張倍精度の内部演算・変換・丸め・例外処理の補助関数である。

use polyisa_sem::{Backend, Cmp, W16, W32, W64, W128};

use super::state::{fcw_ref, fsw_ref, ftw_ref};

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

/// ST(0) と ST(i) の比較。戻り値は ZF、PF、CF。NaN は unordered。
pub(crate) fn cmp_f80<B: Backend>(
    b: &mut B,
    sig_a: B::V<W64>,
    exp_a: B::V<W16>,
    sig_b: B::V<W64>,
    exp_b: B::V<W16>,
) -> (B::B, B::B, B::B) {
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let mask15 = b.konst::<W64>(0x7fff);
    let special = b.konst::<W64>(0x7fff);
    let s15 = b.konst::<W64>(15);
    let int_bit = b.konst::<W64>(1u64 << 63);

    let exp_a64 = b.zext::<W16, W64>(exp_a);
    let exp_b64 = b.zext::<W16, W64>(exp_b);
    let ea = b.and::<W64>(exp_a64, mask15);
    let eb = b.and::<W64>(exp_b64, mask15);
    let sign_a = b.shr_l::<W64>(exp_a64, s15);
    let sign_b = b.shr_l::<W64>(exp_b64, s15);

    let sp_a = b.cmp::<W64>(Cmp::Eq, ea, special);
    let sp_b = b.cmp::<W64>(Cmp::Eq, eb, special);
    let sig_a_not_inf = b.cmp::<W64>(Cmp::Ne, sig_a, int_bit);
    let sig_b_not_inf = b.cmp::<W64>(Cmp::Ne, sig_b, int_bit);
    let nan_a = bit_and(b, sp_a, sig_a_not_inf);
    let nan_b = bit_and(b, sp_b, sig_b_not_inf);
    let unordered = bit_or(b, nan_a, nan_b);

    let ez_a = b.cmp::<W64>(Cmp::Eq, ea, zero);
    let ez_b = b.cmp::<W64>(Cmp::Eq, eb, zero);
    let sz_a = b.cmp::<W64>(Cmp::Eq, sig_a, zero);
    let sz_b = b.cmp::<W64>(Cmp::Eq, sig_b, zero);
    let z_a = bit_and(b, ez_a, sz_a);
    let z_b = bit_and(b, ez_b, sz_b);
    let sa_nz = bit_not(b, sz_a);
    let sb_nz = bit_not(b, sz_b);
    let den_a = bit_and(b, ez_a, sa_nz);
    let den_b = bit_and(b, ez_b, sb_nz);
    let denormal_in = bit_or(b, den_a, den_b);
    x87_exception_flag(b, denormal_in, 1 << 1);
    let both_z = bit_and(b, z_a, z_b);
    let not_both_z = bit_not(b, both_z);

    let exp_gt = b.cmp::<W64>(Cmp::GtU, ea, eb);
    let exp_lt = b.cmp::<W64>(Cmp::LtU, ea, eb);
    let exp_eq = b.cmp::<W64>(Cmp::Eq, ea, eb);
    let sig_gt = b.cmp::<W64>(Cmp::GtU, sig_a, sig_b);
    let sig_lt = b.cmp::<W64>(Cmp::LtU, sig_a, sig_b);
    let sig_eq = b.cmp::<W64>(Cmp::Eq, sig_a, sig_b);
    let exp_eq_sig_gt = bit_and(b, exp_eq, sig_gt);
    let exp_eq_sig_lt = bit_and(b, exp_eq, sig_lt);
    let mag_gt = bit_or(b, exp_gt, exp_eq_sig_gt);
    let mag_lt = bit_or(b, exp_lt, exp_eq_sig_lt);
    let mag_eq = bit_and(b, exp_eq, sig_eq);

    let a_neg = b.cmp::<W64>(Cmp::Eq, sign_a, one);
    let b_neg = b.cmp::<W64>(Cmp::Eq, sign_b, one);
    let not_a_neg = bit_not(b, a_neg);
    let not_b_neg = bit_not(b, b_neg);
    let signs_differ = b.cmp::<W64>(Cmp::Ne, sign_a, sign_b);
    let same = bit_not(b, signs_differ);

    let neg_and_pos = bit_and(b, a_neg, not_b_neg);
    let neg_lt_pos = bit_and(b, neg_and_pos, not_both_z);

    let neg_and_same = bit_and(b, a_neg, same);
    let pos_and_same = bit_and(b, not_a_neg, same);
    let neg_lt = bit_and(b, neg_and_same, mag_gt);
    let pos_mag_lt = bit_and(b, pos_and_same, mag_lt);
    let pos_lt = bit_and(b, pos_mag_lt, not_both_z);

    let neg_side = bit_or(b, neg_lt_pos, neg_lt);
    let a_lt = bit_or(b, neg_side, pos_lt);
    let same_live = bit_and(b, same, not_both_z);
    let same_eq = bit_and(b, same_live, mag_eq);
    let a_eq = bit_or(b, both_z, same_eq);

    let zf = bit_or(b, unordered, a_eq);
    let cf = bit_or(b, unordered, a_lt);
    (zf, unordered, cf)
}

/// backend 上の false 定数。
pub(crate) fn bool_false<B: Backend>(b: &mut B) -> B::B {
    let z16 = b.konst::<W16>(0);
    b.cmp::<W16>(Cmp::Ne, z16, z16)
}

/// FCW の invalid-operation mask が立っているか。
pub(crate) fn x87_ie_masked<B: Backend>(b: &mut B) -> B::B {
    x87_exception_masked(b, 1)
}

/// FCW で例外ビット `bit` に対応する mask が立っているか。
/// x87 の例外フラグ bit0-5 と制御ワードの mask bit0-5 は同じ並び。
pub(crate) fn x87_exception_masked<B: Backend>(b: &mut B, bit: u16) -> B::B {
    let fcw = b.get(fcw_ref());
    let im = b.konst::<W16>(bit);
    let masked_bits = b.and::<W16>(fcw, im);
    let z16 = b.konst::<W16>(0);
    b.cmp::<W16>(Cmp::Ne, masked_bits, z16)
}

/// 例外条件かつ unmasked か。pre-operation exception ではこの値が
/// 真なら destination write や pop を抑止する。
pub(crate) fn x87_unmasked_exception<B: Backend>(b: &mut B, cond: B::B, bit: u16) -> B::B {
    let masked = x87_exception_masked(b, bit);
    let unmasked = bit_not(b, masked);
    bit_and(b, cond, unmasked)
}

/// stack fault 後に命令の通常効果を commit できるか。
/// fault がなければ常に commit し、fault 時は IE masked のときだけ commit する。
pub(crate) fn x87_commit_after_fault<B: Backend>(b: &mut B, fault: B::B) -> B::B {
    let nofault = bit_not(b, fault);
    let masked = x87_ie_masked(b);
    bit_or(b, nofault, masked)
}

/// x87 スタック overflow/underflow の #IS/SF/C1 を立てる。
/// C1 は overflow で 1、underflow で 0。SF は sticky なので
/// 算術 invalid ではここでクリアしない。
pub(crate) fn x87_stack_fault<B: Backend>(b: &mut B, occur: B::B, overflow: bool) {
    x87_exception_flag(b, occur, 1);
    let old = b.get(fsw_ref());
    let z16 = b.konst::<W16>(0);
    let sfv = b.konst::<W16>(1 << 6);
    let sf = b.select::<W16>(occur, sfv, z16);
    let with_sf = b.or::<W16>(old, sf);
    let c1v = b.konst::<W16>(1 << 9);
    let nv = if overflow {
        let c1 = b.select::<W16>(occur, c1v, z16);
        b.or::<W16>(with_sf, c1)
    } else {
        let keep = b.konst::<W16>(!(1u16 << 9));
        let all16 = b.konst::<W16>(0xffff);
        let clear_mask = b.select::<W16>(occur, keep, all16);
        b.and::<W16>(with_sf, clear_mask)
    };
    b.set(fsw_ref(), nv);
}

/// x87 の例外フラグを sticky に立てる。対応する FCW マスクが
/// 外れているときは ES(bit7) と B(bit15) も立てる。#MF は
/// 実行ループ側で次の FP 命令まで遅延配送する。
pub(crate) fn x87_exception_flag<B: Backend>(b: &mut B, occur: B::B, bit: u16) {
    let old = b.get(fsw_ref());
    let z16 = b.konst::<W16>(0);
    let bv = b.konst::<W16>(bit);
    let add = b.select::<W16>(occur, bv, z16);
    let flagged = b.or::<W16>(old, add);
    let cw = b.get(fcw_ref());
    let cb = b.konst::<W16>(bit);
    let masked = b.and::<W16>(cw, cb);
    let masked_nz = b.cmp::<W16>(Cmp::Ne, masked, z16);
    let masked_off = bit_not(b, masked_nz);
    let unmasked = bit_and(b, occur, masked_off);
    let es_b = b.konst::<W16>(0x8080);
    let summary = b.select::<W16>(unmasked, es_b, z16);
    let nv = b.or::<W16>(flagged, summary);
    b.set(fsw_ref(), nv);
}

/// 80 ビット値から x87 tag を求める。戻り値は 00=valid、
/// 01=zero、10=special。empty は値からは求まらず、タグ語だけが持つ。
pub(crate) fn x87_tag_from_value<B: Backend>(
    b: &mut B,
    sig: B::V<W64>,
    exp: B::V<W16>,
) -> B::V<W16> {
    let z64 = b.konst::<W64>(0);
    let e64 = b.zext::<W16, W64>(exp);
    let m7fff = b.konst::<W64>(0x7fff);
    let ef = b.and::<W64>(e64, m7fff);
    let sig_zero = b.cmp::<W64>(Cmp::Eq, sig, z64);
    let exp_zero = b.cmp::<W64>(Cmp::Eq, ef, z64);
    let exp_all = b.cmp::<W64>(Cmp::Eq, ef, m7fff);
    let ib = b.konst::<W64>(1u64 << 63);
    let ibits = b.and::<W64>(sig, ib);
    let int_set = b.cmp::<W64>(Cmp::Ne, ibits, z64);
    let exp_nz = bit_not(b, exp_zero);
    let exp_not_all = bit_not(b, exp_all);
    let exp_norm = bit_and(b, exp_nz, exp_not_all);
    let valid = bit_and(b, exp_norm, int_set);
    let zero = bit_and(b, exp_zero, sig_zero);
    let mut tag = b.konst::<W16>(2);
    let valid_tag = b.konst::<W16>(0);
    tag = b.select::<W16>(valid, valid_tag, tag);
    let zero_tag = b.konst::<W16>(1);
    tag = b.select::<W16>(zero, zero_tag, tag);
    tag
}

/// 物理スロット `slot_sel` の tag を読む。00=valid、01=zero、
/// 10=special、11=empty。
pub(crate) fn x87_read_tag<B: Backend>(b: &mut B, slot_sel: B::V<W16>) -> B::V<W16> {
    let ftw = b.get(ftw_ref());
    let two = b.konst::<W16>(2);
    let shift = b.mul::<W16>(slot_sel, two);
    let shifted = b.shr_l::<W16>(ftw, shift);
    let three = b.konst::<W16>(3);
    b.and::<W16>(shifted, three)
}

/// 物理スロット `slot_sel` の tag を書く。
pub(crate) fn x87_write_tag<B: Backend>(b: &mut B, slot_sel: B::V<W16>, tag: B::V<W16>) {
    let ftw = b.get(ftw_ref());
    let two = b.konst::<W16>(2);
    let shift = b.mul::<W16>(slot_sel, two);
    let three = b.konst::<W16>(3);
    let mask = b.shl::<W16>(three, shift);
    let all = b.konst::<W16>(0xffff);
    let keep = b.xor::<W16>(mask, all);
    let cleared = b.and::<W16>(ftw, keep);
    let clean_tag = b.and::<W16>(tag, three);
    let bits = b.shl::<W16>(clean_tag, shift);
    let nv = b.or::<W16>(cleared, bits);
    b.set(ftw_ref(), nv);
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
fn x87_precision_drop<B: Backend>(b: &mut B) -> (B::V<W64>, B::B) {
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

fn bool_or_select<B: Backend>(b: &mut B, sel: B::B, a: B::B, c: B::B) -> B::B {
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

/// 80 ビット拡張形式として unsupported な encoding か。
/// exponent が非零なら integer bit は 1 でなければならない。
/// これには unnormal に加え、integer bit 0 の pseudo-NaN と
/// pseudo-infinity も含まれる。exponent 0 で integer bit 1 の
/// pseudo-denormal は unsupported ではなく denormal として扱う。
pub(crate) fn x87_unsupported_format<B: Backend>(
    b: &mut B,
    sig: B::V<W64>,
    exp: B::V<W16>,
) -> B::B {
    let zero = b.konst::<W64>(0);
    let mask15 = b.konst::<W64>(0x7fff);
    let int_bit = b.konst::<W64>(1u64 << 63);
    let exp64 = b.zext::<W16, W64>(exp);
    let ea = b.and::<W64>(exp64, mask15);
    let ea_nz = b.cmp::<W64>(Cmp::Ne, ea, zero);
    let ib = b.and::<W64>(sig, int_bit);
    let ib_set = b.cmp::<W64>(Cmp::Ne, ib, zero);
    let ib_clear = bit_not(b, ib_set);
    bit_and(b, ea_nz, ib_clear)
}

/// 2 入力 x87 算術の NaN 選択。返り値は「NaN 入力があるか」、
/// 「SNaN による invalid か」、伝播させる quieted significand、その符号。
/// x87 は SNaN/QNaN が混在すれば QNaN、同種なら significand の大きい方を
/// 選び、SNaN は bit62 を立てて quiet 化する。
pub(crate) struct X87NanSelect<B: Backend> {
    pub(crate) any: B::B,
    pub(crate) snan_invalid: B::B,
    pub(crate) sig: B::V<W64>,
    pub(crate) sign: B::V<W64>,
}

pub(crate) fn x87_nan_select2<B: Backend>(
    b: &mut B,
    sig_a: B::V<W64>,
    exp_a: B::V<W16>,
    sig_b: B::V<W64>,
    exp_b: B::V<W16>,
) -> X87NanSelect<B> {
    let zero = b.konst::<W64>(0);
    let mask15 = b.konst::<W64>(0x7fff);
    let s15 = b.konst::<W64>(15);
    let exp_a64 = b.zext::<W16, W64>(exp_a);
    let exp_b64 = b.zext::<W16, W64>(exp_b);
    let ea = b.and::<W64>(exp_a64, mask15);
    let eb = b.and::<W64>(exp_b64, mask15);
    let sign_a = b.shr_l::<W64>(exp_a64, s15);
    let sign_b = b.shr_l::<W64>(exp_b64, s15);
    let sp_a = b.cmp::<W64>(Cmp::Eq, ea, mask15);
    let sp_b = b.cmp::<W64>(Cmp::Eq, eb, mask15);
    let frac_mask = b.konst::<W64>((1u64 << 63) - 1);
    let fa = b.and::<W64>(sig_a, frac_mask);
    let fb = b.and::<W64>(sig_b, frac_mask);
    let fa_nz = b.cmp::<W64>(Cmp::Ne, fa, zero);
    let fb_nz = b.cmp::<W64>(Cmp::Ne, fb, zero);
    // 正式な NaN では integer bit が 1。integer bit 0 の
    // pseudo-NaN は unsupported format であり NaN 伝播しない。
    let int_bit = b.konst::<W64>(1u64 << 63);
    let ia = b.and::<W64>(sig_a, int_bit);
    let ib = b.and::<W64>(sig_b, int_bit);
    let ia_set = b.cmp::<W64>(Cmp::Ne, ia, zero);
    let ib_set = b.cmp::<W64>(Cmp::Ne, ib, zero);
    let nan_a0 = bit_and(b, sp_a, fa_nz);
    let nan_b0 = bit_and(b, sp_b, fb_nz);
    let nan_a = bit_and(b, nan_a0, ia_set);
    let nan_b = bit_and(b, nan_b0, ib_set);
    let qbit = b.konst::<W64>(1u64 << 62);
    let qa = b.and::<W64>(sig_a, qbit);
    let qb = b.and::<W64>(sig_b, qbit);
    let qa_set = b.cmp::<W64>(Cmp::Ne, qa, zero);
    let qb_set = b.cmp::<W64>(Cmp::Ne, qb, zero);
    let qa_clear = bit_not(b, qa_set);
    let qb_clear = bit_not(b, qb_set);
    let snan_a = bit_and(b, nan_a, qa_clear);
    let snan_b = bit_and(b, nan_b, qb_clear);
    let snan_any = bit_or(b, snan_a, snan_b);
    let both_nan = bit_and(b, nan_a, nan_b);
    let diff_ab = bit_and(b, snan_a, qb_set);
    let diff_ba = bit_and(b, snan_b, qa_set);
    let kinds_differ = bit_or(b, diff_ab, diff_ba);
    // kind が違えば QNaN 側、同じなら significand の大きい側を選ぶ。
    let a_q_when_diff = qa_set;
    let a_ge = b.cmp::<W64>(Cmp::GeU, sig_a, sig_b);
    let pref_a_same = a_ge;
    let pref_a_diff = a_q_when_diff;
    let pref_a_choice = bool_or_select_impl(b, kinds_differ, pref_a_diff, pref_a_same);
    let not_nan_b = bit_not(b, nan_b);
    let only_a = bit_and(b, nan_a, not_nan_b);
    let use_a = bool_or_select_impl(b, both_nan, pref_a_choice, only_a);
    let sig_sel = b.select::<W64>(use_a, sig_a, sig_b);
    let sign_sel = b.select::<W64>(use_a, sign_a, sign_b);
    let sig_quiet = b.or::<W64>(sig_sel, qbit);
    let any = bit_or(b, nan_a, nan_b);
    X87NanSelect {
        any,
        snan_invalid: snan_any,
        sig: sig_quiet,
        sign: sign_sel,
    }
}

/// 比較命令の invalid 条件。ordered 比較では任意の NaN、
/// unordered 比較では SNaN だけが #IA になる。
pub(crate) fn x87_cmp_invalid<B: Backend>(
    b: &mut B,
    sig_a: B::V<W64>,
    exp_a: B::V<W16>,
    sig_b: B::V<W64>,
    exp_b: B::V<W16>,
    ordered: bool,
) -> B::B {
    let sel = x87_nan_select2(b, sig_a, exp_a, sig_b, exp_b);
    let nan_invalid = if ordered { sel.any } else { sel.snan_invalid };
    let unsupported_a = x87_unsupported_format(b, sig_a, exp_a);
    let unsupported_b = x87_unsupported_format(b, sig_b, exp_b);
    let unsupported = bit_or(b, unsupported_a, unsupported_b);
    bit_or(b, nan_invalid, unsupported)
}

/// 算術の pre-operation fault 後に結果 write/pop を行えるか。
/// 算術本体は unmasked fault を `suppress` として返す。
pub(crate) fn x87_arith_result_commit<B: Backend>(b: &mut B, suppress: B::B) -> B::B {
    bit_not(b, suppress)
}

/// invalid を記録したうえで、masked のときだけ比較結果を commit
/// するかを返す。unmasked #IA では C/EFLAGS とスタックを変えない。
pub(crate) fn x87_compare_commit<B: Backend>(b: &mut B, invalid: B::B) -> B::B {
    x87_exception_flag(b, invalid, 1);
    let fcw = b.get(fcw_ref());
    let imask = b.konst::<W16>(1);
    let im = b.and::<W16>(fcw, imask);
    let z16 = b.konst::<W16>(0);
    let masked = b.cmp::<W16>(Cmp::Ne, im, z16);
    let not_invalid = bit_not(b, invalid);
    bit_or(b, not_invalid, masked)
}

fn bool_or_select_impl<B: Backend>(b: &mut B, sel: B::B, a: B::B, c: B::B) -> B::B {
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
