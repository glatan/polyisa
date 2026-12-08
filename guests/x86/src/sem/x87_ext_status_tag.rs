// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 FPU 例外・タグ語・NaN 選択・比較処理である。

use polyisa_sem::{Backend, Cmp, W16, W64};

use super::state::{fcw_ref, fsw_ref, ftw_ref};
use super::x87_ext_round_norm::{bit_and, bit_not, bit_or, bool_or_select_impl};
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
