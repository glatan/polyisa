// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 浮動小数点スタックおよび命令（FLD・FSTP・FILD・FISTP・FADD・FMUL・FSUB・FUCOMI・FLDCW・FNSTCW）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W16, W32, W64};

use super::flags::{FLAG_CF, FLAG_OSZPCA, FLAG_PF, FLAG_ZF, pick};
use super::state::{
    DATA_READ, DATA_WRITE, Gpr, eff_addr, eff_addr32, eflags_ref, fcw_ref, fsw_ref, read64,
    sib_addr_scaled, st_exp_ref, st_sig_ref, top_ref,
};
use super::x87_ext_add::{add_ext, add_ext_nan};
use super::x87_ext_cvt::{
    f32_denormal, f32_to_ext, f64_denormal, f64_to_ext, f80_to_f64, f80_to_i64, i64_to_ext,
};
use super::x87_ext_mul_div::mul_ext;
use super::x87_ext_round_norm::{bit_and, bit_not, bit_or, bool_false};
use super::x87_ext_status_tag::{
    cmp_f80, x87_arith_result_commit, x87_cmp_invalid, x87_commit_after_fault, x87_compare_commit,
    x87_exception_flag, x87_ie_masked, x87_read_tag, x87_stack_fault, x87_tag_from_value,
    x87_write_tag,
};

/// FNSTCW m16 [base] (D9 /7 mod=00)。x87 制御ワードを書く。
pub fn fnstcw_memnd<B: Backend>(b: &mut B, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let v: B::V<W16> = b.get(fcw_ref());
    b.store::<W16>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// FNSTCW m16 [base+disp8] (D9 /7 mod=01)。
pub fn fnstcw_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v: B::V<W16> = b.get(fcw_ref());
    b.store::<W16>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// FNSTCW m16 [base+index*scale+disp8] (D9 /7 SIB mod=01)。seq 0x4d0c17 対応。
pub fn fnstcw_sibd<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, disp: i8) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v: B::V<W16> = b.get(fcw_ref());
    b.store::<W16>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// FNSTCW m16 [base+disp32] (D9 /7 mod=10)。
pub fn fnstcw_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v: B::V<W16> = b.get(fcw_ref());
    b.store::<W16>(addr, v, DATA_WRITE)?;
    Ok(())
}

pub(crate) fn push_f32<B: Backend>(b: &mut B, bits: B::V<W32>) -> Flow<B> {
    let denormal = f32_denormal(b, bits);
    x87_exception_flag(b, denormal, 1 << 1);
    let (sig, exp) = f32_to_ext(b, bits);
    push_ext(b, sig, exp)
}

/// 80 ビット値を x87 スタックへ載せる。TOP を 1 減らしてから書く。
/// 移動先が非空なら stack overflow の #IS/SF/C1 を立てる。masked
/// overflow では QNaN floating-point indefinite を載せ、unmasked では
/// TOP と source operand を変えない。
pub(crate) fn push_ext<B: Backend>(b: &mut B, sig: B::V<W64>, exp_word: B::V<W16>) -> Flow<B> {
    let no_prior_fault = bool_false(b);
    push_ext_with_fault(b, sig, exp_word, no_prior_fault)
}

/// `prior_fault` は push 前の source operand で検出した stack underflow。
/// fault 済みの命令は IE masked のときだけ indefinite を commit し、
/// unmasked では TOP とレジスタを変えない。
pub(crate) fn push_ext_with_fault<B: Backend>(
    b: &mut B,
    sig: B::V<W64>,
    exp_word: B::V<W16>,
    prior_fault: B::B,
) -> Flow<B> {
    let top = b.get(top_ref());
    let one16 = b.konst::<W16>(1);
    let dec = b.sub::<W16>(top, one16);
    let seven = b.konst::<W16>(7);
    let new_top = b.and::<W16>(dec, seven);
    let tag = x87_read_tag(b, new_top);
    let empty_tag = b.konst::<W16>(3);
    let empty = b.cmp::<W16>(Cmp::Eq, tag, empty_tag);
    let overflow = bit_not(b, empty);
    // FLD 系では overflow がなければ C1=0。overflow では
    // x87_stack_fault が直後に C1=1 へ戻す。
    let fsw0 = b.get(fsw_ref());
    let keep_c1 = b.konst::<W16>(!(1u16 << 9));
    let fsw_c1c = b.and::<W16>(fsw0, keep_c1);
    b.set(fsw_ref(), fsw_c1c);
    // source operand の underflow は push 先の占有検査より先に確定する。
    // 両方が重なっても overflow へ格上げしない。
    let no_prior = bit_not(b, prior_fault);
    let overflow_eff = bit_and(b, overflow, no_prior);
    x87_stack_fault(b, overflow_eff, true);

    let fault = bit_or(b, prior_fault, overflow_eff);
    let nofault = bit_not(b, fault);
    let masked = x87_ie_masked(b);
    let write_ok = bit_or(b, nofault, masked);
    let indef_sig = b.konst::<W64>(0xC000_0000_0000_0000);
    let indef_exp = b.konst::<W16>(0xffff);
    let sig_w = b.select::<W64>(fault, indef_sig, sig);
    let exp_w = b.select::<W16>(fault, indef_exp, exp_word);
    b.if_then(write_ok, |b| {
        b.set(top_ref(), new_top);
        write_st(b, new_top, sig_w, exp_w);
        Ok(())
    })?;
    Ok(())
}

/// 符号付き 32 ビット整数を 80 ビットへ伸ばしてスタックへ載せる。
pub(crate) fn push_i32<B: Backend>(b: &mut B, bits: B::V<W32>) -> Flow<B> {
    let s31 = b.konst::<W32>(31);
    let sign = b.shr_l::<W32>(bits, s31);
    let one32 = b.konst::<W32>(1);
    let neg_flag = b.cmp::<W32>(Cmp::Eq, sign, one32);
    let zero32 = b.konst::<W32>(0);
    let neg = b.sub::<W32>(zero32, bits);
    let mag = b.select::<W32>(neg_flag, neg, bits);
    let m31 = b.konst::<W32>(0x7fff_ffff);
    let mag31 = b.and::<W32>(mag, m31);
    let min_bits = b.konst::<W32>(0x8000_0000);
    let is_min = b.cmp::<W32>(Cmp::Eq, bits, min_bits);
    let mag_zero = b.cmp::<W32>(Cmp::Eq, mag31, zero32);
    let mut v = mag31;
    let mut n = zero32;
    for (k, mask) in [
        (16u32, 0x7fff_8000u32),
        (8, 0x7f80_0000),
        (4, 0x7800_0000),
        (2, 0x6000_0000),
        (1, 0x4000_0000),
    ] {
        let m = b.konst::<W32>(mask);
        let high = b.and::<W32>(v, m);
        let empty = b.cmp::<W32>(Cmp::Eq, high, zero32);
        let kk = b.konst::<W32>(k);
        let shifted = b.shl::<W32>(v, kk);
        v = b.select::<W32>(empty, shifted, v);
        let n2 = b.add::<W32>(n, kk);
        n = b.select::<W32>(empty, n2, n);
    }
    let bias = b.konst::<W32>(16413);
    let exp_norm = b.sub::<W32>(bias, n);
    let mfrac = b.konst::<W32>(0x3fff_ffff);
    let frac = b.and::<W32>(v, mfrac);
    let frac64 = b.zext::<W32, W64>(frac);
    let sh33 = b.konst::<W64>(33);
    let frac_sh = b.shl::<W64>(frac64, sh33);
    let int_bit = b.konst::<W64>(1u64 << 63);
    let sig_norm = b.or::<W64>(int_bit, frac_sh);
    let min_exp = b.konst::<W32>(16414);
    let exp_or_min = b.select::<W32>(is_min, min_exp, exp_norm);
    let sig_or_min = b.select::<W64>(is_min, int_bit, sig_norm);
    let exp_if_zero = b.select::<W32>(is_min, min_exp, zero32);
    let zero64 = b.konst::<W64>(0);
    let sig_if_zero = b.select::<W64>(is_min, int_bit, zero64);
    let exp_final = b.select::<W32>(mag_zero, exp_if_zero, exp_or_min);
    let sig_final = b.select::<W64>(mag_zero, sig_if_zero, sig_or_min);
    let s15 = b.konst::<W32>(15);
    let sign_bit = b.shl::<W32>(sign, s15);
    let exp_word32 = b.or::<W32>(exp_final, sign_bit);
    let exp_word: B::V<W16> = b.trunc::<W32, W16>(exp_word32);
    push_ext(b, sig_final, exp_word)
}

/// 符号付き 64 ビット整数をスタックへ載せる。
pub(crate) fn push_i64<B: Backend>(b: &mut B, bits: B::V<W64>) -> Flow<B> {
    let (sig, exp) = i64_to_ext(b, bits);
    push_ext(b, sig, exp)
}

/// 倍精度を 80 ビットへ伸ばしてスタックへ載せる。
pub(crate) fn push_f64<B: Backend>(b: &mut B, bits: B::V<W64>) -> Flow<B> {
    let denormal = f64_denormal(b, bits);
    x87_exception_flag(b, denormal, 1 << 1);
    let (sig, exp) = f64_to_ext(b, bits);
    push_ext(b, sig, exp)
}

/// FLDS [RIP+disp32] (D9 /0 mod=00 rm=101)。seq 0x402335 対応。
pub fn fld_m32_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let bits: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    push_f32(b, bits)
}

/// FMUL m32 [RIP+disp32] (D8 /1 mod=00 rm=101)。ST(0) に単精度を掛ける。seq 0x4d0bf4 対応。
pub fn fmul_m32_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    fmul_m32_at(b, addr)
}

/// FMUL m32 [disp32] (D8 /1 mod=00 rm=101、32ビット)。
pub fn fmul_m32_abs<B: Backend>(b: &mut B, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    fmul_m32_at(b, addr)
}

pub(crate) fn fmul_m32_at<B: Backend>(b: &mut B, addr: B::V<W64>) -> Flow<B> {
    let top = b.get(top_ref());
    let (sig0, exp0, fault) = read_st_source(b, top);
    let commit_fault = x87_commit_after_fault(b, fault);
    b.if_then(commit_fault, |b| {
        let indef_sig = b.konst::<W64>(0xC000_0000_0000_0000);
        let indef_exp = b.konst::<W16>(0xffff);
        b.if_then_else(
            fault,
            |b| {
                write_st(b, top, indef_sig, indef_exp);
                Ok(())
            },
            |b| {
                let bits: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
                let denormal = f32_denormal(b, bits);
                x87_exception_flag(b, denormal, 1 << 1);
                let (sig_m, exp_m) = f32_to_ext(b, bits);
                let (sig_p, exp_p, invalid) = mul_ext(b, sig0, exp0, sig_m, exp_m);
                let commit = x87_arith_result_commit(b, invalid);
                b.if_then(commit, |b| {
                    write_st(b, top, sig_p, exp_p);
                    Ok(())
                })
            },
        )
    })
}

/// FLDL [base] (DD /0 mod=00)。seq 0x4d0723 の fldl (%rax)。
pub fn fld_m64_memnd<B: Backend>(b: &mut B, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let bits: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    push_f64(b, bits)
}

/// FLDL [base+index*scale] (DD /0 SIB mod=00)。index なしの (%rsp) は memnd 側。
pub fn fld_m64_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let bits: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    push_f64(b, bits)
}

/// FSTP m80 の共通処理。source empty の masked response は
/// floating-point indefinite を書いて pop し、unmasked では書かず pop しない。
pub(crate) fn fstp_m80_at<B: Backend>(b: &mut B, addr: B::V<W64>) -> Flow<B> {
    let top = b.get(top_ref());
    let (sig, exp, fault) = read_st_source(b, top);
    let commit = x87_commit_after_fault(b, fault);
    b.if_then(commit, |b| {
        b.store::<W64>(addr, sig, DATA_WRITE)?;
        let eight = b.konst::<W64>(8);
        let exp_addr = b.add::<W64>(addr, eight);
        b.store::<W16>(exp_addr, exp, DATA_WRITE)?;
        pop_st(b, top)
    })
}

/// FSTP m80 [base] (DB /7 mod=00)。仮数 8 バイトと指数 2 バイトを書いて捨てる。seq 0x4d0725 対応。
pub fn fstp_m80_memnd<B: Backend>(b: &mut B, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    fstp_m80_at(b, addr)
}

/// FSTP m80 [base+index*scale] (DB /7 SIB mod=00)。seq 0x4d0869 の (%rsp) は no_index 側。
pub fn fstp_m80_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    fstp_m80_at(b, addr)
}

/// FSTP m80 [base+disp32] (DB /7 SIB mod=10, no_index)。seq 0x4d0874 対応。
pub fn fstp_m80_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    fstp_m80_at(b, addr)
}

/// FSTP m80 [base+index*scale+disp32] (DB /7 SIB mod=10)。
pub fn fstp_m80_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    fstp_m80_at(b, addr)
}

/// FSTP m80 [base+disp8] (DB /7 SIB mod=01, no_index)。seq 0x4d74d7 対応。
pub fn fstp_m80_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    fstp_m80_at(b, addr)
}

/// FSTP m80 [base+index*scale+disp8] (DB /7 SIB mod=01)。
pub fn fstp_m80_sibd<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, disp: i8) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    fstp_m80_at(b, addr)
}

/// FLD m80 [base+disp32] (DB /5 SIB mod=10, no_index)。seq 0x4d0853 対応。
pub fn fld_m80_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let sig: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let eight = b.konst::<W64>(8);
    let exp_addr = b.add::<W64>(addr, eight);
    let exp: B::V<W16> = b.load::<W16>(exp_addr, DATA_READ)?;
    push_ext(b, sig, exp)
}

/// FLD m80 [base+index*scale+disp32] (DB /5 SIB mod=10)。
pub fn fld_m80_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let sig: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let eight = b.konst::<W64>(8);
    let exp_addr = b.add::<W64>(addr, eight);
    let exp: B::V<W16> = b.load::<W16>(exp_addr, DATA_READ)?;
    push_ext(b, sig, exp)
}

/// FLD m80 [RIP+disp32] (DB /5 mod=00 rm=5)。10 バイトを載せる。dd 0x4d0e58 対応。
pub fn fld_m80_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let sig: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let eight = b.konst::<W64>(8);
    let exp_addr = b.add::<W64>(addr, eight);
    let exp: B::V<W16> = b.load::<W16>(exp_addr, DATA_READ)?;
    push_ext(b, sig, exp)
}

/// FLD m80 [disp32] (DB /5 mod=00 rm=5、32ビット)。
pub fn fld_m80_abs<B: Backend>(b: &mut B, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let sig: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let eight = b.konst::<W64>(8);
    let exp_addr = b.add::<W64>(addr, eight);
    let exp: B::V<W16> = b.load::<W16>(exp_addr, DATA_READ)?;
    push_ext(b, sig, exp)
}

/// FLD m80 [base] (DB /5 SIB mod=00, no_index)。seq 0x4d74d4 対応。
pub fn fld_m80_memnd<B: Backend>(b: &mut B, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let sig: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let eight = b.konst::<W64>(8);
    let exp_addr = b.add::<W64>(addr, eight);
    let exp: B::V<W16> = b.load::<W16>(exp_addr, DATA_READ)?;
    push_ext(b, sig, exp)
}

/// FLD m80 [base+index*scale] (DB /5 SIB mod=00)。
pub fn fld_m80_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let sig: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let eight = b.konst::<W64>(8);
    let exp_addr = b.add::<W64>(addr, eight);
    let exp: B::V<W16> = b.load::<W16>(exp_addr, DATA_READ)?;
    push_ext(b, sig, exp)
}

/// FLD m80 [base+disp8] (DB /5 SIB mod=01, no_index)。seq 0x4d7466 対応。
pub fn fld_m80_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let sig: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let eight = b.konst::<W64>(8);
    let exp_addr = b.add::<W64>(addr, eight);
    let exp: B::V<W16> = b.load::<W16>(exp_addr, DATA_READ)?;
    push_ext(b, sig, exp)
}

/// FLD m80 [base+index*scale+disp8] (DB /5 SIB mod=01)。
pub fn fld_m80_sibd<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, disp: i8) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let sig: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let eight = b.konst::<W64>(8);
    let exp_addr = b.add::<W64>(addr, eight);
    let exp: B::V<W16> = b.load::<W16>(exp_addr, DATA_READ)?;
    push_ext(b, sig, exp)
}

/// FLDZ (D9 EE)。+0 を載せる。seq 0x4d097f 対応。
pub fn fldz<B: Backend>(b: &mut B) -> Flow<B> {
    let sig = b.konst::<W64>(0);
    let exp = b.konst::<W16>(0);
    push_ext(b, sig, exp)
}

/// FXCH ST(i) (D9 C8+i)。ST(0) と ST(i) を入れ替える。seq 0x4d0981 対応。
pub fn fxch_st<B: Backend>(b: &mut B, i: u8) -> Flow<B> {
    let top = b.get(top_ref());
    let (sig0, exp0, fault0) = read_st_source(b, top);
    let ii = b.konst::<W16>(i as u16);
    let summed = b.add::<W16>(top, ii);
    let seven = b.konst::<W16>(7);
    let src = b.and::<W16>(summed, seven);
    let (sig1, exp1, fault1) = read_st_source(b, src);
    let fault = bit_or(b, fault0, fault1);
    let commit = x87_commit_after_fault(b, fault);
    let tag0 = x87_read_tag(b, top);
    let tag1 = x87_read_tag(b, src);
    let special = b.konst::<W16>(2);
    let eff_tag0 = b.select::<W16>(fault0, special, tag0);
    let eff_tag1 = b.select::<W16>(fault1, special, tag1);
    // FXCH は成功時に C1=0。underflow では x87_stack_fault が
    // すでに C1=0 へしているが、通常の交換でも同じ規則にする。
    let old_fsw: B::V<W16> = b.get(fsw_ref());
    let keep_c1 = b.konst::<W16>(!(1u16 << 9));
    let fsw_c1c = b.and::<W16>(old_fsw, keep_c1);
    b.set(fsw_ref(), fsw_c1c);
    b.if_then(commit, |b| {
        for slot in 0..8 {
            let idx = b.konst::<W16>(slot as u16);
            let hit_top = b.cmp::<W16>(Cmp::Eq, top, idx);
            let hit_src = b.cmp::<W16>(Cmp::Eq, src, idx);
            let old_sig = b.get(st_sig_ref(slot));
            let old_exp = b.get(st_exp_ref(slot));
            let sig_top = b.select::<W64>(hit_top, sig1, old_sig);
            let exp_top = b.select::<W16>(hit_top, exp1, old_exp);
            let new_sig = b.select::<W64>(hit_src, sig0, sig_top);
            let new_exp = b.select::<W16>(hit_src, exp0, exp_top);
            b.set(st_sig_ref(slot), new_sig);
            b.set(st_exp_ref(slot), new_exp);
        }
        x87_write_tag(b, top, eff_tag1);
        x87_write_tag(b, src, eff_tag0);
        Ok(())
    })
}

/// FUCOMI ST(0), ST(i) (DB E8+i)。比較結果を EFLAGS に書き、スタックは戻さない。seq 0x4d0983 対応。
pub fn fucomi_st<B: Backend>(b: &mut B, i: u8) -> Flow<B> {
    fucomi_impl(b, i, false, false)
}

/// FCOMI ST(0), ST(i)。FUCOMI と違い QNaN でも #IA になる。
pub fn fcomi_st<B: Backend>(b: &mut B, i: u8) -> Flow<B> {
    fucomi_impl(b, i, false, true)
}

fn fucomi_impl<B: Backend>(b: &mut B, i: u8, pop: bool, ordered: bool) -> Flow<B> {
    let top = b.get(top_ref());
    let (sig0, exp0, fault0) = read_st_source(b, top);
    let ii = b.konst::<W16>(i as u16);
    let summed = b.add::<W16>(top, ii);
    let seven = b.konst::<W16>(7);
    let src = b.and::<W16>(summed, seven);
    let (sig1, exp1, fault1) = read_st_source(b, src);
    let fault = bit_or(b, fault0, fault1);
    let invalid = x87_cmp_invalid(b, sig0, exp0, sig1, exp1, ordered);
    let invalid_commit = x87_compare_commit(b, invalid);
    let fault_commit = x87_commit_after_fault(b, fault);
    let commit = bit_and(b, fault_commit, invalid_commit);
    b.if_then(commit, |b| {
        let (zf0, pf0, cf0) = cmp_f80(b, sig0, exp0, sig1, exp1);
        let zf = bit_or(b, zf0, invalid);
        let pf = bit_or(b, pf0, invalid);
        let cf = bit_or(b, cf0, invalid);
        let old = b.get(eflags_ref());
        let clear_mask = b.konst::<W32>(!FLAG_OSZPCA);
        let cleared = b.and::<W32>(old, clear_mask);
        let zf_bit = pick(b, zf, FLAG_ZF);
        let pf_bit = pick(b, pf, FLAG_PF);
        let cf_bit = pick(b, cf, FLAG_CF);
        let with_zf = b.or::<W32>(cleared, zf_bit);
        let with_pf = b.or::<W32>(with_zf, pf_bit);
        let flags = b.or::<W32>(with_pf, cf_bit);
        b.set(eflags_ref(), flags);
        if pop {
            pop_st(b, top)?;
        }
        Ok(())
    })
}

/// FUCOMIP ST(0), ST(i) (DF E8+i)。比較のあと先頭の段を捨てる。dd 0x4d0ea6 対応。
pub fn fucomip_st<B: Backend>(b: &mut B, i: u8) -> Flow<B> {
    fucomi_impl(b, i, true, false)
}

/// FLD ST(i) (D9 C0+i)。ST(i) の複製を載せる。元の段は残す。seq 0x4d0867 対応。
pub fn fld_st<B: Backend>(b: &mut B, i: u8) -> Flow<B> {
    let top = b.get(top_ref());
    let ii = b.konst::<W16>(i as u16);
    let summed = b.add::<W16>(top, ii);
    let seven = b.konst::<W16>(7);
    let src = b.and::<W16>(summed, seven);
    let (sig, exp, fault) = read_st_source(b, src);
    push_ext_with_fault(b, sig, exp, fault)
}

/// FLDS [disp32] (D9 /0 mod=00 rm=101、32ビット)。
pub fn fld_m32_abs<B: Backend>(b: &mut B, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let bits: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    push_f32(b, bits)
}

/// FILD m32 [base+disp8] (DB /0 SIB mod=01, no_index)。seq 0x4018bc 対応。
pub fn fild_m32_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let bits: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    push_i32(b, bits)
}

/// FILD m32 [base+index*scale+disp8] (DB /0 SIB mod=01)。
pub fn fild_m32_sibd<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, disp: i8) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let bits: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    push_i32(b, bits)
}

/// FILD m64 [base] (DF /5 SIB mod=00, no_index)。seq 0x4018c4 対応。
pub fn fild_m64_memnd<B: Backend>(b: &mut B, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let bits: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    push_i64(b, bits)
}

/// FILD m64 [base+index*scale] (DF /5 SIB mod=00)。
pub fn fild_m64_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let bits: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    push_i64(b, bits)
}

/// FILD m64 [base+disp8] (DF /5 SIB mod=01, no_index)。seq 0x4d0c4d 対応。
pub fn fild_m64_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let bits: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    push_i64(b, bits)
}

/// FILD m64 [base+index*scale+disp8] (DF /5 SIB mod=01)。
pub fn fild_m64_sibd<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, disp: i8) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let bits: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    push_i64(b, bits)
}

/// FSTP ST(i) (DD D8+i)。ST(0) を ST(i) へ写してからスタックを一つ捨てる。seq 0x4024ee 対応。
pub fn fstp_st<B: Backend>(b: &mut B, i: u8) -> Flow<B> {
    let top = b.get(top_ref());
    let ii = b.konst::<W16>(i as u16);
    let summed = b.add::<W16>(top, ii);
    let seven = b.konst::<W16>(7);
    let dst = b.and::<W16>(summed, seven);
    let (sig, exp, fault) = read_st_source(b, top);
    let commit = x87_commit_after_fault(b, fault);
    b.if_then(commit, |b| {
        write_st(b, dst, sig, exp);
        pop_st(b, top)
    })
}

/// x87 レジスタを source operand として読む。empty なら #IS/SF/C1=0 を立て、
/// masked response 用に QNaN floating-point indefinite へ置き換える。
/// raw state save や FXAM には使わない。
pub(crate) fn read_st_source<B: Backend>(
    b: &mut B,
    slot: B::V<W16>,
) -> (B::V<W64>, B::V<W16>, B::B) {
    let (sig, exp) = read_st(b, slot);
    let tag = x87_read_tag(b, slot);
    let empty_tag = b.konst::<W16>(3);
    let empty = b.cmp::<W16>(Cmp::Eq, tag, empty_tag);
    x87_stack_fault(b, empty, false);
    let indef_sig = b.konst::<W64>(0xC000_0000_0000_0000);
    let indef_exp = b.konst::<W16>(0xffff);
    let sig_v = b.select::<W64>(empty, indef_sig, sig);
    let exp_v = b.select::<W16>(empty, indef_exp, exp);
    (sig_v, exp_v, empty)
}

pub(crate) fn read_st<B: Backend>(b: &mut B, slot_sel: B::V<W16>) -> (B::V<W64>, B::V<W16>) {
    let mut sig = b.konst::<W64>(0);
    let mut exp = b.konst::<W16>(0);
    for slot in 0..8 {
        let idx = b.konst::<W16>(slot as u16);
        let hit = b.cmp::<W16>(Cmp::Eq, slot_sel, idx);
        let got_sig = b.get(st_sig_ref(slot));
        let got_exp = b.get(st_exp_ref(slot));
        sig = b.select::<W64>(hit, got_sig, sig);
        exp = b.select::<W16>(hit, got_exp, exp);
    }
    (sig, exp)
}

/// ST(slot_sel) のデータビットだけを書く。タグは変えない。
pub(crate) fn write_st_data<B: Backend>(
    b: &mut B,
    slot_sel: B::V<W16>,
    sig: B::V<W64>,
    exp: B::V<W16>,
) {
    for slot in 0..8 {
        let idx = b.konst::<W16>(slot as u16);
        let hit = b.cmp::<W16>(Cmp::Eq, slot_sel, idx);
        let old_sig = b.get(st_sig_ref(slot));
        let old_exp = b.get(st_exp_ref(slot));
        let new_sig = b.select::<W64>(hit, sig, old_sig);
        let new_exp = b.select::<W16>(hit, exp, old_exp);
        b.set(st_sig_ref(slot), new_sig);
        b.set(st_exp_ref(slot), new_exp);
    }
}

/// ST(slot_sel) に 80 ビット値を書き、値から非空タグを再計算する。
pub(crate) fn write_st<B: Backend>(b: &mut B, slot_sel: B::V<W16>, sig: B::V<W64>, exp: B::V<W16>) {
    write_st_data(b, slot_sel, sig, exp);
    let tag = x87_tag_from_value(b, sig, exp);
    x87_write_tag(b, slot_sel, tag);
}

/// FADD ST(0), ST(i) (D8 C0+i)。ST(0) に和を書き、スタックは戻さない。seq 0x4d097d 対応。
pub fn fadd_st<B: Backend>(b: &mut B, i: u8) -> Flow<B> {
    let top = b.get(top_ref());
    let (sig0, exp0, fault0) = read_st_source(b, top);
    let ii = b.konst::<W16>(i as u16);
    let summed = b.add::<W16>(top, ii);
    let seven = b.konst::<W16>(7);
    let src = b.and::<W16>(summed, seven);
    let (sig1, exp1, fault1) = read_st_source(b, src);
    let fault = bit_or(b, fault0, fault1);
    let commit_fault = x87_commit_after_fault(b, fault);
    b.if_then(commit_fault, |b| {
        let indef_sig = b.konst::<W64>(0xC000_0000_0000_0000);
        let indef_exp = b.konst::<W16>(0xffff);
        b.if_then_else(
            fault,
            |b| {
                write_st(b, top, indef_sig, indef_exp);
                Ok(())
            },
            |b| {
                let (sig_s, exp_s, invalid) = add_ext(b, sig0, exp0, sig1, exp1);
                let commit = x87_arith_result_commit(b, invalid);
                b.if_then(commit, |b| {
                    write_st(b, top, sig_s, exp_s);
                    Ok(())
                })
            },
        )
    })
}

/// FMULP ST(i), ST(0) (DE C8+i)。ST(i) に積を書いてからスタックを一つ捨てる。seq 0x4018c7 対応。
pub fn fmulp_st<B: Backend>(b: &mut B, i: u8) -> Flow<B> {
    let top = b.get(top_ref());
    let (sig0, exp0, fault0) = read_st_source(b, top);
    let ii = b.konst::<W16>(i as u16);
    let summed = b.add::<W16>(top, ii);
    let seven = b.konst::<W16>(7);
    let dst = b.and::<W16>(summed, seven);
    let (sig1, exp1, fault1) = read_st_source(b, dst);
    let fault = bit_or(b, fault0, fault1);
    let commit_fault = x87_commit_after_fault(b, fault);
    b.if_then(commit_fault, |b| {
        let indef_sig = b.konst::<W64>(0xC000_0000_0000_0000);
        let indef_exp = b.konst::<W16>(0xffff);
        b.if_then_else(
            fault,
            |b| {
                write_st(b, dst, indef_sig, indef_exp);
                pop_st(b, top)
            },
            |b| {
                let (sig_p, exp_p, invalid) = mul_ext(b, sig0, exp0, sig1, exp1);
                let commit = x87_arith_result_commit(b, invalid);
                b.if_then(commit, |b| {
                    write_st(b, dst, sig_p, exp_p);
                    pop_st(b, top)
                })
            },
        )
    })
}

/// FSUBP ST(i), ST(0) (DE E8+i)。ST(i) から ST(0) を引いて書き、スタックを一つ捨てる。seq 0x4d0c51 対応。
pub fn fsubp_st<B: Backend>(b: &mut B, i: u8) -> Flow<B> {
    let top = b.get(top_ref());
    let (sig0, exp0, fault0) = read_st_source(b, top);
    let ii = b.konst::<W16>(i as u16);
    let summed = b.add::<W16>(top, ii);
    let seven = b.konst::<W16>(7);
    let dst = b.and::<W16>(summed, seven);
    let (sig1, exp1, fault1) = read_st_source(b, dst);
    let fault = bit_or(b, fault0, fault1);
    let commit_fault = x87_commit_after_fault(b, fault);
    b.if_then(commit_fault, |b| {
        let indef_sig = b.konst::<W64>(0xC000_0000_0000_0000);
        let indef_exp = b.konst::<W16>(0xffff);
        b.if_then_else(
            fault,
            |b| {
                write_st(b, dst, indef_sig, indef_exp);
                pop_st(b, top)
            },
            |b| {
                let sign_mask = b.konst::<W16>(0x8000);
                let neg_exp0 = b.xor::<W16>(exp0, sign_mask);
                let (sig_d, exp_d, invalid) =
                    add_ext_nan(b, sig1, exp1, sig0, neg_exp0, exp1, exp0);
                let commit = x87_arith_result_commit(b, invalid);
                b.if_then(commit, |b| {
                    write_st(b, dst, sig_d, exp_d);
                    pop_st(b, top)
                })
            },
        )
    })
}
/// FISTP m64。整数を書いてから ST(0) を捨てる。
pub(crate) fn fistp_m64_at<B: Backend>(b: &mut B, addr: B::V<W64>) -> Flow<B> {
    let top = b.get(top_ref());
    let (sig, exp, fault) = read_st_source(b, top);
    let commit = x87_commit_after_fault(b, fault);
    b.if_then(commit, |b| {
        let indef = b.konst::<W64>(1u64 << 63);
        let bits0 = f80_to_i64(b, sig, exp);
        let bits = b.select::<W64>(fault, indef, bits0);
        b.store::<W64>(addr, bits, DATA_WRITE)?;
        pop_st(b, top)
    })
}

/// FISTP m64 [base+disp8] (DF /7 SIB mod=01, no_index)。seq 0x4d0c31 対応。
pub fn fistp_m64_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    fistp_m64_at(b, addr)
}

/// FISTP m64 [base+index*scale+disp8] (DF /7 SIB mod=01)。
pub fn fistp_m64_sibd<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, disp: i8) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    fistp_m64_at(b, addr)
}

pub(crate) fn pop_st<B: Backend>(b: &mut B, top: B::V<W16>) -> Flow<B> {
    let empty = b.konst::<W16>(3);
    x87_write_tag(b, top, empty);
    let one = b.konst::<W16>(1);
    let inc = b.add::<W16>(top, one);
    let seven = b.konst::<W16>(7);
    let new_top = b.and::<W16>(inc, seven);
    b.set(top_ref(), new_top);
    Ok(())
}

/// FSTP m64 の共通処理。empty source の masked response は
/// indefinite NaN を変換して書き、unmasked では書かず pop しない。
pub(crate) fn fstp_m64_at<B: Backend>(b: &mut B, addr: B::V<W64>) -> Flow<B> {
    let top = b.get(top_ref());
    let (sig, exp, fault) = read_st_source(b, top);
    let commit = x87_commit_after_fault(b, fault);
    b.if_then(commit, |b| {
        let bits = f80_to_f64(b, sig, exp);
        b.store::<W64>(addr, bits, DATA_WRITE)?;
        pop_st(b, top)
    })
}

/// FSTP m64 [base+disp8] (DD /3 SIB mod=01, no_index)。seq 0x4d3169 対応。
pub fn fstp_m64_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    fstp_m64_at(b, addr)
}

/// FSTP m64 [base+index*scale+disp8] (DD /3 SIB mod=01)。
pub fn fstp_m64_sibd<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, disp: i8) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    fstp_m64_at(b, addr)
}

/// FLDCW m16 [base] (D9 /5 mod=00)。x87 制御ワードを読む。
pub fn fldcw_memnd<B: Backend>(b: &mut B, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let v: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    b.set(fcw_ref(), v);
    Ok(())
}

/// FLDCW m16 [base+disp8] (D9 /5 mod=01)。
pub fn fldcw_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    b.set(fcw_ref(), v);
    Ok(())
}

/// FLDCW m16 [base+index*scale+disp8] (D9 /5 SIB mod=01)。seq 0x4d0c2d 対応。
pub fn fldcw_sibd<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, disp: i8) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    b.set(fcw_ref(), v);
    Ok(())
}

/// FLDCW m16 [base+disp32] (D9 /5 mod=10)。
pub fn fldcw_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    b.set(fcw_ref(), v);
    Ok(())
}
