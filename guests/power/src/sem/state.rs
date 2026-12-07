// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Power（ppc64）の状態参照・CR/XER・GPR/FPR/VSR・ビット補助関数である。

use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{
    Backend, Cmp, ExceptionKind, Flow, GuestException, StateRef, W16, W32, W64, W128,
};

use crate::CpuState;

/// 汎用レジスタ番号。`r0` の「値 0」規約は各エントリ側で扱う。
pub struct Gpr(pub u8);
/// VSR 番号（0–63）。FPR・VR の別名もこの指し方で書く。
pub struct Vsr(pub u8);

impl Gpr {
    #[must_use]
    pub const fn state(self) -> StateRef<W64> {
        StateRef::from_offset(core::mem::offset_of!(CpuState, r) + self.0 as usize * 8)
    }
}

impl Vsr {
    #[must_use]
    pub const fn state(self) -> StateRef<W128> {
        StateRef::from_offset(core::mem::offset_of!(CpuState, vsr) + self.0 as usize * 16)
    }
}

/// 条件レジスタ。
#[must_use]
pub const fn cr_ref() -> StateRef<W64> {
    StateRef::from_offset(core::mem::offset_of!(CpuState, cr))
}
/// XER（SO/OV/CA）。
#[must_use]
pub const fn xer_ref() -> StateRef<W64> {
    StateRef::from_offset(core::mem::offset_of!(CpuState, xer))
}
/// リンクレジスタ。
#[must_use]
pub const fn lr_ref() -> StateRef<W64> {
    StateRef::from_offset(core::mem::offset_of!(CpuState, lr))
}
/// カウントレジスタ。
#[must_use]
pub const fn ctr_ref() -> StateRef<W64> {
    StateRef::from_offset(core::mem::offset_of!(CpuState, ctr))
}
/// FPSCR。
#[must_use]
pub const fn fpscr_ref() -> StateRef<W64> {
    StateRef::from_offset(core::mem::offset_of!(CpuState, fpscr))
}
/// PVR（SPR 287）。
#[must_use]
pub const fn pvr_ref() -> StateRef<W64> {
    StateRef::from_offset(core::mem::offset_of!(CpuState, pvr))
}
/// タイムベース相当のカウンタ。
#[must_use]
pub const fn tb_ref() -> StateRef<W64> {
    StateRef::from_offset(core::mem::offset_of!(CpuState, tb))
}
/// スタックポインタ（r1）。
#[must_use]
pub const fn sp_ref() -> StateRef<W64> {
    Gpr(1).state()
}

pub(super) const XER_SO: u64 = 1 << 31;
pub(super) const XER_OV: u64 = 1 << 30;
pub(super) const XER_CA: u64 = 1 << 29;

pub(super) const CR_LT: u64 = 0x8;
pub(super) const CR_GT: u64 = 0x4;
pub(super) const CR_EQ: u64 = 0x2;
pub(super) const CR_SO: u64 = 0x1;

pub(super) const fn data_acc(le: bool, read: bool) -> Access {
    Access {
        endian: if le { Endian::Le } else { Endian::Be },
        align: Align::Unaligned,
        kind: if read {
            AccessKind::DataRead
        } else {
            AccessKind::DataWrite
        },
    }
}

pub(super) fn unimp<B: Backend>(b: &mut B, code: u64) -> Flow<B> {
    Err(b.raise(GuestException {
        kind: ExceptionKind::Undefined,
        code,
        addr: None,
        in_delay_slot: false,
    }))
}

pub(super) fn g<B: Backend>(b: &mut B, i: u8) -> B::V<W64> {
    b.get(Gpr(i).state())
}

/// r0 はコンテキストによって値 0 を読む。
pub(super) fn ra<B: Backend>(b: &mut B, i: u8) -> B::V<W64> {
    if i == 0 { k(b, 0) } else { g(b, i) }
}

pub(super) fn s<B: Backend>(b: &mut B, i: u8, v: B::V<W64>) {
    b.set(Gpr(i).state(), v);
}

pub(super) fn k<B: Backend>(b: &mut B, v: u64) -> B::V<W64> {
    b.konst::<W64>(v)
}

pub(super) fn k32<B: Backend>(b: &mut B, v: u32) -> B::V<W32> {
    b.konst::<W32>(v)
}

pub(super) fn k128<B: Backend>(b: &mut B, v: u128) -> B::V<W128> {
    b.konst::<W128>(v)
}

pub(super) fn zero_b<B: Backend>(b: &mut B) -> B::B {
    let t = k(b, 0);
    let z = k(b, 0);
    b.cmp(Cmp::Ne, t, z)
}

pub(super) fn bnot<B: Backend>(b: &mut B, c: B::B) -> B::B {
    let t = k(b, 1);
    let z = k(b, 0);
    let v = b.select(c, z, t);
    b.cmp(Cmp::Ne, v, z)
}

pub(super) fn band<B: Backend>(b: &mut B, x: B::B, y: B::B) -> B::B {
    let t = k(b, 1);
    let z = k(b, 0);
    let sy = b.select(y, t, z);
    let v = b.select(x, sy, z);
    b.cmp(Cmp::Ne, v, z)
}

pub(super) fn bor<B: Backend>(b: &mut B, x: B::B, y: B::B) -> B::B {
    let t = k(b, 1);
    let z = k(b, 0);
    let sy = b.select(y, t, z);
    let v = b.select(x, t, sy);
    b.cmp(Cmp::Ne, v, z)
}

pub(super) fn bsel64<B: Backend>(b: &mut B, c: B::B, t: u64, f: u64) -> B::V<W64> {
    let tv = k(b, t);
    let fv = k(b, f);
    b.select(c, tv, fv)
}

/// B を選ぶ select（B::B 上の二選択）。
pub(super) fn bsel_b<B: Backend>(b: &mut B, c: B::B, t: B::B, f: B::B) -> B::B {
    let tv = {
        let one = k(b, 1);
        let zero = k(b, 0);
        b.select(t, one, zero)
    };
    let fv = {
        let one = k(b, 1);
        let zero = k(b, 0);
        b.select(f, one, zero)
    };
    let v = b.select(c, tv, fv);
    let z = k(b, 0);
    b.cmp(Cmp::Ne, v, z)
}

// ---------------- CR/XER ----------------

/// CR フィールド i（0–7）の 4 ビット。
pub(super) fn crf<B: Backend>(b: &mut B, i: u8) -> B::V<W64> {
    let sh = k(b, 28 - 4 * u64::from(i.min(7)));
    let cr = b.get(cr_ref());
    let v = b.shr_l(cr, sh);
    let __h0 = k(b, 0xf);
    b.and(v, __h0)
}

pub(super) fn set_crf<B: Backend>(b: &mut B, i: u8, v: B::V<W64>) {
    let sh = 28 - 4 * u64::from(i.min(7));
    let cr = b.get(cr_ref());
    let __h1 = k(b, !(0xfu64 << sh));
    let keep = b.and(cr, __h1);
    let __h2 = k(b, 0xf);
    let bits = b.and(v, __h2);
    let __h3 = k(b, sh);
    let put = b.shl(bits, __h3);
    let __h4 = b.or(keep, put);
    b.set(cr_ref(), __h4);
}

/// CR ビット bi（IBM 0–31）を B 値で読む。
pub(super) fn cr_bit<B: Backend>(b: &mut B, bi: u8) -> B::B {
    let sh = k(b, 31 - u64::from(bi.min(31)));
    let cr = b.get(cr_ref());
    let v = b.shr_l(cr, sh);
    let __h5 = k(b, 1);
    let bit = b.and(v, __h5);
    let __h6 = k(b, 0);
    b.cmp(Cmp::Ne, bit, __h6)
}

pub(super) fn set_cr_bit<B: Backend>(b: &mut B, bi: u8, v: B::V<W64>) {
    let sh = 31 - u64::from(bi.min(31));
    let cr = b.get(cr_ref());
    let __h7 = k(b, !(1u64 << sh));
    let keep = b.and(cr, __h7);
    let __h8 = k(b, 1);
    let bit = b.and(v, __h8);
    let __h9 = k(b, sh);
    let put = b.shl(bit, __h9);
    let __h10 = b.or(keep, put);
    b.set(cr_ref(), __h10);
}

pub(super) fn xer_so<B: Backend>(b: &mut B) -> B::V<W64> {
    let x = b.get(xer_ref());
    let __h11 = k(b, 31);
    let v = b.shr_l(x, __h11);
    let __h12 = k(b, 1);
    b.and(v, __h12)
}

/// 結果の符号で CR0 を記録（Rc 命令）。SO は XER.SO。
pub(super) fn record_cr0<B: Backend>(b: &mut B, v: B::V<W64>) {
    let zero = k(b, 0);
    let lt = b.cmp(Cmp::LtS, v, zero);
    let eq = b.cmp(Cmp::Eq, v, zero);
    let ltf = bsel64(b, lt, CR_LT, 0);
    let __h14 = k(b, CR_GT);
    let __h13 = k(b, CR_EQ);
    let eqf = b.select(eq, __h13, __h14);
    let f1 = b.or(ltf, eqf);
    let __h15 = xer_so(b);
    let f = b.or(f1, __h15);
    set_crf(b, 0, f);
}

/// 比較。l=false は 32 ビット（符号なし比較は zext、符号ありは sext で
/// 揃えてから 64 ビットの演算に乗せる）。
pub(super) fn do_cmp<B: Backend>(
    b: &mut B,
    bf: u8,
    l: bool,
    logical: bool,
    a: B::V<W64>,
    x: B::V<W64>,
) {
    let (a, x) = if l {
        (a, x)
    } else {
        let a32 = b.trunc::<W64, W32>(a);
        let x32 = b.trunc::<W64, W32>(x);
        if logical {
            (b.zext::<W32, W64>(a32), b.zext::<W32, W64>(x32))
        } else {
            (b.sext::<W32, W64>(a32), b.sext::<W32, W64>(x32))
        }
    };
    let lt_op = if logical { Cmp::LtU } else { Cmp::LtS };
    let gt_op = if logical { Cmp::GtU } else { Cmp::GtS };
    let lt = b.cmp(lt_op, a, x);
    let gt = b.cmp(gt_op, a, x);
    let eq = b.cmp(Cmp::Eq, a, x);
    let ltf = bsel64(b, lt, CR_LT, 0);
    let gtf = bsel64(b, gt, CR_GT, 0);
    let eqf = bsel64(b, eq, CR_EQ, 0);
    let f1 = b.or(ltf, gtf);
    let __h16 = xer_so(b);
    let f2 = b.or(eqf, __h16);
    let f = b.or(f1, f2);
    set_crf(b, bf, f);
}

pub(super) fn set_ca<B: Backend>(b: &mut B, c: B::B) {
    let x = b.get(xer_ref());
    let __h17 = k(b, XER_CA);
    let set = b.or(x, __h17);
    let __h18 = k(b, !XER_CA);
    let clr = b.and(x, __h18);
    let __h19 = b.select(c, set, clr);
    b.set(xer_ref(), __h19);
}

pub(super) fn ca<B: Backend>(b: &mut B) -> B::V<W64> {
    let x = b.get(xer_ref());
    let __h20 = k(b, 29);
    let v = b.shr_l(x, __h20);
    let __h21 = k(b, 1);
    b.and(v, __h21)
}

/// OV を書く。セット時は SO も立つ。
pub(super) fn set_ov<B: Backend>(b: &mut B, ov: B::B) {
    let x = b.get(xer_ref());
    let __h22 = k(b, XER_OV | XER_SO);
    let set = b.or(x, __h22);
    let __h23 = k(b, !XER_OV);
    let clr = b.and(x, __h23);
    let __h24 = b.select(ov, set, clr);
    b.set(xer_ref(), __h24);
}

/// a+x の符号オーバーフロー。
pub(super) fn ov_add<B: Backend>(b: &mut B, a: B::V<W64>, x: B::V<W64>, r: B::V<W64>) -> B::B {
    let ax = b.xor(a, x);
    let __h25 = k(b, 0);
    let same = b.cmp(Cmp::GeS, ax, __h25);
    let ar = b.xor(a, r);
    let __h26 = k(b, 0);
    let diff = b.cmp(Cmp::LtS, ar, __h26);
    band(b, same, diff)
}

/// a-x の符号オーバーフロー（= a+~x+1）。
pub(super) fn ov_sub<B: Backend>(b: &mut B, a: B::V<W64>, x: B::V<W64>, r: B::V<W64>) -> B::B {
    let ax = b.xor(a, x);
    let __h27 = k(b, 0);
    let diff = b.cmp(Cmp::LtS, ax, __h27);
    let ar = b.xor(a, r);
    let __h28 = k(b, 0);
    let same = b.cmp(Cmp::LtS, ar, __h28);
    let __h29 = bnot(b, same);
    band(b, diff, __h29)
}

/// BO/BI の条件判定。成立なら B 値 true。
/// BO は 5 ビットで IBM 番号 BO0（値の bit4=0x10）から BO4（bit0）。
/// BO2=0 で CTR デクリメント、BO0=0 で条件検査。
pub(super) fn bo_ok<B: Backend>(b: &mut B, bo: u8, bi: u8) -> B::B {
    let mut ok = k(b, 1u64);
    let __h31 = k(b, 0);
    if bo & 4 == 0 {
        let one = k(b, 1);
        let c0 = b.get(ctr_ref());
        let c = b.sub(c0, one);
        b.set(ctr_ref(), c);
        let __h30 = k(b, 0);
        let nz = b.cmp(Cmp::Ne, c, __h30);
        let t = if bo & 2 != 0 { bnot(b, nz) } else { nz };
        let tv = bsel64(b, t, 1, 0);
        ok = b.and(ok, tv);
    }
    if bo & 0x10 == 0 {
        let cb = cr_bit(b, bi);
        let t = if bo & 8 != 0 { cb } else { bnot(b, cb) };
        let tv = bsel64(b, t, 1, 0);
        ok = b.and(ok, tv);
    }
    b.cmp(Cmp::Ne, ok, __h31)
}

// ---------------- FPR/VSR の読み書き ----------------

/// FPR i（=VSR[i] の IBM 上位 64 ビット）を読む。
pub(super) fn fpr<B: Backend>(b: &mut B, i: u8) -> B::V<W64> {
    let v = b.get(Vsr(i).state());
    let sh = k128(b, 64);
    let hi = b.shr_l(v, sh);
    b.trunc::<W128, W64>(hi)
}

/// FPR i に書く。下位 64 ビットは 0 にする。
pub(super) fn set_fpr<B: Backend>(b: &mut B, i: u8, v: B::V<W64>) {
    let w = b.zext::<W64, W128>(v);
    let __h56 = k128(b, 64);
    let wide = b.shl(w, __h56);
    b.set(Vsr(i).state(), wide);
}

pub(super) fn vsr<B: Backend>(b: &mut B, i: u8) -> B::V<W128> {
    b.get(Vsr(i).state())
}

pub(super) fn set_vsr<B: Backend>(b: &mut B, i: u8, v: B::V<W128>) {
    b.set(Vsr(i).state(), v);
}

/// VSR の IBM 上位 64 ビット（dw0）。
pub(super) fn vsr_hi<B: Backend>(b: &mut B, i: u8) -> B::V<W64> {
    let v = vsr(b, i);
    let __h57 = k128(b, 64);
    let hi = b.shr_l(v, __h57);
    b.trunc::<W128, W64>(hi)
}

/// VSR の IBM 下位 64 ビット（dw1）。
pub(super) fn vsr_lo<B: Backend>(b: &mut B, i: u8) -> B::V<W64> {
    let v = vsr(b, i);
    b.trunc::<W128, W64>(v)
}

pub(super) fn vsr_pack<B: Backend>(b: &mut B, hi: B::V<W64>, lo: B::V<W64>) -> B::V<W128> {
    let h = b.zext::<W64, W128>(hi);
    let __h58 = k128(b, 64);
    let hs = b.shl(h, __h58);
    let l = b.zext::<W64, W128>(lo);
    b.or(hs, l)
}

/// 64 ビット値を VSR の dw0（IBM 上位）に置く。
pub(super) fn put_dw0<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W128> {
    let w = b.zext::<W64, W128>(v);
    let __h59 = k128(b, 64);
    b.shl(w, __h59)
}

pub(super) fn bswap16<B: Backend>(b: &mut B, v: B::V<W16>) -> B::V<W16> {
    let w = b.zext::<W16, W32>(v);
    let __h185 = k32(b, 0xff00);
    let hi = b.and(w, __h185);
    let __h186 = k32(b, 8);
    let hi8 = b.shr_l::<W32>(hi, __h186);
    let __h187 = k32(b, 0xff);
    let lo = b.and(w, __h187);
    let __h188 = k32(b, 8);
    let lo8 = b.shl::<W32>(lo, __h188);
    let r = b.or(hi8, lo8);
    b.trunc::<W32, W16>(r)
}

pub(super) fn bswap32<B: Backend>(b: &mut B, v: B::V<W32>) -> B::V<W32> {
    let w = b.zext::<W32, W64>(v);
    let __h189 = k(b, 0xff00_0000);
    let b3 = b.and(w, __h189);
    let __h190 = k(b, 24);
    let b3s = b.shr_l(b3, __h190);
    let __h191 = k(b, 0x00ff_0000);
    let b2 = b.and(w, __h191);
    let __h192 = k(b, 8);
    let b2s = b.shr_l(b2, __h192);
    let __h193 = k(b, 0x0000_ff00);
    let b1 = b.and(w, __h193);
    let __h194 = k(b, 8);
    let b1s = b.shl(b1, __h194);
    let __h195 = k(b, 0x0000_00ff);
    let b0 = b.and(w, __h195);
    let __h196 = k(b, 24);
    let b0s = b.shl(b0, __h196);
    let t0 = b.or(b3s, b2s);
    let t1 = b.or(b1s, b0s);
    let r = b.or(t0, t1);
    b.trunc::<W64, W32>(r)
}

pub(super) fn bswap64<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let mut r = k(b, 0);
    for i in 0..8u64 {
        let __h197 = k(b, i * 8);
        let byte0 = b.shr_l(v, __h197);
        let __h198 = k(b, 0xff);
        let byte = b.and(byte0, __h198);
        let __h199 = k(b, (7 - i) * 8);
        let put = b.shl(byte, __h199);
        r = b.or(r, put);
    }
    r
}

pub(super) fn bswap128<B: Backend>(b: &mut B, v: B::V<W128>) -> B::V<W128> {
    let mut r = k128(b, 0);
    for i in 0..16u128 {
        let __h200 = k128(b, i * 8);
        let byte0 = b.shr_l(v, __h200);
        let __h201 = k128(b, 0xff);
        let byte = b.and(byte0, __h201);
        let __h202 = k128(b, (15 - i) * 8);
        let put = b.shl(byte, __h202);
        r = b.or(r, put);
    }
    r
}

pub(super) fn popcnt8<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let __h203 = k(b, 1);
    let v1h = b.shr_l(v, __h203);
    let __h204 = k(b, 0x55);
    let v1m = b.and(v1h, __h204);
    let v1 = b.sub(v, v1m);
    let __h205 = k(b, 2);
    let v2h = b.shr_l(v1, __h205);
    let __h206 = k(b, 0x33);
    let v2a = b.and(v1, __h206);
    let __h207 = k(b, 0x33);
    let v2b = b.and(v2h, __h207);
    let v2 = b.add(v2a, v2b);
    let __h208 = k(b, 4);
    let v3h = b.shr_l(v2, __h208);
    let v3 = b.add(v2, v3h);
    let __h209 = k(b, 0x0f);
    b.and(v3, __h209)
}

pub(super) fn popcnt8x4<B: Backend>(b: &mut B, w: B::V<W64>) -> B::V<W64> {
    let m1 = k(b, 0x5555_5555);
    let m2 = k(b, 0x3333_3333);
    let m4 = k(b, 0x0f0f_0f0f);
    let __h210 = k(b, 0xffff_ffff);
    let v = b.and(w, __h210);
    let __h211 = k(b, 1);
    let v1h = b.shr_l(v, __h211);
    let v1m = b.and(v1h, m1);
    let v = b.sub(v, v1m);
    let __h212 = k(b, 2);
    let v2h = b.shr_l(v, __h212);
    let v2a = b.and(v, m2);
    let v2b = b.and(v2h, m2);
    let v = b.add(v2a, v2b);
    let __h213 = k(b, 4);
    let v3h = b.shr_l(v, __h213);
    let v3 = b.add(v, v3h);
    let v = b.and(v3, m4);
    let __h214 = k(b, 8);
    let s1 = b.shr_l(v, __h214);
    let v = b.add(v, s1);
    let __h215 = k(b, 16);
    let s2 = b.shr_l(v, __h215);
    let v = b.add(v, s2);
    let __h216 = k(b, 0x3f);
    b.and(v, __h216)
}

pub(super) fn popcnt8x8<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let m1 = k(b, 0x5555_5555_5555_5555);
    let m2 = k(b, 0x3333_3333_3333_3333);
    let m4 = k(b, 0x0f0f_0f0f_0f0f_0f0f);
    let __h217 = k(b, 1);
    let v1h = b.shr_l(v, __h217);
    let v1m = b.and(v1h, m1);
    let v = b.sub(v, v1m);
    let __h218 = k(b, 2);
    let v2h = b.shr_l(v, __h218);
    let v2a = b.and(v, m2);
    let v2b = b.and(v2h, m2);
    let v = b.add(v2a, v2b);
    let __h219 = k(b, 4);
    let v3h = b.shr_l(v, __h219);
    let v3 = b.add(v, v3h);
    let v = b.and(v3, m4);
    let h = k(b, 0x0101_0101_0101_0101);
    let v = b.mul(v, h);
    let __h220 = k(b, 56);
    b.shr_l(v, __h220)
}

/// 先頭ゼロの数（0→64）。
pub(super) fn clz64<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let mut n = k(b, 0);
    let mut v = v;
    let __h223 = k(b, 0);
    for bits in [32u64, 16, 8, 4, 2, 1] {
        let __h221 = k(b, bits);
        let hi = b.shr_l(v, __h221);
        let __h222 = k(b, 0);
        let zero = b.cmp(Cmp::Eq, hi, __h222);
        let add = bsel64(b, zero, bits, 0);
        n = b.add(n, add);
        v = b.select(zero, v, hi);
    }
    // 入力が全ゼロなら 64。
    let z = b.cmp(Cmp::Eq, v, __h223);
    let __h224 = k(b, 64);
    b.select(z, __h224, n)
}

/// 後続ゼロの数（0→64）。
pub(super) fn ctz64<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    // v & -v の位置。全ゼロは 64。
    let nv = b.not(v);
    let __h416 = k(b, 1);
    let neg = b.add(nv, __h416);
    let iso = b.and(v, neg);
    let __h417 = k(b, 0);
    // iso = 最下位の 1 ビット。1<<n の log2 を取る。
    let is0 = b.cmp(Cmp::Eq, iso, __h417);
    let mut n = k(b, 0);
    let mut p = iso;
    let __h420 = k(b, 64);
    for bits in [32u64, 16, 8, 4, 2, 1] {
        let __h418 = k(b, bits);
        let hi = b.shr_l(p, __h418);
        let __h419 = k(b, 0);
        let nz = b.cmp(Cmp::Ne, hi, __h419);
        let add = bsel64(b, nz, bits, 0);
        n = b.add(n, add);
        p = b.select(nz, hi, p);
    }
    b.select(is0, __h420, n)
}

// ---------------- Insn → 各形式の入口 ----------------

/// D 形式の符号つき 16 ビット即値。
pub(super) fn simm16(word: u32) -> i64 {
    i64::from((word as i32) << 16 >> 16)
}

/// D 形式の (rt, ra, d)。
pub(super) fn d_fields(word: u32) -> (u8, u8, i64) {
    let t = ((word >> 21) & 31) as u8;
    let r = ((word >> 16) & 31) as u8;
    (t, r, simm16(word))
}

/// M 形式の (ra_d, rs, rb/sh, mb, me, rc)。
pub(super) fn m_fields(word: u32) -> (u8, u8, u8, u8, u8, bool) {
    let ra_d = ((word >> 16) & 31) as u8;
    let rs = ((word >> 21) & 31) as u8;
    let rb = ((word >> 11) & 31) as u8;
    let mb = ((word >> 6) & 31) as u8;
    let me = ((word >> 1) & 31) as u8;
    (ra_d, rs, rb, mb, me, word & 1 != 0)
}
