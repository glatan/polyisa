// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! s390/zArchitecture の状態参照・CC・実効アドレス・算術/論理/比較補助である。

use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{Backend, Cmp, ExceptionKind, Flow, GuestException, StateRef, W8, W16, W32, W64};

use crate::CpuState;

/// 汎用レジスタ番号。
pub struct Gpr(pub u8);
/// 浮動小数点レジスタ番号。
pub struct Fpr(pub u8);
/// アクセスレジスタ番号。
pub struct Acr(pub u8);

impl Gpr {
    #[must_use]
    pub const fn state(self) -> StateRef<W64> {
        StateRef::from_offset(core::mem::offset_of!(CpuState, r) + self.0 as usize * 8)
    }
}

impl Fpr {
    #[must_use]
    pub const fn state(self) -> StateRef<W64> {
        StateRef::from_offset(core::mem::offset_of!(CpuState, f) + self.0 as usize * 8)
    }
}

impl Acr {
    #[must_use]
    pub const fn state(self) -> StateRef<W64> {
        StateRef::from_offset(core::mem::offset_of!(CpuState, ar) + self.0 as usize * 8)
    }
}

/// 条件コード。
#[must_use]
pub const fn cc_ref() -> StateRef<W64> {
    StateRef::from_offset(core::mem::offset_of!(CpuState, cc))
}

/// FPC レジスタ。
#[must_use]
pub const fn fpc_ref() -> StateRef<W64> {
    StateRef::from_offset(core::mem::offset_of!(CpuState, fpc))
}

/// プログラムマスク。
#[must_use]
pub const fn pm_ref() -> StateRef<W64> {
    StateRef::from_offset(core::mem::offset_of!(CpuState, pm))
}

/// アドレスマスク（64 ビット = !0、31 ビット = 0x7fffffff）。
#[must_use]
pub const fn amask_ref() -> StateRef<W64> {
    StateRef::from_offset(core::mem::offset_of!(CpuState, amask))
}

/// STCK 系の簡易時計。
#[must_use]
pub const fn clk_ref() -> StateRef<W64> {
    StateRef::from_offset(core::mem::offset_of!(CpuState, clk))
}

/// データ読み出し。
pub(super) const RD: Access = Access {
    endian: Endian::Be,
    align: Align::Natural,
    kind: AccessKind::DataRead,
};
/// データ書き込み。
pub(super) const WR: Access = Access {
    endian: Endian::Be,
    align: Align::Natural,
    kind: AccessKind::DataWrite,
};

/// 文字列命令が 1 ステップに進める上限バイト数。
pub(super) const CHUNK: u64 = 256;

pub(super) fn unimp<B: Backend>(b: &mut B, code: u64) -> Flow<B> {
    Err(b.raise(GuestException {
        kind: ExceptionKind::Undefined,
        code,
        addr: None,
        in_delay_slot: false,
    }))
}

pub(super) fn g<B: Backend>(b: &mut B, i: u8) -> B::V<W64> {
    b.get(Gpr(i & 15).state())
}

pub(super) fn set_g<B: Backend>(b: &mut B, i: u8, v: B::V<W64>) {
    b.set(Gpr(i & 15).state(), v);
}

/// 下位 32 ビットだけを書き戻す（32 ビット命令の規約）。
pub(super) fn set_g32<B: Backend>(b: &mut B, i: u8, v: B::V<W32>) {
    let old = g(b, i);
    let __h0 = b.konst::<W64>(0xffff_ffff_0000_0000);

    let hi = b.and(old, __h0);
    let lo = b.zext::<W32, W64>(v);
    let __h1 = b.or(hi, lo);

    set_g(b, i, __h1);
}

pub(super) fn k<B: Backend>(b: &mut B, v: u64) -> B::V<W64> {
    b.konst::<W64>(v)
}

pub(super) fn btrue<B: Backend>(b: &mut B) -> B::B {
    let z = k(b, 0);
    b.cmp(Cmp::Eq, z, z)
}

pub(super) fn bfalse<B: Backend>(b: &mut B) -> B::B {
    let z = k(b, 0);
    let o = k(b, 1);
    b.cmp(Cmp::Eq, z, o)
}

/// ブール AND（select を使う）。
pub(super) fn band<B: Backend>(b: &mut B, x: B::B, y: B::B) -> B::B {
    let t = k(b, 1);
    let z = k(b, 0);
    let sy = b.select(y, t, z);
    let v = b.select(x, sy, z);
    b.cmp(Cmp::Ne, v, z)
}

/// ブール OR。
pub(super) fn bor<B: Backend>(b: &mut B, x: B::B, y: B::B) -> B::B {
    let t = k(b, 1);
    let z = k(b, 0);
    let sy = b.select(y, t, z);
    let v = b.select(x, t, sy);
    b.cmp(Cmp::Ne, v, z)
}

pub(super) fn set_cc<B: Backend>(b: &mut B, v: u64) {
    let __h2 = b.konst::<W64>(v);

    b.set(cc_ref(), __h2);
}

/// 符号あり演算の CC: 0=ゼロ、1=負、2=正、3=オーバーフロー。
pub(super) fn cc_signed<B: Backend>(b: &mut B, res: B::V<W64>, ovf: B::B) {
    let zero = k(b, 0);
    let eq = b.cmp(Cmp::Eq, res, zero);
    let lt = b.cmp(Cmp::LtS, res, zero);
    let __h3 = k(b, 0);
    let __h5 = k(b, 1);
    let __h6 = k(b, 2);

    let __h4 = b.select(lt, __h5, __h6);

    let base = b.select(eq, __h3, __h4);
    let __h8 = k(b, 3);
    let __h7 = b.select(ovf, __h8, base);

    b.set(cc_ref(), __h7);
}

/// 論理加減算の CC: 0=ゼロ・桁なし、1=非ゼロ・桁なし、2=ゼロ・桁あり、
/// 3=非ゼロ・桁あり。
pub(super) fn cc_logical<B: Backend>(b: &mut B, res: B::V<W64>, carry: B::B) {
    let zero = k(b, 0);
    let is0 = b.cmp(Cmp::Eq, res, zero);
    let __h9 = k(b, 2);
    let __h10 = k(b, 3);

    let zc = b.select(is0, __h9, __h10);
    let __h11 = k(b, 0);
    let __h12 = k(b, 1);

    let zn = b.select(is0, __h11, __h12);
    let __h13 = b.select(carry, zc, zn);

    b.set(cc_ref(), __h13);
}

/// 比較の CC: 0=等しい、1=op1<op2、2=op1>op2。
pub(super) fn cc_cmp<B: Backend>(b: &mut B, a: B::V<W64>, x: B::V<W64>, signed: bool) {
    let eq = b.cmp(Cmp::Eq, a, x);
    let lt = b.cmp(if signed { Cmp::LtS } else { Cmp::LtU }, a, x);
    let __h14 = k(b, 0);
    let __h16 = k(b, 1);
    let __h17 = k(b, 2);

    let __h15 = b.select(lt, __h16, __h17);

    let v = b.select(eq, __h14, __h15);
    b.set(cc_ref(), v);
}

/// テストの CC: 0=ゼロ、1=負、2=正。
pub(super) fn cc_test<B: Backend>(b: &mut B, res: B::V<W64>) {
    let zero = k(b, 0);
    let eq = b.cmp(Cmp::Eq, res, zero);
    let lt = b.cmp(Cmp::LtS, res, zero);
    let __h18 = k(b, 0);
    let __h20 = k(b, 1);
    let __h21 = k(b, 2);

    let __h19 = b.select(lt, __h20, __h21);

    let v = b.select(eq, __h18, __h19);
    b.set(cc_ref(), v);
}

/// N/O/X 系論理演算の CC: 0=結果ゼロ、1=非ゼロ（PoP の 0/1 のみ）。
pub(super) fn cc_zero1<B: Backend>(b: &mut B, res: B::V<W64>) {
    let zero = k(b, 0);
    let eq = b.cmp(Cmp::Eq, res, zero);
    let __ha = k(b, 0);
    let __hb = k(b, 1);
    let v = b.select(eq, __ha, __hb);
    b.set(cc_ref(), v);
}

/// 比較結果を CC 値として返す（状態は書かない）。trap 系が使う。
pub(super) fn cmp_cc<B: Backend>(b: &mut B, a: B::V<W64>, x: B::V<W64>, signed: bool) -> B::V<W64> {
    let eq = b.cmp(Cmp::Eq, a, x);
    let lt = b.cmp(if signed { Cmp::LtS } else { Cmp::LtU }, a, x);
    let __ha = k(b, 0);
    let __hb = k(b, 1);
    let __hc = k(b, 2);
    let lt2 = b.select(lt, __hb, __hc);
    b.select(eq, __ha, lt2)
}

/// CC 値 `cc` に対応するマスクビット (3-cc) が立つか。
pub(super) fn mask_hit<B: Backend>(b: &mut B, m: u8, cc: B::V<W64>) -> B::B {
    let __ha = k(b, 3);
    let sh = b.sub(__ha, cc);
    let mk = k(b, u64::from(m & 0xf));
    let s = b.shr_l::<W64>(mk, sh);
    let one = k(b, 1);
    let bit = b.and(s, one);
    let z = k(b, 0);
    b.cmp(Cmp::Ne, bit, z)
}

/// 比較結果がマスクに合えば trap（CIT/CGIT/CRT/CGRT 系の共通処理）。
pub(super) fn trap_if<B: Backend>(
    b: &mut B,
    m: u8,
    a: B::V<W64>,
    x: B::V<W64>,
    signed: bool,
    code: u64,
) -> Flow<B> {
    let ccv = cmp_cc(b, a, x, signed);
    let c = mask_hit(b, m, ccv);
    b.if_then_else(
        c,
        |bb| {
            Err(bb.raise(GuestException {
                kind: ExceptionKind::Trap,
                code,
                addr: None,
                in_delay_slot: false,
            }))
        },
        |_| Ok(()),
    )
}

/// 有効アドレス。x2/b2 のフィールド値 0 は「レジスタを足さない」。
pub(super) fn ea<B: Backend>(b: &mut B, x2: u8, b2: u8, disp: i64) -> B::V<W64> {
    let mut a = k(b, disp as u64);
    if x2 != 0 {
        let __h22 = g(b, x2);

        a = b.add(a, __h22);
    }
    if b2 != 0 {
        let __h23 = g(b, b2);

        a = b.add(a, __h23);
    }
    let m = b.get(amask_ref());
    b.and(a, m)
}

/// 分岐マスクの評価。CC=c はマスクビット (3-c) で選ぶ。
pub(super) fn btaken<B: Backend>(b: &mut B, m: u8) -> B::B {
    let cc = b.get(cc_ref());
    let __h24 = k(b, 3);

    let sh = b.sub(__h24, cc);
    let __h25 = k(b, u64::from(m & 0xf));
    let __h23 = b.shr_l::<W64>(__h25, sh);
    let __h26 = k(b, 1);

    let bit = b.and(__h23, __h26);
    let __h27 = k(b, 0);

    b.cmp(Cmp::Ne, bit, __h27)
}

/// 条件付きジャンプ。
pub(super) fn cjump<B: Backend>(b: &mut B, m: u8, target: B::V<W64>) -> Flow<B> {
    let c = btaken(b, m);
    b.if_then_else(
        c,
        |bb| {
            bb.jump(target);
            Ok(())
        },
        |_| Ok(()),
    )
}

// ---- フィールド切り出し ----

pub(super) fn r1(w: u64) -> u8 {
    ((w >> 20) & 0xf) as u8
}
pub(super) fn f3(w: u64) -> u8 {
    ((w >> 16) & 0xf) as u8
}
pub(super) fn b2f(w: u64) -> u8 {
    ((w >> 12) & 0xf) as u8
}
pub(super) fn d2(w: u64) -> u64 {
    w & 0xfff
}
pub(super) fn i16f(w: u64) -> i64 {
    (w as u16) as i16 as i64
}
pub(super) fn rr1(w: u64) -> u8 {
    ((w >> 4) & 0xf) as u8
}
pub(super) fn rr2(w: u64) -> u8 {
    (w & 0xf) as u8
}
pub(super) fn r1_48(w: u64) -> u8 {
    ((w >> 36) & 0xf) as u8
}
pub(super) fn f3_48(w: u64) -> u8 {
    ((w >> 32) & 0xf) as u8
}
pub(super) fn disp20(w: u64) -> i64 {
    let v = (((w >> 8) & 0xff) << 12) | ((w >> 16) & 0xfff);
    ((v << 44) as i64) >> 44
}
pub(super) fn func(w: u64) -> u8 {
    (w & 0xff) as u8
}
pub(super) fn ril_i2(w: u64) -> i64 {
    (w as u32) as i32 as i64
}
/// 48 ビット命令の b1/d1 フィールド（SS: bytes 4-5）。
pub(super) fn b1_48(w: u64) -> u8 {
    ((w >> 28) & 0xf) as u8
}
pub(super) fn d1_48(w: u64) -> u64 {
    (w >> 16) & 0xfff
}
/// 48 ビット命令の b2/d2 フィールド（SS: bytes 6-7）。
pub(super) fn b2_48(w: u64) -> u8 {
    ((w >> 12) & 0xf) as u8
}
pub(super) fn d2_48(w: u64) -> u64 {
    w & 0xfff
}

/// EX/EXRL: 対象命令語（右詰め）へ修飾バイトを OR で畳み込む。
/// `modifier` は r1 レジスタの下位バイト（r1=0 指定時は 0 で呼ぶ）。
/// PoP: 対象命令の第 2 バイト（ビット 8-15）に OR する。メモリ上の
/// 命令語は書き換えない。
// Ref: SPEC-S390-ZARCH-POP — EXECUTE。
#[must_use]
pub fn resolve_execute(word: u64, len: u8, modifier: u8) -> u64 {
    if modifier == 0 || len < 2 {
        return word;
    }
    let shift = u64::from(len) * 8 - 16;
    word | (u64::from(modifier) << shift)
}

/// EX/EXRL の対象アドレスと修飾レジスタ番号を返す。
/// `reg` は GPR 読み出し、`amask` は有効アドレスマスク。
/// EX は RX 形式（対象 = x2+b2+d12）、EXRL は RIL 形式
/// （対象 = pc + 2×i2）。r1 は修飾値の供給元（0 なら修飾なし）。
// Ref: SPEC-S390-ZARCH-POP — EXECUTE。
#[must_use]
pub fn execute_target(
    insn: crate::Insn,
    word: u64,
    pc: u64,
    reg: impl Fn(u8) -> u64,
    amask: u64,
) -> (u64, u8) {
    if insn == crate::Insn::Ex {
        // RX: byte1 = r1<<4|x2、byte2-3 = b2<<4|d12。
        let r1 = ((word >> 20) & 0xf) as u8;
        let x2 = ((word >> 16) & 0xf) as u8;
        let b2 = ((word >> 12) & 0xf) as u8;
        let d = word & 0xfff;
        let mut a = d;
        if x2 != 0 {
            a = a.wrapping_add(reg(x2));
        }
        if b2 != 0 {
            a = a.wrapping_add(reg(b2));
        }
        (a & amask, r1)
    } else {
        // RIL: byte1 = r1<<4|0、i2 = 符号付き 32 ビット ×2 オフセット。
        let r1 = ((word >> 36) & 0xf) as u8;
        let i2 = i64::from((word as u32) as i32);
        (pc.wrapping_add((i2 << 1) as u64) & amask, r1)
    }
}
pub(super) fn ril_u2(w: u64) -> u64 {
    w & 0xffff_ffff
}

/// 32 ビット符号あり加減算。
pub(super) fn arith32<B: Backend>(b: &mut B, r: u8, x: B::V<W32>, sub: bool) -> Flow<B> {
    let __h28 = g(b, r);

    let a = b.trunc::<W64, W32>(__h28);
    let (v, _c, o) = if sub {
        let nx = b.not(x);
        let __h29 = btrue(b);

        b.add_with_carry(a, nx, __h29)
    } else {
        let __h30 = bfalse(b);

        b.add_with_carry(a, x, __h30)
    };
    set_g32(b, r, v);
    let s = b.sext::<W32, W64>(v);
    cc_signed(b, s, o);
    Ok(())
}

/// 64 ビット符号あり加減算。
pub(super) fn arith64<B: Backend>(b: &mut B, r: u8, x: B::V<W64>, sub: bool) -> Flow<B> {
    let a = g(b, r);
    let (v, _c, o) = if sub {
        let nx = b.not(x);
        let __h31 = btrue(b);

        b.add_with_carry(a, nx, __h31)
    } else {
        let __h32 = bfalse(b);

        b.add_with_carry(a, x, __h32)
    };
    set_g(b, r, v);
    cc_signed(b, v, o);
    Ok(())
}

/// 32 ビット論理加減算。sub は a + ~x + 1（桁上がり=借りなし）。
pub(super) fn arith32l<B: Backend>(b: &mut B, r: u8, x: B::V<W32>, sub: bool) -> Flow<B> {
    let __h33 = g(b, r);

    let a = b.trunc::<W64, W32>(__h33);
    let (v, c, _o) = if sub {
        let nx = b.not(x);
        let __h34 = btrue(b);

        b.add_with_carry(a, nx, __h34)
    } else {
        let __h35 = bfalse(b);

        b.add_with_carry(a, x, __h35)
    };
    set_g32(b, r, v);
    let z = b.zext::<W32, W64>(v);
    cc_logical(b, z, c);
    Ok(())
}

/// 64 ビット論理加減算。
pub(super) fn arith64l<B: Backend>(b: &mut B, r: u8, x: B::V<W64>, sub: bool) -> Flow<B> {
    let a = g(b, r);
    let (v, c, _o) = if sub {
        let nx = b.not(x);
        let __h36 = btrue(b);

        b.add_with_carry(a, nx, __h36)
    } else {
        let __h37 = bfalse(b);

        b.add_with_carry(a, x, __h37)
    };
    set_g(b, r, v);
    cc_logical(b, v, c);
    Ok(())
}

/// 32 ビット論理演算（N=0/O=1/X=2）。
pub(super) fn log32<B: Backend>(b: &mut B, r: u8, x: B::V<W32>, op: u8) -> Flow<B> {
    let __h38 = g(b, r);

    let a = b.trunc::<W64, W32>(__h38);
    let v = match op {
        0 => b.and(a, x),
        1 => b.or(a, x),
        _ => b.xor(a, x),
    };
    set_g32(b, r, v);
    let s = b.zext::<W32, W64>(v);
    cc_zero1(b, s);
    Ok(())
}

pub(super) fn log64<B: Backend>(b: &mut B, r: u8, x: B::V<W64>, op: u8) -> Flow<B> {
    let a = g(b, r);
    let v = match op {
        0 => b.and(a, x),
        1 => b.or(a, x),
        _ => b.xor(a, x),
    };
    set_g(b, r, v);
    cc_zero1(b, v);
    Ok(())
}

/// メモリロード（サイズ・符号拡張）。
pub(super) fn ldx<B: Backend>(
    b: &mut B,
    addr: B::V<W64>,
    bytes: u32,
    signed: bool,
) -> Result<B::V<W64>, B::Exit> {
    Ok(match (bytes, signed) {
        (1, false) => {
            let __h39 = b.load::<W8>(addr, RD)?;
            b.zext::<W8, W64>(__h39)
        }
        (1, true) => {
            let __h40 = b.load::<W8>(addr, RD)?;
            b.sext::<W8, W64>(__h40)
        }
        (2, false) => {
            let __h41 = b.load::<W16>(addr, RD)?;
            b.zext::<W16, W64>(__h41)
        }
        (2, true) => {
            let __h42 = b.load::<W16>(addr, RD)?;
            b.sext::<W16, W64>(__h42)
        }
        (4, false) => {
            let __h43 = b.load::<W32>(addr, RD)?;
            b.zext::<W32, W64>(__h43)
        }
        (4, true) => {
            let __h44 = b.load::<W32>(addr, RD)?;
            b.sext::<W32, W64>(__h44)
        }
        _ => b.load::<W64>(addr, RD)?,
    })
}

pub(super) fn store_r<B: Backend>(b: &mut B, r: u8, addr: B::V<W64>, bytes: u32) -> Flow<B> {
    let v = g(b, r);
    match bytes {
        1 => {
            let __h45 = b.trunc::<W64, W8>(v);
            b.store::<W8>(addr, __h45, WR)?
        }
        2 => {
            let __h46 = b.trunc::<W64, W16>(v);
            b.store::<W16>(addr, __h46, WR)?
        }
        4 => {
            let __h47 = b.trunc::<W64, W32>(v);
            b.store::<W32>(addr, __h47, WR)?
        }
        _ => b.store::<W64>(addr, v, WR)?,
    }
    Ok(())
}

/// 32 ビット比較。
pub(super) fn cmp32<B: Backend>(b: &mut B, r: u8, x: B::V<W32>, signed: bool) -> Flow<B> {
    let __h48 = g(b, r);

    let a32 = b.trunc::<W64, W32>(__h48);
    let (a, y) = if signed {
        (b.sext::<W32, W64>(a32), b.sext::<W32, W64>(x))
    } else {
        (b.zext::<W32, W64>(a32), b.zext::<W32, W64>(x))
    };
    cc_cmp(b, a, y, signed);
    Ok(())
}

pub(super) fn cmp64<B: Backend>(b: &mut B, r: u8, x: B::V<W64>, signed: bool) -> Flow<B> {
    let __h49 = g(b, r);

    cc_cmp(b, __h49, x, signed);
    Ok(())
}
