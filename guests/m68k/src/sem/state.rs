// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! m68k の CPU 状態参照・EA 読み書き・共通補助である。

use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{Backend, Cmp, ExceptionKind, Flow, GuestException, StateRef, W8, W16, W32, W64};

use super::super::CpuState;
use super::super::ea::{self, Ea};

/// データアクセスの整列要求。`odd_access` が `allow` のモデル
/// （68020 以降）では奇数アドレスの word/long アクセスを許す。
/// 命令フェッチは全世代で偶数のみなので FETCH 側は変えない。
// Ref: SPEC-M68K-UM (MC68020) §Bus Operation.
pub(crate) fn data_align<B: Backend>(b: &mut B) -> Align {
    if b.param::<crate::OddAccessParam>() == 1 {
        Align::Unaligned
    } else {
        Align::Natural
    }
}

/// データ読み出しのアクセス属性（BE）。
pub(crate) fn drd<B: Backend>(b: &mut B) -> Access {
    Access {
        endian: Endian::Be,
        align: data_align(b),
        kind: AccessKind::DataRead,
    }
}

/// データ書き込みのアクセス属性（BE）。
pub(crate) fn dwr<B: Backend>(b: &mut B) -> Access {
    Access {
        endian: Endian::Be,
        align: data_align(b),
        kind: AccessKind::DataWrite,
    }
}

/// データレジスタ番号（D0〜D7）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct D(pub u8);

/// アドレスレジスタ番号（A0〜A6）。A7 は `Usp`/`Ssp` で指す。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct A(pub u8);

/// ユーザースタックポインタ（A7、SR.S=0 のとき有効）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Usp;

/// スーパーバイザスタックポインタ（A7、SR.S=1 のとき有効）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ssp;

/// 浮動小数点データレジスタ番号（FP0〜FP7）。96 ビット拡張形式は
/// `CpuState.fp` に 3 語の不透明イメージとして保持する
///（OS の Line-F 補完が往復する領域。算術は未実装）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fp(pub u8);

/// FP 制御レジスタ（FPCR）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fpcr;

/// FP ステータスレジスタ（FPSR）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fpsr;

/// FP 命令アドレスレジスタ（FPIAR）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fpiar;

impl Fp {
    /// 96 ビットイメージの `j` 語目（0〜2）を指す。
    /// `w(0)` は符号/指数と埋め、`w(1..3)` は 64 ビット仮数。
    #[must_use]
    pub const fn w(self, j: u8) -> StateRef<W32> {
        StateRef::<W32>::from_offset(
            core::mem::offset_of!(CpuState, fp) + self.0 as usize * 12 + j as usize * 4,
        )
    }
}

impl Fpcr {
    /// FPCR を指す。
    #[must_use]
    pub const fn state() -> StateRef<W32> {
        StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, fpcr))
    }
}

impl Fpsr {
    /// FPSR を指す。
    #[must_use]
    pub const fn state() -> StateRef<W32> {
        StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, fpsr))
    }
}

impl Fpiar {
    /// FPIAR を指す。
    #[must_use]
    pub const fn state() -> StateRef<W32> {
        StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, fpiar))
    }
}

impl D {
    /// CPU 状態の対応する要素を指す。
    #[must_use]
    pub const fn state(self) -> StateRef<W32> {
        StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, d) + self.0 as usize * 4)
    }
}

impl A {
    /// CPU 状態の対応する要素を指す。
    ///
    /// A7 は `a` 配列にない。`Usp`/`Ssp` を SR.S で選んで使うこと。
    #[must_use]
    pub const fn state(self) -> StateRef<W32> {
        assert!(self.0 < 7, "A7 は Usp/Ssp で指す");
        StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, a) + self.0 as usize * 4)
    }
}

impl Usp {
    /// CPU 状態の対応する要素を指す。
    #[must_use]
    pub const fn state(self) -> StateRef<W32> {
        StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, usp))
    }
}

impl Ssp {
    /// CPU 状態の対応する要素を指す。
    #[must_use]
    pub const fn state(self) -> StateRef<W32> {
        StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, ssp))
    }
}

/// pc を指す。
#[must_use]
pub const fn pc_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, pc))
}

/// SR 全体を指す（システムバイト: T/S/IPL、ユーザーバイト: CCR）。
#[must_use]
pub const fn sr_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, sr))
}

/// CCR（SR のユーザーバイト。X N Z V C）を指す。
#[must_use]
pub const fn ccr_ref() -> StateRef<W8> {
    StateRef::<W8>::from_offset(core::mem::offset_of!(CpuState, sr))
}

/// アドレスレジスタ `n`（0〜7）を読む。n=7 は SR.S で USP/SSP を選ぶ。
pub fn areg<B: Backend>(b: &mut B, n: u8) -> B::V<W32> {
    debug_assert!(n < 8);
    if n == 7 {
        let s = b.get(sr_ref());
        let mask = b.konst::<W32>(1 << sr_bit::S);
        let masked = b.and(s, mask);
        let zero = b.konst::<W32>(0);
        let sup = b.cmp(Cmp::Ne, masked, zero);
        let ssp = b.get(Ssp.state());
        let usp = b.get(Usp.state());
        b.select(sup, ssp, usp)
    } else {
        b.get(A(n).state())
    }
}

/// アドレスレジスタ `n`（0〜7）に書く。n=7 は SR.S で USP/SSP を選ぶ。
/// 保持先が実行時に決まるので `if_then_else` で書き分ける。
pub fn set_areg<B: Backend>(b: &mut B, n: u8, v: B::V<W32>) -> Flow<B> {
    debug_assert!(n < 8);
    if n == 7 {
        let s = b.get(sr_ref());
        let mask = b.konst::<W32>(1 << sr_bit::S);
        let masked = b.and(s, mask);
        let zero = b.konst::<W32>(0);
        let sup = b.cmp(Cmp::Ne, masked, zero);
        b.if_then_else(
            sup,
            |b| {
                b.set(Ssp.state(), v);
                Ok(())
            },
            |b| {
                b.set(Usp.state(), v);
                Ok(())
            },
        )
    } else {
        b.set(A(n).state(), v);
        Ok(())
    }
}

/// SR の各ビット位置。
// Ref: SPEC-M68K-PRM (Rev 1) §Status Register.
pub mod sr_bit {
    /// キャリー（C）。
    pub const C: u32 = 0;
    /// オーバーフロー（V）。
    pub const V: u32 = 1;
    /// ゼロ（Z）。
    pub const Z: u32 = 2;
    /// 負（N）。
    pub const N: u32 = 3;
    /// 拡張（X）。
    pub const X: u32 = 4;
    /// 割り込みマスクの下位ビット（I0）。I0〜I2 が bit 8-10。
    pub const I0: u32 = 8;
    /// スーパーバイザ状態（S）。
    pub const S: u32 = 13;
    /// トレース（T）。
    pub const T: u32 = 15;
}

/// illegal instruction（例外ベクタ 4）を発生させる。
// Ref: SPEC-M68K-PRM (Rev 1) §Exception Processing.
pub(super) fn illegal<B: Backend>(b: &mut B) -> B::Exit {
    b.raise(GuestException {
        kind: ExceptionKind::Trap,
        code: 4,
        addr: None,
        in_delay_slot: false,
    })
}

/// `v` を `size` バイトに零拡張して返す。
pub(super) fn mask<B: Backend>(b: &mut B, v: B::V<W32>, size: u32) -> B::V<W32> {
    match size {
        1 => {
            let m = b.konst::<W32>(0xFF);
            b.and(v, m)
        }
        2 => {
            let m = b.konst::<W32>(0xFFFF);
            b.and(v, m)
        }
        _ => v,
    }
}

/// EA オペランドから `size` バイトの値を読む（零拡張した W32）。
pub(super) fn read_ea<B: Backend>(b: &mut B, e: &Ea<B>, size: u32) -> Result<B::V<W32>, B::Exit> {
    match e {
        Ea::D(n) => {
            let v = b.get(D(*n).state());
            Ok(mask(b, v, size))
        }
        Ea::A(n) => {
            let v = areg(b, *n);
            Ok(mask(b, v, size))
        }
        Ea::Addr(a) => match size {
            1 => {
                let __da0 = drd(b);
                let v = b.load::<W8>(*a, __da0)?;
                Ok(b.zext::<W8, W32>(v))
            }
            2 => {
                let __da0 = drd(b);
                let v = b.load::<W16>(*a, __da0)?;
                Ok(b.zext::<W16, W32>(v))
            }
            // 68000 のバスは16ビットで、long は上位→下位の word アクセス
            // 2回（偶数整列のみ必須。4バイト整列ではない）。
            _ => {
                let __da0 = drd(b);
                let hi = b.load::<W16>(*a, __da0)?;
                let two = b.konst::<W64>(2);
                let a2 = b.add(*a, two);
                let __da0 = drd(b);
                let lo = b.load::<W16>(a2, __da0)?;
                let hi32 = b.zext::<W16, W32>(hi);
                let shift = b.konst::<W32>(16);
                let hi_sh = b.shl(hi32, shift);
                let lo32 = b.zext::<W16, W32>(lo);
                Ok(b.or(hi_sh, lo32))
            }
        },
        Ea::Imm(v) => Ok(*v),
    }
}

/// EA オペランドに `size` バイトの値を書く。Dn 宛ての byte/word は
/// 上位ビットを保持する。An 直・即値宛てはここでは illegal。
pub(super) fn write_ea<B: Backend>(b: &mut B, e: &Ea<B>, size: u32, v: B::V<W32>) -> Flow<B> {
    match e {
        Ea::D(n) => {
            match size {
                4 => b.set(D(*n).state(), v),
                _ => {
                    let keep = if size == 1 { !0xFFu32 } else { !0xFFFFu32 };
                    let old = b.get(D(*n).state());
                    let km = b.konst::<W32>(keep);
                    let hi = b.and(old, km);
                    let lo = mask(b, v, size);
                    let nv = b.or(hi, lo);
                    b.set(D(*n).state(), nv);
                }
            }
            Ok(())
        }
        Ea::Addr(a) => match size {
            1 => {
                let v8 = b.trunc::<W32, W8>(v);
                let __da0 = dwr(b);
                b.store::<W8>(*a, v8, __da0)
            }
            2 => {
                let v16 = b.trunc::<W32, W16>(v);
                let __da0 = dwr(b);
                b.store::<W16>(*a, v16, __da0)
            }
            // long は上位→下位の word アクセス2回（偶数整列のみ必須）。
            _ => {
                let shift = b.konst::<W32>(16);
                let hi32 = b.shr_l(v, shift);
                let hi = b.trunc::<W32, W16>(hi32);
                let __da0 = dwr(b);
                b.store::<W16>(*a, hi, __da0)?;
                let lo = b.trunc::<W32, W16>(v);
                let two = b.konst::<W64>(2);
                let a2 = b.add(*a, two);
                let __da0 = dwr(b);
                b.store::<W16>(a2, lo, __da0)
            }
        },
        // An 直・即値は move の宛先に使えない。
        Ea::A(_) | Ea::Imm(_) => Err(illegal(b)),
    }
}

/// 結果に応じて CCR の N/Z を更新し V/C をクリアする（X は保持）。
pub(super) fn set_nzvc<B: Backend>(b: &mut B, v: B::V<W32>, size: u32) {
    let ccr = b.get(ccr_ref());
    // X（bit4）と予約上位だけ残す。
    let km = b.konst::<W8>(1 << sr_bit::X | 0xE0);
    let keep = b.and(ccr, km);
    let mv = mask(b, v, size);
    let msb = 1u32 << (size * 8 - 1);
    let km32 = b.konst::<W32>(msb);
    let n_part = b.and(mv, km32);
    let zero = b.konst::<W32>(0);
    let is_n = b.cmp(Cmp::Ne, n_part, zero);
    let is_z = b.cmp(Cmp::Eq, mv, zero);
    let nk = b.konst::<W8>(1 << sr_bit::N);
    let zk = b.konst::<W8>(1 << sr_bit::Z);
    let z8 = b.konst::<W8>(0);
    let n8 = b.select(is_n, nk, z8);
    let z8 = b.select(is_z, zk, z8);
    let nz = b.or(n8, z8);
    let out = b.or(keep, nz);
    b.set(ccr_ref(), out);
}

/// スタックに long を積む（A7 先行デクリメント）。
pub(super) fn push_l<B: Backend>(b: &mut B, v: B::V<W32>) -> Flow<B> {
    let sp0 = areg(b, 7);
    let k4 = b.konst::<W32>(4);
    let sp = b.sub(sp0, k4);
    let v64 = b.zext::<W32, W64>(v);
    // 68000 の long 書き込みは word アクセス×2。
    let s16 = b.konst::<W64>(16);
    let hi64 = b.shr_l(v64, s16);
    let hi = b.trunc::<W64, W16>(hi64);
    let lo = b.trunc::<W64, W16>(v64);
    let sp64 = b.zext::<W32, W64>(sp);
    let __da0 = dwr(b);
    b.store::<W16>(sp64, hi, __da0)?;
    let two = b.konst::<W64>(2);
    let a2 = b.add(sp64, two);
    let __da0 = dwr(b);
    b.store::<W16>(a2, lo, __da0)?;
    set_areg(b, 7, sp)
}

/// スタックから `size` バイト（2 or 4）を取る。4 は word×2。
pub(super) fn pop<B: Backend>(b: &mut B, size: u32) -> Result<B::V<W32>, B::Exit> {
    let sp0 = areg(b, 7);
    let sp64 = b.zext::<W32, W64>(sp0);
    let v = if size == 2 {
        let __da0 = drd(b);
        let w16 = b.load::<W16>(sp64, __da0)?;
        b.zext::<W16, W32>(w16)
    } else {
        let __da0 = drd(b);
        let hi = b.load::<W16>(sp64, __da0)?;
        let two = b.konst::<W64>(2);
        let a2 = b.add(sp64, two);
        let __da0 = drd(b);
        let lo = b.load::<W16>(a2, __da0)?;
        let hi32 = b.zext::<W16, W32>(hi);
        let lo32 = b.zext::<W16, W32>(lo);
        let s = b.konst::<W32>(16);
        let h = b.shl(hi32, s);
        b.or(h, lo32)
    };
    let kn = b.konst::<W32>(size);
    let sp = b.add(sp0, kn);
    set_areg(b, 7, sp)?;
    Ok(v)
}

/// C8: 制御 EA（jmp/jsr と同じ集合）のアドレスを評価する。
pub(super) fn ctrl_ea<B: Backend>(b: &mut B, w: u64, pc: u64) -> Result<B::V<W64>, B::Exit> {
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    if !(emode == 2 || emode == 5 || emode == 6 || (emode == 7 && ereg <= 3)) {
        return Err(illegal(b));
    }
    let (e, _n) = ea::eval(b, emode, ereg, 4, pc + 2)?;
    match e {
        Ea::Addr(a) => Ok(a),
        _ => unreachable!("制御 EA は Addr"),
    }
}

/// X フラグの値（0/1）。
pub(super) fn x_flag<B: Backend>(b: &mut B) -> B::V<W32> {
    let ccr = b.get(ccr_ref());
    let x8 = {
        let km = b.konst::<W8>(1 << sr_bit::X);
        b.and(ccr, km)
    };
    let x32 = b.zext::<W8, W32>(x8);
    let sh = b.konst::<W32>(4);
    b.shr_l(x32, sh)
}

/// B 値の選択（select が V<W> のみを取るため W32 経由）。
pub(super) fn bsel<B: Backend>(b: &mut B, c: B::B, t: B::B, f: B::B) -> B::B {
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let tv = b.select(t, one, zero);
    let fv = b.select(f, one, zero);
    let v = b.select(c, tv, fv);
    b.cmp(Cmp::Ne, v, zero)
}

/// B 値の否定。
pub(super) fn bnot<B: Backend>(b: &mut B, x: B::B) -> B::B {
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let v = b.select(x, zero, one);
    b.cmp(Cmp::Ne, v, zero)
}

/// 条件付き副作用の糖衣（else なし）。
pub(super) fn if_then<B: Backend, F: FnOnce(&mut B) -> Result<(), B::Exit>>(
    b: &mut B,
    c: B::B,
    f: F,
) -> Result<(), B::Exit> {
    b.if_then_else(c, f, |_bb| Ok(()))
}

/// 拡張語の 3 ビットフィールド（シフト `sh`）を取り出す。
pub(super) fn ext_reg<B: Backend>(b: &mut B, ext: B::V<W32>, sh: u32) -> B::V<W32> {
    let s = b.konst::<W32>(sh);
    let t = b.shr_l(ext, s);
    let m = b.konst::<W32>(7);
    b.and(t, m)
}

/// 拡張語のビット `sh` を B 値として取り出す。
pub(super) fn ext_bit<B: Backend>(b: &mut B, ext: B::V<W32>, sh: u32) -> B::B {
    let s = b.konst::<W32>(sh);
    let t = b.shr_l(ext, s);
    let o = b.konst::<W32>(1);
    let b1 = b.and(t, o);
    let z = b.konst::<W32>(0);
    b.cmp(Cmp::Ne, b1, z)
}

/// ext の 3 ビット番号で Dn を読む。
pub(super) fn get_dx<B: Backend>(b: &mut B, num: B::V<W32>) -> B::V<W32> {
    b.get_indexed(ea::d_array(), num)
}
