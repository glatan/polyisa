// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A32 の CPU 状態参照・CPSR フラグ・レジスタ読み書き補助である。

use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{Backend, Cmp, ExceptionKind, GuestException, StateRef, W32, W64};

use crate::CpuState;

/// 汎用レジスタ番号。15 は pc（読みは pc+8、書きは分岐）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Gpr(pub u8);

impl Gpr {
    /// CPU 状態の対応する要素を指す。
    pub fn state(self) -> StateRef<W32> {
        StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, r) + usize::from(self.0) * 4)
    }
}

/// CPSR の状態参照。
pub fn cpsr_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, cpsr))
}

/// TPIDRURW（ユーザ読み書きスレッド id）の状態参照。
pub fn tpidrurw_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, tpidrurw))
}

/// TPIDRURO（ユーザ読み出しスレッド id）の状態参照。
pub fn tpidruro_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, tpidruro))
}

/// FPSCR の状態参照。
pub fn fpscr_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, fpscr))
}

/// VFP D レジスタ（d < 32）の状態参照。
pub fn vfp_ref(d: u8) -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, vfp) + usize::from(d) * 8)
}

pub(super) const DATA_READ: Access = Access {
    endian: Endian::Le,
    align: Align::Unaligned,
    kind: AccessKind::DataRead,
};

pub(super) const DATA_WRITE: Access = Access {
    endian: Endian::Le,
    align: Align::Unaligned,
    kind: AccessKind::DataWrite,
};

pub(super) const LR_ACC: Access = Access {
    endian: Endian::Le,
    align: Align::Natural,
    kind: AccessKind::LoadReserved,
};

pub(super) const SC_ACC: Access = Access {
    endian: Endian::Le,
    align: Align::Natural,
    kind: AccessKind::StoreConditional,
};

/// 浮動小数点の丸めモード番号（polyisa_softfloat::Rm 準拠）。
pub(super) const RM_RNE: u8 = 0;
pub(super) const RM_RTZ: u8 = 1;

pub(super) fn unimpl<B: Backend>(b: &mut B) -> B::Exit {
    b.raise(GuestException {
        kind: ExceptionKind::Undefined,
        code: 0,
        addr: None,
        in_delay_slot: false,
    })
}

pub(super) fn k32<B: Backend>(b: &mut B, v: u32) -> B::V<W32> {
    b.konst::<W32>(v)
}

pub(super) fn k64<B: Backend>(b: &mut B, v: u64) -> B::V<W64> {
    b.konst::<W64>(v)
}

pub(super) fn tb<B: Backend>(b: &mut B) -> B::B {
    let o = k32(b, 1);
    let z = k32(b, 0);
    b.cmp::<W32>(Cmp::Ne, o, z)
}

pub(super) fn fb<B: Backend>(b: &mut B) -> B::B {
    let z = k32(b, 0);
    b.cmp::<W32>(Cmp::Ne, z, z)
}

pub(super) fn inv<B: Backend>(b: &mut B, c: B::B) -> B::B {
    let t = k32(b, 1);
    let f = k32(b, 0);
    let s = b.select::<W32>(c, f, t);
    let z = k32(b, 0);
    b.cmp::<W32>(Cmp::Ne, s, z)
}

pub(super) fn band<B: Backend>(b: &mut B, x: B::B, y: B::B) -> B::B {
    let t = k32(b, 1);
    let f = k32(b, 0);
    let sy = b.select::<W32>(y, t, f);
    let r = b.select::<W32>(x, sy, f);
    let z = k32(b, 0);
    b.cmp::<W32>(Cmp::Ne, r, z)
}

pub(super) fn bor<B: Backend>(b: &mut B, x: B::B, y: B::B) -> B::B {
    let t = k32(b, 1);
    let f = k32(b, 0);
    let sy = b.select::<W32>(y, t, f);
    let r = b.select::<W32>(x, t, sy);
    let z = k32(b, 0);
    b.cmp::<W32>(Cmp::Ne, r, z)
}

// ---- レジスタの読み書き ----

/// `r` を読む。15 は命令アドレス+8。
pub(super) fn rd<B: Backend>(b: &mut B, r: u8, pc: u64) -> B::V<W32> {
    if r == 15 {
        k32(b, pc.wrapping_add(8) as u32)
    } else {
        b.get(Gpr(r).state())
    }
}

/// `r` に書く。15 への書き込みは分岐（bit0 を落として ARM 状態のまま）。
pub(super) fn wr<B: Backend>(b: &mut B, r: u8, v: B::V<W32>) {
    if r == 15 {
        let m = k32(b, !3u32);
        let a = b.and(v, m);
        let w = b.zext::<W32, W64>(a);
        b.jump(w);
    } else {
        b.set(Gpr(r).state(), v);
    }
}

/// W32 アドレスをメモリ API の W64 にする。
pub(super) fn a64<B: Backend>(b: &mut B, v: B::V<W32>) -> B::V<W64> {
    b.zext::<W32, W64>(v)
}

// ---- CPSR ----

pub(super) fn cpsr<B: Backend>(b: &mut B) -> B::V<W32> {
    b.get(cpsr_ref())
}

/// CPSR の bit を真偽値にする。
pub(super) fn cflag<B: Backend>(b: &mut B, bit: u32) -> B::B {
    let c = cpsr(b);
    let m = k32(b, 1 << bit);
    let a = b.and(c, m);
    let z = k32(b, 0);
    b.cmp::<W32>(Cmp::Ne, a, z)
}

pub(super) fn flag_c<B: Backend>(b: &mut B) -> B::B {
    cflag(b, 29)
}

pub(super) fn flag_v<B: Backend>(b: &mut B) -> B::B {
    cflag(b, 28)
}

/// 4 フラグを cpsr に書く。
pub(super) fn set_flags<B: Backend>(b: &mut B, n: B::B, z: B::B, c: B::B, v: B::B) {
    let cs = cpsr(b);
    let __h0 = k32(b, 0x0fff_ffff);

    let keep = b.and(cs, __h0);
    let __h1 = k32(b, 1 << 31);
    let __h2 = k32(b, 0);

    let n31 = b.select::<W32>(n, __h1, __h2);
    let __h3 = k32(b, 1 << 30);
    let __h4 = k32(b, 0);

    let z30 = b.select::<W32>(z, __h3, __h4);
    let __h5 = k32(b, 1 << 29);
    let __h6 = k32(b, 0);

    let c29 = b.select::<W32>(c, __h5, __h6);
    let __h7 = k32(b, 1 << 28);
    let __h8 = k32(b, 0);

    let v28 = b.select::<W32>(v, __h7, __h8);
    let __h9 = b.or(n31, z30);
    let __h10 = b.or(c29, v28);

    let hi = b.or(__h9, __h10);
    let __h11 = b.or(keep, hi);

    b.set(cpsr_ref(), __h11);
}

/// 論理演算のフラグ。N/Z は結果から、C はシフタのキャリー、V/Q は不変。
pub(super) fn set_nz<B: Backend>(b: &mut B, res: B::V<W32>, carry: B::B) {
    let msb = k32(b, 1 << 31);
    let z32 = k32(b, 0);
    let masked = b.and(res, msb);
    let n = b.cmp::<W32>(Cmp::Ne, masked, z32);
    let z = b.cmp::<W32>(Cmp::Eq, res, z32);
    let v = flag_v(b);
    set_flags(b, n, z, carry, v);
}

/// 算術演算のフラグ。N/Z/C/V をすべて書く。
pub(super) fn set_nzcv<B: Backend>(b: &mut B, res: B::V<W32>, carry: B::B, ovf: B::B) {
    let msb = k32(b, 1 << 31);
    let z32 = k32(b, 0);
    let masked = b.and(res, msb);
    let n = b.cmp::<W32>(Cmp::Ne, masked, z32);
    let z = b.cmp::<W32>(Cmp::Eq, res, z32);
    set_flags(b, n, z, carry, ovf);
}

/// Q フラグを `sat` が真なら立てる（飽和演算用）。
pub(super) fn set_q<B: Backend>(b: &mut B, sat: B::B) {
    let cs = cpsr(b);
    let q = k32(b, 1 << 27);
    let with = b.or(cs, q);
    let nv = b.select::<W32>(sat, with, cs);
    b.set(cpsr_ref(), nv);
}

/// GE[3:0] を 4 ビット値で書く（並列演算用）。
pub(super) fn set_ge<B: Backend>(b: &mut B, ge: B::V<W32>) {
    let cs = cpsr(b);
    let __h12 = k32(b, 0xfff0_ffff);

    let keep = b.and(cs, __h12);
    let sh = k32(b, 16);
    let __h13 = b.shl(ge, sh);

    let new = b.or(keep, __h13);
    b.set(cpsr_ref(), new);
}
