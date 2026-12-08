// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A64 の CPU 状態参照・レジスタ読み書き・NZCV 条件判定補助である。

use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{Backend, Cmp, StateRef, W16, W32, W64, Width};

use crate::CpuState;

/// 整数レジスタ番号。31 は形式によって SP か ZR。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Gpr(pub u8);

impl Gpr {
    /// CPU 状態の対応する要素を指す。
    pub fn state(self) -> StateRef<W64> {
        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, x) + (self.0 as usize) * 8)
    }
}

/// SP の状態参照。
pub fn sp_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, sp))
}

/// PC の状態参照。
pub fn pc_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, pc))
}

/// NZCV の状態参照。
pub fn nzcv_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, nzcv))
}

/// FPCR の状態参照。
pub fn fpcr_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, fpcr))
}

/// FPSR の状態参照。
pub fn fpsr_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, fpsr))
}

/// TPIDR_EL0 の状態参照。
pub fn tpidr_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, tpidr))
}

const DATA_READ: Access = Access {
    endian: Endian::Le,
    align: Align::Unaligned,
    kind: AccessKind::DataRead,
};

const DATA_WRITE: Access = Access {
    endian: Endian::Le,
    align: Align::Unaligned,
    kind: AccessKind::DataWrite,
};

const LR_ACC: Access = Access {
    endian: Endian::Le,
    align: Align::Natural,
    kind: AccessKind::LoadReserved,
};

const SC_ACC: Access = Access {
    endian: Endian::Le,
    align: Align::Natural,
    kind: AccessKind::StoreConditional,
};

pub(super) fn data_read(endian: Endian) -> Access {
    Access {
        endian,
        ..DATA_READ
    }
}

pub(super) fn data_write(endian: Endian) -> Access {
    Access {
        endian,
        ..DATA_WRITE
    }
}

pub(super) fn lr_acc(endian: Endian) -> Access {
    Access { endian, ..LR_ACC }
}

pub(super) fn sc_acc(endian: Endian) -> Access {
    Access { endian, ..SC_ACC }
}

// ---- レジスタの読み書き ----

/// `r` を読む。31 は `use_sp` が真なら SP、偽なら 0。
pub fn read<B: Backend>(b: &mut B, r: Gpr, use_sp: bool) -> B::V<W64> {
    if r.0 == 31 {
        if use_sp {
            b.get(sp_ref())
        } else {
            b.konst::<W64>(0)
        }
    } else {
        b.get(r.state())
    }
}

/// `r` の W 値（下位 32 ビット）。
pub fn read_w<B: Backend>(b: &mut B, r: Gpr, use_sp: bool) -> B::V<W32> {
    let v = read(b, r, use_sp);
    b.trunc::<W64, W32>(v)
}

/// `r` に書く。31 は `use_sp` が真なら SP、偽なら捨てる。
pub fn write<B: Backend>(b: &mut B, r: Gpr, v: B::V<W64>, use_sp: bool) {
    if r.0 == 31 {
        if use_sp {
            b.set(sp_ref(), v);
        }
    } else {
        b.set(r.state(), v);
    }
}

/// `r` に W 値を書く（W64 へゼロ拡張）。
pub fn write_w<B: Backend>(b: &mut B, r: Gpr, v: B::V<W32>, use_sp: bool) {
    let e = b.zext::<W32, W64>(v);
    write(b, r, e, use_sp);
}

pub(super) fn k64<B: Backend>(b: &mut B, v: u64) -> B::V<W64> {
    b.konst::<W64>(v)
}

pub(super) fn k32<B: Backend>(b: &mut B, v: u32) -> B::V<W32> {
    b.konst::<W32>(v)
}

pub(super) fn k16<B: Backend>(b: &mut B, v: u16) -> B::V<W16> {
    b.konst::<W16>(v)
}

fn k<B: Backend, W: Width>(b: &mut B, v: u128) -> B::V<W> {
    b.konst::<W>(W::from_u128(v))
}

pub(super) fn true_b<B: Backend>(b: &mut B) -> B::B {
    let t = k64(b, 1);
    let z = k64(b, 0);
    b.cmp::<W64>(Cmp::Ne, t, z)
}

pub(super) fn false_b<B: Backend>(b: &mut B) -> B::B {
    let t = k64(b, 0);
    let z = k64(b, 0);
    b.cmp::<W64>(Cmp::Ne, t, z)
}

pub(super) fn inv<B: Backend>(b: &mut B, c: B::B) -> B::B {
    let t = k64(b, 1);
    let f = k64(b, 0);
    let s = b.select::<W64>(c, f, t);
    let z = k64(b, 0);
    b.cmp::<W64>(Cmp::Ne, s, z)
}

pub(super) fn bor<B: Backend>(b: &mut B, x: B::B, y: B::B) -> B::B {
    let t = k64(b, 1);
    let f = k64(b, 0);
    let sy = b.select::<W64>(y, t, f);
    let r = b.select::<W64>(x, t, sy);
    let z = k64(b, 0);
    b.cmp::<W64>(Cmp::Ne, r, z)
}

pub(super) fn band<B: Backend>(b: &mut B, x: B::B, y: B::B) -> B::B {
    let t = k64(b, 1);
    let f = k64(b, 0);
    let sy = b.select::<W64>(y, t, f);
    let r = b.select::<W64>(x, sy, f);
    let z = k64(b, 0);
    b.cmp::<W64>(Cmp::Ne, r, z)
}

// ---- NZCV ----

pub(super) fn nzcv_bits<B: Backend>(b: &mut B, n: B::B, z: B::B, c: B::B, v: B::B) -> B::V<W64> {
    let eight = k64(b, 8);
    let four = k64(b, 4);
    let two = k64(b, 2);
    let one = k64(b, 1);
    let zero = k64(b, 0);
    let n8 = b.select::<W64>(n, eight, zero);
    let z8 = b.select::<W64>(z, four, zero);
    let c8 = b.select::<W64>(c, two, zero);
    let v8 = b.select::<W64>(v, one, zero);
    let t = b.or(n8, z8);
    let u = b.or(c8, v8);
    b.or(t, u)
}

fn get_nzcv<B: Backend>(b: &mut B) -> B::V<W64> {
    b.get(nzcv_ref())
}

pub(super) fn set_nzcv_arith<B: Backend, W: Width>(
    b: &mut B,
    res: B::V<W>,
    carry: B::B,
    ovf: B::B,
) {
    let msb = k::<B, W>(b, 1u128 << (W::BITS - 1));
    let zero = k::<B, W>(b, 0);
    let masked = b.and(res, msb);
    let n = b.cmp::<W>(Cmp::Ne, masked, zero);
    let z = b.cmp::<W>(Cmp::Eq, res, zero);
    let bits = nzcv_bits(b, n, z, carry, ovf);
    b.set(nzcv_ref(), bits);
}

pub(super) fn set_nzcv_logic<B: Backend, W: Width>(b: &mut B, res: B::V<W>) {
    let msb = k::<B, W>(b, 1u128 << (W::BITS - 1));
    let zero = k::<B, W>(b, 0);
    let masked = b.and(res, msb);
    let n = b.cmp::<W>(Cmp::Ne, masked, zero);
    let z = b.cmp::<W>(Cmp::Eq, res, zero);
    let f = false_b(b);
    let bits = nzcv_bits(b, n, z, f, f);
    b.set(nzcv_ref(), bits);
}

/// 条件コードを評価する。cond: eq=0,ne=1,cs=2,cc=3,mi=4,pl=5,vs=6,vc=7,
/// hi=8,ls=9,ge=a,lt=b,gt=c,le=d,al/nv=e/f。
/// Ref: SPEC-ARM-ARM-A (Armv9-A ARM ARM 2024-09) C1.2.3.
pub(super) fn cond_eval<B: Backend>(b: &mut B, cond: u32) -> B::B {
    let nzcv = get_nzcv(b);
    let eight = k64(b, 8);
    let four = k64(b, 4);
    let two = k64(b, 2);
    let one = k64(b, 1);
    let zero = k64(b, 0);
    let mn = b.and(nzcv, eight);
    let n = b.cmp::<W64>(Cmp::Ne, mn, zero);
    let mz = b.and(nzcv, four);
    let z = b.cmp::<W64>(Cmp::Ne, mz, zero);
    let mc = b.and(nzcv, two);
    let c = b.cmp::<W64>(Cmp::Ne, mc, zero);
    let mv = b.and(nzcv, one);
    let v = b.cmp::<W64>(Cmp::Ne, mv, zero);
    match cond {
        0 => z,
        1 => inv(b, z),
        2 => c,
        3 => inv(b, c),
        4 => n,
        5 => inv(b, n),
        6 => v,
        7 => inv(b, v),
        8 => {
            // hi: C=1 && Z=0
            let nz = inv(b, z);
            band(b, c, nz)
        }
        9 => {
            // ls: C=0 || Z=1
            let nc = inv(b, c);
            bor(b, nc, z)
        }
        10 => {
            // ge: N==V
            let t = k64(b, 1);
            let f = k64(b, 0);
            let x = b.select::<W64>(n, t, f);
            let y = b.select::<W64>(v, t, f);
            b.cmp::<W64>(Cmp::Eq, x, y)
        }
        11 => {
            // lt: N!=V
            let t = k64(b, 1);
            let f = k64(b, 0);
            let x = b.select::<W64>(n, t, f);
            let y = b.select::<W64>(v, t, f);
            b.cmp::<W64>(Cmp::Ne, x, y)
        }
        12 => {
            // gt: Z==0 && N==V
            let t = k64(b, 1);
            let f = k64(b, 0);
            let x = b.select::<W64>(n, t, f);
            let y = b.select::<W64>(v, t, f);
            let eq = b.cmp::<W64>(Cmp::Eq, x, y);
            let nz = inv(b, z);
            band(b, nz, eq)
        }
        13 => {
            // le: Z==1 || N!=V
            let t = k64(b, 1);
            let f = k64(b, 0);
            let x = b.select::<W64>(n, t, f);
            let y = b.select::<W64>(v, t, f);
            let ne = b.cmp::<W64>(Cmp::Ne, x, y);
            bor(b, z, ne)
        }
        _ => true_b(b),
    }
}
