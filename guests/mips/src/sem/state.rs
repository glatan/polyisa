// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS の CPU 状態参照・ビット操作・例外/オーバーフロー補助である。

use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{Backend, Cmp, ExceptionKind, Flow, GuestException, StateRef, W32, W64};

use crate::CpuState;

/// 整数レジスタ番号。`$0` は読むと 0、書き込みは捨てる。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Gpr(pub u8);

impl Gpr {
    /// CPU 状態の対応する要素を指す。
    pub fn state(self) -> StateRef<W64> {
        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, g) + (self.0 as usize) * 8)
    }

    /// `$0` かどうか。
    pub fn is_zero(self) -> bool {
        self.0 == 0
    }
}

/// pc を指す。
pub fn pc_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, pc))
}

/// npc を指す。
pub fn npc_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, npc))
}

/// HI を指す。
pub fn hi_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, hi))
}

/// LO を指す。
pub fn lo_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, lo))
}

/// 0 除算で HI/LO に 0 を書くかの旗。0 は保つ。
pub fn div_zero_writes_zero_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, div_zero_writes_zero))
}

/// branch-likely の遅延スロット無効化フラグを指す。
pub fn nullify_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, nullify))
}

/// 64 ビットモデルかどうかのフラグを指す。
pub fn is64_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, is64))
}

/// ユーザーモードの HW レジスタ `hwr[i]` を指す（RDHWR $0〜$3）。
pub fn hwr_ref(i: u8) -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, hwr) + usize::from(i) * 8)
}

pub(super) fn read<B: Backend>(b: &mut B, r: Gpr) -> B::V<W64> {
    if r.is_zero() {
        b.konst::<W64>(0)
    } else {
        b.get(r.state())
    }
}

pub(super) fn write<B: Backend>(b: &mut B, rd: Gpr, v: B::V<W64>) {
    if !rd.is_zero() {
        b.set(rd.state(), v);
    }
}

pub(super) fn const_w64<B: Backend>(b: &mut B, v: u64) -> B::V<W64> {
    b.konst::<W64>(v)
}

pub(super) fn bnot<B: Backend>(b: &mut B, c: B::B) -> B::B {
    let t = const_w64(b, 1);
    let f = const_w64(b, 0);
    let s = b.select::<W64>(c, f, t);
    let z = const_w64(b, 0);
    b.cmp::<W64>(Cmp::Ne, s, z)
}

pub(super) fn bor<B: Backend>(b: &mut B, x: B::B, y: B::B) -> B::B {
    let t = const_w64(b, 1);
    let f = const_w64(b, 0);
    let sy = b.select::<W64>(y, t, f);
    let r = b.select::<W64>(x, t, sy);
    let z = const_w64(b, 0);
    b.cmp::<W64>(Cmp::Ne, r, z)
}

pub(super) fn band<B: Backend>(b: &mut B, x: B::B, y: B::B) -> B::B {
    let t = const_w64(b, 1);
    let f = const_w64(b, 0);
    let sy = b.select::<W64>(y, t, f);
    let r = b.select::<W64>(x, sy, f);
    let z = const_w64(b, 0);
    b.cmp::<W64>(Cmp::Ne, r, z)
}

pub(super) fn bfalse<B: Backend>(b: &mut B) -> B::B {
    let z = const_w64(b, 0);
    b.cmp::<W64>(Cmp::Eq, z, z)
}

pub(super) fn word_read(endian: Endian) -> Access {
    Access {
        endian,
        align: Align::Natural,
        kind: AccessKind::DataRead,
    }
}

pub(super) fn word_write(endian: Endian) -> Access {
    Access {
        endian,
        align: Align::Natural,
        kind: AccessKind::DataWrite,
    }
}

pub(super) fn div_zero_result<B: Backend>(
    b: &mut B,
    is_zero: B::B,
    old_lo: B::V<W64>,
    old_hi: B::V<W64>,
    new_lo: B::V<W64>,
    new_hi: B::V<W64>,
) -> (B::V<W64>, B::V<W64>) {
    let flag: B::V<W64> = b.get(div_zero_writes_zero_ref());
    let zero = b.konst::<W64>(0);
    let clear = b.cmp::<W64>(Cmp::Ne, flag, zero);
    let kept_lo = b.select::<W64>(clear, zero, old_lo);
    let kept_hi = b.select::<W64>(clear, zero, old_hi);
    let lo = b.select::<W64>(is_zero, kept_lo, new_lo);
    let hi = b.select::<W64>(is_zero, kept_hi, new_hi);
    (lo, hi)
}

/// 32 ビット命令の結果をレジスタ約束に正規化する。
/// 64 ビットモデルでは MIPS64 の規約どおり符号拡張、
/// 32 ビットモデルでは従来どおり下位 32 ビットのゼロ拡張。
pub(super) fn mask32<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let s = sext32(b, v);
    let lo = b.konst::<W64>(0xffff_ffff);
    let z = b.and::<W64>(v, lo);
    let flag: B::V<W64> = b.get(is64_ref());
    let zero = b.konst::<W64>(0);
    let is64 = b.cmp::<W64>(Cmp::Ne, flag, zero);
    b.select::<W64>(is64, s, z)
}

/// 下位 32 ビットのゼロ拡張。
pub(super) fn zext32<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let lo = b.konst::<W64>(0xffff_ffff);
    b.and::<W64>(v, lo)
}

/// 64 ビット演算の結果をモデル幅に合わせる。
/// 64 ビットモデルは全幅、32 ビットモデルは下位 32 ビットのゼロ拡張。
pub(super) fn keep_w<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let z = zext32(b, v);
    let flag: B::V<W64> = b.get(is64_ref());
    let zero = b.konst::<W64>(0);
    let is64 = b.cmp::<W64>(Cmp::Ne, flag, zero);
    b.select::<W64>(is64, v, z)
}

pub(super) fn sext32<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let w: B::V<W32> = b.trunc::<W64, W32>(v);
    b.sext::<W32, W64>(w)
}

/// 全幅比較（slt/分岐・トラップの符号比較）のオペランド。
/// 64 ビットモデルは全幅、32 ビットモデルは符号拡張 32 ビットで比較する。
pub(super) fn sext_w<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let s = sext32(b, v);
    let flag: B::V<W64> = b.get(is64_ref());
    let zero = b.konst::<W64>(0);
    let is64 = b.cmp::<W64>(Cmp::Ne, flag, zero);
    b.select::<W64>(is64, v, s)
}

/// 全幅比較（sltu/sltiu）のオペランド。
/// 64 ビットモデルは全幅、32 ビットモデルはゼロ拡張 32 ビットで比較する。
pub(super) fn zext_w<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let m = mask32(b, v);
    let flag: B::V<W64> = b.get(is64_ref());
    let zero = b.konst::<W64>(0);
    let is64 = b.cmp::<W64>(Cmp::Ne, flag, zero);
    b.select::<W64>(is64, v, m)
}

pub(super) fn set01<B: Backend>(b: &mut B, rd: Gpr, cond: B::B) {
    let one = b.konst::<W64>(1);
    let zero = b.konst::<W64>(0);
    let chosen = b.select::<W64>(cond, one, zero);
    write(b, rd, chosen);
}

pub(super) fn raise_trap<B: Backend>(b: &mut B) -> Flow<B> {
    Err(b.raise(GuestException {
        kind: ExceptionKind::Trap,
        code: 0,
        addr: None,
        in_delay_slot: false,
    }))
}

pub(super) fn add_overflow<B: Backend>(
    b: &mut B,
    x: B::V<W64>,
    y: B::V<W64>,
    sum: B::V<W64>,
) -> Flow<B> {
    let sign = b.konst::<W64>(0x8000_0000);
    let sx = b.and::<W64>(x, sign);
    let sy = b.and::<W64>(y, sign);
    let ss = b.and::<W64>(sum, sign);
    let same = b.cmp::<W64>(Cmp::Eq, sx, sy);
    let differ = b.cmp::<W64>(Cmp::Ne, sx, ss);
    b.if_then(same, |b| {
        b.if_then(differ, |b| raise_trap(b))?;
        Ok(())
    })
}

pub(super) fn sub_overflow<B: Backend>(
    b: &mut B,
    x: B::V<W64>,
    y: B::V<W64>,
    diff: B::V<W64>,
) -> Flow<B> {
    let sign = b.konst::<W64>(0x8000_0000);
    let sx = b.and::<W64>(x, sign);
    let sy = b.and::<W64>(y, sign);
    let ss = b.and::<W64>(diff, sign);
    let differ_in = b.cmp::<W64>(Cmp::Ne, sx, sy);
    let differ_out = b.cmp::<W64>(Cmp::Ne, sx, ss);
    b.if_then(differ_in, |b| {
        b.if_then(differ_out, |b| raise_trap(b))?;
        Ok(())
    })
}

pub(super) fn ea<B: Backend>(b: &mut B, rs: Gpr, imm: i32) -> B::V<W64> {
    let base = read(b, rs);
    let off = b.konst::<W64>(imm as i64 as u64);
    b.add::<W64>(base, off)
}

pub(super) fn data_acc(endian: Endian, align: Align, kind: AccessKind) -> Access {
    Access {
        endian,
        align,
        kind,
    }
}
