// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! RISC-V の汎用レジスタ参照・読み書き補助・データメモリアクセス属性である。

use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{Backend, StateRef, W64};

use super::super::CpuState;

/// 整数レジスタ番号。`x0` は読むと 0、書き込みは捨てる。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Gpr(pub u8);

impl Gpr {
    /// CPU 状態の対応する要素を指す。
    pub fn state(self) -> StateRef<W64> {
        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, x) + (self.0 as usize) * 8)
    }

    /// `x0` かどうか。
    pub fn is_zero(self) -> bool {
        self.0 == 0
    }
}

pub(super) const DATA_READ: Access = Access {
    endian: Endian::Le,
    // 非整列を許す実装を選ぶ。RISC-V は非整列の扱いを実装に委ねており、
    // ユーザーモードの実行器はバイト単位で正値を返す（`ma_data` が通る）。
    // 不可分操作（LR/SC/AMO）は整列を要求するので別の属性のままである。
    // Ref: SPEC-RISCV-UNPRIV (v20260120). docs/guests/riscv.md も参照。
    align: Align::Unaligned,
    kind: AccessKind::DataRead,
};

pub(super) const DATA_WRITE: Access = Access {
    endian: Endian::Le,
    // DATA_READ と同じ理由で非整列を許す。
    align: Align::Unaligned,
    kind: AccessKind::DataWrite,
};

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
