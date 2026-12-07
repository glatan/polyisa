// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ゲストメモリ。ソフトウェアページ表、ページフレーム、ソフトウェア TLB。
//!
//! 詳しくは [ゲストメモリ](../../../docs/architecture/memory.md) を参照。

// unsafe 許可クレート（docs/architecture/workspace.md「`unsafe` の扱い」）。
// TLB 高速経路でページフレームのホストポインタを直接読み書きするため。
#![allow(unsafe_code)]

mod diag;
mod frame;
mod space;
mod tlb;

pub use diag::{
    access_counts, frame_counts, frame_live_bytes_peak, lazy_fill_counts, mem_access_time,
    mem_instance_count, page_entry_count, tlb_counts,
};
pub use frame::PageFrame;
pub use space::AddressSpace;
pub use tlb::{JIT_TLB_DIRECT_W, JIT_TLB_ENTRIES, JIT_TLB_INVALID, JitTlbEntry, Tlb};

/// 管理の単位。ゲストのページはこの整数倍として扱う。
pub const PAGE_SIZE: u64 = 4096;
/// ページ内オフセットのマスク。
pub const PAGE_MASK: u64 = PAGE_SIZE - 1;

/// ゲストの仮想アドレス。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct VirtAddr(pub u64);

/// ページ番号（アドレスを [`PAGE_SIZE`] で割った値）。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct PageNo(pub u64);

impl VirtAddr {
    /// ページ番号とページ内オフセットに分ける。
    #[must_use]
    pub const fn split(self) -> (PageNo, u32) {
        (PageNo(self.0 / PAGE_SIZE), (self.0 % PAGE_SIZE) as u32)
    }
}

/// バイト列の解釈。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Endian {
    Le,
    Be,
}

/// アライメントの扱い。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Align {
    /// 自然な境界を要求する。違反は例外になる。
    Natural,
    /// 要求しない。境界をまたぐ場合は両ページの許可を確かめる。
    Unaligned,
}

/// アクセスの種類。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AccessKind {
    DataRead,
    DataWrite,
    Fetch,
    AtomicRw,
    LoadReserved,
    StoreConditional,
}

/// 意味論がアクセスごとに指定する属性。デコード時に決まる。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Access {
    pub endian: Endian,
    pub align: Align,
    pub kind: AccessKind,
}

impl Access {
    pub const DATA_LE: Self = Self {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::DataRead,
    };
}

/// 読み書き実行の許可。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Perms(pub u8);

impl Perms {
    pub const NONE: Self = Self(0);
    pub const R: Self = Self(1);
    pub const W: Self = Self(2);
    pub const X: Self = Self(4);
    pub const RW: Self = Self(1 | 2);
    pub const RX: Self = Self(1 | 4);

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// メモリ操作の失敗。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemError {
    PageFault,
    NotAligned,
    OutOfMemory,
}

impl core::fmt::Display for MemError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PageFault => f.write_str("ページフォールト（未写像または権限違反）"),
            Self::NotAligned => f.write_str("アライメント違反"),
            Self::OutOfMemory => f.write_str("メモリ不足"),
        }
    }
}

impl core::error::Error for MemError {}

/// 予約付きロードの予約。vCPU ごとに一つ持つ。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Reservation {
    pub addr: VirtAddr,
    pub len: u32,
    pub valid: bool,
}

impl Reservation {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            addr: VirtAddr(0),
            len: 0,
            valid: false,
        }
    }
}

#[cfg(test)]
mod tests;
