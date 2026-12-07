// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ソフトウェア TLB と JIT 用シャドウ TLB エントリである。

use std::cell::RefCell;

use crate::frame::PageFrame;
use crate::{PageNo, Perms};

/// アドレス空間ごとの直接写像 TLB の段数。2 冪とする。
pub(crate) const TLB_ENTRIES: usize = 4096;

/// JIT の生成コードから直接引くための固定レイアウト TLB 項目。
/// 32 バイトちょうど。`tag` はページ番号で、無効は `u64::MAX`
/// （有効なページ番号になり得ない）。`host` はフレームの先頭を
/// 指す生ポインタで、命は本体側の TLB 項目の `Arc` が握る。
/// 本体の項目が死ぬとき必ず同時にこちらも無効化するので、
/// 生ポインタが dangling になることはない。
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct JitTlbEntry {
    pub tag: u64,
    pub host: u64,
    pub perms: u64,
    pub pad: u64,
}

/// shadow 項目の `perms` に載せる直接書き込み可能ビット（bit 8）。
/// 生成コードの store fast path はこのビットがある項目にだけ
/// 直接書く。フレームが独占で、コードでもファイル共有でもない
/// ときだけ充填時に立てる。
pub const JIT_TLB_DIRECT_W: u64 = 0x100;

/// 無効な項目。
pub const JIT_TLB_INVALID: JitTlbEntry = JitTlbEntry {
    tag: u64::MAX,
    host: 0,
    perms: 0,
    pad: 0,
};

/// shadow TLB の段数。本体と同じにする。
pub const JIT_TLB_ENTRIES: usize = TLB_ENTRIES;

pub(crate) fn new_tlb() -> RefCell<Vec<Option<TlbEntry>>> {
    RefCell::new(vec![None; TLB_ENTRIES])
}

pub(crate) fn tlb_index(no: PageNo) -> usize {
    (no.0 as usize) & (TLB_ENTRIES - 1)
}

/// vCPU ごとの変換キャッシュ。直接写像の小さな表として持つ。
#[derive(Clone, Debug)]
pub struct Tlb {
    entries: Vec<Option<TlbEntry>>,
}

#[derive(Clone, Debug)]
pub(crate) struct TlbEntry {
    pub(crate) tag: PageNo,
    pub(crate) frame: PageFrame,
    pub(crate) perms: Perms,
}

impl Tlb {
    #[must_use]
    pub fn new(size: usize) -> Self {
        Self {
            entries: vec![None; size.max(1)],
        }
    }

    /// 添字を計算する。タグの比較は呼び出し側で行う。
    #[must_use]
    pub fn index(&self, no: PageNo) -> usize {
        (no.0 as usize) % self.entries.len()
    }

    /// 項目を更新する。
    pub fn insert(&mut self, no: PageNo, frame: PageFrame, perms: Perms) {
        let i = self.index(no);
        self.entries[i] = Some(TlbEntry {
            tag: no,
            frame,
            perms,
        });
    }

    /// 項目を探す。タグが一致しなければ `None`。
    #[must_use]
    pub fn lookup(&self, no: PageNo) -> Option<(&PageFrame, Perms)> {
        let i = self.index(no);
        match &self.entries[i] {
            Some(e) if e.tag == no => Some((&e.frame, e.perms)),
            _ => None,
        }
    }

    /// すべて無効化する。写像の変更、ブロックの無効化で呼ぶ。
    pub fn invalidate_all(&mut self) {
        for e in self.entries.iter_mut() {
            *e = None;
        }
    }
}
