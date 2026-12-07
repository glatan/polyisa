// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC Linux の LWS（Light-Weight Syscall）原子的操作ハンドラである。

use polyisa_engine::bare::BareEnv;
use polyisa_guest_parisc::sem;
use polyisa_mem::{AccessKind, VirtAddr};
use polyisa_sem::Backend as _;

use super::Linux;
use crate::TrapOutcome;
use crate::parisc::{errno, lws};

impl Linux {
    /// LWS-CAS（gate::LWS）。`r20`=副番号、`r26`=adr。
    /// 状態は `r21`（0/-errno）。which 表はカーネルの `lws_table`
    /// （0=CAS32、1=CAS64、2=CAS2、3=atomic_xchg、4=atomic_store、
    /// 5 以上は ENOSYS）。
    /// which=0（CAS）: `r25`=old、`r24`=new。読めた元の値は `r28`
    /// に返す。
    /// which=1 は 32 ビットカーネルでは ENOSYS（lws_exit_nosys）。
    /// which=2（CAS2）: `r25`/`r24` は old/new 値へのポインタ、
    /// `r23` はサイズコード。`r28` は成否（0=成功、非0=失敗）。
    /// which=3（atomic_xchg）: `r25`=サイズコード、`r24`=new 値への
    /// ポインタ、`r23`=旧値の書き戻し先。
    /// which=4（atomic_store）: `r25`=サイズコード、`r24`=値への
    /// ポインタ。
    /// 正本の `lws_start` は which<5 のディスパッチ前に `r28` を
    /// `lws_table` の番地で破壊する（"Scratch use of r28"）。
    /// which>=5 は `comiclr,>>`→`b,n lws_exit_nosys` が先行する
    /// ため `r28` は不変。プローブ域（ロック・クリティカル部の前）
    /// のフォルトは `lws_fault`（`r28`=1、`r21`=-EFAULT）、
    /// クリティカル部のフォルトは `lws_pagefault`（`r28`=3、
    /// `r21`=-EAGAIN）。ロック競合（EAGAIN、`r28`=1/2）は単一
    /// スレッドモデルでは起きないため対象外。
    // Ref: SRC-LINUX — arch/parisc/kernel/syscall.S
    // `lws_start` / `lws_table` / `lws_compare_and_swap`
    // / `lws_compare_and_swap_2` / `lws_atomic_xchg`
    // / `lws_atomic_store` / `lws_fault` / `lws_pagefault`。
    pub(super) fn lws(&mut self, env: &mut BareEnv) -> TrapOutcome {
        let which = Self::arg(env, 6); // r20
        let adr = Self::arg(env, 0);
        let old = Self::arg(env, 1);
        let new = Self::arg(env, 2);
        if which < lws::ENTRIES {
            // `ldo R%lws_table(%r1),%r28` — ディスパッチ前の
            // スクラッチ破壊。
            Self::ret(env, lws::TABLE_ADDR);
        }
        let status: u32 = match which {
            lws::CAS => self.lws_cas(env, adr, old, new),
            // which=1（CAS64）は 32 ビットカーネルでは
            // `b,n lws_exit_nosys`（r28 は上で破壊済み）。
            lws::CAS64 => errno::ENOSYS,
            lws::CAS2 => self.lws_cas2(env, adr, old, new),
            lws::XCHG => self.lws_xchg(env, adr),
            lws::STORE => self.lws_store(env, adr),
            // which>=5 は r28 不変のまま lws_exit_nosys。
            _ => errno::ENOSYS,
        };
        env.backend
            .set(sem::Gr(21).state(), (-(status as i64)) as u64);
        TrapOutcome::Handled
    }

    /// `lws_fault`（プローブ域のフォルト）: `r28`=1、`r21`=-EFAULT。
    // Ref: SRC-LINUX — syscall.S `lws_fault`
    // （ldo 1(%r0),%r28 / ldo -EFAULT(%r0),%r21）。
    fn lws_fault(env: &mut BareEnv) -> u32 {
        Self::ret(env, 1);
        errno::EFAULT
    }

    /// `lws_pagefault`（クリティカル部のフォルト）: `r28`=3、
    /// `r21`=-EAGAIN。プローブを通った後のロード/ストアがページ
    /// 跨ぎ等でフォルトした場合に到達する。
    // Ref: SRC-LINUX — syscall.S `lws_pagefault`
    // （ldo 3(%r0),%r28 / ldo -EAGAIN(%r0),%r21）。
    fn lws_pagefault(env: &mut BareEnv) -> u32 {
        Self::ret(env, 3);
        errno::EAGAIN
    }

    /// LWS `which=0`（CAS、`lws_compare_and_swap`）。
    /// `r26`=adr、`r25`=old、`r24`=new。読めた元の値は `r28` に
    /// 返す（不一致でも）。正本は比較の前に `ldw`+`proberi`+
    /// `stbys,e` で r26 の読み・書き可否を無条件に検査する。
    /// 非整列 adr は整列検査をせず、非整列データ参照トラップの
    /// `handle_unaligned` によるエミュレートで成立する（`stbys,e`
    /// も非整列 adr では語先頭〜adr 未満を 0 で埋める副作用を
    /// 持つ）。
    // Ref: SRC-LINUX — arch/parisc/kernel/syscall.S
    // `lws_compare_and_swap`（traps.c/unaligned.c の非整列
    // エミュレート経路を含む）。
    fn lws_cas(&mut self, env: &mut BareEnv, adr: u64, old: u64, new: u64) -> u32 {
        let Some(cur) = self.get32(env, adr) else {
            return Self::lws_fault(env);
        };
        if !self.stbys_probe(env, adr) {
            return Self::lws_fault(env);
        }
        Self::ret(env, cur);
        if cur == old && !self.write_bytes(env, adr, &(new as u32).to_be_bytes()) {
            return Self::lws_pagefault(env);
        }
        0
    }

    /// LWS `which=2`（CAS2、`lws_compare_and_swap_2`）。
    /// `r23`=サイズコード（0/1/2/3 → 8/16/32/64 ビット。>=4 は
    /// ENOSYS）。`r25`/`r24` から old/new を読み、`adr` の
    /// `size` バイトと比較して一致なら new を書く。`r28` は
    /// 0=成功・非0=不一致。正本は `cas2_lock_start` で r26 を
    /// 語整列した番地に `ldw`+`proberi`+`stbys,e` を無条件実行
    /// してからロック・比較に入る。
    // Ref: SRC-LINUX — arch/parisc/kernel/syscall.S
    // `lws_compare_and_swap_2` / `cas2_lock_start`。
    fn lws_cas2(&mut self, env: &mut BareEnv, adr: u64, old_p: u64, new_p: u64) -> u32 {
        let size = Self::arg(env, 3); // r23
        if size > 3 {
            return errno::ENOSYS;
        }
        let n = 1usize << size;
        let (Some(old), Some(new)) = (
            self.read_bytes(env, old_p, n),
            self.read_bytes(env, new_p, n),
        ) else {
            return Self::lws_fault(env);
        };
        if self.read_bytes(env, adr & !3, 4).is_none() || !self.stbys_probe(env, adr & !3) {
            return Self::lws_fault(env);
        }
        let Some(cur) = self.read_bytes(env, adr, n) else {
            return Self::lws_pagefault(env);
        };
        if cur != old {
            Self::ret(env, 1);
            return 0;
        }
        if !self.write_bytes(env, adr, &new) {
            return Self::lws_pagefault(env);
        }
        Self::ret(env, 0);
        0
    }

    /// LWS `which=3`（atomic_xchg、`lws_atomic_xchg`）。
    /// `r25`=サイズコード（0/1/2/3 → 8/16/32/64 ビット。>=4 は
    /// ENOSYS）、`r24`=new 値へのポインタ、`r23`=旧値の書き戻し先。
    /// カーネルの代入順どおり「`*r23 = *r26` → `*r26 = *r24`」で、
    /// `r28` は 0=成功・非0=失敗。
    /// 正本は各 arm で `*r24` の読み（+proberi）と `*r23` への
    /// `stbys,e`（8/16bit は語整列した番地、32bit は r23 そのもの、
    /// 64bit は語整列した 2 語）を行い、ついで `atomic_xchg_start`
    /// で語整列した r26 の `ldw`+`stbys,e` を実行してから
    /// クリティカル部に入る（部分書き込みを残さない）。
    // Ref: SRC-LINUX — arch/parisc/kernel/syscall.S `lws_atomic_xchg`
    // / `atomic_xchg_start`。
    fn lws_xchg(&mut self, env: &mut BareEnv, adr: u64) -> u32 {
        let size = Self::arg(env, 1); // r25
        let new_p = Self::arg(env, 2); // r24
        let old_p = Self::arg(env, 3); // r23
        if size > 3 {
            return errno::ENOSYS;
        }
        let n = 1usize << size;
        if self.read_bytes(env, new_p, n).is_none() {
            return Self::lws_fault(env);
        }
        let old_ok = match size {
            3 => self.stbys_probe(env, old_p & !3) && self.stbys_probe(env, (old_p & !3) + 4),
            2 => self.stbys_probe(env, old_p),
            _ => self.stbys_probe(env, old_p & !3),
        };
        if !old_ok {
            return Self::lws_fault(env);
        }
        if self.read_bytes(env, adr & !3, 4).is_none() || !self.stbys_probe(env, adr & !3) {
            return Self::lws_fault(env);
        }
        let Some(cur) = self.read_bytes(env, adr, n) else {
            return Self::lws_pagefault(env);
        };
        if !self.write_bytes(env, old_p, &cur) {
            return Self::lws_pagefault(env);
        }
        let Some(new) = self.read_bytes(env, new_p, n) else {
            return Self::lws_pagefault(env);
        };
        if !self.write_bytes(env, adr, &new) {
            return Self::lws_pagefault(env);
        }
        Self::ret(env, 0);
        0
    }

    /// LWS `which=4`（atomic_store、`lws_atomic_store`）。
    /// `r25`=サイズコード（0/1/2/3 → 8/16/32/64 ビット。>=4 は
    /// ENOSYS）、`r24`=値へのポインタ。`*r26 = *r24`。
    /// `r28` は 0=成功・非0=失敗。正本は各 arm で `*r24` の読み、
    /// ついで `atomic_store_start` で語整列した r26 の `ldw`（読み
    /// 可否）+`stbys,e`（書き可否）を実行してからクリティカル部に
    /// 入る。
    // Ref: SRC-LINUX — syscall.S `lws_atomic_store`
    // / `atomic_store_start`。
    fn lws_store(&mut self, env: &mut BareEnv, adr: u64) -> u32 {
        let size = Self::arg(env, 1); // r25
        let val_p = Self::arg(env, 2); // r24
        if size > 3 {
            return errno::ENOSYS;
        }
        let n = 1usize << size;
        let Some(val) = self.read_bytes(env, val_p, n) else {
            return Self::lws_fault(env);
        };
        if self.read_bytes(env, adr & !3, 4).is_none() || !self.stbys_probe(env, adr & !3) {
            return Self::lws_fault(env);
        }
        if !self.write_bytes(env, adr, &val) {
            return Self::lws_pagefault(env);
        }
        Self::ret(env, 0);
        0
    }

    /// 書き込み可否のプローブ（値は書かない）。カーネルの
    /// `stbys,e`（整列番地）相当で、先頭バイトを W 要求として読む。
    // Ref: SRC-LINUX — syscall.S `stbys,e`（page fault 事前検査）。
    fn can_write(&self, env: &mut BareEnv, addr: u64) -> bool {
        let mut b = [0u8; 1];
        env.backend
            .mem
            .read(VirtAddr(addr), &mut b, self.acc(AccessKind::DataWrite))
            .is_ok()
    }

    /// `stbys,e %r0,0(addr)`（PSW.E=0）相当の書込プローブ。addr が
    /// 語の先頭バイトなら何も書かず保護だけ検査し、非整列なら語
    /// 先頭〜addr 未満を r0=0 で埋める。検査の可否を返す。
    // Ref: SPEC-PARISC-11 §5-52 / SRC-LINUX — syscall.S の
    // `stbys,e` プローブ。
    fn stbys_probe(&mut self, env: &mut BareEnv, addr: u64) -> bool {
        if !self.can_write(env, addr) {
            return false;
        }
        let pad = (addr & 3) as usize;
        pad == 0 || self.write_bytes(env, addr & !3, &[0u8; 3][..pad])
    }
}
