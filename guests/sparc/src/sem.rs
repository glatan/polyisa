// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC の命令意味論。バックエンドに対して総称的に書く。
//!
//! 分岐は即時に飛ばず npc だけを書き換え、遅延スロットの1命令を
//! 実行してから `commit` で pc を npc に進める。遅延スロットの命令は
//! 分岐命令の pc + 4 からフェッチする（npc からではない）。分岐の
//! annul が立っているときは、`delay_slot` が遅延スロットの命令を
//! 実行しない。遅延スロット内の例外の `in_delay_slot` 修正は
//! 実行ループ側の責務で、ここでは `false` を置くだけである。
//! 見える out/local/in は CWP と `nwindows` パラメータで
//! レジスタファイル上の位置が変わる。SAVE は V7/V8 では CWP を
//! 1 減らし、V9 では 1 増やす（RESTORE はその逆）。ウィンドウの
//! あふれと不足は OS パーソナリティが再現する（段階 15 の SP12）。
//! V7/V8 は整数レジスタの演算を 32 ビットで、V9 は 64 ビットで行う
//! （`word64` パラメータ）。
//!
//! 出典は SPEC-SPARC-V7 (Solbourne 101482-00)、SPEC-SPARC-V8
//! (Version 8)、SPEC-SPARC-V9 (SAV09R1459912) である。
//! Ref: SPEC-SPARC-V7.
//! Ref: SPEC-SPARC-V8 (Version 8).
//! Ref: SPEC-SPARC-V9.

mod alu;
mod control;
mod dispatch;
mod fp;
mod mem;
mod state;
mod vis;

pub use alu::{
    add, addcc, addx, addxcc, and, andcc, andn, andncc, mulscc, mulx, or, orcc, orn, orncc, sdiv,
    sdivcc, sdivx, sethi, sll, smul, smulcc, sra, srl, sub, subcc, subx, subxcc, udiv, udivcc,
    udivx, umul, umulcc, xnor, xnorcc, xor, xorcc,
};
pub use control::{
    bicc, bpcc, bpr, call, commit, delay_slot, delay_slot_exec, fbfcc, fbpfcc, jmpl, nop,
    privileged, rdccr, rdpc, rdy, restore, restored, ret, save, saved, ticc, unimp, wrccr, wry,
};
pub use dispatch::exec;
pub use mem::{ld, ldd, ldsb, ldsh, ldstub, ldsw, ldub, lduh, ldx, st, stb, std, sth, stx, swap};
pub use state::{
    Fpr, Gpr, Src2, annul_ref, asi_ref, canrestore_ref, cansave_ref, ccr_ref, cwp_ref, fprs_ref,
    fsr_ref, gsr_ref, npc_ref, pc_ref, psr_ref, tick_ref, tstate_ref, tt_ref, y_ref,
};
