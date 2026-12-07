// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! s390/zArchitecture（ユーザーモード）の意味論。`polyisa_sem` の
//! バックエンド上に命令ごとの作用を書く。
//!
//! 生成デコーダが Insn へ振り分けたあと、0xB2/0xB9/0xB3/0xE3/0xEB/0xEC/
//! 0xED/0xE5 の 2 バイトオペコード空間はここで機能フィールドを読んで
//! さらに振り分ける。CC（条件コード）は `CpuState.cc` に格納する。
//!
//! 文字列命令（MVCL/MVCLE/CLCL/CLCLE/MVST/CLST 等）は 1 ステップに
//! 一定バイト数だけ進め、未完なら `jump(pc)` で再実行する。これは
//! docs/architecture/execution.md の反復命令の規約に従う。
//!
//! 出典は SPEC-S390-ZARCH-POP（SA22-7832）と SPEC-S390-ESA390-POP。
//! DFP・HFP・10 進演算は範囲外で Unimplemented に落とす（GAP。
//! lib.rs の説明を参照）。
// Ref: SPEC-S390-ZARCH-POP (SA22-7832-14), SPEC-S390-ESA390-POP (SA22-7201-08).

mod bfp;
mod ri_ril;
mod rr_dispatch;
mod rx_rs_si;
mod rxy_rie;
mod state;
mod string_ss;
mod sys_rre;

pub use bfp::{b3, ed};
pub use ri_ril::{ri, ril};
pub use rr_dispatch::{exec, exec2};
pub use rx_rs_si::{rs, rx};
pub use rxy_rie::{e3, e5, eb, ec};
pub use state::{
    Acr, Fpr, Gpr, amask_ref, cc_ref, clk_ref, execute_target, fpc_ref, pm_ref, resolve_execute,
};
pub use string_ss::ss;
pub use sys_rre::{b9, s_b2};
