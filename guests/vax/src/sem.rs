// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! VAX の命令意味論。オペランド指定子の評価（実効アドレス・
//! 自動増減の副作用・値の読み書き）と、最小限の命令本体。
//!
//! 指定子は `specifier` のデコード結果（`Spec`/`Opnd`）を、命令内の
//! 位置情報つきで評価する。評価はオペランド順に逐一起こし、自動
//! 減の先引き・自動増の後付け・間接の読み出しは評価時点の副作用
//! とする。PC 相対の基底と即値の「オペランドアドレス」は命令内の
//! 絶対位置で決まるので、評価には各指定子の先頭・終端の絶対
//! アドレス（`pos`）を渡す。自動増減と index 乗数の刻みは
//! オペランドのデータ型のバイト数（`.a` 系も含め指定子の型文字が
//! 決める）で、index の指数はレジスタ値の乗算として足す。
//!
//! 中断可能命令（文字列・十進。本体は VX7 以降）は
//! 「反復 1 回 = 1 ステップ」の規約で走る: 未完なら建築レジスタ
//! （r0-r5 等。命令ごとの退避先は正本の規則）に進行を残し、
//! `partial_save` が PSL<FPD>=1 と `partial` に作業語を記録して
//! PC を命令先頭へ戻す。再入した同じ命令は `partial_resume` で
//! 作業語を受け取って続きから進め、完了で `partial_done` が
//! 標識を消す。部分実行のない命令の開始時にも `partial_done` を
//! 掃く（FPD=1 でない命令への FPD 再入は建築上 UNPREDICTABLE —
//! 新しい命令として走る決定的な選択）。
//! Ref: SPEC-VAX-ARM.

mod call_branch;
mod fp;
mod int_bit;
mod operand;
mod queue_string;
mod state;

pub use operand::{Loc, eval_op, fault, fp_order, loc_addr, read, trap, write};
pub use state::{
    cur_mod, fpd, partial_done, partial_insn, partial_resume, partial_save, partial_work, psl_flag,
    psl_get, psl_put, psl_ref, r_get, r_ref, r_set, scb,
};

pub(crate) use operand::{eval, eval_a, eval_r, load, store};
pub(crate) use state::{cc_nzv, cc_nzvc, iv_trap, psl_flag_set};

use polyisa_engine::interp::{InterpBackend, InterpExit};

use crate::Insn;
use crate::specifier::{Fetched, Width};

/// 命令 1 個の意味論。`pos[i]` はオペランド i の指定子バイト列の
/// 先頭・終端の絶対アドレス（PC 相対の基底と即値の位置に使う）。
/// `pc0` は命令の先頭アドレス。実行時の r15 は命令の終端
/// （呼び出し側が `pc0 + f.len` に設定済み）。
// Ref: SPEC-VAX-ARM（各命令の意味論）.
pub fn exec(
    b: &mut InterpBackend,
    f: &Fetched,
    pc0: u32,
    pos: &[(u32, u32)],
) -> Result<(), InterpExit> {
    match f.insn {
        Insn::Halt => {
            // カーネルモード専用。bare はユーザーモード（psl::USER）
            // で走るので特権命令 fault になるのが常。
            return Err(if cur_mod(b) == 0 {
                InterpExit::Unimplemented("halt (kernel)".to_string())
            } else {
                fault(scb::PRIV_INSN, None)
            });
        }
        // 反復しない命令は開始時に部分実行の標識を消す。中断可能な
        // 文字列命令は各本体が partial_resume/partial_done を捌く。
        Insn::Movc3
        | Insn::Movc5
        | Insn::Cmpc3
        | Insn::Cmpc5
        | Insn::Locc
        | Insn::Skpc
        | Insn::Scanc
        | Insn::Spanc
        | Insn::Matchc
        | Insn::Movtc
        | Insn::Movtuc
        | Insn::Polyf
        | Insn::Polyd
        | Insn::Polyg
        | Insn::Polyh
        | Insn::Crc
        | Insn::Editpc => {}
        _ => partial_done(b),
    }
    match f.insn {
        Insn::Clro => {
            let d = eval(b, f, pos, 0)?;
            write(b, &d, Width::O, 0)?;
            cc_nzv(b, false, true, false);
        }
        Insn::Movp
        | Insn::Cmpp3
        | Insn::Cmpp4
        | Insn::Addp4
        | Insn::Addp6
        | Insn::Subp4
        | Insn::Subp6
        | Insn::Mulp
        | Insn::Divp
        | Insn::Cvtpl
        | Insn::Cvtlp
        | Insn::Cvtps
        | Insn::Cvtsp
        | Insn::Cvtpt
        | Insn::Cvttp
        | Insn::Ashp
        | Insn::Editpc => crate::decimal::exec(b, f, pos, pc0)?,
        _ => {
            if int_bit::try_exec_int_bit(b, f, pos)?
                || queue_string::try_exec_queue_str(b, f, pc0, pos)?
                || call_branch::try_exec_call_branch(b, f, pos)?
                || fp::try_exec_fp(b, f, pc0, pos)?
            {
                return Ok(());
            }
            return Err(InterpExit::Unimplemented(format!("{:?}", f.insn)));
        }
    }
    Ok(())
}
