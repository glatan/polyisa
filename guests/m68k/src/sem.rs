// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! m68k 最小の命令意味論。バックエンドに対して総称的に書く。
//!
//! CPU 状態の参照・EA 評価・命令ごとの意味論を持つ。spec の宣言に
//! 従って命令群を段階的に実装している。
//!
//! 出典は SPEC-M68K-PRM (M68000PM/AD Rev 1) である。
//! Ref: SPEC-M68K-PRM (Rev 1).

mod arith;
mod bitfield;
mod control_flow;
mod data_mov;
mod logic_shift;
mod mul_div_bcd;
mod state;
mod system;

pub(crate) use state::drd;
pub use state::{
    A, D, Fp, Fpcr, Fpiar, Fpsr, Ssp, Usp, areg, ccr_ref, pc_ref, set_areg, sr_bit, sr_ref,
};
pub use system::deliver;

use polyisa_sem::{Backend, ExceptionKind, Flow, GuestException};

use arith::{ImmOp, addq, addx_subx, arith, cas, cmp_, cmpm, imm_arith, neg_};
use bitfield::{BfOp, bf};
use control_flow::{branch_rel, dbcc, jmp_jsr, rtr, rts, scc};
use data_mov::{
    exg, ext_, extb_l, lea, link, move_, movem_m2r, movem_r2m, movep, moveq, pea, swap_, unlk,
};
use logic_shift::{
    BitOp, LogicOp, ShOp, UnOp, bit_op, imm_logic, logic, shift_mem, shift_reg, unary,
};
use mul_div_bcd::{MulDiv, bcd_mem, bcd_reg, divl, muldiv, mull, nbcd};
use system::{chk, mv2ccr, mv2sr, mvfrsr, mvusp, reset, rte, stop, trapv};

/// 命令を振り分ける。
///
/// `insn` は生成デコーダの結果、`w` は命令ワード。`pc` は命令の先頭
/// アドレス。発生した例外は `deliver` がベクタへ配送する（trace/割り込みと
/// アドレスエラーの 14 バイトフレームは未接続）。reset の外部通知は
/// バス経路の接続待ち。
pub fn exec<B: Backend>(b: &mut B, insn: super::Insn, w: u64, pc: u64) -> Flow<B> {
    match insn {
        super::Insn::Nop => Ok(()),
        super::Insn::MoveB => move_(b, w, pc, 1, false),
        super::Insn::MoveW => move_(b, w, pc, 2, false),
        super::Insn::MoveL => move_(b, w, pc, 4, false),
        super::Insn::MoveaW => move_(b, w, pc, 2, true),
        super::Insn::MoveaL => move_(b, w, pc, 4, true),
        super::Insn::Moveq => moveq(b, w),
        super::Insn::Add | super::Insn::AddDn | super::Insn::AddaL => arith(b, w, pc, false),
        super::Insn::Sub | super::Insn::SubDn | super::Insn::SubaL => arith(b, w, pc, true),
        super::Insn::AddxD | super::Insn::AddxM => addx_subx(b, w, pc, false),
        super::Insn::SubxD | super::Insn::SubxM => addx_subx(b, w, pc, true),
        super::Insn::Casb => cas(b, w, pc, 1),
        super::Insn::Casw => cas(b, w, pc, 2),
        super::Insn::Casl => cas(b, w, pc, 4),
        super::Insn::Cmp | super::Insn::CmpaL => cmp_(b, w, pc),
        super::Insn::Cmpm => cmpm(b, w, pc),
        super::Insn::Addq => addq(b, w, pc, false),
        super::Insn::Subq => addq(b, w, pc, true),
        super::Insn::Addi => imm_arith(b, w, pc, ImmOp::Add),
        super::Insn::Subi => imm_arith(b, w, pc, ImmOp::Sub),
        super::Insn::Cmpi => imm_arith(b, w, pc, ImmOp::Cmp),
        super::Insn::Or | super::Insn::OrBDn | super::Insn::OrWDn | super::Insn::OrLDn => {
            logic(b, w, pc, LogicOp::Or)
        }
        super::Insn::And | super::Insn::AndBDn | super::Insn::AndWDn | super::Insn::AndLDn => {
            logic(b, w, pc, LogicOp::And)
        }
        super::Insn::Eor => logic(b, w, pc, LogicOp::Eor),
        super::Insn::Ori => imm_logic(b, w, pc, LogicOp::Or),
        super::Insn::Andi => imm_logic(b, w, pc, LogicOp::And),
        super::Insn::Eori => imm_logic(b, w, pc, LogicOp::Eor),
        super::Insn::Not => unary(b, w, pc, UnOp::Not),
        super::Insn::Clr => unary(b, w, pc, UnOp::Clr),
        super::Insn::Tst => unary(b, w, pc, UnOp::Tst),
        super::Insn::Asr => shift_reg(b, w, pc, ShOp::As, true),
        super::Insn::Asl => shift_reg(b, w, pc, ShOp::As, false),
        super::Insn::Lsr => shift_reg(b, w, pc, ShOp::Ls, true),
        super::Insn::Lsl => shift_reg(b, w, pc, ShOp::Ls, false),
        super::Insn::Roxr => shift_reg(b, w, pc, ShOp::Rox, true),
        super::Insn::Roxl => shift_reg(b, w, pc, ShOp::Rox, false),
        super::Insn::Ror => shift_reg(b, w, pc, ShOp::Ro, true),
        super::Insn::Rol => shift_reg(b, w, pc, ShOp::Ro, false),
        super::Insn::AsrM => shift_mem(b, w, pc, ShOp::As, true),
        super::Insn::AslM => shift_mem(b, w, pc, ShOp::As, false),
        super::Insn::LsrM => shift_mem(b, w, pc, ShOp::Ls, true),
        super::Insn::LslM => shift_mem(b, w, pc, ShOp::Ls, false),
        super::Insn::RoxrM => shift_mem(b, w, pc, ShOp::Rox, true),
        super::Insn::RoxlM => shift_mem(b, w, pc, ShOp::Rox, false),
        super::Insn::RorM => shift_mem(b, w, pc, ShOp::Ro, true),
        super::Insn::RolM => shift_mem(b, w, pc, ShOp::Ro, false),
        super::Insn::Btst => bit_op(b, w, pc, BitOp::Tst, false),
        super::Insn::Bchg => bit_op(b, w, pc, BitOp::Chg, false),
        super::Insn::Bclr => bit_op(b, w, pc, BitOp::Clr, false),
        super::Insn::Bset => bit_op(b, w, pc, BitOp::Set, false),
        super::Insn::BtstI => bit_op(b, w, pc, BitOp::Tst, true),
        super::Insn::BchgI => bit_op(b, w, pc, BitOp::Chg, true),
        super::Insn::BclrI => bit_op(b, w, pc, BitOp::Clr, true),
        super::Insn::BsetI => bit_op(b, w, pc, BitOp::Set, true),
        super::Insn::Bra => branch_rel(b, w, pc, None, false),
        super::Insn::Bsr => branch_rel(b, w, pc, None, true),
        super::Insn::Bcc => branch_rel(b, w, pc, Some(((w >> 8) & 0xF) as u8), false),
        super::Insn::Jmp => jmp_jsr(b, w, pc, false),
        super::Insn::Jsr => jmp_jsr(b, w, pc, true),
        super::Insn::Rts => rts(b),
        super::Insn::Rtr => rtr(b),
        super::Insn::Scc => scc(b, w, pc),
        super::Insn::Dbcc => dbcc(b, w, pc),
        super::Insn::Lea => lea(b, w, pc),
        super::Insn::Pea => pea(b, w, pc),
        super::Insn::Link => link(b, w, pc),
        super::Insn::Unlk => unlk(b, w, pc),
        super::Insn::ExgDd => exg(b, w, false, false),
        super::Insn::ExgAa => exg(b, w, true, true),
        super::Insn::ExgDa => exg(b, w, false, true),
        super::Insn::Swap => swap_(b, w),
        super::Insn::ExtW => ext_(b, w, false),
        super::Insn::ExtL => ext_(b, w, true),
        super::Insn::MovrmW => movem_r2m(b, w, pc, 2),
        super::Insn::MovrmL => movem_r2m(b, w, pc, 4),
        super::Insn::MrmemW => movem_m2r(b, w, pc, 2),
        super::Insn::MrmemL => movem_m2r(b, w, pc, 4),
        super::Insn::MovepWm => movep(b, w, pc, 2, true),
        super::Insn::MovepLm => movep(b, w, pc, 4, true),
        super::Insn::MovepWr => movep(b, w, pc, 2, false),
        super::Insn::MovepLr => movep(b, w, pc, 4, false),
        super::Insn::Mulu => muldiv(b, w, pc, MulDiv::Mulu),
        super::Insn::Muls => muldiv(b, w, pc, MulDiv::Muls),
        super::Insn::Divu => muldiv(b, w, pc, MulDiv::Divu),
        super::Insn::Divs => muldiv(b, w, pc, MulDiv::Divs),
        super::Insn::AbcdR => bcd_reg(b, w, true),
        super::Insn::AbcdM => bcd_mem(b, w, pc, true),
        super::Insn::SbcdR => bcd_reg(b, w, false),
        super::Insn::SbcdM => bcd_mem(b, w, pc, false),
        super::Insn::Nbcd => nbcd(b, w, pc),
        super::Insn::Trap => Err(b.raise(GuestException {
            kind: ExceptionKind::Trap,
            // trap #n → ベクタ 32+n。
            code: 32 + (w & 0xF),
            addr: None,
            in_delay_slot: false,
        })),
        super::Insn::Trapv => trapv(b),
        super::Insn::Linea => Err(b.raise(GuestException {
            kind: ExceptionKind::Trap,
            code: 10,
            addr: None,
            in_delay_slot: false,
        })),
        super::Insn::Linef => Err(b.raise(GuestException {
            kind: ExceptionKind::Trap,
            code: 11,
            addr: None,
            in_delay_slot: false,
        })),
        super::Insn::Chk => chk(b, w, pc),
        super::Insn::Mv2ccr => mv2ccr(b, w, pc),
        super::Insn::Mv2sr => mv2sr(b, w, pc),
        super::Insn::Mvfrsr => mvfrsr(b, w, pc),
        super::Insn::Reset => reset(b),
        super::Insn::Rte => rte(b),
        super::Insn::Stop => stop(b, w, pc),
        super::Insn::Mv2usp => mvusp(b, w, true),
        super::Insn::Mvfrusp => mvusp(b, w, false),
        super::Insn::Neg => neg_(b, w, pc, false),
        super::Insn::Negx => neg_(b, w, pc, true),
        super::Insn::Mull => mull(b, w, pc),
        super::Insn::Divl => divl(b, w, pc),
        super::Insn::ExtbL => extb_l(b, w),
        super::Insn::Bftst => bf(b, w, pc, BfOp::Tst),
        super::Insn::Bfchg => bf(b, w, pc, BfOp::Chg),
        super::Insn::Bfclr => bf(b, w, pc, BfOp::Clr),
        super::Insn::Bfset => bf(b, w, pc, BfOp::Set),
        super::Insn::Bfextu => bf(b, w, pc, BfOp::Extu),
        super::Insn::Bfexts => bf(b, w, pc, BfOp::Exts),
        super::Insn::Bfffo => bf(b, w, pc, BfOp::Ffo),
        super::Insn::Bfins => bf(b, w, pc, BfOp::Ins),
        super::Insn::Illegal => Err(b.raise(GuestException {
            kind: ExceptionKind::Trap,
            // m68k の例外ベクタ番号 4（Illegal Instruction）。
            code: 4,
            addr: None,
            in_delay_slot: false,
        })),
    }
}
