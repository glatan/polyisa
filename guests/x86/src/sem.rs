// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 の命令意味論（レガシー経路）。`Backend` トレイトに対してジェネリックに記述する。
//!
//! 出典は SPEC-X86-INTEL-SDM Combined v093（2026-09-24）である。
//! Ref: SPEC-X86-INTEL-SDM (v093).

mod alu_add;
mod alu_and;
mod alu_or;
mod alu_sub;
mod alu_xor_not;
mod bit_test_scan;
mod cmov;
mod cmp_byte_word;
mod cmp_dword_qword;
mod control_flow;
mod flags;
mod mov_byte_word;
mod mov_dword_qword;
mod mov_ext;
mod mov_lea_xchg;
mod mul_div;
mod rotate_double;
mod shift;
mod sse_packed_int;
mod sse_packed_mov_shuf;
mod sse_scalar_arith_cmp;
mod sse_scalar_mov_cvt;
mod stack_string;
mod state;
mod system;
mod test_ops;
mod x87;
mod x87_ext_add;
mod x87_ext_cvt;
mod x87_ext_mul_div;
mod x87_ext_round_norm;
mod x87_ext_status_tag;

pub use alu_add::*;
pub use alu_and::*;
pub use alu_or::*;
pub use alu_sub::*;
pub use alu_xor_not::*;
pub use bit_test_scan::*;
pub use cmov::*;
pub use cmp_byte_word::*;
pub use cmp_dword_qword::*;
pub use control_flow::*;
pub use flags::*;
pub use mov_byte_word::*;
pub use mov_dword_qword::*;
pub use mov_ext::*;
pub use mov_lea_xchg::*;
pub use mul_div::*;
pub use rotate_double::*;
pub use shift::*;
pub use sse_packed_int::*;
pub use sse_packed_mov_shuf::*;
pub use sse_scalar_arith_cmp::*;
pub use sse_scalar_mov_cvt::*;
pub use stack_string::*;
pub use state::*;
pub use system::*;
pub use test_ops::*;
pub use x87::*;

pub(crate) use flags::{
    FLAG_AF, FLAG_CF, FLAG_OF, FLAG_OSZPCA, FLAG_PF, FLAG_SF, FLAG_ZF, of_num, pf_bit, pick,
    read_af, read_cf, read_of, read_pf, read_sf, read_zf, sf_num, szp_bits, update_add_flags,
    update_addc_flags, update_logic_flags, update_sub_flags, update_subb_flags,
};
pub(crate) use mul_div::div0;
pub(crate) use state::{DATA_READ, DATA_WRITE, read8, write8};
pub(crate) use x87::{
    pop_st, push_ext, push_f32, push_f64, push_i32, push_i64, read_st, read_st_source, write_st,
    write_st_data,
};
pub(crate) use x87_ext_add::*;
pub(crate) use x87_ext_cvt::*;
pub(crate) use x87_ext_mul_div::*;
pub(crate) use x87_ext_round_norm::*;
pub(crate) use x87_ext_status_tag::*;
