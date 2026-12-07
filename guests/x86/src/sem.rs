// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 の命令意味論（レガシー経路）。`Backend` トレイトに対してジェネリックに記述する。
//!
//! 出典は SPEC-X86-INTEL-SDM Combined v093（2026-09-24）である。
//! Ref: SPEC-X86-INTEL-SDM (v093).

mod alu_add;
mod alu_logic;
mod alu_sub;
mod cmov;
mod cmp_test;
mod control_flow;
mod data_mov;
mod flags;
mod mov_ext;
mod mul_div;
mod shift_bit;
mod sse;
mod stack_string;
mod state;
mod system;
mod x87;
mod x87_ext;

pub use alu_add::*;
pub use alu_logic::*;
pub use alu_sub::*;
pub use cmov::*;
pub use cmp_test::*;
pub use control_flow::*;
pub use data_mov::*;
pub use flags::*;
pub use mov_ext::*;
pub use mul_div::*;
pub use shift_bit::*;
pub use sse::*;
pub use stack_string::*;
pub use state::*;
pub use system::*;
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
pub(crate) use x87_ext::{
    add_ext, add_ext_nan, bit_and, bit_not, bit_or, bit_select, bool_false, clz64, cmp_f80,
    div_ext, f32_denormal, f32_to_ext, f64_denormal, f64_to_ext, f80_to_f64, f80_to_i64_occ,
    i64_to_ext, isqrt128_floor, mul_ext, x87_apply_precision, x87_arith_result_commit,
    x87_cmp_invalid, x87_commit_after_fault, x87_compare_commit, x87_encode_normalized,
    x87_exception_flag, x87_ext_to_ieee_bits, x87_ie_masked, x87_nan_select2,
    x87_normalize_denormal_operand, x87_overflow_masked_response, x87_read_tag,
    x87_round_shift64_tail, x87_stack_fault, x87_tag_from_value, x87_unmasked_exception,
    x87_unsupported_format, x87_write_tag,
};
