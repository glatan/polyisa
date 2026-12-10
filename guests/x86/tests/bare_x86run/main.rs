// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 実行ループの結合テストである。
//!
//! 手組みのバイト列をゲストメモリに置き、フェッチ・デコード・ディスパッチ・
//! 命令ポインタ進行・トラップ退出を ISA 機能領域ごとのサブモジュールで確かめる。

mod amx_ace;
mod apx;
mod avx10;
mod avx512;
mod avx_fma_vnni_xop;
mod avx_moves_cvt;
mod avx_permute_gather;
mod avx_vex_core;
mod bit_atomic;
mod control_flow;
mod crypto;
mod flag_ops;
mod harness;
mod integer_add_sub;
mod integer_and;
mod integer_cmp_test;
mod integer_inc_dec;
mod integer_logic_flags;
mod integer_mov_ea;
mod integer_mul_div_ext;
mod integer_not_neg;
mod integer_or;
mod integer_xor;
mod mmx_sse_int;
mod mode16;
mod sse_fp;
mod string_stack;
mod system_exc;
mod x87_basic_transcendental;
mod x87_bcd_compare_env;
mod x87_denormal_special;
mod x87_exceptions_pending;
mod x87_rounding_precision;
mod x87_stack_exceptions;
mod x87_stack_load_store;
