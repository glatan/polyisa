// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 実行ループの結合テストである。
//!
//! 手組みのバイト列をゲストメモリに置き、フェッチ・デコード・ディスパッチ・
//! 命令ポインタ進行・トラップ退出を ISA 機能領域ごとのサブモジュールで確かめる。

mod amx_ace;
mod apx;
mod avx;
mod avx10;
mod avx512;
mod bit_atomic;
mod control_flow;
mod crypto;
mod harness;
mod integer_arith;
mod integer_cmp_test;
mod integer_logic;
mod integer_mov_ea;
mod mmx_sse_int;
mod mode16;
mod sse_fp;
mod string_stack;
mod system_exc;
mod x87_arith_exc;
mod x87_stack_env;
