// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 FPU のスタック転送・比較・BCD・タグおよび環境保存命令の実行テストである（FLD・FSTP・FCOM・FNSTENV・FSAVE）。

mod bcd_compare_env;
mod stack_exceptions;
mod stack_load_store;
