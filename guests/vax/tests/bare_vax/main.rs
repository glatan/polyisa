// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! VAX 実行ループおよび命令セットの結合テストである（VX2〜VX12）。
//!
//! オペコード・オペランド指定子・実行ループ・整数演算・ビット操作・
//! 文字列・分岐呼出・浮動小数点・十進演算・モデル差と時間をサブモジュールで検証する。

mod bit_field_loop;
mod branch_call;
mod decimal_string;
mod decode_specifier;
mod exec_loop;
mod floating_point;
mod harness;
mod integer_arith;
mod model_timing;
mod queue_string;
