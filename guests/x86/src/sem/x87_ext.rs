// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 80 ビット拡張倍精度の内部演算・変換・丸め・例外処理の補助関数である。

mod arith_add;
mod arith_mul_div;
mod cvt_ext;
mod round_norm;
mod status_tag;

pub(crate) use arith_add::*;
pub(crate) use arith_mul_div::*;
pub(crate) use cvt_ext::*;
pub(crate) use round_norm::*;
pub(crate) use status_tag::*;
