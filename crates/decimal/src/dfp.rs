// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 十進浮動小数点（IEEE 754 の decimal32/64/128）。
//!
//! 値は符号・種別・係数・指数の組 `(neg, kind, coef, exp)` で、
//! 有限値は `±coef * 10^exp` を表す。係数は最上位桁から並ぶ
//! `Vec<u8>`（各要素 0〜9）で、先頭の 0 は正規化して持たない。
//! 文脈 `Ctx` は precision・指数範囲・丸め・clamp を運び、演算は
//! `finish` で文脈を適用する。例外は条件フラグ `cond` の和で返す。
//! エンコードは DPD 組合せフィールドの規則に従う。
// Ref: SPEC-DECIMAL-ARITH (演算・条件・DPD), SPEC-IEEE754 (2008).

mod arith;
mod context;
mod format;

#[cfg(test)]
mod tests;

pub use context::{Ctx, Dec, Kind, Rm, cond};
pub use format::{DfpFmt, FMT_D32, FMT_D64, FMT_D128, decode, encode};
