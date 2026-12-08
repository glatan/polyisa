// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 比較・ビット検査演算（CMP・TEST）の意味論である。

mod cmp_byte_word;
mod cmp_dword_qword;
mod test_ops;

pub use cmp_byte_word::*;
pub use cmp_dword_qword::*;
pub use test_ops::*;
