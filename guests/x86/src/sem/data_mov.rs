// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! データ転送・アドレス計算・交換命令（MOV・LEA・XCHG・CMPXCHG）の意味論である。

mod lea_xchg;
mod mov_byte_word;
mod mov_dword_qword;

pub use lea_xchg::*;
pub use mov_byte_word::*;
pub use mov_dword_qword::*;
