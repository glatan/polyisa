// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! RISC-V（RV64/RV32・M・A・F・D・C・ビット操作・暗号・半精度拡張）の命令意味論。
//! `Backend` トレイトに対してジェネリックに記述する。
//!
//! デコード済みのオペランドは Rust の値で受け、実行時の値は `B::V` で扱う。
//! 出典は SPEC-RISCV-UNPRIV である（`// Ref:` は `build.rs` にも集約）。
//!
//! - 即値は組み立て済みの値を `i64` で受ける。切り出しと符号拡張は生成デコーダが担う。
//! - シフト量は ISA の規則どおりに下位ビットだけ使う（RV64 で 6 ビット、W 接尾辞で 5 ビット）。
//! - バックエンドの呼び出しは必ず文で分け、引数の中で借用を重ねない。

mod bitmanip;
mod compressed;
mod crypto;
mod csr_atomic;
mod fp_half;
mod fp_sd;
mod rv32i_m;
mod rv64i_m;
mod state;

pub use bitmanip::*;
pub use compressed::*;
pub use crypto::*;
pub use csr_atomic::*;
pub use fp_half::*;
pub use fp_sd::*;
pub use rv32i_m::*;
pub use rv64i_m::*;
pub use state::*;
