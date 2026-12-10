// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86（16 ビット実モード・32 ビット保護モード・64 ビットロングモード）のゲスト ISA。
//!
//! `spec/` の ISADL 記述（`x86min.rs`・`x86map.rs`・`x86cpu.rs`）から生成される
//! デコーダ・モデル表と、CPU 状態（`CpuState`）、命令意味論（`sem`・`sem_ea`）、
//! CPUID 導出（`cpuid`）、専用タイミングモデル（`timing`）を提供する。

#![forbid(unsafe_code)]

pub mod cpuid;
pub mod decode;
pub mod sem;
pub mod sem_ea;
mod state;
pub mod timing;
pub mod x87_trans;

pub use state::CpuState;

// 空のモデルから生成した殻。ISADL 記述の追加後に中身が増える。
include!(concat!(env!("OUT_DIR"), "/generated.rs"));

/// x86 の ISA ファミリ名。
pub struct X86;

impl polyisa_guest::GuestIsa for X86 {
    fn family() -> &'static str {
        "x86"
    }
}

#[cfg(test)]
mod decode_alu_tests;
#[cfg(test)]
mod decode_bitcond_tests;
#[cfg(test)]
mod decode_control_tests;
#[cfg(test)]
mod decode_ext_tests;
#[cfg(test)]
mod decode_flag_tests;
#[cfg(test)]
mod decode_mov_tests;
#[cfg(test)]
mod decode_muldiv_tests;
#[cfg(test)]
mod decode_shift_tests;
#[cfg(test)]
mod decode_simd_tests;
#[cfg(test)]
mod decode_spot_tests;
#[cfg(test)]
mod decode_string_tests;
#[cfg(test)]
mod model_tests;
