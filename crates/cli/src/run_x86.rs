// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 の実行モジュール群（`cli run` の x86 版）。
//!
//! 実行ループ・ELF ロード・JIT ブリッジ（`polyisa_jit::Jit`）・命令表ディスパッチ・具体実行フック・
//! 従来デコード経路を責務別サブモジュールへ分割して公開 API を再輸出する。

mod amx_ace;
mod avx10;
mod elf_run;
mod exec;
mod jit;
mod legacy_alu;
mod legacy_cmp_bit;
mod legacy_ctrl_sys;
mod legacy_decode;
mod legacy_dispatch;
mod legacy_fetch;
mod legacy_mov;
mod legacy_simd_x87;
mod map_dispatch;
mod map_simd;
mod map_x87;
#[cfg(test)]
mod tests;
mod vcrypto_avxne;
mod x87_trans;
mod xsave_xstore;

pub use polyisa_engine::run::{Outcome, TrapHandler, TrapOutcome};

pub use elf_run::{
    run_elf_x86_32, run_elf_x86_32_captured, run_elf_x86_32_sel, run_elf_x86_64,
    run_elf_x86_64_captured, run_elf_x86_64_captured_dir, run_elf_x86_64_captured_dir_in,
    run_elf_x86_64_captured_in, run_elf_x86_64_root, run_elf_x86_64_root_captured,
    run_elf_x86_64_root_env, run_elf_x86_64_sel, run_elf_x86_x32_captured, run_elf_x86_x32_sel,
    run_image_x86_32, run_image_x86_32_ex, run_image_x86_32_sel, run_image_x86_64,
    run_image_x86_64_ex, run_image_x86_64_sel, run_image_x86_64_sel_env, run_image_x86_x32_sel,
};
pub use exec::{run, run_m16, run_m16_ex, run_mode, run_mode_ex, run_mode_x32_ex};
pub use jit::{X86Tx, run_elf_x86_64_captured_jit, run_image_x86_64_ex_jit, run_mode_ex_jit};
