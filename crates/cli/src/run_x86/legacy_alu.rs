// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 従来経路の算術・論理演算命令ディスパッチ（加減算・論理・増減・符号反転）である。

mod add_adc;
mod inc_dec;
mod logic_and;
mod logic_or;
mod logic_xor;
mod sub_sbb;

use polyisa_guest_x86::Insn;
use polyisa_sem::Backend;

pub(super) fn dispatch_alu<B: Backend>(
    b: &mut B,
    insn: Insn,
    ctx: &super::legacy_dispatch::LegacyCtx,
) -> Option<Result<(), B::Exit>> {
    inc_dec::dispatch_inc_dec(b, insn, ctx)
        .or_else(|| add_adc::dispatch_add_adc(b, insn, ctx))
        .or_else(|| sub_sbb::dispatch_sub_sbb(b, insn, ctx))
        .or_else(|| logic_and::dispatch_logic_and(b, insn, ctx))
        .or_else(|| logic_or::dispatch_logic_or(b, insn, ctx))
        .or_else(|| logic_xor::dispatch_logic_xor(b, insn, ctx))
}
