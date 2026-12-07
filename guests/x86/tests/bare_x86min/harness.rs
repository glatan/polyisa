// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 最小命令単位テスト用の共通ハーネスと補助関数である。

use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::CpuState;
use polyisa_guest_x86::sem::Gpr;
use polyisa_sem::Backend as _;

pub(crate) fn env() -> BareEnv {
    BareEnv::new(core::mem::size_of::<CpuState>())
}

pub(crate) fn eax(env: &mut BareEnv) -> u32 {
    env.backend.get(Gpr::eax().state())
}

pub(crate) fn env_step<F>(f: F) -> Result<(), polyisa_engine::interp::InterpExit>
where
    F: FnOnce(
        &mut polyisa_engine::interp::InterpBackend,
    ) -> Result<(), polyisa_engine::interp::InterpExit>,
{
    let mut env = env();
    env.step(f)
}
