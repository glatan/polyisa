// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux syscall 状態機械の単体テスト共通補助とサブモジュール群。
//!
//! テスト用の最小 `BareEnv` 構築と ABI 番号表検証ヘルパを提供する実装である。

use super::*;
use crate::x86::{data_access, set64};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend;

pub(super) fn bare() -> BareEnv {
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    env.backend.mem.map(VirtAddr(0), 2, Perms::RW).unwrap();
    env
}

pub(super) fn bare_signal_env() -> BareEnv {
    let mut env = bare();
    set64(&mut env, Gpr(4), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037f);
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1f80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
    env.backend
        .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
    env
}

pub(super) fn set_regs(env: &mut BareEnv, nr: u32, a: u32, b: u32, c: u32) {
    env.backend.set(Gpr(0).state(), nr);
    env.backend.set(Gpr(3).state(), a);
    env.backend.set(Gpr(1).state(), b);
    env.backend.set(Gpr(2).state(), c);
}

pub(super) fn assert_syscall_table(table: &[(&str, SysFn)], abi: crate::GuestAbi) {
    let mut seen = std::collections::BTreeSet::new();
    let known = os_linux_names(abi);
    for (name, _) in table {
        assert!(seen.insert(*name), "名前が重複している: {name}");
        assert!(known.contains(name), "{name} は {abi:?} の番号表にない");
    }
}

pub(super) fn os_linux_names(abi: crate::GuestAbi) -> std::collections::BTreeSet<&'static str> {
    let mut names = std::collections::BTreeSet::new();
    for nr in 0..4096 {
        if let Some(name) = crate::syscall_name(abi, nr) {
            names.insert(name);
        }
    }
    if abi == crate::GuestAbi::X32Linux {
        // x32 専用番号（SYSCALL_BIT|512〜547）も列挙する。
        for nr in 0x4000_0200..0x4000_0240 {
            if let Some(name) = crate::syscall_name(abi, nr) {
                names.insert(name);
            }
        }
    }
    names
}

pub(super) fn rd8(env: &mut BareEnv, a: u64) -> u64 {
    let mut b = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(a), &mut b, data_access())
        .unwrap();
    u64::from_le_bytes(b)
}

pub(super) fn ppoll_with_mask(sys: &mut Linux, env: &mut BareEnv, mask: u64) {
    use crate::x86_64 as abi;
    env.backend
        .mem
        .write(VirtAddr(0x140), &mask.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(env, Gpr(0), abi::PPOLL);
    set64(env, Gpr(7), 0x120);
    set64(env, Gpr(6), 0);
    set64(env, Gpr(2), 0x130);
    set64(env, Gpr(10), 0x140);
    set64(env, Gpr(8), 8);
    let _ = sys.handle_trap(env, 0);
}

pub(super) fn close_pipe_reader_and_write(sys: &mut Linux, env: &mut BareEnv) -> u32 {
    use crate::x86_64 as abi;
    set64(env, Gpr(0), abi::PIPE);
    set64(env, Gpr(7), 0x100);
    assert!(matches!(sys.handle_trap(env, 0), TrapOutcome::Handled));
    let mut fds = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut fds, data_access())
        .unwrap();
    let read_fd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let write_fd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
    set64(env, Gpr(0), abi::CLOSE);
    set64(env, Gpr(7), read_fd as u64);
    assert!(matches!(sys.handle_trap(env, 0), TrapOutcome::Handled));
    env.backend.mem.write(VirtAddr(0x400), b"z").unwrap();
    set64(env, Gpr(0), abi::WRITE);
    set64(env, Gpr(7), write_fd as u64);
    set64(env, Gpr(6), 0x400);
    set64(env, Gpr(2), 1);
    write_fd
}

mod fd_io;
mod fs;
mod futex_time;
mod mmap_abi;
mod proc_clone;
mod signal;
