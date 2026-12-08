// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! IA-64 Linux syscall 状態機械およびゲートページの単体テストである。

use super::*;
use crate::ia64::{NR_BASE, NR_SYSCALLS, nr};
use polyisa_engine::run::Outcome;
use polyisa_guest_ia64::{CpuState, FEAT_ITANIUM, FEAT_ITANIUM2, cfm_bit, encode_nop_b, run, sem};
use polyisa_sem::Backend as _;

const CPU: u128 = FEAT_ITANIUM | FEAT_ITANIUM2;
const BASE: u64 = 0x40_0000;
const DATA: u64 = 0x50_0000;

fn env() -> BareEnv {
    let mut env = BareEnv::new(core::mem::size_of::<CpuState>());
    env.backend
        .mem
        .map(VirtAddr(BASE), 1, Perms(0b111))
        .unwrap();
    env.backend.mem.map(VirtAddr(DATA), 1, Perms::RW).unwrap();
    env
}

fn put_bundle(env: &mut BareEnv, addr: u64, b: u128) {
    env.backend
        .mem
        .write(VirtAddr(addr), &b.to_le_bytes())
        .unwrap();
}

/// `{ .mib <slot0>; nop.i; <slot2 B> }`（stop 付き）。
fn mib(stop: bool, s0: u64, s1: u64, s2: u64) -> u128 {
    bundle::pack_bundle(8, stop, s0, s1, s2)
}

/// 現在フレーム（sof, sol）に設定する。
fn set_frame(env: &mut BareEnv, sof: u64, sol: u64) {
    env.backend.set(sem::cfm_ref(), sof | (sol << cfm_bit::SOL));
}

fn break_w() -> u64 {
    encode_break_m(&[0, u64::from(brk::SYSCALL)]).unwrap() as u64
}

fn nop_i() -> u64 {
    encode_nop_i(&[0, 0]).unwrap() as u64
}

/// break で write(fd=1, buf, len) を発行して次命令群へ戻る。
/// 引数は現在フレームの out0–out2（sol>0 のフレームで
/// フレーム位置の解決も兼ねて確かめる）。
#[test]
fn break_syscall_write_and_resume() {
    let mut env = env();
    let mut sys = Linux::new();
    // sof=10, sol=4 → out0.. は仮想 r36..。
    set_frame(&mut env, 10, 4);
    sem::gr_set(&mut env.backend, 15, NR_BASE + nr::WRITE);
    for (i, v) in [1u64, DATA, 2].iter().enumerate() {
        sem::gr_set(&mut env.backend, (32 + 4 + i) as u32, *v);
    }
    env.backend.mem.write(VirtAddr(DATA), b"hi").unwrap();
    let nop_b = encode_nop_b(&[0, 0]).unwrap() as u64;
    put_bundle(&mut env, BASE, mib(true, break_w(), nop_i(), nop_b));
    env.pc = BASE;
    run::step(&mut env, &mut sys, CPU).unwrap();
    // r8 = 書いたバイト数、r10 = 0（成功旗）。
    assert_eq!(sem::gr_get(&env.backend, 8), 2);
    assert_eq!(sem::gr_get(&env.backend, 10), 0);
    assert!(!sem::nat_get(&env.backend, 8));
    assert_eq!(sys.io.stdout, b"hi");
    // Handled の復帰は break の次のスロット（戻り先規約）。
    assert_eq!(env.pc, BASE | 1);
    // 残りスロットを進めると次のバンドルへ。
    run::step(&mut env, &mut sys, CPU).unwrap();
    assert_eq!(env.pc, BASE + 16);
}

/// 未知番号は ENOSYS（r8=errno・r10=-1）。
#[test]
fn unknown_nr_returns_enosys() {
    let mut env = env();
    let mut sys = Linux::new();
    set_frame(&mut env, 8, 0);
    sem::gr_set(&mut env.backend, 15, NR_BASE + NR_SYSCALLS);
    put_bundle(&mut env, BASE, mib(true, break_w(), nop_i(), 0));
    env.pc = BASE;
    run::step(&mut env, &mut sys, CPU).unwrap();
    assert_eq!(sem::gr_get(&env.backend, 8), errno::ENOSYS);
    assert_eq!(sem::gr_get(&env.backend, 10), u64::MAX);
}

/// r15 が NaT なら EINVAL（epc 入口の tnat.nz と同じ判定）。
#[test]
fn nat_nr_returns_einval() {
    let mut env = env();
    let mut sys = Linux::new();
    set_frame(&mut env, 8, 0);
    sem::gr_set(&mut env.backend, 15, NR_BASE + nr::WRITE);
    sem::nat_set(&mut env.backend, 15, true);
    put_bundle(&mut env, BASE, mib(true, break_w(), nop_i(), 0));
    env.pc = BASE;
    run::step(&mut env, &mut sys, CPU).unwrap();
    assert_eq!(sem::gr_get(&env.backend, 8), errno::EINVAL);
    assert_eq!(sem::gr_get(&env.backend, 10), u64::MAX);
    assert_eq!(sys.io.stdout, Vec::<u8>::new());
}

/// syscall 以外の break 値はパーソナリティの未実装（
/// `Outcome::Unimplemented` に写る）。
#[test]
fn non_syscall_break_is_unimplemented() {
    let mut env = env();
    let mut sys = Linux::new();
    let kdb = encode_break_m(&[0, 0x80100]).unwrap() as u64;
    put_bundle(&mut env, BASE, mib(true, kdb, nop_i(), 0));
    env.pc = BASE;
    let r = run::step(&mut env, &mut sys, CPU);
    assert!(matches!(r, Err(Outcome::Unimplemented { .. })));
}

/// exit_group は TrapOutcome::Exit → Outcome::Exit に写る。
#[test]
fn exit_group_exits() {
    let mut env = env();
    let mut sys = Linux::new();
    set_frame(&mut env, 8, 0);
    sem::gr_set(&mut env.backend, 15, NR_BASE + nr::EXIT_GROUP);
    sem::gr_set(&mut env.backend, 32, 42);
    put_bundle(&mut env, BASE, mib(true, break_w(), nop_i(), 0));
    env.pc = BASE;
    let r = run::step(&mut env, &mut sys, CPU);
    assert!(matches!(r, Err(Outcome::Exit(42))));
}

/// ゲートページ経由（epc 入口への br.call）でも同じ規約で
/// syscall が往復し、br.ret b6 で呼出側へ戻る。
#[test]
fn gate_epc_call_roundtrip() {
    let mut env = env();
    let mut sys = Linux::new();
    install_gate_page(&mut env).unwrap();
    // { .mib nop.m; nop.i; br.call b6=b2 } → ゲート入口へ。
    env.backend.set(sem::br_ref(2), gate::SYSCALL_VIA_EPC);
    let nop_m = polyisa_guest_ia64::encode_nop_m(&[0, 0]).unwrap() as u64;
    let call = polyisa_guest_ia64::encode_br_call_ind(&[0, 6, 2]).unwrap() as u64;
    put_bundle(&mut env, BASE, mib(true, nop_m, nop_i(), call));
    // 呼出側のフレームに引数を用意（br.call で新フレームの
    // r32.. に写る）。
    set_frame(&mut env, 10, 4);
    sem::gr_set(&mut env.backend, 15, NR_BASE + nr::WRITE);
    for (i, v) in [1u64, DATA, 3].iter().enumerate() {
        sem::gr_set(&mut env.backend, (32 + 4 + i) as u32, *v);
    }
    env.backend.mem.write(VirtAddr(DATA), b"epc").unwrap();
    env.pc = BASE;
    run::step(&mut env, &mut sys, CPU).unwrap();
    assert_eq!(env.pc, gate::SYSCALL_VIA_EPC);
    // ゲートのバンドル: break → Handled（復帰は次スロット）。
    run::step(&mut env, &mut sys, CPU).unwrap();
    assert_eq!(env.pc, gate::SYSCALL_VIA_EPC | 1);
    // 残りスロット: nop.i → br.ret b6 で呼出側へ戻る。
    run::step(&mut env, &mut sys, CPU).unwrap();
    assert_eq!(env.pc, BASE + 16);
    assert_eq!(sem::gr_get(&env.backend, 8), 3);
    assert_eq!(sem::gr_get(&env.backend, 10), 0);
    assert_eq!(sys.io.stdout, b"epc");
    // br.ret b6 で呼出側フレームに復帰（sol=4 が戻る）。
    assert_eq!(env.backend.get(sem::cfm_ref()) >> cfm_bit::SOL & 0x7f, 4);
}

/// via_break 入口も同じバンドル形で syscall を往復する。
#[test]
fn gate_via_break_roundtrip() {
    let mut env = env();
    let mut sys = Linux::new();
    install_gate_page(&mut env).unwrap();
    env.backend.set(sem::br_ref(2), gate::SYSCALL_VIA_BREAK);
    let nop_m = polyisa_guest_ia64::encode_nop_m(&[0, 0]).unwrap() as u64;
    let call = polyisa_guest_ia64::encode_br_call_ind(&[0, 6, 2]).unwrap() as u64;
    put_bundle(&mut env, BASE, mib(true, nop_m, nop_i(), call));
    set_frame(&mut env, 8, 0);
    sem::gr_set(&mut env.backend, 15, NR_BASE + nr::EXIT_GROUP);
    sem::gr_set(&mut env.backend, 32, 7);
    env.pc = BASE;
    run::step(&mut env, &mut sys, CPU).unwrap();
    let r = run::step(&mut env, &mut sys, CPU);
    assert!(matches!(r, Err(Outcome::Exit(7))));
}
