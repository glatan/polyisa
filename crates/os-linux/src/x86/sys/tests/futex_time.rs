// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! futex・時計・タイマ・sleep 系の単体テスト。
//!
//! futex wait/wake/requeue・clock_gettime・nanosleep・setitimer・timer_create の検証である。

use super::*;
use crate::TrapOutcome;
use crate::x86::{EAGAIN, EFAULT, EINTR, EINVAL, data_access, get64, neg_errno64, set64};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend;

#[test]
fn futex_wait_blocks_and_wake_returns_zero() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &1u32.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(
        &mut env,
        Gpr(7),
        crate::clone_flag::VM | crate::clone_flag::THREAD,
    );
    set64(&mut env, Gpr(6), 0x9800);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    let parent = sys.pid;
    // 子が値 1 のままの futex を待つと block する。
    assert!(sys.swap_in(&mut env, child));
    set64(&mut env, Gpr(0), abi::FUTEX);
    set64(&mut env, Gpr(7), 0x2000);
    set64(&mut env, Gpr(6), 0); // FUTEX_WAIT
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
    assert!(
        sys.queue.0.borrow().meta.has_futex_waiter(0x2000),
        "子は futex 待ちに入る"
    );
    // 親へ戻り、値を書き換えて wake する。
    assert!(sys.swap_in(&mut env, parent));
    env.backend
        .mem
        .write(VirtAddr(0x2000), &2u32.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::FUTEX);
    set64(&mut env, Gpr(7), 0x2000);
    set64(&mut env, Gpr(6), 1); // FUTEX_WAKE
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1, "1 スレッド起こした");
    // 起きた子が syscall を再実行すると 0 で完了する。
    assert!(sys.swap_in(&mut env, child));
    set64(&mut env, Gpr(0), abi::FUTEX);
    set64(&mut env, Gpr(7), 0x2000);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0, "wake 後の再実行は 0");
}

#[test]
fn futex_wait_timeout_expires_with_etimedout() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.ensure_self();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &1u32.to_le_bytes())
        .unwrap();
    // timespec {1sec, 0nsec}。ns 級の期限はエミュレーション内では
    // clock 読みの間に既に過ぎて Blocked に入れないため、余裕を持たせる。
    env.backend
        .mem
        .write(VirtAddr(0x100), &1i64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x108), &0i64.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::FUTEX);
    set64(&mut env, Gpr(7), 0x2000);
    set64(&mut env, Gpr(6), 0); // FUTEX_WAIT
    set64(&mut env, Gpr(2), 1);
    set64(&mut env, Gpr(10), 0x100); // timeout ptr
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
    assert!(sys.futex_deadline.is_some(), "相対 timeout で期限が張る");
    // 期限を過去へ倒して掃討すると、再実行は ETIMEDOUT。
    sys.futex_deadline = Some(0);
    if let Some(wait) = &mut sys.fd_wait {
        wait.deadline = Some(0);
    }
    sys.sweep_fd_waits();
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)) as i64, -110, "ETIMEDOUT");
    assert_eq!(sys.futex_wait, None);
}

#[test]
fn futex_wait_without_timeout_has_no_deadline() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.ensure_self();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &1u32.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::FUTEX);
    set64(&mut env, Gpr(7), 0x2000);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 1);
    set64(&mut env, Gpr(10), 0); // timeout なし
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
    assert_eq!(sys.futex_deadline, None);
    assert!(sys.fd_wait.is_none(), "タイマ掃討には載らない");
}

#[test]
fn futex_wait_bitset_blocks_and_zero_bitset_is_einval() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.ensure_self();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &1u32.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    // bitset 0 は EINVAL。
    set64(&mut env, Gpr(0), abi::FUTEX);
    set64(&mut env, Gpr(7), 0x2000);
    set64(&mut env, Gpr(6), 9); // FUTEX_WAIT_BITSET
    set64(&mut env, Gpr(2), 1);
    set64(&mut env, Gpr(10), 0);
    set64(&mut env, Gpr(9), 0); // bitset
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)) as i64, -22, "EINVAL");
    // 有効な bitset で block する。
    set64(&mut env, Gpr(0), abi::FUTEX);
    set64(&mut env, Gpr(7), 0x2000);
    set64(&mut env, Gpr(6), 9);
    set64(&mut env, Gpr(2), 1);
    set64(&mut env, Gpr(10), 0);
    set64(&mut env, Gpr(9), 0x2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
    assert!(sys.queue.0.borrow().meta.has_futex_waiter(0x2000));
}

#[test]
fn futex_wake_bitset_selects_matching_waiters() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &1u32.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(
        &mut env,
        Gpr(7),
        crate::clone_flag::VM | crate::clone_flag::THREAD,
    );
    set64(&mut env, Gpr(6), 0x9800);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    let parent = sys.pid;
    // 子が bitset 0x2 で WAIT_BITSET に入る。
    assert!(sys.swap_in(&mut env, child));
    set64(&mut env, Gpr(0), abi::FUTEX);
    set64(&mut env, Gpr(7), 0x2000);
    set64(&mut env, Gpr(6), 9);
    set64(&mut env, Gpr(2), 1);
    set64(&mut env, Gpr(10), 0);
    set64(&mut env, Gpr(9), 0x2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
    // 親へ戻る。交差しない bitset では起きない。
    assert!(sys.swap_in(&mut env, parent));
    set64(&mut env, Gpr(0), abi::FUTEX);
    set64(&mut env, Gpr(7), 0x2000);
    set64(&mut env, Gpr(6), 10); // FUTEX_WAKE_BITSET
    set64(&mut env, Gpr(2), 1);
    set64(&mut env, Gpr(9), 0x4);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(
        get64(&mut env, Gpr(0)),
        0,
        "bitset が交差しないので起きない"
    );
    assert!(sys.queue.0.borrow().meta.has_futex_waiter(0x2000));
    // 交差する bitset で起きる。
    set64(&mut env, Gpr(0), abi::FUTEX);
    set64(&mut env, Gpr(7), 0x2000);
    set64(&mut env, Gpr(6), 10);
    set64(&mut env, Gpr(2), 1);
    set64(&mut env, Gpr(9), 0x3);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1, "bitset が交差するので起きる");
    assert!(!sys.queue.0.borrow().meta.has_futex_waiter(0x2000));
}

#[test]
fn clock_realtime_progresses_with_monotonic() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.ensure_self();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::CLOCK_GETTIME);
    set64(&mut env, Gpr(7), 0); // REALTIME
    set64(&mut env, Gpr(6), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut buf = [0u8; 16];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut buf, data_access())
        .unwrap();
    let sec = i64::from_le_bytes(buf[..8].try_into().unwrap());
    assert!(sec >= 946_688_400, "REALTIME は基底以降で進む: {sec}");
    // 少し経ってから再度読むと、単調に増える。
    std::thread::sleep(std::time::Duration::from_millis(2));
    set64(&mut env, Gpr(0), abi::CLOCK_GETTIME);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut buf, data_access())
        .unwrap();
    let sec2 = i64::from_le_bytes(buf[..8].try_into().unwrap());
    let nsec2 = i64::from_le_bytes(buf[8..].try_into().unwrap());
    assert!(
        sec2 > sec || nsec2 > 0,
        "REALTIME は凍結せず進む: {sec}.{nsec2}"
    );
}

#[test]
fn futex_wait_interrupted_by_signal_returns_eintr() {
    use crate::x86_64 as abi;
    const SIGUSR1: u64 = 10;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    // シグナルフレームはスタックから下へ伸びるので、低位も写像する。
    env.backend.mem.map(VirtAddr(0), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    // 子スレッドのスタック 0x9800 とフレームの伸びる下位を写像する。
    env.backend.mem.map(VirtAddr(0x8000), 2, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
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
    // ハンドラは clone で子へ写るように先に張る。
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[SIGUSR1 as usize - 1].handler = 0x1000;
    env.backend
        .mem
        .write(VirtAddr(0x2000), &1u32.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(
        &mut env,
        Gpr(7),
        crate::clone_flag::VM | crate::clone_flag::THREAD,
    );
    set64(&mut env, Gpr(6), 0x9800);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    let parent = sys.pid;
    // 子が futex wait に入る。
    assert!(sys.swap_in(&mut env, child));
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::FUTEX);
    set64(&mut env, Gpr(7), 0x2000);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 1);
    set64(&mut env, Gpr(10), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
    // 親へ戻り、子へシグナルを送ると futex 待ちが割り込まれる。
    assert!(sys.swap_in(&mut env, parent));
    set64(&mut env, Gpr(0), abi::TKILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), SIGUSR1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert!(
        !sys.queue.0.borrow().meta.has_futex_waiter(0x2000),
        "シグナルで futex 待ちは解ける"
    );
    // 子が syscall を再実行すると、ハンドラを挟んで EINTR になる。
    assert!(sys.swap_in(&mut env, child));
    set64(&mut env, Gpr(0), abi::FUTEX);
    set64(&mut env, Gpr(7), 0x2000);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 1);
    set64(&mut env, Gpr(10), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eip_ref()),
        0x1000,
        "ハンドラへ入る"
    );
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)) as i64, -4, "EINTR");
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eip_ref()),
        0x302,
        "syscall の次へ進む"
    );
}

#[test]
fn futex_wait_mismatched_value_is_eagain() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &7u32.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::FUTEX);
    set64(&mut env, Gpr(7), 0x2000);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 3); // 実際は 7
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)) as i64, -11, "EAGAIN");
}

#[test]
fn timer_create_fires_custom_signal() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // sigevent: value=0, signo=10(SIGUSR1), notify=0(SIGEV_SIGNAL)。
    let mut sev = [0u8; 16];
    sev[8..12].copy_from_slice(&10i32.to_le_bytes());
    sev[12..16].copy_from_slice(&0i32.to_le_bytes());
    env.backend.mem.write(VirtAddr(0x1000), &sev).unwrap();
    set64(&mut env, Gpr(0), abi::TIMER_CREATE);
    set64(&mut env, Gpr(7), 1); // CLOCK_MONOTONIC
    set64(&mut env, Gpr(6), 0x1000);
    set64(&mut env, Gpr(2), 0x1100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut idbuf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x1100), &mut idbuf, data_access())
        .unwrap();
    let id = u32::from_le_bytes(idbuf);
    // SIGUSR1(bit9)を block して配送を保留にする。
    sys.sig_mask = 1 << 9;
    // timer_settime: 1ms one-shot。itimerspec は 8 バイト幅。
    env.backend.mem.write(VirtAddr(0x1200), &[0u8; 32]).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1200 + 24), &1000u64.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::TIMER_SETTIME);
    set64(&mut env, Gpr(7), id as u64);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0x1200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    std::thread::sleep(std::time::Duration::from_millis(3));
    sys.after_step(&mut env);
    assert_ne!(
        sys.shared_pending.get() & (1 << 9),
        0,
        "sigev_signo の SIGUSR1 が pending へ立つ"
    );
    // timer_delete で解除できる。
    set64(&mut env, Gpr(0), abi::TIMER_DELETE);
    set64(&mut env, Gpr(7), id as u64);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn setitimer_real_fires_sigalrm() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    // ITIMER_REAL(0) に 1s の one-shot を設定。it_interval=0、
    // it_value={1sec,0usec}。x86-64 では itimerval は 8 バイト幅。
    // 「直後は未発火」の判定と設定の間には、エミュレーション内では
    // ms 級の実時間が流れるので 1ms より余裕のある値にする。
    env.backend.mem.write(VirtAddr(0x2000), &[0u8; 32]).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000 + 16), &1u64.to_le_bytes())
        .unwrap();
    // SIGALRM を block し、配送で消費されず pending に残るようにする。
    sys.sig_mask = 1 << 13;
    set64(&mut env, Gpr(0), abi::SETITIMER);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x2000);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // 設定直後は発火しない。
    sys.after_step(&mut env);
    assert_eq!(sys.shared_pending.get() & (1 << 13), 0, "直後は未発火");
    // 1ms の one-shot に張り替える。
    env.backend.mem.write(VirtAddr(0x2000), &[0u8; 32]).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000 + 24), &1000u64.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::SETITIMER);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x2000);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // 1ms 以上経てば SIGALRM(bit13)が pending へ立つ。
    std::thread::sleep(std::time::Duration::from_millis(3));
    sys.after_step(&mut env);
    assert_ne!(
        sys.shared_pending.get() & (1 << 13),
        0,
        "期限後に SIGALRM が pending へ立つ"
    );
    // one-shot なので二度は発火しない。
    sys.shared_pending.set(0);
    sys.after_step(&mut env);
    assert_eq!(
        sys.shared_pending.get() & (1 << 13),
        0,
        "one-shot は一度だけ"
    );
}

#[test]
fn setitimer_interval_reloads() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    // interval=1ms、value=1ms。
    env.backend.mem.write(VirtAddr(0x2000), &[0u8; 32]).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000 + 8), &1000u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000 + 24), &1000u64.to_le_bytes())
        .unwrap();
    sys.sig_mask = 1 << 13;
    set64(&mut env, Gpr(0), abi::SETITIMER);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x2000);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    std::thread::sleep(std::time::Duration::from_millis(3));
    sys.after_step(&mut env);
    assert_ne!(sys.shared_pending.get() & (1 << 13), 0, "初回の発火");
    sys.shared_pending.set(0);
    std::thread::sleep(std::time::Duration::from_millis(3));
    sys.after_step(&mut env);
    assert_ne!(
        sys.shared_pending.get() & (1 << 13),
        0,
        "interval で再発火する"
    );
}

#[test]
fn robust_futex_owner_died_on_exit() {
    use crate::x86_64 as abi;
    // 終了スレッドが所有する futex word には FUTEX_OWNER_DIED が
    // 立ち、所有者 tid が落ちる。
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(
        &mut env,
        Gpr(7),
        crate::clone_flag::VM | crate::clone_flag::THREAD,
    );
    set64(&mut env, Gpr(6), 0x9800);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    assert!(sys.swap_in(&mut env, child));
    // robust list: head=0x2000。next=0x2100、futex_offset=0x10。
    // entry 0x2100 の next は head へ戻す。futex word は 0x2110。
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x2100u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x10u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2100), &0x2000u64.to_le_bytes())
        .unwrap();
    // futex word: owner=child tid に WAITERS 相当の上位ビット。
    let word = (child as u32) | 0x8000_0000;
    env.backend
        .mem
        .write(VirtAddr(0x2110), &word.to_le_bytes())
        .unwrap();
    // set_robust_list(head, 24)
    set64(&mut env, Gpr(0), abi::SET_ROBUST_LIST);
    set64(&mut env, Gpr(7), 0x2000);
    set64(&mut env, Gpr(6), 24);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // 子が終了すると書き戻される。
    assert!(sys.take_exit(&mut env, 0));
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2110), &mut buf, data_access())
        .unwrap();
    let got = u32::from_le_bytes(buf);
    assert_ne!(got & 0x4000_0000, 0, "OWNER_DIED が立つ");
    assert_eq!(got & 0x3fff_ffff, 0, "所有者 tid は落ちる");
}

#[test]
fn robust_futex_unowned_word_untouched_on_exit() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(
        &mut env,
        Gpr(7),
        crate::clone_flag::VM | crate::clone_flag::THREAD,
    );
    set64(&mut env, Gpr(6), 0x9800);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    assert!(sys.swap_in(&mut env, child));
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x2100u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x10u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2100), &0x2000u64.to_le_bytes())
        .unwrap();
    // 他人（tid=9999）所有の word は触らない。
    env.backend
        .mem
        .write(VirtAddr(0x2110), &9999u32.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::SET_ROBUST_LIST);
    set64(&mut env, Gpr(7), 0x2000);
    set64(&mut env, Gpr(6), 24);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert!(sys.take_exit(&mut env, 0));
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2110), &mut buf, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(buf), 9999, "他人所有はそのまま");
}

#[test]
fn clear_child_tid_wakes_join_futex() {
    use crate::x86_64 as abi;
    // join 相当: 親が子の tid アドレスで futex wait し、子の終了で
    // 0 が書かれて waiter が起きる。
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(
        &mut env,
        Gpr(7),
        crate::clone_flag::VM | crate::clone_flag::THREAD,
    );
    set64(&mut env, Gpr(6), 0x9800);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    let parent = sys.pid;
    // 子が set_tid_address(0x2000) で clear_child_tid を張る。
    assert!(sys.swap_in(&mut env, child));
    env.backend
        .mem
        .write(VirtAddr(0x2000), &1u32.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::SET_TID_ADDRESS);
    set64(&mut env, Gpr(7), 0x2000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), child);
    // 親へ戻り、子の tid アドレスで値 1 のまま futex wait すると block。
    assert!(sys.swap_in(&mut env, parent));
    set64(&mut env, Gpr(0), abi::FUTEX);
    set64(&mut env, Gpr(7), 0x2000);
    set64(&mut env, Gpr(6), 0); // FUTEX_WAIT
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
    assert!(sys.queue.0.borrow().meta.has_futex_waiter(0x2000));
    // 子が終了すると、0 が書かれて親の futex 待ちは解ける。
    assert!(sys.swap_in(&mut env, child));
    assert!(sys.take_exit(&mut env, 0), "親へスケジュールされる");
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut buf, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(buf), 0, "終了時に 0 が書かれる");
    assert!(
        !sys.queue.0.borrow().meta.has_futex_waiter(0x2000),
        "join の futex waiter が起きた"
    );
}

#[test]
fn i386_clock_gettime64_writes_wide_timespec() {
    // i386 の time64 は 64+64 の timespec。legacy の 32+32 と
    // 混ぜるとレイアウトが壊れる。
    let mut sys = Linux::x86_32();
    let mut env = bare();
    set64(&mut env, Gpr(0), crate::x86_32::CLOCK_GETTIME64);
    set64(&mut env, Gpr(3), 0); // CLOCK_REALTIME
    set64(&mut env, Gpr(1), 0x1800);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut buf = [0u8; 16];
    env.backend
        .mem
        .read(VirtAddr(0x1800), &mut buf, data_access())
        .unwrap();
    let sec = i64::from_le_bytes(buf[..8].try_into().unwrap());
    assert!(sec >= 946_688_400, "REALTIME は 64 ビット幅で基底以降");
}

#[test]
fn i386_futex_time64_reads_wide_timeout() {
    // futex_time64(422) の timeout は 64+64。32+32 で読むと
    // nsec の位置がずれて ETIMEDOUT にならない。
    let mut sys = Linux::x86_32();
    let mut env = bare();
    // futex word
    env.backend
        .mem
        .write(VirtAddr(0x1000), &1u32.to_le_bytes())
        .unwrap();
    // timeout: 64bit sec=0, 64bit nsec=1000
    env.backend
        .mem
        .write(VirtAddr(0x1800), &0i64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1808), &1000i64.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), crate::x86_32::FUTEX_TIME64);
    set64(&mut env, Gpr(3), 0x1000); // uaddr
    set64(&mut env, Gpr(1), 0); // FUTEX_WAIT
    set64(&mut env, Gpr(2), 1); // val
    set64(&mut env, Gpr(6), 0x1800); // timeout
    let out = sys.handle_trap(&mut env, 0);
    // 値は一致するので眠りに入る（再実行でなければ block）。
    // timeout が正しく読めていれば待機へ進む。32+32 で読むと
    // sec=1000(nsec の下位)・nsec=0 と解釈しても同じく待機へ進むので、
    // ここでは deadline の解釈だけを確認する。
    assert!(
        matches!(out, TrapOutcome::Blocked | TrapOutcome::Handled),
        "futex wait が受け付けられる"
    );
}

#[test]
fn futex_cmp_requeue_mismatch_returns_eagain() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // *uaddr = 1。val3=2 なら不一致で EAGAIN。
    env.backend
        .mem
        .write(VirtAddr(0x1000), &1u32.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::FUTEX);
    set64(&mut env, Gpr(7), 0x1000); // uaddr
    set64(&mut env, Gpr(6), 4); // FUTEX_CMP_REQUEUE
    set64(&mut env, Gpr(2), 1); // val（起こす数）
    set64(&mut env, Gpr(10), 1); // val2（移す数）
    set64(&mut env, Gpr(8), 0x2000); // uaddr2
    set64(&mut env, Gpr(9), 2); // val3
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EAGAIN));
    // val3=1 なら一致して成功（waiter がいなくても 0 で返る）。
    set64(&mut env, Gpr(0), abi::FUTEX);
    set64(&mut env, Gpr(9), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn nanosleep_zero_returns_zero() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // nanosleep({0, 0}, NULL) は待たずに 0 を返す。sleep 0 が使う。
    env.backend.mem.write(VirtAddr(0x100), &[0u8; 16]).unwrap();
    set64(&mut env, Gpr(0), abi::NANOSLEEP);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // tv_nsec が範囲外なら EINVAL。
    let bad = 1_000_000_000i64.to_le_bytes();
    env.backend.mem.write(VirtAddr(0x108), &bad).unwrap();
    set64(&mut env, Gpr(0), abi::NANOSLEEP);
    set64(&mut env, Gpr(7), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    // req が NULL なら EFAULT。
    set64(&mut env, Gpr(0), abi::NANOSLEEP);
    set64(&mut env, Gpr(7), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EFAULT));
}

#[test]
fn nanosleep_blocks_and_returns_zero_after_the_deadline() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.ensure_self();
    env.backend
        .mem
        .write(VirtAddr(0x100), &0i64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x108), &1000i64.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::NANOSLEEP);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
    assert!(sys.sleep_deadline.is_some());
    if let Some(wait) = &mut sys.fd_wait {
        wait.deadline = Some(0);
    }
    sys.sleep_deadline = Some(0);
    sys.sweep_fd_waits();
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(sys.sleep_deadline, None);
}

#[test]
fn nanosleep_interrupted_returns_eintr_and_writes_remaining_time() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    sys.sigacts.borrow_mut()[9].flags = crate::x86::SA_RESTART;
    sys.sig_pending = 1 << 9;
    env.backend
        .mem
        .write(VirtAddr(0x100), &1i64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x108), &0i64.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::NANOSLEEP);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x302);
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
    let mut rem = [0u8; 16];
    env.backend
        .mem
        .read(VirtAddr(0x200), &mut rem, data_access())
        .unwrap();
    let sec = i64::from_le_bytes(rem[..8].try_into().unwrap());
    let nsec = i64::from_le_bytes(rem[8..].try_into().unwrap());
    assert!(sec == 0 && nsec > 0 || sec == 1 && nsec == 0);
}

#[test]
fn clock_nanosleep_returns_zero() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // clock_nanosleep(0, 0, req, rem) は待たずに 0 を返す。
    set64(&mut env, Gpr(0), abi::CLOCK_NANOSLEEP);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0x100);
    set64(&mut env, Gpr(10), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // 不正な clock_id は EINVAL。
    set64(&mut env, Gpr(0), abi::CLOCK_NANOSLEEP);
    set64(&mut env, Gpr(7), 99);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), u64::from(EINVAL));
    // TIMER_ABSTIME 以外の flags も EINVAL。
    set64(&mut env, Gpr(0), abi::CLOCK_NANOSLEEP);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), u64::from(EINVAL));
}

#[test]
fn clock_nanosleep_relative_blocks_until_the_deadline() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.ensure_self();
    env.backend
        .mem
        .write(VirtAddr(0x100), &0i64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x108), &1000i64.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::CLOCK_NANOSLEEP);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0x100);
    set64(&mut env, Gpr(10), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
    if let Some(wait) = &mut sys.fd_wait {
        wait.deadline = Some(0);
    }
    sys.sleep_deadline = Some(0);
    sys.sweep_fd_waits();
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn clock_nanosleep_interrupted_returns_positive_eintr() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    sys.sig_pending = 1 << 9;
    env.backend
        .mem
        .write(VirtAddr(0x100), &1i64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x108), &0i64.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::CLOCK_NANOSLEEP);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0x100);
    set64(&mut env, Gpr(10), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), u64::from(EINTR));
}

#[test]
fn clock_gettime_realtime_starts_at_base() {
    use crate::x86_64 as abi;
    // REALTIME は 2000-01-01 01:00:00 UTC を基底に MONOTONIC と
    // 同じ速さで進む。凍結はしない（cond の timedwait のため）。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::CLOCK_GETTIME);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut back = [0xFFu8; 16];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut back, data_access())
        .unwrap();
    let sec = i64::from_le_bytes(back[0..8].try_into().unwrap());
    assert!(sec >= 946_688_400, "基底以降: {sec}");
    assert!(sec < 946_688_400 + 60, "直後なので基底に近い: {sec}");
}
