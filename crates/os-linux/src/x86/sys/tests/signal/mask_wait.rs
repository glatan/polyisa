// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! シグナルマスク・スレッド指向配送・kill/tgkill・wait 連携の単体テストである。

use super::super::*;
use crate::TrapOutcome;
use crate::x86::{EAGAIN, EFAULT, EINTR, EINVAL, ESRCH, get64, neg_errno64, set64};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend;

#[test]
fn kill_to_blocked_leader_reaches_unblocked_thread() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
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
    // リーダ（自分）が SIGUSR1(10) を block していても、グループの
    // 他スレッドが受けていればそちらへ届く。
    const SIGUSR1: u64 = 10;
    let handler = 0x1100u64;
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[SIGUSR1 as usize - 1] = crate::x86::SigAct {
        handler,
        ..crate::x86::SigAct::default()
    };
    for task in &mut sys.queue.0.borrow_mut().parked {
        task.linux
            .sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        task.linux.sigacts.borrow_mut()[SIGUSR1 as usize - 1] = crate::x86::SigAct {
            handler,
            ..crate::x86::SigAct::default()
        };
    }
    sys.sig_mask |= 1u64 << (SIGUSR1 - 1);
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), parent);
    set64(&mut env, Gpr(6), SIGUSR1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // プロセス宛ては共有 pending に入る。リーダは mask しているので
    // 配送不能だが、block していない子スレッドでは配送可能になる。
    assert_ne!(
        sys.shared_pending.get() & (1u64 << (SIGUSR1 - 1)),
        0,
        "共有 pending に積まれる"
    );
    assert_eq!(
        sys.effective_pending() & !sys.sig_mask & (1u64 << (SIGUSR1 - 1)),
        0,
        "リーダは mask しているので配送不能"
    );
    let queue = sys.queue.0.borrow();
    let task = queue
        .parked
        .iter()
        .find(|task| task.linux.pid == child)
        .unwrap();
    assert_ne!(
        task.linux.effective_pending() & !task.linux.sig_mask & (1u64 << (SIGUSR1 - 1)),
        0,
        "block していない子スレッドでは配送可能"
    );
}

#[test]
fn tgkill_accepts_leader_tgid_for_member() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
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
    // tgkill(tgid=リーダ, tid=メンバー, 0) は存在確認として成功する。
    set64(&mut env, Gpr(0), abi::TGKILL);
    set64(&mut env, Gpr(7), parent);
    set64(&mut env, Gpr(6), child);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0, "tgid=リーダ/tid=メンバーは有効");
    // 逆（tgid=メンバー, tid=リーダ）は ESRCH。
    set64(&mut env, Gpr(0), abi::TGKILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), parent);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)) as i64, -3, "ESRCH");
}

#[test]
fn sigttin_on_background_terminal_read() {
    use crate::x86_64 as abi;
    // foreground でないプロセスグループが端末(fd 0)を読むと
    // SIGTTIN がプロセス宛て pending へ立ち、読みは EINTR になる。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // 自分を foreground でないグループへ移す。初期プロセスは
    // pgid=pid=1 で fg も 1。setpgid(0, 99) はグループ 99 へ移す
    // 形にはならない（存在しないグループ）が、ここでは procs を
    // 直接操作して背景化する。
    let me = sys.ensure_self();
    sys.procs.borrow_mut().set_pgid(me, 999);
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x2000);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(
        get64(&mut env, Gpr(0)),
        neg_errno64(EINTR),
        "background の端末読みは EINTR"
    );
    assert_ne!(
        sys.shared_pending.get() & (1 << 20),
        0,
        "SIGTTIN が pending へ立つ"
    );
}

#[test]
fn foreground_terminal_read_unaffected() {
    use crate::x86_64 as abi;
    // foreground グループの端末読みは SIGTTIN を起こさない。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.stdin_buf = vec![0x42];
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x1000);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1, "foreground は普通に読める");
    assert_eq!(sys.shared_pending.get() & (1 << 20), 0);
}

#[test]
fn thread_sigaction_is_visible_across_threads() {
    // ハンドラ表はスレッドグループで共有される。片方のスレッドが
    // 設定したハンドラが、もう片方の配送判定に効く。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 2, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    // clone でスレッドを作る。
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(
        &mut env,
        Gpr(7),
        crate::clone_flag::VM | crate::clone_flag::THREAD,
    );
    set64(&mut env, Gpr(6), 0x9800);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    // rt_sigaction でハンドラ 0x2000 を親から設定する。parked な
    // 子はメモリを持たない（移転モデル）ので syscall は親で行う。
    // x86-64 では SA_RESTORER が必須。
    env.backend
        .mem
        .write(VirtAddr(0x1800), &0x2000u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1808), &crate::x86::SA_RESTORER.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::RT_SIGACTION);
    set64(&mut env, Gpr(7), 10); // SIGUSR1
    set64(&mut env, Gpr(6), 0x1800); // act
    set64(&mut env, Gpr(2), 0); // oldact なし
    set64(&mut env, Gpr(10), 8); // sigsetsize
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    // 子スレッド側の表にも反映されている。
    let q = sys.queue.0.borrow();
    let task = q.parked.first().expect("子スレッド");
    let act = task
        .linux
        .sigacts
        .borrow()
        .get(9)
        .copied()
        .unwrap_or_default();
    assert_eq!(act.handler, 0x2000, "親の設定が子から見える");
}

#[test]
fn fork_sigaction_is_not_shared() {
    // fork 子はハンドラ表を複写するので、子の変更は親に見えない。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 2, rwx).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    set64(&mut env, Gpr(0), abi::FORK);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut q = sys.queue.0.borrow_mut();
    let mut task = q.parked.pop().expect("fork 子");
    drop(q);
    env.backend
        .mem
        .write(VirtAddr(0x1800), &0x2000u64.to_le_bytes())
        .unwrap();
    task.env
        .backend
        .mem
        .write(VirtAddr(0x1800), &0x2000u64.to_le_bytes())
        .unwrap();
    set64(&mut task.env, Gpr(0), abi::RT_SIGACTION);
    set64(&mut task.env, Gpr(7), 10);
    set64(&mut task.env, Gpr(6), 0x1800);
    set64(&mut task.env, Gpr(2), 0);
    set64(&mut task.env, Gpr(10), 8);
    assert!(matches!(
        task.linux.handle_trap(&mut task.env, 0),
        TrapOutcome::Handled
    ));
    let act = sys.sigacts.borrow().get(9).copied().unwrap_or_default();
    assert_eq!(act.handler, 0, "fork 子の変更は親に見えない");
}

#[test]
fn process_signal_pends_shared_until_someone_unmasks() {
    // 全スレッドが block している間は共有 pending に残り、
    // 誰かが unmask するとそのスレッドで配送される。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 2, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    const SIGUSR1: u64 = 10;
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[SIGUSR1 as usize - 1] = crate::x86::SigAct {
        handler: 0x1100,
        ..crate::x86::SigAct::default()
    };
    sys.sig_mask |= 1u64 << (SIGUSR1 - 1);
    // シグナルフレームの書き込みに必要な rsp と xstate の設定。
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
    let pid = sys.ensure_self().0;
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), SIGUSR1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    // block 中は共有 pending に残り、配送されない。
    assert_ne!(
        sys.shared_pending.get() & (1u64 << (SIGUSR1 - 1)),
        0,
        "共有 pending に残る"
    );
    sys.after_step(&mut env);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eip_ref()),
        0x1000,
        "block 中はハンドラへ行かない"
    );
    // sigpending には block 中のシグナルが見える。
    set64(&mut env, Gpr(0), abi::RT_SIGPENDING);
    set64(&mut env, Gpr(7), 0x1800);
    set64(&mut env, Gpr(6), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut buf = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x1800), &mut buf, data_access())
        .unwrap();
    assert_ne!(
        u64::from_le_bytes(buf) & (1u64 << (SIGUSR1 - 1)),
        0,
        "sigpending はスレッド分とプロセス分の和"
    );
    // unmask すると配送される。
    sys.sig_mask &= !(1u64 << (SIGUSR1 - 1));
    sys.after_step(&mut env);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eip_ref()),
        0x1100,
        "unmask でハンドラへ配送"
    );
    assert_eq!(
        sys.shared_pending.get() & (1u64 << (SIGUSR1 - 1)),
        0,
        "配送で共有 pending から消える"
    );
}

#[test]
fn thread_directed_signal_stays_per_thread() {
    // tkill はスレッド宛てなので共有 pending には入らない。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    const SIGUSR1: u64 = 10;
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[SIGUSR1 as usize - 1] = crate::x86::SigAct {
        handler: 0x1100,
        ..crate::x86::SigAct::default()
    };
    sys.sig_mask |= 1u64 << (SIGUSR1 - 1);
    let pid = sys.ensure_self().0;
    set64(&mut env, Gpr(0), abi::TKILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), SIGUSR1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_ne!(
        sys.sig_pending & (1u64 << (SIGUSR1 - 1)),
        0,
        "スレッド pending に入る"
    );
    assert_eq!(
        sys.shared_pending.get() & (1u64 << (SIGUSR1 - 1)),
        0,
        "共有 pending には入らない"
    );
}

#[test]
fn sigtimedwait_consumes_pending_signal_without_delivery() {
    // セット内のシグナルが pending なら、ハンドラ配送せず消費して
    // シグナル番号を返す。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    const SIGUSR1: u64 = 10;
    // mask に SIGUSR1 を入れておく（通常の sigwait 用法）。
    sys.sig_mask |= 1u64 << (SIGUSR1 - 1);
    // セット SIGUSR1 を置く。
    env.backend
        .mem
        .write(VirtAddr(0x1800), &(1u64 << (SIGUSR1 - 1)).to_le_bytes())
        .unwrap();
    // スレッド宛てで SIGUSR1 を pending させる。
    sys.sig_pending |= 1u64 << (SIGUSR1 - 1);
    set64(&mut env, Gpr(0), abi::RT_SIGTIMEDWAIT);
    set64(&mut env, Gpr(7), 0x1800); // set
    set64(&mut env, Gpr(6), 0x1900); // info
    set64(&mut env, Gpr(2), 0); // timeout NULL
    set64(&mut env, Gpr(10), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), SIGUSR1, "シグナル番号を返す");
    assert_eq!(
        sys.sig_pending & (1u64 << (SIGUSR1 - 1)),
        0,
        "消費されて pending から消える"
    );
    // siginfo の si_signo が書かれる。
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x1900), &mut buf, data_access())
        .unwrap();
    assert_eq!(i32::from_le_bytes(buf) as u64, SIGUSR1);
}

#[test]
fn sigtimedwait_blocks_and_wakes_on_signal() {
    // pending がなければ眠り、シグナルが届くと起きて消費する。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    const SIGUSR1: u64 = 10;
    sys.sig_mask |= 1u64 << (SIGUSR1 - 1);
    env.backend
        .mem
        .write(VirtAddr(0x1800), &(1u64 << (SIGUSR1 - 1)).to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::RT_SIGTIMEDWAIT);
    set64(&mut env, Gpr(7), 0x1800);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 8);
    assert!(
        matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked),
        "pending がなければ眠る"
    );
    // シグナルを自分へ送ると起床する。
    let pid = sys.ensure_self().0;
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), SIGUSR1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    // 再実行すると消費して返る。
    set64(&mut env, Gpr(0), abi::RT_SIGTIMEDWAIT);
    set64(&mut env, Gpr(7), 0x1800);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), SIGUSR1);
}

#[test]
fn sigtimedwait_times_out_with_eagain() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend
        .mem
        .write(VirtAddr(0x1800), &(1u64 << 9).to_le_bytes())
        .unwrap();
    // timeout {0, 0} は poll 相当で即座に EAGAIN。
    env.backend
        .mem
        .write(VirtAddr(0x1900), &0i64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1908), &0i64.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::RT_SIGTIMEDWAIT);
    set64(&mut env, Gpr(7), 0x1800);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0x1900);
    set64(&mut env, Gpr(10), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EAGAIN));
}

#[test]
fn rt_sig_returns_zero() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // sig=10, act=0, old=0, size=8 は受理される。
    set64(&mut env, Gpr(0), abi::RT_SIGACTION);
    set64(&mut env, Gpr(7), 10);
    set64(&mut env, Gpr(10), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // how=SIG_BLOCK, set=0, old=0, size=8 は受理される。
    set64(&mut env, Gpr(0), abi::RT_SIGPROCMASK);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // set=0 は EFAULT。
    set64(&mut env, Gpr(0), abi::RT_SIGTIMEDWAIT);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EFAULT));
    // set=0 は EFAULT。有効な空 mask では配送可能なシグナルが
    // 来るまで眠る。
    set64(&mut env, Gpr(0), abi::RT_SIGSUSPEND);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EFAULT));
    set64(&mut env, Gpr(0), abi::RT_SIGSUSPEND);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
}

#[test]
fn kill_queues_a_blocked_signal_until_it_is_unmasked() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    sys.sig_mask = 1 << 9;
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
    let pid = sys.ensure_self().0;
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_ne!(sys.effective_pending() & (1 << 9), 0);
    sys.after_step(&mut env);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0);
    sys.sig_mask = 0;
    sys.after_step(&mut env);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    assert_eq!(sys.effective_pending() & (1 << 9), 0);
}

#[test]
fn pause_blocks_until_a_deliverable_signal_is_pending() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let pid = sys.ensure_self().0;
    set64(&mut env, Gpr(0), abi::PAUSE);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
    assert!(
        sys.queue
            .0
            .borrow()
            .meta
            .blocked()
            .iter()
            .any(|(id, wait)| id.0 == pid && *wait == polyisa_kernel::ThreadWait::Signal)
    );
    sys.sig_pending = 1 << 9;
    set64(&mut env, Gpr(0), abi::PAUSE);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
}

#[test]
fn signal_to_a_paused_child_makes_it_runnable() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    sys.queue.0.borrow_mut().meta.block(
        polyisa_kernel::ThreadId(child),
        polyisa_kernel::ThreadWait::Signal,
    );
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert!(
        !sys.queue
            .0
            .borrow()
            .meta
            .blocked()
            .iter()
            .any(|(id, _)| id.0 == child)
    );
}

#[test]
fn signal_to_a_child_waiting_in_wait4_makes_it_runnable() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    sys.queue.0.borrow_mut().meta.block(
        polyisa_kernel::ThreadId(child),
        polyisa_kernel::ThreadWait::Child { which: -1 },
    );
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert!(
        !sys.queue
            .0
            .borrow()
            .meta
            .blocked()
            .iter()
            .any(|(id, _)| id.0 == child)
    );
}

#[test]
fn sigsuspend_uses_temporary_mask_and_restores_the_original_on_sigreturn() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    let original = 1u64 << 9;
    sys.sig_mask = original;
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
    // 0x200 の一時 mask は 0。SIGUSR1 は元の mask では block だが、
    // sigsuspend 中は配送可能。
    set64(&mut env, Gpr(0), abi::RT_SIGSUSPEND);
    set64(&mut env, Gpr(7), 0x200);
    set64(&mut env, Gpr(6), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
    assert_eq!(sys.sig_mask, 0);
    assert_eq!(sys.sigsuspend_mask, Some(original));
    sys.sig_pending = 1 << 9;
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
    assert_eq!(sys.sigsuspend_mask, Some(original));
    sys.after_step(&mut env);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    assert_eq!(sys.sigsuspend_mask, None);
    assert_eq!(sys.sig_mask, 1 << 9);
    let rsp = get64(&mut env, Gpr(4));
    let mut frame_mask = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(rsp + 304), &mut frame_mask, data_access())
        .unwrap();
    assert_eq!(u64::from_le_bytes(frame_mask), original);
    // ハンドラの ret が restorer へ返した状態を模す。
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(sys.sig_mask, original);
}

#[test]
fn rt_sigpending_reports_only_blocked_pending_signals() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sig_pending = (1 << 9) | (1 << 13);
    sys.sig_mask = 1 << 9;
    set64(&mut env, Gpr(0), abi::RT_SIGPENDING);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut mask = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut mask, data_access())
        .unwrap();
    assert_eq!(u64::from_le_bytes(mask), 1 << 9);
}

#[test]
fn tgkill_zero_checks_that_the_thread_exists() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let pid = sys.ensure_self().0;
    set64(&mut env, Gpr(0), abi::TGKILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), pid);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // 存在しない tid や、tgid/tid の不整合は ESRCH。
    set64(&mut env, Gpr(0), abi::TGKILL);
    set64(&mut env, Gpr(6), 9999);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ESRCH));
    set64(&mut env, Gpr(0), abi::TGKILL);
    set64(&mut env, Gpr(7), 9999);
    set64(&mut env, Gpr(6), pid);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ESRCH));
    // sig 範囲外は EINVAL。
    set64(&mut env, Gpr(0), abi::TGKILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(2), 100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn kill_drops_the_parked_child() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    assert!(sys.task_pids().contains(&child));
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 9);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert!(!sys.task_pids().contains(&child));
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), child);
    let mut status = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut status, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(status), 9);
}

#[test]
fn kill_queues_a_handler_signal_on_the_parked_child() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000; // SIGUSR1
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
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let queue = sys.queue.0.borrow();
    let task = queue
        .parked
        .iter()
        .find(|task| task.linux.pid == child)
        .expect("parked child");
    assert_ne!(task.linux.effective_pending() & (1 << 9), 0);
    drop(queue);
    assert!(sys.swap_in(&mut env, child));
    sys.after_step(&mut env);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    assert_eq!(sys.effective_pending() & (1 << 9), 0);
}
