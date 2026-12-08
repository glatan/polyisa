// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 既定終了動作・SIGSTOP/SIGCONT・SIGCHLD 通知と自動回収の単体テストである。

use super::super::*;
use crate::TrapOutcome;
use crate::x86::{ECHILD, data_access, get64, neg_errno64, set64};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::VirtAddr;

#[test]
fn kill_default_term_signal_marks_the_child_as_signaled() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 15);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert!(
        !sys.queue
            .0
            .borrow()
            .parked
            .iter()
            .any(|task| task.linux.pid == child)
    );
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), child);
    let mut status = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut status, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(status), 15);
}

#[test]
fn kill_default_term_signal_exits_the_current_process() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let pid = sys.ensure_self().0;
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), 15);
    assert!(matches!(
        sys.handle_trap(&mut env, 0),
        TrapOutcome::Exit(15)
    ));
    assert!(
        sys.queue
            .0
            .borrow()
            .meta
            .is_exited(polyisa_kernel::ThreadId(pid))
    );
}

#[test]
fn unmasked_pending_default_term_signal_marks_the_task_exited() {
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let pid = sys.ensure_self().0;
    sys.sig_pending = 1 << 14; // SIGTERM
    sys.after_step(&mut env);
    assert!(
        sys.queue
            .0
            .borrow()
            .meta
            .is_exited(polyisa_kernel::ThreadId(pid))
    );
    assert_eq!(sys.effective_pending() & (1 << 14), 0);
    assert_eq!(sys.take_async_exit(), Some(15));
    assert_eq!(sys.take_async_exit(), None);
}

#[test]
fn sig_ign_discards_even_a_blocked_signal() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 1;
    sys.sig_mask = 1 << 9;
    let pid = sys.ensure_self().0;
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(sys.effective_pending() & (1 << 9), 0);
}

#[test]
fn kill_zero_queues_the_caller_process_group() {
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
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_ne!(sys.effective_pending() & (1 << 9), 0);
    let queue = sys.queue.0.borrow();
    let task = queue
        .parked
        .iter()
        .find(|task| task.linux.pid == child)
        .expect("parked child");
    assert_ne!(task.linux.effective_pending() & (1 << 9), 0);
}

#[test]
fn tgkill_queues_a_signal_on_the_parked_child_thread() {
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
    set64(&mut env, Gpr(0), abi::TGKILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), child);
    set64(&mut env, Gpr(2), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let queue = sys.queue.0.borrow();
    let task = queue
        .parked
        .iter()
        .find(|task| task.linux.pid == child)
        .expect("parked child");
    assert_ne!(task.linux.effective_pending() & (1 << 9), 0);
}

#[test]
fn sigstop_stops_child_and_wait4_wuntraced_reports_it_once() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));

    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 19);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert!(
        sys.queue
            .0
            .borrow()
            .meta
            .is_stopped(polyisa_kernel::ThreadId(child))
    );

    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 1 | 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), child);
    let mut status = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut status, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(status), (19 << 8) | 0x7f);

    // 同じ停止は一度だけ報告する。継続して再停止するまでは 0。
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 1 | 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn blocked_sigtstp_stops_the_process_when_unmasked() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.ensure_self();
    let pid = sys.pid;
    sys.sig_mask = 1 << 19;
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), 20);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert!(
        !sys.queue
            .0
            .borrow()
            .meta
            .is_stopped(polyisa_kernel::ThreadId(pid))
    );
    assert_ne!(sys.effective_pending() & (1 << 19), 0);

    sys.sig_mask = 0;
    sys.deliver_pending(&mut env);
    assert_eq!(sys.effective_pending() & (1 << 19), 0);
    assert!(
        sys.queue
            .0
            .borrow()
            .meta
            .is_stopped(polyisa_kernel::ThreadId(pid))
    );
}

#[test]
fn sigcont_resumes_a_stopped_child_even_when_blocked() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    sys.queue
        .0
        .borrow_mut()
        .parked
        .iter_mut()
        .find(|task| task.linux.pid == child)
        .expect("parked child")
        .linux
        .sig_mask |= 1 << 17;

    for sig in [19u64, 18] {
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), sig);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }
    assert!(
        !sys.queue
            .0
            .borrow()
            .meta
            .is_stopped(polyisa_kernel::ThreadId(child))
    );
    let queue = sys.queue.0.borrow();
    let task = queue
        .parked
        .iter()
        .find(|task| task.linux.pid == child)
        .expect("parked child");
    assert_ne!(task.linux.effective_pending() & (1 << 17), 0);
    drop(queue);

    // SIGCONT は配送が block されていても停止状態だけは即時解除する。
    // 既に報告していない停止は残っていないので WUNTRACED は 0。
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 1 | 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn wait4_wcontinued_reports_a_resumed_child_once() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    for sig in [19u64, 18] {
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), sig);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 1 | 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), child);
    let mut status = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut status, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(status), 0xffff);

    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 1 | 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn wait4_zero_reaps_a_child_in_the_same_group() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    // fork した子は親のプロセスグループを継ぐので、wait4(0) の
    // 対象になる。まだ生きている間は WNOHANG が 0 を返す。
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    sys.procs
        .borrow_mut()
        .exit(polyisa_kernel::ProcessId(child), 4);
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), child);
    let mut status = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut status, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(status), 4 << 8);
}

#[test]
fn child_stop_queues_sigchld_unless_nocldstop_is_set() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[16].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 19);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_ne!(sys.effective_pending() & (1 << 16), 0);

    sys.sig_pending = 0;
    sys.shared_pending.set(0);
    sys.sigacts.borrow_mut()[16].flags = crate::x86::SA_NOCLDSTOP;
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 18);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(sys.effective_pending() & (1 << 16), 0);
}

#[test]
fn child_exit_queues_sigchld_when_the_parent_catches_it() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[16].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = polyisa_kernel::ProcessId(get64(&mut env, Gpr(0)));
    terminate_parked_by_signal(&mut sys, child, 9);
    assert_ne!(sys.effective_pending() & (1 << 16), 0);
}

#[test]
fn sigchld_nocldwait_autoreaps_a_dead_child() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[16].flags = crate::x86::SA_NOCLDWAIT;
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    terminate_parked_by_signal(&mut sys, polyisa_kernel::ProcessId(child), 9);
    assert!(
        sys.procs
            .borrow()
            .pgid(polyisa_kernel::ProcessId(child))
            .is_none()
    );
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ECHILD));
}
