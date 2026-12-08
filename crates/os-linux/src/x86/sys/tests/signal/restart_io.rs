// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SA_RESTART とパイプ・poll/ppoll・pselect6・epoll_pwait・wait4 割り込みの単体テストである。

use super::super::*;
use crate::TrapOutcome;
use crate::x86::{EINTR, EINVAL, EPIPE, data_access, get64, neg_errno64, set64};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::VirtAddr;
use polyisa_sem::Backend;

#[test]
fn pipe_read_interrupted_without_sa_restart_returns_eintr_after_handler() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::PIPE);
    set64(&mut env, Gpr(7), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut fds = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut fds, data_access())
        .unwrap();
    let read_fd = u32::from_le_bytes(fds);
    sys.sig_pending = 1 << 9;
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), read_fd as u64);
    set64(&mut env, Gpr(6), 0x400);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x302);
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
}

#[test]
fn ppoll_rejects_a_nonnull_sigmask_with_the_wrong_size() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend
        .mem
        .write(VirtAddr(0x140), &0u64.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::PPOLL);
    set64(&mut env, Gpr(7), 0x120);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0x130);
    set64(&mut env, Gpr(10), 0x140);
    set64(&mut env, Gpr(8), 4);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn ppoll_temporary_mask_unblocks_a_normally_blocked_signal() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    sys.sig_mask = 1 << 9;
    sys.sig_pending = 1 << 9;
    env.backend
        .mem
        .write(VirtAddr(0x130), &1i64.to_le_bytes())
        .unwrap();
    ppoll_with_mask(&mut sys, &mut env, 0);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
    assert_eq!(sys.sig_mask, 1 << 9);
    assert_eq!(sys.pwait_orig_mask, None);
}

#[test]
fn ppoll_temporary_mask_can_block_a_pending_signal() {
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
        .write(VirtAddr(0x130), &1i64.to_le_bytes())
        .unwrap();
    ppoll_with_mask(&mut sys, &mut env, 1 << 9);
    assert_eq!(sys.sig_mask, 1 << 9);
    assert_eq!(sys.pwait_orig_mask, Some(0));
    assert!(sys.fd_wait.is_some());
}

#[test]
fn pselect6_temporary_mask_unblocks_a_normally_blocked_signal() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    sys.sig_mask = 1 << 9;
    sys.sig_pending = 1 << 9;
    env.backend
        .mem
        .write(VirtAddr(0x130), &1i64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x140), &0u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x180), &0x140u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x188), &8u64.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::PSELECT6);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 0);
    set64(&mut env, Gpr(8), 0x130);
    set64(&mut env, Gpr(9), 0x180);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
    assert_eq!(sys.sig_mask, 1 << 9);
    assert_eq!(sys.pwait_orig_mask, None);
}

#[test]
fn epoll_pwait_temporary_mask_unblocks_a_normally_blocked_signal() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::EPOLL_CREATE1);
    set64(&mut env, Gpr(7), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let epfd = get64(&mut env, Gpr(0));
    sys.sig_mask = 1 << 9;
    sys.sig_pending = 1 << 9;
    env.backend
        .mem
        .write(VirtAddr(0x140), &0u64.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::EPOLL_PWAIT);
    set64(&mut env, Gpr(7), epfd);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 1);
    set64(&mut env, Gpr(10), u64::MAX);
    set64(&mut env, Gpr(8), 0x140);
    set64(&mut env, Gpr(9), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
    assert_eq!(sys.sig_mask, 1 << 9);
    assert_eq!(sys.pwait_orig_mask, None);
}

#[test]
fn ppoll_restores_the_original_mask_when_it_completes_immediately() {
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sig_mask = 1 << 9;
    // ts={0,0} なら待たずに完了する。
    env.backend.mem.write(VirtAddr(0x130), &[0u8; 16]).unwrap();
    ppoll_with_mask(&mut sys, &mut env, 0);
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(sys.sig_mask, 1 << 9);
    assert_eq!(sys.pwait_orig_mask, None);
}

#[test]
fn pselect6_rejects_a_nonnull_sigmask_with_the_wrong_size() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend
        .mem
        .write(VirtAddr(0x140), &0u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x180), &0x140u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x188), &4u64.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::PSELECT6);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 0);
    set64(&mut env, Gpr(8), 0x130);
    set64(&mut env, Gpr(9), 0x180);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn pipe_read_interrupted_with_sa_restart_reexecutes_the_read() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    sys.sigacts.borrow_mut()[9].flags = crate::x86::SA_RESTART;
    set64(&mut env, Gpr(0), abi::PIPE);
    set64(&mut env, Gpr(7), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut fds = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut fds, data_access())
        .unwrap();
    let read_fd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let write_fd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
    sys.sig_pending = 1 << 9;
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), read_fd as u64);
    set64(&mut env, Gpr(6), 0x400);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let pipe_id = match sys.fd_target(write_fd).as_deref() {
        Some(polyisa_kernel::FdTarget::PipeEnd { id, read: false }) => *id,
        other => panic!("unexpected pipe write target: {other:?}"),
    };
    assert_eq!(
        sys.fds
            .borrow_mut()
            .pipes()
            .borrow_mut()
            .write(pipe_id, b"z"),
        polyisa_kernel::PipeWrite::Wrote(1)
    );
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x300);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1);
    let mut byte = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x400), &mut byte, data_access())
        .unwrap();
    assert_eq!(byte, *b"z");
}

#[test]
fn signal_to_a_pipe_waiting_child_clears_the_pipe_wait() {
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
    {
        let mut queue = sys.queue.0.borrow_mut();
        let task = queue
            .parked
            .iter_mut()
            .find(|task| task.linux.pid == child)
            .expect("parked child");
        task.linux.pipe_wait = Some((7, true));
        queue.meta.block(
            polyisa_kernel::ThreadId(child),
            polyisa_kernel::ThreadWait::Pipe { id: 7, read: true },
        );
    }
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let queue = sys.queue.0.borrow();
    let task = queue
        .parked
        .iter()
        .find(|task| task.linux.pid == child)
        .expect("parked child");
    assert_eq!(task.linux.pipe_wait, None);
    assert!(!queue.meta.blocked().iter().any(|(id, _)| id.0 == child));
}

#[test]
fn pipe_write_interrupted_without_sa_restart_returns_eintr_after_handler() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::PIPE);
    set64(&mut env, Gpr(7), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut fds = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x104), &mut fds, data_access())
        .unwrap();
    let write_fd = u32::from_le_bytes(fds);
    let id = match sys.fd_target(write_fd).as_deref() {
        Some(polyisa_kernel::FdTarget::PipeEnd { id, read: false }) => *id,
        other => panic!("unexpected pipe write target: {other:?}"),
    };
    let fill = vec![b'x'; polyisa_kernel::PIPE_CAPACITY];
    assert_eq!(
        sys.fds.borrow_mut().pipes().borrow_mut().write(id, &fill),
        polyisa_kernel::PipeWrite::Wrote(polyisa_kernel::PIPE_CAPACITY)
    );
    env.backend.mem.write(VirtAddr(0x400), b"z").unwrap();
    sys.sig_pending = 1 << 9;
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::WRITE);
    set64(&mut env, Gpr(7), write_fd as u64);
    set64(&mut env, Gpr(6), 0x400);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x302);
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
}

#[test]
fn pipe_write_without_a_reader_terminates_on_default_sigpipe() {
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.ensure_self();
    close_pipe_reader_and_write(&mut sys, &mut env);
    assert!(matches!(
        sys.handle_trap(&mut env, 0),
        TrapOutcome::Exit(13)
    ));
}

#[test]
fn pipe_write_without_a_reader_returns_epipe_when_sigpipe_is_ignored() {
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[12].handler = 1;
    close_pipe_reader_and_write(&mut sys, &mut env);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPIPE));
    assert_eq!(sys.effective_pending() & (1 << 12), 0);
}

#[test]
fn pipe_write_without_a_reader_keeps_blocked_sigpipe_pending() {
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sig_mask = 1 << 12;
    close_pipe_reader_and_write(&mut sys, &mut env);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPIPE));
    assert_ne!(sys.effective_pending() & (1 << 12), 0);
}

#[test]
fn poll_interrupted_by_a_signal_returns_eintr_after_handler() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    sys.sigacts.borrow_mut()[9].flags = crate::x86::SA_RESTART;
    set64(&mut env, Gpr(0), abi::PIPE);
    set64(&mut env, Gpr(7), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut fds = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut fds, data_access())
        .unwrap();
    let read_fd = u32::from_le_bytes(fds);
    env.backend
        .mem
        .write(VirtAddr(0x120), &read_fd.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x124), &1i16.to_le_bytes())
        .unwrap();
    sys.sig_pending = 1 << 9;
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::POLL);
    set64(&mut env, Gpr(7), 0x120);
    set64(&mut env, Gpr(6), 1);
    set64(&mut env, Gpr(2), u64::MAX);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x302);
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
}

#[test]
fn wait4_interrupted_without_sa_restart_returns_eintr_after_handler() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    sys.sig_pending = 1 << 9;
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), u64::MAX);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x302);
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
}

#[test]
fn wait4_interrupted_with_sa_restart_returns_to_the_syscall() {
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
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), u64::MAX);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x300);
}
