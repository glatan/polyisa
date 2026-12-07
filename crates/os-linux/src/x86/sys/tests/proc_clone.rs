// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! clone・fork・スレッド・プロセス終了の単体テスト。
//!
//! CLONE_VM/FILES/FS/THREAD・exit_group・prctl・端末前景グループの検証である。

use super::*;
use crate::TrapOutcome;
use crate::x86::{data_access, get64, set64};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend;

#[test]
fn set_tid_address_returns_tid() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::SET_TID_ADDRESS);
    set64(&mut env, Gpr(7), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1);
}

#[test]
fn gettid_returns_tid() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::GETTID);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1);
}

#[test]
fn getpid_returns_pid() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::GETPID);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1);
}

#[test]
fn getppid_returns_zero_for_root() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::GETPPID);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn clone_pid_matches_getpid() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    // 子は未実装命令で止まり、wait4 は子を戻す。
    env.backend.mem.write(VirtAddr(0x1002), &[0x06]).unwrap();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    assert!(child > 1, "child pid {child}");
    set64(&mut env, Gpr(0), abi::GETPID);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), sys.pid);
    // ホスト pid と仮想 pid が別物であること。エミュレーション内で
    // 走る場合は process::id() も仮想化されて 1 を返し、sys.pid と
    // 一致してしまうので、そのときは検査しない。
    if std::process::id() != 1 {
        assert_ne!(sys.pid, u64::from(std::process::id()));
    }
    set64(&mut env, Gpr(0), abi::GETTID);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), sys.pid);
    // 子は終了しない。wait4 は子を残して待つ。
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
    assert!(sys.task_pids().contains(&child));
}

#[test]
fn clone_vm_thread_shares_memory() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    // 親が書いた値は、スレッドからそのまま見える（コピーではない）。
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x1122_3344u32.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(
        &mut env,
        Gpr(7),
        crate::clone_flag::VM | crate::clone_flag::THREAD | crate::clone_flag::SETTLS,
    );
    set64(&mut env, Gpr(6), 0x9800);
    set64(&mut env, Gpr(8), 0xbeef_0000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    assert!(child > 1, "child tid {child}");
    assert!(sys.task_pids().contains(&child));
    let parent = sys.pid;
    // 子へ切り替える。共有メモリがホルダー経由で子の env へ移る。
    assert!(sys.swap_in(&mut env, child));
    assert_eq!(sys.pid, child);
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut buf, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(buf), 0x1122_3344, "共有メモリの初期値");
    // 子の rsp は新しいスタック、fs base は TLS 引数、rax は 0。
    assert_eq!(get64(&mut env, Gpr(4)), 0x9800);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::fs_base_ref()),
        0xbeef_0000
    );
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // 子の書き込みは親から見える。
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0xaabb_ccddu32.to_le_bytes())
        .unwrap();
    assert!(sys.swap_in(&mut env, parent));
    assert_eq!(sys.pid, parent);
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut buf, data_access())
        .unwrap();
    assert_eq!(
        u32::from_le_bytes(buf),
        0xaabb_ccdd,
        "子の書き込みが親へ見える"
    );
}

#[test]
fn clone_files_shares_fd_table() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    // 親で pipe を作る。fd 3/4 が開く。
    set64(&mut env, Gpr(0), abi::PIPE);
    set64(&mut env, Gpr(7), 0x2000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // CLONE_FILES 付きでスレッドを作る。
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(
        &mut env,
        Gpr(7),
        crate::clone_flag::VM | crate::clone_flag::THREAD | crate::clone_flag::FILES,
    );
    set64(&mut env, Gpr(6), 0x9800);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    assert!(child > 1);
    let parent = sys.pid;
    // 子へ切り替え、親の開いた pipe の書き端(fd 4)へ書く。
    // fd 表を共有していなければ EBADF になる。
    assert!(sys.swap_in(&mut env, child));
    env.backend
        .mem
        .write(VirtAddr(0x2010), &[0xAA, 0xBB, 0xCC, 0xDD])
        .unwrap();
    set64(&mut env, Gpr(0), abi::WRITE);
    set64(&mut env, Gpr(7), 4);
    set64(&mut env, Gpr(6), 0x2010);
    set64(&mut env, Gpr(2), 4);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 4, "共有表で write できる");
    // 親へ戻り、読み端(fd 3)から読める。
    assert!(sys.swap_in(&mut env, parent));
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0x2020);
    set64(&mut env, Gpr(2), 4);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 4);
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2020), &mut buf, data_access())
        .unwrap();
    assert_eq!(buf, [0xAA, 0xBB, 0xCC, 0xDD], "子の書き込みが親で読める");
}

#[test]
fn clone_without_files_copies_fd_table() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    set64(&mut env, Gpr(0), abi::PIPE);
    set64(&mut env, Gpr(7), 0x2000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    // FILES なしでスレッドを作ると表は複製。複製された表でも
    // fd 4 は開いているが、別エントリなので子で close しても
    // 親では開いたままである。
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
    assert!(sys.swap_in(&mut env, child));
    set64(&mut env, Gpr(0), abi::CLOSE);
    set64(&mut env, Gpr(7), 4);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0, "複製表で close できる");
    assert!(sys.swap_in(&mut env, parent));
    set64(&mut env, Gpr(0), abi::WRITE);
    set64(&mut env, Gpr(7), 4);
    set64(&mut env, Gpr(6), 0x2010);
    set64(&mut env, Gpr(2), 1);
    env.backend.mem.write(VirtAddr(0x2010), &[0x42]).unwrap();
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(
        get64(&mut env, Gpr(0)),
        1,
        "子の close は親の複製に影響しない"
    );
}

#[test]
fn clone_fs_shares_cwd() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    sys.ensure_cwd();
    let orig_cwd = sys.cwd.clone();
    // CLONE_FS 付きでスレッドを作る。
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(
        &mut env,
        Gpr(7),
        crate::clone_flag::VM | crate::clone_flag::THREAD | crate::clone_flag::FS,
    );
    set64(&mut env, Gpr(6), 0x9800);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    let parent = sys.pid;
    // 子で chdir("/") する。
    env.backend.mem.write(VirtAddr(0x2000), b"/\x00").unwrap();
    assert!(sys.swap_in(&mut env, child));
    set64(&mut env, Gpr(0), abi::CHDIR);
    set64(&mut env, Gpr(7), 0x2000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0, "chdir は成功する");
    assert_eq!(sys.cwd, "/");
    // 親へ戻ると cwd が同期されている。
    assert!(sys.swap_in(&mut env, parent));
    assert_eq!(sys.cwd, "/", "子の chdir が親へ見える");
    // 戻った親でさらに chdir しなければ子側も影響しない。
    let _ = orig_cwd;
}

#[test]
fn fork_child_does_not_share_cwd() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    sys.ensure_cwd();
    let orig_cwd = sys.cwd.clone();
    // fork（flags=0）は複製。子で chdir しても親は変わらない。
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    assert!(child > 1);
    let parent = sys.pid;
    assert!(sys.swap_in(&mut env, child));
    env.backend.mem.write(VirtAddr(0x2000), b"/\x00").unwrap();
    set64(&mut env, Gpr(0), abi::CHDIR);
    set64(&mut env, Gpr(7), 0x2000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert!(sys.swap_in(&mut env, parent));
    assert_eq!(sys.cwd, orig_cwd, "fork 子の chdir は親に影響しない");
}

#[test]
fn clone_thread_getpid_returns_leader_pid() {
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
    assert!(sys.swap_in(&mut env, child));
    // スレッドの getpid はリーダの pid、gettid は自分の tid。
    set64(&mut env, Gpr(0), abi::GETPID);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), parent, "getpid はリーダ");
    set64(&mut env, Gpr(0), abi::GETTID);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), child, "gettid は自分");
}

#[test]
fn clone_vm_or_thread_alone_is_einval() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    for flags in [crate::clone_flag::VM, crate::clone_flag::THREAD] {
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), flags);
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(
            get64(&mut env, Gpr(0)) as i64,
            -22,
            "EINVAL flags {flags:#x}"
        );
    }
}

#[test]
fn clone_thread_memory_survives_unrelated_process() {
    use crate::x86_64 as abi;
    // グループのスレッドが両方 parked の間に無関係のプロセスが走っても、
    // 共有メモリはホルダーに残り、次に走るスレッドへ正しく戻る。
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x5555u32.to_le_bytes())
        .unwrap();
    // スレッドを作り、さらに fork で無関係のプロセスを作る。
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(
        &mut env,
        Gpr(7),
        crate::clone_flag::VM | crate::clone_flag::THREAD,
    );
    set64(&mut env, Gpr(6), 0x9800);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    set64(&mut env, Gpr(0), abi::FORK);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let grandchild = get64(&mut env, Gpr(0));
    assert_ne!(child, grandchild);
    // 親 → fork 子（無関係）→ スレッド の順に切り替える。
    assert!(sys.swap_in(&mut env, grandchild));
    assert!(sys.swap_in(&mut env, child));
    // スレッドの env には共有メモリが戻っている。
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut buf, data_access())
        .unwrap();
    assert_eq!(
        u32::from_le_bytes(buf),
        0x5555,
        "無関係プロセスを挟んでも共有メモリは生きている"
    );
}

#[test]
fn exit_group_kills_sibling_threads() {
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
    // 親が exit_group すると、parked な子スレッドは scheduler 上死ぬ。
    set64(&mut env, Gpr(0), abi::EXIT_GROUP);
    set64(&mut env, Gpr(7), 3);
    // 親は root プロセスなので Exit が返る。
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Exit(3)));
    assert!(
        sys.queue
            .0
            .borrow()
            .meta
            .is_exited(polyisa_kernel::ThreadId(child)),
        "子スレッドは exit_group で終わる"
    );
    // 親自体の scheduler 上の退出処理は、TrapOutcome::Exit を受けた
    // 実行ループ側（take_exit）が行う。ここでは子だけを検査する。
    let _ = parent;
}

#[test]
fn exit_of_single_thread_leaves_leader() {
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
    assert!(sys.swap_in(&mut env, child));
    // 子スレッドが exit しても、親は exited にならない。
    set64(&mut env, Gpr(0), abi::EXIT);
    set64(&mut env, Gpr(7), 0);
    let _ = sys.handle_trap(&mut env, 0);
    assert!(
        !sys.queue
            .0
            .borrow()
            .meta
            .is_exited(polyisa_kernel::ThreadId(parent)),
        "exit は自分だけを終わらせる"
    );
}

#[test]
fn tcgetpgrp_and_tcsetpgrp() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // TIOCGPGRP は foreground（初期はセッションリーダの 1）を返す。
    set64(&mut env, Gpr(0), abi::IOCTL);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x540f);
    set64(&mut env, Gpr(2), 0x1000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x1000), &mut buf, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(buf), 1, "初期 fg はリーダの 1");
    // TIOCSPGRP で 55 へ変えられる。foreground からの設定なので
    // SIGTTOU は起きない。
    env.backend
        .mem
        .write(VirtAddr(0x1000), &55u32.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::IOCTL);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x5410);
    set64(&mut env, Gpr(2), 0x1000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(sys.shared_pending.get() & (1 << 21), 0);
    // 読み戻すと 55。
    set64(&mut env, Gpr(0), abi::IOCTL);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x540f);
    set64(&mut env, Gpr(2), 0x1000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    env.backend
        .mem
        .read(VirtAddr(0x1000), &mut buf, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(buf), 55);
}

#[test]
fn clone_child_cleartid_records_ctid() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &9u32.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(
        &mut env,
        Gpr(7),
        crate::clone_flag::VM | crate::clone_flag::THREAD | crate::clone_flag::CHILD_CLEARTID,
    );
    set64(&mut env, Gpr(6), 0x9800);
    set64(&mut env, Gpr(10), 0x2000); // ctid
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    assert!(sys.swap_in(&mut env, child));
    assert!(sys.take_exit(&mut env, 0));
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut buf, data_access())
        .unwrap();
    assert_eq!(
        u32::from_le_bytes(buf),
        0,
        "CLONE_CHILD_CLEARTID の ctid へ 0"
    );
}

#[test]
fn root_exit_survives_while_group_members_live() {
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
    let root = sys.pid;
    // root が終了しても、生存するメンバーがいるのでエミュレーションは
    // 終わらずメンバーへスケジュールされる。
    assert!(sys.take_exit(&mut env, 0), "root exit でもグループは生きる");
    assert_eq!(sys.pid, child, "メンバーへ切り替わる");
    // 最後のメンバーが終わると、もう実行するものがない。
    assert!(!sys.take_exit(&mut env, 0), "最後のメンバーの終了で終わる");
    let _ = root;
}

#[test]
fn thread_exit_sends_no_sigchld_and_is_not_waitable() {
    use crate::x86_64 as abi;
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
    assert!(sys.swap_in(&mut env, child));
    assert!(sys.take_exit(&mut env, 0), "親へスケジュールされる");
    assert_eq!(sys.pid, parent);
    assert_eq!(
        sys.effective_pending() & (1u64 << (17 - 1)),
        0,
        "スレッド終了で SIGCHLD は飛ばない"
    );
    // wait4(-1) はスレッドを回収できず、子なしの ECHILD。
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), u64::MAX); // -1
    set64(&mut env, Gpr(6), 0x2000);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)) as i64, -10, "ECHILD");
}

#[test]
fn clone_parent_settid_and_child_settid_write_tid() {
    use crate::x86_64 as abi;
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
        crate::clone_flag::VM
            | crate::clone_flag::THREAD
            | crate::clone_flag::PARENT_SETTID
            | crate::clone_flag::CHILD_SETTID,
    );
    set64(&mut env, Gpr(6), 0x9800);
    set64(&mut env, Gpr(2), 0x2000); // ptid
    set64(&mut env, Gpr(10), 0x2010); // ctid
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut buf, data_access())
        .unwrap();
    assert_eq!(
        u32::from_le_bytes(buf) as u64,
        child,
        "PARENT_SETTID は ptid へ tid を書く"
    );
    env.backend
        .mem
        .read(VirtAddr(0x2010), &mut buf, data_access())
        .unwrap();
    assert_eq!(
        u32::from_le_bytes(buf) as u64,
        child,
        "CHILD_SETTID は ctid へ tid を書く"
    );
}

#[test]
fn clone_settid_is_eperm() {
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
        crate::clone_flag::VM | crate::clone_flag::THREAD | crate::clone_flag::SETTID,
    );
    set64(&mut env, Gpr(6), 0x9800);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)) as i64, -1, "EPERM");
}

#[test]
fn i386_prctl_set_get_name_roundtrip() {
    // i386 prctl（d60bb145 期の 6637adf6/b89db5f5）の回帰: i386 の
    // prctl 番号は 172（x86-64 の 157 ではない）。PR_SET_NAME/
    // PR_GET_NAME の往復で表の番号が正しいことを検査する。
    let mut sys = Linux::x86_32();
    let mut env = bare();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2100), b"ithread\0")
        .unwrap();
    sys.ensure_cwd();
    // prctl(PR_SET_NAME=15, 0x2100)。i386 nr は 172。
    set64(&mut env, Gpr(0), 172);
    set64(&mut env, Gpr(3), 15);
    set64(&mut env, Gpr(1), 0x2100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0, "PR_SET_NAME は成功");
    // prctl(PR_GET_NAME=16, 0x2200)。
    set64(&mut env, Gpr(0), 172);
    set64(&mut env, Gpr(3), 16);
    set64(&mut env, Gpr(1), 0x2200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0, "PR_GET_NAME は成功");
    let mut buf = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x2200), &mut buf, data_access())
        .unwrap();
    assert_eq!(&buf, b"ithread\0", "名前が往復する");
}

#[test]
fn clone32_uses_i386_argument_order() {
    // i386 は clone(flags, stack, ptid, tls, ctid) と tls/ctid が逆。
    // x86-64 の並びで解釈すると ctid へ書く場所を誤る。
    let mut sys = Linux::x86_32();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    // int 0x80 の引数レジスタは ebx/ecx/edx/esi/edi。
    set64(&mut env, Gpr(0), 120); // i386 clone
    set64(
        &mut env,
        Gpr(3),
        crate::clone_flag::VM
            | crate::clone_flag::THREAD
            | crate::clone_flag::CHILD_SETTID
            | crate::clone_flag::PARENT_SETTID,
    );
    set64(&mut env, Gpr(1), 0x9800); // stack
    set64(&mut env, Gpr(2), 0x2000); // ptid
    set64(&mut env, Gpr(6), 0xaaaa); // tls（3番目ではなく4番目）
    set64(&mut env, Gpr(7), 0x2010); // ctid（edi、5番目）
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    assert!(child > 0, "i386 でもスレッドが生成される");
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2000), &mut buf, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(buf) as u64, child, "ptid へ tid");
    env.backend
        .mem
        .read(VirtAddr(0x2010), &mut buf, data_access())
        .unwrap();
    assert_eq!(
        u32::from_le_bytes(buf) as u64,
        child,
        "ctid は edi から読む"
    );
}

#[test]
fn fork_returns_child_pid() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    env.backend.mem.write(VirtAddr(0x1002), &[0x06]).unwrap();
    set64(&mut env, Gpr(0), abi::FORK);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    assert!(child > 1, "child pid {child}");
    assert!(sys.task_pids().contains(&child));
}
