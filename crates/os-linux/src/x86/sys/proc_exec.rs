// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux のプロセス・スレッド生成・execve・wait・資格情報系システムコール。
//!
//! fork/vfork/clone/clone3・execve・wait4/waitid・exit/exit_group・資格情報・prctl・sysinfo を扱う実装である。

use super::signal::*;
use super::*;
use crate::TrapOutcome;
use crate::x86::{
    EACCES, ECHILD, EFAULT, EINTR, EINVAL, ENOENT, ENOEXEC, EPERM, SysCtx, data_access, eip_of,
    get64, guest_c_string, guest_exe_redirect, set64,
};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::VirtAddr;
use polyisa_sem::Backend;

impl Linux {
    /// 未登録ならプロセス表とスケジューラへ載せる。
    pub(super) fn ensure_self(&mut self) -> polyisa_kernel::ProcessId {
        if self.pid == 0 {
            let id = self.procs.borrow_mut().spawn(None);
            self.pid = id.0;
            self.queue
                .0
                .borrow_mut()
                .meta
                .insert(polyisa_kernel::ThreadId(id.0));
            id
        } else {
            let id = polyisa_kernel::ProcessId(self.pid);
            self.queue
                .0
                .borrow_mut()
                .meta
                .insert(polyisa_kernel::ThreadId(id.0));
            id
        }
    }

    /// 作業ディレクトリが空なら、ホストの現在位置を写す。
    pub(super) fn ensure_cwd(&mut self) {
        if !self.cwd.is_empty() {
            return;
        }
        self.cwd = std::env::current_dir()
            .ok()
            .and_then(|path| path.into_os_string().into_string().ok())
            .unwrap_or_else(|| "/".to_string());
    }
}

pub(super) fn stopped_wait_status(signal: u32) -> u32 {
    (signal << 8) | 0x7f
}

pub(super) fn continued_wait_status() -> u32 {
    0xffff
}

pub(super) fn reap_status(code: u32, signal: Option<u32>) -> u32 {
    match signal {
        Some(sig) => sig & 0x7f,
        None => crate::exited_wait_status(code),
    }
}

pub(super) fn sys_exit(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let code = get64(env, cx.r_a) as u32;
    if sys.pid != 0 {
        let me = polyisa_kernel::ProcessId(sys.pid);
        sys.procs.borrow_mut().exit(me, code);
        finish_child_exit(sys, me);
    }
    Some(TrapOutcome::Exit(code))
}

pub(super) fn sys_exit_group(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // スレッドグループの全スレッドを終える。parked なメンバーは
    // scheduler で exited にし、もう走らないようにする。自分自身は
    // sys_exit が処理する。メモリホルダーに残る共有メモリは、全員が
    // 終わった後は参照されないので emulator ではそのまま残す。
    if sys.pid != 0 {
        let me = sys.ensure_self();
        let leader = if sys.tgid != 0 { sys.tgid } else { me.0 };
        let code = get64(env, cx.r_a) as u32;
        let tids: Vec<u64> = {
            let queue = sys.queue.0.borrow();
            queue
                .parked
                .iter()
                .filter(|task| {
                    let l = if task.linux.tgid != 0 {
                        task.linux.tgid
                    } else {
                        task.linux.pid
                    };
                    l == leader
                })
                .map(|task| task.linux.pid)
                .collect()
        };
        let mut orphan_targets = Vec::new();
        {
            // 兄弟スレッドの std_targets に残る端（パイプ write 端など）
            // を回収する。閉じないと端数が残ったままで、親が待つ EOF が
            // 永遠に来ない（cargo が rustc の出力を読む経路で詰まった）。
            let mut queue = sys.queue.0.borrow_mut();
            for task in queue.parked.iter_mut() {
                if !tids.contains(&task.linux.pid) {
                    continue;
                }
                for slot in task.linux.std_targets.iter_mut() {
                    if let Some(target) = slot.take() {
                        orphan_targets.push(target);
                    }
                }
            }
        }
        for target in &orphan_targets {
            let wakes = sys.fds.borrow().close_target(target);
            for (id, wr, ww) in wakes {
                if wr {
                    sys.wake_pipe(id, true);
                }
                if ww {
                    sys.wake_pipe(id, false);
                }
            }
        }
        for tid in tids {
            sys.procs
                .borrow_mut()
                .exit(polyisa_kernel::ProcessId(tid), code);
            sys.queue
                .0
                .borrow_mut()
                .meta
                .mark_exited(polyisa_kernel::ThreadId(tid));
        }
    }
    sys_exit(sys, env, cx)
}

pub(super) fn sys_set_tid_address(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // clear_child_tid を記録し、スレッド終了時に 0 を書いて
    // そのアドレスで眠る futex waiter（pthread の join）を起こす。
    let me = sys.ensure_self().0;
    sys.clear_child_tid = Some(get64(env, cx.r_a));
    set64(env, Gpr(0), me);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_set_thread_area(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // set_thread_area(user_desc*)。entry_number=-1 のとき最初の TLS スロット 6 を
    // 割り当てて書き戻し、base_addr を GS ベースとして記憶する。i386 musl の TLS 初期化。
    // Ref: SRC-LINUX (7.3).
    let u = get64(env, cx.r_a);
    let mut desc = [0u8; 8];
    if env
        .backend
        .mem
        .read(VirtAddr(u), &mut desc, data_access())
        .is_err()
    {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    if u32::from_le_bytes(desc[0..4].try_into().unwrap()) == u32::MAX
        && env
            .backend
            .mem
            .write(VirtAddr(u), &6u32.to_le_bytes())
            .is_err()
    {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    env.backend.set(
        polyisa_guest_x86::sem::gs_base_ref(),
        u64::from(u32::from_le_bytes(desc[4..8].try_into().unwrap())),
    );
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_gettid(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    crate::x86::sys_gettid(me, env, cx)
}

pub(super) fn sys_getpid(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // スレッドはリーダの pid を返す。tgid が 0 のときは自分がリーダ。
    let me = sys.ensure_self().0;
    let id = if sys.tgid != 0 { sys.tgid } else { me };
    crate::x86::sys_getpid(id, env, cx)
}

pub(super) fn sys_getppid(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    let borrowed = sys.procs.borrow();
    crate::x86::sys_getppid(&borrowed, me, env, cx)
}

pub(super) fn sys_sysinfo(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_sysinfo(env, cx)
}

pub(super) fn sys_reboot(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_reboot(env, cx)
}

pub(super) fn sys_init_module(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_init_module(env, cx)
}

pub(super) fn sys_delete_module(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_delete_module(env, cx)
}

pub(super) fn sys_finit_module(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_finit_module(env, cx)
}

pub(super) fn sys_swapon(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_swapon(env, cx)
}

pub(super) fn sys_swapoff(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_swapoff(env, cx)
}

pub(super) fn sys_sysfs(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_sysfs(env, cx)
}

pub(super) fn sys_setuid(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_setuid(env, cx)
}

pub(super) fn sys_setgid(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は os-linux に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_setgid(env, cx)
}

pub(super) fn sys_setreuid(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は os-linux に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_setreuid(env, cx)
}

pub(super) fn sys_setregid(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は os-linux に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_setregid(env, cx)
}

pub(super) fn sys_setresuid(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は os-linux に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_setresuid(env, cx)
}

pub(super) fn sys_setresgid(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は os-linux に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_setresgid(env, cx)
}

pub(super) fn sys_syslog(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_syslog(env, cx)
}

pub(super) fn sys_setpgid(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    let mut borrowed = sys.procs.borrow_mut();
    crate::x86::sys_setpgid(&mut borrowed, me, env, cx)
}

pub(super) fn sys_setsid(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // setsid()。プロセスグループの先頭は EPERM で失敗する。成功すると
    // 自分が新しいセッションとグループの先頭になり、その番号を返す。
    // Ref: SRC-LINUX (7.3).
    let me = sys.ensure_self();
    let ok = sys.procs.borrow_mut().make_session(me);
    if ok {
        set64(env, Gpr(0), me.0);
    } else {
        set64(env, Gpr(0), cx.neg(EPERM));
    }
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_getpriority(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getpriority(env, cx)
}

pub(super) fn sys_setpriority(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_setpriority(env, cx)
}

pub(super) fn sys_personality(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let mut v = sys.personality;
    let r = crate::x86::sys_personality(&mut v, env, cx);
    sys.personality = v;
    r
}

pub(super) fn sys_ioprio_set(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // ioprio_set(which, who, ioprio)。実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    let mut io = crate::x86::IoPriority {
        prio: sys.ioprio,
        known: sys.ioprio_known,
    };
    let r = crate::x86::sys_ioprio_set(&mut io, me, env, cx);
    sys.ioprio = io.prio;
    sys.ioprio_known = io.known;
    r
}

pub(super) fn sys_ioprio_get(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // ioprio_get(which, who)。実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    let io = crate::x86::IoPriority {
        prio: sys.ioprio,
        known: sys.ioprio_known,
    };
    crate::x86::sys_ioprio_get(&io, me, env, cx)
}

pub(super) fn sys_unshare(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_unshare(env, cx)
}

pub(super) fn sys_sched_setaffinity(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    crate::x86::sys_sched_setaffinity(me, env, cx)
}

pub(super) fn sys_sched_get_priority_max(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_sched_get_priority_max(env, cx)
}

pub(super) fn sys_sched_get_priority_min(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_sched_get_priority_min(env, cx)
}

pub(super) fn sys_sched_getscheduler(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    crate::x86::sys_sched_getscheduler(me, env, cx)
}

pub(super) fn sys_sched_setscheduler(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    crate::x86::sys_sched_setscheduler(me, env, cx)
}

pub(super) fn sys_sched_setparam(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    crate::x86::sys_sched_setparam(me, env, cx)
}

pub(super) fn sys_sched_getparam(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    crate::x86::sys_sched_getparam(me, env, cx)
}

pub(super) fn sys_getpgid(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    let borrowed = sys.procs.borrow();
    crate::x86::sys_getpgid(&borrowed, me, env, cx)
}

pub(super) fn sys_uname(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_uname(env, cx)
}

pub(super) fn sys_getuid(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getuid(env, cx)
}

pub(super) fn sys_geteuid(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は os-linux に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_geteuid(env, cx)
}

pub(super) fn sys_getgid(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getgid(env, cx)
}

pub(super) fn sys_getegid(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は os-linux に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getegid(env, cx)
}

pub(super) fn sys_setgroups(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_setgroups(env, cx)
}

pub(super) fn sys_getgroups(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getgroups(env, cx)
}

pub(super) fn sys_getgroups32(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // getgroups32。gid リストの型が違うだけで `getgroups` と同じ実体を使う。
    crate::x86::sys_getgroups(env, cx)
}

pub(super) fn sys_set_robust_list(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let mut v = sys.robust_head;
    let r = crate::x86::sys_set_robust_list(&mut v, env, cx);
    sys.robust_head = v;
    r
}

pub(super) fn sys_rseq(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let mut v = sys.rseq_addr;
    let r = crate::x86::sys_rseq(&mut v, env, cx);
    sys.rseq_addr = v;
    r
}

pub(super) fn sys_getrandom(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getrandom(env, cx)
}

pub(super) fn sys_prlimit64(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_prlimit64(env, cx)
}

/// `/proc/self/status` の `Cpus_allowed` を、CPU 0 が最下位ビットのバイト列にする。
pub(super) fn sys_sched_getaffinity(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    crate::x86::sys_sched_getaffinity(me, env, cx)
}

/// getrusage(who, usage)。資源計量は持たないので構造体をゼロで埋める
/// 近似。gcc が子プロセスの計量に使うが、値を見て分岐はしない。
pub(super) fn sys_getrusage(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let ptr = get64(env, cx.r_b);
    // struct rusage は 144 バイト（timeval 16 個 + long 16 個）。
    let zeros = [0u8; 144];
    if env
        .backend
        .mem
        .write(polyisa_mem::VirtAddr(ptr), &zeros)
        .is_err()
    {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

/// sched_yield。協調スケジューラなので自発的な切替えは不要。
/// 成功を返すだけでよい（ビジーループの収束は syscall 境界の
/// 切替えが担う）。
pub(super) fn sys_sched_yield(
    _sys: &mut Linux,
    env: &mut BareEnv,
    _cx: &SysCtx,
) -> Option<TrapOutcome> {
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_getcpu(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getcpu(env, cx)
}

pub(super) fn sys_arch_prctl(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // FS ベースは CPU 状態に置く。実体は `os-linux` にある。
    crate::x86::sys_arch_prctl(env, cx)
}

pub(super) fn sys_prctl(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // prctl(option, ...)。PR_SET_NAME/PR_GET_NAME だけ実装し、
    // Rust ランタイムや glibc のスレッド命名を通す。それ以外の
    // option は None を返して共通の ENOSYS 経路に委ねる。
    const PR_SET_NAME: u64 = 15;
    const PR_GET_NAME: u64 = 16;
    let opt = get64(env, cx.r_a);
    let ptr = get64(env, cx.r_b);
    if opt == PR_SET_NAME {
        let mut name = [0u8; 16];
        if env
            .backend
            .mem
            .read(VirtAddr(ptr), &mut name[..15], data_access())
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
        sys.thread_name = name;
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    if opt == PR_GET_NAME {
        if env
            .backend
            .mem
            .write(VirtAddr(ptr), &sys.thread_name)
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    None
}

/// プロセスの clone。アドレス空間を共有するフラグは受けない。
/// 子は実行可能なスレッドとして置き、親には子の識別子を返す。
pub(super) fn sys_fork(sys: &mut Linux, env: &mut BareEnv, _cx: &SysCtx) -> Option<TrapOutcome> {
    // fork()。アドレス空間は複製する。CLONE_VM の vfork は受けない。
    spawn_child(sys, env, 0, 0)
}

pub(super) fn sys_vfork(sys: &mut Linux, env: &mut BareEnv, _cx: &SysCtx) -> Option<TrapOutcome> {
    // vfork()。メモリを共有し親は子の exec/_exit まで止まる。
    // time / timeout / xargs が呼ぶ。
    spawn_vfork(sys, env, 0, 0)
}

/// clone3(args_ptr, size)。`clone_args` から flags/stack/tls/ctid/ptid を読み、
/// clone と同じ生成機械に渡す。exit_signal は SIGCHLD 以外を区別しない
/// 近似（posix_spawn は常に SIGCHLD）。CLONE_VM 単独（CLONE_THREAD なし）の
/// vfork 型生成はフォークのコピー意味論で近似する。
pub(super) fn sys_clone3(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let ptr = get64(env, cx.r_a);
    let size = get64(env, cx.r_b);
    // clone_args は少なくとも flags までの 8 フィールドを要求する。
    if size < 64 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let mut buf = [0u8; 64];
    if env
        .backend
        .mem
        .read(VirtAddr(ptr), &mut buf, data_access())
        .is_err()
    {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    let read64 = |off: usize| u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
    let flags = read64(0);
    // clone3 の stack は clone と違いスタックの底（最小番地）で、
    // サイズは stack_size。子の初期 RSP は両者の和（x86 は下へ伸びる）。
    // Ref: SRC-LINUX (7.3) clone3(2)。
    let stack_base = read64(40);
    let stack_top = if stack_base != 0 {
        stack_base.saturating_add(read64(48))
    } else {
        0
    };
    let child_tid = read64(16);
    let parent_tid = read64(24);
    let tls = read64(56);
    if flags & crate::clone_flag::VM != 0
        && flags & crate::clone_flag::VFORK != 0
        && flags & crate::clone_flag::THREAD == 0
    {
        // posix_spawn の vfork 型。メモリ共有と親の停止を正しく行う。
        return spawn_vfork(sys, env, stack_top, flags);
    }
    let have = flags & (crate::clone_flag::VM | crate::clone_flag::THREAD);
    if have == crate::clone_flag::VM || have == 0 {
        // 通常の fork 型。フォーク近似の子生成へ。
        return spawn_child(sys, env, stack_top, flags);
    }
    if have != (crate::clone_flag::VM | crate::clone_flag::THREAD) {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if flags & crate::clone_flag::SETTID != 0 {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    }
    let set_tls = flags & crate::clone_flag::SETTLS != 0;
    let clear_tid = flags & crate::clone_flag::CHILD_CLEARTID != 0;
    let parent_settid = flags & crate::clone_flag::PARENT_SETTID != 0;
    let child_settid = flags & crate::clone_flag::CHILD_SETTID != 0;
    spawn_thread(
        sys,
        env,
        stack_top,
        tls,
        set_tls,
        child_tid,
        clear_tid,
        parent_tid,
        parent_settid,
        child_settid,
        flags,
    )
}

pub(super) fn sys_clone(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let flags = get64(env, cx.r_a);
    let stack = get64(env, cx.r_b);
    let have = flags & (crate::clone_flag::VM | crate::clone_flag::THREAD);
    if have == 0 {
        return spawn_child(sys, env, stack, flags);
    }
    // CLONE_VM|CLONE_VFORK(CLONE_THREAD なし)は posix_spawn の経路。
    // メモリは共有し、親は子の exec/_exit まで停止する。
    if flags & crate::clone_flag::VM != 0
        && flags & crate::clone_flag::VFORK != 0
        && flags & crate::clone_flag::THREAD == 0
    {
        return spawn_vfork(sys, env, stack, flags);
    }
    // CLONE_THREAD には CLONE_VM が要る。片方だけの指定は Linux と同じく EINVAL。
    // Ref: SRC-LINUX (7.3).
    if have != (crate::clone_flag::VM | crate::clone_flag::THREAD) {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // 引数の並びは ABI ごとに違う。x86-64/x32 は
    // clone(flags, stack, ptid, ctid, tls)、i386 は
    // clone(flags, stack, ptid, tls, ctid) と tls/ctid が逆。
    // Ref: SRC-LINUX (7.3).
    // CLONE_SETTID は pid の指定であり、特権が要る。musl/glibc の
    // pthread は使わないので、実機の非特権と同じく EPERM にする。
    if flags & crate::clone_flag::SETTID != 0 {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    }
    let (ptid, ctid, tls) = if sys.is64 {
        (get64(env, cx.r_c), get64(env, cx.r_d), get64(env, cx.r_e))
    } else {
        (get64(env, cx.r_c), get64(env, cx.r_e), get64(env, cx.r_d))
    };
    let set_tls = flags & crate::clone_flag::SETTLS != 0;
    let clear_tid = flags & crate::clone_flag::CHILD_CLEARTID != 0;
    let parent_settid = flags & crate::clone_flag::PARENT_SETTID != 0;
    let child_settid = flags & crate::clone_flag::CHILD_SETTID != 0;
    spawn_thread(
        sys,
        env,
        stack,
        tls,
        set_tls,
        ctid,
        clear_tid,
        ptid,
        parent_settid,
        child_settid,
        flags,
    )
}

/// CLONE_VM|CLONE_THREAD のスレッド生成。子は新しいスタックで syscall の
/// 次の命令から戻り、アドレス空間は親と共有する。共有は、実メモリを
/// 実行中スレッドの env にだけ置き、park 時に queue のホルダーへ移す
/// 移転モデルで実現する。fs base は CLONE_SETTLS のとき tls 引数を使う。
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_thread(
    sys: &mut Linux,
    env: &mut BareEnv,
    stack: u64,
    tls: u64,
    set_tls: bool,
    ctid: u64,
    clear_tid: bool,
    ptid: u64,
    parent_settid: bool,
    child_settid: bool,
    flags: u64,
) -> Option<TrapOutcome> {
    let parent = sys.ensure_self();
    // スレッドは wait 対象にも SIGCHLD にもしない区別付きで登録する。
    let child_pid = sys.procs.borrow_mut().fork_thread(parent);
    // メモリはコピーしない(深い複製を作って即捨てる無駄を避ける)。
    // 共有グループの実メモリは親（実行中）の env に残す。子が初めて
    // 走るときに親からホルダー経由で移る。frame_limit は引き継ぐ。
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    let mut child_env = env.clone_without_mem();
    let t_envclone = m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
    child_env.backend.mem.frame_limit = env.backend.mem.frame_limit;
    set64(&mut child_env, Gpr(0), 0);
    if stack != 0 {
        set64(&mut child_env, Gpr(4), stack);
    }
    if set_tls {
        child_env
            .backend
            .set(polyisa_guest_x86::sem::fs_base_ref(), tls);
    }
    let eip = eip_of(&mut child_env);
    child_env
        .backend
        .set(polyisa_guest_x86::sem::eip_ref(), eip.wrapping_add(2));
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    let mut child_linux = sys.duplicate();
    let t_dup = m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
    if let Some(agg) = &sys.agg {
        let s = &mut agg.borrow_mut().spawn;
        s.n_thread += 1;
        s.env_clone_ns += t_envclone;
        s.dup_ns += t_dup;
    }
    child_linux.pid = child_pid.0;
    child_linux.steps = 0;
    child_linux.wait = None;
    if clear_tid {
        child_linux.clear_child_tid = Some(ctid);
    }
    // スレッドグループ。リーダの pid をグループ識別子に使い、
    // 親がまだグループを持たなければここで張る。実メモリは実行中の
    // 親の env にあるので、ホルダーは空のままでよい。
    let group = sys.mm_group.unwrap_or(parent.0);
    sys.mm_group = Some(group);
    child_linux.mm_group = Some(group);
    child_linux.tgid = if sys.tgid != 0 { sys.tgid } else { parent.0 };
    // CLONE_THREAD には CLONE_SIGHAND が要る（カーネルは組合せを
    // 強制する）ので、スレッドは常にハンドラ表を共有する。
    // Ref: SRC-LINUX (7.3)。
    child_linux.sigacts = std::rc::Rc::clone(&sys.sigacts);
    child_linux.shared_pending = std::rc::Rc::clone(&sys.shared_pending);
    // CLONE_FILES では fd 表を共有する。musl/glibc の pthread は常に
    // 立てる。複製は duplicate() が fork 意味で作っているので、
    // 共有する側は捨てて Rc を差し替える。
    // Ref: SRC-LINUX (7.3)。
    if flags & crate::clone_flag::FILES != 0 {
        child_linux.fds = std::rc::Rc::clone(&sys.fds);
    }
    if flags & crate::clone_flag::FS != 0 {
        child_linux.share_fs = true;
        sys.share_fs = true;
    }
    sys.queue
        .0
        .borrow_mut()
        .meta
        .insert(polyisa_kernel::ThreadId(child_pid.0));
    sys.queue.0.borrow_mut().meta.copy_steps(
        polyisa_kernel::ThreadId(parent.0),
        polyisa_kernel::ThreadId(child_pid.0),
    );
    sys.queue.0.borrow_mut().parked.push(ParkedTask {
        env: child_env,
        linux: child_linux,
    });
    // tid の書き込み。共有メモリは親の env にあるので、
    // どちらのフラグもここで書ける。失敗しても生成は成立している
    // ので、実機どおり書けなければ EFAULT ではなく生成を優先する。
    let tid_bytes = (child_pid.0 as u32).to_le_bytes();
    if parent_settid && ptid != 0 {
        let _ = env.backend.mem.write(VirtAddr(ptid), &tid_bytes);
    }
    if child_settid && ctid != 0 {
        let _ = env.backend.mem.write(VirtAddr(ctid), &tid_bytes);
    }
    set64(env, Gpr(0), child_pid.0);
    Some(TrapOutcome::Handled)
}

/// CLONE_VM|CLONE_VFORK の子生成。posix_spawn が使う。
/// メモリはスレッドと同じ移転モデルで共有するが、子は独立したプロセス
/// (wait/SIGCHLD 対象・fd 表とシグナルは複製)。親は子の exec/_exit
/// までブロックし、共有メモリ経由の errno 伝播が見えるようにする。
pub(super) fn spawn_vfork(
    sys: &mut Linux,
    env: &mut BareEnv,
    stack: u64,
    _flags: u64,
) -> Option<TrapOutcome> {
    let parent = sys.ensure_self();
    let child_pid = sys.procs.borrow_mut().fork(parent);
    // メモリはコピーしない。共有グループの実メモリは親の env に残し、
    // 子が初めて走るときにホルダー経由で移る(spawn_thread と同じ)。
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    let mut child_env = env.clone_without_mem();
    let t_envclone = m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
    child_env.backend.mem.frame_limit = env.backend.mem.frame_limit;
    set64(&mut child_env, Gpr(0), 0);
    if stack != 0 {
        set64(&mut child_env, Gpr(4), stack);
    }
    let eip = eip_of(&mut child_env);
    child_env
        .backend
        .set(polyisa_guest_x86::sem::eip_ref(), eip.wrapping_add(2));
    // duplicate() は fd 表を複製し sigacts はコピー・mm_group は None。
    // posix_spawn が要求する「メモリ以外は独立」の素性が揃う。
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    let mut child_linux = sys.duplicate();
    let t_dup = m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
    if let Some(agg) = &sys.agg {
        let s = &mut agg.borrow_mut().spawn;
        s.n_vfork += 1;
        s.env_clone_ns += t_envclone;
        s.dup_ns += t_dup;
    }
    child_linux.pid = child_pid.0;
    child_linux.steps = 0;
    child_linux.wait = None;
    child_linux.vfork_parent = Some(parent.0);
    let group = sys.mm_group.unwrap_or(parent.0);
    sys.mm_group = Some(group);
    child_linux.mm_group = Some(group);
    sys.queue
        .0
        .borrow_mut()
        .meta
        .insert(polyisa_kernel::ThreadId(child_pid.0));
    sys.queue.0.borrow_mut().meta.copy_steps(
        polyisa_kernel::ThreadId(parent.0),
        polyisa_kernel::ThreadId(child_pid.0),
    );
    sys.queue.0.borrow_mut().parked.push(ParkedTask {
        env: child_env,
        linux: child_linux,
    });
    // 親は子が exec/_exit するまで止まる。戻り値と eip はここで確定
    // させ、再開時に syscall を再実行しないように進めてからブロック
    // する。子の終了では wake_child_waiters が Child 待ちを起こす。
    set64(env, Gpr(0), child_pid.0);
    let peip = eip_of(env);
    env.backend
        .set(polyisa_guest_x86::sem::eip_ref(), peip.wrapping_add(2));
    if std::env::var_os("POLYISA_VFORK_DEBUG").is_some() {
        eprintln!("vfork: parent {} blocks for child {}", sys.pid, child_pid.0);
    }
    sys.queue.0.borrow_mut().meta.block(
        polyisa_kernel::ThreadId(sys.pid),
        polyisa_kernel::ThreadWait::Child {
            which: child_pid.0 as i64,
        },
    );
    Some(TrapOutcome::Blocked)
}

pub(super) fn spawn_child(
    sys: &mut Linux,
    env: &mut BareEnv,
    stack: u64,
    flags: u64,
) -> Option<TrapOutcome> {
    let parent = sys.ensure_self();
    // CLONE_PARENT は呼び出し側ではなくその親を子の親にする。
    let proc_parent = if flags & crate::clone_flag::PARENT != 0 {
        sys.procs.borrow().parent_of(parent).unwrap_or(parent)
    } else {
        parent
    };
    let child_pid = sys.procs.borrow_mut().fork(proc_parent);
    // M6 計装: env.clone（空間の深い複製を含む）と fork の時間を分ける。
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    // 空間は直後に fork() で全面差し替えるので深い複製は作らない。
    let mut child_env = env.clone_without_mem();
    let t_envclone = m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    // アドレス空間の派生 Clone は親の shadow TLB の直接書き込み項目を
    // 無効化しないので、共有フレームへ JIT の fast path が検査なしに
    // 書き込み、fork 後の親の書き込みが子に見えてしまう。
    // AddressSpace::fork は親の TLB を落とし、子に独立した space_id を
    // 採番する正しい手続きなので、メモリだけを差し替える。
    child_env.backend.mem = env.backend.mem.fork();
    let t_memfork = m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
    set64(&mut child_env, Gpr(0), 0);
    if stack != 0 {
        set64(&mut child_env, Gpr(4), stack);
    }
    // SYSCALL と INT 0x80 はどちらも 2 バイト。子は次の命令から始める。
    let eip = eip_of(&mut child_env);
    child_env
        .backend
        .set(polyisa_guest_x86::sem::eip_ref(), eip.wrapping_add(2));
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    let mut child_linux = sys.duplicate();
    let t_dup = m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
    if let Some(agg) = &sys.agg {
        let s = &mut agg.borrow_mut().spawn;
        s.n_fork += 1;
        s.env_clone_ns += t_envclone;
        s.mem_fork_ns += t_memfork;
        s.dup_ns += t_dup;
    }
    child_linux.pid = child_pid.0;
    child_linux.steps = 0;
    child_linux.wait = None;
    sys.queue
        .0
        .borrow_mut()
        .meta
        .insert(polyisa_kernel::ThreadId(child_pid.0));
    sys.queue.0.borrow_mut().meta.copy_steps(
        polyisa_kernel::ThreadId(parent.0),
        polyisa_kernel::ThreadId(child_pid.0),
    );
    sys.queue.0.borrow_mut().parked.push(ParkedTask {
        env: child_env,
        linux: child_linux,
    });
    set64(env, Gpr(0), child_pid.0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_execve(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    if std::env::var_os("POLYISA_VFORK_DEBUG").is_some() {
        eprintln!("vfork-debug: execve entered pid={}", sys.pid);
    }
    let path_addr = get64(env, cx.r_a);
    let argv_addr = get64(env, cx.r_b);
    let envp_addr = get64(env, cx.r_c);
    let Some(path) = guest_c_string(env, path_addr) else {
        if std::env::var_os("POLYISA_VFORK_DEBUG").is_some() {
            eprintln!("vfork-debug: execve path read fault at {path_addr:#x}");
        }
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    };
    // /proc/self/exe はゲスト実行ファイル自身を読む（ホスト exe ではない）。
    let path = guest_exe_redirect(&sys.exe_path, &path).unwrap_or(path);
    let wide = sys.is64 && !sys.x32;
    let argv = if argv_addr == 0 {
        // NULL は空配列の意味。posix_spawn は envp 未指定のとき
        // NULL を渡し、Linux は空の環境として受理する。
        Vec::new()
    } else {
        match read_cstr_array(env, argv_addr, wide) {
            Ok(v) => v,
            Err(()) => {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    sys.ensure_cwd();
    let Some(path) = sys.resolve_path(&path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    let envp = if envp_addr == 0 {
        // NULL は空配列の意味。posix_spawn は envp 未指定のとき
        // NULL を渡し、Linux は空の環境として受理する。
        Vec::new()
    } else {
        match read_cstr_array(env, envp_addr, wide) {
            Ok(v) => v,
            Err(()) => {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    // M6 計装: 実行ファイルのホスト読み出し時間。
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            set64(env, Gpr(0), cx.neg(ENOENT));
            return Some(TrapOutcome::Handled);
        }
        Err(_) => {
            set64(env, Gpr(0), cx.neg(EACCES));
            return Some(TrapOutcome::Handled);
        }
    };
    if let Some(agg) = &sys.agg {
        let s = &mut agg.borrow_mut().spawn;
        s.exec_read_ns += m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
        s.exec_read_bytes += bytes.len() as u64;
    }
    match install_exec(sys, env, &bytes, &path, &argv, &envp) {
        Ok(()) => {
            // vfork の親は子の exec で動き出す。共有メモリは避難済みで、
            // 親が再開するときにホルダーから戻る。
            if let Some(ppid) = sys.vfork_parent.take() {
                if std::env::var_os("POLYISA_VFORK_DEBUG").is_some() {
                    eprintln!("vfork: exec unblock parent {ppid}");
                }
                sys.queue
                    .0
                    .borrow_mut()
                    .meta
                    .unblock(polyisa_kernel::ThreadId(ppid));
            }
            Some(TrapOutcome::Handled)
        }
        Err(errno) => {
            // ホストの動的バイナリ（/sbin/cat 等）は PT_INTERP のため ENOEXEC。
            // ゲスト環境では同名の BusyBox アプレットのはずなので、
            // 同じ argv で実行ファイル（BusyBox 静的）へ読み替える。
            // スクリプト（非 ELF）は ash の解釈へ委ねるため対象外。
            // busybox として動いているときだけ適用する。無条件だと
            // cargo 等の環境で rustc のロード失敗が「実行ファイル自身を
            // rustc の argv で起動」する誤動作に化ける。
            let exe_is_busybox = sys.exe_path.ends_with("busybox");
            if errno == ENOEXEC
                && exe_is_busybox
                && path != sys.exe_path
                && !sys.exe_path.is_empty()
            {
                let is_dynamic = if sys.x32 {
                    polyisa_loader::elf::parse_ehdr32(&bytes)
                        .ok()
                        .and_then(|ehdr| {
                            polyisa_loader::elf::parse_phdrs32(&bytes, &ehdr)
                                .ok()
                                .map(|phdrs| phdrs.iter().any(|ph| ph.seg_type == 3))
                        })
                        .unwrap_or(false)
                } else {
                    polyisa_loader::elf::parse_ehdr(&bytes)
                        .ok()
                        .and_then(|ehdr| {
                            polyisa_loader::elf::parse_phdrs(&bytes, &ehdr)
                                .ok()
                                .map(|phdrs| phdrs.iter().any(|ph| ph.seg_type == 3))
                        })
                        .unwrap_or(false)
                };
                if is_dynamic
                    && let Ok(busy) = std::fs::read(sys.exe_path.clone())
                    && install_exec(sys, env, &busy, &sys.exe_path.clone(), &argv, &envp).is_ok()
                {
                    return Some(TrapOutcome::Handled);
                }
            }
            set64(env, Gpr(0), cx.neg(errno));
            Some(TrapOutcome::Handled)
        }
    }
}

/// waitid(idtype, id, infop, options, rusage)。wait4 の上位互換で、
/// 結果を siginfo_t で返す。glibc の waitpid はこちらを使う。
/// rusage は NULL 想定で無視する近似。WNOWAIT は未対応で消費する。
pub(super) fn sys_waitid(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    const WNOHANG: u64 = 1;
    const WUNTRACED: u64 = 2;
    const WCONTINUED: u64 = 8;
    let idtype = get64(env, cx.r_a);
    let id = get64(env, cx.r_b) as i64;
    let infop = get64(env, cx.r_c);
    let options = get64(env, cx.r_d);
    // idtype: P_ALL=0 P_PID=1 P_PGID=2。which は wait4 の符号規約に写像する。
    let which = match idtype {
        0 => -1,
        1 => id,
        2 => -id,
        _ => {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
    };
    let wnohang = options & WNOHANG != 0;
    let untraced = options & WUNTRACED != 0;
    let continued = options & WCONTINUED != 0;
    if sys.pid == 0 {
        set64(env, Gpr(0), cx.neg(ECHILD));
        return Some(TrapOutcome::Handled);
    }
    sys.wait = None;
    let parent = polyisa_kernel::ProcessId(sys.pid);
    let write_siginfo = |env: &mut BareEnv, pid: u64, code: u32, signal: u32, cont: bool| {
        // siginfo_t(128 バイト)をゼロで埋め、child 系の主要フィールドだけ置く。
        // si_signo=SIGCHLD(17)・si_code・si_pid(16)・si_status(24)。
        let mut b = [0u8; 128];
        b[0..4].copy_from_slice(&17u32.to_le_bytes());
        let si_code: u32 = if cont {
            6 // CLD_CONTINUED
        } else if signal != 0 {
            2 // CLD_KILLED
        } else {
            1 // CLD_EXITED
        };
        b[8..12].copy_from_slice(&si_code.to_le_bytes());
        b[16..20].copy_from_slice(&(pid as u32).to_le_bytes());
        // 停止/継続ではシグナル番号、終了では終了コードが si_status。
        let status = if cont || signal != 0 { signal } else { code };
        b[24..28].copy_from_slice(&status.to_le_bytes());
        env.backend.mem.write(VirtAddr(infop), &b)
    };
    match sys
        .procs
        .borrow_mut()
        .try_wait(parent, which, untraced, continued)
    {
        polyisa_kernel::Reap::Exited { pid, code, signal } => {
            let sig = signal.unwrap_or(0);
            if infop != 0 && write_siginfo(env, pid.0, code, sig, false).is_err() {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
            set64(env, Gpr(0), 0);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::Reap::Stopped { pid, signal } => {
            if infop != 0 && write_siginfo(env, pid.0, signal, signal, false).is_err() {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
            set64(env, Gpr(0), 0);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::Reap::Continued { pid } => {
            if infop != 0 && write_siginfo(env, pid.0, 0, 18, true).is_err() {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
            set64(env, Gpr(0), 0);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::Reap::NoChild => {
            set64(env, Gpr(0), cx.neg(ECHILD));
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::Reap::Pending => {
            if wnohang {
                // 子は居るが状態変化なし。0 を返し infop は si_pid=0 で示す。
                if infop != 0 {
                    let _ = env.backend.mem.write(VirtAddr(infop), &[0u8; 128]);
                }
                set64(env, Gpr(0), 0);
                return Some(TrapOutcome::Handled);
            }
            // 起床の照合は linux.wait を見る。再実行で完走するので
            // 中身は wait4 と共用でよい。
            sys.wait = Some(WaitSlot {
                which,
                status_ptr: infop,
                untraced,
                continued,
            });
            sys.queue.0.borrow_mut().meta.block(
                polyisa_kernel::ThreadId(sys.pid),
                polyisa_kernel::ThreadWait::Child { which },
            );
            Some(TrapOutcome::Blocked)
        }
    }
}

pub(super) fn sys_wait4(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // WNOHANG。子がまだ終了していなければ 0 を返す。
    const WNOHANG: u64 = 1;
    const WUNTRACED: u64 = 2;
    const WCONTINUED: u64 = 8;
    let which = get64(env, cx.r_a) as i64;
    let status_ptr = get64(env, cx.r_b);
    let options = get64(env, cx.r_c);
    let wnohang = options & WNOHANG != 0;
    let untraced = options & WUNTRACED != 0;
    let continued = options & WCONTINUED != 0;
    if sys.pid == 0 {
        set64(env, Gpr(0), cx.neg(ECHILD));
        return Some(TrapOutcome::Handled);
    }
    sys.wait = None;
    sys.queue
        .0
        .borrow_mut()
        .meta
        .unblock(polyisa_kernel::ThreadId(sys.pid));
    if sys.interrupt_blocked_syscall(env, cx.neg(EINTR), true) {
        return Some(TrapOutcome::Handled);
    }
    let parent = polyisa_kernel::ProcessId(sys.pid);
    match sys
        .procs
        .borrow_mut()
        .try_wait(parent, which, untraced, continued)
    {
        polyisa_kernel::Reap::Exited { pid, code, signal } => {
            if status_ptr != 0 {
                let st = reap_status(code, signal);
                if env
                    .backend
                    .mem
                    .write(VirtAddr(status_ptr), &st.to_le_bytes())
                    .is_err()
                {
                    set64(env, Gpr(0), cx.neg(EFAULT));
                    return Some(TrapOutcome::Handled);
                }
            }
            set64(env, Gpr(0), pid.0);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::Reap::Stopped { pid, signal } => {
            if status_ptr != 0 {
                let st = stopped_wait_status(signal);
                if env
                    .backend
                    .mem
                    .write(VirtAddr(status_ptr), &st.to_le_bytes())
                    .is_err()
                {
                    set64(env, Gpr(0), cx.neg(EFAULT));
                    return Some(TrapOutcome::Handled);
                }
            }
            set64(env, Gpr(0), pid.0);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::Reap::Continued { pid } => {
            if status_ptr != 0 {
                let st = continued_wait_status();
                if env
                    .backend
                    .mem
                    .write(VirtAddr(status_ptr), &st.to_le_bytes())
                    .is_err()
                {
                    set64(env, Gpr(0), cx.neg(EFAULT));
                    return Some(TrapOutcome::Handled);
                }
            }
            set64(env, Gpr(0), pid.0);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::Reap::NoChild => {
            set64(env, Gpr(0), cx.neg(ECHILD));
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::Reap::Pending => {
            if wnohang {
                set64(env, Gpr(0), 0);
                Some(TrapOutcome::Handled)
            } else {
                sys.wait = Some(WaitSlot {
                    which,
                    status_ptr,
                    untraced,
                    continued,
                });
                sys.queue.0.borrow_mut().meta.block(
                    polyisa_kernel::ThreadId(sys.pid),
                    polyisa_kernel::ThreadWait::Child { which },
                );
                Some(TrapOutcome::Blocked)
            }
        }
    }
}

/// ゲストのポインタ配列を NUL 終端まで読む。失敗は `Err(())`。
/// `wide` はポインタ幅が 8 バイトか（x86-64）、4 バイトか
/// （x86-32・x32）を選ぶ。
pub(super) fn read_cstr_array(
    env: &mut BareEnv,
    addr: u64,
    wide: bool,
) -> Result<Vec<Vec<u8>>, ()> {
    if addr == 0 {
        return Err(());
    }
    let acc = data_access();
    let step: usize = if wide { 8 } else { 4 };
    let mut out = Vec::new();
    // Linux の ARG_MAX（2MiB）に対しポインタ 8 バイトで 25 万強が理論上限。
    // 無限ループ防止の安全側として 4096 エントリまで読む。
    for i in 0..4096u64 {
        let mut word = [0u8; 8];
        if env
            .backend
            .mem
            .read(VirtAddr(addr + i * step as u64), &mut word[..step], acc)
            .is_err()
        {
            return Err(());
        }
        let ptr = u64::from_le_bytes(word);
        if ptr == 0 {
            return Ok(out);
        }
        let Some(text) = guest_c_string(env, ptr) else {
            return Err(());
        };
        out.push(text.into_bytes());
    }
    Err(())
}

/// 現在のアドレス空間を静的 ELF で置き換え、入口へ eip を移す。
pub(super) fn install_exec(
    sys: &mut Linux,
    env: &mut BareEnv,
    bytes: &[u8],
    path: &str,
    argv: &[Vec<u8>],
    envp: &[Vec<u8>],
) -> Result<(), u32> {
    // 像の構築は初期ロードと共通の `elfload` に委譲する。
    // ET_DYN の bias・PT_INTERP の動的ローダ・auxv が揃う。
    let root = sys.guest_root().to_string();
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    let img = crate::x86::elfload::load_elf_image(
        bytes,
        argv,
        envp,
        sys.x32,
        &root,
        crate::x86::min_sigstksz_for_xfeatures(
            env.backend.get(polyisa_guest_x86::sem::xcomp_supp_ref()),
        ),
    )
    .map_err(|_| ENOEXEC)?;
    if let Some(agg) = &sys.agg {
        let s = &mut agg.borrow_mut().spawn;
        s.n_exec += 1;
        s.exec_elfload_ns += m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
    }
    let mem = img.mem;
    let sp = img.sp;
    let image_end = img.image_end;
    let entry = img.entry;
    // ビット数の切り替え。64 ビットプロセスが i386 を exec すると
    // 32 ビットモードへ落ち、逆も起きる。デコードモードは backend の
    // mode_tag を実行ループが毎ステップ読んで追従する。
    sys.is64 = img.bitness == 64;
    sys.x32 = img.x32;
    env.backend.mode_tag = img.bitness;
    env.backend.addr_mask = if img.bitness == 64 && !img.x32 {
        u64::MAX
    } else {
        0xffff_ffff
    };
    // vfork 子等で CLONE_VM グループの実メモリを持ったまま exec する
    // ときは、差し替えで共有メモリが消えないようホルダーへ避難させる。
    // 残ったメンバー(停止中の親)は再開時にホルダーから受け取る。
    if let Some(g) = sys.mm_group.take() {
        let old_mem = core::mem::take(&mut env.backend.mem);
        if old_mem.page_count() != 0 {
            sys.queue.0.borrow_mut().mms.insert(g, old_mem);
        }
    }
    // 差し替え後の空間は一意の space_id を持つため、JIT の
    // ブロック鍵は古い空間と衝突しない。
    env.backend.mem = mem;
    env.backend.reservation = polyisa_mem::Reservation::empty();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(4), sp);
    // Linux の start_thread は GP レジスタをすべてクリアする。
    // クリアしないと exec 前の rdx が静的 glibc の rtld_fini として
    // 登録され exit 時に死ぬ(実害を計測で確認)。
    for r in 0..16u8 {
        if r != 4 {
            polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(r), 0);
        }
    }
    env.backend
        .set(polyisa_guest_x86::sem::eip_ref(), entry as u32);
    sys.init_brk(image_end);
    // 成功した exec では代替シグナルスタックを無効化する。
    sys.sigaltstack = crate::x86::SigAltStack {
        flags: crate::x86::SS_DISABLE,
        ..crate::x86::SigAltStack::default()
    };
    // アドレス空間を置き換えたので mmap の割り当て基底も初期に戻す。
    sys.mmap_base = 0;
    sys.exe_path = path.to_string();
    env.backend.set(polyisa_guest_x86::sem::fs_base_ref(), 0);
    // Linux の start_thread/flush_thread に揃える(M6 レビュー指摘)。
    // fs は上で既に 0。gs もセレクタ 0 に戻る(x32 の TLS が gs 経由)。
    // eflags は IF 立ちの初期値で DF/TF/AC の持ち越しを防ぐ。
    // x87/SSE の制御状態も init state に戻す(丸め・例外マスクが
    // 実行結果に効くので ABI として意味を持つ)。
    env.backend.set(polyisa_guest_x86::sem::gs_base_ref(), 0);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x202);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    // execve は捕捉済みハンドラを SIG_DFL に戻す。SIG_IGN と
    // マスク・保留は維持される。
    for a in sys.sigacts.borrow_mut().iter_mut() {
        if a.handler > 1 {
            *a = crate::x86::SigAct::default();
        }
    }
    // FD_CLOEXEC の fd を掃討する。パイプ端を閉じた結果の
    // 待ち解除はここで配る。
    let taken = sys.fds.borrow_mut().take_cloexec();
    let mut wakes = Vec::new();
    for t in &taken {
        wakes.extend(sys.fds.borrow_mut().close_target(t));
    }
    for (id, wake_r, wake_w) in wakes {
        if wake_r {
            sys.wake_pipe(id, true);
        }
        if wake_w {
            sys.wake_pipe(id, false);
        }
    }
    Ok(())
}
