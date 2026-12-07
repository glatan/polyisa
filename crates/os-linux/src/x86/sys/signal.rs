// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux のシグナル配送・マスク・ハンドラ管理系システムコール。
//!
//! kill/tgkill/tkill・sigaction/sigprocmask/sigreturn/sigaltstack・pause/sigtimedwait/sigsuspend と例外配送を扱う実装である。

use super::*;
use crate::TrapOutcome;
use crate::x86::{EAGAIN, EFAULT, EINTR, EINVAL, ENOMEM, EPERM, ESRCH, SysCtx, get64, set64};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::VirtAddr;
use polyisa_sem::Backend;

impl Linux {
    /// シグナルの既定動作で現在のプロセスを終える。プロセス表には
    /// 終了コードではなくシグナル死因を残し、wait 側が signal 付きの
    /// status を作れるようにする。
    pub(super) fn terminate_by_signal(&mut self, sig: u32) -> TrapOutcome {
        let me = self.ensure_self();
        // fd 0-2（std_targets）はスレッドごとの複製なので、誰が
        // 終わっても自分の分を閉じる。
        for fd in 0..3u32 {
            self.close_fd(fd);
        }
        // fd 表は CLONE_FILES のグループで共有されている。閉じるのは
        // グループの最後のスレッドが終わるときだけで、ワーカーが
        // 先に抜けても閉じてはいけない（jobserver のパイプ端が
        // 早まって閉じ、cargo が early EOF になるのを防ぐ）。
        let leader = if self.tgid != 0 { self.tgid } else { me.0 };
        let group_alive = {
            let queue = self.queue.0.borrow();
            queue.parked.iter().any(|task| {
                let l = if task.linux.tgid != 0 {
                    task.linux.tgid
                } else {
                    task.linux.pid
                };
                l == leader
                    && task.linux.pid != me.0
                    && !queue
                        .meta
                        .is_exited(polyisa_kernel::ThreadId(task.linux.pid))
            })
        };
        if !group_alive {
            let nfd = self.fds.borrow().len();
            for idx in 0..nfd {
                self.close_fd(3 + idx as u32);
            }
        }
        self.procs.borrow_mut().kill(me, sig);
        finish_child_exit(self, me);
        self.queue
            .0
            .borrow_mut()
            .meta
            .mark_exited(polyisa_kernel::ThreadId(me.0));
        self.sweep_fd_waits();
        self.wake_child_waiters(me);
        TrapOutcome::Exit(sig)
    }

    /// 同期 CPU 例外を x86-64/i386 の rt フレームで配送する。
    /// ブロック中の同期例外も実機では再実行や終了に依存するため、
    /// ここでは既定動作へ倒す近似にする。
    pub(super) fn deliver_exception(
        &mut self,
        env: &mut BareEnv,
        sig: u32,
        si_code: u64,
        si_addr: u64,
    ) -> TrapOutcome {
        let bit = 1u64 << (sig - 1);
        let act = self
            .sigacts
            .borrow()
            .get(sig as usize - 1)
            .copied()
            .unwrap_or_default();
        if act.handler <= 1 || self.sig_mask & bit != 0 {
            return self.terminate_by_signal(sig);
        }
        let old = self.sig_mask;
        self.sig_mask = old
            | act.mask
            | if act.flags & crate::x86::SA_NODEFER == 0 {
                bit
            } else {
                0
            };
        if act.flags & crate::x86::SA_RESETHAND != 0 {
            self.sigacts.borrow_mut()[sig as usize - 1] = crate::x86::SigAct::default();
        }
        let ok = if self.x32 {
            crate::x86::rt_sigframe_x32_write_ex(
                env,
                sig,
                &act,
                old,
                si_code,
                si_addr,
                self.sigaltstack,
            )
        } else if self.is64 {
            crate::x86::rt_sigframe_write_ex(
                env,
                sig,
                &act,
                old,
                si_code,
                si_addr,
                self.sigaltstack,
            )
        } else {
            crate::x86::rt_sigframe32_write_ex(
                env,
                sig,
                &act,
                old,
                si_code,
                si_addr,
                self.sigaltstack,
            )
        };
        if ok {
            crate::x86::signal_init_user_fpstate(env);
            if self.sigaltstack.flags & crate::x86::SS_AUTODISARM != 0 {
                self.sigaltstack = crate::x86::SigAltStack {
                    flags: crate::x86::SS_DISABLE,
                    ..crate::x86::SigAltStack::default()
                };
            }
            return TrapOutcome::Handled;
        }
        self.sig_mask = old;
        self.sigacts.borrow_mut()[sig as usize - 1] = act;
        self.terminate_by_signal(11)
    }

    /// 保留シグナルのうちブロックされていない最も小さい番号を配送する。
    /// ハンドラが SIG_DFL/SIG_IGN のものは `kill` 側で保留に
    /// しないのでここには来ない。
    // Gap: GAP-0026 — CPU 例外→シグナルの変換、i386 フレーム、
    // 既定動作（SIGKILL 以外）による終了、他プロセス/他スレッド
    // への配送、タイマ由来のシグナル、sigaltstack はない。
    // x32 は rt_sigframe_x32 形式で配送する。syscall 番号ではなく
    // プロセス ABI で戻り形式を選ぶ近似は残る。
    /// スレッド分とプロセス共有分の和。配送判定はこちらで行う。
    pub(super) fn effective_pending(&self) -> u64 {
        self.sig_pending | self.shared_pending.get()
    }

    pub(super) fn deliver_pending(&mut self, env: &mut BareEnv) {
        // setitimer の満了をプロセス宛てシグナルへ変える。
        // REAL は SIGALRM(14)、VIRTUAL は SIGVTALRM(26)、PROF は
        // SIGPROF(27)。interval があれば再装填する。
        const TIMER_SIGS: [u64; 3] = [14, 26, 27];
        // タイマーが一つも武装していないときは時計を読まない。
        // mono_ns は vDSO の clock_gettime で、タイマーを使わない
        // 負荷（コンパイル等）で step/chain ごとに乗るのを避ける。
        let armed = self.itimer.iter().any(|t| t.is_some())
            || self.posix_timers.iter().any(|t| t.is_some());
        if !armed {
            let deliver = self.effective_pending() & !self.sig_mask;
            if deliver == 0 {
                return;
            }
        }
        let now = self.mono_ns();
        for (which, signo) in TIMER_SIGS.iter().enumerate() {
            let Some((deadline, interval)) = self.itimer[which] else {
                continue;
            };
            if now < deadline {
                continue;
            }
            self.shared_pending
                .set(self.shared_pending.get() | (1u64 << (signo - 1)));
            self.itimer[which] = if interval != 0 {
                Some((now + interval, interval))
            } else {
                None
            };
        }
        // timer_create のタイマー満了。sigev_signo をプロセス宛てに積み、
        // interval があれば再装填する。
        let timers = self.posix_timers.clone();
        for (slot, t) in timers.iter().enumerate() {
            let Some((signo, deadline, interval)) = t else {
                continue;
            };
            let (signo, deadline, interval) = (*signo, *deadline, *interval);
            if now < deadline {
                continue;
            }
            self.shared_pending
                .set(self.shared_pending.get() | (1u64 << (signo - 1)));
            // one-shot の満了は disarm だが timerid は残る
            // （timer_delete は成功しなければならない）。
            self.posix_timers[slot] = if interval != 0 {
                Some((signo, now + interval, interval))
            } else {
                Some((signo, u64::MAX, 0))
            };
        }
        let deliver = self.effective_pending() & !self.sig_mask;
        if deliver == 0 {
            return;
        }
        let sig = deliver.trailing_zeros() + 1;
        let bit = 1u64 << (sig - 1);
        self.sig_pending &= !bit;
        self.shared_pending.set(self.shared_pending.get() & !bit);
        let act = self
            .sigacts
            .borrow()
            .get(sig as usize - 1)
            .copied()
            .unwrap_or_default();
        if act.handler <= 1 {
            // SIG_DFL の terminate/core 系は、unmask 後の非同期配送でも
            // プロセスを終える。`after_step` からは TrapOutcome を返せないが、
            // プロセス表と scheduler には死因を記録し、直後の preempt で
            // 実行可能な他スレッドへ移れるようにする。
            if act.handler == 0 && signal_default_terminates(sig as u64) {
                let _ = self.terminate_by_signal(sig);
                self.async_exit = Some(sig);
            } else if act.handler == 0 && signal_default_stops(sig as u64) {
                // block されていた stop 系シグナルは、unmask された配送時に
                // 既定動作を起こす。after_step からは Blocked を返せないが、
                // scheduler を止めれば直後の preempt で他スレッドへ移れる。
                let me = polyisa_kernel::ProcessId(self.pid);
                self.procs.borrow_mut().stop(me, sig);
                self.queue
                    .0
                    .borrow_mut()
                    .meta
                    .stop(polyisa_kernel::ThreadId(self.pid));
                notify_parent_sigchld(self, me, true);
                self.wake_child_waiters(me);
            }
            return;
        }
        let runtime_old = self.sig_mask;
        let suspended = self.sigsuspend_mask.is_some();
        let frame_old = self
            .sigsuspend_mask
            .take()
            .or_else(|| self.pwait_orig_mask.take())
            .unwrap_or(runtime_old);
        self.sig_mask = runtime_old
            | act.mask
            | if act.flags & crate::x86::SA_NODEFER == 0 {
                bit
            } else {
                0
            };
        if act.flags & crate::x86::SA_RESETHAND != 0 {
            self.sigacts.borrow_mut()[sig as usize - 1] = crate::x86::SigAct::default();
        }
        let pid = self.pid;
        let ok = if self.x32 {
            crate::x86::rt_sigframe_x32_write_ex(
                env,
                sig,
                &act,
                frame_old,
                0,
                pid,
                self.sigaltstack,
            )
        } else if self.is64 {
            crate::x86::rt_sigframe_write_ex(env, sig, &act, frame_old, 0, pid, self.sigaltstack)
        } else {
            crate::x86::rt_sigframe32_write_ex(env, sig, &act, frame_old, 0, pid, self.sigaltstack)
        };
        if ok {
            crate::x86::signal_init_user_fpstate(env);
            if self.sigaltstack.flags & crate::x86::SS_AUTODISARM != 0 {
                self.sigaltstack = crate::x86::SigAltStack {
                    flags: crate::x86::SS_DISABLE,
                    ..crate::x86::SigAltStack::default()
                };
            }
        } else {
            // フレームが書けない（未写像スタック等）。実機なら
            // SIGSEGV で死ぬが、ここでは配送を諦めて保留と
            // ハンドラを戻し、再試行できる状態にする。
            self.sig_mask = runtime_old;
            if suspended {
                self.sigsuspend_mask = Some(frame_old);
            }
            self.sig_pending |= bit;
            self.sigacts.borrow_mut()[sig as usize - 1] = act;
        }
    }

    /// SYSCALL と INT 0x80 は 2 バイト。完了した呼び出しの次へ進める。
    /// ブロックする syscall の再入時に、配送可能シグナルを syscall 境界で処理する。
    /// SA_RESTART が効く syscall では eip を syscall のまま残してフレームへ入り、
    /// sigreturn 後に再実行させる。効かない場合は EINTR で syscall を完了し、
    /// その戻り値を持つ中断コンテキストをフレームへ保存する。
    pub(super) fn interrupt_blocked_syscall(
        &mut self,
        env: &mut BareEnv,
        eintr: u64,
        restartable: bool,
    ) -> bool {
        let deliver = self.effective_pending() & !self.sig_mask;
        if deliver == 0 {
            return false;
        }
        let sig = deliver.trailing_zeros() + 1;
        let act = self
            .sigacts
            .borrow()
            .get(sig as usize - 1)
            .copied()
            .unwrap_or_default();
        let restart = restartable && act.flags & crate::x86::SA_RESTART != 0;
        if !restart {
            set64(env, Gpr(0), eintr);
            self.advance_past_syscall(env);
        }
        self.deliver_pending(env);
        true
    }
}

pub(super) fn kill_targets(
    procs: &polyisa_kernel::ProcessTable,
    pid: i64,
    me: polyisa_kernel::ProcessId,
) -> Vec<polyisa_kernel::ProcessId> {
    if pid > 0 {
        let target = polyisa_kernel::ProcessId(pid as u64);
        if procs.pgid(target).is_some() {
            vec![target]
        } else {
            Vec::new()
        }
    } else if pid == 0 {
        let pgid = procs.pgid(me).unwrap_or(me.0);
        procs.pids_in_group(pgid)
    } else if pid == -1 {
        procs.pids()
    } else {
        procs.pids_in_group(pid.unsigned_abs())
    }
}

pub(super) fn signal_is_pending_target(linux: &Linux, sig: u64) -> bool {
    let bit = 1u64 << (sig - 1);
    let act = linux
        .sigacts
        .borrow()
        .get(sig as usize - 1)
        .copied()
        .unwrap_or_default();
    // SIG_IGN なら block 中でも pending に残さず捨てる。
    if act.handler == 1 {
        return false;
    }
    act.handler > 1 || linux.sig_mask & bit != 0
}

pub(super) fn signal_is_ignored(linux: &Linux, sig: u64) -> bool {
    linux
        .sigacts
        .borrow()
        .get(sig as usize - 1)
        .is_some_and(|a| a.handler == 1)
}

/// Linux/x86 の標準シグナルで、既定動作がプロセス終了またはコアダンプのもの。
pub(super) fn signal_default_terminates(sig: u64) -> bool {
    matches!(
        sig,
        1..=8 | 10..=16 | 24..=27 | 29..=31 | 32..=64
    )
}

/// Linux/x86 の標準シグナルで、既定動作が停止のもの。
pub(super) fn signal_default_stops(sig: u64) -> bool {
    matches!(sig, 19..=22)
}

/// stop 系シグナルのビット集合（SIGSTOP..SIGTTOU）。
pub(super) fn stop_signal_bits() -> u64 {
    (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21)
}

/// このシグナルが今の動作・maskで即時停止を起こすか。
/// SIGSTOP は捕捉・block・ignore できない。他の stop 系は
/// SIG_DFL かつ unmasked のときだけ既定動作で止まる。
pub(super) fn signal_stop_applies(linux: &Linux, sig: u64) -> bool {
    if sig == 19 {
        return true;
    }
    if !signal_default_stops(sig) {
        return false;
    }
    let bit = 1u64 << (sig - 1);
    let act = linux
        .sigacts
        .borrow()
        .get(sig as usize - 1)
        .copied()
        .unwrap_or_default();
    act.handler == 0 && linux.sig_mask & bit == 0
}

/// 子プロセスの終了を親へ SIGCHLD で通知する。
/// SIGCHLD の既定動作は ignore なので、handler または block がある場合だけ
/// pending に残る。親が現在のスレッドなら自分へ、parked ならその状態へ積む。
pub(super) fn notify_parent_sigchld(
    sys: &mut Linux,
    child: polyisa_kernel::ProcessId,
    job_control: bool,
) {
    const SIGCHLD: u64 = 17;
    let Some(parent) = sys.procs.borrow().parent_of(child) else {
        return;
    };
    if job_control {
        let flags = if parent.0 == sys.pid {
            sys.sigacts
                .borrow()
                .get(16)
                .map(|act| act.flags)
                .unwrap_or(0)
        } else {
            sys.queue
                .0
                .borrow()
                .parked
                .iter()
                .find(|task| task.linux.pid == parent.0)
                .and_then(|task| task.linux.sigacts.borrow().get(16).map(|act| act.flags))
                .unwrap_or(0)
        };
        if flags & crate::x86::SA_NOCLDSTOP != 0 {
            return;
        }
    }
    if parent.0 == sys.pid {
        let _ = send_signal_to_current(sys, SIGCHLD, true);
    } else {
        let _ = send_signal_to_parked(sys, parent.0, SIGCHLD, true);
    }
}

/// 親の SIGCHLD 動作が子を自動回収するなら、終了した子を表から外す。
/// Linux では SA_NOCLDWAIT だけでなく SIGCHLD=SIG_IGN も同じ効果を持つ。
pub(super) fn autoreap_child_if_configured(sys: &mut Linux, child: polyisa_kernel::ProcessId) {
    let Some(parent) = sys.procs.borrow().parent_of(child) else {
        return;
    };
    let act = if parent.0 == sys.pid {
        sys.sigacts.borrow().get(16).copied()
    } else {
        sys.queue
            .0
            .borrow()
            .parked
            .iter()
            .find(|task| task.linux.pid == parent.0)
            .and_then(|task| task.linux.sigacts.borrow().get(16).copied())
    };
    let autoreap =
        act.is_some_and(|act| act.handler == 1 || act.flags & crate::x86::SA_NOCLDWAIT != 0);
    if autoreap {
        sys.procs.borrow_mut().discard(child);
    }
}

/// 子プロセスの終了通知と、親の設定による自動回収を行う。
/// CLONE_THREAD のスレッドは wait 対象でなく SIGCHLD も送らないので、
/// ゾンビにせずそのまま表から外す。
pub(super) fn finish_child_exit(sys: &mut Linux, child: polyisa_kernel::ProcessId) {
    if sys.procs.borrow().is_thread(child) {
        sys.procs.borrow_mut().discard(child);
        return;
    }
    notify_parent_sigchld(sys, child, false);
    autoreap_child_if_configured(sys, child);
}

/// parked な対象プロセスをシグナル死因として終了させる。
pub(super) fn terminate_parked_by_signal(
    sys: &mut Linux,
    target: polyisa_kernel::ProcessId,
    sig: u64,
) {
    sys.procs.borrow_mut().kill(target, sig as u32);
    finish_child_exit(sys, target);
    sys.queue
        .0
        .borrow_mut()
        .meta
        .mark_exited(polyisa_kernel::ThreadId(target.0));
    sys.release_parked(target.0);
    sys.wake_child_waiters(target);
}

/// parked な対象へのシグナル生成結果を、プロセス表と親の wait へ反映する。
pub(super) fn finish_parked_signal(
    sys: &mut Linux,
    target: polyisa_kernel::ProcessId,
    outcome: ParkedSignal,
    sig: u64,
) {
    match outcome {
        ParkedSignal::Terminate => terminate_parked_by_signal(sys, target, sig),
        ParkedSignal::Stop | ParkedSignal::Continue => {
            notify_parent_sigchld(sys, target, true);
            sys.wake_child_waiters(target);
        }
        ParkedSignal::Missing | ParkedSignal::Noop | ParkedSignal::Queued => {}
    }
}

/// 現在のスレッドを stop 系シグナルの既定動作で止める。
/// kill/tkill の syscall 自体は成功したものとして、継続後に次へ進む。
pub(super) fn stop_current_by_signal(sys: &mut Linux, env: &mut BareEnv, sig: u64) -> TrapOutcome {
    sys.procs
        .borrow_mut()
        .stop(polyisa_kernel::ProcessId(sys.pid), sig as u32);
    sys.queue
        .0
        .borrow_mut()
        .meta
        .stop(polyisa_kernel::ThreadId(sys.pid));
    set64(env, Gpr(0), 0);
    notify_parent_sigchld(sys, polyisa_kernel::ProcessId(sys.pid), true);
    sys.wake_child_waiters(polyisa_kernel::ProcessId(sys.pid));
    TrapOutcome::Blocked
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ParkedSignal {
    Missing,
    Noop,
    Queued,
    Terminate,
    Stop,
    Continue,
}

pub(super) fn send_signal_to_parked(
    sys: &mut Linux,
    tid: u64,
    sig: u64,
    process_directed: bool,
) -> ParkedSignal {
    let mut queue = sys.queue.0.borrow_mut();
    let interrupted = queue.meta.blocked().iter().find_map(|(id, wait)| {
        if id.0 == tid
            && matches!(
                wait,
                polyisa_kernel::ThreadWait::Signal
                    | polyisa_kernel::ThreadWait::Child { .. }
                    | polyisa_kernel::ThreadWait::Pipe { .. }
                    | polyisa_kernel::ThreadWait::Fd
                    | polyisa_kernel::ThreadWait::HostFd
                    | polyisa_kernel::ThreadWait::Timer
                    | polyisa_kernel::ThreadWait::Futex { .. }
            )
        {
            Some(*wait)
        } else {
            None
        }
    });
    let Some(idx) = queue.parked.iter().position(|task| task.linux.pid == tid) else {
        return ParkedSignal::Missing;
    };
    let was_stopped = queue.meta.is_stopped(polyisa_kernel::ThreadId(tid));
    let mut wake = false;
    let mut cont = false;
    let mut stop = false;
    let outcome = {
        let task = &mut queue.parked[idx];
        // stop/continue のプロセス全体効果は配送ではなく生成時に起こる。
        // SIGCONT は pending stop を捨て、stop 系は pending SIGCONT を捨てる。
        if sig == 18 {
            task.linux.sig_pending &= !stop_signal_bits();
            task.linux
                .shared_pending
                .set(task.linux.shared_pending.get() & !stop_signal_bits());
            cont = true;
        }
        let stop_now = if signal_default_stops(sig) {
            task.linux.sig_pending &= !(1 << 17);
            task.linux
                .shared_pending
                .set(task.linux.shared_pending.get() & !(1 << 17));
            signal_stop_applies(&task.linux, sig)
        } else {
            false
        };
        if stop_now {
            stop = true;
            ParkedSignal::Stop
        } else if signal_is_pending_target(&task.linux, sig) {
            let bit = 1u64 << (sig - 1);
            let caught_unmasked = task
                .linux
                .sigacts
                .borrow()
                .get(sig as usize - 1)
                .is_some_and(|a| a.handler > 1)
                && task.linux.sig_mask & bit == 0;
            if process_directed {
                let sp = std::rc::Rc::clone(&task.linux.shared_pending);
                sp.set(sp.get() | bit);
            } else {
                task.linux.sig_pending |= bit;
            }
            let signal_waiter = matches!(interrupted, Some(polyisa_kernel::ThreadWait::Signal));
            if (caught_unmasked || signal_waiter) && interrupted.is_some() {
                match interrupted {
                    Some(polyisa_kernel::ThreadWait::Child { .. }) => task.linux.wait = None,
                    Some(polyisa_kernel::ThreadWait::Pipe { .. }) => task.linux.pipe_wait = None,
                    Some(
                        polyisa_kernel::ThreadWait::Fd
                        | polyisa_kernel::ThreadWait::HostFd
                        | polyisa_kernel::ThreadWait::Timer,
                    ) => {
                        task.linux.fd_wait_prev = task.linux.fd_wait.take();
                    }
                    _ => {}
                }
                wake = true;
            }
            ParkedSignal::Queued
        } else if signal_is_ignored(&task.linux, sig) {
            ParkedSignal::Noop
        } else if signal_default_terminates(sig) {
            ParkedSignal::Terminate
        } else {
            ParkedSignal::Noop
        }
    };
    if cont {
        sys.procs.borrow_mut().cont(polyisa_kernel::ProcessId(tid));
        queue.meta.cont(polyisa_kernel::ThreadId(tid));
    }
    if stop {
        sys.procs
            .borrow_mut()
            .stop(polyisa_kernel::ProcessId(tid), sig as u32);
        queue.meta.stop(polyisa_kernel::ThreadId(tid));
    }
    if wake {
        queue.meta.unblock(polyisa_kernel::ThreadId(tid));
    }
    if cont && was_stopped {
        ParkedSignal::Continue
    } else {
        outcome
    }
}

/// write 系で発生した SIGPIPE を現在のスレッドへ送る。
/// 既定動作の終了が即時必要ならその outcome を返し、それ以外は
/// syscall が EPIPE を返せるようにする。
pub(super) fn raise_sigpipe(sys: &mut Linux) -> Option<TrapOutcome> {
    const SIGPIPE: u64 = 13;
    if !send_signal_to_current(sys, SIGPIPE, false)
        && !signal_is_ignored(sys, SIGPIPE)
        && signal_default_terminates(SIGPIPE)
    {
        return Some(sys.terminate_by_signal(SIGPIPE as u32));
    }
    None
}

pub(super) fn send_signal_to_current(sys: &mut Linux, sig: u64, process_directed: bool) -> bool {
    if sig == 18 {
        sys.sig_pending &= !stop_signal_bits();
        sys.shared_pending
            .set(sys.shared_pending.get() & !stop_signal_bits());
    }
    if signal_default_stops(sig) {
        sys.sig_pending &= !(1 << 17);
        sys.shared_pending
            .set(sys.shared_pending.get() & !(1 << 17));
    }
    if signal_is_pending_target(sys, sig) {
        let bit = 1 << (sig - 1);
        if process_directed {
            // プロセス宛ては共有 pending へ。配送時に block していない
            // スレッドが受け取る。
            sys.shared_pending.set(sys.shared_pending.get() | bit);
        } else {
            sys.sig_pending |= bit;
        }
        true
    } else {
        false
    }
}

pub(super) fn sys_tkill(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // tkill(tid, sig)。自分宛ては即座に pending へ積み、parked な
    // 他スレッド宛てはその Linux 状態へ積む。sig=0 は存在確認だけ行う。
    let sig = get64(env, cx.r_b);
    if sig > 64 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let tid = get64(env, cx.r_a);
    let me = sys.ensure_self();
    let exists = if tid == me.0 {
        true
    } else {
        sys.procs
            .borrow()
            .pgid(polyisa_kernel::ProcessId(tid))
            .is_some()
    };
    if !exists {
        set64(env, Gpr(0), cx.neg(ESRCH));
        return Some(TrapOutcome::Handled);
    }
    if sig > 0 && tid != me.0 {
        let outcome = send_signal_to_parked(sys, tid, sig, false);
        finish_parked_signal(sys, polyisa_kernel::ProcessId(tid), outcome, sig);
    } else if sig > 0 && !send_signal_to_current(sys, sig, false) {
        if signal_stop_applies(sys, sig) {
            return Some(stop_current_by_signal(sys, env, sig));
        }
        if !signal_is_ignored(sys, sig) && signal_default_terminates(sig) {
            return Some(sys.terminate_by_signal(sig as u32));
        }
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

/// スレッドのリーダ pid。parked なスレッドまたは自分自身について、
/// tgid があればそれを、なければ自分の pid を返す。
pub(super) fn thread_leader(sys: &Linux, tid: u64) -> u64 {
    if tid == sys.pid {
        return if sys.tgid != 0 { sys.tgid } else { sys.pid };
    }
    let queue = sys.queue.0.borrow();
    queue
        .parked
        .iter()
        .find(|task| task.linux.pid == tid)
        .map(|task| {
            if task.linux.tgid != 0 {
                task.linux.tgid
            } else {
                task.linux.pid
            }
        })
        .unwrap_or(tid)
}

/// スレッドがシグナルを block しているか。parked なスレッドまたは自分自身。
pub(super) fn thread_blocks_signal(sys: &Linux, tid: u64, sig: u64) -> bool {
    let bit = 1u64 << (sig - 1);
    if tid == sys.pid {
        return sys.sig_mask & bit != 0;
    }
    let queue = sys.queue.0.borrow();
    queue
        .parked
        .iter()
        .find(|task| task.linux.pid == tid)
        .map(|task| task.linux.sig_mask & bit != 0)
        .unwrap_or(false)
}

/// process-directed signal の配送先をスレッドグループから選ぶ。
/// 対象が block していなければ対象自身。block していれば、グループ内で
/// block していない最初のメンバー。全員 block なら対象自身へ積む
/// （process pending の近似）。グループを持たなければ対象自身。
pub(super) fn group_signal_target(sys: &Linux, target: u64, sig: u64) -> u64 {
    if sig == 0 || !thread_blocks_signal(sys, target, sig) {
        return target;
    }
    let leader = thread_leader(sys, target);
    if leader == target && sys.pid != target {
        // 対象が単独プロセス（グループなし）なら配送先は変わらない。
        let has_group = {
            let queue = sys.queue.0.borrow();
            queue.parked.iter().any(|task| {
                task.linux.pid != target && thread_leader(sys, task.linux.pid) == leader
            })
        };
        if !has_group {
            return target;
        }
    }
    // 自分（実行中）がグループにいて block していなければ自分へ。
    if thread_leader(sys, sys.pid) == leader && !thread_blocks_signal(sys, sys.pid, sig) {
        return sys.pid;
    }
    let queue = sys.queue.0.borrow();
    for task in &queue.parked {
        if task.linux.pid != target
            && thread_leader(sys, task.linux.pid) == leader
            && task.linux.sig_mask & (1u64 << (sig - 1)) == 0
        {
            return task.linux.pid;
        }
    }
    target
}

pub(super) fn sys_kill(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    const SIGKILL: i64 = 9;
    let pid = get64(env, cx.r_a) as i64;
    let sig = get64(env, cx.r_b) as i64;
    // SIGKILL 以外: pid の正・零・負に応じて、単一プロセス・自分の
    // プロセスグループ・指定プロセスグループへ送る。ハンドラがある
    // か block 中のシグナルは pending に積む。SIG_IGN/SIG_DFL の
    // unblocked な既定動作は従来どおりモデル化しない。
    if sig != SIGKILL {
        // sig=0 は存在確認のみ。範囲外は EINVAL（tgkill と同じ）。
        if !(0..=64).contains(&sig) {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        let me = sys.ensure_self();
        let targets = kill_targets(&sys.procs.borrow(), pid, me);
        if targets.is_empty() {
            set64(env, Gpr(0), cx.neg(ESRCH));
            return Some(TrapOutcome::Handled);
        }
        if sig > 0 {
            let mut self_terminates = false;
            let mut self_stops = false;
            for target in targets {
                // process-directed signal は、グループ内で block していない
                // スレッドへ届ける。自分宛てでも、自分が block していれば
                // グループの他スレッドが受け取りうる。
                let tid = group_signal_target(sys, target.0, sig as u64);
                if tid == me.0 {
                    if !send_signal_to_current(sys, sig as u64, true) {
                        if signal_stop_applies(sys, sig as u64) {
                            self_stops = true;
                        } else if !signal_is_ignored(sys, sig as u64)
                            && signal_default_terminates(sig as u64)
                        {
                            self_terminates = true;
                        }
                    }
                } else {
                    let outcome = send_signal_to_parked(sys, tid, sig as u64, true);
                    finish_parked_signal(sys, target, outcome, sig as u64);
                }
            }
            if self_terminates {
                return Some(sys.terminate_by_signal(sig as u32));
            }
            if self_stops {
                return Some(stop_current_by_signal(sys, env, sig as u64));
            }
        }
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    let me = sys.ensure_self();
    let targets = kill_targets(&sys.procs.borrow(), pid, me);
    if targets.is_empty() {
        set64(env, Gpr(0), cx.neg(ESRCH));
        return Some(TrapOutcome::Handled);
    }
    let mut self_killed = false;
    for target in targets {
        if sys.procs.borrow().pgid(target).is_none() {
            continue;
        }
        sys.procs.borrow_mut().kill(target, SIGKILL as u32);
        finish_child_exit(sys, target);
        sys.queue
            .0
            .borrow_mut()
            .meta
            .mark_exited(polyisa_kernel::ThreadId(target.0));
        if target != me {
            sys.release_parked(target.0);
            sys.wake_child_waiters(target);
        } else {
            self_killed = true;
            sys.wake_child_waiters(target);
        }
    }
    if self_killed {
        return Some(TrapOutcome::Exit(SIGKILL as u32));
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

/// シグナル番号の妥当性（1..=64）。SIGKILL(9)/SIGSTOP(19) は
/// ハンドラを設定できない（Linux の sig_kernel_only 相当）。
pub(super) fn sig_settable(sig: u64) -> bool {
    (1..=64).contains(&sig) && sig != 9 && sig != 19
}

/// `do_sigaltstack` の更新部。返り値は Linux errno 番号。
pub(super) fn sigaltstack_update(
    sys: &mut Linux,
    env: &mut BareEnv,
    new: crate::x86::SigAltStack,
    sp: u64,
) -> Result<(), u32> {
    if sys.sigaltstack.on_stack(sp) {
        return Err(EPERM);
    }
    let mode = new.flags & !crate::x86::SS_FLAG_BITS;
    if mode != crate::x86::SS_DISABLE && mode != crate::x86::SS_ONSTACK && mode != 0 {
        return Err(EINVAL);
    }
    if sys.sigaltstack == new {
        return Ok(());
    }
    let mut next = new;
    if mode == crate::x86::SS_DISABLE {
        next.sp = 0;
        next.size = 0;
    } else {
        if next.size < crate::x86::MINSIGSTKSZ {
            return Err(ENOMEM);
        }
        // Linux の既定では strict 検査はしないが、動的 xfeature（AMX）の
        // 許可を取った task では、その user state を含む frame が入る
        // ことを要求する。XTILECFG/XTILEDATA は bit17/18。
        let supp = env.backend.get(polyisa_guest_x86::sem::xcomp_supp_ref());
        let perm = env.backend.get(polyisa_guest_x86::sem::xcomp_perm_ref());
        if supp & 0x6_0000 != 0 && perm & 0x6_0000 != 0 {
            let need =
                crate::x86::min_sigstksz_for_xfeatures(crate::x86::signal_user_xfeatures(env));
            if next.size <= need {
                return Err(ENOMEM);
            }
        }
    }
    sys.sigaltstack = next;
    Ok(())
}

pub(super) fn sys_sigaltstack(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // sigaltstack(uss, uoss)。x86-64 は 24 バイト stack_t、i386/x32 は
    // 12 バイト compat_stack_t。
    let uss = get64(env, cx.r_a);
    let uoss = get64(env, cx.r_b);
    let wide = sys.is64 && !sys.x32;
    let sp = get64(env, Gpr(4));
    let new = if uss != 0 {
        let Some(ss) = crate::x86::sigaltstack_read(env, uss, wide) else {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        };
        Some(ss)
    } else {
        None
    };
    // do_sigaltstack は更新前の状態を oss へ作る。 copy_to_user は
    // 新規設定の検証に成功した後だが、中身は更新前である。
    let cur = sys.sigaltstack;
    let old = crate::x86::SigAltStack {
        sp: cur.sp,
        size: cur.size,
        flags: cur.status_flags(sp) | (cur.flags & crate::x86::SS_FLAG_BITS),
    };
    if let Some(ss) = new
        && let Err(errno) = sigaltstack_update(sys, env, ss, sp)
    {
        set64(env, Gpr(0), cx.neg(errno));
        return Some(TrapOutcome::Handled);
    }
    if uoss != 0 && !crate::x86::sigaltstack_write(env, uoss, old, wide) {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_rt_sigaction(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // rt_sigaction(sig, act, oldact, sigsetsize)。kernel_sigaction
    // は x86-64 で 32 バイト、i386 で 20 バイト。x86-64 では
    // SA_RESTORER 必須（glibc が常に設定する）。
    let sig = get64(env, cx.r_a);
    let act_p = get64(env, cx.r_b);
    let old_p = get64(env, cx.r_c);
    let size = get64(env, cx.r_d);
    if !(1..=64).contains(&sig) || size != 8 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let act = if act_p == 0 {
        None
    } else {
        // 設定の拒否は act 指定時のみ。act=NULL の照会は
        // SIGKILL/SIGSTOP に対しても成功する。
        if !sig_settable(sig) {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        let Some(a) = crate::x86::sigact_read(env, act_p, sys.is64 && !sys.x32) else {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        };
        if sys.is64 && a.flags & crate::x86::SA_RESTORER == 0 {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        Some(a)
    };
    if sys.sigacts.borrow().len() < 64 {
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
    }
    let i = sig as usize - 1;
    let old = sys.sigacts.borrow_mut()[i];
    if let Some(a) = act {
        sys.sigacts.borrow_mut()[i] = a;
    }
    if old_p != 0 && !crate::x86::sigact_write(env, old_p, &old, sys.is64 && !sys.x32) {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

/// シグナルマスクの u64 をゲストメモリから読む。
pub(super) fn mask_read(env: &mut BareEnv, addr: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    env.backend
        .mem
        .read(
            polyisa_mem::VirtAddr(addr),
            &mut b,
            crate::x86::data_access(),
        )
        .ok()?;
    Some(u64::from_le_bytes(b))
}

pub(super) fn mask_write(env: &mut BareEnv, addr: u64, v: u64) -> bool {
    env.backend
        .mem
        .write(polyisa_mem::VirtAddr(addr), &v.to_le_bytes())
        .is_ok()
}

pub(super) fn sys_rt_sigprocmask(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // rt_sigprocmask(how, set, oldset, sigsetsize)。
    let how = get64(env, cx.r_a);
    let set_p = get64(env, cx.r_b);
    let old_p = get64(env, cx.r_c);
    let size = get64(env, cx.r_d);
    if size != 8 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if old_p != 0 && !mask_write(env, old_p, sys.sig_mask) {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    if set_p != 0 {
        let Some(v) = mask_read(env, set_p) else {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        };
        sys.sig_mask = match how {
            crate::x86::SIG_BLOCK => sys.sig_mask | v,
            crate::x86::SIG_UNBLOCK => sys.sig_mask & !v,
            crate::x86::SIG_SETMASK => v,
            _ => {
                set64(env, Gpr(0), cx.neg(EINVAL));
                return Some(TrapOutcome::Handled);
            }
        } & !(1 << 8 | 1 << 18); // SIGKILL/SIGSTOP は止められない
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_rt_sigpending(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // rt_sigpending(set, sigsetsize)。
    let set_p = get64(env, cx.r_a);
    let size = get64(env, cx.r_b);
    if size != 8 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // sigpending は「配送を block されている pending signal」の集合。
    // この実装では配送を after_step まで遅らせるため、raw の pending には
    // まだ配送前の unblocked signal も残り得る。syscall から見える集合は
    // Linux と同じく block 中のものだけにする。
    if !mask_write(env, set_p, sys.effective_pending() & sys.sig_mask) {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_rt_sigreturn(
    sys: &mut Linux,
    env: &mut BareEnv,
    _cx: &SysCtx,
) -> Option<TrapOutcome> {
    // x86-64/i386 それぞれの rt フレームから復元する。uc_stack も
    // restore_altstack 相当で戻す。エラーは実機と同じく握り潰す。
    let sp_before = get64(env, Gpr(4));
    let frame_base = sp_before.wrapping_sub(if sys.is64 { 8 } else { 4 });
    let (alt_addr, wide) = if sys.x32 {
        (frame_base + 16, false)
    } else if sys.is64 {
        (frame_base + 24, true)
    } else {
        (frame_base + 152, false)
    };
    let alt = crate::x86::sigaltstack_read(env, alt_addr, wide);
    let frame = if sys.x32 {
        crate::x86::rt_sigframe_x32_read(env)
    } else if sys.is64 {
        crate::x86::rt_sigframe_read(env)
    } else {
        crate::x86::rt_sigframe32_read(env)
    };
    match frame {
        Some(mask) => {
            // set_current_blocked と同じく SIGKILL/SIGSTOP は frame 経由で
            // block できない。
            sys.sig_mask = mask & !(1 << 8 | 1 << 18);
            let Some(ss) = alt else {
                // restore_altstack の copy_from_user 失敗は badframe。
                return Some(TrapOutcome::Exit(11));
            };
            // x86-64 は sigcontext 復元前、i386/x32 は復元後に
            // restore_altstack を呼ぶ。したがって後者の on_sig_stack
            // 判定には復元された interrupted SP を使う。
            let sp_for_altstack = if sys.is64 && !sys.x32 {
                sp_before
            } else {
                get64(env, Gpr(4))
            };
            let _ = sigaltstack_update(sys, env, ss, sp_for_altstack);
            Some(TrapOutcome::Handled)
        }
        // 壊れたフレーム。実機は SIGSEGV で殺す。
        None => Some(TrapOutcome::Exit(11)),
    }
}

pub(super) fn sys_pause(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // pause は配送可能なシグナルが来るまで眠る。既に配送可能な
    // pending があるときは、この syscall を EINTR で終え、配送自体は
    // syscall 後の `after_step` に任せる。
    if sys.effective_pending() & !sys.sig_mask != 0 {
        set64(env, Gpr(0), cx.neg(EINTR));
        return Some(TrapOutcome::Handled);
    }
    let pid = sys.ensure_self();
    sys.queue.0.borrow_mut().meta.block(
        polyisa_kernel::ThreadId(pid.0),
        polyisa_kernel::ThreadWait::Signal,
    );
    Some(TrapOutcome::Blocked)
}

pub(super) fn sys_rt_sigtimedwait(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // rt_sigtimedwait(set, info, timeout, sigsetsize)。set に含まれる
    // シグナルが pending になるまで眠り、pending になったものを消費
    // してシグナル番号を返す。消費したシグナルはハンドラへ配送されない。
    // timeout は相対時刻で、NULL は無限に待つ。期限切れは EAGAIN。
    let set_p = get64(env, cx.r_a);
    let info_p = get64(env, cx.r_b);
    let timeout_p = get64(env, cx.r_c);
    let size = get64(env, cx.r_d);
    if size != 8 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if set_p == 0 {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    let Some(set) = mask_read(env, set_p) else {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    };
    // セット内で pending なシグナルを消費する。初回でも再実行でも同じ判定。
    let pending_in_set = sys.effective_pending() & set;
    if pending_in_set != 0 {
        sys.sigtimedwait_set = None;
        sys.fd_wait = None;
        sys.fd_wait_prev = None;
        let sig = pending_in_set.trailing_zeros() + 1;
        let bit = 1u64 << (sig - 1);
        sys.sig_pending &= !bit;
        sys.shared_pending.set(sys.shared_pending.get() & !bit);
        if info_p != 0 {
            // siginfo_t は 128 バイト。si_signo だけを埋め、残りは 0。
            let mut info = [0u8; 128];
            info[..4].copy_from_slice(&(sig as i32).to_le_bytes());
            // SI_USER / SI_KERNEL の区別は追わない。0 は SI_USER 相当。
            if env.backend.mem.write(VirtAddr(info_p), &info).is_err() {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
        }
        set64(env, Gpr(0), sig as u64);
        return Some(TrapOutcome::Handled);
    }
    // 再実行（待機から起きた）のときの完了判定。
    if sys.sigtimedwait_set == Some(set) {
        sys.sigtimedwait_set = None;
        let fd_wait = sys.fd_wait.take();
        sys.fd_wait_prev = None;
        // セット外の配送可能シグナルがあれば EINTR。
        if sys.effective_pending() & !sys.sig_mask != 0
            && sys.interrupt_blocked_syscall(env, cx.neg(EINTR), false)
        {
            return Some(TrapOutcome::Handled);
        }
        // 期限切れなら EAGAIN。それ以外（スプリアスな起床）なら
        // 再び眠りへ落ちる。
        let expired = fd_wait
            .and_then(|w| w.deadline)
            .is_some_and(|dl| sys.mono_ns() >= dl);
        if expired {
            set64(env, Gpr(0), cx.neg(EAGAIN));
            sys.advance_past_syscall(env);
            return Some(TrapOutcome::Handled);
        }
    }
    // 期限の解釈。timeout は相対時刻で NULL は無限。
    let deadline = if timeout_p == 0 {
        None
    } else {
        let Some((sec, nsec)) = read_timespec(sys, env, timeout_p) else {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        };
        if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        let ns = (sec as u64).saturating_mul(1_000_000_000) + nsec as u64;
        Some(sys.mono_ns().saturating_add(ns))
    };
    // 既に期限が過ぎていれば眠らず EAGAIN。
    if deadline.is_some_and(|dl| sys.mono_ns() >= dl) {
        set64(env, Gpr(0), cx.neg(EAGAIN));
        return Some(TrapOutcome::Handled);
    }
    // 配送可能なシグナルがあるまま眠ると、起こす契機がもう来ない。
    // sigsuspend と同じく EINTR として配送へ回す。
    if sys.effective_pending() & !sys.sig_mask != 0
        && sys.interrupt_blocked_syscall(env, cx.neg(EINTR), false)
    {
        return Some(TrapOutcome::Handled);
    }
    sys.sigtimedwait_set = Some(set);
    if let Some(dl) = deadline {
        sys.fd_wait = Some(crate::sock::Wait {
            fds: Vec::new(),
            deadline: Some(dl),
        });
    }
    let pid = sys.ensure_self();
    sys.queue.0.borrow_mut().meta.block(
        polyisa_kernel::ThreadId(pid.0),
        polyisa_kernel::ThreadWait::Signal,
    );
    Some(TrapOutcome::Blocked)
}

pub(super) fn sys_rt_sigsuspend(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // rt_sigsuspend(set, sigsetsize)。mask を一時的に置き換えて、
    // 配送可能な caught signal か終了 signal が来るまで眠る。初回は
    // 本来の mask を `sigsuspend_mask` へ保存し、配送時のフレームへ
    // uc_sigmask として残す。block から再開したときは同じ syscall が
    // 再実行されるが、pending があれば EINTR で完了する。
    let set_p = get64(env, cx.r_a);
    let size = get64(env, cx.r_b);
    if size != 8 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if set_p == 0 {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    if sys.sigsuspend_mask.is_none() {
        let Some(v) = mask_read(env, set_p) else {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        };
        sys.sigsuspend_mask = Some(sys.sig_mask);
        sys.sig_mask = v & !(1 << 8 | 1 << 18); // SIGKILL/SIGSTOP は止められない
    }
    if sys.effective_pending() & !sys.sig_mask != 0 {
        set64(env, Gpr(0), cx.neg(EINTR));
        return Some(TrapOutcome::Handled);
    }
    let pid = sys.ensure_self();
    sys.queue.0.borrow_mut().meta.block(
        polyisa_kernel::ThreadId(pid.0),
        polyisa_kernel::ThreadWait::Signal,
    );
    Some(TrapOutcome::Blocked)
}

pub(super) fn sys_tgkill(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // tgkill(tgid, tid, sig)。現在のプロセス表は thread group を持たず、
    // 各プロセスが独立した thread group なので tgid=tid の形だけを受理する。
    let sig = get64(env, cx.r_c);
    if sig > 64 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let tgid = get64(env, cx.r_a);
    let tid = get64(env, cx.r_b);
    let me = sys.ensure_self();
    let exists_thread = if tid == me.0 {
        true
    } else {
        sys.procs
            .borrow()
            .pgid(polyisa_kernel::ProcessId(tid))
            .is_some()
    };
    // tgid はスレッドグループのリーダと一致すればよい（単独プロセスは tid 自身）。
    if !exists_thread || (tgid != tid && tgid != thread_leader(sys, tid)) {
        set64(env, Gpr(0), cx.neg(ESRCH));
        return Some(TrapOutcome::Handled);
    }
    if sig > 0 && tid != me.0 {
        let outcome = send_signal_to_parked(sys, tid, sig, false);
        finish_parked_signal(sys, polyisa_kernel::ProcessId(tid), outcome, sig);
    } else if sig > 0 && !send_signal_to_current(sys, sig, false) {
        if signal_stop_applies(sys, sig) {
            return Some(stop_current_by_signal(sys, env, sig));
        }
        if !signal_is_ignored(sys, sig) && signal_default_terminates(sig) {
            return Some(sys.terminate_by_signal(sig as u32));
        }
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
