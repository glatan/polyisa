// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux の協調スケジューラと多重待ち合わせエンジン。
//!
//! プリエンプション・タスク切替（swap_in）・pipe/fd/HostIo 待ちの掃討と起床を扱う実装である。

use super::*;
use crate::TrapOutcome;
use crate::x86::{ECHILD, EFAULT, SysCtx, data_access, get64, set64};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Endian, VirtAddr};

impl Linux {
    /// そのパイプ端の待ちを実行可能に戻す。`read` は待ちの方向。
    pub(super) fn wake_pipe(&mut self, id: u64, read: bool) {
        self.queue.0.borrow_mut().meta.unblock_pipe(id, read);
        let queue = self.queue.clone();
        for task in &mut queue.0.borrow_mut().parked {
            if task.linux.pipe_wait == Some((id, read)) {
                task.linux.pipe_wait = None;
            }
        }
        if self.pipe_wait == Some((id, read)) {
            self.pipe_wait = None;
        }
    }

    /// 待ち合わせ正準層への ABI 差分。x86 は epoll_event が
    /// 12 バイト詰め。i386 の select(82) は 5 語ブロックの旧形式。
    /// x32 は ILP32 でも timespec が 64 ビット幅。
    pub(super) fn wait_abi(&self) -> crate::wait::WaitAbi {
        let ptr = if self.is64 && !self.x32 { 8 } else { 4 };
        let time = if self.is64 { 8 } else { 4 };
        let mut abi = crate::wait::WaitAbi::generic(ptr, time, Endian::Le);
        abi.epoll_ev_size = 12;
        abi.old_select = !self.is64;
        abi
    }

    /// pwait 系の一時 mask を適用する。SIGKILL/SIGSTOP は止められない。
    pub(super) fn apply_pwait_mask(&mut self, mask: u64) {
        if self.pwait_orig_mask.is_none() {
            self.pwait_orig_mask = Some(self.sig_mask);
        }
        self.sig_mask = mask & !(1 << 8 | 1 << 18);
    }

    /// pwait 系の syscall がユーザへ戻るときに本来の mask を戻す。
    pub(super) fn restore_pwait_mask(&mut self) {
        if let Some(mask) = self.pwait_orig_mask.take() {
            self.sig_mask = mask;
        }
    }

    /// 待ち合わせ系 syscall の正準層呼び出し。`prev` は前回張った
    /// 待ち（起きて再実行された呼び出しの期限切れ判定に使う）。
    pub(super) fn wait_call(
        &mut self,
        env: &mut BareEnv,
        cx: &SysCtx,
        name: &str,
        prev: Option<&crate::sock::Wait>,
    ) -> Option<TrapOutcome> {
        let abi = self.wait_abi();
        let args: [u64; 6] = [
            get64(env, cx.r_a),
            get64(env, cx.r_b),
            get64(env, cx.r_c),
            get64(env, cx.r_d),
            get64(env, cx.r_e),
            get64(env, cx.r_f),
        ];
        let now = self.mono_ns();
        let pending = self.effective_pending();
        let mut pwait_mask = None;
        let r = crate::wait::dispatch(
            &mut self.fds.borrow_mut(),
            &abi,
            env,
            name,
            &args,
            prev,
            now,
            pending,
            &mut pwait_mask,
        )?;
        if let Some(mask) = pwait_mask {
            self.apply_pwait_mask(mask);
        }
        let out = self.sock_finish_interruptible(env, r, false);
        if !matches!(out, Some(TrapOutcome::Blocked)) {
            self.restore_pwait_mask();
        }
        out
    }

    /// 自分が fd 待ち系で blocked に記録されているか。
    pub(super) fn self_fd_blocked(&self) -> bool {
        self.queue.0.borrow().meta.blocked().iter().any(|(id, w)| {
            id.0 == self.pid
                && matches!(
                    w,
                    polyisa_kernel::ThreadWait::Fd
                        | polyisa_kernel::ThreadWait::HostFd
                        | polyisa_kernel::ThreadWait::Timer
                )
        })
    }

    /// fd 待ちの駐車種別。ホスト fd を含むなら HostFd、期限だけ
    /// なら Timer、それ以外は Fd。
    pub(super) fn wait_kind(&self, w: &crate::sock::Wait) -> polyisa_kernel::ThreadWait {
        #[cfg(unix)]
        if w.fds
            .iter()
            .any(|&(fd, ev)| !self.fds.borrow().host_watches(fd, ev).is_empty())
        {
            return polyisa_kernel::ThreadWait::HostFd;
        }
        if w.fds.is_empty() && w.deadline.is_some() {
            return polyisa_kernel::ThreadWait::Timer;
        }
        polyisa_kernel::ThreadWait::Fd
    }

    /// 一つの待ちの準備評価。期限切れも真。
    pub(super) fn wait_ready(
        fds: &polyisa_kernel::FdTable,
        w: &crate::sock::Wait,
        now: u64,
        pending: u64,
    ) -> bool {
        if w.deadline.is_some_and(|dl| now >= dl) {
            return true;
        }
        w.fds.iter().any(|&(fd, ev)| {
            let r = fds.ready(fd, now, pending);
            // ERR/HUP は興味ビットに関係なく常に起床条件。
            r.err
                || r.hup
                || (ev & crate::sock::WANT_READ != 0 && r.read)
                || (ev & crate::sock::WANT_WRITE != 0 && r.write)
        })
    }

    /// 駐車中と自分の fd 待ちを再評価し、準備が整ったものを
    /// 実行可能へ戻す。
    pub(super) fn sweep_fd_waits(&mut self) {
        let now = self.mono_ns();
        let queue = self.queue.clone();
        let mut borrowed = queue.0.borrow_mut();
        let mut ready = Vec::new();
        for task in &mut borrowed.parked {
            let Some(w) = &task.linux.fd_wait else {
                continue;
            };
            if Self::wait_ready(
                &task.linux.fds.borrow(),
                w,
                now,
                task.linux.effective_pending(),
            ) {
                task.linux.fd_wait_prev = task.linux.fd_wait.take();
                ready.push(polyisa_kernel::ThreadId(task.linux.pid));
            }
        }
        for id in ready {
            borrowed.meta.unblock(id);
        }
        drop(borrowed);
        let self_ready = self.fd_wait.as_ref().is_some_and(|w| {
            Self::wait_ready(&self.fds.borrow(), w, now, self.effective_pending())
        });
        if self_ready {
            self.fd_wait_prev = self.fd_wait.take();
            let pid = self.pid;
            self.queue
                .0
                .borrow_mut()
                .meta
                .unblock(polyisa_kernel::ThreadId(pid));
        }
    }

    /// 駐車中と自分の待ちから、ホスト fd の監視集合と最速の期限を集める。
    /// 戻り値は（ホスト監視列, 最速期限 ns）。
    pub(super) fn collect_host_watches(&self) -> (Vec<(polyisa_host::RawFd, i16)>, Option<u64>) {
        // ホスト fd の監視は Unix 系ホストだけが足す。
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut list = Vec::new();
        let mut earliest: Option<u64> = None;
        let mut take = |w: &crate::sock::Wait, fds: &polyisa_kernel::FdTable| {
            for &(fd, ev) in &w.fds {
                #[cfg(unix)]
                list.extend(fds.host_watches(fd, ev));
                // timerfd 等のカーネル対象の期限も起床時刻に畳む。
                if let Some(dl) = fds.wait_deadline(fd) {
                    earliest = Some(earliest.map_or(dl, |e| e.min(dl)));
                }
                #[cfg(not(unix))]
                let _ = ev;
            }
            if let Some(dl) = w.deadline {
                earliest = Some(earliest.map_or(dl, |e| e.min(dl)));
            }
        };
        for task in &self.queue.0.borrow().parked {
            if let Some(w) = &task.linux.fd_wait {
                take(w, &task.linux.fds.borrow());
            }
        }
        if let Some(w) = &self.fd_wait {
            take(w, &self.fds.borrow());
        }
        (list, earliest)
    }

    /// ホスト fd イベントに対応する待ちを解除する。
    /// `events` は（生 fd, revents）の列。戻るのは誰か解除したか。
    // ホスト監視の照合は Unix 系ホストだけにある。
    #[cfg_attr(not(unix), allow(unused_variables))]
    pub(super) fn wake_host_waits(&mut self, events: &[(polyisa_host::RawFd, i16)]) -> bool {
        let queue = self.queue.clone();
        let mut borrowed = queue.0.borrow_mut();
        let mut woke = Vec::new();
        for task in &mut borrowed.parked {
            let Some(w) = &task.linux.fd_wait else {
                continue;
            };
            let hit = w.fds.iter().any(|&(fd, ev)| {
                #[cfg(unix)]
                return task
                    .linux
                    .fds
                    .borrow()
                    .host_watches(fd, ev)
                    .iter()
                    .any(|&(raw, _)| events.iter().any(|&(r, _)| r == raw));
                #[allow(unreachable_code)]
                {
                    let _ = (fd, ev);
                    false
                }
            });
            if hit {
                task.linux.fd_wait_prev = task.linux.fd_wait.take();
                woke.push(polyisa_kernel::ThreadId(task.linux.pid));
            }
        }
        for id in &woke {
            borrowed.meta.unblock(*id);
        }
        let mut woke = !woke.is_empty();
        drop(borrowed);
        let self_hit = self.fd_wait.as_ref().is_some_and(|w| {
            w.fds.iter().any(|&(fd, ev)| {
                #[cfg(unix)]
                return self
                    .fds
                    .borrow()
                    .host_watches(fd, ev)
                    .iter()
                    .any(|&(raw, _)| events.iter().any(|&(r, _)| r == raw));
                #[allow(unreachable_code)]
                {
                    let _ = (fd, ev);
                    false
                }
            })
        });
        if self_hit {
            self.fd_wait_prev = self.fd_wait.take();
            let pid = self.pid;
            self.queue
                .0
                .borrow_mut()
                .meta
                .unblock(polyisa_kernel::ThreadId(pid));
            woke = true;
        }
        woke
    }

    /// HostFd/Timer 待ちの処理。ホスト fd を poll か HostIo で待ち、
    /// イベントや期限で待ちを解除する。誰か実行可能になったら真、
    /// 処理できる待ちが残らなければ偽（デッドロック）。
    pub(super) fn drive_io_waits(&mut self) -> bool {
        // ホスト fd の poll は Unix 系ホストだけが行う。
        #[cfg_attr(not(unix), allow(unused_mut))]
        let (mut watches, deadline) = self.collect_host_watches();
        // 待ちが一つも無ければ処理できない。
        let any_wait = self.fd_wait.is_some()
            || self
                .queue
                .0
                .borrow()
                .parked
                .iter()
                .any(|t| t.linux.fd_wait.is_some());
        if !any_wait {
            return false;
        }
        // ホスト監視も期限も無い fd 待ちだけなら、ほかに実行可能な
        // スレッドがいない限り進まない（カーネル対象の変化は他
        // スレッドの実行が要る）— ここに来た時点でいないので不成立。
        if watches.is_empty() && deadline.is_none() {
            return false;
        }
        let now = self.mono_ns();
        let timeout_ms = deadline.map(|dl| {
            let remain = dl.saturating_sub(now);
            i32::try_from(remain / 1_000_000).unwrap_or(i32::MAX)
        });
        // HostIo が使えれば作業スレッド経由、なければ直接 poll。
        let events: Vec<(polyisa_host::RawFd, i16)> = if let Some(io) = self.host_io() {
            io.set_watches(&watches);
            let ms = timeout_ms.map(|t| std::time::Duration::from_millis(t.max(0) as u64));
            io.wait_done(ms).unwrap_or_default()
        } else {
            #[cfg(unix)]
            {
                let t = timeout_ms.unwrap_or(50).min(50);
                let _ = polyisa_host::sock::poll(&mut watches, t);
                watches
                    .iter()
                    .filter(|&&(_, rev)| rev != 0)
                    .copied()
                    .collect()
            }
            #[cfg(not(unix))]
            {
                std::thread::sleep(std::time::Duration::from_millis(
                    timeout_ms.unwrap_or(50).min(50) as u64,
                ));
                Vec::new()
            }
        };
        self.wake_host_waits(&events);
        // イベントが無くても期限切れ・カーネル側の変化を掃討で拾う。
        true
    }

    /// 実行できない理由を一度報告する。
    pub(super) fn note_deadlock(&self) {
        eprintln!("run: deadlock");
        // ブロック状態でない残留タスクも出す。wait を持たないまま
        // 走れないスレッドの存在が deadlock の手がかりになる。
        for task in &self.queue.0.borrow().parked {
            eprintln!(
                "run: parked pid {} tgid {} wait={} pipe={} fd={}",
                task.linux.pid,
                task.linux.tgid,
                task.linux.wait.is_some(),
                task.linux.pipe_wait.is_some(),
                task.linux.fd_wait.is_some()
            );
        }
        for (id, wait) in self.queue.0.borrow().meta.blocked() {
            match wait {
                polyisa_kernel::ThreadWait::Child { which } => {
                    eprintln!("run: pid {} waits for child {which}", id.0);
                }
                polyisa_kernel::ThreadWait::Pipe { id: pipe, read } => {
                    let dir = if read { "read" } else { "write" };
                    eprintln!("run: pid {} waits for pipe {pipe} {dir}", id.0);
                }
                polyisa_kernel::ThreadWait::Fd => {
                    eprintln!("run: pid {} waits for fd readiness", id.0);
                }
                polyisa_kernel::ThreadWait::HostFd => {
                    eprintln!("run: pid {} waits for host fd readiness", id.0);
                }
                polyisa_kernel::ThreadWait::Timer => {
                    eprintln!("run: pid {} waits for timer", id.0);
                }
                polyisa_kernel::ThreadWait::Signal => {
                    eprintln!("run: pid {} waits for signal", id.0);
                }
                polyisa_kernel::ThreadWait::Futex { addr, .. } => {
                    eprintln!("run: pid {} waits for futex {addr:#x}", id.0);
                }
                polyisa_kernel::ThreadWait::Lock => {
                    eprintln!("run: pid {} waits for byte-range lock", id.0);
                }
            }
        }
    }

    /// 止めたスレッドの実行環境を外し、パイプの端を閉じる。
    pub(super) fn release_parked(&mut self, pid: u64) {
        let queue = self.queue.clone();
        let mut task = {
            let mut borrowed = queue.0.borrow_mut();
            let Some(idx) = borrowed
                .parked
                .iter()
                .position(|task| task.linux.pid == pid)
            else {
                return;
            };
            borrowed.parked.remove(idx)
        };
        let n = task.linux.fds.borrow_mut().len();
        for fd in 0..n as u32 {
            task.linux.remove_fd(3 + fd);
        }
        for i in 0..3u32 {
            task.linux.remove_fd(i);
        }
        // 閉じた fd を観ていた他スレッドの待ちを解消する。
        self.sweep_fd_waits();
    }

    /// この子を待っているスレッドを、再び実行できるようにする。
    pub(super) fn wake_child_waiters(&mut self, child: polyisa_kernel::ProcessId) {
        let queue = self.queue.clone();
        let waiters: Vec<u64> = queue
            .0
            .borrow()
            .parked
            .iter()
            .filter_map(|task| {
                let which = task.linux.wait.as_ref().map(|wait| wait.which)?;
                if self.procs.borrow().waits_for(
                    polyisa_kernel::ProcessId(task.linux.pid),
                    which,
                    child,
                ) {
                    Some(task.linux.pid)
                } else {
                    None
                }
            })
            .collect();
        let mut queue = queue.0.borrow_mut();
        for pid in waiters {
            queue.meta.unblock(polyisa_kernel::ThreadId(pid));
        }
    }

    /// 1 命令を数え、区切りでより短いスレッドへ切り替える。
    pub(super) fn step_and_maybe_preempt(&mut self, env: &mut BareEnv) {
        self.step_and_maybe_preempt_n(env, 1);
    }

    /// `n` guest 命令ぶんのステップを計上し、量子境界をまたいだら
    /// preempt する。一度に複数足すと境界をちょうどに踏まないことが
    /// あるので、足す前後で境界をまたいだかで判定する。
    pub(super) fn step_and_maybe_preempt_n(&mut self, env: &mut BareEnv, n: u64) {
        let prof = sched_prof_enabled();
        let id = self.ensure_self();
        let (before, steps) = {
            let mut queue = self.queue.0.borrow_mut();
            let tid = polyisa_kernel::ThreadId(id.0);
            // add_step_n は insert しうるので先に現在値を取る。
            let before = queue.meta.steps_of(tid);
            let after = queue.meta.add_step_n(tid, n.max(1));
            (before, after)
        };
        self.steps = steps;
        if before / SCHED_SLICE != steps / SCHED_SLICE || steps.is_multiple_of(SCHED_SLICE) {
            if prof {
                SCHED_PROF2[0].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                let t0 = self.mono_ns();
                let swapped = self.preempt(env);
                let t1 = self.mono_ns();
                SCHED_PROF2[1].fetch_add(t1 - t0, core::sync::atomic::Ordering::Relaxed);
                if swapped {
                    SCHED_PROF2[2].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                }
            } else {
                let _ = self.preempt(env);
            }
        }
    }

    /// 自分よりステップ数が少ない実行可能なスレッドと入れ替える。
    pub(super) fn preempt(&mut self, env: &mut BareEnv) -> bool {
        let next = {
            let queue = self.queue.0.borrow();
            queue.meta.next(polyisa_kernel::ThreadId(self.pid))
        };
        let Some(next) = next else {
            return false;
        };
        self.swap_in(env, next.0)
    }

    pub(super) fn swap_in(&mut self, env: &mut BareEnv, pid: u64) -> bool {
        let queue = self.queue.clone();
        let mut other = {
            let mut borrowed = queue.0.borrow_mut();
            let Some(idx) = borrowed
                .parked
                .iter()
                .position(|task| task.linux.pid == pid)
            else {
                return false;
            };
            borrowed.parked.remove(idx)
        };
        // CLONE_VM グループの実メモリの移転。実行を離れるスレッドの env から
        // ホルダーへ出し、これから実行するスレッドの env へ入れる。
        // 一度に一つのスレッドしか走らないので、物理的に一つのメモリが
        // 実行中スレッドを追いかける形で共有意味論になる。
        if let Some(g) = self.mm_group {
            let mem = core::mem::take(&mut env.backend.mem);
            if mem.page_count() != 0 {
                // 退出済みでグループに生存者がいないならメモリは二度と
                // 参照されない。cargo 級の workload では rustc が何度も
                // fork+exit し、そのたびにイメージ全体が mms に残って
                // RSS が単調増加していた。reap ではなく exit 時点で落とす。
                // スワップ先が同じグループのときは実メモリの引き継ぎが
                // あるので残す必要がある。
                let self_exited = queue
                    .0
                    .borrow()
                    .meta
                    .is_exited(polyisa_kernel::ThreadId(self.pid));
                let needed = other.linux.mm_group == Some(g) || {
                    let borrowed = queue.0.borrow();
                    borrowed.parked.iter().any(|task| {
                        task.linux.mm_group == Some(g)
                            && !borrowed
                                .meta
                                .is_exited(polyisa_kernel::ThreadId(task.linux.pid))
                    })
                };
                if !(self_exited && !needed) {
                    queue.0.borrow_mut().mms.insert(g, mem);
                }
            }
        }
        if let Some(g) = other.linux.mm_group
            && let Some(mem) = queue.0.borrow_mut().mms.remove(&g)
        {
            other.env.backend.mem = mem;
        }
        // CLONE_FS の共有。実行を離れるスレッドが最新の cwd/umask/
        // guest_root を持つので、これから走るスレッドへ写す。
        if self.share_fs
            && other.linux.share_fs
            && self.mm_group.is_some()
            && self.mm_group == other.linux.mm_group
        {
            other.linux.cwd = self.cwd.clone();
            other.linux.umask = self.umask;
            other.linux.guest_root = self.guest_root.clone();
        }
        std::mem::swap(self, &mut other.linux);
        std::mem::swap(env, &mut other.env);
        let exited = queue
            .0
            .borrow()
            .meta
            .is_exited(polyisa_kernel::ThreadId(other.linux.pid));
        if !exited {
            queue.0.borrow_mut().parked.push(other);
        }
        true
    }

    /// 子の終了を記録し、親か残りの実行可能なスレッドへ戻る。
    /// 戻る相手がいるときだけ真。初期プロセスの終了は偽で、呼び出し側へ渡す。
    pub(super) fn yield_on_exit(&mut self, env: &mut BareEnv, code: u32) -> bool {
        if let Some(agg) = &self.agg {
            let mut a = agg.borrow_mut();
            a.insn_exited += env.steps;
            env.steps = 0;
        }
        let me = self.ensure_self();
        // clear_child_tid へ 0 を書き、そのアドレスで眠る futex waiter
        // （pthread の join）を起こす。メモリはまだ終了中スレッドの
        // env にあるので、共有グループの他スレッドからも見える。
        if let Some(ctid) = self.clear_child_tid.take() {
            let _ = env.backend.mem.write(VirtAddr(ctid), &[0, 0, 0, 0]);
            self.queue
                .0
                .borrow_mut()
                .meta
                .unblock_futex(ctid, 1, u32::MAX);
        }
        // robust futex リストの書き戻し。終了スレッドが所有者の
        // futex word は OWNER_DIED を立てて所有者を落とし、waiter を
        // 一つ起こす。pthread の robust mutex が対象。
        // Ref: kernel/futex/core.c の exit_robust_list。
        if self.robust_head != 0 {
            const OWNER_DIED: u32 = 0x4000_0000;
            const TID_MASK: u32 = 0x3fff_ffff;
            let head = self.robust_head;
            fn read64(mem: &polyisa_mem::AddressSpace, a: u64) -> Option<u64> {
                let mut buf = [0u8; 8];
                mem.read(VirtAddr(a), &mut buf, data_access())
                    .ok()
                    .map(|()| u64::from_le_bytes(buf))
            }
            let first = read64(&env.backend.mem, head);
            let off = read64(&env.backend.mem, head + 8).unwrap_or(0);
            let mut entry = first;
            let mut limit = 2048u32;
            while let Some(e) = entry {
                if e == head || limit == 0 {
                    break;
                }
                limit -= 1;
                let futex_addr = e.wrapping_add(off);
                let next = read64(&env.backend.mem, e);
                let mut wbuf = [0u8; 4];
                let word = env
                    .backend
                    .mem
                    .read(VirtAddr(futex_addr), &mut wbuf, data_access())
                    .ok()
                    .map(|()| u32::from_le_bytes(wbuf));
                if let Some(word) = word
                    && word & TID_MASK == me.0 as u32
                {
                    let cleared = (word & !TID_MASK) | OWNER_DIED;
                    let _ = env
                        .backend
                        .mem
                        .write(VirtAddr(futex_addr), &cleared.to_le_bytes());
                    self.queue
                        .0
                        .borrow_mut()
                        .meta
                        .unblock_futex(futex_addr, 1, u32::MAX);
                }
                entry = next;
            }
        }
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
        self.procs.borrow_mut().exit(me, code);
        // vfork 子の退出: exec を経ずに終わる場合でも親を起こす。
        // 親は共有メモリの errno を読んで posix_spawn の返り値にする。
        if let Some(ppid) = self.vfork_parent.take() {
            if std::env::var_os("POLYISA_VFORK_DEBUG").is_some() {
                eprintln!("vfork: exit unblock parent {ppid}");
            }
            self.queue
                .0
                .borrow_mut()
                .meta
                .unblock(polyisa_kernel::ThreadId(ppid));
        }
        let root = self.procs.borrow().is_root(me);
        self.queue
            .0
            .borrow_mut()
            .meta
            .mark_exited(polyisa_kernel::ThreadId(me.0));
        // 閉じた fd を観ていた他スレッドの待ちを解消する。
        self.sweep_fd_waits();
        // root（初期プロセス）が終わっても、fork した子が残っていれば
        // エミュレーションは続く。setsid のように親が即座に抜けて子が
        // exec する形に対応する。終了コードは root のものを優先する
        // （final_exit_code）。走る対象が残っていなければ下の None
        // 分岐で終わる。同じスレッドグループのメンバーが残る
        // pthread_exit 済みメインスレッドも同じ経路で継続する。
        let _ = root;
        let target = {
            let queue = self.queue.0.borrow();
            let waiter = queue.parked.iter().find_map(|task| {
                let which = task.linux.wait.as_ref().map(|wait| wait.which)?;
                if self.procs.borrow().waits_for(
                    polyisa_kernel::ProcessId(task.linux.pid),
                    which,
                    me,
                ) {
                    Some(task.linux.pid)
                } else {
                    None
                }
            });
            waiter.or_else(|| queue.meta.least_runnable().map(|id| id.0))
        };
        let Some(pid) = target else {
            return false;
        };
        if !self.swap_in(env, pid) {
            return false;
        }
        if self.wait.is_some() {
            self.complete_wait(env);
        }
        true
    }

    /// 待っていた `wait4` を、記録済みの終了コードで完了する。
    pub(super) fn complete_wait(&mut self, env: &mut BareEnv) {
        let Some(wait) = self.wait.take() else {
            return;
        };
        self.queue
            .0
            .borrow_mut()
            .meta
            .unblock(polyisa_kernel::ThreadId(self.pid));
        match self.procs.borrow_mut().try_wait(
            polyisa_kernel::ProcessId(self.pid),
            wait.which,
            wait.untraced,
            wait.continued,
        ) {
            polyisa_kernel::Reap::Exited { pid, code, signal } => {
                if wait.status_ptr != 0 {
                    let st = reap_status(code, signal);
                    if env
                        .backend
                        .mem
                        .write(VirtAddr(wait.status_ptr), &st.to_le_bytes())
                        .is_err()
                    {
                        self.set_errno(env, EFAULT);
                        self.advance_past_syscall(env);
                        return;
                    }
                }
                set64(env, Gpr(0), pid.0);
                self.advance_past_syscall(env);
            }
            polyisa_kernel::Reap::Stopped { pid, signal } => {
                if wait.status_ptr != 0 {
                    let st = stopped_wait_status(signal);
                    if env
                        .backend
                        .mem
                        .write(VirtAddr(wait.status_ptr), &st.to_le_bytes())
                        .is_err()
                    {
                        self.set_errno(env, EFAULT);
                        self.advance_past_syscall(env);
                        return;
                    }
                }
                set64(env, Gpr(0), pid.0);
                self.advance_past_syscall(env);
            }
            polyisa_kernel::Reap::Continued { pid } => {
                if wait.status_ptr != 0 {
                    let st = continued_wait_status();
                    if env
                        .backend
                        .mem
                        .write(VirtAddr(wait.status_ptr), &st.to_le_bytes())
                        .is_err()
                    {
                        self.set_errno(env, EFAULT);
                        self.advance_past_syscall(env);
                        return;
                    }
                }
                set64(env, Gpr(0), pid.0);
                self.advance_past_syscall(env);
            }
            polyisa_kernel::Reap::NoChild => {
                self.set_errno(env, ECHILD);
                self.advance_past_syscall(env);
            }
            polyisa_kernel::Reap::Pending => {
                let which = wait.which;
                self.wait = Some(wait);
                self.queue.0.borrow_mut().meta.block(
                    polyisa_kernel::ThreadId(self.pid),
                    polyisa_kernel::ThreadWait::Child { which },
                );
            }
        }
    }
}
