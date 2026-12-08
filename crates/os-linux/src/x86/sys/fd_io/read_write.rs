// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux の pipe・read・write・close システムコール処理である。

use super::super::signal::raise_sigpipe;
use super::super::*;
use super::IO_CHUNK;
use crate::TrapOutcome;
use crate::x86::{
    EACCES, EAGAIN, EBADF, EFAULT, EINTR, EINVAL, EIO, EISDIR, EPIPE, SysCtx, data_access, get64,
    set64,
};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::VirtAddr;

pub(in crate::x86::sys) fn pipe_read(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    end: (u64, bool),
    buf: u64,
    left: u64,
) -> Option<TrapOutcome> {
    if !end.1 {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    if left == 0 {
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    let max = usize::try_from(left.min(4096)).unwrap_or(0);
    let got = sys.fds.borrow_mut().pipes().borrow_mut().read(end.0, max);
    match got {
        polyisa_kernel::PipeRead::Bytes(bytes) => {
            if env.backend.mem.write(VirtAddr(buf), &bytes).is_err() {
                return Some(TrapOutcome::Unimplemented);
            }
            sys.wake_pipe(end.0, false);
            set64(env, Gpr(0), bytes.len() as u64);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::PipeRead::Eof => {
            set64(env, Gpr(0), 0);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::PipeRead::Empty => {
            if sys.fds.borrow_mut().pipes().borrow().nonblock(end.0, true) {
                set64(env, Gpr(0), cx.neg(EAGAIN));
                return Some(TrapOutcome::Handled);
            }
            sys.pipe_wait = None;
            let id = sys.ensure_self();
            sys.queue
                .0
                .borrow_mut()
                .meta
                .unblock(polyisa_kernel::ThreadId(id.0));
            if sys.interrupt_blocked_syscall(env, cx.neg(EINTR), true) {
                return Some(TrapOutcome::Handled);
            }
            sys.pipe_wait = Some((end.0, true));
            sys.queue.0.borrow_mut().meta.block(
                polyisa_kernel::ThreadId(id.0),
                polyisa_kernel::ThreadWait::Pipe {
                    id: end.0,
                    read: true,
                },
            );
            Some(TrapOutcome::Blocked)
        }
    }
}

pub(in crate::x86::sys) fn pipe_write(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    end: (u64, bool),
    buf: u64,
    left: u64,
) -> Option<TrapOutcome> {
    if end.1 {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    if left == 0 {
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    let take = usize::try_from(left.min(4096)).unwrap_or(0);
    let mut chunk = vec![0u8; take];
    if env
        .backend
        .mem
        .read(VirtAddr(buf), &mut chunk, data_access())
        .is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    let wrote = sys
        .fds
        .borrow_mut()
        .pipes()
        .borrow_mut()
        .write(end.0, &chunk);
    match wrote {
        polyisa_kernel::PipeWrite::Broken => {
            if let Some(out) = raise_sigpipe(sys) {
                return Some(out);
            }
            set64(env, Gpr(0), cx.neg(EPIPE));
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::PipeWrite::Full => {
            if sys.fds.borrow_mut().pipes().borrow().nonblock(end.0, false) {
                set64(env, Gpr(0), cx.neg(EAGAIN));
                return Some(TrapOutcome::Handled);
            }
            sys.pipe_wait = None;
            let id = sys.ensure_self();
            sys.queue
                .0
                .borrow_mut()
                .meta
                .unblock(polyisa_kernel::ThreadId(id.0));
            if sys.interrupt_blocked_syscall(env, cx.neg(EINTR), true) {
                return Some(TrapOutcome::Handled);
            }
            sys.pipe_wait = Some((end.0, false));
            sys.queue.0.borrow_mut().meta.block(
                polyisa_kernel::ThreadId(id.0),
                polyisa_kernel::ThreadWait::Pipe {
                    id: end.0,
                    read: false,
                },
            );
            Some(TrapOutcome::Blocked)
        }
        polyisa_kernel::PipeWrite::Wrote(n) => {
            sys.wake_pipe(end.0, true);
            set64(env, Gpr(0), n as u64);
            Some(TrapOutcome::Handled)
        }
    }
}

pub(in crate::x86::sys) fn sys_pipe(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // pipe(pipefd)。pipe2 の flags=0 と同じ。zcat が使う。
    open_pipe(sys, env, cx, 0)
}

pub(in crate::x86::sys) fn sys_pipe2(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let flags = get64(env, cx.r_b);
    open_pipe(sys, env, cx, flags)
}

pub(in crate::x86::sys) fn open_pipe(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    flags: u64,
) -> Option<TrapOutcome> {
    let addr = get64(env, cx.r_a);
    const O_NONBLOCK: u64 = 0o4000;
    const O_CLOEXEC: u64 = 0o2000000;
    if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let (rd, wr) = sys.fds.borrow_mut().pipe_pair();
    let read_fd = sys.alloc_target(rd);
    let write_fd = sys.alloc_target(wr);
    if flags & O_NONBLOCK != 0 {
        let _ = sys.fds.borrow_mut().set_nonblock(read_fd, true);
        let _ = sys.fds.borrow_mut().set_nonblock(write_fd, true);
    }
    if flags & O_CLOEXEC != 0 {
        sys.set_cloexec(read_fd, true);
        sys.set_cloexec(write_fd, true);
    }
    let mut bytes = [0u8; 8];
    bytes[..4].copy_from_slice(&read_fd.to_le_bytes());
    bytes[4..].copy_from_slice(&write_fd.to_le_bytes());
    if env.backend.mem.write(VirtAddr(addr), &bytes).is_err() {
        sys.close_fd(read_fd);
        sys.close_fd(write_fd);
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(in crate::x86::sys) fn sys_read(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let fd = get64(env, cx.r_a) as u32;
    let buf = get64(env, cx.r_b);
    let mut left = get64(env, cx.r_c);
    if let Some(end) = sys.pipe_end(fd) {
        return pipe_read(sys, env, cx, end, buf, left);
    }
    // 付け替えた標準 fd はファイルから読む。真の stdin は供給バッファから読む。
    // dup2(0,n) で stdin を指す fd も同様。
    let stdin_empty =
        (fd == 0 || (fd < 3 && sys.std_is_stdin[fd as usize])) && sys.std_attached(fd);
    if stdin_empty {
        // 制御端末の読み取り。background プロセスグループからの読みは
        // SIGTTIN(21) を起こす。配送は syscall 境界の後なので、ここでは
        // 読まずに EINTR を返す近似とする。
        // Ref: SRC-LINUX (7.3) の job control。
        let me = sys.pid;
        let (sid, pgid, fg) = {
            let procs = sys.procs.borrow();
            let id = polyisa_kernel::ProcessId(me);
            (
                procs.sid(id).unwrap_or(me),
                procs.pgid(id).unwrap_or(me),
                procs.tc_getpgrp(procs.sid(id).unwrap_or(me)),
            )
        };
        let _ = sid;
        if pgid != fg {
            sys.shared_pending
                .set(sys.shared_pending.get() | (1u64 << 20));
            set64(env, Gpr(0), cx.neg(EINTR));
            return Some(TrapOutcome::Handled);
        }
    }
    if stdin_empty {
        let mut done = 0u64;
        let mut chunk = vec![0u8; IO_CHUNK];
        while left > 0 {
            let take = left.min(IO_CHUNK as u64) as usize;
            let n = sys.take_stdin(&mut chunk[..take]);
            if n == 0 {
                break;
            }
            if env
                .backend
                .mem
                .write(VirtAddr(buf + done), &chunk[..n])
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            done += n as u64;
            left -= n as u64;
            if n < take {
                break;
            }
        }
        set64(env, Gpr(0), done);
        return Some(TrapOutcome::Handled);
    }
    let Some(mut file) = sys.file_mut(fd) else {
        return fd_read_other(sys, env, cx, fd, buf, left);
    };
    let mut done = 0u64;
    let mut chunk = vec![0u8; IO_CHUNK];
    while left > 0 {
        let take = left.min(IO_CHUNK as u64) as usize;
        let n = match std::io::Read::read(&mut *file, &mut chunk[..take]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                // エラーは EOF ではない。1 バイトも読めていないなら
                // errno を返す(ディレクトリなら EISDIR)。部分読みの
                // 後なら Linux と同じく既読分を返す。
                if done == 0 {
                    set64(
                        env,
                        Gpr(0),
                        cx.neg(e.raw_os_error().unwrap_or(EIO as i32) as u32),
                    );
                    return Some(TrapOutcome::Handled);
                }
                break;
            }
        };
        if env
            .backend
            .mem
            .write(VirtAddr(buf + done), &chunk[..n])
            .is_err()
        {
            return Some(TrapOutcome::Unimplemented);
        }
        done += n as u64;
        left -= n as u64;
        if n < take {
            break;
        }
    }
    set64(env, Gpr(0), done);
    Some(TrapOutcome::Handled)
}

/// ファイル・パイプ端・stdin 以外の対象の read。fd 表の対象別
/// 実装へ流し、阻止で読めなければ待ちを張る。
pub(in crate::x86::sys) fn fd_read_other(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    fd: u32,
    buf: u64,
    left: u64,
) -> Option<TrapOutcome> {
    use polyisa_kernel::FdRead;
    if sys.fds.borrow_mut().target(fd).is_none() {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    let max = usize::try_from(left.min(IO_CHUNK as u64)).unwrap_or(0);
    // TimerFd は ready が catch_up を進める。
    let _ = sys
        .fds
        .borrow_mut()
        .ready(fd, sys.mono_ns(), sys.sig_pending);
    let fd_read = sys.fds.borrow_mut().read(fd, max);
    match fd_read {
        FdRead::Bytes(bytes) => {
            if env.backend.mem.write(VirtAddr(buf), &bytes).is_err() {
                return Some(TrapOutcome::Unimplemented);
            }
            set64(env, Gpr(0), bytes.len() as u64);
            Some(TrapOutcome::Handled)
        }
        FdRead::Count(v) => {
            if env
                .backend
                .mem
                .write(VirtAddr(buf), &v.to_le_bytes())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            set64(env, Gpr(0), 8);
            Some(TrapOutcome::Handled)
        }
        FdRead::Eof => {
            set64(env, Gpr(0), 0);
            Some(TrapOutcome::Handled)
        }
        FdRead::Empty if sys.fds.borrow_mut().nonblock(fd) => {
            set64(env, Gpr(0), cx.neg(EAGAIN));
            Some(TrapOutcome::Handled)
        }
        FdRead::Empty => {
            let r = crate::wait::read_wait(&sys.fds.borrow(), fd)
                .map(crate::sock::Out::Wait)
                .ok_or(EAGAIN);
            sys.sock_finish(env, r)
        }
        FdRead::IsDir => {
            set64(env, Gpr(0), cx.neg(EISDIR));
            Some(TrapOutcome::Handled)
        }
        FdRead::BadFd => {
            set64(env, Gpr(0), cx.neg(EBADF));
            Some(TrapOutcome::Handled)
        }
        FdRead::Inval => {
            set64(env, Gpr(0), cx.neg(EINVAL));
            Some(TrapOutcome::Handled)
        }
        FdRead::Host(e) => {
            set64(
                env,
                Gpr(0),
                cx.neg(e.raw_os_error().unwrap_or(EIO as i32) as u32),
            );
            Some(TrapOutcome::Handled)
        }
    }
}

/// ファイル・パイプ端・stdio 以外の対象の write。eventfd への
/// カウンタ書き込み（8 バイト）も `fd 表` が裁く。
pub(in crate::x86::sys) fn fd_write_other(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    fd: u32,
    buf: u64,
    left: u64,
) -> Option<TrapOutcome> {
    use polyisa_kernel::FdWrite;
    let is_eventfd = matches!(
        sys.fds.borrow_mut().target(fd),
        Some(polyisa_kernel::FdTarget::EventFd(_))
    );
    if sys.fds.borrow_mut().target(fd).is_none() {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    let take = usize::try_from(left.min(IO_CHUNK as u64)).unwrap_or(0);
    // eventfd の write は 8 バイトのカウンタ加算（LE 復元）。
    if is_eventfd {
        if take != 8 {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        let mut chunk = [0u8; 8];
        if env
            .backend
            .mem
            .read(VirtAddr(buf), &mut chunk, data_access())
            .is_err()
        {
            return Some(TrapOutcome::Unimplemented);
        }
        let v = u64::from_le_bytes(chunk);
        let ev_written = sys.fds.borrow_mut().write_eventfd(fd, v);
        return match ev_written {
            FdWrite::Done(n) => {
                set64(env, Gpr(0), n as u64);
                Some(TrapOutcome::Handled)
            }
            FdWrite::Full if sys.fds.borrow_mut().nonblock(fd) => {
                set64(env, Gpr(0), cx.neg(EAGAIN));
                Some(TrapOutcome::Handled)
            }
            FdWrite::Full => {
                let r = crate::wait::write_wait(&sys.fds.borrow_mut(), fd)
                    .map(crate::sock::Out::Wait)
                    .ok_or(EAGAIN);
                sys.sock_finish(env, r)
            }
            FdWrite::BadFd => {
                set64(env, Gpr(0), cx.neg(EBADF));
                Some(TrapOutcome::Handled)
            }
            _ => {
                set64(env, Gpr(0), cx.neg(EIO));
                Some(TrapOutcome::Handled)
            }
        };
    }
    let mut chunk = vec![0u8; take];
    if env
        .backend
        .mem
        .read(VirtAddr(buf), &mut chunk, data_access())
        .is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    let fd_written = sys.fds.borrow_mut().write(fd, &chunk);
    match fd_written {
        FdWrite::Done(n) => {
            set64(env, Gpr(0), n as u64);
            Some(TrapOutcome::Handled)
        }
        FdWrite::Pipe => {
            if let Some(out) = raise_sigpipe(sys) {
                return Some(out);
            }
            set64(env, Gpr(0), cx.neg(EPIPE));
            Some(TrapOutcome::Handled)
        }
        FdWrite::Full if sys.fds.borrow_mut().nonblock(fd) => {
            set64(env, Gpr(0), cx.neg(EAGAIN));
            Some(TrapOutcome::Handled)
        }
        FdWrite::Full => {
            let r = crate::wait::write_wait(&sys.fds.borrow_mut(), fd)
                .map(crate::sock::Out::Wait)
                .ok_or(EAGAIN);
            sys.sock_finish(env, r)
        }
        FdWrite::BadFd => {
            set64(env, Gpr(0), cx.neg(EBADF));
            Some(TrapOutcome::Handled)
        }
        FdWrite::Inval => {
            set64(env, Gpr(0), cx.neg(EINVAL));
            Some(TrapOutcome::Handled)
        }
        FdWrite::Host(e) => {
            set64(
                env,
                Gpr(0),
                cx.neg(e.raw_os_error().unwrap_or(EIO as i32) as u32),
            );
            Some(TrapOutcome::Handled)
        }
    }
}

pub(in crate::x86::sys) fn sys_close(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 標準 fd の close も成功させる。uniq は stdin を閉じて開き直す。
    let fd = get64(env, cx.r_a) as u32;
    sys.std_mirror.retain(|(f, _)| *f != fd);
    Some(if sys.close_fd(fd) {
        set64(env, Gpr(0), 0);
        TrapOutcome::Handled
    } else {
        set64(env, Gpr(0), cx.neg(EBADF));
        TrapOutcome::Handled
    })
}

pub(in crate::x86::sys) fn sys_write(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let fd = get64(env, cx.r_a) as u32;
    let buf = get64(env, cx.r_b);
    let mut left = get64(env, cx.r_c);
    if let Some(end) = sys.pipe_end(fd) {
        return pipe_write(sys, env, cx, end, buf, left);
    }
    // dup2(0,n) で stdin を指す fd への write は EBADF（O_RDONLY）。
    if fd < 3 && sys.std_is_stdin[fd as usize] {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    let mirror_as = sys
        .std_mirror
        .iter()
        .find(|(f, _)| *f == fd)
        .map(|(_, s)| *s);
    if let Some(orig) = mirror_as {
        let mut done = 0u64;
        let mut chunk = vec![0u8; IO_CHUNK];
        while left > 0 {
            let take = left.min(IO_CHUNK as u64) as usize;
            if env
                .backend
                .mem
                .read(VirtAddr(buf + done), &mut chunk[..take], data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            let n = sys.write_stdio(u32::from(orig), &chunk[..take]);
            done += n as u64;
            left -= n as u64;
            if n < take {
                break;
            }
        }
        set64(env, Gpr(0), done);
        return Some(TrapOutcome::Handled);
    }
    if (fd == 1 || fd == 2) && sys.std_targets[fd as usize].is_none() {
        let mut done = 0u64;
        let mut chunk = vec![0u8; IO_CHUNK];
        while left > 0 {
            let take = left.min(IO_CHUNK as u64) as usize;
            if env
                .backend
                .mem
                .read(VirtAddr(buf + done), &mut chunk[..take], data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            let n = sys.write_stdio(fd, &chunk[..take]);
            done += n as u64;
            left -= n as u64;
            if n < take {
                break;
            }
        }
        set64(env, Gpr(0), done);
        return Some(TrapOutcome::Handled);
    }
    // 開ファイル (opened fd・付け替え先。dup2 で stdout に置いた出力先を含む)
    // への write はホストに書く。読取り専用で開いた場合は EBADF になる。
    let Some(mut file) = sys.file_mut(fd) else {
        return fd_write_other(sys, env, cx, fd, buf, left);
    };
    let mut done = 0u64;
    let mut chunk = vec![0u8; IO_CHUNK];
    let mut err_no: Option<u32> = None;
    while left > 0 {
        let take = left.min(IO_CHUNK as u64) as usize;
        if env
            .backend
            .mem
            .read(VirtAddr(buf + done), &mut chunk[..take], data_access())
            .is_err()
        {
            return Some(TrapOutcome::Unimplemented);
        }
        match std::io::Write::write(&mut *file, &chunk[..take]) {
            Ok(0) => break,
            Ok(n) => {
                done += n as u64;
                left -= n as u64;
                if n < take {
                    break;
                }
            }
            Err(e) => {
                err_no = Some(match e.raw_os_error() {
                    Some(9) => EBADF,
                    Some(13) => EACCES,
                    _ => EINVAL,
                });
                break;
            }
        }
    }
    if done == 0 {
        if let Some(no) = err_no {
            set64(env, Gpr(0), cx.neg(no));
        } else {
            set64(env, Gpr(0), 0);
        }
    } else {
        set64(env, Gpr(0), done);
    }
    Some(TrapOutcome::Handled)
}
