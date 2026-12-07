// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux の fd 制御・複製・ロック系システムコール。
//!
//! dup/dup2/dup3・fcntl（ロック含む）・flock・ioctl・fsync/fdatasync を扱う実装である。

use super::*;
use crate::TrapOutcome;
use crate::x86::{EBADF, EFAULT, EINVAL, SysCtx, data_access, get64, set64};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::VirtAddr;

pub(super) fn sys_flock(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // flock(fd, op)。カーネル内のロック表で調停し、blocking 指定は
    // ThreadWait::Lock で待機状態にして unlock 時の unblock_locks で起床する。
    // owner は fcntl と同じプロセス（tgid）単位の規約で、Linux の flock が
    // 持つ open file description 単位の意味（同一プロセスでも別 open なら
    // 競合する）との差異がある — 同一プロセス内の fd 同士はここでは
    // 競合しない。プロセス間競合（cargo の package cache 等）を主用途と
    // する近似。
    let fd = get64(env, cx.r_a) as u32;
    let op = get64(env, cx.r_b) as i32;
    const LOCK_SH: i32 = 1;
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    const LOCK_UN: i32 = 8;
    // 操作は SH/EX/UN のどれか 1 つだけ。他のビットは EINVAL。
    let kind = op & (LOCK_SH | LOCK_EX | LOCK_UN);
    let bad_kind = kind != LOCK_SH && kind != LOCK_EX && kind != LOCK_UN;
    let bad_bits = op & !(LOCK_SH | LOCK_EX | LOCK_NB | LOCK_UN) != 0;
    if bad_kind || bad_bits {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // flock は全体施錠なのでレンジは [0, MAX)。解放は close 時に
    // close_fd が行う（fcntl と同じ表・同じ owner 規約）。
    let key = {
        let fds = sys.fds.borrow();
        let Some(file) = fds.file(fd) else {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        };
        match polyisa_host::fstat(file) {
            Ok(st) => (st.dev, st.ino),
            Err(_) => {
                set64(env, Gpr(0), cx.neg(EBADF));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    let owner = {
        let me = sys.ensure_self().0;
        if sys.tgid != 0 { sys.tgid } else { me }
    };
    let write = kind == LOCK_EX;
    let conflict = if kind == LOCK_UN {
        None
    } else {
        sys.flocks.borrow().conflict(key, owner, 0, u64::MAX, write)
    };
    if let Some(c) = conflict {
        let _ = c;
        if op & LOCK_NB != 0 {
            set64(env, Gpr(0), cx.neg(crate::x86::EAGAIN));
            return Some(TrapOutcome::Handled);
        }
        let id = sys.ensure_self();
        if sys.interrupt_blocked_syscall(env, cx.neg(crate::x86::EINTR), true) {
            return Some(TrapOutcome::Handled);
        }
        sys.queue.0.borrow_mut().meta.block(
            polyisa_kernel::ThreadId(id.0),
            polyisa_kernel::ThreadWait::Lock,
        );
        return Some(TrapOutcome::Blocked);
    }
    let lk = if kind == LOCK_UN { None } else { Some(write) };
    sys.flocks.borrow_mut().apply(key, owner, 0, u64::MAX, lk);
    sys.queue.0.borrow_mut().meta.unblock_locks();
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_fsync(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    // 有効性判定は状態を束ねる cli 側、実処理は os-linux 側。
    let fd = get64(env, cx.r_a) as u32;
    let valid = sys.fd_valid(fd);
    crate::x86::sys_fsync(valid, env, cx)
}

pub(super) fn sys_fdatasync(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    // 有効性判定は状態を束ねる cli 側、実処理は os-linux 側。
    let fd = get64(env, cx.r_a) as u32;
    let valid = sys.fd_valid(fd);
    crate::x86::sys_fdatasync(valid, env, cx)
}

pub(super) fn sys_ioctl(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 端末の job control。TIOCGPGRP は foreground グループを書き、
    // TIOCSPGRP は設定する。background からの TIOCSPGRP は SIGTTOU を
    // 起こす（block/ignore されていなければ）。
    const TIOCGPGRP: u32 = 0x540f;
    const TIOCSPGRP: u32 = 0x5410;
    const FIONBIO: u32 = 0x5421;
    let req = get64(env, cx.r_b) as u32;
    // FIONBIO: nonblock フラグの設定。Rust std がプロセス生成の
    // エラー通知パイプに使う。fcntl の O_NONBLOCK と同じ状態を触る。
    if req == FIONBIO {
        let fd = get64(env, cx.r_a) as u32;
        let ptr = get64(env, cx.r_c);
        let mut buf = [0u8; 4];
        if env
            .backend
            .mem
            .read(VirtAddr(ptr), &mut buf, data_access())
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
        let on = u32::from_le_bytes(buf) != 0;
        if !sys.fds.borrow_mut().set_nonblock(fd, on) {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        }
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    if req == TIOCGPGRP || req == TIOCSPGRP {
        let me = sys.ensure_self();
        let ptr = get64(env, cx.r_c);
        let (sid, pgid) = {
            let procs = sys.procs.borrow();
            (
                procs.sid(me).unwrap_or(me.0),
                procs.pgid(me).unwrap_or(me.0),
            )
        };
        if req == TIOCGPGRP {
            let fg = sys.procs.borrow().tc_getpgrp(sid);
            if env
                .backend
                .mem
                .write(VirtAddr(ptr), &(fg as u32).to_le_bytes())
                .is_err()
            {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
            set64(env, Gpr(0), 0);
            return Some(TrapOutcome::Handled);
        }
        let mut buf = [0u8; 4];
        if env
            .backend
            .mem
            .read(VirtAddr(ptr), &mut buf, data_access())
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
        let new_fg = u64::from(u32::from_le_bytes(buf));
        let fg = sys.procs.borrow().tc_getpgrp(sid);
        if pgid != fg {
            // background からの tcsetpgrp。SIGTTOU(22) をプロセス宛てに
            // 積む。既定では停止する。
            sys.shared_pending
                .set(sys.shared_pending.get() | (1u64 << 21));
        }
        sys.procs.borrow_mut().tc_setpgrp(sid, new_fg);
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    // ネットワークインターフェースの ioctl。仮想デバイス表に対する
    // 照会と変更で、VM 内の root として正しく振る舞う。
    if let Some(out) = sys_if_ioctl(sys, env, cx, req) {
        return Some(out);
    }
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_ioctl(env, cx)
}

pub(super) fn sys_dup(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // dup(oldfd)。開ファイルは try_clone して最下位空きに置く (freopen 対応)。
    // 真の 1/2 (ファイルなし) は旧来通り oldfd を返す。
    let oldfd = get64(env, cx.r_a) as u32;
    if !sys.fd_valid(oldfd) {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    if let Some((dup, path)) = sys.dup_open(oldfd) {
        let fd = sys.alloc_target(dup);
        if let Some(p) = path {
            sys.remember_path(fd, p);
        }
        set64(env, Gpr(0), fd as u64);
        return Some(TrapOutcome::Handled);
    }
    if oldfd == 1 || oldfd == 2 {
        // stdio は fd 表に乗らないので、Reserved を置いて番号だけを
        // 確保し、複製先の対応を std_mirror に持つ。書き込みは
        // sys_write が write_stdio へ転送する。
        let fd = sys.alloc_target(polyisa_kernel::FdTarget::Reserved);
        sys.std_mirror.push((fd, oldfd as u8));
        set64(env, Gpr(0), fd as u64);
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), cx.neg(EBADF));
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_dup2(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // dup2(oldfd, newfd)。1/2 同士の複製は newfd を返して継続する。
    // --list の dup2(1,2) は出力先の付け替えだが、試作では写像せず継続する。
    let oldfd = get64(env, cx.r_a) as u32;
    let newfd = get64(env, cx.r_b) as u32;
    // 閉じた標準 fd は不正。接続中・付け替え中と opened fd が真。
    let valid = |fd: u32| sys.fd_valid(fd);
    if !valid(oldfd) || newfd > 1024 {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    if oldfd == newfd {
        set64(env, Gpr(0), newfd as u64);
        return Some(TrapOutcome::Handled);
    }
    // dup(1)/dup(2) の複製先（Reserved + mirror）からの dup2。退避した
    // 番号へ戻す定型は std_targets を外して素の stdio に復元する。
    if let Some((_, orig)) = sys.std_mirror.iter().find(|(f, _)| *f == oldfd).copied()
        && newfd < 3
        && u32::from(orig) == newfd
    {
        sys.std_targets[newfd as usize] = None;
        sys.std_closed[newfd as usize] = false;
        sys.std_is_stdin[newfd as usize] = false;
        if newfd == 1 {
            sys.stdout_is_stderr = false;
        } else if newfd == 2 {
            sys.stderr_is_stdout = false;
        }
        set64(env, Gpr(0), newfd as u64);
        return Some(TrapOutcome::Handled);
    }
    if let Some((dup, path)) = sys.dup_open(oldfd) {
        sys.install_target(dup, newfd);
        if let Some(p) = path {
            sys.remember_path(newfd, p);
        }
        set64(env, Gpr(0), newfd as u64);
        return Some(TrapOutcome::Handled);
    }
    if (oldfd == 1 || oldfd == 2) && (newfd == 1 || newfd == 2) {
        // time は dup2(2,1) のあと printf で集計を出す。--list は dup2(1,2)。
        if oldfd == 2 && newfd == 1 {
            sys.stdout_is_stderr = true;
            sys.stderr_is_stdout = false;
        } else if oldfd == 1 && newfd == 2 {
            sys.stderr_is_stdout = true;
            sys.stdout_is_stderr = false;
        }
        sys.std_is_stdin[newfd as usize] = false;
        set64(env, Gpr(0), newfd as u64);
        return Some(TrapOutcome::Handled);
    }
    // dup2(0,n)。stdin は開ファイルを持たないが有効な fd であり、成功させる。
    // n は stdin を指す。read は stdin_buf、write は EBADF（O_RDONLY）。
    // dup(0) は未対応（開ファイルがないため複製先を作れない）。
    if oldfd == 0 && newfd < 3 {
        if !sys.std_attached(0) {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        }
        sys.close_fd(newfd);
        sys.std_closed[newfd as usize] = false;
        sys.std_is_stdin[newfd as usize] = true;
        sys.forget_path(newfd);
        set64(env, Gpr(0), newfd as u64);
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), cx.neg(EBADF));
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_dup3(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // dup3(oldfd, newfd, flags)。hexdump の libbb 準備で使う。
    // flags は O_CLOEXEC のみ。oldfd==newfd は EINVAL.
    let oldfd = get64(env, cx.r_a) as u32;
    let newfd = get64(env, cx.r_b) as u32;
    let flags = get64(env, cx.r_c) as u32;
    const O_CLOEXEC: u32 = 0x80000;
    if flags & !O_CLOEXEC != 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if oldfd == newfd {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let valid = |fd: u32| sys.fd_valid(fd);
    if !valid(oldfd) || newfd > 1024 {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    if let Some((dup, path)) = sys.dup_open(oldfd) {
        sys.install_target(dup, newfd);
        sys.set_cloexec(newfd, flags & O_CLOEXEC != 0);
        if let Some(p) = path {
            sys.remember_path(newfd, p);
        }
        set64(env, Gpr(0), newfd as u64);
        return Some(TrapOutcome::Handled);
    }
    if (oldfd == 1 || oldfd == 2) && (newfd == 1 || newfd == 2) {
        if oldfd == 2 && newfd == 1 {
            sys.stdout_is_stderr = true;
            sys.stderr_is_stdout = false;
        } else if oldfd == 1 && newfd == 2 {
            sys.stderr_is_stdout = true;
            sys.stdout_is_stderr = false;
        }
        set64(env, Gpr(0), newfd as u64);
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), cx.neg(EBADF));
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_fcntl(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let fd = get64(env, cx.r_a) as u32;
    let cmd = get64(env, cx.r_b);
    let arg = get64(env, cx.r_c);
    const F_GETFD: u64 = 1;
    const F_SETFD: u64 = 2;
    const F_GETFL: u64 = 3;
    const F_SETFL: u64 = 4;
    const FD_CLOEXEC: u64 = 1;
    const O_NONBLOCK: u64 = 0o4000;
    // 表に載る fd の旗は仮想カーネルが応える。
    if fd >= 3 && sys.fds.borrow_mut().ent(fd).is_some() {
        match cmd {
            F_GETFD => {
                set64(env, Gpr(0), u64::from(sys.fds.borrow_mut().cloexec(fd)));
                return Some(TrapOutcome::Handled);
            }
            F_SETFD => {
                let _ = sys.fds.borrow_mut().set_cloexec(fd, arg & FD_CLOEXEC != 0);
                set64(env, Gpr(0), 0);
                return Some(TrapOutcome::Handled);
            }
            F_GETFL => {
                // 記録しているのは O_NONBLOCK だけ。
                let fl = if sys.fds.borrow_mut().nonblock(fd) {
                    O_NONBLOCK
                } else {
                    0
                };
                set64(env, Gpr(0), fl);
                return Some(TrapOutcome::Handled);
            }
            F_SETFL => {
                let _ = sys.fds.borrow_mut().set_nonblock(fd, arg & O_NONBLOCK != 0);
                set64(env, Gpr(0), 0);
                return Some(TrapOutcome::Handled);
            }
            _ => {}
        }
    }
    // F_DUPFD/F_DUPFD_CLOEXEC。arg 以上で最下位の空きへ複製する。
    // jobserver クレートが read 端の複製に使い、ここが無条件成功の
    // スタブだと偽の fd を読んで early EOF になっていた。
    const F_DUPFD: u64 = 0;
    const F_DUPFD_CLOEXEC: u64 = 1030;
    // std fd の複製。busybox ash のリダイレクト退避が使う。dup と同じく
    // Reserved+std_mirror で番号を確保する。minfd の下限を尊重する。
    if matches!(cmd, F_DUPFD | F_DUPFD_CLOEXEC) && (fd == 1 || fd == 2) && sys.fd_valid(fd) {
        let mut newfd = arg.max(3) as u32;
        while sys.fd_valid(newfd) {
            newfd += 1;
            if newfd > 1 << 20 {
                set64(env, Gpr(0), cx.neg(24));
                return Some(TrapOutcome::Handled);
            }
        }
        sys.install_target(polyisa_kernel::FdTarget::Reserved, newfd);
        if cmd == F_DUPFD_CLOEXEC {
            sys.set_cloexec(newfd, true);
        }
        sys.std_mirror.push((newfd, fd as u8));
        set64(env, Gpr(0), u64::from(newfd));
        return Some(TrapOutcome::Handled);
    }
    if matches!(cmd, F_DUPFD | F_DUPFD_CLOEXEC) && fd >= 3 {
        let Some((dup, path)) = sys.dup_open(fd) else {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        };
        let mut newfd = arg.max(3) as u32;
        while sys.fd_valid(newfd) {
            newfd += 1;
            if newfd > 1 << 20 {
                set64(env, Gpr(0), cx.neg(24));
                return Some(TrapOutcome::Handled);
            }
        }
        sys.install_target(dup, newfd);
        if cmd == F_DUPFD_CLOEXEC {
            sys.set_cloexec(newfd, true);
        }
        if let Some(p) = path {
            sys.remember_path(newfd, p);
        }
        set64(env, Gpr(0), u64::from(newfd));
        return Some(TrapOutcome::Handled);
    }
    // POSIX バイトレンジロック。表は仮想カーネルで system-wide に持ち、
    // 競合の判定と flock 構造体の書き戻しを正しく行う。sqlite の WAL は
    // F_GETLK の応答（F_UNLCK の書き戻し）に依存する。
    const F_GETLK: u64 = 5;
    const F_SETLK: u64 = 6;
    const F_SETLKW: u64 = 7;
    if matches!(cmd, F_GETLK | F_SETLK | F_SETLKW) {
        return sys_fcntl_lock(sys, env, cx, cmd, arg, fd);
    }
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    // 有効性判定は状態を束ねる cli 側、実処理は os-linux 側。
    let valid = sys.fd_valid(fd);
    crate::x86::sys_fcntl(valid, env, cx)
}

/// x86-64 の `struct flock`（32B）: l_type(i16)@0, l_whence(i16)@2,
/// l_start(i64)@8, l_len(i64)@16, l_pid(i32)@24。i386/x32 のレイアウトは
/// 未対応で、従来どおり成功スタブに流す。
pub(super) fn sys_fcntl_lock(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    cmd: u64,
    arg: u64,
    fd: u32,
) -> Option<TrapOutcome> {
    const F_RDLCK: i16 = 0;
    const F_WRLCK: i16 = 1;
    const F_UNLCK: i16 = 2;
    const SEEK_SET: i16 = 0;
    const SEEK_END: i16 = 2;
    if !cx.is64 || cx.x32 {
        let valid = sys.fd_valid(fd);
        return crate::x86::sys_fcntl(valid, env, cx);
    }
    // ファイルの同一性とサイズを先に取り、借用を早めに手放す
    // （後段の ensure_self が &mut を要るため）。
    let (key, size) = {
        let fds = sys.fds.borrow();
        let Some(file) = fds.file(fd) else {
            // ファイルでない fd（パイプ・ソケット等）にロックは張れない。
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        };
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        match polyisa_host::fstat(file) {
            Ok(st) => ((st.dev, st.ino), size),
            Err(_) => {
                set64(env, Gpr(0), cx.neg(EBADF));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    let rd16 = |env: &BareEnv, at: u64| -> i16 {
        let mut b = [0u8; 2];
        if env
            .backend
            .mem
            .read(VirtAddr(at), &mut b, polyisa_mem::Access::DATA_LE)
            .is_ok()
        {
            i16::from_le_bytes(b)
        } else {
            0
        }
    };
    let rd64 = |env: &BareEnv, at: u64| -> u64 {
        let mut b = [0u8; 8];
        if env
            .backend
            .mem
            .read(VirtAddr(at), &mut b, polyisa_mem::Access::DATA_LE)
            .is_ok()
        {
            u64::from_le_bytes(b)
        } else {
            0
        }
    };
    let l_type = rd16(env, arg);
    let l_whence = rd16(env, arg + 2);
    let l_start = rd64(env, arg + 8) as i64;
    let l_len = rd64(env, arg + 16) as i64;
    // 区間を絶対オフセット [start, end) に直す。len==0 は末尾まで。
    let base: i64 = match l_whence {
        SEEK_SET => 0,
        // SEEK_CUR は fd の位置が要るが、共有複製の位置は信用できない。
        // 実利用（sqlite 等）は SEEK_SET なので 0 基点に近似する。
        SEEK_END => size as i64,
        _ => 0,
    };
    let start = base.saturating_add(l_start).max(0) as u64;
    let end = if l_len == 0 {
        u64::MAX
    } else {
        (start as i64).saturating_add(l_len).max(0) as u64
    };
    let owner = {
        let me = sys.ensure_self().0;
        if sys.tgid != 0 { sys.tgid } else { me }
    };
    let write = l_type == F_WRLCK;
    let conflict = if l_type == F_UNLCK {
        None
    } else {
        sys.flocks.borrow().conflict(key, owner, start, end, write)
    };
    match cmd {
        5 => {
            // F_GETLK: 競合があればそれを、なければ F_UNLCK を書き戻す。
            let (t, s, e, pid) = match conflict {
                Some(c) => (
                    if c.write { F_WRLCK } else { F_RDLCK },
                    c.start as i64,
                    if c.end == u64::MAX {
                        0i64
                    } else {
                        c.end.saturating_sub(c.start) as i64
                    },
                    c.pid as i32,
                ),
                None => (F_UNLCK, l_start, l_len, 0),
            };
            let wr = |env: &mut BareEnv, at: u64, bytes: &[u8]| {
                let _ = env.backend.mem.write(VirtAddr(at), bytes);
            };
            wr(env, arg, &t.to_le_bytes());
            wr(env, arg + 2, &SEEK_SET.to_le_bytes());
            wr(env, arg + 8, &(s as u64).to_le_bytes());
            wr(env, arg + 16, &(e as u64).to_le_bytes());
            wr(env, arg + 24, &pid.to_le_bytes());
            set64(env, Gpr(0), 0);
        }
        _ => {
            // F_SETLK/F_SETLKW。F_SETLK の競合は EAGAIN。F_SETLKW は
            // スレッドを Lock 待ちに停めて、ロック表の変化で起こされるまで
            // 協調スレッドへ譲る。pc を進めないので起床時に syscall が
            // 再実行され、競合を評価し直す（パイプと同じ仕組み）。
            // F_SETLKW(7)。dispatcher 側の定数と同じ値。
            const F_SETLKW: u64 = 7;
            if conflict.is_some() {
                if cmd != F_SETLKW {
                    set64(env, Gpr(0), cx.neg(crate::x86::EAGAIN));
                    return Some(TrapOutcome::Handled);
                }
                let id = sys.ensure_self();
                if sys.interrupt_blocked_syscall(env, cx.neg(crate::x86::EINTR), true) {
                    return Some(TrapOutcome::Handled);
                }
                sys.queue.0.borrow_mut().meta.block(
                    polyisa_kernel::ThreadId(id.0),
                    polyisa_kernel::ThreadWait::Lock,
                );
                return Some(TrapOutcome::Blocked);
            }
            let kind = match l_type {
                F_RDLCK => Some(false),
                F_WRLCK => Some(true),
                F_UNLCK => None,
                _ => None,
            };
            sys.flocks.borrow_mut().apply(key, owner, start, end, kind);
            // unlock・downgrade を含むあらゆる表の変化で待ち側を起こす。
            // 起こされた側は競合を再評価し、まだだめならまた眠る。
            sys.queue.0.borrow_mut().meta.unblock_locks();
            set64(env, Gpr(0), 0);
        }
    }
    Some(TrapOutcome::Handled)
}
