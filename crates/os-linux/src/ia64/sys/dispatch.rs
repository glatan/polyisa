// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! IA-64 Linux のシステムコール番号ディスパッチである。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::InterpBackend;
use polyisa_guest_ia64::sem;

use super::{AT_FDCWD, Ia64Result, Linux, host_errno, trace};
use crate::TrapOutcome;
use crate::ia64::{NR_BASE, NR_SYSCALLS, errno, name, nr, oflag};

impl Linux {
    /// 表番号 `n`（r15 − NR_BASE）の実装本体。
    pub(super) fn dispatch(&mut self, env: &mut BareEnv, n: u64, args: [u64; 6]) -> Ia64Result {
        if let Some(name) = crate::ia64::name(n)
            && crate::sock::NAMES.contains(&name)
        {
            return self.sock_call(env, name, &args).into();
        }
        if let Some(name) = crate::ia64::name(n)
            && crate::wait::NAMES.contains(&name)
        {
            return self.wait_call(env, name, &args).into();
        }
        match n {
            nr::EXIT | nr::EXIT_GROUP => Ia64Result::Exit((args[0] & 0xff) as u32),
            nr::READ => self.sys_read(env, args[0] as u32, args[1], args[2]).into(),
            nr::WRITE => self.sys_write(env, args[0] as u32, args[1], args[2]).into(),
            nr::READV => self.sys_readv(env, args[0] as u32, args[1], args[2]).into(),
            nr::WRITEV => self
                .sys_writev(env, args[0] as u32, args[1], args[2])
                .into(),
            nr::PREAD64 => self
                .sys_pread64(env, args[0] as u32, args[1], args[2], args[3])
                .into(),
            nr::PWRITE64 => self
                .sys_pwrite64(env, args[0] as u32, args[1], args[2], args[3])
                .into(),
            nr::LSEEK => self
                .sys_lseek(env, args[0] as u32, args[1] as i64, args[2])
                .into(),
            nr::CLOSE => self.sys_close(env, args[0] as u32).into(),
            nr::OPEN => self
                .sys_open(env, AT_FDCWD, args[0], args[1] as u32, args[2] as u32)
                .into(),
            nr::OPENAT => self
                .sys_open(env, args[0] as i64, args[1], args[2] as u32, args[3] as u32)
                .into(),
            nr::MKDIR | nr::MKDIRAT => {
                let (d, p, mode) = if n == nr::MKDIR {
                    (AT_FDCWD, args[0], args[1] as u32)
                } else {
                    (args[0] as i64, args[1], args[2] as u32)
                };
                let perm = mode & !self.umask;
                self.sys_path_op(env, d, p, |p| {
                    std::fs::create_dir(p).and_then(|_| polyisa_host::chmod(p, perm))
                })
                .into()
            }
            nr::RMDIR => self
                .sys_path_op(env, AT_FDCWD, args[0], |p| std::fs::remove_dir(p))
                .into(),
            nr::UNLINK => self
                .sys_path_op(env, AT_FDCWD, args[0], |p| std::fs::remove_file(p))
                .into(),
            nr::UNLINKAT => {
                // AT_REMOVEDIR=0x200 なら rmdir 相当。
                let dir = args[2] & 0x200 != 0;
                self.sys_path_op(env, args[0] as i64, args[1], |p| {
                    if dir {
                        std::fs::remove_dir(p)
                    } else {
                        std::fs::remove_file(p)
                    }
                })
                .into()
            }
            nr::RENAME => self
                .sys_path_op2(env, AT_FDCWD, args[0], AT_FDCWD, args[1], |a, b| {
                    std::fs::rename(a, b)
                })
                .into(),
            nr::RENAMEAT | nr::RENAMEAT2 => {
                // RENAME_NOREPLACE 等の flags は未対応（0 以外は EINVAL）。
                if n == nr::RENAMEAT2 && args[4] != 0 {
                    return Ia64Result::Fail(errno::EINVAL);
                }
                self.sys_path_op2(
                    env,
                    args[0] as i64,
                    args[1],
                    args[2] as i64,
                    args[3],
                    |a, b| std::fs::rename(a, b),
                )
                .into()
            }
            nr::LINK => self
                .sys_path_op2(env, AT_FDCWD, args[0], AT_FDCWD, args[1], |a, b| {
                    std::fs::hard_link(a, b)
                })
                .into(),
            nr::LINKAT => self
                .sys_path_op2(
                    env,
                    args[0] as i64,
                    args[1],
                    args[2] as i64,
                    args[3],
                    |a, b| std::fs::hard_link(a, b),
                )
                .into(),
            nr::SYMLINK | nr::SYMLINKAT => {
                let (dirfd, old_p, new_p) = if n == nr::SYMLINK {
                    (AT_FDCWD, args[0], args[1])
                } else {
                    // symlinkat(old, newdirfd, new)
                    (args[1] as i64, args[0], args[2])
                };
                let target = self.read_cstr(env, old_p);
                let link = self.read_cstr(env, new_p);
                match (target, link) {
                    (Ok(t), Ok(l)) => match self.host_path_at(dirfd, &l) {
                        Ok(lh) => polyisa_host::symlink(&String::from_utf8_lossy(&t), &lh)
                            .map(|_| 0u64)
                            .map_err(host_errno)
                            .into(),
                        Err(e) => Ia64Result::Fail(e),
                    },
                    (Err(e), _) | (_, Err(e)) => Ia64Result::Fail(e),
                }
            }
            nr::CHMOD => self
                .sys_chmod(env, AT_FDCWD, args[0], args[1] as u32)
                .into(),
            nr::FCHMODAT => self
                .sys_chmod(env, args[0] as i64, args[1], args[2] as u32)
                .into(),
            nr::FCHMOD => {
                let path = self.fds.path_of(args[0] as u32).map(str::to_string);
                match path {
                    Some(p) => polyisa_host::chmod(&p, args[1] as u32)
                        .map(|_| 0u64)
                        .map_err(host_errno)
                        .into(),
                    None => Ia64Result::Fail(errno::EBADF),
                }
            }
            nr::CHOWN | nr::LCHOWN | nr::FCHOWNAT | nr::FCHOWN => Ia64Result::Value(0),
            nr::TRUNCATE => {
                let len = args[1];
                self.sys_path_op(env, AT_FDCWD, args[0], |p| {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(p)
                        .and_then(|f| f.set_len(len))
                })
                .into()
            }
            nr::FTRUNCATE => match self.file_of(args[0] as u32) {
                Some(f) => f.set_len(args[1]).map(|_| 0u64).map_err(host_errno).into(),
                None => Ia64Result::Fail(errno::EBADF),
            },
            nr::MKNOD | nr::MKNODAT => {
                let mode = args[if n == nr::MKNOD { 1 } else { 2 }] as u32;
                if mode & 0o170000 != 0 && mode & 0o170000 != 0o100000 {
                    Ia64Result::Fail(errno::EPERM)
                } else {
                    let (d, p) = if n == nr::MKNOD {
                        (AT_FDCWD, args[0])
                    } else {
                        (args[0] as i64, args[1])
                    };
                    let perm = (mode & 0o7777) & !self.umask;
                    self.sys_path_op(env, d, p, |p| {
                        std::fs::File::create(p).and_then(|_| polyisa_host::chmod(p, perm))
                    })
                    .into()
                }
            }
            nr::DUP => self.sys_dup(env, args[0] as u32, None, false).into(),
            nr::DUP2 => self
                .sys_dup(env, args[0] as u32, Some(args[1] as u32), false)
                .into(),
            nr::DUP3 => {
                if args[2] != 0 && args[2] & !oflag::CLOEXEC != 0 {
                    Ia64Result::Fail(errno::EINVAL)
                } else {
                    self.sys_dup(env, args[0] as u32, Some(args[1] as u32), true)
                        .into()
                }
            }
            nr::FCNTL => self
                .sys_fcntl(env, args[0] as u32, args[1] as u32, args[2])
                .into(),
            nr::IOCTL => self.sys_ioctl(env, args[0] as u32, args[1], args[2]).into(),
            nr::BRK => self.sys_brk(env, args[0]).into(),
            nr::MMAP => self.sys_mmap(env, &args, 0).into(),
            nr::MMAP2 => self.sys_mmap(env, &args, 12).into(),
            nr::MUNMAP => self.sys_munmap(env, args[0], args[1]).into(),
            nr::MPROTECT => self
                .sys_mprotect(env, args[0], args[1], args[2] as u32)
                .into(),
            nr::MREMAP => self
                .sys_mremap(env, args[0], args[1], args[2], args[3])
                .into(),
            nr::MINCORE => self.sys_mincore(env, args[0], args[1], args[2]).into(),
            nr::STAT => self
                .sys_stat(env, AT_FDCWD, args[0], args[1], false, false)
                .into(),
            nr::LSTAT => self
                .sys_stat(env, AT_FDCWD, args[0], args[1], true, false)
                .into(),
            nr::FSTAT => self.sys_fstat(env, args[0] as u32, args[1]).into(),
            // AT_SYMLINK_NOFOLLOW=0x100、AT_EMPTY_PATH=0x1000。
            nr::NEWFSTATAT => self
                .sys_stat(
                    env,
                    args[0] as i64,
                    args[1],
                    args[2],
                    args[3] & 0x100 != 0,
                    args[3] & 0x1000 != 0,
                )
                .into(),
            nr::ACCESS => self.sys_access(env, AT_FDCWD, args[0], args[1]).into(),
            nr::FACCESSAT | nr::FACCESSAT2 => self
                .sys_access(env, args[0] as i64, args[1], args[2])
                .into(),
            nr::READLINK => self
                .sys_readlink(env, AT_FDCWD, args[0], args[1], args[2])
                .into(),
            nr::READLINKAT => self
                .sys_readlink(env, args[0] as i64, args[1], args[2], args[3])
                .into(),
            nr::GETDENTS64 => self
                .sys_getdents64(env, args[0] as u32, args[1], args[2])
                .into(),
            nr::GETCWD => self.sys_getcwd(env, args[0], args[1]).into(),
            nr::CHDIR => self.sys_chdir(env, args[0]).into(),
            nr::FCHDIR => match self.fds.path_of(args[0] as u32).map(str::to_string) {
                Some(p) => match polyisa_host::stat(&p) {
                    Ok(m) if m.mode & 0o170000 == 0o040000 => {
                        self.cwd = p;
                        Ia64Result::Value(0)
                    }
                    Ok(_) => Ia64Result::Fail(errno::ENOTDIR),
                    Err(e) => Ia64Result::Fail(host_errno(e)),
                },
                None => Ia64Result::Fail(errno::EBADF),
            },
            // statfs(path, buf) / fstatfs(fd, buf) は 2 引数、
            // statfs64/fstatfs64 は (path|fd, sz, buf) の 3 引数。
            nr::STATFS => self.sys_statfs(env, args[1], args[0], true, 128).into(),
            nr::FSTATFS => self.sys_statfs(env, args[1], args[0], false, 128).into(),
            nr::STATFS64 => self.sys_statfs(env, args[2], args[0], true, args[1]).into(),
            nr::FSTATFS64 => self
                .sys_statfs(env, args[2], args[0], false, args[1])
                .into(),
            nr::GETRLIMIT => self.put_rlimit(env, args[1], args[0]).into(),
            nr::PRLIMIT64 => {
                if args[3] != 0 {
                    self.put_rlimit(env, args[3], args[1]).into()
                } else {
                    Ia64Result::Value(0)
                }
            }
            nr::SETRLIMIT => Ia64Result::Value(0),
            nr::UNAME => self.sys_uname(env, args[0]).into(),
            nr::SYSINFO => self.sys_sysinfo(env, args[0]).into(),
            nr::TIMES => self.sys_times(env, args[0]).into(),
            nr::GETTIMEOFDAY => self.sys_gettimeofday(env, args[0], args[1]).into(),
            nr::CLOCK_GETTIME => self.sys_clock_gettime(env, args[0], args[1]).into(),
            nr::CLOCK_GETRES => self.put_timespec(env, args[1], 0, 1).into(),
            nr::NANOSLEEP | nr::CLOCK_NANOSLEEP => {
                let (req, rem) = if n == nr::NANOSLEEP {
                    (args[0], args[1])
                } else {
                    (args[2], args[3])
                };
                self.sys_nanosleep(env, req, rem).into()
            }
            nr::GETRANDOM => self.sys_getrandom(env, args[0], args[1]).into(),
            nr::OLD_GETPAGESIZE => Ia64Result::Value(4096),
            nr::GETTID | nr::SET_TID_ADDRESS => Ia64Result::Value(self.pid()),
            nr::GETPID => Ia64Result::Value(self.pid()),
            nr::GETPPID => Ia64Result::Value(1),
            nr::GETUID | nr::GETEUID | nr::GETGID | nr::GETEGID => Ia64Result::Value(0),
            nr::GETRESUID | nr::GETRESGID => {
                // ruid/euid/suid = 0 を3個書く。
                for &a in args.iter().take(3) {
                    if a != 0 && !self.put32(env, a, 0) {
                        return Ia64Result::Fail(errno::EFAULT);
                    }
                }
                Ia64Result::Value(0)
            }
            nr::GETPGID | nr::GETSID => Ia64Result::Value(self.pid()),
            nr::GETGROUPS => Ia64Result::Value(0),
            nr::SETPGID
            | nr::SETGID
            | nr::SETUID
            | nr::SETREUID
            | nr::SETREGID
            | nr::SETSID
            | nr::SETITIMER
            | nr::SETHOSTNAME
            | nr::SETDOMAINNAME
            | nr::CAPSET
            | nr::IOPRIO_SET => Ia64Result::Value(0),
            nr::IOPRIO_GET => Ia64Result::Value(0),
            nr::UTIMES => self
                .sys_utimens(env, AT_FDCWD, args[0], args[1], true)
                .into(),
            nr::FUTIMESAT => self
                .sys_utimens(env, args[0] as i64, args[1], args[2], true)
                .into(),
            nr::UTIMENSAT => self
                .sys_utimens(env, args[0] as i64, args[1], args[2], false)
                .into(),
            nr::GETCPU => self.sys_getcpu(env, args[0], args[1], args[2]).into(),
            nr::RT_SIGACTION => self.sys_rt_sigaction(env, args[1], args[2], args[3]).into(),
            nr::RT_SIGPROCMASK => self
                .sys_rt_sigprocmask(env, args[0], args[1], args[2], args[3])
                .into(),
            nr::RT_SIGPENDING => {
                // 配送しない実装なので pending 集合は常に空。
                if self.put64(env, args[0], 0) {
                    Ia64Result::Value(0)
                } else {
                    Ia64Result::Fail(errno::EFAULT)
                }
            }
            nr::SIGALTSTACK => {
                // ss 指定時はポインタの読み取り可能性を検査する。
                if args[0] != 0 && self.read_u(env, args[0]).is_none() {
                    return Ia64Result::Fail(errno::EFAULT);
                }
                // stack_t {sp, flags:i32+pad, size} = 24B。
                // old には {sp:0, flags:SS_DISABLE=2, size:0} を書く。
                if args[1] != 0
                    && (!self.put64(env, args[1], 0)
                        || !self.put32(env, args[1] + 8, 2)
                        || !self.put64(env, args[1] + 16, 0))
                {
                    return Ia64Result::Fail(errno::EFAULT);
                }
                Ia64Result::Value(0)
            }
            nr::RT_SIGSUSPEND => Ia64Result::Fail(errno::EINTR),
            nr::KILL | nr::TKILL | nr::TGKILL => {
                // 単一プロセス: 自分自身（pid=1 / 0=グループ）への
                // 送信は成功、他は ESRCH。
                if args[0] as i64 == self.pid() as i64 || args[0] == 0 {
                    Ia64Result::Value(0)
                } else {
                    Ia64Result::Fail(errno::ESRCH)
                }
            }
            nr::SCHED_YIELD => Ia64Result::Value(0),
            nr::SCHED_GET_PRIORITY_MAX | nr::SCHED_GET_PRIORITY_MIN => {
                let (mx, mn) = match args[0] {
                    1 | 2 => (99, 1),
                    0 | 3 | 5 | 6 => (0, 0),
                    _ => return Ia64Result::Fail(errno::EINVAL),
                };
                Ia64Result::Value(if n == nr::SCHED_GET_PRIORITY_MAX {
                    mx
                } else {
                    mn
                })
            }
            nr::SCHED_GETPARAM => {
                if !self.put32(env, args[1], 0) {
                    return Ia64Result::Fail(errno::EFAULT);
                }
                Ia64Result::Value(0)
            }
            nr::SCHED_SETPARAM | nr::SCHED_SETSCHEDULER => Ia64Result::Value(0),
            nr::SCHED_GETSCHEDULER => Ia64Result::Value(0),
            nr::SCHED_RR_GET_INTERVAL => self.put_timespec(env, args[1], 0, 0).into(),
            nr::SCHED_GETAFFINITY => {
                // 1 CPU だけのマスク（bit0）を書く。戻り値は書いた
                // マスクのバイト数。
                let len = args[1].min(8);
                let mut img = [0u8; 8];
                img[0] = 1;
                if !self.write_bytes(env, args[2], &img[..len as usize]) {
                    return Ia64Result::Fail(errno::EFAULT);
                }
                Ia64Result::Value(len)
            }
            nr::SCHED_SETAFFINITY => Ia64Result::Value(0),
            nr::SET_ROBUST_LIST => Ia64Result::Value(0),
            nr::MADVISE
            | nr::READAHEAD
            | nr::FADVISE64
            | nr::FLOCK
            | nr::MSYNC
            | nr::MLOCK
            | nr::MLOCK2
            | nr::MUNLOCK
            | nr::MLOCKALL
            | nr::MUNLOCKALL
            | nr::SYNC
            | nr::VHANGUP => Ia64Result::Value(0),
            nr::FSYNC | nr::FDATASYNC => {
                let fd = args[0] as u32;
                match self.file_of(fd) {
                    Some(f) => match f.sync_all() {
                        Ok(()) => Ia64Result::Value(0),
                        Err(e) => Ia64Result::Fail(host_errno(e)),
                    },
                    None if fd < 3 && !self.std_closed[fd as usize] => Ia64Result::Value(0),
                    None => Ia64Result::Fail(errno::EBADF),
                }
            }
            nr::UMASK => {
                let old = self.umask;
                self.umask = (args[0] as u32) & 0o777;
                Ia64Result::Value(u64::from(old))
            }
            nr::PERSONALITY => Ia64Result::Value(0),
            nr::PRCTL => {
                // PR_SET_NAME=15 / PR_GET_NAME=16。
                match args[0] {
                    15 => {
                        let b = self
                            .read_bytes(env, args[1], 16)
                            .unwrap_or([0u8; 16].to_vec());
                        self.proc_name.copy_from_slice(&b[..16.min(b.len())]);
                        Ia64Result::Value(0)
                    }
                    16 => {
                        let name = self.proc_name;
                        if !self.write_bytes(env, args[1], &name) {
                            return Ia64Result::Fail(errno::EFAULT);
                        }
                        Ia64Result::Value(0)
                    }
                    _ => Ia64Result::Value(0),
                }
            }
            // poll/select/epoll 系は `wait` 正準層が名前ゲートで引き受ける。
            nr::GETITIMER => {
                if self.write_bytes(env, args[1], &[0u8; 32]) {
                    Ia64Result::Value(0)
                } else {
                    Ia64Result::Fail(errno::EFAULT)
                }
            }
            nr::GETRUSAGE => {
                if self.write_bytes(env, args[1], &[0u8; 144]) {
                    Ia64Result::Value(0)
                } else {
                    Ia64Result::Fail(errno::EFAULT)
                }
            }
            nr::CAPGET => {
                if self.write_bytes(env, args[1], &[0u8; 24]) {
                    Ia64Result::Value(0)
                } else {
                    Ia64Result::Fail(errno::EFAULT)
                }
            }
            nr::SENDFILE => self
                .sys_sendfile(env, args[0] as u32, args[1] as u32, args[2], args[3])
                .into(),
            nr::WAIT4 | nr::WAITID => Ia64Result::Fail(errno::ECHILD),
            nr::EXECVE
            | nr::EXECVEAT
            | nr::CLONE
            | nr::CLONE2
            | nr::PTRACE
            | nr::PIPE
            | nr::PIPE2 => Ia64Result::Unimpl,
            _ => Ia64Result::Unimpl,
        }
    }

    /// 戻り値規約: 成功は r8=値・r10=0、失敗は r8=errno・r10=-1。
    /// r8/r10 の NaT は落とす。
    /// Ref: SRC-LINUX-66 — kernel/entry.S（strace_error の
    /// 反転と r10 設定の規約）。
    pub(super) fn ret(b: &mut InterpBackend, r: Result<u64, u64>) {
        let (r8, r10) = match r {
            Ok(v) => (v, 0),
            Err(e) => (e, u64::MAX),
        };
        sem::gr_set(b, 8, r8);
        sem::nat_set(b, 8, false);
        sem::gr_set(b, 10, r10);
        sem::nat_set(b, 10, false);
    }

    /// r15 の番号と out0–out5 の引数を読んで dispatch し、
    /// r8/r10 に結果を書く。
    pub(super) fn syscall(&mut self, env: &mut BareEnv) -> TrapOutcome {
        let b = &mut env.backend;
        // 範囲検査は `n = r15 - NR_BASE` が 0..NR_SYSCALLS。epc
        // 入口の `tnat.nz p10` に倣い r15 が NaT なら EINVAL
        // （break 経路にも同じ近似を適用）。
        if sem::nat_get(b, 15) {
            Self::ret(b, Err(errno::EINVAL));
            return TrapOutcome::Handled;
        }
        let n = sem::gr_get(b, 15).wrapping_sub(NR_BASE);
        let a = [
            sem::out_get(b, 0),
            sem::out_get(b, 1),
            sem::out_get(b, 2),
            sem::out_get(b, 3),
            sem::out_get(b, 4),
            sem::out_get(b, 5),
        ];
        if trace() {
            let nm = name(n).unwrap_or("?");
            eprintln!("sys {n} {nm} a0={:#x} a1={:#x}", a[0], a[1]);
        }
        if n >= NR_SYSCALLS {
            Self::ret(&mut env.backend, Err(errno::ENOSYS));
            return TrapOutcome::Handled;
        }
        match self.dispatch(env, n, a) {
            Ia64Result::Value(v) => {
                Self::ret(&mut env.backend, Ok(v));
                TrapOutcome::Handled
            }
            Ia64Result::Fail(e) => {
                Self::ret(&mut env.backend, Err(e));
                TrapOutcome::Handled
            }
            Ia64Result::Exit(c) => TrapOutcome::Exit(c),
            Ia64Result::Unimpl => {
                let nm = name(n).unwrap_or("?");
                if !self.reported.contains(&n) {
                    self.reported.push(n);
                    eprintln!("ia64: 未実装の syscall {n}（{nm}）");
                }
                Self::ret(&mut env.backend, Err(errno::ENOSYS));
                TrapOutcome::Handled
            }
        }
    }
}
