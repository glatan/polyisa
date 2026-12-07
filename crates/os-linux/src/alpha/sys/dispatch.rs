// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Alpha Linux のシステムコール番号ディスパッチである。

use polyisa_engine::bare::BareEnv;

use super::{AlphaResult, Linux, host_errno, set_reg};
use crate::alpha::{AT_FDCWD, errno, nr, oflag};

impl Linux {
    /// 番号で振り分ける。戻り値は (v0, a3) の組または終了。
    pub(super) fn dispatch(&mut self, env: &mut BareEnv, n: u64) -> AlphaResult {
        let args: [u64; 6] = std::array::from_fn(|i| self.arg(env, i));
        if let Some(name) = crate::alpha::name(n)
            && crate::sock::NAMES.contains(&name)
        {
            return self.sock_call(env, name, &args);
        }
        if let Some(name) = crate::alpha::name(n)
            && crate::wait::NAMES.contains(&name)
        {
            return self.wait_call(env, name, &args);
        }
        match n {
            nr::EXIT | nr::EXIT_GROUP => AlphaResult::Exit((args[0] & 0xff) as u32),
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
            nr::RENAMEAT => self
                .sys_path_op2(
                    env,
                    args[0] as i64,
                    args[1],
                    args[2] as i64,
                    args[3],
                    |a, b| std::fs::rename(a, b),
                )
                .into(),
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
                    (Ok(t), Ok(l)) => {
                        let lh = self.host_path_at(dirfd, &l);
                        match lh {
                            Ok(lh) => polyisa_host::symlink(&String::from_utf8_lossy(&t), &lh)
                                .map(|_| 0u64)
                                .map_err(host_errno)
                                .into(),
                            Err(e) => AlphaResult::Fail(e),
                        }
                    }
                    (Err(e), _) | (_, Err(e)) => AlphaResult::Fail(e),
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
                    None => AlphaResult::Fail(errno::EBADF),
                }
            }
            nr::CHOWN | nr::FCHOWNAT | nr::FCHOWN => AlphaResult::Value(0),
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
                None => AlphaResult::Fail(errno::EBADF),
            },
            nr::MKNOD | nr::MKNODAT => {
                // 通常ファイルのみ。FIFO/デバイスは EPERM。
                let mode = args[if n == nr::MKNOD { 1 } else { 2 }] as u32;
                if mode & 0o170000 != 0 && mode & 0o170000 != 0o100000 {
                    AlphaResult::Fail(errno::EPERM)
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
                // dup3 の flags は O_CLOEXEC(0x200000) のみ許可。
                if args[2] != 0 && args[2] & !oflag::CLOEXEC as u64 != 0 {
                    AlphaResult::Fail(errno::EINVAL)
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
            nr::MMAP => self.sys_mmap(env, &args).into(),
            nr::MUNMAP => self.sys_munmap(env, args[0], args[1]).into(),
            nr::MPROTECT => self
                .sys_mprotect(env, args[0], args[1], args[2] as u32)
                .into(),
            nr::MINCORE => self.sys_mincore(env, args[0], args[1], args[2]).into(),
            nr::STAT => self
                .sys_stat(env, AT_FDCWD, args[0], args[1], false, false, false)
                .into(),
            nr::LSTAT => self
                .sys_stat(env, AT_FDCWD, args[0], args[1], true, false, false)
                .into(),
            nr::FSTAT => self.sys_fstat(env, args[0] as u32, args[1], false).into(),
            nr::STAT64 => self
                .sys_stat(env, AT_FDCWD, args[0], args[1], false, true, false)
                .into(),
            nr::LSTAT64 => self
                .sys_stat(env, AT_FDCWD, args[0], args[1], true, true, false)
                .into(),
            nr::FSTAT64 => self.sys_fstat(env, args[0] as u32, args[1], true).into(),
            // AT_SYMLINK_NOFOLLOW=0x100、AT_EMPTY_PATH=0x1000。
            nr::FSTATAT64 => self
                .sys_stat(
                    env,
                    args[0] as i64,
                    args[1],
                    args[2],
                    args[3] & 0x100 != 0,
                    true,
                    args[3] & 0x1000 != 0,
                )
                .into(),
            nr::ACCESS => self.sys_access(env, AT_FDCWD, args[0], args[1]).into(),
            nr::FACCESSAT => self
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
            nr::STATFS => self
                .sys_statfs(env, args[1], false, args[0], true, 96)
                .into(),
            nr::FSTATFS => self
                .sys_statfs(env, args[1], false, args[0], false, 96)
                .into(),
            // statfs64(path, sz, buf) / fstatfs64(fd, sz, buf) は3引数で、
            // 書き込みは呼び出し側が宣言する sz バイトまでに制限する
            // （超えて書くと呼び出し側のスタックを壊す）。
            nr::STATFS64 => self
                .sys_statfs(env, args[2], true, args[0], true, args[1])
                .into(),
            nr::FSTATFS64 => self
                .sys_statfs(env, args[2], true, args[0], false, args[1])
                .into(),
            nr::GETRLIMIT => self.put_rlimit(env, args[1], args[0]).into(),
            nr::PRLIMIT64 => {
                if args[3] != 0 {
                    self.put_rlimit(env, args[3], args[1]).into()
                } else {
                    AlphaResult::Value(0)
                }
            }
            nr::SETRLIMIT => AlphaResult::Value(0),
            nr::UNAME => self.sys_uname(env, args[0]).into(),
            nr::SYSINFO => self.sys_sysinfo(env, args[0]).into(),
            nr::TIMES => self.sys_times(env, args[0]).into(),
            nr::GETTIMEOFDAY => self.sys_gettimeofday(env, args[0], args[1]).into(),
            nr::OSF_GETTIMEOFDAY => self.sys_osf_gettimeofday(env, args[0], args[1]).into(),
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
            nr::GETPAGESIZE => AlphaResult::Value(self.sys_getpagesize()),
            // getxpid/getxuid/getxgid は第2戻り値を a4($20) に書く
            // （ppid/euid/egid を返す Alpha 固有の syscall ABI）。
            // Ref: SRC-LINUX (arch/alpha/kernel/sys_alpha.c —
            //      getxpid/getxuid/getxgid は第2値を a4 に返す)。
            nr::GETXPID => {
                set_reg(env, 20, 1); // a4 = ppid
                AlphaResult::Value(self.pid())
            }
            nr::GETXUID => {
                set_reg(env, 20, 0); // a4 = euid
                AlphaResult::Value(0)
            }
            nr::GETXGID => {
                set_reg(env, 20, 0); // a4 = egid
                AlphaResult::Value(0)
            }
            nr::GETTID | nr::SET_TID_ADDRESS => AlphaResult::Value(self.pid()),
            nr::GETPPID => AlphaResult::Value(1),
            nr::GETEUID | nr::GETEGID => AlphaResult::Value(0),
            nr::GETRESUID | nr::GETRESGID => {
                // ruid/euid/suid = 0 を3個書く。
                for &a in args.iter().take(3) {
                    if a != 0 && !self.put32(env, a, 0) {
                        return AlphaResult::Fail(errno::EFAULT);
                    }
                }
                AlphaResult::Value(0)
            }
            nr::GETPGRP | nr::GETPGID | nr::GETSID => AlphaResult::Value(self.pid()),
            nr::GETGROUPS => AlphaResult::Value(0),
            nr::SETPGID
            | nr::SETGID
            | nr::SETUID
            | nr::SETREUID
            | nr::SETREGID
            | nr::SETRESUID
            | nr::SETRESGID
            | nr::SETFSUID
            | nr::SETFSGID
            | nr::SETSID
            | nr::SETITIMER
            | nr::CAPSET => AlphaResult::Value(0),
            nr::FCHDIR => {
                // fd のディレクトリへ chdir する（ファイルなら ENOTDIR）。
                match self.fds.path_of(args[0] as u32).map(str::to_string) {
                    Some(p) => match polyisa_host::stat(&p) {
                        Ok(m) if m.mode & 0o170000 == 0o040000 => {
                            self.cwd = p;
                            AlphaResult::Value(0)
                        }
                        Ok(_) => AlphaResult::Fail(errno::ENOTDIR),
                        Err(e) => AlphaResult::Fail(host_errno(e)),
                    },
                    None => AlphaResult::Fail(errno::EBADF),
                }
            }
            nr::GETHOSTNAME => self.sys_gethostname(env, args[0], args[1]).into(),
            nr::GETDTABLESIZE => AlphaResult::Value(1024),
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
            // osf_sigaction(sig, act, oact) は3引数で sigsetsize を
            // 取らない（rt 版と混同すると常に EINVAL になる）。
            // oact には {handler u64, mask u32, flags u32} = 16B を書く。
            // Ref: SRC-LINUX (7.3) — osf_sigaction。
            nr::SIGACTION => {
                if args[2] != 0 && !self.write_bytes(env, args[2], &[0u8; 16]) {
                    return AlphaResult::Fail(errno::EFAULT);
                }
                AlphaResult::Value(0)
            }
            nr::RT_SIGPROCMASK => self
                .sys_rt_sigprocmask(env, args[0], args[1], args[2], args[3])
                .into(),
            nr::RT_SIGPENDING | nr::SIGPENDING => {
                if self.put64(env, args[0], self.sig_mask) {
                    AlphaResult::Value(0)
                } else {
                    AlphaResult::Fail(errno::EFAULT)
                }
            }
            nr::SIGALTSTACK => {
                // ss 指定時はポインタの読み取り可能性を検査する。
                if args[0] != 0 && self.read_u(env, args[0]).is_none() {
                    return AlphaResult::Fail(errno::EFAULT);
                }
                // old に {sp:0, flags:SS_DISABLE, size:0} を書く。
                if args[1] != 0
                    && (!self.put64(env, args[1], 0)
                        || !self.put32(env, args[1] + 8, 2)
                        || !self.put64(env, args[1] + 16, 0))
                {
                    return AlphaResult::Fail(errno::EFAULT);
                }
                AlphaResult::Value(0)
            }
            nr::SIGSUSPEND | nr::RT_SIGSUSPEND => AlphaResult::Fail(errno::EINTR),
            nr::RT_SIGRETURN => AlphaResult::Unimpl,
            // kill 系: 単一プロセスなので自分自身（pid=1 / pid0=自身の
            // グループ / tid=1）への送信は成功、他は ESRCH。
            nr::KILL => {
                if args[0] as i64 == self.pid() as i64 || args[0] == 0 {
                    AlphaResult::Value(0)
                } else {
                    AlphaResult::Fail(errno::ESRCH)
                }
            }
            nr::TKILL => {
                if args[0] == self.pid() {
                    AlphaResult::Value(0)
                } else {
                    AlphaResult::Fail(errno::ESRCH)
                }
            }
            nr::TGKILL => {
                if args[0] == self.pid() && args[1] == self.pid() {
                    AlphaResult::Value(0)
                } else {
                    AlphaResult::Fail(errno::ESRCH)
                }
            }
            nr::SCHED_YIELD => AlphaResult::Value(0),
            // SCHED_OTHER=0, FIFO=1, RR=2, BATCH=3, IDLE=5, DEADLINE=6。
            nr::SCHED_GET_PRIORITY_MAX | nr::SCHED_GET_PRIORITY_MIN => {
                let (mx, mn) = match args[0] {
                    1 | 2 => (99, 1),
                    0 | 3 | 5 | 6 => (0, 0),
                    _ => return AlphaResult::Fail(errno::EINVAL),
                };
                AlphaResult::Value(if n == nr::SCHED_GET_PRIORITY_MAX {
                    mx
                } else {
                    mn
                })
            }
            nr::SCHED_GETPARAM => {
                // param.sched_priority(u32) に 0 を書く。
                if !self.put32(env, args[1], 0) {
                    return AlphaResult::Fail(errno::EFAULT);
                }
                AlphaResult::Value(0)
            }
            nr::SCHED_SETPARAM | nr::SCHED_SETSCHEDULER => AlphaResult::Value(0),
            nr::SCHED_GETSCHEDULER => AlphaResult::Value(0), // SCHED_OTHER
            nr::SCHED_RR_GET_INTERVAL => self.put_timespec(env, args[1], 0, 0).into(),
            nr::SET_ROBUST_LIST | nr::GET_ROBUST_LIST => AlphaResult::Value(0),
            nr::OSF_GETSYSINFO | nr::OSF_SETSYSINFO => AlphaResult::Value(0),
            nr::OSF_SET_PROGRAM_ATTRIBUTES => {
                AlphaResult::Value(self.sys_set_program_attributes(env, args[2], args[3]))
            }
            nr::MADVISE
            | nr::READAHEAD
            | nr::FADVISE64
            | nr::MLOCK
            | nr::MUNLOCK
            | nr::MLOCKALL
            | nr::MUNLOCKALL
            | nr::SYNC => AlphaResult::Value(0),
            nr::FSYNC | nr::FDATASYNC => {
                let fd = args[0] as u32;
                match self.file_of(fd) {
                    Some(f) => match f.sync_all() {
                        Ok(()) => AlphaResult::Value(0),
                        Err(e) => AlphaResult::Fail(host_errno(e)),
                    },
                    // 未差し替えの標準入出力は同期対象なしで成功。
                    None if fd < 3 && !self.std_closed[fd as usize] => AlphaResult::Value(0),
                    None => AlphaResult::Fail(errno::EBADF),
                }
            }
            nr::UMASK => {
                let old = self.umask;
                self.umask = (args[0] as u32) & 0o777;
                AlphaResult::Value(u64::from(old))
            }
            nr::PERSONALITY => AlphaResult::Value(0),
            nr::PRCTL => {
                // PR_GET_NAME=16: comm を buf へ 16B 書く。それ以外は 0。
                if args[0] == 16 {
                    let name = self.proc_name;
                    if !self.write_bytes(env, args[1], &name) {
                        return AlphaResult::Fail(errno::EFAULT);
                    }
                }
                AlphaResult::Value(0)
            }
            // poll/select/epoll 系は `wait` 正準層が名前ゲートで引き受ける。
            nr::GETITIMER => {
                if self.write_bytes(env, args[1], &[0u8; 32]) {
                    AlphaResult::Value(0)
                } else {
                    AlphaResult::Fail(errno::EFAULT)
                }
            }
            nr::GETRUSAGE => {
                if self.write_bytes(env, args[1], &[0u8; 144]) {
                    AlphaResult::Value(0)
                } else {
                    AlphaResult::Fail(errno::EFAULT)
                }
            }
            nr::CAPGET => {
                if self.write_bytes(env, args[1], &[0u8; 24]) {
                    AlphaResult::Value(0)
                } else {
                    AlphaResult::Fail(errno::EFAULT)
                }
            }
            nr::IOPRIO_SET | nr::IOPRIO_GET => AlphaResult::Value(0),
            nr::SENDFILE => self
                .sys_sendfile(env, args[0] as u32, args[1] as u32, args[2], args[3])
                .into(),
            nr::WAIT4 | nr::WAITID => AlphaResult::Fail(errno::ECHILD),
            nr::FORK | nr::VFORK | nr::CLONE | nr::EXECVE | nr::PTRACE => AlphaResult::Unimpl,
            nr::STATX => AlphaResult::Unimpl,
            _ => AlphaResult::Unimpl,
        }
    }
}
