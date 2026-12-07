// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC Linux の通常システムコール番号ディスパッチである。

use polyisa_engine::bare::BareEnv;

use super::{AT_FDCWD, Disp, Linux, bad, fail, host_errno, ok, res};
use crate::TrapOutcome;
use crate::parisc::{at, errno, nr, oflag, sig};

impl Linux {
    /// 通常 syscall（code=0x100）のディスパッチ。
    // Ref: SRC-LINUX (7.3) — syscall 規約（r20=nr, r26..r21=args, r28=ret）。
    fn dispatch(&mut self, env: &mut BareEnv, n: u64, args: &[u64; 6]) -> Disp {
        if let Some(name) = crate::parisc::name(n)
            && crate::sock::NAMES.contains(&name)
        {
            return self.sock_call(env, name, args);
        }
        if let Some(name) = crate::parisc::name(n)
            && crate::wait::NAMES.contains(&name)
        {
            return self.wait_call(env, name, args);
        }
        match n {
            nr::EXIT | nr::EXIT_GROUP => Disp::Exit((args[0] & 0xff) as u32),
            nr::READ => res(self.sys_read(env, args[0] as u32, args[1], args[2])),
            nr::WRITE => res(self.sys_write(env, args[0] as u32, args[1], args[2])),
            nr::READV => res(self.sys_readv(env, args[0] as u32, args[1], args[2])),
            nr::WRITEV => res(self.sys_writev(env, args[0] as u32, args[1], args[2])),
            // hppa は 64 ビット引数が (hi, lo) の語対（generic の
            // lo, hi ではない）。pread64(fd, buf, count, hi, lo)。
            nr::PREAD64 => res(self.sys_pread64(
                env,
                args[0] as u32,
                args[1],
                args[2],
                (args[3] << 32) | args[4],
            )),
            nr::PWRITE64 => res(self.sys_pwrite64(
                env,
                args[0] as u32,
                args[1],
                args[2],
                (args[3] << 32) | args[4],
            )),
            nr::LSEEK => res(self.sys_lseek(
                env,
                args[0] as u32,
                args[1] as u32 as i32 as i64,
                args[2],
            )),
            nr::_LLSEEK => res(self.sys_llseek(
                env,
                args[0] as u32,
                args[1],
                args[2],
                args[3],
                args[4],
            )),
            nr::SENDFILE => res(self.sys_sendfile(
                env,
                args[0] as u32,
                args[1] as u32,
                args[2],
                args[3],
                false,
            )),
            nr::SENDFILE64 => res(self.sys_sendfile(
                env,
                args[0] as u32,
                args[1] as u32,
                args[2],
                args[3],
                true,
            )),
            nr::CLOSE => res(self.sys_close(env, args[0] as u32)),
            nr::OPEN => res(self.sys_open(env, AT_FDCWD, args[0], args[1] as u32, args[2] as u32)),
            nr::CREAT => res(self.sys_open(
                env,
                AT_FDCWD,
                args[0],
                (oflag::CREAT | oflag::TRUNC | 1) as u32, // O_WRONLY|O_CREAT|O_TRUNC
                args[1] as u32,
            )),
            nr::OPENAT => res(self.sys_open(
                env,
                args[0] as u32 as i32 as i64,
                args[1],
                args[2] as u32,
                args[3] as u32,
            )),
            nr::MKDIR | nr::MKDIRAT => {
                let (d, p, mode) = if n == nr::MKDIR {
                    (AT_FDCWD, args[0], args[1] as u32)
                } else {
                    (args[0] as u32 as i32 as i64, args[1], args[2] as u32)
                };
                let perm = mode & !self.umask;
                res(self.sys_path_op(env, d, p, |p| {
                    std::fs::create_dir(p).and_then(|_| polyisa_host::chmod(p, perm))
                }))
            }
            nr::RMDIR => res(self.sys_path_op(env, AT_FDCWD, args[0], |p| {
                std::fs::remove_dir(p)
            })),
            nr::UNLINK => res(self.sys_path_op(env, AT_FDCWD, args[0], |p| {
                std::fs::remove_file(p)
            })),
            nr::UNLINKAT => {
                let dir = args[2] & at::REMOVEDIR != 0;
                res(self.sys_path_op(env, args[0] as u32 as i32 as i64, args[1], |p| {
                    if dir {
                        std::fs::remove_dir(p)
                    } else {
                        std::fs::remove_file(p)
                    }
                }))
            }
            nr::RENAME => res(self.sys_path_op2(env, AT_FDCWD, args[0], AT_FDCWD, args[1], |a, b| {
                std::fs::rename(a, b)
            })),
            nr::RENAMEAT => res(self.sys_path_op2(
                env,
                args[0] as u32 as i32 as i64,
                args[1],
                args[2] as u32 as i32 as i64,
                args[3],
                |a, b| std::fs::rename(a, b),
            )),
            nr::LINK => res(self.sys_path_op2(env, AT_FDCWD, args[0], AT_FDCWD, args[1], |a, b| {
                std::fs::hard_link(a, b)
            })),
            nr::LINKAT => res(self.sys_path_op2(
                env,
                args[0] as u32 as i32 as i64,
                args[1],
                args[2] as u32 as i32 as i64,
                args[3],
                |a, b| std::fs::hard_link(a, b),
            )),
            nr::SYMLINK | nr::SYMLINKAT => {
                let (dirfd, old_p, new_p) = if n == nr::SYMLINK {
                    (AT_FDCWD, args[0], args[1])
                } else {
                    (args[1] as u32 as i32 as i64, args[0], args[2])
                };
                let target = self.read_cstr(env, old_p);
                let link = self.read_cstr(env, new_p);
                match (target, link) {
                    (Ok(t), Ok(l)) => match self.host_path_at(dirfd, &l) {
                        Ok(lh) => res(polyisa_host::symlink(&String::from_utf8_lossy(&t), &lh)
                            .map(|_| 0u64)
                            .map_err(host_errno)),
                        Err(e) => bad(e),
                    },
                    (Err(e), _) | (_, Err(e)) => bad(e),
                }
            }
            nr::CHMOD => res(self.sys_chmod(env, AT_FDCWD, args[0], args[1] as u32)),
            nr::FCHMODAT => res(self.sys_chmod(
                env,
                args[0] as u32 as i32 as i64,
                args[1],
                args[2] as u32,
            )),
            nr::FCHMOD => {
                let path = self.fds.path_of(args[0] as u32).map(str::to_string);
                match path {
                    Some(p) => res(polyisa_host::chmod(&p, args[1] as u32)
                        .map(|_| 0u64)
                        .map_err(host_errno)),
                    None => bad(errno::EBADF),
                }
            }
            // chown-family: 所有者変更は単一 root 模型で
            // no-op だが、カーネルが chown_common で lookup するのと
            // 同じく対象の存在を検査する（パスは ENOENT、fd は EBADF）。
            nr::CHOWN => res(self.sys_path_op(env, AT_FDCWD, args[0], |p| {
                polyisa_host::stat(p).map(|_| ())
            })),
            nr::LCHOWN => res(self.sys_path_op(env, AT_FDCWD, args[0], |p| {
                polyisa_host::lstat(p).map(|_| ())
            })),
            nr::FCHOWNAT => {
                // fchownat(dirfd, path, uid, gid, flags)。対象があれば ok。
                res(self.sys_path_op(env, args[0] as u32 as i32 as i64, args[1], |p| {
                    polyisa_host::stat(p).map(|_| ())
                }))
            }
            nr::FCHOWN => {
                if self.fd_open(args[0] as u32) {
                    ok(0)
                } else {
                    bad(errno::EBADF)
                }
            }
            nr::TRUNCATE => {
                let len = args[1] as u32 as i32 as i64;
                res(self.sys_path_op(env, AT_FDCWD, args[0], |p| {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(p)
                        .and_then(|f| f.set_len(len.max(0) as u64))
                }))
            }
            nr::TRUNCATE64 => {
                let len = ((args[1] as i64) << 32) | args[2] as i64;
                res(self.sys_path_op(env, AT_FDCWD, args[0], |p| {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(p)
                        .and_then(|f| f.set_len(len.max(0) as u64))
                }))
            }
            nr::FTRUNCATE => {
                let len = args[1] as u32 as i32 as i64;
                match self.file_of(args[0] as u32) {
                    Some(f) => res(f.set_len(len.max(0) as u64).map(|_| 0u64).map_err(host_errno)),
                    None => bad(errno::EBADF),
                }
            }
            nr::FTRUNCATE64 => {
                let len = ((args[1] as i64) << 32) | args[2] as i64;
                match self.file_of(args[0] as u32) {
                    Some(f) => res(f.set_len(len.max(0) as u64).map(|_| 0u64).map_err(host_errno)),
                    None => bad(errno::EBADF),
                }
            }
            nr::MKNOD | nr::MKNODAT => {
                // mknod: (path, mode, dev) — dev は u64 で hi=args[2]。
                // mknodat: (dirfd, path, mode, dev) — dev u64 hi=3。
                let (d, p, mode, dev) = if n == nr::MKNOD {
                    (
                        AT_FDCWD,
                        args[0],
                        args[1] as u32,
                        (args[2] << 32) | args[3],
                    )
                } else {
                    (
                        args[0] as u32 as i32 as i64,
                        args[1],
                        args[2] as u32,
                        (args[3] << 32) | args[4],
                    )
                };
                res(self.sys_mknod(env, d, p, mode, dev))
            }
            nr::DUP => res(self.sys_dup(env, args[0] as u32, None, false, false)),
            nr::DUP2 => res(self.sys_dup(env, args[0] as u32, Some(args[1] as u32), false, false)),
            nr::DUP3 => {
                if args[2] != 0 && args[2] & !(oflag::CLOEXEC) != 0 {
                    bad(errno::EINVAL)
                } else {
                    res(self.sys_dup(
                        env,
                        args[0] as u32,
                        Some(args[1] as u32),
                        true,
                        args[2] & oflag::CLOEXEC != 0,
                    ))
                }
            }
            nr::FCNTL | nr::FCNTL64 => {
                res(self.sys_fcntl(env, args[0] as u32, args[1] as u32, args[2]))
            }
            nr::IOCTL => res(self.sys_ioctl(env, args[0] as u32, args[1], args[2])),
            nr::BRK => ok(self.sys_brk(env, args[0])),
            nr::MMAP => res(self.sys_mmap(env, args, false)),
            nr::MMAP2 => res(self.sys_mmap(env, args, true)),
            nr::MUNMAP => res(self.sys_munmap(env, args[0], args[1])),
            nr::MPROTECT => res(self.sys_mprotect(env, args[0], args[1], args[2] as u32)),
            nr::MINCORE => res(self.sys_mincore(env, args[0], args[1], args[2])),
            nr::MREMAP => bad(errno::ENOMEM), // 移動は非対応（ENOMEM で退避）
            nr::STAT => res(self.sys_stat(env, AT_FDCWD, args[0], args[1], false, false, false)),
            nr::LSTAT => res(self.sys_stat(env, AT_FDCWD, args[0], args[1], true, false, false)),
            nr::FSTAT => res(self.sys_fstat(env, args[0] as u32, args[1], false)),
            nr::STAT64 => res(self.sys_stat(env, AT_FDCWD, args[0], args[1], false, true, false)),
            nr::LSTAT64 => res(self.sys_stat(env, AT_FDCWD, args[0], args[1], true, true, false)),
            nr::FSTAT64 => res(self.sys_fstat(env, args[0] as u32, args[1], true)),
            // AT_SYMLINK_NOFOLLOW=0x100、AT_EMPTY_PATH=0x1000。
            nr::FSTATAT64 => res(self.sys_stat(
                env,
                args[0] as u32 as i32 as i64,
                args[1],
                args[2],
                args[3] & at::SYMLINK_NOFOLLOW != 0,
                true,
                args[3] & at::EMPTY_PATH != 0,
            )),
            nr::STATX => res(self.sys_statx(
                env,
                args[0] as u32 as i32 as i64,
                args[1],
                args[2],
                args[4],
            )),
            nr::ACCESS => res(self.sys_access(env, AT_FDCWD, args[0], args[1], 0)),
            nr::FACCESSAT => res(self.sys_access(
                env,
                args[0] as u32 as i32 as i64,
                args[1],
                args[2],
                0,
            )),
            // faccessat2(dirfd, path, mode, flags) — 第4引数 flags。
            nr::FACCESSAT2 => res(self.sys_access(
                env,
                args[0] as u32 as i32 as i64,
                args[1],
                args[2],
                args[3],
            )),
            nr::READLINK => res(self.sys_readlink(env, AT_FDCWD, args[0], args[1], args[2])),
            nr::READLINKAT => res(self.sys_readlink(
                env,
                args[0] as u32 as i32 as i64,
                args[1],
                args[2],
                args[3],
            )),
            nr::GETDENTS64 => res(self.sys_getdents64(env, args[0] as u32, args[1], args[2])),
            nr::GETCWD => res(self.sys_getcwd(env, args[0], args[1])),
            nr::CHDIR => res(self.sys_chdir(env, args[0])),
            nr::FCHDIR => {
                match self.fds.path_of(args[0] as u32).map(str::to_string) {
                    Some(p) => match polyisa_host::stat(&p) {
                        Ok(m) if m.mode & 0o170000 == 0o040000 => {
                            self.cwd = p;
                            ok(0)
                        }
                        Ok(_) => bad(errno::ENOTDIR),
                        Err(e) => bad(host_errno(e)),
                    },
                    None => bad(errno::EBADF),
                }
            }
            nr::STATFS => res(self.sys_statfs(env, args[1], false, args[0], true, 64)),
            nr::FSTATFS => res(self.sys_statfs(env, args[1], false, args[0], false, 64)),
            nr::STATFS64 => res(self.sys_statfs(env, args[2], true, args[0], true, args[1])),
            nr::FSTATFS64 => res(self.sys_statfs(env, args[2], true, args[0], false, args[1])),
            nr::GETRLIMIT => res(self.sys_getrlimit(env, args[1], args[0])),
            nr::SETRLIMIT => {
                // resource >= RLIM_NLIMITS は EINVAL。
                if args[0] >= res::NLIMITS {
                    bad(errno::EINVAL)
                } else {
                    ok(0)
                }
            }
            nr::PRLIMIT64 => {
                // resource >= RLIM_NLIMITS は EINVAL。
                if args[1] >= res::NLIMITS {
                    bad(errno::EINVAL)
                } else if args[3] != 0 {
                    res(self.sys_prlimit64(env, args[3], args[1]))
                } else {
                    ok(0)
                }
            }
            nr::GETRUSAGE => {
                // rusage = timeval{u32×2}×2 + long u32×14 = 72B。
                if self.write_bytes(env, args[1], &[0u8; 72]) {
                    ok(0)
                } else {
                    bad(errno::EFAULT)
                }
            }
            nr::GETITIMER => {
                // itimerval = {interval,value}×{sec,usec u32} = 16B。
                if self.write_bytes(env, args[1], &[0u8; 16]) {
                    ok(0)
                } else {
                    bad(errno::EFAULT)
                }
            }
            nr::SETITIMER => ok(0),
            nr::UNAME => res(self.sys_uname(env, args[0])),
            nr::SYSINFO => res(self.sys_sysinfo(env, args[0])),
            nr::TIMES => res(self.sys_times(env, args[0])),
            nr::TIME => {
                let secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                if args[0] != 0 && !self.put32(env, args[0], secs as u32) {
                    return bad(errno::EFAULT);
                }
                ok(secs)
            }
            nr::GETTIMEOFDAY => res(self.sys_gettimeofday(env, args[0], args[1])),
            nr::CLOCK_GETTIME => res(self.sys_clock_gettime(env, args[0], args[1])),
            nr::CLOCK_GETTIME64 => res(self.sys_clock_gettime64(env, args[0], args[1])),
            nr::CLOCK_GETRES => res(self.put_timespec(env, args[1], 0, 1)),
            nr::CLOCK_GETRES_TIME64 => res(self.put_timespec64(env, args[1], 0, 1)),
            nr::NANOSLEEP => res(self.sys_nanosleep(env, args[0], args[1], false)),
            nr::CLOCK_NANOSLEEP => res(self.sys_nanosleep(env, args[2], args[3], false)),
            nr::CLOCK_NANOSLEEP_TIME64 => res(self.sys_nanosleep(env, args[2], args[3], true)),
            nr::GETRANDOM => res(self.sys_getrandom(env, args[0], args[1])),
            nr::GETTID | nr::SET_TID_ADDRESS => ok(self.pid()),
            nr::GETPID => ok(self.pid()),
            nr::GETPPID => ok(1),
            nr::GETUID | nr::GETEUID | nr::GETGID | nr::GETEGID => ok(0),
            nr::GETRESUID | nr::GETRESGID => {
                for &a in args.iter().take(3) {
                    if a != 0 && !self.put32(env, a, 0) {
                        return bad(errno::EFAULT);
                    }
                }
                ok(0)
            }
            nr::GETPGRP | nr::GETPGID | nr::GETSID => ok(self.pid()),
            nr::GETGROUPS => ok(0),
            nr::SETPGID
            | nr::SETGID
            | nr::SETUID
            | nr::SETREUID
            | nr::SETREGID
            | nr::SETRESUID
            | nr::SETRESGID
            | nr::SETFSUID
            | nr::SETFSGID
            | nr::SETGROUPS
            | nr::SETSID
            | nr::CAPSET => ok(0),
            nr::CAPGET => res(self.sys_capget(env, args[0], args[1])),
            nr::UTIMES => res(self.sys_utimens(env, AT_FDCWD, args[0], args[1], 0, true, false)),
            nr::FUTIMESAT => res(self.sys_utimens(
                env,
                args[0] as u32 as i32 as i64,
                args[1],
                args[2],
                0,
                true,
                false,
            )),
            // utimensat(dirfd, path, times, flags)。hppa は utimensat の
            // 第4引数 flags を取る（compat_utimensat）。
            nr::UTIMENSAT => res(self.sys_utimens(
                env,
                args[0] as u32 as i32 as i64,
                args[1],
                args[2],
                args[3],
                false,
                false,
            )),
            nr::UTIMENSAT_TIME64 => res(self.sys_utimens(
                env,
                args[0] as u32 as i32 as i64,
                args[1],
                args[2],
                args[3],
                false,
                true,
            )),
            nr::UTIME => res(self.sys_utime(env, args[0], args[1])),
            nr::GETCPU => res(self.sys_getcpu(env, args[0], args[1])),
            nr::RT_SIGACTION => res(self.sys_rt_sigaction(env, args[1], args[2], args[3])),
            nr::RT_SIGPROCMASK => res(self.sys_rt_sigprocmask(
                env, args[0], args[1], args[2], args[3],
            )),
            nr::SIGPROCMASK => res(self.sys_sigprocmask(env, args[0], args[1], args[2])),
            // 単一プロセス・配送なし模型では pending
            // は常に空。blocked マスク（sig_mask）ではなく pending
            // sigset を返す。
            nr::RT_SIGPENDING => {
                if args[1] != 8 {
                    bad(errno::EINVAL)
                } else if self.put64(env, args[0], 0) {
                    ok(0)
                } else {
                    bad(errno::EFAULT)
                }
            }
            nr::SIGPENDING => {
                if self.put32(env, args[0], 0) {
                    ok(0)
                } else {
                    bad(errno::EFAULT)
                }
            }
            nr::SGETMASK => ok(self.sig_mask),
            nr::SSETMASK => {
                let old = self.sig_mask;
                self.sig_mask =
                    args[0] & 0xffff_ffff & !(sig::bit(sig::KILL) | sig::bit(sig::STOP));
                ok(old)
            }
            nr::SIGNAL => ok(0), // 旧ハンドラ=SIG_DFL
            nr::SIGALTSTACK => {
                // ss 指定時はポインタの読み取り可能性を検査する。
                if args[0] != 0 && self.get32(env, args[0]).is_none() {
                    return bad(errno::EFAULT);
                }
                // old stack_t = {sp u32, flags i32, size u32} = 12B。
                if args[1] != 0
                    && (!self.put32(env, args[1], 0)
                        || !self.put32(env, args[1] + 4, 2)
                        || !self.put32(env, args[1] + 8, 0))
                {
                    return bad(errno::EFAULT);
                }
                ok(0)
            }
            nr::RT_SIGSUSPEND | nr::PAUSE => bad(errno::EINTR),
            nr::RT_SIGTIMEDWAIT | nr::RT_SIGQUEUEINFO | nr::RT_TGSIGQUEUEINFO => ok(0),
            nr::KILL => {
                if args[0] as i64 == self.pid() as i64 || args[0] == 0 {
                    ok(0)
                } else {
                    bad(errno::ESRCH)
                }
            }
            nr::TKILL => {
                if args[0] == self.pid() {
                    ok(0)
                } else {
                    bad(errno::ESRCH)
                }
            }
            nr::TGKILL => {
                if args[0] == self.pid() && args[1] == self.pid() {
                    ok(0)
                } else {
                    bad(errno::ESRCH)
                }
            }
            nr::SCHED_YIELD => ok(0),
            // SCHED_OTHER=0, FIFO=1, RR=2, BATCH=3, IDLE=5, DEADLINE=6。
            nr::SCHED_GET_PRIORITY_MAX | nr::SCHED_GET_PRIORITY_MIN => {
                let (mx, mn) = match args[0] {
                    1 | 2 => (99, 1),
                    0 | 3 | 5 | 6 => (0, 0),
                    _ => return bad(errno::EINVAL),
                };
                ok(if n == nr::SCHED_GET_PRIORITY_MAX { mx } else { mn })
            }
            nr::SCHED_GETPARAM => {
                if !self.put32(env, args[1], 0) {
                    return bad(errno::EFAULT);
                }
                ok(0)
            }
            nr::SCHED_SETPARAM | nr::SCHED_SETSCHEDULER => ok(0),
            nr::SCHED_GETSCHEDULER => ok(0), // SCHED_OTHER
            nr::SCHED_RR_GET_INTERVAL => res(self.put_timespec(env, args[1], 0, 0)),
            nr::SCHED_RR_GET_INTERVAL_TIME64 => res(self.put_timespec64(env, args[1], 0, 0)),
            nr::SCHED_SETAFFINITY => ok(0),
            nr::SCHED_GETAFFINITY => {
                // cpu0 だけ立った mask を cpusetsize バイト書く。
                let size = args[1] as usize;
                let mask = args[2];
                if mask == 0 || size == 0 {
                    bad(errno::EINVAL)
                } else {
                    let mut m = vec![0u8; size.min(1024)];
                    m[0] = 1;
                    if self.write_bytes(env, mask, &m) {
                        ok(0)
                    } else {
                        bad(errno::EFAULT)
                    }
                }
            }
            nr::SET_ROBUST_LIST | nr::GET_ROBUST_LIST => ok(0),
            nr::MADVISE
            | nr::READAHEAD
            | nr::FADVISE64_64
            | nr::MLOCK
            | nr::MUNLOCK
            | nr::MLOCKALL
            | nr::MUNLOCKALL
            | nr::MLOCK2
            | nr::SYNC
            | nr::SYNCFS
            | nr::SYNC_FILE_RANGE
            | nr::FALLOCATE
            | nr::FLOCK
            | nr::MSYNC
            | nr::FUTEX
            | nr::FUTEX_TIME64
            | nr::IOPRIO_SET
            | nr::IOPRIO_GET
            | nr::NICE
            | nr::SETPRIORITY
            | nr::ALARM
            | nr::CACHEFLUSH
            | nr::PERSONALITY => ok(0),
            nr::GETPRIORITY => ok(20), // nice 0 = 20（Linux 値域 0–39）
            nr::FSYNC | nr::FDATASYNC => {
                let fd = args[0] as u32;
                match self.file_of(fd) {
                    Some(f) => match f.sync_all() {
                        Ok(()) => ok(0),
                        Err(e) => bad(host_errno(e)),
                    },
                    None if fd < 3 && !self.std_closed[fd as usize] => ok(0),
                    None => bad(errno::EBADF),
                }
            }
            nr::UMASK => {
                let old = self.umask;
                self.umask = (args[0] as u32) & 0o777;
                ok(u64::from(old))
            }
            nr::PRCTL => {
                match args[0] {
                    // PR_SET_NAME=15: comm を 16B 読み取る。
                    15 => match self.read_bytes(env, args[1], 16) {
                        Some(b) => {
                            self.proc_name.copy_from_slice(&b[..16]);
                            ok(0)
                        }
                        None => bad(errno::EFAULT),
                    },
                    // PR_GET_NAME=16: comm を buf へ 16B 書く。
                    16 => {
                        let name = self.proc_name;
                        if self.write_bytes(env, args[1], &name) {
                            ok(0)
                        } else {
                            bad(errno::EFAULT)
                        }
                    }
                    _ => ok(0),
                }
            }
            // xattr: set/remove 系は成功扱い、get/list 系は
            // ENOTSUP（hppa では ENOTSUP=EOPNOTSUPP=223）。
            nr::SETXATTR | nr::LSETXATTR | nr::FSETXATTR | nr::REMOVEXATTR
            | nr::LREMOVEXATTR | nr::FREMOVEXATTR => ok(0),
            nr::GETXATTR | nr::LGETXATTR | nr::FGETXATTR | nr::LISTXATTR | nr::LLISTXATTR
            | nr::FLISTXATTR => bad(errno::EOPNOTSUPP),
            // 単一プロセス/単一スレッドモデルのためプロセス生成・
            // exec・wait 系は未対応。ptrace も同じ扱い。
            nr::FORK
            | nr::VFORK
            | nr::CLONE
            | nr::CLONE3
            | nr::EXECVE
            | nr::EXECVEAT
            | nr::WAITPID
            | nr::WAIT4
            | nr::WAITID
            | nr::PTRACE
            | nr::RT_SIGRETURN
            | nr::RESTART_SYSCALL
            // pipe 系など単一プロセスモデルでは実装できないもの。
            | nr::PIPE
            | nr::PIPE2 => Disp::Unimpl,
            // 旧型 getdents。正規は getdents64。
            nr::GETDENTS => Disp::Unimpl,
            nr::RSEQ => Disp::Unimpl, // glibc は ENOSYS でフォールバック
            nr::ACCT
            | nr::MOUNT
            | nr::UMOUNT2
            | nr::PIVOT_ROOT
            | nr::CHROOT
            | nr::SWAPON
            | nr::SWAPOFF
            | nr::REBOOT
            | nr::INIT_MODULE
            | nr::DELETE_MODULE
            | nr::QUOTACTL
            | nr::SETHOSTNAME
            | nr::SETDOMAINNAME
            | nr::VHANGUP
            | nr::STIME
            | nr::SETTIMEOFDAY
            | nr::ADJTIMEX
            | nr::CLOCK_SETTIME
            | nr::CLOCK_SETTIME64
            | nr::CLOCK_ADJTIME
            | nr::CLOCK_ADJTIME64 => bad(errno::EPERM),
            nr::USTAT | nr::USELIB | nr::SYSFS | nr::BDFLUSH | nr::_SYSCTL | nr::SYSLOG => {
                bad(errno::ENOSYS)
            }
            _ => Disp::Unimpl,
        }
    }

    /// 通常 syscall（code=0x100）のディスパッチ。
    // Ref: SRC-LINUX (7.3) — syscall 規約（r20=nr, r26..r21=args, r28=ret）。
    pub(super) fn syscall(&mut self, env: &mut BareEnv) -> TrapOutcome {
        let n = Self::arg(env, 6); // r20
        let args: [u64; 6] = std::array::from_fn(|i| Self::arg(env, i));
        match self.dispatch(env, n, &args) {
            Disp::Ret(v) => {
                Self::ret(env, v);
            }
            Disp::Exit(c) => return TrapOutcome::Exit(c),
            Disp::Unimpl => {
                // 未実装は既定で ENOSYS を返して続ける（設計:
                // docs/architecture/os-layer.md の「未実装のシステムコール」）。
                if !self.reported.contains(&n) {
                    self.reported.push(n);
                    eprintln!(
                        "parisc: 未実装の syscall {n}（{}）",
                        crate::parisc::name(n).unwrap_or("?")
                    );
                }
                Self::ret(env, fail(errno::ENOSYS));
            }
        }
        TrapOutcome::Handled
    }
}
