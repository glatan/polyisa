// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hexagon Linux のシステムコール番号ディスパッチである。

use polyisa_engine::bare::BareEnv;

use super::{Linux, errno, host_errno};
use crate::{hexagon, hexagon::nr};

impl Linux {
    /// dispatch。nr は r6、引数は r0-r5（32 ビットに折り返し済み）。
    pub(super) fn dispatch(
        &mut self,
        env: &mut BareEnv,
        nr_: u64,
        a: [u64; 6],
    ) -> Result<u64, u64> {
        if let Some(name) = hexagon::name(nr_)
            && crate::sock::NAMES.contains(&name)
        {
            return self.sock_call(env, name, &a);
        }
        if let Some(name) = hexagon::name(nr_)
            && crate::wait::NAMES.contains(&name)
        {
            return self.wait_call(env, name, &a);
        }
        match nr_ {
            nr::IOCTL => self.sys_ioctl(a[0] as u32, a[1], a[2]),
            nr::FCNTL64 => self.sys_fcntl(a[0] as u32, a[1], a[2]),
            nr::GETDENTS64 => self.sys_getdents64(env, a[0] as u32, a[1], a[2]),
            nr::OPENAT => self.sys_openat(env, a[0], a[1], a[2], a[3]),
            nr::CLOSE => {
                if a[0] < 3 {
                    Ok(0)
                } else if self.fds.ent(a[0] as u32).is_some() {
                    self.fds.clear(a[0] as u32);
                    Ok(0)
                } else {
                    Err(errno::EBADF)
                }
            }
            nr::LLSEEK => self.sys_llseek(env, a[0] as u32, a[1], a[2], a[3], a[4]),
            nr::READ => self.sys_read(env, a[0] as u32, a[1], a[2]),
            nr::WRITE => self.sys_write(env, a[0] as u32, a[1], a[2]),
            nr::READV => self.sys_readv(env, a[0] as u32, a[1], a[2]),
            nr::WRITEV => self.sys_writev(env, a[0] as u32, a[1], a[2]),
            // pread64/pwrite64 の pos は LE の 64 ビット引数対
            // （a[3]=下位, a[4]=上位 — BE の or1k と逆）。
            nr::PREAD64 => self.sys_pread(env, a[0] as u32, a[1], a[2], Self::pos64(&a)),
            nr::PWRITE64 => self.sys_pwrite(env, a[0] as u32, a[1], a[2], Self::pos64(&a)),
            nr::SENDFILE64 => self.sys_sendfile(env, a[0] as u32, a[1] as u32, a[2], a[3]),
            nr::READLINKAT => self.sys_readlinkat(env, a[0], a[1], a[2], a[3]),
            nr::FSTATAT64 => self.sys_fstatat(env, a[0], a[1], a[2], a[3]),
            nr::FSTAT64 => self.sys_fstat(env, a[0] as u32, a[1]),
            nr::STATX => self.sys_statx(env, a[0], a[1], a[2], a[3], a[4]),
            nr::EXIT | nr::EXIT_GROUP => unreachable!(),
            nr::SET_TID_ADDRESS => Ok(self.pid),
            nr::SET_ROBUST_LIST => Ok(0),
            nr::NANOSLEEP => self.sys_nanosleep(env, a[0], a[1]),
            nr::CLOCK_GETTIME => self.sys_clock_gettime(env, a[0], a[1]),
            nr::CLOCK_GETRES => self.sys_clock_getres(env, a[1], false),
            nr::CLOCK_NANOSLEEP => self.sys_nanosleep(env, a[2], a[3]),
            nr::CLOCK_GETTIME64 => self.sys_clock_gettime64(env, a[0], a[1]),
            nr::CLOCK_GETRES_TIME64 => self.sys_clock_getres(env, a[1], true),
            nr::CLOCK_NANOSLEEP_TIME64 => {
                // timespec64 {i64,i64} を読んで nanosleep に委ねる。
                let sec = self.mem_u64(env, a[2]);
                let nsec = self.mem_u64(env, a[2] + 8);
                let d = std::time::Duration::new(sec, nsec as u32);
                if d.as_millis() < 5000 {
                    std::thread::sleep(d);
                }
                Ok(0)
            }
            nr::RT_SIGACTION => self.sys_rt_sigaction(env, a[2], a[3]),
            nr::RT_SIGPROCMASK => self.sys_rt_sigprocmask(env, a[0], a[1], a[2], a[3]),
            nr::UNAME => self.sys_uname(env, a[0]),
            nr::GETPID | nr::GETTID => Ok(self.pid),
            nr::GETPPID => Ok(1),
            nr::GETUID | nr::GETEUID | nr::GETGID | nr::GETEGID => Ok(0),
            // uid/gid の変更系は単一ユーザ近似で受理のみ。
            nr::SETREGID
            | nr::SETGID
            | nr::SETREUID
            | nr::SETUID
            | nr::SETRESUID
            | nr::SETRESGID
            | nr::SETFSUID
            | nr::SETFSGID
            | nr::SETPGID
            | nr::SETGROUPS
            | nr::FCHOWN
            | nr::FCHOWNAT => Ok(0),
            nr::GETRESUID | nr::GETRESGID => self.sys_getresid(env, [a[0], a[1], a[2]]),
            nr::GETGROUPS => self.sys_getgroups(a[0], a[1]),
            nr::BRK => Ok(self.sys_brk(env, a[0])),
            nr::MUNMAP => self.sys_munmap(env, a[0], a[1]),
            nr::MMAP2 => self.sys_mmap2(env, a),
            nr::MPROTECT => self.sys_mprotect(env, a[0], a[1], a[2]),
            // prlimit64(pid, res, new_rlim, old_rlim)。
            nr::PRLIMIT64 => self.sys_prlimit64(env, a[1], a[2], a[3]),
            nr::GETRLIMIT => self.sys_getrlimit(env, a[0], a[1]),
            nr::SETRLIMIT => self.sys_setrlimit(a[0]),
            nr::GETRANDOM => self.sys_getrandom(env, a[0], a[1], a[2]),
            nr::FACCESSAT | nr::FACCESSAT2 => self.sys_faccessat(env, a[0], a[1], a[3]),
            nr::GETCWD => self.sys_getcwd(env, a[0], a[1]),
            nr::CHDIR => self.sys_chdir(env, a[0]),
            nr::FCHDIR => self.sys_fchdir(a[0] as u32),
            nr::MKDIRAT => self.sys_mkdirat(env, a[0], a[1], a[2]),
            nr::UNLINKAT => self.sys_unlinkat(env, a[0], a[1], a[2]),
            nr::RENAMEAT => self.sys_renameat(env, a[0], a[1], a[2], a[3]),
            nr::SYMLINKAT => self.sys_symlinkat(env, a[0], a[1], a[2]),
            nr::LINKAT => self.sys_linkat(env, a[0], a[1], a[2], a[3]),
            nr::MKNODAT => self.sys_mknodat(env, a[0], a[1], a[2], a[3]),
            nr::TRUNCATE64 => self.sys_truncate(env, a[0], false, (-100i64) as u64, a[1]),
            nr::FTRUNCATE64 => self.sys_truncate(env, a[0], true, 0, a[1]),
            nr::FCHMOD => {
                let Some(f) = self.fds.file(a[0] as u32) else {
                    return Err(errno::EBADF);
                };
                polyisa_host::fchmod(f, (a[1] & 0o7777) as u32)
                    .map_err(|e| host_errno(e.raw_os_error()))?;
                Ok(0)
            }
            nr::FCHMODAT => self.sys_fchmodat(env, a[0], a[1], a[2]),
            nr::STATFS64 => self.sys_statfs(env, a[0], a[1], a[2]),
            nr::FSTATFS64 => {
                if a[0] < 3 && self.fds.file(a[0] as u32).is_none() {
                    return Err(errno::EBADF);
                }
                self.put_statfs(env, a[2]).map(|()| 0)
            }
            nr::UTIMENSAT => self.sys_utimensat(env, a[0], a[1], a[2], a[3]),
            nr::GETTIMEOFDAY => self.sys_gettimeofday(env, a[0], a[1]),
            nr::SYSINFO => self.sys_sysinfo(env, a[0]),
            nr::TIMES => self.sys_times(env, a[0]),
            nr::GETRUSAGE => self.sys_getrusage(env, a[0], a[1]),
            nr::SCHED_GETAFFINITY => self.sys_sched_getaffinity(env, a[0], a[1], a[2]),
            nr::GETCPU => self.sys_getcpu(env, a[0], a[1], a[2]),
            nr::DUP => self.sys_dup(a[0] as u32),
            nr::DUP3 => self.sys_dup3(a[0] as u32, a[1] as u32, a[2]),
            nr::COPY_FILE_RANGE => {
                self.sys_copy_file_range(env, a[0] as u32, a[1], a[2] as u32, a[3], a[4])
            }
            // umask は新旧の入れ替えだけを行う。
            nr::UMASK => {
                let old = self.umask;
                self.umask = (a[0] & 0o777) as u32;
                Ok(u64::from(old))
            }
            // personality・sched 系・シグナル枠組み・メモリ通知・
            // 同期系は受理のみ（配送・反映はしない近似 —
            nr::PERSONALITY => Ok(0),
            nr::SIGALTSTACK
            | nr::RT_SIGPENDING
            | nr::RT_SIGRETURN
            | nr::SETPRIORITY
            | nr::PRCTL
            | nr::SETSID
            | nr::MADVISE
            | nr::MSYNC
            | nr::MINCORE
            | nr::MLOCK
            | nr::MUNLOCK
            | nr::MLOCKALL
            | nr::MUNLOCKALL
            | nr::FLOCK
            | nr::SYNC
            | nr::FSYNC
            | nr::FDATASYNC
            | nr::SYNC_FILE_RANGE2
            | nr::FADVISE64_64
            | nr::SCHED_YIELD
            | nr::SCHED_SETPARAM
            | nr::SCHED_SETSCHEDULER
            | nr::SCHED_SETAFFINITY
            | nr::IOPRIO_SET
            | nr::SETHOSTNAME
            | nr::SETDOMAINNAME
            | nr::VHANGUP
            | nr::RESTART_SYSCALL => Ok(0),
            nr::GETPRIORITY => Ok(0),
            nr::GETPGID | nr::GETSID => Ok(self.pid),
            nr::SCHED_GET_PRIORITY_MAX | nr::SCHED_GET_PRIORITY_MIN => Ok(0),
            // futex は単一スレッド模型で競合しない。ENOSYS（or1k と
            // 同じ近似）。
            nr::FUTEX | nr::FUTEX_TIME64 => Err(errno::ENOSYS),
            _ => Err(errno::ENOSYS),
        }
    }
}
