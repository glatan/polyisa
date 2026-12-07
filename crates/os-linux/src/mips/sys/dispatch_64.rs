// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS n32/n64 ABI のシステムコール番号ディスパッチである。

use polyisa_engine::bare::BareEnv;
use polyisa_guest_mips::sem;
use polyisa_mem::VirtAddr;
use polyisa_sem::Backend as _;

use super::{Abi, Disp, FsLayout, Linux, U32x, U64x, ret};
use crate::mips;

impl Linux {
    /// n32/n64 の番号（各基準からの通し番号）。asm-generic に近いが番号体系は
    /// MIPS 固有で、名前で振り分ける。
    pub(super) fn dispatch_64(
        &mut self,
        env: &mut BareEnv,
        _off: u64,
        name: Option<&'static str>,
    ) -> Disp {
        let args: [u64; 8] = std::array::from_fn(|i| self.arg(env, i));
        let Some(name) = name else {
            return Disp::Unimpl;
        };
        if crate::sock::NAMES.contains(&name) {
            return self.sock_call(env, name, &args);
        }
        if crate::wait::NAMES.contains(&name) {
            return self.wait_call(env, name, &args);
        }
        match name {
            "exit" | "exit_group" => Disp::Exit((args[0] & 0xff) as u32),
            "read" => {
                let fd = args[0] as u32;
                ret(self.do_read(env, fd, args[1], args[2]))
            }
            "write" => {
                let fd = args[0] as u32;
                ret(self.do_write(env, fd, args[1], args[2]))
            }
            "open" => ret(self.do_open(env, args[0], args[1] as u32, args[2] as u32)),
            "openat" => {
                let dirfd = args[0] as u32;
                if dirfd as i32 != -100 {
                    return self.fail_ret(env, mips::errno::EBADF);
                }
                ret(self.do_open(env, args[1], args[2] as u32, args[3] as u32))
            }
            "close" => {
                let fd = args[0] as u32;
                if fd < 3 {
                    return ret(Self::ret(env, 0));
                }
                if self.fds.ent(fd).is_some() {
                    self.fds.clear(fd);
                    self.dir_pos.remove(&fd);
                    ret(Self::ret(env, 0))
                } else {
                    self.fail_ret(env, mips::errno::EBADF)
                }
            }
            "stat" | "lstat" => {
                ret(self.do_stat(env, None, args[0], args[1], true, name == "lstat"))
            }
            "fstat" => {
                let fd = args[0] as u32;
                ret(self.do_stat(env, Some(fd), 0, args[1], true, false))
            }
            "newfstatat" | "fstatat64" => {
                let dirfd = args[0] as u32;
                if dirfd as i32 != -100 {
                    return self.fail_ret(env, mips::errno::EBADF);
                }
                ret(self.do_stat(env, None, args[1], args[2], true, false))
            }
            "statx" => {
                let dirfd = args[0] as u32;
                if dirfd as i32 != -100 {
                    return self.fail_ret(env, mips::errno::EBADF);
                }
                ret(self.do_statx(env, args[1], args[4]))
            }
            // poll/select 系は `wait` 正準層が名前ゲートで引き受ける。
            "lseek" => {
                let fd = args[0] as u32;
                let off = args[1] as i64;
                let wh = args[2] as u32;
                ret(self.do_lseek(env, fd, off, wh))
            }
            "mmap" => {
                let flags = args[3];
                if flags & u64::from(mips::mflag::ANONYMOUS) == 0 {
                    return self.fail_ret(env, mips::errno::ENODEV);
                }
                ret(self.do_mmap(env, args[0], args[1], args[2], flags))
            }
            "munmap" => {
                let addr = args[0];
                let len = args[1].max(1);
                env.backend
                    .mem
                    .unmap(VirtAddr(addr), len.div_ceil(polyisa_mem::PAGE_SIZE));
                ret(Self::ret(env, 0))
            }
            "mprotect" => ret(Self::ret(env, 0)),
            "brk" => ret(self.do_brk(env, args[0])),
            "rt_sigaction" => ret(Self::ret(env, 0)),
            "rt_sigprocmask" => ret(Self::ret(env, 0)),
            "rt_sigpending" => {
                let set = args[0];
                if set != 0 {
                    let _ = self.write_bytes(env, set, &[0u8; 16]);
                }
                ret(Self::ret(env, 0))
            }
            "rt_sigtimedwait" => self.fail_ret(env, mips::errno::EINTR),
            "rt_sigqueueinfo" | "rt_tgsigqueueinfo" => ret(Self::ret(env, 0)),
            "rt_sigsuspend" => ret(Self::ret(env, 0)),
            "ioctl" => {
                let fd = args[0] as u32;
                ret(self.do_ioctl(env, fd, args[1], args[2]))
            }
            "pread64" => {
                let fd = args[0] as u32;
                ret(self.do_pread(env, fd, args[1], args[2], self.a64(&args, 3)))
            }
            "pwrite64" => {
                let fd = args[0] as u32;
                ret(self.do_pwrite(env, fd, args[1], args[2], self.a64(&args, 3)))
            }
            "readv" => {
                let fd = args[0] as u32;
                ret(self.do_readv(env, fd, args[1], args[2]))
            }
            "writev" => {
                let fd = args[0] as u32;
                ret(self.do_writev(env, fd, args[1], args[2]))
            }
            "access" => self.unimpl_path1(env),
            "faccessat" | "faccessat2" => {
                let dirfd = args[0] as u32;
                if dirfd as i32 != -100 {
                    return self.fail_ret(env, mips::errno::EBADF);
                }
                self.unimpl_path1_at(env, 1)
            }
            "pipe" | "pipe2" => self.fail_ret(env, mips::errno::ENOSYS),
            "dup" => {
                let fd = args[0] as u32;
                match self.dup_fd(fd, 3) {
                    Ok(n) => ret(Self::ret(env, n)),
                    Err(e) => self.fail_ret(env, e),
                }
            }
            "dup2" | "dup3" => {
                let old = args[0] as u32;
                let new = args[1] as u32;
                match self.dup2_fd(old, new) {
                    Ok(()) => ret(Self::ret(env, u64::from(new))),
                    Err(e) => self.fail_ret(env, e),
                }
            }
            "sched_yield" => ret(Self::ret(env, 0)),
            "mremap" => self.fail_ret(env, mips::errno::ENOMEM),
            "msync" | "mincore" | "madvise" => ret(Self::ret(env, 0)),
            "shmget" | "shmat" | "shmctl" => self.fail_ret(env, mips::errno::ENOSYS),
            "getpid" | "gettid" | "getppid" | "getpgid" | "getsid" | "setpgid" | "setsid" => {
                ret(Self::ret(env, self.pid()))
            }
            "fork" | "vfork" | "clone" | "execve" | "wait4" | "waitid" | "waitpid" => {
                self.fail_ret(env, mips::errno::ENOSYS)
            }
            "kill" | "tkill" | "tgkill" => ret(Self::ret(env, 0)),
            "uname" => ret(self.do_uname(env, args[0])),
            "fcntl" | "fcntl64" => {
                let fd = args[0] as u32;
                ret(self.do_fcntl(env, fd, args[1] as u32, args[2]))
            }
            "flock" | "fsync" | "fdatasync" | "sync" | "sync_file_range" => {
                if name != "sync"
                    && let Some(f) = self.fds.file(args[0] as u32)
                {
                    let _ = f.sync_all();
                }
                ret(Self::ret(env, 0))
            }
            "truncate" | "ftruncate" | "truncate64" | "ftruncate64" => {
                if name.starts_with('f') {
                    let fd = args[0] as u32;
                    let len = self.a64(&args, 1);
                    match self.file_of(fd) {
                        Ok(f) => match f.set_len(len) {
                            Ok(()) => ret(Self::ret(env, 0)),
                            Err(e) => self.fail_ret_host(env, e),
                        },
                        Err(e) => self.fail_ret(env, e),
                    }
                } else {
                    let __a0 = args[0];
                    let path = match self.read_cstr(env, __a0) {
                        Ok(p) => p,
                        Err(e) => return self.fail_ret(env, e),
                    };
                    let len = self.a64(&args, 1);
                    match std::fs::OpenOptions::new()
                        .write(true)
                        .open(self.host_path(&path))
                        .and_then(|f| f.set_len(len))
                    {
                        Ok(()) => ret(Self::ret(env, 0)),
                        Err(e) => self.fail_ret_host(env, e),
                    }
                }
            }
            "getdents" | "getdents64" => {
                let fd = args[0] as u32;
                ret(self.do_getdents64(env, fd, args[1], args[2]))
            }
            "getcwd" => {
                let buf = args[0];
                let len = args[1];
                let cwd = if self.cwd.is_empty() {
                    std::env::current_dir()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| "/".to_string())
                } else {
                    self.cwd.clone()
                };
                if cwd.len() + 1 > len as usize {
                    return self.fail_ret(env, mips::errno::ERANGE);
                }
                match self.write_bytes(env, buf, cwd.as_bytes()) {
                    Ok(()) => {
                        let _ = self.write_bytes(env, buf + cwd.len() as u64, &[0]);
                        ret(Self::ret(env, cwd.len() as u64 + 1))
                    }
                    Err(e) => self.fail_ret(env, e),
                }
            }
            "chdir" => {
                let __a0 = args[0];
                let path = match self.read_cstr(env, __a0) {
                    Ok(p) => p,
                    Err(e) => return self.fail_ret(env, e),
                };
                let host = self.host_path(&path);
                if polyisa_host::stat(&host)
                    .map(|m| m.mode & 0o170000 == 0o040000)
                    .unwrap_or(false)
                {
                    self.cwd = host;
                    ret(Self::ret(env, 0))
                } else {
                    self.fail_ret(env, mips::errno::ENOENT)
                }
            }
            "fchdir" => ret(Self::ret(env, 0)),
            "rename" | "renameat" | "renameat2" | "link" | "linkat" | "unlink" | "unlinkat"
            | "symlink" | "symlinkat" => self.unimpl_path2(env),
            "mkdir" | "mkdirat" => {
                let idx = if name == "mkdir" { 0 } else { 1 };
                let __ai = self.arg(env, idx);
                let path = match self.read_cstr(env, __ai) {
                    Ok(p) => p,
                    Err(e) => return self.fail_ret(env, e),
                };
                match std::fs::create_dir(self.host_path(&path)) {
                    Ok(()) => ret(Self::ret(env, 0)),
                    Err(e) => self.fail_ret_host(env, e),
                }
            }
            "rmdir" => self.unimpl_path1(env),
            "creat" => {
                let flags = mips::oflag::CREAT | mips::oflag::TRUNC | 1;
                ret(self.do_open(env, args[0], flags, args[1] as u32))
            }
            "readlink" => ret(self.do_readlink(env, args[0], args[1], args[2])),
            "readlinkat" => {
                let dirfd = args[0] as u32;
                if dirfd as i32 != -100 {
                    return self.fail_ret(env, mips::errno::EBADF);
                }
                ret(self.do_readlink(env, args[1], args[2], args[3]))
            }
            "umask" => {
                let old = self.umask;
                self.umask = args[0] as u32 & 0o777;
                ret(Self::ret(env, u64::from(old)))
            }
            "gettimeofday" | "settimeofday" | "utime" | "utimes" | "utimensat" | "times"
            | "getrusage" | "sysinfo" => {
                if name == "sysinfo" {
                    ret(self.do_sysinfo(env, args[0]))
                } else if name == "gettimeofday" {
                    let tv = args[0];
                    let tz = args[1];
                    let (sec, usec) = Self::now();
                    if tv != 0
                        && (!self.put_u(env, tv, sec)
                            || !self.put_u(env, tv + self.abi.ptr_bits() as u64 / 8, usec))
                    {
                        return self.fail_ret(env, mips::errno::EFAULT);
                    }
                    if tz != 0 {
                        let _ = self.put::<U32x>(env, tz, U32x(0));
                        let _ = self.put::<U32x>(env, tz + 4, U32x(0));
                    }
                    ret(Self::ret(env, 0))
                } else {
                    ret(Self::ret(env, 0))
                }
            }
            "nanosleep" | "clock_nanosleep" => ret(Self::ret(env, 0)),
            "clock_gettime" | "clock_gettime64" => {
                let clk = args[0];
                let tp = args[1];
                let (sec, nsec) = if clk == 1 {
                    let us = self.mono_us();
                    (us / 1_000_000, (us % 1_000_000) * 1000)
                } else {
                    let (s, u) = Self::now();
                    (s, u * 1000)
                };
                if tp != 0 && !self.put_timespec(env, tp, sec, nsec) {
                    return self.fail_ret(env, mips::errno::EFAULT);
                }
                ret(Self::ret(env, 0))
            }
            "clock_settime" => ret(Self::ret(env, 0)),
            "getuid" | "geteuid" | "getgid" | "getegid" | "getgroups" | "setgroups" | "setuid"
            | "setgid" => ret(Self::ret(env, 0)),
            "gethostname" | "sethostname" => ret(Self::ret(env, 0)),
            "getrlimit" | "setrlimit" | "prlimit64" => {
                let p = if name == "prlimit64" {
                    args[3]
                } else {
                    args[1]
                };
                if p != 0 {
                    let _ = self.put::<U64x>(env, p, U64x(u64::MAX));
                    let _ = self.put::<U64x>(env, p + 8, U64x(u64::MAX));
                }
                ret(Self::ret(env, 0))
            }
            "ptrace" => self.fail_ret(env, mips::errno::EPERM),
            "getcpu" | "sched_getaffinity" | "sched_setaffinity" => {
                if name == "sched_getaffinity" {
                    let set = args[2];
                    if set != 0 {
                        let _ = self.write_bytes(env, set, &[1u8]);
                    }
                } else if name == "getcpu" {
                    let cpu = args[0];
                    let node = args[1];
                    if cpu != 0 {
                        let _ = self.put::<U32x>(env, cpu, U32x(0));
                    }
                    if node != 0 {
                        let _ = self.put::<U32x>(env, node, U32x(0));
                    }
                }
                ret(Self::ret(env, 0))
            }
            "getrandom" => ret(self.do_getrandom(env, args[0], args[1])),
            "set_tid_address" => ret(Self::ret(env, self.pid())),
            "set_robust_list" | "rseq" | "membarrier" => ret(Self::ret(env, 0)),
            "set_thread_area" => {
                if std::env::var_os("POLYISA_MIPS_TRACE").is_some() {
                    eprintln!("set_thread_area arg={:#x}", args[0]);
                }
                env.backend.set(sem::hwr_ref(3), args[0]);
                ret(Self::ret(env, 0))
            }
            "cacheflush" | "cachectl" | "sysmips" => ret(Self::ret(env, 0)),
            "ustat" => ret(self.do_ustat(env, args[1])),
            "statfs" | "fstatfs" => {
                // n64 は 128B の long 形式、n32 は 68B の u32 形式。
                let layout = match self.abi {
                    Abi::N64 => FsLayout::Full,
                    _ => FsLayout::Short,
                };
                ret(self.do_statfs(env, args[1], layout))
            }
            "statfs64" | "fstatfs64" => ret(self.do_statfs(env, args[1], FsLayout::W64)),
            "sendfile" | "sendfile64" => {
                ret(self.do_sendfile(env, args[0] as u32, args[1] as u32, args[2], args[3]))
            }
            "personality" | "prctl" | "acct" | "mount" | "umount" | "umount2" | "pivot_root"
            | "reboot" | "swapon" | "swapoff" | "quotactl" | "quotactl_fd" | "capget"
            | "capset" | "sigaltstack" | "syslog" | "init_module" | "delete_module"
            | "ioprio_set" | "ioprio_get" => ret(Self::ret(env, 0)),
            _ => Disp::Unimpl,
        }
    }
}
