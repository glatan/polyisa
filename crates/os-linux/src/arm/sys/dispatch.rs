// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ARM Linux のシステムコール番号ディスパッチである。

use std::io::{Seek as _, SeekFrom};

use polyisa_engine::bare::BareEnv;
use polyisa_guest_arm::sem;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

use super::{Disp, Linux, fail_ret, fail_ret_host, now_ns, now_secs, now_us, ok_ret, set_reg};
use crate::arm;

impl Linux {
    /// 番号で振り分ける。戻り値は Disp で返し、r0 は handle_trap が書く。
    #[allow(clippy::too_many_lines)]
    pub(super) fn dispatch(&mut self, env: &mut BareEnv, n: u64) -> Disp {
        use arm::errno as E;
        let args: [u64; 8] = std::array::from_fn(|i| self.arg(env, i));
        if let Some(name) = arm::name(n)
            && crate::wait::NAMES.contains(&name)
        {
            return self.wait_call(env, name, &args);
        }
        match n {
            // ---- プロセス ----
            arm::EXIT | arm::EXIT_GROUP => Disp::Exit((args[0] & 0xff) as u32),
            arm::FORK | arm::VFORK | arm::CLONE | arm::EXECVE | arm::EXECVEAT => {
                fail_ret(E::ENOSYS)
            }
            // waitpid 相当。子を作れないので常に ECHILD。
            7 | arm::WAIT4 | arm::WAITID => fail_ret(E::ECHILD),
            arm::GETPID | arm::GETTID => ok_ret(self.pid()),
            arm::GETPPID => ok_ret(0),
            arm::GETPGRP | arm::GETPGID | arm::GETSID => ok_ret(self.pid()),
            arm::SETPGID | arm::SETSID => ok_ret(self.pid()),
            arm::GETUID
            | arm::GETEUID
            | arm::GETGID
            | arm::GETEGID
            | arm::GETUID32
            | arm::GETEUID32
            | arm::GETGID32
            | arm::GETEGID32 => ok_ret(0),
            arm::GETGROUPS | arm::GETGROUPS32 => ok_ret(0),
            arm::SETGROUPS | arm::SETGROUPS32 => ok_ret(0),
            arm::GETRESUID | arm::GETRESGID | arm::GETRESUID32 | arm::GETRESGID32 => {
                // (ruid, euid, suid) を三語書く。
                for a in args.iter().take(3) {
                    if !self.put32(env, *a, 0) {
                        return fail_ret(E::EFAULT);
                    }
                }
                ok_ret(0)
            }
            arm::SETUID
            | arm::SETGID
            | arm::SETREUID
            | arm::SETREGID
            | arm::SETRESUID
            | arm::SETRESGID
            | arm::SETFSUID
            | arm::SETFSGID
            | arm::SETUID32
            | arm::SETGID32
            | arm::SETREUID32
            | arm::SETREGID32
            | arm::SETRESUID32
            | arm::SETRESGID32
            | arm::SETFSUID32
            | arm::SETFSGID32 => ok_ret(0),
            // ---- ファイル I/O ----
            arm::READ => Disp::Ret(self.do_read(env, args[0] as u32, args[1], args[2])),
            arm::PREAD64 => {
                // pread64(fd, buf, len, pad, off_lo, off_hi)
                let off = self.pair(env, 4);
                Disp::Ret(self.do_pread(env, args[0] as u32, args[1], args[2], off))
            }
            arm::PWRITE64 => {
                // pwrite64(fd, buf, len, pad, off_lo, off_hi)
                let off = self.pair(env, 4);
                Disp::Ret(self.do_pwrite(env, args[0] as u32, args[1], args[2], off))
            }
            arm::WRITE => Disp::Ret(self.do_write(env, args[0] as u32, args[1], args[2])),
            arm::READV => Disp::Ret(self.do_readv(env, args[0] as u32, args[1], args[2])),
            arm::WRITEV => Disp::Ret(self.do_writev(env, args[0] as u32, args[1], args[2])),
            arm::SENDFILE | arm::SENDFILE64 => {
                Disp::Ret(self.do_sendfile(env, args[0] as u32, args[1] as u32, args[2], args[3]))
            }
            arm::OPEN => Disp::Ret(self.do_open(env, args[0], args[1] as u32, args[2] as u32)),
            arm::OPENAT => {
                if args[0] as i32 != -100 {
                    return fail_ret(E::EBADF);
                }
                Disp::Ret(self.do_open(env, args[1], args[2] as u32, args[3] as u32))
            }
            arm::CREAT => {
                let flags = arm::oflag::CREAT | arm::oflag::TRUNC | 1;
                Disp::Ret(self.do_open(env, args[0], flags, args[1] as u32))
            }
            arm::CLOSE => {
                let fd = args[0] as u32;
                if fd < 3 {
                    return ok_ret(0);
                }
                if self.fds.ent(fd).is_some() {
                    self.fds.clear(fd);
                    self.dir_pos.remove(&fd);
                    ok_ret(0)
                } else {
                    fail_ret(E::EBADF)
                }
            }
            arm::LSEEK => Disp::Ret(self.do_lseek(
                env,
                args[0] as u32,
                i64::from(args[1] as u32 as i32),
                args[2] as u32,
            )),
            arm::LLSEEK => {
                // _llseek(fd, hi, lo, result_ptr, whence)
                let fd = args[0] as u32;
                let off = ((args[1] & 0xffff_ffff) << 32) | (args[2] & 0xffff_ffff);
                let ptr = args[3];
                let wh = args[4] as u32;
                let f = match self.file_of(fd) {
                    Ok(f) => f,
                    Err(e) => return fail_ret(e),
                };
                let w = match wh {
                    0 => SeekFrom::Start(off),
                    1 => SeekFrom::Current(off as i64),
                    2 => SeekFrom::End(off as i64),
                    _ => return fail_ret(E::EINVAL),
                };
                match f.seek(w) {
                    Ok(p) => {
                        if self.put64(env, ptr, p) {
                            ok_ret(0)
                        } else {
                            fail_ret(E::EFAULT)
                        }
                    }
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            // ---- stat 系（stat64 レイアウト）----
            arm::STAT | arm::STAT64 => {
                Disp::Ret(self.do_stat(env, None, Some(args[0]), args[1], false, false))
            }
            arm::LSTAT | arm::LSTAT64 => {
                Disp::Ret(self.do_stat(env, None, Some(args[0]), args[1], true, false))
            }
            arm::FSTAT | arm::FSTAT64 => {
                Disp::Ret(self.do_stat(env, Some(args[0] as u32), None, args[1], false, false))
            }
            arm::FSTATAT64 => {
                if args[0] as i32 != -100 {
                    return fail_ret(E::EBADF);
                }
                let lstat = args[3] & 0x100 != 0; // AT_SYMLINK_NOFOLLOW
                Disp::Ret(self.do_stat(env, None, Some(args[1]), args[2], lstat, false))
            }
            arm::STATX => {
                // statx(dirfd, path, flags, mask, buf)
                if args[0] as i32 != -100 {
                    return fail_ret(E::EBADF);
                }
                let lstat = args[2] & 0x100 != 0;
                Disp::Ret(self.do_stat(env, None, Some(args[1]), args[4], lstat, true))
            }
            // ---- アクセス・属性 ----
            arm::ACCESS => {
                let path = match self.read_cstr(env, args[0]) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                match polyisa_host::stat(&self.host_path(&path)) {
                    Ok(_) => ok_ret(0),
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            arm::FACCESSAT | arm::FACCESSAT2 => {
                if args[0] as i32 != -100 {
                    return fail_ret(E::EBADF);
                }
                let path = match self.read_cstr(env, args[1]) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                match polyisa_host::stat(&self.host_path(&path)) {
                    Ok(_) => ok_ret(0),
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            arm::CHMOD | arm::FCHMOD | arm::FCHMODAT => ok_ret(0),
            arm::CHOWN
            | arm::FCHOWN
            | arm::LCHOWN
            | arm::FCHOWNAT
            | arm::LCHOWN32
            | arm::FCHOWN32
            | arm::CHOWN32 => ok_ret(0),
            // ---- ディレクトリと名前 ----
            arm::GETDENTS64 => Disp::Ret(self.do_getdents64(env, args[0] as u32, args[1], args[2])),
            arm::GETDENTS => fail_ret(E::ENOSYS),
            arm::GETCWD => {
                let cwd = if self.cwd.is_empty() {
                    std::env::current_dir()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| "/".to_string())
                } else {
                    self.cwd.clone()
                };
                let b = cwd.as_bytes();
                let n = (b.len() + 1).min(args[1] as usize);
                match self.write_bytes(env, args[0], &b[..n.min(b.len())]) {
                    Ok(()) => {
                        let _ = self.put32(env, args[0].wrapping_add((n - 1) as u64), 0);
                        ok_ret(n as u64)
                    }
                    Err(e) => fail_ret(e),
                }
            }
            arm::CHDIR => {
                let path = match self.read_cstr(env, args[0]) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                let host = self.host_path(&path);
                if polyisa_host::stat(&host)
                    .map(|m| m.mode & 0o170000 == 0o040000)
                    .unwrap_or(false)
                {
                    self.cwd = host;
                    ok_ret(0)
                } else {
                    fail_ret(E::ENOENT)
                }
            }
            arm::FCHDIR => ok_ret(0),
            arm::MKDIR | arm::MKDIRAT => {
                let idx = if n == arm::MKDIR { 0 } else { 1 };
                let path = match self.read_cstr(env, args[idx]) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                match std::fs::create_dir(self.host_path(&path)) {
                    Ok(()) => ok_ret(0),
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            arm::RMDIR => {
                let path = match self.read_cstr(env, args[0]) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                match std::fs::remove_dir(self.host_path(&path)) {
                    Ok(()) => ok_ret(0),
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            arm::UNLINK | arm::UNLINKAT => {
                let idx = if n == arm::UNLINK { 0 } else { 1 };
                let path = match self.read_cstr(env, args[idx]) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                match std::fs::remove_file(self.host_path(&path)) {
                    Ok(()) => ok_ret(0),
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            arm::RENAME | arm::RENAMEAT => {
                let (a, b) = if n == arm::RENAME {
                    (args[0], args[1])
                } else {
                    (args[1], args[3])
                };
                let from = match self.read_cstr(env, a) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                let to = match self.read_cstr(env, b) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                match std::fs::rename(self.host_path(&from), self.host_path(&to)) {
                    Ok(()) => ok_ret(0),
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            arm::LINK | arm::LINKAT => {
                // link(old,new) / linkat(olddirfd,old,newdirfd,new,flags)。
                // AT_FDCWD 以外の dirfd は未対応。
                let (a, b) = if n == arm::LINK {
                    (args[0], args[1])
                } else {
                    if args[0] as i32 != -100 || args[2] as i32 != -100 {
                        return fail_ret(E::EBADF);
                    }
                    (args[1], args[3])
                };
                let from = match self.read_cstr(env, a) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                let to = match self.read_cstr(env, b) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                match std::fs::hard_link(self.host_path(&from), self.host_path(&to)) {
                    Ok(()) => ok_ret(0),
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            arm::SYMLINK | arm::SYMLINKAT => {
                let (a, b) = if n == arm::SYMLINK {
                    (args[0], args[1])
                } else {
                    (args[0], args[2])
                };
                let from = match self.read_cstr(env, a) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                let to = match self.read_cstr(env, b) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                match polyisa_host::symlink(&String::from_utf8_lossy(&from), &self.host_path(&to)) {
                    Ok(()) => ok_ret(0),
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            arm::READLINK => Disp::Ret(self.do_readlink(env, args[0], args[1], args[2])),
            arm::READLINKAT => {
                if args[0] as i32 != -100 {
                    return fail_ret(E::EBADF);
                }
                Disp::Ret(self.do_readlink(env, args[1], args[2], args[3]))
            }
            arm::TRUNCATE | arm::TRUNCATE64 | arm::FTRUNCATE | arm::FTRUNCATE64 => match n {
                arm::TRUNCATE | arm::TRUNCATE64 => {
                    let path = match self.read_cstr(env, args[0]) {
                        Ok(p) => p,
                        Err(e) => return fail_ret(e),
                    };
                    // truncate64 は EABI 整合で len が r2:r3。
                    let len = if n == arm::TRUNCATE {
                        args[1]
                    } else {
                        self.pair(env, 2)
                    };
                    match std::fs::OpenOptions::new()
                        .write(true)
                        .open(self.host_path(&path))
                        .and_then(|f| f.set_len(len))
                    {
                        Ok(()) => ok_ret(0),
                        Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                    }
                }
                _ => {
                    let fd = args[0] as u32;
                    // ftruncate64 は fd=r0, len=r2:r3。
                    let len = if n == arm::FTRUNCATE {
                        args[1]
                    } else {
                        self.pair(env, 2)
                    };
                    match self.file_of(fd).and_then(|f| {
                        f.set_len(len).map_err(|_| arm::errno::EIO)?;
                        Ok(())
                    }) {
                        Ok(()) => ok_ret(0),
                        Err(e) => fail_ret(e),
                    }
                }
            },
            // ---- モード・マウント等（EPERM）----
            arm::MKNOD
            | arm::MKNODAT
            | arm::MOUNT
            | arm::UMOUNT
            | arm::UMOUNT2
            | arm::PIVOT_ROOT
            | arm::CHROOT
            | arm::REBOOT
            | arm::ACCT
            | arm::INIT_MODULE
            | arm::DELETE_MODULE
            | arm::SWAPON
            | arm::SWAPOFF
            | arm::SETDOMAINNAME
            | arm::SETHOSTNAME => fail_ret(E::EPERM),
            arm::UMASK => {
                let old = self.umask;
                self.umask = args[0] as u32 & 0o777;
                ok_ret(u64::from(old))
            }
            // ---- ディスクリプタ操作 ----
            arm::DUP => match self.fds.file(args[0] as u32) {
                Some(f) => match f.try_clone() {
                    Ok(g) => {
                        let nfd = self.fds.alloc(polyisa_kernel::FdTarget::File(g));
                        let p = self.fds.path_of(args[0] as u32).map(str::to_string);
                        if let Some(p) = p {
                            self.fds.remember_path(nfd, p);
                        }
                        ok_ret(u64::from(nfd))
                    }
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                },
                None => fail_ret(E::EBADF),
            },
            arm::DUP2 | arm::DUP3 => {
                let (old, new) = (args[0] as u32, args[1] as u32);
                if old == new {
                    return ok_ret(u64::from(new));
                }
                let p = self.fds.path_of(old).map(str::to_string);
                let g = match self.fds.file(old).and_then(|f| f.try_clone().ok()) {
                    Some(g) => g,
                    None => return fail_ret(E::EBADF),
                };
                self.fds.place_close(new, polyisa_kernel::FdTarget::File(g));
                if let Some(p) = p {
                    self.fds.remember_path(new, p);
                }
                ok_ret(u64::from(new))
            }
            arm::FCNTL | arm::FCNTL64 => {
                Disp::Ret(self.do_fcntl(env, args[0] as u32, args[1] as u32, args[2]))
            }
            arm::IOCTL => Disp::Ret(self.do_ioctl(env, args[0] as u32, args[1], args[2])),
            arm::PIPE | arm::PIPE2 => fail_ret(E::ENOSYS),
            // ---- メモリ ----
            arm::BRK => Disp::Ret(self.do_brk(env, args[0])),
            arm::MMAP2 => Disp::Ret(self.do_mmap(env, args[0], args[1], args[2], args[3])),
            arm::MUNMAP => {
                let pages = args[1].div_ceil(4096);
                env.backend.mem.unmap(VirtAddr(args[0] & !0xfff), pages);
                ok_ret(0)
            }
            arm::MPROTECT => {
                let mut p = 0u8;
                if args[2] & arm::prot::READ != 0 {
                    p |= Perms::R.0;
                }
                if args[2] & arm::prot::WRITE != 0 {
                    p |= Perms::W.0;
                }
                if args[2] & arm::prot::EXEC != 0 {
                    p |= Perms::X.0;
                }
                let pages = args[1].div_ceil(4096);
                match env
                    .backend
                    .mem
                    .protect(VirtAddr(args[0] & !0xfff), pages, Perms(p))
                {
                    Ok(()) => ok_ret(0),
                    Err(_) => fail_ret(E::ENOMEM),
                }
            }
            arm::UNAME => Disp::Ret(self.do_uname(env, args[0])),
            arm::SYSINFO => Disp::Ret(self.do_sysinfo(env, args[0])),
            arm::MREMAP => fail_ret(E::ENOMEM),
            arm::MADVISE
            | arm::MINCORE
            | arm::MSYNC
            | arm::MLOCK
            | arm::MUNLOCK
            | arm::MLOCKALL
            | arm::MUNLOCKALL
            | arm::MLOCK2
            | arm::FADVISE64
            | arm::READAHEAD
            | arm::FALLOCATE
            | arm::SYNC_FILE_RANGE2 => ok_ret(0),
            // ---- 時間 ----
            arm::TIME => {
                let secs = now_secs();
                let tp = args[0];
                if tp != 0 && !self.put32(env, tp, secs as u32) {
                    return fail_ret(E::EFAULT);
                }
                ok_ret(secs)
            }
            arm::GETTIMEOFDAY => {
                let (sec, usec) = now_us();
                let mut ok = true;
                ok &= self.put32(env, args[0], sec as u32);
                ok &= self.put32(env, args[0] + 4, usec as u32);
                if ok { ok_ret(0) } else { fail_ret(E::EFAULT) }
            }
            arm::SETTIMEOFDAY => ok_ret(0),
            arm::CLOCK_GETTIME | arm::CLOCK_GETTIME64 => {
                let mono = args[0] == 1; // CLOCK_MONOTONIC
                let (sec, nsec) = if mono {
                    let us = self.mono_us();
                    (us / 1_000_000, (us % 1_000_000) * 1000)
                } else {
                    now_ns()
                };
                if n == arm::CLOCK_GETTIME {
                    if self.put_timespec(env, args[1], sec, nsec) {
                        ok_ret(0)
                    } else {
                        fail_ret(E::EFAULT)
                    }
                } else {
                    // time64 形式：i64 sec + i64 nsec（下位 32 だけ）。
                    let ok = self.put64(env, args[1], sec) && self.put64(env, args[1] + 8, nsec);
                    if ok { ok_ret(0) } else { fail_ret(E::EFAULT) }
                }
            }
            arm::CLOCK_GETRES | arm::CLOCK_GETRES_TIME64 => {
                if n == arm::CLOCK_GETRES {
                    if self.put_timespec(env, args[1], 0, 1) {
                        ok_ret(0)
                    } else {
                        fail_ret(E::EFAULT)
                    }
                } else {
                    let ok = self.put64(env, args[1], 0) && self.put64(env, args[1] + 8, 1);
                    if ok { ok_ret(0) } else { fail_ret(E::EFAULT) }
                }
            }
            arm::CLOCK_SETTIME | arm::CLOCK_SETTIME64 | arm::CLOCK_ADJTIME | arm::ADJTIMEX => {
                ok_ret(0)
            }
            arm::NANOSLEEP | arm::CLOCK_NANOSLEEP | arm::CLOCK_NANOSLEEP_TIME64 => ok_ret(0),
            arm::TIMES => {
                // tms { utime, stime, cutime, cstime } u32×4。
                let mut ok = true;
                for i in 0..4 {
                    ok &= self.put32(env, args[0] + i * 4, 0);
                }
                if ok {
                    ok_ret(self.mono_us() / 10_000)
                } else {
                    fail_ret(E::EFAULT)
                }
            }
            arm::UTIMES | arm::UTIMENSAT | arm::UTIMENSAT_TIME64 | arm::FUTIMESAT => ok_ret(0),
            // ---- 資源 ----
            arm::UGETRLIMIT => {
                // rlimit { u32 cur, u32 max }。RLIMIT_INFINITY 相当。
                let mut ok = true;
                ok &= self.put32(env, args[1], 0xffff_ffff);
                ok &= self.put32(env, args[1] + 4, 0xffff_ffff);
                if ok { ok_ret(0) } else { fail_ret(E::EFAULT) }
            }
            arm::PRLIMIT64 => {
                // rlimit64 { u64 cur, u64 max }。
                if args[3] != 0 {
                    let mut ok = true;
                    ok &= self.put64(env, args[3], 0xffff_ffff_ffff_ffff);
                    ok &= self.put64(env, args[3] + 8, 0xffff_ffff_ffff_ffff);
                    if !ok {
                        return fail_ret(E::EFAULT);
                    }
                }
                ok_ret(0)
            }
            arm::SETRLIMIT => ok_ret(0),
            arm::GETRUSAGE => {
                if args[1] != 0 {
                    let _ = self.put32(env, args[1], 0);
                }
                ok_ret(0)
            }
            // getpriority(which, who) は nice 値を返す。最小権限の 20 を返す。
            arm::GETPRIORITY => ok_ret(20),
            arm::SETPRIORITY | arm::NICE => ok_ret(0),
            arm::SCHED_SETPARAM | arm::SCHED_SETSCHEDULER | arm::SCHED_YIELD => ok_ret(0),
            arm::SCHED_GETPARAM | arm::SCHED_GETSCHEDULER => {
                if args[1] != 0 {
                    let _ = self.put32(env, args[1], 0);
                }
                ok_ret(0)
            }
            arm::SCHED_GET_PRIORITY_MAX => ok_ret(99),
            arm::SCHED_GET_PRIORITY_MIN => ok_ret(1),
            arm::SCHED_RR_GET_INTERVAL | arm::SCHED_RR_GET_INTERVAL_TIME64 => {
                let _ = self.put_timespec(env, args[1], 0, 1_000_000);
                ok_ret(0)
            }
            arm::SCHED_SETAFFINITY => ok_ret(0),
            arm::SCHED_GETAFFINITY => {
                // cpu0 だけのマスク。
                let mut b = vec![0u8; args[1].min(128) as usize];
                b[0] = 1;
                match self.write_bytes(env, args[2], &b) {
                    Ok(()) => ok_ret(0),
                    Err(e) => fail_ret(e),
                }
            }
            arm::GETCPU => {
                if args[0] != 0 {
                    let _ = self.put32(env, args[0], 0);
                }
                if args[1] != 0 {
                    let _ = self.put32(env, args[1], 0);
                }
                ok_ret(0)
            }
            arm::IOPRIO_SET => ok_ret(0),
            arm::IOPRIO_GET => ok_ret(0),
            arm::GETITIMER | arm::SETITIMER => ok_ret(0),
            // ---- シグナル（受け付けるだけ）----
            arm::SIGACTION
            | arm::RT_SIGACTION
            | arm::SIGPROCMASK
            | arm::RT_SIGPROCMASK
            | arm::SIGPENDING
            | arm::RT_SIGPENDING
            | arm::SIGSUSPEND
            | arm::RT_SIGSUSPEND
            | arm::RT_SIGTIMEDWAIT
            | arm::RT_SIGQUEUEINFO
            | arm::SIGALTSTACK
            | arm::RT_TGSIGQUEUEINFO => ok_ret(0),
            arm::RT_SIGRETURN => ok_ret(0),
            arm::KILL | arm::TKILL | arm::TGKILL => {
                if args[0] == 0 || args[0] == self.pid {
                    ok_ret(0)
                } else {
                    fail_ret(E::ESRCH)
                }
            }
            // ---- スレッド・同期 ----
            arm::FUTEX | arm::FUTEX_TIME64 => {
                // 単一スレッド。WAKE は 0、WAIT は EAGAIN と同義で即抜け。
                ok_ret(0)
            }
            arm::SET_TID_ADDRESS => {
                let pid = self.pid() as u32;
                if args[0] != 0 {
                    let _ = self.put32(env, args[0], pid);
                }
                ok_ret(u64::from(pid))
            }
            arm::SET_ROBUST_LIST => ok_ret(0),
            arm::GET_ROBUST_LIST => fail_ret(E::ENOSYS),
            arm::ARM_NR_SET_TLS => {
                set_reg(env, 0, 0);
                env.backend.set(sem::tpidrurw_ref(), args[0] as u32);
                env.backend.set(sem::tpidruro_ref(), args[0] as u32);
                ok_ret(0)
            }
            arm::ARM_NR_GET_TLS => {
                let v = u64::from(env.backend.get(sem::tpidrurw_ref()));
                ok_ret(v)
            }
            arm::ARM_NR_CACHEFLUSH
            | arm::ARM_NR_BREAKPOINT
            | arm::ARM_NR_USR26
            | arm::ARM_NR_USR32 => ok_ret(0),
            arm::ARM_NR_CMPXCHG => fail_ret(E::ENOSYS),
            // ---- 選択・poll・epoll・eventfd・timerfd は wait 正準層へ ----
            arm::PAUSE => ok_ret(0),
            // ---- ファイルシステム情報 ----
            arm::STATFS => Disp::Ret(self.do_statfs(env, args[1], false)),
            arm::FSTATFS => Disp::Ret(self.do_statfs(env, args[1], false)),
            arm::STATFS64 => Disp::Ret(self.do_statfs(env, args[2], true)),
            arm::FSTATFS64 => Disp::Ret(self.do_statfs(env, args[2], true)),
            arm::USTAT => ok_ret(0),
            // ---- 属性拡張 ----
            arm::SETXATTR | arm::LSETXATTR | arm::FSETXATTR => ok_ret(0),
            arm::GETXATTR
            | arm::LGETXATTR
            | arm::FGETXATTR
            | arm::LISTXATTR
            | arm::LLISTXATTR
            | arm::FLISTXATTR => fail_ret(E::ENOTSUP),
            arm::REMOVEXATTR | arm::LREMOVEXATTR | arm::FREMOVEXATTR => ok_ret(0),
            // ---- 認証・機能 ----
            arm::CAPGET | arm::CAPSET => ok_ret(0),
            arm::PERSONALITY => ok_ret(0),
            arm::PRCTL | arm::SECCOMP => ok_ret(0),
            arm::SYSLOG
            | arm::QUOTACTL
            | arm::PTRACE
            | arm::USELIB
            | arm::VHANGUP
            | arm::SYSFS
            | arm::BDFLUSH
            | arm::NFSSERVCTL
            | arm::PCICONFIG_IOBASE
            | arm::PCICONFIG_READ
            | arm::PCICONFIG_WRITE
            | arm::ADD_KEY
            | arm::REQUEST_KEY
            | arm::KEYCTL
            | arm::KEXEC_LOAD
            | arm::LOOKUP_DCOOKIE
            | arm::REMAP_FILE_PAGES
            | arm::MBIND
            | arm::GET_MEMPOLICY
            | arm::SET_MEMPOLICY
            | arm::MIGRATE_PAGES
            | arm::MOVE_PAGES
            | arm::UNSHARE
            | arm::MOUNT_SETATTR
            | arm::OPEN_TREE
            | arm::MOVE_MOUNT
            | arm::FSOPEN
            | arm::PIDFD_OPEN
            | arm::PIDFD_GETFD
            | arm::PIDFD_SEND_SIGNAL
            | arm::CLONE3
            | arm::CLOSE_RANGE
            | arm::OPENAT2
            | arm::PROCESS_MADVISE
            | arm::FUTEX_WAITV
            | arm::KCMP
            | arm::PROCESS_VM_READV
            | arm::PROCESS_VM_WRITEV
            | arm::SETNS
            | arm::FANOTIFY_INIT
            | arm::FANOTIFY_MARK
            | arm::NAME_TO_HANDLE_AT
            | arm::OPEN_BY_HANDLE_AT
            | arm::BPF
            | arm::USERFAULTFD
            | arm::PERF_EVENT_OPEN
            | arm::IO_SETUP
            | arm::IO_DESTROY
            | arm::IO_GETEVENTS
            | arm::IO_SUBMIT
            | arm::IO_CANCEL
            | arm::IO_URING_SETUP
            | arm::IO_PGETEVENTS
            | arm::IO_PGETEVENTS_TIME64
            | arm::MEMBARRIER
            | arm::RSEQ
            | arm::COPY_FILE_RANGE
            | arm::SPLICE
            | arm::TEE
            | arm::VMSPLICE
            | arm::PKEY_MPROTECT
            | arm::PKEY_ALLOC
            | arm::PKEY_FREE
            | arm::FINIT_MODULE
            | arm::SCHED_SETATTR
            | arm::SCHED_GETATTR
            | arm::RENAMEAT2
            | arm::SENDMMSG
            | arm::RECVMMSG
            | arm::RECVMMSG_TIME64
            | arm::SEMTIMEDOP
            | arm::SEMTIMEDOP_TIME64 => fail_ret(E::ENOSYS),
            // ---- ソケット・イベント ----
            arm::SOCKET
            | arm::BIND
            | arm::CONNECT
            | arm::LISTEN
            | arm::ACCEPT
            | arm::GETSOCKNAME
            | arm::GETPEERNAME
            | arm::SOCKETPAIR
            | arm::SEND
            | arm::SENDTO
            | arm::RECV
            | arm::RECVFROM
            | arm::SHUTDOWN
            | arm::SETSOCKOPT
            | arm::GETSOCKOPT
            | arm::SENDMSG
            | arm::RECVMSG
            | arm::ACCEPT4 => self.sock_call(env, n, &args),
            arm::SEMOP
            | arm::SEMGET
            | arm::SEMCTL
            | arm::MSGSND
            | arm::MSGRCV
            | arm::MSGGET
            | arm::MSGCTL
            | arm::SHMAT
            | arm::SHMDT
            | arm::SHMGET
            | arm::SHMCTL => fail_ret(E::ENOSYS),
            arm::INOTIFY_INIT
            | arm::INOTIFY_ADD_WATCH
            | arm::INOTIFY_RM_WATCH
            | arm::INOTIFY_INIT1
            | arm::TIMER_CREATE
            | arm::TIMER_SETTIME
            | arm::TIMER_GETTIME
            | arm::TIMER_GETOVERRUN
            | arm::TIMER_DELETE
            | arm::TIMER_SETTIME64
            | arm::TIMER_GETTIME64
            | arm::MQ_OPEN
            | arm::MQ_UNLINK
            | arm::MQ_TIMEDSEND
            | arm::MQ_TIMEDRECEIVE
            | arm::MQ_NOTIFY
            | arm::MQ_GETSETATTR
            | arm::MQ_TIMEDSEND_TIME64
            | arm::MQ_TIMEDRECEIVE_TIME64
            | arm::RT_SIGTIMEDWAIT_TIME64 => fail_ret(E::ENOSYS),
            // ---- 同期・その他成功系 ----
            arm::SYNC | arm::FDATASYNC | arm::SYNCFS | arm::FLOCK => ok_ret(0),
            arm::GETRANDOM => Disp::Ret(self.do_getrandom(env, args[0], args[1])),
            _ => Disp::Unimpl,
        }
    }
}
