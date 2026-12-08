// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! m68k Linux のシステムコール番号ディスパッチである。

use std::io::{Seek as _, SeekFrom};

use polyisa_engine::bare::BareEnv;
use polyisa_mem::{AccessKind, Perms, VirtAddr};

use super::{Disp, Linux, fail_ret, fail_ret_host, now_ns, now_secs, now_us, ok_ret};
use crate::m68k;

impl Linux {
    /// 番号で振り分ける。戻り値は Disp で返し、r0 は handle_trap が書く。
    #[allow(clippy::too_many_lines)]
    pub(super) fn dispatch(&mut self, env: &mut BareEnv, n: u64) -> Disp {
        use m68k::errno as E;
        let args: [u64; 8] = std::array::from_fn(|i| self.arg(env, i));
        if let Some(name) = m68k::name(n)
            && crate::wait::NAMES.contains(&name)
        {
            return self.wait_call(env, name, &args);
        }
        match n {
            // ---- プロセス ----
            m68k::EXIT | m68k::EXIT_GROUP => Disp::Exit((args[0] & 0xff) as u32),
            m68k::FORK | m68k::VFORK | m68k::CLONE | m68k::EXECVE | m68k::EXECVEAT => {
                fail_ret(E::ENOSYS)
            }
            // waitpid 相当。子を作れないので常に ECHILD。
            7 | m68k::WAIT4 | m68k::WAITID => fail_ret(E::ECHILD),
            m68k::GET_THREAD_AREA => ok_ret(self.tp),
            m68k::SET_THREAD_AREA => {
                self.tp = args[0];
                ok_ret(0)
            }
            m68k::ATOMIC_CMPXCHG_32 => {
                // __kernel_cmpxchg(newv=d1, oldv=d2, d3, d4, d5, *mem=a0)。
                // ポインタは第 6 引数の a0。シングルスレッドなので
                // 比較→条件付き書き込みで十分。
                let addr = args[5];
                let mut buf = [0u8; 4];
                if env
                    .backend
                    .mem
                    .read(VirtAddr(addr), &mut buf, self.acc(AccessKind::DataRead))
                    .is_err()
                {
                    fail_ret(m68k::errno::EFAULT)
                } else {
                    let cur = u32::from_be_bytes(buf);
                    if u64::from(cur) == args[1] & 0xffff_ffff {
                        let _ = self.put32(env, addr, args[0] as u32);
                    }
                    ok_ret(u64::from(cur))
                }
            }
            m68k::GETPID | m68k::GETTID => ok_ret(self.pid()),
            m68k::GETPPID => ok_ret(0),
            m68k::GETPGRP | m68k::GETPGID | m68k::GETSID => ok_ret(self.pid()),
            m68k::SETPGID | m68k::SETSID => ok_ret(self.pid()),
            m68k::GETUID
            | m68k::GETEUID
            | m68k::GETGID
            | m68k::GETEGID
            | m68k::GETUID32
            | m68k::GETEUID32
            | m68k::GETGID32
            | m68k::GETEGID32 => ok_ret(0),
            m68k::GETGROUPS | m68k::GETGROUPS32 => ok_ret(0),
            m68k::SETGROUPS | m68k::SETGROUPS32 => ok_ret(0),
            m68k::GETRESUID | m68k::GETRESGID | m68k::GETRESUID32 | m68k::GETRESGID32 => {
                // (ruid, euid, suid) を三語書く。
                for a in args.iter().take(3) {
                    if !self.put32(env, *a, 0) {
                        return fail_ret(E::EFAULT);
                    }
                }
                ok_ret(0)
            }
            m68k::SETUID
            | m68k::SETGID
            | m68k::SETREUID
            | m68k::SETREGID
            | m68k::SETRESUID
            | m68k::SETRESGID
            | m68k::SETFSUID
            | m68k::SETFSGID
            | m68k::SETUID32
            | m68k::SETGID32
            | m68k::SETREUID32
            | m68k::SETREGID32
            | m68k::SETRESUID32
            | m68k::SETRESGID32
            | m68k::SETFSUID32
            | m68k::SETFSGID32 => ok_ret(0),
            // ---- ファイル I/O ----
            m68k::READ => Disp::Ret(self.do_read(env, args[0] as u32, args[1], args[2])),
            m68k::PREAD64 => {
                // pread64(fd, buf, len, pad, off_lo, off_hi)
                let off = self.pair(env, 3);
                Disp::Ret(self.do_pread(env, args[0] as u32, args[1], args[2], off))
            }
            m68k::PWRITE64 => {
                // pwrite64(fd, buf, len, pad, off_lo, off_hi)
                let off = self.pair(env, 3);
                Disp::Ret(self.do_pwrite(env, args[0] as u32, args[1], args[2], off))
            }
            m68k::WRITE => Disp::Ret(self.do_write(env, args[0] as u32, args[1], args[2])),
            m68k::READV => Disp::Ret(self.do_readv(env, args[0] as u32, args[1], args[2])),
            m68k::WRITEV => Disp::Ret(self.do_writev(env, args[0] as u32, args[1], args[2])),
            m68k::SENDFILE | m68k::SENDFILE64 => {
                Disp::Ret(self.do_sendfile(env, args[0] as u32, args[1] as u32, args[2], args[3]))
            }
            m68k::OPEN => Disp::Ret(self.do_open(env, args[0], args[1] as u32, args[2] as u32)),
            m68k::OPENAT => {
                if args[0] as i32 != -100 {
                    return fail_ret(E::EBADF);
                }
                Disp::Ret(self.do_open(env, args[1], args[2] as u32, args[3] as u32))
            }
            m68k::CREAT => {
                let flags = m68k::oflag::CREAT | m68k::oflag::TRUNC | 1;
                Disp::Ret(self.do_open(env, args[0], flags, args[1] as u32))
            }
            m68k::CLOSE => {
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
            m68k::LSEEK => Disp::Ret(self.do_lseek(
                env,
                args[0] as u32,
                i64::from(args[1] as u32 as i32),
                args[2] as u32,
            )),
            m68k::LLSEEK => {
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
            m68k::STAT | m68k::STAT64 => {
                Disp::Ret(self.do_stat(env, None, Some(args[0]), args[1], false, false))
            }
            m68k::LSTAT | m68k::LSTAT64 => {
                Disp::Ret(self.do_stat(env, None, Some(args[0]), args[1], true, false))
            }
            m68k::FSTAT | m68k::FSTAT64 => {
                Disp::Ret(self.do_stat(env, Some(args[0] as u32), None, args[1], false, false))
            }
            m68k::FSTATAT64 => {
                if args[0] as i32 != -100 {
                    return fail_ret(E::EBADF);
                }
                let lstat = args[3] & 0x100 != 0; // AT_SYMLINK_NOFOLLOW
                Disp::Ret(self.do_stat(env, None, Some(args[1]), args[2], lstat, false))
            }
            m68k::STATX => {
                // statx(dirfd, path, flags, mask, buf)
                let dirfd = args[0] as i32;
                let lstat = args[2] & 0x100 != 0;
                if dirfd == -100 {
                    Disp::Ret(self.do_stat(env, None, Some(args[1]), args[4], lstat, true))
                } else if dirfd >= 0 && args[2] & 0x1000 != 0 {
                    // 実 fd + AT_EMPTY_PATH(0x1000) + 空 path は fd 自身
                    // の fstat。dirfd 相対のパス解決は未対応。
                    match self.read_cstr(env, args[1]) {
                        Ok(p) if p.is_empty() => Disp::Ret(self.do_stat(
                            env,
                            Some(dirfd as u32),
                            None,
                            args[4],
                            lstat,
                            true,
                        )),
                        Ok(_) => fail_ret(E::ENOSYS),
                        Err(e) => fail_ret(e),
                    }
                } else {
                    fail_ret(E::EBADF)
                }
            }
            // ---- アクセス・属性 ----
            m68k::ACCESS => {
                let path = match self.read_cstr(env, args[0]) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                match polyisa_host::stat(&self.host_path(&path)) {
                    Ok(_) => ok_ret(0),
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            m68k::FACCESSAT | m68k::FACCESSAT2 => {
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
            m68k::CHMOD | m68k::FCHMOD | m68k::FCHMODAT => ok_ret(0),
            m68k::CHOWN
            | m68k::FCHOWN
            | m68k::LCHOWN
            | m68k::FCHOWNAT
            | m68k::LCHOWN32
            | m68k::FCHOWN32
            | m68k::CHOWN32 => ok_ret(0),
            // ---- ディレクトリと名前 ----
            m68k::GETDENTS64 => {
                Disp::Ret(self.do_getdents64(env, args[0] as u32, args[1], args[2]))
            }
            m68k::GETDENTS => fail_ret(E::ENOSYS),
            m68k::GETCWD => {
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
            m68k::CHDIR => {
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
            m68k::FCHDIR => ok_ret(0),
            m68k::MKDIR | m68k::MKDIRAT => {
                let idx = if n == m68k::MKDIR { 0 } else { 1 };
                let path = match self.read_cstr(env, args[idx]) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                match std::fs::create_dir(self.host_path(&path)) {
                    Ok(()) => ok_ret(0),
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            m68k::RMDIR => {
                let path = match self.read_cstr(env, args[0]) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                match std::fs::remove_dir(self.host_path(&path)) {
                    Ok(()) => ok_ret(0),
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            m68k::UNLINK | m68k::UNLINKAT => {
                let idx = if n == m68k::UNLINK { 0 } else { 1 };
                let path = match self.read_cstr(env, args[idx]) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                match std::fs::remove_file(self.host_path(&path)) {
                    Ok(()) => ok_ret(0),
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            m68k::RENAME | m68k::RENAMEAT => {
                let (a, b) = if n == m68k::RENAME {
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
            m68k::LINK | m68k::LINKAT => {
                // link(old,new) / linkat(olddirfd,old,newdirfd,new,flags)。
                // AT_FDCWD 以外の dirfd は未対応。
                let (a, b) = if n == m68k::LINK {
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
            m68k::SYMLINK | m68k::SYMLINKAT => {
                let (a, b) = if n == m68k::SYMLINK {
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
            m68k::READLINK => Disp::Ret(self.do_readlink(env, args[0], args[1], args[2])),
            m68k::READLINKAT => {
                if args[0] as i32 != -100 {
                    return fail_ret(E::EBADF);
                }
                Disp::Ret(self.do_readlink(env, args[1], args[2], args[3]))
            }
            m68k::TRUNCATE | m68k::TRUNCATE64 | m68k::FTRUNCATE | m68k::FTRUNCATE64 => match n {
                m68k::TRUNCATE | m68k::TRUNCATE64 => {
                    let path = match self.read_cstr(env, args[0]) {
                        Ok(p) => p,
                        Err(e) => return fail_ret(e),
                    };
                    // truncate64 は len が d2:d3（lo:hi）。
                    let len = if n == m68k::TRUNCATE {
                        args[1]
                    } else {
                        self.pair(env, 1)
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
                    // ftruncate64 は fd=d1, len=d2:d3（lo:hi）。
                    let len = if n == m68k::FTRUNCATE {
                        args[1]
                    } else {
                        self.pair(env, 1)
                    };
                    match self.file_of(fd).and_then(|f| {
                        f.set_len(len).map_err(|_| m68k::errno::EIO)?;
                        Ok(())
                    }) {
                        Ok(()) => ok_ret(0),
                        Err(e) => fail_ret(e),
                    }
                }
            },
            // ---- モード・マウント等（EPERM）----
            m68k::MKNOD
            | m68k::MKNODAT
            | m68k::MOUNT
            | m68k::UMOUNT
            | m68k::UMOUNT2
            | m68k::PIVOT_ROOT
            | m68k::CHROOT
            | m68k::REBOOT
            | m68k::ACCT
            | m68k::INIT_MODULE
            | m68k::DELETE_MODULE
            | m68k::SWAPON
            | m68k::SWAPOFF
            | m68k::SETDOMAINNAME
            | m68k::SETHOSTNAME => fail_ret(E::EPERM),
            m68k::UMASK => {
                let old = self.umask;
                self.umask = args[0] as u32 & 0o777;
                ok_ret(u64::from(old))
            }
            // ---- ディスクリプタ操作 ----
            m68k::DUP => match self.fds.file(args[0] as u32) {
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
            m68k::DUP2 | m68k::DUP3 => {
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
            m68k::FCNTL | m68k::FCNTL64 => {
                Disp::Ret(self.do_fcntl(env, args[0] as u32, args[1] as u32, args[2]))
            }
            m68k::IOCTL => Disp::Ret(self.do_ioctl(env, args[0] as u32, args[1], args[2])),
            m68k::PIPE | m68k::PIPE2 => fail_ret(E::ENOSYS),
            // ---- メモリ ----
            m68k::BRK => Disp::Ret(self.do_brk(env, args[0])),
            m68k::MMAP2 => Disp::Ret(self.do_mmap(env, args[0], args[1], args[2], args[3])),
            m68k::MUNMAP => {
                let pages = args[1].div_ceil(4096);
                env.backend.mem.unmap(VirtAddr(args[0] & !0xfff), pages);
                ok_ret(0)
            }
            m68k::MPROTECT => {
                let mut p = 0u8;
                if args[2] & m68k::prot::READ != 0 {
                    p |= Perms::R.0;
                }
                if args[2] & m68k::prot::WRITE != 0 {
                    p |= Perms::W.0;
                }
                if args[2] & m68k::prot::EXEC != 0 {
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
            m68k::UNAME => Disp::Ret(self.do_uname(env, args[0])),
            m68k::SYSINFO => Disp::Ret(self.do_sysinfo(env, args[0])),
            m68k::MREMAP => fail_ret(E::ENOMEM),
            m68k::MADVISE
            | m68k::MINCORE
            | m68k::MSYNC
            | m68k::MLOCK
            | m68k::MUNLOCK
            | m68k::MLOCKALL
            | m68k::MUNLOCKALL
            | m68k::MLOCK2
            | m68k::FADVISE64
            | m68k::READAHEAD
            | m68k::FALLOCATE => ok_ret(0),
            // ---- 時間 ----
            m68k::TIME => {
                let secs = now_secs();
                let tp = args[0];
                if tp != 0 && !self.put32(env, tp, secs as u32) {
                    return fail_ret(E::EFAULT);
                }
                ok_ret(secs)
            }
            m68k::GETTIMEOFDAY => {
                let (sec, usec) = now_us();
                let mut ok = true;
                ok &= self.put32(env, args[0], sec as u32);
                ok &= self.put32(env, args[0] + 4, usec as u32);
                if ok { ok_ret(0) } else { fail_ret(E::EFAULT) }
            }
            m68k::SETTIMEOFDAY => ok_ret(0),
            m68k::CLOCK_GETTIME | m68k::CLOCK_GETTIME64 => {
                let mono = args[0] == 1; // CLOCK_MONOTONIC
                let (sec, nsec) = if mono {
                    let us = self.mono_us();
                    (us / 1_000_000, (us % 1_000_000) * 1000)
                } else {
                    now_ns()
                };
                if n == m68k::CLOCK_GETTIME {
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
            m68k::CLOCK_GETRES | m68k::CLOCK_GETRES_TIME64 => {
                if n == m68k::CLOCK_GETRES {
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
            m68k::CLOCK_SETTIME | m68k::CLOCK_SETTIME64 | m68k::CLOCK_ADJTIME | m68k::ADJTIMEX => {
                ok_ret(0)
            }
            m68k::NANOSLEEP | m68k::CLOCK_NANOSLEEP | m68k::CLOCK_NANOSLEEP_TIME64 => ok_ret(0),
            m68k::TIMES => {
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
            m68k::UTIMES | m68k::UTIMENSAT | m68k::UTIMENSAT_TIME64 | m68k::FUTIMESAT => ok_ret(0),
            // ---- 資源 ----
            m68k::UGETRLIMIT => {
                // rlimit { u32 cur, u32 max }。RLIMIT_INFINITY 相当。
                let mut ok = true;
                ok &= self.put32(env, args[1], 0xffff_ffff);
                ok &= self.put32(env, args[1] + 4, 0xffff_ffff);
                if ok { ok_ret(0) } else { fail_ret(E::EFAULT) }
            }
            m68k::PRLIMIT64 => {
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
            m68k::SETRLIMIT => ok_ret(0),
            m68k::GETRUSAGE => {
                if args[1] != 0 {
                    let _ = self.put32(env, args[1], 0);
                }
                ok_ret(0)
            }
            // getpriority(which, who) は nice 値を返す。最小権限の 20 を返す。
            m68k::GETPRIORITY => ok_ret(20),
            m68k::SETPRIORITY | m68k::NICE => ok_ret(0),
            m68k::SCHED_SETPARAM | m68k::SCHED_SETSCHEDULER | m68k::SCHED_YIELD => ok_ret(0),
            m68k::SCHED_GETPARAM | m68k::SCHED_GETSCHEDULER => {
                if args[1] != 0 {
                    let _ = self.put32(env, args[1], 0);
                }
                ok_ret(0)
            }
            m68k::SCHED_GET_PRIORITY_MAX => ok_ret(99),
            m68k::SCHED_GET_PRIORITY_MIN => ok_ret(1),
            m68k::SCHED_RR_GET_INTERVAL | m68k::SCHED_RR_GET_INTERVAL_TIME64 => {
                let _ = self.put_timespec(env, args[1], 0, 1_000_000);
                ok_ret(0)
            }
            m68k::SCHED_SETAFFINITY => ok_ret(0),
            m68k::SCHED_GETAFFINITY => {
                // cpu0 だけのマスク。
                let mut b = vec![0u8; args[1].min(128) as usize];
                b[0] = 1;
                match self.write_bytes(env, args[2], &b) {
                    Ok(()) => ok_ret(0),
                    Err(e) => fail_ret(e),
                }
            }
            m68k::GETCPU => {
                if args[0] != 0 {
                    let _ = self.put32(env, args[0], 0);
                }
                if args[1] != 0 {
                    let _ = self.put32(env, args[1], 0);
                }
                ok_ret(0)
            }
            m68k::IOPRIO_SET => ok_ret(0),
            m68k::IOPRIO_GET => ok_ret(0),
            m68k::GETITIMER | m68k::SETITIMER => ok_ret(0),
            // ---- シグナル（受け付けるだけ）----
            m68k::SIGACTION
            | m68k::RT_SIGACTION
            | m68k::SIGPROCMASK
            | m68k::RT_SIGPROCMASK
            | m68k::SIGPENDING
            | m68k::RT_SIGPENDING
            | m68k::SIGSUSPEND
            | m68k::RT_SIGSUSPEND
            | m68k::RT_SIGTIMEDWAIT
            | m68k::RT_SIGQUEUEINFO
            | m68k::SIGALTSTACK
            | m68k::RT_TGSIGQUEUEINFO => ok_ret(0),
            m68k::RT_SIGRETURN => ok_ret(0),
            m68k::KILL | m68k::TKILL | m68k::TGKILL => {
                if args[0] == 0 || args[0] == self.pid {
                    ok_ret(0)
                } else {
                    fail_ret(E::ESRCH)
                }
            }
            // ---- スレッド・同期 ----
            m68k::FUTEX | m68k::FUTEX_TIME64 => {
                // 単一スレッド。WAKE は 0、WAIT は EAGAIN と同義で即抜け。
                ok_ret(0)
            }
            m68k::SET_TID_ADDRESS => {
                let pid = self.pid() as u32;
                if args[0] != 0 {
                    let _ = self.put32(env, args[0], pid);
                }
                ok_ret(u64::from(pid))
            }
            m68k::SET_ROBUST_LIST => ok_ret(0),
            m68k::GET_ROBUST_LIST => fail_ret(E::ENOSYS),
            // ---- 選択・poll・epoll・eventfd・timerfd は wait 正準層へ ----
            m68k::PAUSE => ok_ret(0),
            // ---- ファイルシステム情報 ----
            m68k::STATFS => Disp::Ret(self.do_statfs(env, args[1], false)),
            m68k::FSTATFS => Disp::Ret(self.do_statfs(env, args[1], false)),
            m68k::STATFS64 => Disp::Ret(self.do_statfs(env, args[2], true)),
            m68k::FSTATFS64 => Disp::Ret(self.do_statfs(env, args[2], true)),
            m68k::USTAT => ok_ret(0),
            // ---- 属性拡張 ----
            m68k::SETXATTR | m68k::LSETXATTR | m68k::FSETXATTR => ok_ret(0),
            m68k::GETXATTR
            | m68k::LGETXATTR
            | m68k::FGETXATTR
            | m68k::LISTXATTR
            | m68k::LLISTXATTR
            | m68k::FLISTXATTR => fail_ret(E::ENOTSUP),
            m68k::REMOVEXATTR | m68k::LREMOVEXATTR | m68k::FREMOVEXATTR => ok_ret(0),
            // ---- 認証・機能 ----
            m68k::CAPGET | m68k::CAPSET => ok_ret(0),
            m68k::PERSONALITY => ok_ret(0),
            m68k::PRCTL | m68k::SECCOMP => ok_ret(0),
            m68k::SYSLOG
            | m68k::QUOTACTL
            | m68k::PTRACE
            | m68k::USELIB
            | m68k::VHANGUP
            | m68k::SYSFS
            | m68k::BDFLUSH
            | m68k::NFSSERVCTL
            | m68k::ADD_KEY
            | m68k::REQUEST_KEY
            | m68k::KEYCTL
            | m68k::KEXEC_LOAD
            | m68k::LOOKUP_DCOOKIE
            | m68k::REMAP_FILE_PAGES
            | m68k::MBIND
            | m68k::GET_MEMPOLICY
            | m68k::SET_MEMPOLICY
            | m68k::MIGRATE_PAGES
            | m68k::MOVE_PAGES
            | m68k::UNSHARE
            | m68k::MOUNT_SETATTR
            | m68k::OPEN_TREE
            | m68k::MOVE_MOUNT
            | m68k::FSOPEN
            | m68k::PIDFD_OPEN
            | m68k::PIDFD_GETFD
            | m68k::PIDFD_SEND_SIGNAL
            | m68k::CLONE3
            | m68k::CLOSE_RANGE
            | m68k::OPENAT2
            | m68k::PROCESS_MADVISE
            | m68k::FUTEX_WAITV
            | m68k::KCMP
            | m68k::PROCESS_VM_READV
            | m68k::PROCESS_VM_WRITEV
            | m68k::SETNS
            | m68k::FANOTIFY_INIT
            | m68k::FANOTIFY_MARK
            | m68k::NAME_TO_HANDLE_AT
            | m68k::OPEN_BY_HANDLE_AT
            | m68k::BPF
            | m68k::USERFAULTFD
            | m68k::PERF_EVENT_OPEN
            | m68k::IO_SETUP
            | m68k::IO_DESTROY
            | m68k::IO_GETEVENTS
            | m68k::IO_SUBMIT
            | m68k::IO_CANCEL
            | m68k::IO_URING_SETUP
            | m68k::IO_PGETEVENTS_TIME64
            | m68k::MEMBARRIER
            | m68k::RSEQ
            | m68k::COPY_FILE_RANGE
            | m68k::SPLICE
            | m68k::TEE
            | m68k::VMSPLICE
            | m68k::PKEY_MPROTECT
            | m68k::PKEY_ALLOC
            | m68k::PKEY_FREE
            | m68k::FINIT_MODULE
            | m68k::SCHED_SETATTR
            | m68k::SCHED_GETATTR
            | m68k::RENAMEAT2
            | m68k::SENDMMSG
            | m68k::RECVMMSG
            | m68k::RECVMMSG_TIME64
            | m68k::SEMTIMEDOP_TIME64 => fail_ret(E::ENOSYS),
            // ---- ソケット・イベント ----
            m68k::SOCKETCALL
            | m68k::SOCKET
            | m68k::BIND
            | m68k::CONNECT
            | m68k::LISTEN
            | m68k::GETSOCKNAME
            | m68k::GETPEERNAME
            | m68k::SOCKETPAIR
            | m68k::SENDTO
            | m68k::RECVFROM
            | m68k::SHUTDOWN
            | m68k::SETSOCKOPT
            | m68k::GETSOCKOPT
            | m68k::SENDMSG
            | m68k::RECVMSG
            | m68k::ACCEPT4 => self.sock_call(env, n, &args),
            m68k::SEMGET
            | m68k::SEMCTL
            | m68k::MSGSND
            | m68k::MSGRCV
            | m68k::MSGGET
            | m68k::MSGCTL
            | m68k::SHMAT
            | m68k::SHMDT
            | m68k::SHMGET
            | m68k::SHMCTL => fail_ret(E::ENOSYS),
            m68k::INOTIFY_INIT
            | m68k::INOTIFY_ADD_WATCH
            | m68k::INOTIFY_RM_WATCH
            | m68k::INOTIFY_INIT1
            | m68k::TIMER_CREATE
            | m68k::TIMER_SETTIME
            | m68k::TIMER_GETTIME
            | m68k::TIMER_GETOVERRUN
            | m68k::TIMER_DELETE
            | m68k::TIMER_SETTIME64
            | m68k::TIMER_GETTIME64
            | m68k::MQ_OPEN
            | m68k::MQ_UNLINK
            | m68k::MQ_TIMEDSEND
            | m68k::MQ_TIMEDRECEIVE
            | m68k::MQ_NOTIFY
            | m68k::MQ_GETSETATTR
            | m68k::MQ_TIMEDSEND_TIME64
            | m68k::MQ_TIMEDRECEIVE_TIME64
            | m68k::RT_SIGTIMEDWAIT_TIME64 => fail_ret(E::ENOSYS),
            // ---- 同期・その他成功系 ----
            m68k::SYNC | m68k::FDATASYNC | m68k::SYNCFS | m68k::FLOCK => ok_ret(0),
            m68k::GETRANDOM => Disp::Ret(self.do_getrandom(env, args[0], args[1])),
            _ => Disp::Unimpl,
        }
    }
}
