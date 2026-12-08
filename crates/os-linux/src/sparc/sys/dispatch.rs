// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC Linux のシステムコール番号ディスパッチである。

use std::io::{Seek as _, SeekFrom};

use polyisa_engine::bare::BareEnv;
use polyisa_mem::{Perms, VirtAddr};

use super::{
    Disp, Linux, StatFmt, fail_ret, fail_ret_host, is_err_r, is_v9, next_insn, now_ns, now_secs,
    now_us, ok_ret, reg, set_carry, set_reg, trace, wsize,
};
use crate::{TrapOutcome, sparc};

impl Linux {
    /// `ta 0x10`/`ta 0x6d` からの syscall 処理。番号と引数を
    /// ウィンドウ越しに読み、結果を %o0 とキャリー flag に書く。
    pub(super) fn syscall(&mut self, env: &mut BareEnv) -> TrapOutcome {
        let nr = reg(env, 1) & if is_v9(env) { u64::MAX } else { 0xffff_ffff };
        if trace() {
            let name = sparc::name(nr).unwrap_or("?");
            eprintln!(
                "sys {nr} {name} o0={:#x} o1={:#x} o2={:#x} o3={:#x} o4={:#x} o5={:#x}",
                self.arg(env, 0),
                self.arg(env, 1),
                self.arg(env, 2),
                self.arg(env, 3),
                self.arg(env, 4),
                self.arg(env, 5),
            );
        }
        match self.dispatch(env, nr) {
            Disp::Ret(v) => {
                if trace() {
                    eprintln!("  -> {v:#x}");
                }
                if is_err_r(v) {
                    set_carry(env, true);
                    set_reg(env, 8, (v as i64).unsigned_abs());
                } else {
                    set_carry(env, false);
                    set_reg(env, 8, v);
                }
                next_insn(env);
                TrapOutcome::Handled
            }
            Disp::Exit(code) => TrapOutcome::Exit(code),
            Disp::Unimpl => {
                let name = sparc::name(nr).unwrap_or("?");
                if !self.reported.contains(&nr) {
                    self.reported.push(nr);
                    eprintln!("sparc: 未実装の syscall {nr}（{name}）");
                }
                set_carry(env, true);
                set_reg(env, 8, u64::from(sparc::errno::ENOSYS));
                next_insn(env);
                TrapOutcome::Handled
            }
        }
    }

    /// 番号で振り分ける。戻り値は Disp で返し、%o0 は syscall が書く。
    #[allow(clippy::too_many_lines)]
    pub(super) fn dispatch(&mut self, env: &mut BareEnv, n: u64) -> Disp {
        use sparc::errno as E;
        use sparc::nr as N;
        let args: [u64; 6] = std::array::from_fn(|i| self.arg(env, i));
        if let Some(name) = sparc::name(n)
            && crate::wait::NAMES.contains(&name)
        {
            return self.wait_call(env, name, &args);
        }
        match n {
            // ---- プロセス ----
            N::EXIT | N::EXIT_GROUP => Disp::Exit((args[0] & 0xff) as u32),
            N::FORK | N::VFORK | N::CLONE | N::CLONE3 | N::EXECVE | N::EXECVEAT => {
                fail_ret(E::ENOSYS)
            }
            // waitpid 相当。子を作れないので常に ECHILD。
            N::WAIT4 | N::WAITID | N::WAITPID => fail_ret(E::ECHILD),
            N::GETPID | N::GETTID => ok_ret(self.pid()),
            N::GETPPID => ok_ret(0),
            N::GETPGRP | N::GETPGID | N::GETSID => ok_ret(self.pid()),
            N::SETPGID => ok_ret(0),
            N::SETSID => ok_ret(self.pid()),
            N::GETUID
            | N::GETEUID
            | N::GETGID
            | N::GETEGID
            | N::GETUID32
            | N::GETEUID32
            | N::GETGID32
            | N::GETEGID32 => ok_ret(0),
            N::GETGROUPS | N::GETGROUPS32 => ok_ret(0),
            N::SETGROUPS | N::SETGROUPS32 => ok_ret(0),
            N::GETRESUID | N::GETRESGID => {
                // (ruid, euid, suid) をポインタ幅で三語書く。
                for a in args.iter().take(3) {
                    if !self.put_u(env, *a, 0) {
                        return fail_ret(E::EFAULT);
                    }
                }
                ok_ret(0)
            }
            N::SETUID
            | N::SETGID
            | N::SETREUID
            | N::SETREGID
            | N::SETRESUID
            | N::SETRESGID
            | N::SETFSUID
            | N::SETFSGID
            | N::SETUID32
            | N::SETGID32
            | N::SETREUID32
            | N::SETREGID32
            | N::SETFSUID32
            | N::SETFSGID32 => ok_ret(0),
            // ---- ファイル I/O ----
            N::READ => Disp::Ret(self.do_read(env, args[0] as u32, args[1], args[2])),
            N::PREAD64 => {
                // pread64(fd, buf, len, pos)。sparc32 は pos が o4:o5。
                let off = self.arg64(env, 3);
                Disp::Ret(self.do_pread(env, args[0] as u32, args[1], args[2], off))
            }
            N::PWRITE64 => {
                let off = self.arg64(env, 3);
                Disp::Ret(self.do_pwrite(env, args[0] as u32, args[1], args[2], off))
            }
            N::WRITE => Disp::Ret(self.do_write(env, args[0] as u32, args[1], args[2])),
            N::READV => Disp::Ret(self.do_readv(env, args[0] as u32, args[1], args[2])),
            N::WRITEV => Disp::Ret(self.do_writev(env, args[0] as u32, args[1], args[2])),
            N::SENDFILE | N::SENDFILE64 => {
                Disp::Ret(self.do_sendfile(env, args[0] as u32, args[1] as u32, args[2], args[3]))
            }
            N::OPEN => Disp::Ret(self.do_open(env, args[0], args[1] as u32, args[2] as u32)),
            N::OPENAT => {
                if args[0] as i32 != -100 {
                    return fail_ret(E::EBADF);
                }
                Disp::Ret(self.do_open(env, args[1], args[2] as u32, args[3] as u32))
            }
            N::CREAT => {
                let flags = sparc::oflag::CREAT | sparc::oflag::TRUNC | 1;
                Disp::Ret(self.do_open(env, args[0], flags, args[1] as u32))
            }
            N::CLOSE => {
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
            N::LSEEK => {
                let off = if is_v9(env) {
                    args[1] as i64
                } else {
                    i64::from(args[1] as u32 as i32)
                };
                Disp::Ret(self.do_lseek(env, args[0] as u32, off, args[2] as u32))
            }
            N::LLSEEK => {
                // _llseek(fd, hi, lo, result_ptr, whence)
                let fd = args[0] as u32;
                let off = (args[1] << 32) | (args[2] & 0xffff_ffff);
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
            // ---- stat 系 ----
            N::STAT => {
                Disp::Ret(self.do_stat(env, None, Some(args[0]), args[1], false, StatFmt::Stat))
            }
            N::STAT64 => {
                Disp::Ret(self.do_stat(env, None, Some(args[0]), args[1], false, StatFmt::Stat64))
            }
            N::LSTAT | N::OLDLSTAT => {
                Disp::Ret(self.do_stat(env, None, Some(args[0]), args[1], true, StatFmt::Stat))
            }
            N::LSTAT64 => {
                Disp::Ret(self.do_stat(env, None, Some(args[0]), args[1], true, StatFmt::Stat64))
            }
            N::FSTAT => Disp::Ret(self.do_stat(
                env,
                Some(args[0] as u32),
                None,
                args[1],
                false,
                StatFmt::Stat,
            )),
            N::FSTAT64 => Disp::Ret(self.do_stat(
                env,
                Some(args[0] as u32),
                None,
                args[1],
                false,
                StatFmt::Stat64,
            )),
            N::FSTATAT64 => {
                if args[0] as i32 != -100 {
                    return fail_ret(E::EBADF);
                }
                let lstat = args[3] & 0x100 != 0; // AT_SYMLINK_NOFOLLOW
                Disp::Ret(self.do_stat(env, None, Some(args[1]), args[2], lstat, StatFmt::Stat64))
            }
            N::STATX => {
                // statx(dirfd, path, flags, mask, buf)
                let dirfd = args[0] as i32;
                let lstat = args[2] & 0x100 != 0;
                if dirfd == -100 {
                    Disp::Ret(self.do_stat(
                        env,
                        None,
                        Some(args[1]),
                        args[4],
                        lstat,
                        StatFmt::Statx,
                    ))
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
                            StatFmt::Statx,
                        )),
                        Ok(_) => fail_ret(E::ENOSYS),
                        Err(e) => fail_ret(e),
                    }
                } else {
                    fail_ret(E::EBADF)
                }
            }
            // ---- アクセス・属性 ----
            N::ACCESS => {
                let path = match self.read_cstr(env, args[0]) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                match polyisa_host::stat(&self.host_path(&path)) {
                    Ok(_) => ok_ret(0),
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            N::FACCESSAT | N::FACCESSAT2 => {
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
            N::CHMOD | N::FCHMOD | N::FCHMODAT | N::FCHMODAT2 => ok_ret(0),
            N::CHOWN
            | N::FCHOWN
            | N::LCHOWN
            | N::FCHOWNAT
            | N::LCHOWN32
            | N::FCHOWN32
            | N::CHOWN32 => ok_ret(0),
            // ---- ディレクトリと名前 ----
            N::GETDENTS64 => Disp::Ret(self.do_getdents64(env, args[0] as u32, args[1], args[2])),
            N::GETDENTS => fail_ret(E::ENOSYS),
            N::GETCWD => {
                let cwd = if self.cwd.is_empty() {
                    std::env::current_dir()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| "/".to_string())
                } else {
                    self.cwd.clone()
                };
                let b = cwd.as_bytes();
                if args[1] == 0 {
                    return fail_ret(E::EINVAL);
                }
                let n = (b.len() + 1).min(args[1] as usize);
                match self.write_bytes(env, args[0], &b[..n.min(b.len())]) {
                    Ok(()) => {
                        let _ = self.write_bytes(env, args[0].wrapping_add((n - 1) as u64), &[0]);
                        ok_ret(n as u64)
                    }
                    Err(e) => fail_ret(e),
                }
            }
            N::CHDIR => {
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
            N::FCHDIR => ok_ret(0),
            N::MKDIR | N::MKDIRAT => {
                let idx = if n == N::MKDIR { 0 } else { 1 };
                let path = match self.read_cstr(env, args[idx]) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                match std::fs::create_dir(self.host_path(&path)) {
                    Ok(()) => ok_ret(0),
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            N::RMDIR => {
                let path = match self.read_cstr(env, args[0]) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                match std::fs::remove_dir(self.host_path(&path)) {
                    Ok(()) => ok_ret(0),
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            N::UNLINK | N::UNLINKAT => {
                let idx = if n == N::UNLINK { 0 } else { 1 };
                let path = match self.read_cstr(env, args[idx]) {
                    Ok(p) => p,
                    Err(e) => return fail_ret(e),
                };
                match std::fs::remove_file(self.host_path(&path)) {
                    Ok(()) => ok_ret(0),
                    Err(e) => fail_ret_host(e.raw_os_error().unwrap_or(E::EIO as i32)),
                }
            }
            N::RENAME | N::RENAMEAT | N::RENAMEAT2 => {
                let (a, b) = if n == N::RENAME {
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
            N::LINK | N::LINKAT => {
                // link(old,new) / linkat(olddirfd,old,newdirfd,new,flags)。
                // AT_FDCWD 以外の dirfd は未対応。
                let (a, b) = if n == N::LINK {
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
            N::SYMLINK | N::SYMLINKAT => {
                let (a, b) = if n == N::SYMLINK {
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
            N::READLINK => Disp::Ret(self.do_readlink(env, args[0], args[1], args[2])),
            N::READLINKAT => {
                if args[0] as i32 != -100 {
                    return fail_ret(E::EBADF);
                }
                Disp::Ret(self.do_readlink(env, args[1], args[2], args[3]))
            }
            N::TRUNCATE | N::TRUNCATE64 | N::FTRUNCATE | N::FTRUNCATE64 => match n {
                N::TRUNCATE | N::TRUNCATE64 => {
                    let path = match self.read_cstr(env, args[0]) {
                        Ok(p) => p,
                        Err(e) => return fail_ret(e),
                    };
                    // sparc32 の len は 64 ビット引数（o2:o3）。
                    let len = if n == N::TRUNCATE {
                        args[1]
                    } else {
                        self.arg64(env, 1)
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
                    let len = if n == N::FTRUNCATE {
                        args[1]
                    } else {
                        self.arg64(env, 1)
                    };
                    match self.file_of(fd).and_then(|f| {
                        f.set_len(len).map_err(|_| sparc::errno::EIO)?;
                        Ok(())
                    }) {
                        Ok(()) => ok_ret(0),
                        Err(e) => fail_ret(e),
                    }
                }
            },
            // ---- モード・マウント等（EPERM）----
            N::MKNOD
            | N::MKNODAT
            | N::MOUNT
            | N::UMOUNT
            | N::UMOUNT2
            | N::PIVOT_ROOT
            | N::CHROOT
            | N::REBOOT
            | N::ACCT
            | N::INIT_MODULE
            | N::DELETE_MODULE
            | N::SWAPON
            | N::SWAPOFF
            | N::SETDOMAINNAME
            | N::SETHOSTNAME => fail_ret(E::EPERM),
            N::UMASK => {
                let old = self.umask;
                self.umask = args[0] as u32 & 0o777;
                ok_ret(u64::from(old))
            }
            // ---- ディスクリプタ操作 ----
            N::DUP => match self.fds.file(args[0] as u32) {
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
            N::DUP2 | N::DUP3 => {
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
            N::FCNTL | N::FCNTL64 => {
                Disp::Ret(self.do_fcntl(env, args[0] as u32, args[1] as u32, args[2]))
            }
            N::IOCTL => Disp::Ret(self.do_ioctl(env, args[0] as u32, args[1], args[2])),
            N::PIPE | N::PIPE2 => fail_ret(E::ENOSYS),
            // ---- メモリ ----
            N::BRK => Disp::Ret(self.do_brk(env, args[0])),
            N::MMAP => Disp::Ret(self.do_mmap(env, &args, false)),
            N::MMAP2 => Disp::Ret(self.do_mmap(env, &args, true)),
            N::MUNMAP => {
                let pages = args[1].div_ceil(4096);
                env.backend.mem.unmap(VirtAddr(args[0] & !0xfff), pages);
                ok_ret(0)
            }
            N::MPROTECT => {
                let mut p = 0u8;
                if args[2] & sparc::prot::READ != 0 {
                    p |= Perms::R.0;
                }
                if args[2] & sparc::prot::WRITE != 0 {
                    p |= Perms::W.0;
                }
                if args[2] & sparc::prot::EXEC != 0 {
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
            N::UNAME => Disp::Ret(self.do_uname(env, args[0])),
            N::GETPAGESIZE => ok_ret(4096),
            N::SYSINFO => Disp::Ret(self.do_sysinfo(env, args[0])),
            N::MREMAP => fail_ret(E::ENOMEM),
            N::MADVISE
            | N::MINCORE
            | N::MSYNC
            | N::MLOCK
            | N::MUNLOCK
            | N::MLOCKALL
            | N::MUNLOCKALL
            | N::MLOCK2
            | N::FADVISE64
            | N::FADVISE64_64
            | N::READAHEAD
            | N::FALLOCATE => ok_ret(0),
            // ---- 時間 ----
            N::TIME => {
                let secs = now_secs();
                let tp = args[0];
                if tp != 0 && !self.put_u(env, tp, secs) {
                    return fail_ret(E::EFAULT);
                }
                ok_ret(secs)
            }
            N::GETTIMEOFDAY => {
                let (sec, usec) = now_us();
                let ws = wsize(env);
                let mut ok = true;
                ok &= self.put_u(env, args[0], sec);
                ok &= self.put_u(env, args[0] + ws, usec);
                if ok { ok_ret(0) } else { fail_ret(E::EFAULT) }
            }
            N::SETTIMEOFDAY => ok_ret(0),
            N::CLOCK_GETTIME | N::CLOCK_GETTIME64 => {
                let mono = args[0] == 1; // CLOCK_MONOTONIC
                let (sec, nsec) = if mono {
                    let us = self.mono_us();
                    (us / 1_000_000, (us % 1_000_000) * 1000)
                } else {
                    now_ns()
                };
                if n == N::CLOCK_GETTIME {
                    if self.put_timespec(env, args[1], sec, nsec) {
                        ok_ret(0)
                    } else {
                        fail_ret(E::EFAULT)
                    }
                } else {
                    // time64 形式：i64 sec + i64 nsec。
                    let ok = self.put64(env, args[1], sec) && self.put64(env, args[1] + 8, nsec);
                    if ok { ok_ret(0) } else { fail_ret(E::EFAULT) }
                }
            }
            N::CLOCK_GETRES | N::CLOCK_GETRES_TIME64 => {
                if n == N::CLOCK_GETRES {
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
            N::CLOCK_SETTIME | N::CLOCK_SETTIME64 | N::CLOCK_ADJTIME | N::ADJTIMEX => ok_ret(0),
            N::NANOSLEEP | N::CLOCK_NANOSLEEP | N::CLOCK_NANOSLEEP_TIME64 => ok_ret(0),
            N::TIMES => {
                // tms { utime, stime, cutime, cstime }、ポインタ幅の語×4。
                let ws = wsize(env);
                let mut ok = true;
                for i in 0..4 {
                    ok &= self.put_u(env, args[0] + i * ws, 0);
                }
                if ok {
                    ok_ret(self.mono_us() / 10_000)
                } else {
                    fail_ret(E::EFAULT)
                }
            }
            N::UTIME | N::UTIMES | N::UTIMENSAT | N::UTIMENSAT_TIME64 | N::FUTIMESAT => ok_ret(0),
            // ---- 資源 ----
            N::GETRLIMIT => {
                // rlimit { cur, max }、ポインタ幅の語×2。RLIMIT_INFINITY 相当。
                let ws = wsize(env);
                let inf = if is_v9(env) {
                    u64::MAX
                } else {
                    u64::from(u32::MAX)
                };
                let mut ok = true;
                ok &= self.put_u(env, args[1], inf);
                ok &= self.put_u(env, args[1] + ws, inf);
                if ok { ok_ret(0) } else { fail_ret(E::EFAULT) }
            }
            N::PRLIMIT64 => {
                // rlimit64 { u64 cur, u64 max }。
                if args[3] != 0 {
                    let mut ok = true;
                    ok &= self.put64(env, args[3], u64::MAX);
                    ok &= self.put64(env, args[3] + 8, u64::MAX);
                    if !ok {
                        return fail_ret(E::EFAULT);
                    }
                }
                ok_ret(0)
            }
            N::SETRLIMIT => ok_ret(0),
            N::GETRUSAGE => {
                if args[1] != 0 {
                    let _ = self.put_u(env, args[1], 0);
                }
                ok_ret(0)
            }
            // getpriority(which, who) は nice 値を返す。最小権限の 20 を返す。
            N::GETPRIORITY => ok_ret(20),
            N::SETPRIORITY | N::NICE => ok_ret(0),
            N::SCHED_SETPARAM | N::SCHED_SETSCHEDULER | N::SCHED_YIELD => ok_ret(0),
            N::SCHED_GETPARAM | N::SCHED_GETSCHEDULER => {
                if args[1] != 0 {
                    let _ = self.put_u(env, args[1], 0);
                }
                ok_ret(0)
            }
            N::SCHED_GET_PRIORITY_MAX => ok_ret(99),
            N::SCHED_GET_PRIORITY_MIN => ok_ret(1),
            N::SCHED_RR_GET_INTERVAL | N::SCHED_RR_GET_INTERVAL_TIME64 => {
                let _ = self.put_timespec(env, args[1], 0, 1_000_000);
                ok_ret(0)
            }
            N::SCHED_SETAFFINITY | N::SCHED_SET_AFFINITY => ok_ret(0),
            N::SCHED_GETAFFINITY | N::SCHED_GET_AFFINITY => {
                // cpu0 だけのマスク。
                let mut b = vec![0u8; args[1].min(128) as usize];
                b[0] = 1;
                match self.write_bytes(env, args[2], &b) {
                    Ok(()) => ok_ret(0),
                    Err(e) => fail_ret(e),
                }
            }
            N::GETCPU => {
                if args[0] != 0 {
                    let _ = self.put32(env, args[0], 0);
                }
                if args[1] != 0 {
                    let _ = self.put32(env, args[1], 0);
                }
                ok_ret(0)
            }
            N::IOPRIO_SET => ok_ret(0),
            N::IOPRIO_GET => ok_ret(0),
            N::GETITIMER | N::SETITIMER | N::ALARM => ok_ret(0),
            // ---- シグナル（受け付けるだけ）----
            N::SIGACTION
            | N::RT_SIGACTION
            | N::SIGPROCMASK
            | N::RT_SIGPROCMASK
            | N::SIGPENDING
            | N::RT_SIGPENDING
            | N::SIGSUSPEND
            | N::RT_SIGSUSPEND
            | N::RT_SIGTIMEDWAIT
            | N::RT_SIGQUEUEINFO
            | N::SIGALTSTACK
            | N::RT_TGSIGQUEUEINFO
            | N::SIGNAL
            | N::SGETMASK
            | N::SSETMASK => ok_ret(0),
            N::RT_SIGRETURN | N::SIGRETURN => ok_ret(0),
            N::KILL | N::TKILL | N::TGKILL => {
                if args[0] == 0 || args[0] == self.pid {
                    ok_ret(0)
                } else {
                    fail_ret(E::ESRCH)
                }
            }
            // ---- スレッド・同期 ----
            N::FUTEX | N::FUTEX_TIME64 => {
                // 単一スレッド。WAKE は 0、WAIT は即抜け。
                ok_ret(0)
            }
            N::SET_TID_ADDRESS => {
                let pid = self.pid() as u32;
                if args[0] != 0 {
                    let _ = self.put32(env, args[0], pid);
                }
                ok_ret(u64::from(pid))
            }
            N::SET_ROBUST_LIST => ok_ret(0),
            N::GET_ROBUST_LIST => fail_ret(E::ENOSYS),
            // ---- 選択・poll・epoll・eventfd・timerfd は wait 正準層へ ----
            N::PAUSE => ok_ret(0),
            // ---- ファイルシステム情報 ----
            N::STATFS => Disp::Ret(self.do_statfs(env, args[1], false)),
            N::FSTATFS => Disp::Ret(self.do_statfs(env, args[1], false)),
            N::STATFS64 => Disp::Ret(self.do_statfs(env, args[2], true)),
            N::FSTATFS64 => Disp::Ret(self.do_statfs(env, args[2], true)),
            N::USTAT => ok_ret(0),
            // ---- 属性拡張 ----
            N::SETXATTR | N::LSETXATTR | N::FSETXATTR => ok_ret(0),
            N::GETXATTR
            | N::LGETXATTR
            | N::FGETXATTR
            | N::LISTXATTR
            | N::LLISTXATTR
            | N::FLISTXATTR => fail_ret(E::ENOTSUP),
            N::REMOVEXATTR | N::LREMOVEXATTR | N::FREMOVEXATTR => ok_ret(0),
            // ---- 認証・機能 ----
            N::CAPGET | N::CAPSET => ok_ret(0),
            N::PERSONALITY => ok_ret(0),
            N::PRCTL | N::SECCOMP => ok_ret(0),
            N::SYSLOG
            | N::QUOTACTL
            | N::PTRACE
            | N::USELIB
            | N::VHANGUP
            | N::SYSFS
            | N::BDFLUSH
            | N::NFSSERVCTL
            | N::ADD_KEY
            | N::REQUEST_KEY
            | N::KEYCTL
            | N::KEXEC_LOAD
            | N::LOOKUP_DCOOKIE
            | N::REMAP_FILE_PAGES
            | N::MBIND
            | N::GET_MEMPOLICY
            | N::SET_MEMPOLICY
            | N::MIGRATE_PAGES
            | N::MOVE_PAGES
            | N::UNSHARE
            | N::MOUNT_SETATTR
            | N::OPEN_TREE
            | N::MOVE_MOUNT
            | N::FSOPEN
            | N::FSCONFIG
            | N::FSMOUNT
            | N::FSPICK
            | N::PIDFD_OPEN
            | N::PIDFD_GETFD
            | N::PIDFD_SEND_SIGNAL
            | N::CLOSE_RANGE
            | N::OPENAT2
            | N::PROCESS_MADVISE
            | N::FUTEX_WAITV
            | N::KCMP
            | N::PROCESS_VM_READV
            | N::PROCESS_VM_WRITEV
            | N::SETNS
            | N::FANOTIFY_INIT
            | N::FANOTIFY_MARK
            | N::NAME_TO_HANDLE_AT
            | N::OPEN_BY_HANDLE_AT
            | N::BPF
            | N::USERFAULTFD
            | N::PERF_EVENT_OPEN
            | N::IO_SETUP
            | N::IO_DESTROY
            | N::IO_GETEVENTS
            | N::IO_SUBMIT
            | N::IO_CANCEL
            | N::IO_URING_SETUP
            | N::IO_URING_ENTER
            | N::IO_URING_REGISTER
            | N::IO_PGETEVENTS
            | N::IO_PGETEVENTS_TIME64
            | N::MEMBARRIER
            | N::RSEQ
            | N::RSEQ_SLICE_YIELD
            | N::COPY_FILE_RANGE
            | N::SPLICE
            | N::TEE
            | N::VMSPLICE
            | N::PKEY_MPROTECT
            | N::PKEY_ALLOC
            | N::PKEY_FREE
            | N::FINIT_MODULE
            | N::SCHED_SETATTR
            | N::SCHED_GETATTR
            | N::SENDMMSG
            | N::RECVMMSG
            | N::RECVMMSG_TIME64
            | N::SEMTIMEDOP
            | N::SEMTIMEDOP_TIME64
            | N::IPC
            | N::QUERY_MODULE
            | N::CREATE_MODULE
            | N::GET_KERNEL_SYMS
            | N::AFS_SYSCALL
            | N::SYSCTL
            | N::VSERVER
            | N::PERFCTR
            | N::PCICONFIG_READ
            | N::PCICONFIG_WRITE
            | N::UTRAP_INSTALL
            | N::MEMORY_ORDERING
            | N::KERN_FEATURES
            | N::READDIR
            | N::EXECV
            | N::GETDOMAINNAME
            | N::LANDLOCK_CREATE_RULESET
            | N::LANDLOCK_ADD_RULE
            | N::LANDLOCK_RESTRICT_SELF
            | N::PROCESS_MRELEASE
            | N::SET_MEMPOLICY_HOME_NODE
            | N::CACHESTAT
            | N::MAP_SHADOW_STACK
            | N::FUTEX_WAKE
            | N::FUTEX_WAIT
            | N::FUTEX_REQUEUE
            | N::STATMOUNT
            | N::LISTMOUNT
            | N::LSM_GET_SELF_ATTR
            | N::LSM_SET_SELF_ATTR
            | N::LSM_LIST_MODULES
            | N::MSEAL
            | N::SETXATTRAT
            | N::GETXATTRAT
            | N::LISTXATTRAT
            | N::REMOVEXATTRAT
            | N::OPEN_TREE_ATTR
            | N::FILE_GETATTR
            | N::FILE_SETATTR
            | N::LISTNS
            | N::FCHROOT
            | N::RESTART_SYSCALL => fail_ret(E::ENOSYS),
            // ---- ソケット・イベント ----
            N::SOCKETCALL
            | N::SOCKET
            | N::BIND
            | N::CONNECT
            | N::LISTEN
            | N::GETSOCKNAME
            | N::GETPEERNAME
            | N::SOCKETPAIR
            | N::SENDTO
            | N::RECVFROM
            | N::SHUTDOWN
            | N::SETSOCKOPT
            | N::GETSOCKOPT
            | N::SENDMSG
            | N::RECVMSG
            | N::ACCEPT
            | N::ACCEPT4 => self.sock_call(env, n, &args),
            N::SEMGET
            | N::SEMCTL
            | N::MSGSND
            | N::MSGRCV
            | N::MSGGET
            | N::MSGCTL
            | N::SHMAT
            | N::SHMDT
            | N::SHMGET
            | N::SHMCTL => fail_ret(E::ENOSYS),
            N::INOTIFY_INIT
            | N::INOTIFY_ADD_WATCH
            | N::INOTIFY_RM_WATCH
            | N::INOTIFY_INIT1
            | N::TIMER_CREATE
            | N::TIMER_SETTIME
            | N::TIMER_GETTIME
            | N::TIMER_GETOVERRUN
            | N::TIMER_DELETE
            | N::TIMER_SETTIME64
            | N::TIMER_GETTIME64
            | N::MQ_OPEN
            | N::MQ_UNLINK
            | N::MQ_TIMEDSEND
            | N::MQ_TIMEDRECEIVE
            | N::MQ_NOTIFY
            | N::MQ_GETSETATTR
            | N::MQ_TIMEDSEND_TIME64
            | N::MQ_TIMEDRECEIVE_TIME64
            | N::RT_SIGTIMEDWAIT_TIME64
            | N::STIME => fail_ret(E::ENOSYS),
            // ---- 同期・その他成功系 ----
            N::SYNC | N::FSYNC | N::FDATASYNC | N::SYNCFS | N::FLOCK => ok_ret(0),
            N::GETRANDOM => Disp::Ret(self.do_getrandom(env, args[0], args[1])),
            _ => Disp::Unimpl,
        }
    }
}
