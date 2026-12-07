// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS o32 ABI のシステムコール番号ディスパッチである。

use std::io::{Seek as _, SeekFrom};

use polyisa_engine::bare::BareEnv;
use polyisa_guest_mips::sem;
use polyisa_mem::VirtAddr;
use polyisa_sem::Backend as _;

use super::{Disp, FsLayout, Linux, U32x, U64x, ret};
use crate::{mips, mips_o32};

impl Linux {
    /// o32 の番号（4000 からの通し番号）で振り分ける。
    pub(super) fn dispatch_o32(&mut self, env: &mut BareEnv, n: u64) -> Disp {
        let args: [u64; 8] = std::array::from_fn(|i| self.arg(env, i));
        if let Some(name) = mips_o32::name(4000u64.wrapping_add(n))
            && crate::wait::NAMES.contains(&name)
        {
            return self.wait_call(env, name, &args);
        }
        match n {
            // exit=1, exit_group=246
            1 => Disp::Exit((args[0] & 0xff) as u32),
            246 => Disp::Exit((args[0] & 0xff) as u32),
            // fork=2, vfork は表にない
            2 => self.fail_ret(env, mips::errno::ENOSYS),
            // read=3, write=4
            3 => {
                let fd = args[0] as u32;
                let buf = args[1];
                let len = args[2];
                ret(self.do_read(env, fd, buf, len))
            }
            4 => {
                let fd = args[0] as u32;
                let buf = args[1];
                let len = args[2];
                ret(self.do_write(env, fd, buf, len))
            }
            // open=5, openat=288
            5 => ret(self.do_open(env, args[0], args[1] as u32, args[2] as u32)),
            288 => {
                let dirfd = args[0] as u32;
                if dirfd as i32 != -100 {
                    return self.fail_ret(env, mips::errno::EBADF);
                }
                ret(self.do_open(env, args[1], args[2] as u32, args[3] as u32))
            }
            // close=6
            6 => {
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
            // waitpid=7, wait4=114, waitid=278
            7 | 114 | 278 => self.fail_ret(env, mips::errno::ECHILD),
            // creat=8
            8 => {
                let flags = mips::oflag::CREAT | mips::oflag::TRUNC | 1;
                ret(self.do_open(env, args[0], flags, args[1] as u32))
            }
            // link=9, linkat=296
            9 | 296 => self.unimpl_path2(env),
            // unlink=10, unlinkat=294
            10 => self.unimpl_path1(env),
            294 => {
                let dirfd = args[0] as u32;
                if dirfd as i32 != -100 {
                    return self.fail_ret(env, mips::errno::EBADF);
                }
                self.unimpl_path1_at(env, 1)
            }
            // execve=11
            11 => self.fail_ret(env, mips::errno::ENOSYS),
            // chdir=12, fchdir=133
            12 => {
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
            133 => ret(Self::ret(env, 0)),
            // time=13
            13 => {
                let secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let tp = args[0];
                if tp != 0 && !self.put_u(env, tp, secs) {
                    return self.fail_ret(env, mips::errno::EFAULT);
                }
                ret(Self::ret(env, secs))
            }
            // mknod=14
            14 => self.fail_ret(env, mips::errno::EPERM),
            // chmod=15, fchmod=94, fchmodat=299
            15 | 94 | 299 => ret(Self::ret(env, 0)),
            // lchown=16, chown=202, fchown=95, fchownat=291
            16 | 202 | 95 | 291 => ret(Self::ret(env, 0)),
            // lseek=19, _llseek=140
            19 => {
                let fd = args[0] as u32;
                let off = args[1] as u32 as i32;
                let wh = args[2] as u32;
                ret(self.do_lseek(env, fd, i64::from(off), wh))
            }
            140 => {
                // _llseek(fd, hi, lo, result_ptr, whence)
                let fd = args[0] as u32;
                let hi = u64::from(args[1] as u32);
                let lo = u64::from(args[2] as u32);
                let ptr = args[3];
                let wh = args[4] as u32;
                let off = ((hi << 32) | lo) as i64;
                let f = match self.file_of(fd) {
                    Ok(f) => f,
                    Err(e) => return self.fail_ret(env, e),
                };
                let w = match wh {
                    0 => SeekFrom::Start(off as u64),
                    1 => SeekFrom::Current(off),
                    2 => SeekFrom::End(off),
                    _ => return self.fail_ret(env, mips::errno::EINVAL),
                };
                match f.seek(w) {
                    Ok(p) => {
                        if self.put::<U64x>(env, ptr, U64x(p)) {
                            ret(Self::ret(env, 0))
                        } else {
                            self.fail_ret(env, mips::errno::EFAULT)
                        }
                    }
                    Err(e) => self.fail_ret_host(env, e),
                }
            }
            // getpid=20, getppid=64, gettid=222
            20 => ret(Self::ret(env, self.pid())),
            64 => ret(Self::ret(env, 0)),
            222 => ret(Self::ret(env, self.pid())),
            // mount=21, umount=22, umount2=52, pivot_root=216, reboot=88, swapon, swapoff
            21 | 22 | 52 | 216 | 88 | 115 | 87 => self.fail_ret(env, mips::errno::EPERM),
            // setuid=23, setgid=46, setreuid=70, setregid=71, setresuid=? , setfsuid/setfsgid
            23 | 46 | 70 | 71 => ret(Self::ret(env, 0)),
            // getuid=24, geteuid=49, getgid=47, getegid=50, getgroups=80
            24 | 49 | 47 | 50 => ret(Self::ret(env, 0)),
            80 => ret(Self::ret(env, 0)),
            81 => ret(Self::ret(env, 0)),
            // setpgid=57, getpgid=132, getsid=151, setsid=66
            57 | 132 | 66 => ret(Self::ret(env, self.pid())),
            151 => ret(Self::ret(env, self.pid())),
            // utime=30, utimes=267, utimensat=316
            30 | 267 | 316 => ret(Self::ret(env, 0)),
            // access=33, faccessat=300, faccessat2=439
            33 => self.unimpl_path1(env),
            300 => {
                let dirfd = args[0] as u32;
                if dirfd as i32 != -100 {
                    return self.fail_ret(env, mips::errno::EBADF);
                }
                self.unimpl_path1_at(env, 1)
            }
            439 => self.fail_ret(env, mips::errno::ENOSYS),
            // nice=34, getpriority=96, setpriority=97
            34 => ret(Self::ret(env, 0)),
            96 => ret(Self::ret(env, 0)),
            97 => ret(Self::ret(env, 0)),
            // sync=36, fsync=118, fdatasync=152, sync_file_range=305, msync=144
            36 | 118 | 152 | 305 | 144 => {
                let fd = if n != 36 { args[0] as u32 } else { 0 };
                if n != 36
                    && let Some(f) = self.fds.file(fd)
                {
                    let _ = f.sync_all();
                }
                ret(Self::ret(env, 0))
            }
            // kill=37, tkill=236, tgkill=266
            37 | 236 | 266 => {
                let _ = args[0];
                ret(Self::ret(env, 0))
            }
            // rename=38, renameat=295, renameat2=351
            38 | 295 => self.unimpl_path2(env),
            351 => self.fail_ret(env, mips::errno::ENOSYS),
            // mkdir=39, mkdirat=289
            39 => {
                let __a0 = args[0];
                let path = match self.read_cstr(env, __a0) {
                    Ok(p) => p,
                    Err(e) => return self.fail_ret(env, e),
                };
                match std::fs::create_dir(self.host_path(&path)) {
                    Ok(()) => ret(Self::ret(env, 0)),
                    Err(e) => self.fail_ret_host(env, e),
                }
            }
            289 => {
                let dirfd = args[0] as u32;
                if dirfd as i32 != -100 {
                    return self.fail_ret(env, mips::errno::EBADF);
                }
                let path = match self.read_cstr(env, args[1]) {
                    Ok(p) => p,
                    Err(e) => return self.fail_ret(env, e),
                };
                match std::fs::create_dir(self.host_path(&path)) {
                    Ok(()) => ret(Self::ret(env, 0)),
                    Err(e) => self.fail_ret_host(env, e),
                }
            }
            // rmdir=40
            40 => self.unimpl_path1(env),
            // dup=41, dup2=63, dup3=327
            41 => {
                let fd = args[0] as u32;
                match self.dup_fd(fd, 3) {
                    Ok(n) => ret(Self::ret(env, n)),
                    Err(e) => self.fail_ret(env, e),
                }
            }
            63 => {
                let old = args[0] as u32;
                let new = args[1] as u32;
                match self.dup2_fd(old, new) {
                    Ok(()) => ret(Self::ret(env, u64::from(new))),
                    Err(e) => self.fail_ret(env, e),
                }
            }
            327 => {
                let old = args[0] as u32;
                let new = args[1] as u32;
                match self.dup2_fd(old, new) {
                    Ok(()) => ret(Self::ret(env, u64::from(new))),
                    Err(e) => self.fail_ret(env, e),
                }
            }
            // pipe=42, pipe2=328
            42 | 328 => self.fail_ret(env, mips::errno::ENOSYS),
            // times=43
            43 => {
                let us = self.mono_us();
                // tms {utime, stime, cutime, cstime} *i32 — 値は使わない
                let t = args[0];
                if t != 0 {
                    for i in 0..4u64 {
                        let _ = self.put::<U32x>(env, t + i * 4, U32x(0));
                    }
                }
                ret(Self::ret(env, us / 10_000))
            }
            // brk=45
            45 => ret(self.do_brk(env, args[0])),
            // acct=51
            51 => self.fail_ret(env, mips::errno::ENOSYS),
            // ioctl=54, fcntl=55, fcntl64=220
            54 => {
                let fd = args[0] as u32;
                ret(self.do_ioctl(env, fd, args[1], args[2]))
            }
            55 | 220 => {
                let fd = args[0] as u32;
                ret(self.do_fcntl(env, fd, args[1] as u32, args[2]))
            }
            // setpgid=57 handled above
            // umask=60
            60 => {
                let old = self.umask;
                self.umask = args[0] as u32 & 0o777;
                ret(Self::ret(env, u64::from(old)))
            }
            // ustat=62 → do_ustat
            // dup2=63 handled, getppid=64, getpgrp=65
            65 => ret(Self::ret(env, self.pid())),
            // sigaction=67, sigsuspend=72, sigpending=73
            67 | 72 | 73 | 126 => ret(Self::ret(env, 0)),
            // sethostname=74
            74 => ret(Self::ret(env, 0)),
            // setrlimit=75, getrlimit=76, getrusage=77, prlimit64=338
            75 => ret(Self::ret(env, 0)),
            76 => {
                let p = args[1];
                let lim = [u32::MAX; 2]; // rlim_cur, rlim_max を INF に
                if p != 0
                    && !self.put::<U64x>(
                        env,
                        p,
                        U64x(u64::from(lim[0]) | (u64::from(lim[1]) << 32)),
                    )
                {
                    return self.fail_ret(env, mips::errno::EFAULT);
                }
                ret(Self::ret(env, 0))
            }
            338 => {
                let p = args[3];
                if p != 0 {
                    // prlimit64 {rlim_cur, rlim_max} u64x2 = 16B
                    let _ = self.put::<U64x>(env, p, U64x(u64::MAX));
                    let _ = self.put::<U64x>(env, p + 8, U64x(u64::MAX));
                }
                ret(Self::ret(env, 0))
            }
            77 => ret(Self::ret(env, 0)),
            // gettimeofday=78, settimeofday=79
            78 => {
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
            }
            79 => ret(Self::ret(env, 0)),
            // getgroups=80, setgroups=81 handled
            // symlink=83, symlinkat=297
            83 | 297 => self.unimpl_path2(env),
            // readlink=85, readlinkat=298
            85 => ret(self.do_readlink(env, args[0], args[1], args[2])),
            298 => {
                let dirfd = args[0] as u32;
                if dirfd as i32 != -100 {
                    return self.fail_ret(env, mips::errno::EBADF);
                }
                ret(self.do_readlink(env, args[1], args[2], args[3]))
            }
            // mmap=90（旧形: offset はページ単位ではない。o32 の旧 mmap は引数6）
            90 => {
                // o32 の mmap は fd, offset を stack args で受ける。offset はバイト。
                let addr = args[0];
                let len = args[1];
                let prot = args[2];
                let flags = args[3];
                let _fd = args[4] as u32;
                let _off = args[5];
                if flags & u64::from(mips::mflag::ANONYMOUS) == 0 {
                    return self.fail_ret(env, mips::errno::ENODEV);
                }
                ret(self.do_mmap(env, addr, len, prot, flags))
            }
            // munmap=91
            91 => {
                let addr = args[0];
                let len = args[1].max(1);
                env.backend
                    .mem
                    .unmap(VirtAddr(addr), len.div_ceil(polyisa_mem::PAGE_SIZE));
                ret(Self::ret(env, 0))
            }
            // truncate=92, ftruncate=93, truncate64=211, ftruncate64=212
            92 => {
                let __a0 = args[0];
                let path = match self.read_cstr(env, __a0) {
                    Ok(p) => p,
                    Err(e) => return self.fail_ret(env, e),
                };
                let len = args[1];
                match std::fs::OpenOptions::new()
                    .write(true)
                    .open(self.host_path(&path))
                    .and_then(|f| f.set_len(len))
                {
                    Ok(()) => ret(Self::ret(env, 0)),
                    Err(e) => self.fail_ret_host(env, e),
                }
            }
            93 => {
                let fd = args[0] as u32;
                let len = args[1];
                match self
                    .file_of(fd)
                    .and_then(|f| f.set_len(len).map_err(|_| mips::errno::EIO).map(|_| f))
                {
                    Ok(_) => ret(Self::ret(env, 0)),
                    Err(e) => self.fail_ret(env, e),
                }
            }
            211 => {
                let __a0 = args[0];
                let path = match self.read_cstr(env, __a0) {
                    Ok(p) => p,
                    Err(e) => return self.fail_ret(env, e),
                };
                // o32: len は奇数位置なので a1 にパッド、a2/a3 の語対。
                let len = self.a64(&args, 2);
                match std::fs::OpenOptions::new()
                    .write(true)
                    .open(self.host_path(&path))
                    .and_then(|f| f.set_len(len))
                {
                    Ok(()) => ret(Self::ret(env, 0)),
                    Err(e) => self.fail_ret_host(env, e),
                }
            }
            212 => {
                let fd = args[0] as u32;
                // o32: len は奇数位置なので a1 にパッド、a2/a3 の語対。
                let len = self.a64(&args, 2);
                match self.file_of(fd) {
                    Ok(f) => match f.set_len(len) {
                        Ok(()) => ret(Self::ret(env, 0)),
                        Err(e) => self.fail_ret_host(env, e),
                    },
                    Err(e) => self.fail_ret(env, e),
                }
            }
            // ustat=62（dev 番号は使わない。arg1 のバッファだけを埋める）
            62 => ret(self.do_ustat(env, args[1])),
            // statfs=99, fstatfs=100（68B）、statfs64=255, fstatfs64=256（92B）
            99 | 100 => ret(self.do_statfs(env, args[1], FsLayout::Short)),
            255 | 256 => ret(self.do_statfs(env, args[1], FsLayout::W64)),
            // socketcall=102 と o32 の直番号（4168–4184=168–184、accept4=4334=334）。
            102 | 168..=184 | 334 => {
                let Some(name) = mips_o32::name(4000 + n) else {
                    return self.fail_ret(env, mips::errno::ENOSYS);
                };
                self.sock_call(env, name, &args)
            }
            // stat=106, lstat=107, fstat=108
            106 | 107 => {
                let path = args[0];
                let out = args[1];
                ret(self.do_stat(env, None, path, out, false, n == 107))
            }
            108 => {
                let fd = args[0] as u32;
                let out = args[1];
                ret(self.do_stat(env, Some(fd), 0, out, false, false))
            }
            // stat64=213, lstat64=214, fstat64=215, fstatat64=293
            213 | 214 => {
                let path = args[0];
                let out = args[1];
                ret(self.do_stat(env, None, path, out, true, n == 214))
            }
            215 => {
                let fd = args[0] as u32;
                let out = args[1];
                ret(self.do_stat(env, Some(fd), 0, out, true, false))
            }
            293 => {
                let dirfd = args[0] as u32;
                if dirfd as i32 != -100 {
                    return self.fail_ret(env, mips::errno::EBADF);
                }
                ret(self.do_stat(env, None, args[1], args[2], true, false))
            }
            // lookup_dcookie=247
            // getdents=141（旧 getdents。d_reclen の形式が違う。getdents64 に回す）
            141 => self.fail_ret(env, mips::errno::ENOSYS),
            // _newselect=142, poll=188, ppoll=302 は wait 正準層へ。
            // flock=143
            143 => ret(Self::ret(env, 0)),
            // readv=145, writev=146
            145 => {
                let fd = args[0] as u32;
                ret(self.do_readv(env, fd, args[1], args[2]))
            }
            146 => {
                let fd = args[0] as u32;
                ret(self.do_writev(env, fd, args[1], args[2]))
            }
            // cacheflush=147, cachectl=148, sysmips=149
            147 | 148 => ret(Self::ret(env, 0)),
            149 => ret(Self::ret(env, 0)),
            // getsid=151 handled, fdatasync=152 handled
            // nanosleep=166, clock_nanosleep=265
            166 => {
                let rq = args[0];
                let _rm = args[1];
                let _ = rq;
                ret(Self::ret(env, 0))
            }
            265 => ret(Self::ret(env, 0)),
            // mremap=167
            167 => self.fail_ret(env, mips::errno::ENOMEM),
            // sched_yield=162
            162 => ret(Self::ret(env, 0)),
            // getcpu=312
            312 => {
                let cpu = args[0];
                let node = args[1];
                if cpu != 0 {
                    let _ = self.put::<U32x>(env, cpu, U32x(0));
                }
                if node != 0 {
                    let _ = self.put::<U32x>(env, node, U32x(0));
                }
                ret(Self::ret(env, 0))
            }
            // waitid=278 → ENOSYS 系の扱いは上で済む
            // personality=136
            136 => ret(Self::ret(env, 0)),
            // getrlimit=76 handled, poll=188 handled
            // sigreturn=?
            // rt_sigaction=194, rt_sigprocmask=195, rt_sigpending=196,
            // rt_sigtimedwait=197, rt_sigqueueinfo=198, rt_sigsuspend=199
            194 => {
                // sig は MIPS 番号。ハンドラの記録だけ行う。
                let _signo = args[0];
                let _act = args[1];
                let old = args[2];
                if old != 0 {
                    // kernel sigaction は 24B（handler,flags,mask,restorer）
                    let mut z = [0u8; 24];
                    z[0..4].copy_from_slice(&[0; 4]);
                    let _ = self.write_bytes(env, old, &z);
                }
                ret(Self::ret(env, 0))
            }
            195 => ret(Self::ret(env, 0)),
            196 => {
                let set = args[0];
                if set != 0 {
                    let _ = self.write_bytes(env, set, &[0u8; 16]);
                }
                ret(Self::ret(env, 0))
            }
            197 => self.fail_ret(env, mips::errno::EINTR),
            198 | 332 => ret(Self::ret(env, 0)),
            199 => ret(Self::ret(env, 0)),
            // pread64=200, pwrite64=201
            200 => {
                let fd = args[0] as u32;
                let buf = args[1];
                let len = args[2];
                // o32: pos は a3 にパッドを挟み、スタックの二語（sp+16/sp+20）。
                let pos = self.a64(&args, 4);
                ret(self.do_pread(env, fd, buf, len, pos))
            }
            201 => {
                let fd = args[0] as u32;
                let buf = args[1];
                let len = args[2];
                // o32: pos は a3 にパッドを挟み、スタックの二語（sp+16/sp+20）。
                let pos = self.a64(&args, 4);
                ret(self.do_pwrite(env, fd, buf, len, pos))
            }
            // getcwd=203
            203 => {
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
            // sendfile=207, sendfile64=237
            207 | 237 => {
                ret(self.do_sendfile(env, args[0] as u32, args[1] as u32, args[2], args[3]))
            }
            // mmap2=210
            210 => {
                let addr = args[0];
                let len = args[1];
                let prot = args[2];
                let flags = args[3];
                let _fd = args[4] as u32;
                let _pgoff = args[5];
                if flags & u64::from(mips::mflag::ANONYMOUS) == 0 {
                    return self.fail_ret(env, mips::errno::ENODEV);
                }
                ret(self.do_mmap(env, addr, len, prot, flags))
            }
            // stat64 213-215 handled, fcntl64=220 handled, gettid=222 handled
            // fadvise64=223? o32 216? fadvise64=254?
            // uname=122
            122 => ret(self.do_uname(env, args[0])),
            // set_thread_area=283
            283 => {
                let addr = args[0];
                env.backend.set(sem::hwr_ref(3), addr);
                ret(Self::ret(env, 0))
            }
            // getdents64=219
            219 => {
                let fd = args[0] as u32;
                ret(self.do_getdents64(env, fd, args[1], args[2]))
            }
            // set_tid_address=252
            252 => ret(Self::ret(env, self.pid())),
            // clock_gettime=263, clock_settime=262, clock_gettime64=403
            263 | 403 => {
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
            262 => ret(Self::ret(env, 0)),
            // tgkill=266 handled, utimes=267 handled
            // statx=366
            366 => {
                let dirfd = args[0] as u32;
                if dirfd as i32 != -100 {
                    return self.fail_ret(env, mips::errno::EBADF);
                }
                // statx 構造体は 256B。statx_timestamp 等の配置は asm-generic と同じ。
                ret(self.do_statx(env, args[1], args[4]))
            }
            // rseq=367, set_robust_list=309, prctl=192, membarrier=358
            367 => {
                if args[3] != 0 {
                    return self.fail_ret(env, mips::errno::EINVAL);
                }
                ret(Self::ret(env, 0))
            }
            309 => ret(Self::ret(env, 0)),
            192 => {
                let opt = args[0] as u32;
                // PR_SET_NAME=15 は成功、PR_GET_NAME=16 は名前を返す
                match opt {
                    15 => ret(Self::ret(env, 0)),
                    16 => {
                        let _ = self.write_bytes(env, args[1], b"polyisa\0");
                        ret(Self::ret(env, 0))
                    }
                    _ => ret(Self::ret(env, 0)),
                }
            }
            358 => ret(Self::ret(env, 0)),
            // getrandom=353
            353 => ret(self.do_getrandom(env, args[0], args[1])),
            // memfd_create=354 は wait 正準層へ。
            // sched_getaffinity=240, sched_setaffinity=239
            240 => {
                let set = args[2];
                if set != 0 {
                    let _ = self.write_bytes(env, set, &[1u8]);
                }
                ret(Self::ret(env, 0))
            }
            239 => ret(Self::ret(env, 0)),
            // openat2=437
            437 => self.fail_ret(env, mips::errno::ENOSYS),
            // getgid=47 handled, setgroups=81 handled
            _ => Disp::Unimpl,
        }
    }
}
