// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC Linux のファイル記述子管理および入出力システムコールである。

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};

use polyisa_engine::bare::BareEnv;
use polyisa_mem::Endian;

use super::{Linux, fail, fail_host, host_errno, is_err_r, is_v9, ret, trace, wsize};
use crate::sparc;

impl Linux {
    /// ゲスト fd をホストの File として取る。
    pub(super) fn file_of(&mut self, fd: u32) -> Result<&mut std::fs::File, u32> {
        self.fds.file_mut(fd).ok_or(sparc::errno::EBADF)
    }

    /// 読み出し用に開いている fd の実体を返す。0/1/2 と FdTable の両方を見る。
    fn reader(&mut self, fd: u32) -> Result<ReadFd<'_>, u32> {
        match fd {
            0 => Ok(ReadFd::Stdin),
            1 | 2 => Err(sparc::errno::EBADF),
            _ => self
                .fds
                .file_mut(fd)
                .map(ReadFd::File)
                .ok_or(sparc::errno::EBADF),
        }
    }

    fn writer(&mut self, fd: u32) -> Result<WriteFd<'_>, u32> {
        match fd {
            0 => Err(sparc::errno::EBADF),
            1 => Ok(WriteFd::Stdout),
            2 => Ok(WriteFd::Stderr),
            _ => self
                .fds
                .file_mut(fd)
                .map(WriteFd::File)
                .ok_or(sparc::errno::EBADF),
        }
    }

    /// sparc の `O_*`（独自表）をホストの `OpenOptions` 用フラグへ写す。
    pub(super) fn open_flags(guest: u32) -> std::fs::OpenOptions {
        use sparc::oflag::*;
        let mut oo = std::fs::OpenOptions::new();
        let accmode = guest & ACCMODE;
        oo.read(accmode != 1).write(accmode != 0);
        oo.append(guest & APPEND != 0);
        if guest & TRUNC != 0 {
            oo.truncate(true);
        }
        if guest & CREAT != 0 {
            oo.create(true);
        }
        if guest & EXCL != 0 {
            oo.create_new(true);
        }
        oo
    }

    /// open/openat の共通部。`dirfd` は AT_FDCWD でなければ EBADF 相当として扱う。
    pub(super) fn do_open(
        &mut self,
        env: &mut BareEnv,
        path_addr: u64,
        flags: u32,
        mode: u32,
    ) -> u64 {
        let path = match self.read_cstr(env, path_addr) {
            Ok(p) => p,
            Err(e) => return fail(e),
        };
        let host = self.host_path(&path);
        if trace() {
            eprintln!("  open {path:?} -> {host:?}");
        }
        let oo = Self::open_flags(flags);
        let _ = mode;
        match oo.open(&host) {
            Ok(f) => {
                let fd = self.fds.alloc(polyisa_kernel::FdTarget::File(f));
                self.fds.remember_path(fd, host);
                ret(u64::from(fd))
            }
            Err(e) => fail_host(e.raw_os_error().unwrap_or(sparc::errno::EIO as i32)),
        }
    }

    /// `read`/`pread64`。
    pub(super) fn do_read(&mut self, env: &mut BareEnv, fd: u32, buf: u64, len: u64) -> u64 {
        let len = len.min(1 << 20) as usize;
        let r = match self.reader(fd) {
            Ok(r) => r,
            Err(e) => {
                // ファイル以外の対象（eventfd・timerfd 等）は fd 表経由。
                if e == sparc::errno::EBADF && self.fds.target(fd).is_some() {
                    let w = if is_v9(env) { 8 } else { 4 };
                    let mut abi = crate::wait::WaitAbi::generic(w, w, Endian::Be);
                    abi.errno = |e| host_errno(e as i32);
                    let t0 = self.wait_epoch();
                    let mono = move || t0.elapsed().as_nanos() as u64;
                    return match crate::wait::read_other(
                        &mut self.fds,
                        &abi,
                        env,
                        fd,
                        buf,
                        len as u64,
                        0,
                        &mono,
                    ) {
                        Ok(v) => ret(v),
                        Err(e) => fail((abi.errno)(e)),
                    };
                }
                return fail(e);
            }
        };
        match r {
            ReadFd::Stdin => {
                let mut chunk = vec![0u8; len];
                let n = if self.stdin_pos < self.stdin_buf.len() {
                    let avail = &self.stdin_buf[self.stdin_pos..];
                    let take = avail.len().min(len);
                    chunk[..take].copy_from_slice(&avail[..take]);
                    self.stdin_pos += take;
                    take
                } else {
                    0
                };
                match self.write_bytes(env, buf, &chunk[..n]) {
                    Ok(()) => ret(n as u64),
                    Err(e) => fail(e),
                }
            }
            ReadFd::File(f) => {
                let mut chunk = vec![0u8; len];
                match f.read(&mut chunk) {
                    Ok(n) => match self.write_bytes(env, buf, &chunk[..n]) {
                        Ok(()) => ret(n as u64),
                        Err(e) => fail(e),
                    },
                    Err(e) => fail_host(e.raw_os_error().unwrap_or(sparc::errno::EIO as i32)),
                }
            }
        }
    }

    /// `pread64`。
    pub(super) fn do_pread(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
        off: u64,
    ) -> u64 {
        let len = len.min(1 << 20) as usize;
        let f = match self.file_of(fd) {
            Ok(f) => f,
            Err(e) => return fail(e),
        };
        let mut chunk = vec![0u8; len];
        match polyisa_host::pread(f, &mut chunk, off) {
            Ok(n) => match self.write_bytes(env, buf, &chunk[..n]) {
                Ok(()) => ret(n as u64),
                Err(e) => fail(e),
            },
            Err(e) => fail_host(e.raw_os_error().unwrap_or(sparc::errno::EIO as i32)),
        }
    }

    /// `write`/`pwrite64`。
    pub(super) fn do_write(&mut self, env: &mut BareEnv, fd: u32, buf: u64, len: u64) -> u64 {
        let data = match self.read_bytes(env, buf, len as usize) {
            Ok(d) => d,
            Err(e) => return fail(e),
        };
        let w = match self.writer(fd) {
            Ok(w) => w,
            Err(e) => {
                // ファイル以外の対象（eventfd 等）は fd 表経由。
                if e == sparc::errno::EBADF && self.fds.target(fd).is_some() {
                    let w = if is_v9(env) { 8 } else { 4 };
                    let mut abi = crate::wait::WaitAbi::generic(w, w, Endian::Be);
                    abi.errno = |e| host_errno(e as i32);
                    let t0 = self.wait_epoch();
                    let mono = move || t0.elapsed().as_nanos() as u64;
                    return match crate::wait::write_other(
                        &mut self.fds,
                        &abi,
                        env,
                        fd,
                        buf,
                        len,
                        0,
                        &mono,
                    ) {
                        Ok(v) => ret(v),
                        Err(e) => fail((abi.errno)(e)),
                    };
                }
                return fail(e);
            }
        };
        match w {
            WriteFd::Stdout => {
                self.io.stdout.extend_from_slice(&data);
                let _ = std::io::Write::write_all(&mut std::io::stdout(), &data);
                ret(data.len() as u64)
            }
            WriteFd::Stderr => {
                self.io.stderr.extend_from_slice(&data);
                let _ = std::io::Write::write_all(&mut std::io::stderr(), &data);
                ret(data.len() as u64)
            }
            WriteFd::File(f) => match f.write(&data) {
                Ok(n) => ret(n as u64),
                Err(e) => fail_host(e.raw_os_error().unwrap_or(sparc::errno::EIO as i32)),
            },
        }
    }

    /// `pwrite64`。ファイル位置を変えずに offset へ書く。
    pub(super) fn do_pwrite(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
        off: u64,
    ) -> u64 {
        let len = len.min(1 << 20) as usize;
        let data = match self.read_bytes(env, buf, len) {
            Ok(d) => d,
            Err(e) => return fail(e),
        };
        let f = match self.file_of(fd) {
            Ok(f) => f,
            Err(e) => return fail(e),
        };
        match polyisa_host::pwrite(f, &data, off) {
            Ok(n) => ret(n as u64),
            Err(e) => fail_host(e.raw_os_error().unwrap_or(sparc::errno::EIO as i32)),
        }
    }

    /// `sendfile`/`sendfile64`。offset==NULL の形だけ。
    pub(super) fn do_sendfile(
        &mut self,
        _env: &mut BareEnv,
        out_fd: u32,
        in_fd: u32,
        off: u64,
        cnt: u64,
    ) -> u64 {
        if off != 0 {
            return fail(sparc::errno::EINVAL);
        }
        let mut left = cnt.min(1 << 22) as usize;
        let mut done = 0u64;
        while left > 0 {
            let n = left.min(64 * 1024);
            let mut buf = vec![0u8; n];
            let got = {
                let r = match self.reader(in_fd) {
                    Ok(r) => r,
                    Err(e) => return fail(e),
                };
                match r {
                    ReadFd::Stdin => {
                        let avail = self.stdin_buf.len().saturating_sub(self.stdin_pos);
                        let take = avail.min(n);
                        buf[..take].copy_from_slice(
                            &self.stdin_buf[self.stdin_pos..self.stdin_pos + take],
                        );
                        self.stdin_pos += take;
                        take
                    }
                    ReadFd::File(f) => match f.read(&mut buf) {
                        Ok(n) => n,
                        Err(e) => {
                            return fail_host(e.raw_os_error().unwrap_or(sparc::errno::EIO as i32));
                        }
                    },
                }
            };
            if got == 0 {
                break;
            }
            let w = match self.writer(out_fd) {
                Ok(w) => w,
                Err(e) => return fail(e),
            };
            let put = match w {
                WriteFd::Stdout => {
                    self.io.stdout.extend_from_slice(&buf[..got]);
                    let _ = std::io::Write::write_all(&mut std::io::stdout(), &buf[..got]);
                    got
                }
                WriteFd::Stderr => {
                    self.io.stderr.extend_from_slice(&buf[..got]);
                    let _ = std::io::Write::write_all(&mut std::io::stderr(), &buf[..got]);
                    got
                }
                WriteFd::File(f) => match f.write(&buf[..got]) {
                    Ok(n) => n,
                    Err(e) => {
                        return fail_host(e.raw_os_error().unwrap_or(sparc::errno::EIO as i32));
                    }
                },
            };
            done += put as u64;
            left -= got;
            if put < got {
                break;
            }
        }
        ret(done)
    }

    /// `readv`/`writev`（iov はポインタ幅の語の二つ組）。
    pub(super) fn do_readv(&mut self, env: &mut BareEnv, fd: u32, iov: u64, cnt: u64) -> u64 {
        let ws = wsize(env);
        let mut total = 0u64;
        for i in 0..cnt.min(1024) {
            let base = self.mem_u(env, iov + i * 2 * ws);
            let len = self.mem_u(env, iov + i * 2 * ws + ws);
            let n = self.do_read(env, fd, base, len);
            if is_err_r(n) {
                return n;
            }
            total = total.wrapping_add(n);
            if n < len {
                break;
            }
        }
        ret(total)
    }

    pub(super) fn do_writev(&mut self, env: &mut BareEnv, fd: u32, iov: u64, cnt: u64) -> u64 {
        let ws = wsize(env);
        let mut total = 0u64;
        for i in 0..cnt.min(1024) {
            let base = self.mem_u(env, iov + i * 2 * ws);
            let len = self.mem_u(env, iov + i * 2 * ws + ws);
            let n = self.do_write(env, fd, base, len);
            if is_err_r(n) {
                return n;
            }
            total = total.wrapping_add(n);
        }
        ret(total)
    }

    /// `lseek`/`_llseek`。
    pub(super) fn do_lseek(&mut self, _env: &mut BareEnv, fd: u32, off: i64, whence: u32) -> u64 {
        if whence > 2 {
            return fail(sparc::errno::EINVAL);
        }
        if whence == 0 && off == 0 {
            self.dir_pos.remove(&fd);
        }
        let f = match self.file_of(fd) {
            Ok(f) => f,
            Err(e) => return fail(e),
        };
        let w = match whence {
            0 => SeekFrom::Start(off as u64),
            1 => SeekFrom::Current(off),
            2 => SeekFrom::End(off),
            _ => unreachable!(),
        };
        match f.seek(w) {
            Ok(p) => ret(p),
            Err(e) => fail_host(e.raw_os_error().unwrap_or(sparc::errno::EIO as i32)),
        }
    }

    /// `ioctl`。TCGETS/TCSETS/TIOCGWINSZ/FIONREAD だけ。
    /// 番号は sparc 固有（SunOS 型の _IOR/_IOW エンコード）。
    // Ref: SRC-LINUX (7.3) — arch/sparc/include/uapi/asm/ioctls.h.
    pub(super) fn do_ioctl(&mut self, env: &mut BareEnv, fd: u32, req: u64, argp: u64) -> u64 {
        const TCGETS: u64 = 0x4024_5408;
        const TCSETS: u64 = 0x8024_5409;
        const TIOCGWINSZ: u64 = 0x4008_7468;
        const FIONREAD: u64 = 0x4004_667f;
        match req {
            TCGETS | TCSETS => {
                if fd > 2 {
                    return fail(sparc::errno::ENOTTY);
                }
                if req == TCGETS {
                    // termios（36B）。cflag に B38400|CS8 を入れる。
                    let mut b = [0u8; 36];
                    b[8..12].copy_from_slice(&0x1cb0u32.to_be_bytes());
                    let _ = self.write_bytes(env, argp, &b);
                }
                ret(0)
            }
            TIOCGWINSZ => {
                let mut b = [0u8; 8];
                b[0..2].copy_from_slice(&24u16.to_be_bytes());
                b[2..4].copy_from_slice(&80u16.to_be_bytes());
                match self.write_bytes(env, argp, &b) {
                    Ok(()) => ret(0),
                    Err(x) => fail(x),
                }
            }
            FIONREAD => {
                if self.put32(env, argp, 0) {
                    ret(0)
                } else {
                    fail(sparc::errno::EFAULT)
                }
            }
            _ => fail(sparc::errno::ENOTTY),
        }
    }

    /// `fcntl`/`fcntl64`。FD フラグと dup だけ。
    pub(super) fn do_fcntl(&mut self, _env: &mut BareEnv, fd: u32, cmd: u32, arg: u64) -> u64 {
        match cmd {
            // F_DUPFD(0)/F_DUPFD_CLOEXEC(1030)：fd の複製。
            0 | 1030 => match self.fds.file(fd) {
                Some(f) => match f.try_clone() {
                    Ok(g) => {
                        let nfd = self
                            .fds
                            .alloc_where(polyisa_kernel::FdTarget::File(g), |i| {
                                3 + i >= arg as usize
                            });
                        let p = self.fds.path_of(fd).map(str::to_string);
                        if let Some(p) = p {
                            self.fds.remember_path(nfd, p);
                        }
                        ret(u64::from(nfd))
                    }
                    Err(e) => fail_host(e.raw_os_error().unwrap_or(sparc::errno::EIO as i32)),
                },
                None => fail(sparc::errno::EBADF),
            },
            1 => ret(0), // F_GETFD
            2 => ret(0), // F_SETFD
            3 => ret(0), // F_GETFL（フラグは覚えていない）
            4 => ret(0), // F_SETFL
            _ => fail(sparc::errno::EINVAL),
        }
    }
}

/// `read` 系で返す実体。
enum ReadFd<'a> {
    Stdin,
    File(&'a mut std::fs::File),
}

/// `write` 系で返す実体。
enum WriteFd<'a> {
    Stdout,
    Stderr,
    File(&'a mut std::fs::File),
}
