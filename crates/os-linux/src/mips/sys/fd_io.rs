// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS Linux のファイル記述子管理および入出力系システムコールである。

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};

use polyisa_engine::bare::BareEnv;
use polyisa_mem::Endian;

use super::{Linux, ReadFd, U32x, WriteFd, get_reg};
use crate::mips;

impl Linux {
    /// ゲスト fd をホストの File として取る。
    pub(super) fn file_of(&mut self, fd: u32) -> Result<&mut std::fs::File, u32> {
        self.fds.file_mut(fd).ok_or(mips::errno::EBADF)
    }

    /// 読み出し用に開いている fd の実体を返す。0/1/2 と FdTable の両方を見る。
    pub(super) fn reader(&mut self, fd: u32) -> Result<ReadFd<'_>, u32> {
        match fd {
            0 => Ok(ReadFd::Stdin),
            1 | 2 => Err(mips::errno::EBADF),
            _ => self
                .fds
                .file_mut(fd)
                .map(ReadFd::File)
                .ok_or(mips::errno::EBADF),
        }
    }

    pub(super) fn writer(&mut self, fd: u32) -> Result<WriteFd<'_>, u32> {
        match fd {
            0 => Err(mips::errno::EBADF),
            1 => Ok(WriteFd::Stdout),
            2 => Ok(WriteFd::Stderr),
            _ => self
                .fds
                .file_mut(fd)
                .map(WriteFd::File)
                .ok_or(mips::errno::EBADF),
        }
    }

    /// MIPS `O_*` をホストの `OpenOptions` 用フラグへ写す。
    pub(super) fn open_flags(guest: u32) -> std::fs::OpenOptions {
        use mips::oflag::*;
        let mut oo = std::fs::OpenOptions::new();
        let accmode = guest & 3;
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
            Err(e) => return self.fail(env, e),
        };
        let host = self.host_path(&path);
        if std::env::var_os("POLYISA_MIPS_SYSCALLS").is_some() {
            eprintln!("  open {path:?} -> {host:?}");
        }
        let oo = Self::open_flags(flags);
        let _ = mode;
        match oo.open(&host) {
            Ok(f) => {
                let fd = self.fds.alloc(polyisa_kernel::FdTarget::File(f));
                self.fds.remember_path(fd, host);
                Self::ret(env, u64::from(fd))
            }
            Err(e) => self.fail_host(env, e.raw_os_error().unwrap_or(mips::errno::EIO as i32)),
        }
    }

    /// `read`/`pread`。
    pub(super) fn do_read(&mut self, env: &mut BareEnv, fd: u32, buf: u64, len: u64) -> u64 {
        let len = len.min(1 << 20) as usize;
        let r = match self.reader(fd) {
            Ok(r) => r,
            Err(e) => {
                // ファイル以外の対象（eventfd・timerfd 等）は fd 表経由。
                if e == mips::errno::EBADF && self.fds.target(fd).is_some() {
                    let w = (self.abi.ptr_bits() / 8) as u8;
                    let mut abi = crate::wait::WaitAbi::generic(w, w, self.endian);
                    abi.errno = mips::host_to_mips_errno;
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
                        Ok(v) => Self::ok(env, v),
                        Err(e) => self.fail(env, (abi.errno)(e)),
                    };
                }
                return self.fail(env, e);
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
                    Ok(()) => Self::ret(env, n as u64),
                    Err(e) => self.fail(env, e),
                }
            }
            ReadFd::File(f) => {
                let mut chunk = vec![0u8; len];
                match f.read(&mut chunk) {
                    Ok(n) => match self.write_bytes(env, buf, &chunk[..n]) {
                        Ok(()) => Self::ret(env, n as u64),
                        Err(e) => self.fail(env, e),
                    },
                    Err(e) => {
                        self.fail_host(env, e.raw_os_error().unwrap_or(mips::errno::EIO as i32))
                    }
                }
            }
        }
    }

    /// `write`/`pwrite`。
    pub(super) fn do_write(&mut self, env: &mut BareEnv, fd: u32, buf: u64, len: u64) -> u64 {
        let data = match self.read_bytes(env, buf, len as usize) {
            Ok(d) => d,
            Err(e) => return self.fail(env, e),
        };
        let w = match self.writer(fd) {
            Ok(w) => w,
            Err(e) => {
                // ファイル以外の対象（eventfd 等）は fd 表経由。
                if e == mips::errno::EBADF && self.fds.target(fd).is_some() {
                    let w = (self.abi.ptr_bits() / 8) as u8;
                    let mut abi = crate::wait::WaitAbi::generic(w, w, self.endian);
                    abi.errno = mips::host_to_mips_errno;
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
                        Ok(v) => Self::ok(env, v),
                        Err(e) => self.fail(env, (abi.errno)(e)),
                    };
                }
                return self.fail(env, e);
            }
        };
        match w {
            WriteFd::Stdout => {
                self.io.stdout.extend_from_slice(&data);
                let _ = std::io::Write::write_all(&mut std::io::stdout(), &data);
                Self::ret(env, data.len() as u64)
            }
            WriteFd::Stderr => {
                self.io.stderr.extend_from_slice(&data);
                let _ = std::io::Write::write_all(&mut std::io::stderr(), &data);
                Self::ret(env, data.len() as u64)
            }
            WriteFd::File(f) => match f.write(&data) {
                Ok(n) => Self::ret(env, n as u64),
                Err(e) => self.fail_host(env, e.raw_os_error().unwrap_or(mips::errno::EIO as i32)),
            },
        }
    }

    /// `sendfile`/`sendfile64`。offset==NULL のみ受け付ける（cat が使う形）。
    /// in_fd からチャンク読みして out_fd の writer へ流し、転送数を返す。
    pub(super) fn do_sendfile(
        &mut self,
        env: &mut BareEnv,
        out_fd: u32,
        in_fd: u32,
        off: u64,
        cnt: u64,
    ) -> u64 {
        if off != 0 {
            return self.fail(env, mips::errno::EINVAL);
        }
        let mut left = cnt.min(1 << 22) as usize;
        let mut done = 0u64;
        while left > 0 {
            let n = left.min(64 * 1024);
            let mut buf = vec![0u8; n];
            let got = {
                let r = match self.reader(in_fd) {
                    Ok(r) => r,
                    Err(e) => return self.fail(env, e),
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
                            return self.fail_host(
                                env,
                                e.raw_os_error().unwrap_or(mips::errno::EIO as i32),
                            );
                        }
                    },
                }
            };
            if got == 0 {
                break;
            }
            let w = match self.writer(out_fd) {
                Ok(w) => w,
                Err(e) => return self.fail(env, e),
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
                        return self
                            .fail_host(env, e.raw_os_error().unwrap_or(mips::errno::EIO as i32));
                    }
                },
            };
            done += put as u64;
            left -= got;
            if put < got {
                break;
            }
        }
        Self::ret(env, done)
    }

    /// `readv`/`writev`。
    pub(super) fn do_readv(&mut self, env: &mut BareEnv, fd: u32, iov: u64, cnt: u64) -> u64 {
        let mut total = 0u64;
        let w = u64::from(self.abi.ptr_bits() / 8);
        let dbg = std::env::var_os("POLYISA_MIPS_SYSCALLS").is_some();
        for i in 0..cnt.min(1024) {
            let base = self.mem_u(env, iov + i * 2 * w);
            let len = self.mem_u(env, iov + i * 2 * w + w);
            let n = self.do_read(env, fd, base, len);
            if dbg {
                eprintln!("  readv fd={fd} base={base:#x} len={len:#x} -> {n}");
            }
            if get_reg(env, 7) != 0 {
                return n;
            }
            total = total.wrapping_add(n);
            if n < len {
                break;
            }
        }
        Self::ret(env, total)
    }

    pub(super) fn do_writev(&mut self, env: &mut BareEnv, fd: u32, iov: u64, cnt: u64) -> u64 {
        let mut total = 0u64;
        let w = u64::from(self.abi.ptr_bits() / 8);
        for i in 0..cnt.min(1024) {
            let base = self.mem_u(env, iov + i * 2 * w);
            let len = self.mem_u(env, iov + i * 2 * w + w);
            let n = self.do_write(env, fd, base, len);
            if get_reg(env, 7) != 0 {
                return n;
            }
            total = total.wrapping_add(n);
        }
        Self::ret(env, total)
    }

    /// `lseek`。
    pub(super) fn do_lseek(&mut self, env: &mut BareEnv, fd: u32, off: i64, whence: u32) -> u64 {
        if whence > 2 {
            return self.fail(env, mips::errno::EINVAL);
        }
        // ディレクトリの巻き戻し（rewinddir）は getdents 位置も戻す。
        if whence == 0 && off == 0 {
            self.dir_pos.remove(&fd);
        }
        let f = match self.file_of(fd) {
            Ok(f) => f,
            Err(e) => return self.fail(env, e),
        };
        let w = match whence {
            0 => SeekFrom::Start(off as u64),
            1 => SeekFrom::Current(off),
            2 => SeekFrom::End(off),
            _ => unreachable!(),
        };
        match f.seek(w) {
            Ok(p) => Self::ret(env, p),
            Err(e) => self.fail_host(env, e.raw_os_error().unwrap_or(mips::errno::EIO as i32)),
        }
    }

    /// `ioctl`。TCGETS/TCSETS/TIOCGWINSZ/FIONREAD/TIOCNOTTY だけ。
    pub(super) fn do_ioctl(&mut self, env: &mut BareEnv, fd: u32, req: u64, argp: u64) -> u64 {
        match req {
            mips::ioc::TCGETS | mips::ioc::TCSETS => {
                // tty でない fd には ENOTTY を返す。
                match fd {
                    0..=2 => Self::ret(env, 0),
                    _ => self.fail(env, mips::errno::ENOTTY),
                }
            }
            mips::ioc::TIOCGWINSZ => {
                // winsize { ws_row, ws_col, ws_xpixel, ws_ypixel }。80x24 を返す。
                let row: u16 = 24;
                let col: u16 = 80;
                let mut b = [0u8; 8];
                let e = self.endian;
                let w = |v: u16| match e {
                    Endian::Be => v.to_be_bytes(),
                    Endian::Le => v.to_le_bytes(),
                };
                b[0..2].copy_from_slice(&w(row));
                b[2..4].copy_from_slice(&w(col));
                match self.write_bytes(env, argp, &b) {
                    Ok(()) => Self::ret(env, 0),
                    Err(x) => self.fail(env, x),
                }
            }
            mips::ioc::FIONREAD => {
                let n = 0u32; // stdin は即時読めるバイト数不明。0 を返す
                if self.put::<U32x>(env, argp, U32x(n)) {
                    Self::ret(env, 0)
                } else {
                    self.fail(env, mips::errno::EFAULT)
                }
            }
            mips::ioc::TIOCNOTTY => Self::ret(env, 0),
            _ => self.fail(env, mips::errno::ENOTTY),
        }
    }

    /// `fcntl`/`fcntl64`。FD フラグだけ。
    pub(super) fn do_fcntl(&mut self, env: &mut BareEnv, _fd: u32, cmd: u32, _arg: u64) -> u64 {
        match cmd {
            1 => Self::ret(env, 0), // F_GETFD
            2 => Self::ret(env, 0), // F_SETFD
            3 => Self::ret(env, 0), // F_GETFL（フラグは覚えていない）
            4 => Self::ret(env, 0), // F_SETFL
            _ => self.fail(env, mips::errno::EINVAL),
        }
    }

    pub(super) fn do_pread(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
        pos: u64,
    ) -> u64 {
        let data_len = len.min(1 << 20) as usize;
        match self.reader(fd) {
            Ok(ReadFd::File(f)) => {
                let mut chunk = vec![0u8; data_len];
                match polyisa_host::pread(f, &mut chunk, pos) {
                    Ok(n) => match self.write_bytes(env, buf, &chunk[..n]) {
                        Ok(()) => Self::ret(env, n as u64),
                        Err(e) => self.fail(env, e),
                    },
                    Err(e) => {
                        self.fail_host(env, e.raw_os_error().unwrap_or(mips::errno::EIO as i32))
                    }
                }
            }
            Ok(ReadFd::Stdin) => self.fail(env, mips::errno::ESPIPE),
            Err(e) => self.fail(env, e),
        }
    }

    pub(super) fn do_pwrite(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
        pos: u64,
    ) -> u64 {
        let data = match self.read_bytes(env, buf, len as usize) {
            Ok(d) => d,
            Err(e) => return self.fail(env, e),
        };
        match self.writer(fd) {
            Ok(WriteFd::File(f)) => match polyisa_host::pwrite(f, &data, pos) {
                Ok(n) => Self::ret(env, n as u64),
                Err(e) => self.fail_host(env, e.raw_os_error().unwrap_or(mips::errno::EIO as i32)),
            },
            Ok(_) => self.fail(env, mips::errno::ESPIPE),
            Err(e) => self.fail(env, e),
        }
    }

    /// fd の複製（dup/dup2/dup3）。FdTable が保持する File を複製する。
    pub(super) fn dup_fd(&mut self, old: u32, _min: u32) -> Result<u64, u32> {
        let f = self
            .fds
            .file(old)
            .and_then(|f| f.try_clone().ok())
            .ok_or(mips::errno::EBADF)?;
        let n = self.fds.alloc(polyisa_kernel::FdTarget::File(f));
        Ok(u64::from(n))
    }

    pub(super) fn dup2_fd(&mut self, old: u32, new: u32) -> Result<(), u32> {
        let f = self
            .fds
            .file(old)
            .and_then(|f| f.try_clone().ok())
            .ok_or(mips::errno::EBADF)?;
        self.fds.place_close(new, polyisa_kernel::FdTarget::File(f));
        Ok(())
    }
}
