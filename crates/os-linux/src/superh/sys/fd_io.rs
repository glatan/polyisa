// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SuperH Linux のファイル記述子管理および入出力システムコールである。

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};

use polyisa_engine::bare::BareEnv;
use polyisa_mem::Endian;

use super::{Linux, host_errno};
use crate::superh;

impl Linux {
    /// ゲスト fd をホストの File として取る。
    pub(super) fn file_of(&mut self, fd: u32) -> Result<&mut std::fs::File, u64> {
        self.fds.file_mut(fd).ok_or(u64::from(superh::errno::EBADF))
    }

    /// 読み出し用に開いている fd の実体を返す。0/1/2 と FdTable の両方を見る。
    fn reader(&mut self, fd: u32) -> Result<ReadFd<'_>, u64> {
        match fd {
            0 => Ok(ReadFd::Stdin),
            1 | 2 => Err(u64::from(superh::errno::EBADF)),
            _ => self
                .fds
                .file_mut(fd)
                .map(ReadFd::File)
                .ok_or(u64::from(superh::errno::EBADF)),
        }
    }

    pub(super) fn writer(&mut self, fd: u32) -> Result<WriteFd<'_>, u64> {
        match fd {
            0 => Err(u64::from(superh::errno::EBADF)),
            1 => Ok(WriteFd::Stdout),
            2 => Ok(WriteFd::Stderr),
            _ => self
                .fds
                .file_mut(fd)
                .map(WriteFd::File)
                .ok_or(u64::from(superh::errno::EBADF)),
        }
    }

    /// SH の `O_*`（asm-generic）をホストの `OpenOptions` 用フラグへ写す。
    pub(super) fn open_flags(guest: u32) -> std::fs::OpenOptions {
        use superh::oflag::*;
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

    /// open/openat の共通部。dirfd は AT_FDCWD か fd 保持の
    /// ディレクトリ（fd 経由の相対解決は fd の記憶パスを基底にする）。
    pub(super) fn sys_open(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
        flags: u32,
        mode: u32,
    ) -> Result<u64, u64> {
        const AT_FDCWD: i64 = -100;
        let path = self.get_cstr(env, path_addr)?;
        let base = if path.starts_with(b"/") || dirfd == AT_FDCWD {
            self.host_path(&path)
        } else if let Some(dir) = self.fds.path_of(dirfd as u32) {
            format!(
                "{}/{}",
                dir.trim_end_matches('/'),
                String::from_utf8_lossy(&path)
            )
        } else {
            return Err(u64::from(superh::errno::EBADF));
        };
        let oo = Self::open_flags(flags);
        let _ = mode;
        match oo.open(&base) {
            Ok(f) => {
                let fd = self.fds.alloc(polyisa_kernel::FdTarget::File(f));
                self.fds.remember_path(fd, base);
                Ok(u64::from(fd))
            }
            Err(e) => Err(host_errno(e.raw_os_error())),
        }
    }

    /// `read`/`pread64` の共通部。
    pub(super) fn sys_read(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
    ) -> Result<u64, u64> {
        let len = len.min(1 << 20) as usize;
        if fd >= 3 && self.fds.target(fd).is_some() && self.fds.file(fd).is_none() {
            // ファイル以外の対象（eventfd・timerfd 等）は fd 表経由。
            let abi = crate::wait::WaitAbi::generic(4, 4, self.endian);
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
                Ok(v) => Ok(v),
                Err(e) => Err(u64::from((abi.errno)(e))),
            };
        }
        let r = self.reader(fd)?;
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
                self.put_bytes(env, buf, &chunk[..n])?;
                Ok(n as u64)
            }
            ReadFd::File(f) => {
                let mut chunk = vec![0u8; len];
                match f.read(&mut chunk) {
                    Ok(n) => {
                        self.put_bytes(env, buf, &chunk[..n])?;
                        Ok(n as u64)
                    }
                    Err(e) => Err(host_errno(e.raw_os_error())),
                }
            }
        }
    }

    /// `pread64`。ファイル位置を変えずに offset から読む。
    pub(super) fn sys_pread(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
        off: u64,
    ) -> Result<u64, u64> {
        let len = len.min(1 << 20) as usize;
        let f = self.file_of(fd)?;
        let mut chunk = vec![0u8; len];
        match polyisa_host::pread(f, &mut chunk, off) {
            Ok(n) => {
                self.put_bytes(env, buf, &chunk[..n])?;
                Ok(n as u64)
            }
            Err(e) => Err(host_errno(e.raw_os_error())),
        }
    }

    /// `write`/`pwrite64` の共通部。
    pub(super) fn sys_write(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
    ) -> Result<u64, u64> {
        if fd >= 3 && self.fds.target(fd).is_some() && self.fds.file(fd).is_none() {
            // ファイル以外の対象（eventfd 等）は fd 表経由。
            let abi = crate::wait::WaitAbi::generic(4, 4, self.endian);
            let t0 = self.wait_epoch();
            let mono = move || t0.elapsed().as_nanos() as u64;
            return match crate::wait::write_other(&mut self.fds, &abi, env, fd, buf, len, 0, &mono)
            {
                Ok(v) => Ok(v),
                Err(e) => Err(u64::from((abi.errno)(e))),
            };
        }
        let data = self.get_bytes(env, buf, len as usize)?;
        let w = self.writer(fd)?;
        match w {
            WriteFd::Stdout => {
                self.io.stdout.extend_from_slice(&data);
                let _ = std::io::stdout().write_all(&data);
                Ok(data.len() as u64)
            }
            WriteFd::Stderr => {
                self.io.stderr.extend_from_slice(&data);
                let _ = std::io::stderr().write_all(&data);
                Ok(data.len() as u64)
            }
            WriteFd::File(f) => match f.write(&data) {
                Ok(n) => Ok(n as u64),
                Err(e) => Err(host_errno(e.raw_os_error())),
            },
        }
    }

    /// `pwrite64`。ファイル位置を変えずに offset へ書く。
    pub(super) fn sys_pwrite(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
        off: u64,
    ) -> Result<u64, u64> {
        let len = len.min(1 << 20) as usize;
        let data = self.get_bytes(env, buf, len)?;
        let f = self.file_of(fd)?;
        match polyisa_host::pwrite(f, &data, off) {
            Ok(n) => Ok(n as u64),
            Err(e) => Err(host_errno(e.raw_os_error())),
        }
    }

    /// `readv`（iov は u32 の二つ組）。
    pub(super) fn sys_readv(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        iov: u64,
        cnt: u64,
    ) -> Result<u64, u64> {
        let mut total = 0u64;
        for i in 0..cnt.min(1024) {
            let base = self.mem_u(env, iov + i * 8);
            let len = self.mem_u(env, iov + i * 8 + 4);
            match self.sys_read(env, fd, base, len) {
                Ok(n) => {
                    total = total.wrapping_add(n);
                    if n < len {
                        break;
                    }
                }
                Err(e) => {
                    return if total > 0 { Ok(total) } else { Err(e) };
                }
            }
        }
        Ok(total)
    }

    /// `writev`。
    pub(super) fn sys_writev(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        iov: u64,
        cnt: u64,
    ) -> Result<u64, u64> {
        let mut total = 0u64;
        for i in 0..cnt.min(1024) {
            let base = self.mem_u(env, iov + i * 8);
            let len = self.mem_u(env, iov + i * 8 + 4);
            match self.sys_write(env, fd, base, len) {
                Ok(n) => total = total.wrapping_add(n),
                Err(e) => {
                    return if total > 0 { Ok(total) } else { Err(e) };
                }
            }
        }
        Ok(total)
    }

    /// `lseek`。
    pub(super) fn sys_lseek(&mut self, fd: u32, off: i64, whence: u32) -> Result<u64, u64> {
        if whence > 2 {
            return Err(u64::from(superh::errno::EINVAL));
        }
        if whence == 0 && off == 0 {
            self.dir_pos.remove(&fd);
        }
        let f = self.file_of(fd)?;
        let w = match whence {
            0 => SeekFrom::Start(off as u64),
            1 => SeekFrom::Current(off),
            _ => SeekFrom::End(off),
        };
        match f.seek(w) {
            Ok(p) => Ok(p),
            Err(e) => Err(host_errno(e.raw_os_error())),
        }
    }

    /// `close`。
    pub(super) fn sys_close(&mut self, fd: u32) -> Result<u64, u64> {
        if fd < 3 {
            return Ok(0);
        }
        if self.fds.ent(fd).is_some() {
            self.fds.clear(fd);
            self.dir_pos.remove(&fd);
            Ok(0)
        } else {
            Err(u64::from(superh::errno::EBADF))
        }
    }

    /// `ioctl`。TCGETS/TCSETS/TIOCGWINSZ/FIONREAD だけ。
    pub(super) fn sys_ioctl(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        req: u64,
        argp: u64,
    ) -> Result<u64, u64> {
        const TCGETS: u64 = 0x5401;
        const TCSETS: u64 = 0x5402;
        const TIOCGWINSZ: u64 = 0x5413;
        const FIONREAD: u64 = 0x541b;
        match req {
            TCGETS | TCSETS => {
                if fd > 2 {
                    return Err(u64::from(superh::errno::ENOTTY));
                }
                if req == TCGETS {
                    // termios（36B）。cflag に B38400|CS8 を入れる。
                    let mut b = [0u8; 36];
                    let cflag: u32 = 0x1cb0;
                    let bytes = match self.endian {
                        Endian::Le => cflag.to_le_bytes(),
                        Endian::Be => cflag.to_be_bytes(),
                    };
                    b[8..12].copy_from_slice(&bytes);
                    self.put_bytes(env, argp, &b)?;
                }
                Ok(0)
            }
            TIOCGWINSZ => {
                // winsize { u16 row, col, xpixel, ypixel }。
                self.put16(env, argp, 24)?;
                self.put16(env, argp + 2, 80)?;
                self.put16(env, argp + 4, 0)?;
                self.put16(env, argp + 6, 0)?;
                Ok(0)
            }
            FIONREAD => {
                self.put32(env, argp, 0)?;
                Ok(0)
            }
            _ => Err(u64::from(superh::errno::ENOTTY)),
        }
    }

    /// `fcntl`/`fcntl64`。FD フラグと dup だけ。
    pub(super) fn sys_fcntl(&mut self, fd: u32, cmd: u32, arg: u64) -> Result<u64, u64> {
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
                        Ok(u64::from(nfd))
                    }
                    Err(e) => Err(host_errno(e.raw_os_error())),
                },
                None => Err(u64::from(superh::errno::EBADF)),
            },
            1 => Ok(0), // F_GETFD
            2 => Ok(0), // F_SETFD
            3 => Ok(0), // F_GETFL（フラグは覚えていない — GAP-0060）
            4 => Ok(0), // F_SETFL
            _ => Err(u64::from(superh::errno::EINVAL)),
        }
    }
}

/// `read` 系で返す実体。
enum ReadFd<'a> {
    Stdin,
    File(&'a mut std::fs::File),
}

/// `write` 系で返す実体。
pub(super) enum WriteFd<'a> {
    Stdout,
    Stderr,
    File(&'a mut std::fs::File),
}
