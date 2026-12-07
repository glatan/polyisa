// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS Linux のファイル記述子入出力・ファイル属性・ディレクトリ走査系システムコールである。

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};

use polyisa_engine::bare::BareEnv;
use polyisa_mem::{Endian, VirtAddr};

use super::{Abi, Disp, FsLayout, Linux, ReadFd, U32x, WriteFd, get_reg, reg, ret};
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

    /// ホストのメタデータをゲストの stat 系構造体に写す。
    /// `wide` は n64/o32 の stat64/stat の区別ではなく stat64 系 112 バイト形式を
    /// 使うとき真。o32 の古い `struct stat` は別形式。
    pub(super) fn put_stat64(&self, env: &mut BareEnv, addr: u64, md: &polyisa_host::Stat) -> bool {
        // MIPS stat64 レイアウト（o32 は 32 ビット型、n64 は同形 112B）。
        // u32 dev + 12 pad, u64 ino, u32 mode, u32 nlink, u32 uid, u32 gid,
        // u32 rdev + 12 pad, i64 size, i32 atime, u32 ansec, i32 mtime, u32 mnsec,
        // i32 ctime, u32 cnsec, u32 blksize, u32 pad2, i64 blocks
        let w32 = |v: u64| -> [u8; 4] {
            match self.endian {
                Endian::Be => (v as u32).to_be_bytes(),
                Endian::Le => (v as u32).to_le_bytes(),
            }
        };
        let w64 = |v: u64| -> [u8; 8] {
            match self.endian {
                Endian::Be => v.to_be_bytes(),
                Endian::Le => v.to_le_bytes(),
            }
        };
        let mut b = [0u8; 112];
        let mut p = |off: usize, bytes: &[u8]| b[off..off + bytes.len()].copy_from_slice(bytes);
        p(0, &w32(md.dev));
        p(16, &w64(md.ino));
        p(24, &w32(u64::from(md.mode)));
        p(28, &w32(md.nlink));
        p(32, &w32(u64::from(md.uid)));
        p(36, &w32(u64::from(md.gid)));
        p(40, &w32(md.rdev));
        p(56, &w64(md.size));
        p(64, &w32(md.atime as u64));
        p(68, &w32(md.atime_nsec as u64));
        p(72, &w32(md.mtime as u64));
        p(76, &w32(md.mtime_nsec as u64));
        p(80, &w32(md.ctime as u64));
        p(84, &w32(md.ctime_nsec as u64));
        p(88, &w32(md.blksize));
        p(96, &w64(md.blocks));
        env.backend.mem.write(VirtAddr(addr), &b).is_ok()
    }

    /// n64 の `struct stat`（112B、上と同形だが時刻が 64 ビット）。
    pub(super) fn put_stat_n64(
        &self,
        env: &mut BareEnv,
        addr: u64,
        md: &polyisa_host::Stat,
    ) -> bool {
        // u32 dev + 12 pad, u64 ino, u32 mode, u32 nlink, u32 uid, u32 gid,
        // u32 rdev + 12 pad, i64 size,
        // u32 atime, u32 ansec, u32 mtime, u32 mnsec, u32 ctime, u32 cnsec,
        // u32 blksize, u32 pad2, u64 blocks
        let w32 = |v: u64| -> [u8; 4] {
            match self.endian {
                Endian::Be => (v as u32).to_be_bytes(),
                Endian::Le => (v as u32).to_le_bytes(),
            }
        };
        let w64 = |v: u64| -> [u8; 8] {
            match self.endian {
                Endian::Be => v.to_be_bytes(),
                Endian::Le => v.to_le_bytes(),
            }
        };
        let mut b = [0u8; 112];
        let mut p = |off: usize, bytes: &[u8]| b[off..off + bytes.len()].copy_from_slice(bytes);
        p(0, &w32(md.dev));
        p(16, &w64(md.ino));
        p(24, &w32(u64::from(md.mode)));
        p(28, &w32(md.nlink));
        p(32, &w32(u64::from(md.uid)));
        p(36, &w32(u64::from(md.gid)));
        p(40, &w32(md.rdev));
        p(56, &w64(md.size));
        p(64, &w32(md.atime as u64));
        p(68, &w32(md.atime_nsec as u64));
        p(72, &w32(md.mtime as u64));
        p(76, &w32(md.mtime_nsec as u64));
        p(80, &w32(md.ctime as u64));
        p(84, &w32(md.ctime_nsec as u64));
        p(88, &w32(md.blksize));
        p(96, &w64(md.blocks));
        env.backend.mem.write(VirtAddr(addr), &b).is_ok()
    }

    /// o32 の古い `struct stat`（136 バイト）。
    pub(super) fn put_stat_o32(
        &self,
        env: &mut BareEnv,
        addr: u64,
        md: &polyisa_host::Stat,
    ) -> bool {
        let w32 = |v: i64| -> [u8; 4] {
            match self.endian {
                Endian::Be => (v as u32).to_be_bytes(),
                Endian::Le => (v as u32).to_le_bytes(),
            }
        };
        let mut b = [0u8; 136];
        let mut p = |off: usize, v: i64| b[off..off + 4].copy_from_slice(&w32(v));
        p(0, md.dev as i64);
        p(16, md.ino as i64);
        p(20, i64::from(md.mode));
        p(24, md.nlink as i64);
        p(28, i64::from(md.uid));
        p(32, i64::from(md.gid));
        p(36, md.rdev as i64);
        p(52, md.size as i64);
        p(60, md.atime);
        p(64, md.atime_nsec);
        p(68, md.mtime);
        p(72, md.mtime_nsec);
        p(76, md.ctime);
        p(80, md.ctime_nsec);
        p(84, md.blksize as i64);
        p(88, md.blocks as i64);
        env.backend.mem.write(VirtAddr(addr), &b).is_ok()
    }

    /// ABI に合った stat を書く。
    pub(super) fn put_stat(
        &self,
        env: &mut BareEnv,
        addr: u64,
        md: &polyisa_host::Stat,
        wide64: bool,
    ) -> bool {
        match (self.abi, wide64) {
            (Abi::N64, _) => self.put_stat_n64(env, addr, md),
            (Abi::N32, _) | (Abi::O32, true) => self.put_stat64(env, addr, md),
            (Abi::O32, false) => self.put_stat_o32(env, addr, md),
        }
    }

    /// fstat/stat/stat64/lstat/fstatat 共通の解決。
    pub(super) fn do_stat(
        &mut self,
        env: &mut BareEnv,
        fd: Option<u32>,
        path_addr: u64,
        out: u64,
        wide64: bool,
        _no_follow: bool,
    ) -> u64 {
        let md = if let Some(fd) = fd {
            match fd {
                0..=2 => match polyisa_host::stat(&format!("/proc/self/fd/{fd}")) {
                    Ok(m) => m,
                    Err(e) => {
                        return self
                            .fail_host(env, e.raw_os_error().unwrap_or(mips::errno::EIO as i32));
                    }
                },
                _ => match self.fds.file(fd) {
                    Some(f) => match polyisa_host::fstat(f) {
                        Ok(m) => m,
                        Err(e) => {
                            return self.fail_host(
                                env,
                                e.raw_os_error().unwrap_or(mips::errno::EIO as i32),
                            );
                        }
                    },
                    None => return self.fail(env, mips::errno::EBADF),
                },
            }
        } else {
            let path = match self.read_cstr(env, path_addr) {
                Ok(p) => p,
                Err(e) => return self.fail(env, e),
            };
            match polyisa_host::stat(&self.host_path(&path)) {
                Ok(m) => m,
                Err(e) => {
                    return self
                        .fail_host(env, e.raw_os_error().unwrap_or(mips::errno::EIO as i32));
                }
            }
        };
        if self.put_stat(env, out, &md, wide64) {
            Self::ret(env, 0)
        } else {
            self.fail(env, mips::errno::EFAULT)
        }
    }

    /// `getdents64`。linux_dirent64: u64 d_ino, u64 d_off, u16 d_reclen, u8 d_type, name\0。
    pub(super) fn do_getdents64(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        count: u64,
    ) -> u64 {
        let path = self.fds.path_of(fd).map(str::to_string).unwrap_or_default();
        if path.is_empty() {
            return self.fail(env, mips::errno::ENOTDIR);
        }
        let rd = match std::fs::read_dir(&path) {
            Ok(r) => r,
            Err(e) => {
                return self.fail_host(env, e.raw_os_error().unwrap_or(mips::errno::EIO as i32));
            }
        };
        let mut out = Vec::new();
        let mut entries: Vec<(u64, String, u8)> = rd
            .filter_map(std::result::Result::ok)
            .map(|e| {
                let ino = polyisa_host::dirent_ino(&e);
                let ft = e.file_type().ok();
                let t = if ft.is_some_and(|t| t.is_dir()) {
                    4u8
                } else if ft.is_some_and(|t| t.is_symlink()) {
                    10
                } else {
                    0
                };
                (ino, e.file_name().to_string_lossy().into_owned(), t)
            })
            .collect();
        entries.sort_by_key(|e| e.0);
        // "." と ".." を先頭に足す。
        let mut all = vec![(1u64, ".".to_string(), 4u8), (1, "..".to_string(), 4u8)];
        all.extend(entries);
        let count = count as usize;
        let w64 = |v: u64| match self.endian {
            Endian::Be => v.to_be_bytes(),
            Endian::Le => v.to_le_bytes(),
        };
        let w16 = |v: u16| match self.endian {
            Endian::Be => v.to_be_bytes(),
            Endian::Le => v.to_le_bytes(),
        };
        // ディレクトリ位置を fd ごとに持ち、続きから返す。先頭から
        // 返し続けると呼び出し側が終了しない。
        let mut pos = *self.dir_pos.get(&fd).unwrap_or(&0);
        let mut emitted = 0usize;
        for (i, (ino, name, t)) in all.iter().enumerate().skip(pos) {
            let reclen = 19 + name.len() + 1;
            let aligned = reclen.next_multiple_of(8);
            if out.len() + aligned > count {
                break;
            }
            out.extend_from_slice(&w64(*ino));
            // d_off は次エントリの位置（最後は out.len()+aligned）。
            out.extend_from_slice(&w64((i + 1) as u64));
            out.extend_from_slice(&w16(aligned as u16));
            out.push(*t);
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            out.resize(out.len() + (aligned - reclen), 0);
            pos += 1;
            emitted += 1;
        }
        if emitted > 0 {
            self.dir_pos.insert(fd, pos);
        }
        match self.write_bytes(env, buf, &out) {
            Ok(()) => Self::ret(env, out.len() as u64),
            Err(e) => self.fail(env, e),
        }
    }

    /// `readlink`/`readlinkat`。
    pub(super) fn do_readlink(
        &mut self,
        env: &mut BareEnv,
        path_addr: u64,
        buf: u64,
        len: u64,
    ) -> u64 {
        let path = match self.read_cstr(env, path_addr) {
            Ok(p) => p,
            Err(e) => return self.fail(env, e),
        };
        let host = self.host_path(&path);
        // /proc/self/exe はゲストの exe_path へ。
        let target = if host == "/proc/self/exe" {
            self.exe_path.clone()
        } else {
            match std::fs::read_link(&host) {
                Ok(t) => t.to_string_lossy().into_owned(),
                Err(e) => {
                    return self
                        .fail_host(env, e.raw_os_error().unwrap_or(mips::errno::EIO as i32));
                }
            }
        };
        let n = target.len().min(len as usize);
        match self.write_bytes(env, buf, &target.as_bytes()[..n]) {
            Ok(()) => Self::ret(env, n as u64),
            Err(e) => self.fail(env, e),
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

    /// `statfs`/`fstatfs`/`statfs64`/`fstatfs64`。
    /// MIPS の形式は汎用と並びが違い、f_frsize が f_bsize の直後に来る。
    /// layout は `FsLayout` を見る。値は合成（実 fs を反映しない）。
    pub(super) fn do_statfs(&mut self, env: &mut BareEnv, addr: u64, layout: FsLayout) -> u64 {
        let w32 = |v: u32| match self.endian {
            Endian::Be => v.to_be_bytes(),
            Endian::Le => v.to_le_bytes(),
        };
        let w64 = |v: u64| match self.endian {
            Endian::Be => v.to_be_bytes(),
            Endian::Le => v.to_le_bytes(),
        };
        // フィールド（type, bsize, frsize, blocks, bfree, files, ffree,
        // bavail, namelen）の合成値。
        let fields = [
            0xEF53u64,
            4096,
            4096,
            1 << 22,
            1 << 21,
            1 << 20,
            1 << 19,
            1 << 20,
            255,
        ];
        let mut b = vec![0u8; layout.size()];
        match layout {
            FsLayout::Short => {
                // u32 の列 + fsid(8B) + namelen + spare[6]。68 バイト。
                for (i, v) in fields[..8].iter().enumerate() {
                    b[i * 4..i * 4 + 4].copy_from_slice(&w32(*v as u32));
                }
                b[40..44].copy_from_slice(&w32(fields[8] as u32));
            }
            FsLayout::W64 => {
                // u32 三つ + pad + u64 五つ + fsid(8B) + namelen + spare[6]。
                // 92 バイト。
                for (i, v) in fields[..3].iter().enumerate() {
                    b[i * 4..i * 4 + 4].copy_from_slice(&w32(*v as u32));
                }
                for (i, v) in fields[3..8].iter().enumerate() {
                    b[16 + i * 8..24 + i * 8].copy_from_slice(&w64(*v));
                }
                b[64..68].copy_from_slice(&w32(fields[8] as u32));
            }
            FsLayout::Full => {
                // u64 の列 + fsid(8B) + namelen + spare[6]u64。128 バイト。
                for (i, v) in fields[..8].iter().enumerate() {
                    b[i * 8..i * 8 + 8].copy_from_slice(&w64(*v));
                }
                b[72..80].copy_from_slice(&w64(fields[8]));
            }
        }
        match self.write_bytes(env, addr, &b) {
            Ok(()) => Self::ret(env, 0),
            Err(e) => self.fail(env, e),
        }
    }

    /// `ustat`。f_tfree/f_tinode はポインタ幅、f_fname/f_fpack は 6B の列。
    pub(super) fn do_ustat(&mut self, env: &mut BareEnv, addr: u64) -> u64 {
        let ptr = (self.abi.ptr_bits() / 8) as usize;
        let mut b = vec![0u8; ptr * 2 + 12];
        let w = |v: u64| match (self.abi.ptr_bits(), self.endian) {
            (32, Endian::Be) => (v as u32).to_be_bytes().to_vec(),
            (32, Endian::Le) => (v as u32).to_le_bytes().to_vec(),
            (_, Endian::Be) => v.to_be_bytes().to_vec(),
            (_, Endian::Le) => v.to_le_bytes().to_vec(),
        };
        b[..ptr].copy_from_slice(&w(1 << 20));
        b[ptr..ptr * 2].copy_from_slice(&w(1 << 20));
        match self.write_bytes(env, addr, &b) {
            Ok(()) => Self::ret(env, 0),
            Err(e) => self.fail(env, e),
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

    /// `statx`（asm-generic と同じ 256B 構造）。
    pub(super) fn do_statx(&mut self, env: &mut BareEnv, path_addr: u64, out: u64) -> u64 {
        let path = match self.read_cstr(env, path_addr) {
            Ok(p) => p,
            Err(e) => return self.fail(env, e),
        };
        let md = match polyisa_host::stat(&self.host_path(&path)) {
            Ok(m) => m,
            Err(e) => {
                return self.fail_host(env, e.raw_os_error().unwrap_or(mips::errno::EIO as i32));
            }
        };
        let mut b = [0u8; 256];
        let w32 = |v: u32| match self.endian {
            Endian::Be => v.to_be_bytes(),
            Endian::Le => v.to_le_bytes(),
        };
        let w64 = |v: u64| match self.endian {
            Endian::Be => v.to_be_bytes(),
            Endian::Le => v.to_le_bytes(),
        };
        b[0..4].copy_from_slice(&w32(0x1fff)); // mask = STATX_ALL
        b[4..8].copy_from_slice(&w32(4096)); // blksize
        b[8..16].copy_from_slice(&w64(0x1fff)); // attributes
        b[16..20].copy_from_slice(&w32(md.nlink as u32));
        b[20..24].copy_from_slice(&w32(md.uid));
        b[24..28].copy_from_slice(&w32(md.gid));
        b[28..32].copy_from_slice(&w32(md.mode as u16 as u32));
        b[40..48].copy_from_slice(&w64(md.ino));
        b[48..56].copy_from_slice(&w64(md.size));
        b[56..64].copy_from_slice(&w64(md.blocks));
        b[64..72].copy_from_slice(&w64(0x1fff)); // attributes_mask
        // atime/mtime/ctime/btime は sec i64 + nsec u32 + pad
        b[80..88].copy_from_slice(&w64(md.atime as u64));
        b[88..92].copy_from_slice(&w32(md.atime_nsec as u32));
        // btime はホストでは取れない。0 のまま。
        b[112..120].copy_from_slice(&w64(md.ctime as u64));
        b[120..124].copy_from_slice(&w32(md.ctime_nsec as u32));
        b[128..136].copy_from_slice(&w64(md.mtime as u64));
        b[136..140].copy_from_slice(&w32(md.mtime_nsec as u32));
        b[144..148].copy_from_slice(&w32(md.rdev as u32));
        b[152..156].copy_from_slice(&w32(md.dev as u32));
        match self.write_bytes(env, out, &b) {
            Ok(()) => Self::ret(env, 0),
            Err(e) => self.fail(env, e),
        }
    }

    /// パス一つを取る削除系。未対応のものは ENOSYS。
    pub(super) fn unimpl_path1(&mut self, env: &mut BareEnv) -> Disp {
        let __a0 = self.arg(env, 0);
        let path = match self.read_cstr(env, __a0) {
            Ok(p) => p,
            Err(e) => return self.fail_ret(env, e),
        };
        let host = self.host_path(&path);
        let nr = reg(env, 2) & 0xffff_ffff;
        match self.abi.name(nr) {
            Some("unlink") | Some("rmdir") => {
                let r = if self.abi.name(nr) == Some("unlink") {
                    std::fs::remove_file(&host)
                } else {
                    std::fs::remove_dir(&host)
                };
                match r {
                    Ok(()) => ret(Self::ret(env, 0)),
                    Err(e) => self.fail_ret_host(env, e),
                }
            }
            Some("access") | Some("faccessat") => {
                let ok = polyisa_host::stat(&host).is_ok();
                ret(if ok {
                    Self::ret(env, 0)
                } else {
                    self.fail(env, mips::errno::ENOENT)
                })
            }
            _ => self.fail_ret(env, mips::errno::ENOSYS),
        }
    }

    /// dirfd + パス一つ。
    pub(super) fn unimpl_path1_at(&mut self, env: &mut BareEnv, idx: usize) -> Disp {
        let __ai = self.arg(env, idx);
        let path = match self.read_cstr(env, __ai) {
            Ok(p) => p,
            Err(e) => return self.fail_ret(env, e),
        };
        let host = self.host_path(&path);
        let nr = reg(env, 2) & 0xffff_ffff;
        match self.abi.name(nr) {
            Some("unlinkat") => match std::fs::remove_file(&host) {
                Ok(()) => ret(Self::ret(env, 0)),
                Err(e) => self.fail_ret_host(env, e),
            },
            Some("faccessat") | Some("faccessat2") => ret(if polyisa_host::stat(&host).is_ok() {
                Self::ret(env, 0)
            } else {
                self.fail(env, mips::errno::ENOENT)
            }),
            _ => self.fail_ret(env, mips::errno::ENOSYS),
        }
    }

    /// パス二つを取る系（link/rename/symlink）。
    pub(super) fn unimpl_path2(&mut self, env: &mut BareEnv) -> Disp {
        let nr = reg(env, 2) & 0xffff_ffff;
        let name = self.abi.name(nr).unwrap_or("");
        let (a_idx, b_idx) = match name {
            "link" | "rename" | "symlink" => (0, 1),
            "linkat" | "renameat" | "symlinkat" => (1, 3),
            "renameat2" => (1, 3),
            _ => return self.fail_ret(env, mips::errno::ENOSYS),
        };
        let __aa = self.arg(env, a_idx);
        let pa = match self.read_cstr(env, __aa) {
            Ok(p) => p,
            Err(e) => return self.fail_ret(env, e),
        };
        let __ab = self.arg(env, b_idx);
        let pb = match self.read_cstr(env, __ab) {
            Ok(p) => p,
            Err(e) => return self.fail_ret(env, e),
        };
        let (ha, hb) = (self.host_path(&pa), self.host_path(&pb));
        let r = match name {
            "link" | "linkat" => std::fs::hard_link(&ha, &hb),
            "rename" | "renameat" | "renameat2" => std::fs::rename(&ha, &hb),
            "symlink" | "symlinkat" => polyisa_host::symlink(&String::from_utf8_lossy(&pa), &hb),
            _ => return self.fail_ret(env, mips::errno::ENOSYS),
        };
        match r {
            Ok(()) => ret(Self::ret(env, 0)),
            Err(e) => self.fail_ret_host(env, e),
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
