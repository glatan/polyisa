// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hexagon Linux のファイル記述子管理および入出力システムコールである。

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};

use polyisa_engine::bare::BareEnv;
use polyisa_mem::Endian;

use super::{Linux, WriteFd, errno, host_errno};

impl Linux {
    pub(super) fn writer(&mut self, fd: u32) -> Result<WriteFd, u64> {
        match fd {
            1 => Ok(WriteFd::Stdout),
            2 => Ok(WriteFd::Stderr),
            _ if self.fds.file(fd).is_some() => Ok(WriteFd::File),
            _ => Err(errno::EBADF),
        }
    }

    pub(super) fn sys_write(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
    ) -> Result<u64, u64> {
        if fd >= 3 && self.fds.target(fd).is_some() && self.fds.file(fd).is_none() {
            // ファイル以外の対象（eventfd 等）は fd 表経由。
            let abi = crate::wait::WaitAbi::generic(4, 8, Endian::Le);
            let t0 = self.wait_epoch();
            let mono = move || t0.elapsed().as_nanos() as u64;
            return match crate::wait::write_other(&mut self.fds, &abi, env, fd, buf, len, 0, &mono)
            {
                Ok(v) => Ok(v),
                Err(e) => Err(u64::from((abi.errno)(e))),
            };
        }
        let data = self.get_bytes(env, buf, len as usize)?;
        match self.writer(fd)? {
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
            WriteFd::File => match self.fds.file_mut(fd).unwrap().write(&data) {
                Ok(n) => Ok(n as u64),
                Err(e) => Err(host_errno(e.raw_os_error())),
            },
        }
    }

    /// iovec は 32 ビット ABI の {u32 base, u32 len} の対（LE）。
    pub(super) fn sys_writev(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        iov: u64,
        cnt: u64,
    ) -> Result<u64, u64> {
        let mut total = 0u64;
        for i in 0..cnt.min(1024) {
            let base = u64::from(self.mem_u32(env, iov + i * 8));
            let len = u64::from(self.mem_u32(env, iov + i * 8 + 4));
            match self.sys_write(env, fd, base, len) {
                Ok(n) => total += n,
                Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
            }
        }
        Ok(total)
    }

    pub(super) fn sys_read(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
    ) -> Result<u64, u64> {
        let len = (len as usize).min(1 << 20);
        if fd >= 3 && self.fds.target(fd).is_some() && self.fds.file(fd).is_none() {
            // ファイル以外の対象（eventfd・timerfd 等）は fd 表経由。
            let abi = crate::wait::WaitAbi::generic(4, 8, Endian::Le);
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
        let mut tmp = vec![0u8; len];
        let n = match fd {
            0 => {
                let avail = self.stdin_buf.len().saturating_sub(self.stdin_pos);
                let n = avail.min(len);
                tmp[..n].copy_from_slice(&self.stdin_buf[self.stdin_pos..self.stdin_pos + n]);
                self.stdin_pos += n;
                n
            }
            _ => match self.fds.file_mut(fd) {
                Some(f) => match f.read(&mut tmp) {
                    Ok(n) => n,
                    Err(e) => return Err(host_errno(e.raw_os_error())),
                },
                None => return Err(errno::EBADF),
            },
        };
        self.put_bytes(env, buf, &tmp[..n])?;
        Ok(n as u64)
    }

    pub(super) fn sys_readv(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        iov: u64,
        cnt: u64,
    ) -> Result<u64, u64> {
        let mut total = 0u64;
        for i in 0..cnt.min(1024) {
            let base = u64::from(self.mem_u32(env, iov + i * 8));
            let len = u64::from(self.mem_u32(env, iov + i * 8 + 4));
            match self.sys_read(env, fd, base, len) {
                Ok(n) => {
                    total += n;
                    if n < len {
                        break;
                    }
                }
                Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
            }
        }
        Ok(total)
    }

    pub(super) fn sys_openat(
        &mut self,
        env: &mut BareEnv,
        dirfd: u64,
        path: u64,
        flags: u64,
        _m: u64,
    ) -> Result<u64, u64> {
        let gpath = self.cstr(env, path)?;
        let Some(full) = self.host_path_followed(dirfd, &gpath) else {
            return Err(errno::EACCES);
        };
        // asm-generic の O_*: ACCMODE=3, CREAT=0o100, EXCL=0o200,
        // TRUNC=0o1000, APPEND=0o2000, DSYNC=0o10000,
        // DIRECT=0o40000, LARGEFILE=0o100000, DIRECTORY=0o200000,
        // NOFOLLOW=0o400000, NOATIME=0o1000000, CLOEXEC=0o2000000。
        // O_DIRECTORY=0o200000 は開いたあとがディレクトリで
        // なければ ENOTDIR。残りのフラグ（O_NOFOLLOW・O_CLOEXEC・
        // O_SYNC 系・O_LARGEFILE）は無視する。
        // Ref: SRC-LINUX — include/uapi/asm-generic/fcntl.h。
        let accmode = flags & 3;
        let mut opt = std::fs::OpenOptions::new();
        opt.read(accmode != 1)
            .write(accmode != 0)
            .append(flags & 0o2000 != 0);
        if flags & 0o100 != 0 {
            opt.create(true);
        }
        if flags & 0o200 != 0 {
            opt.create_new(true);
        }
        if flags & 0o1000 != 0 {
            opt.truncate(true);
        }
        match opt.open(&full) {
            Ok(f) => {
                if flags & 0o200000 != 0 && !std::path::Path::new(&full).is_dir() {
                    return Err(errno::ENOTDIR);
                }
                let fd = self.fds.alloc(polyisa_kernel::FdTarget::File(f));
                self.fds.remember_path(fd, full);
                Ok(u64::from(fd))
            }
            Err(e) => Err(host_errno(e.raw_os_error())),
        }
    }

    /// asm-generic `struct stat64`（fstatat64/fstat64 の出力、
    /// time32・104 バイト・LE）。オフセットは or1k（BE）と同じ
    /// 配列: st_dev u64@0, st_ino u64@8, st_mode u32@16,
    /// st_nlink u32@20, st_uid u32@24, st_gid u32@28,
    /// st_rdev u64@32, __pad1 u64@40, st_size i64@48,
    /// st_blksize i32@56, __pad2 i32@60, st_blocks i64@64,
    /// st_atime i32@72, st_atime_nsec u32@76, st_mtime@80/84,
    /// st_ctime@88/92, __unused u32×2@96。
    /// `sys_llseek(fd, off_hi, off_lo, result*, whence)`。
    /// 結果は result* へ u64（LE）で書き、戻り値は 0
    /// （asm-generic 32 ビットの llseek 規約 — musl の lseek 経路
    /// もこの形で呼ぶ）。
    /// Ref: SRC-LINUX — fs/read_write.c（sys_llseek）.
    pub(super) fn sys_llseek(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        hi: u64,
        lo: u64,
        result: u64,
        whence: u64,
    ) -> Result<u64, u64> {
        let off = ((hi & 0xffff_ffff) << 32) | (lo & 0xffff_ffff);
        let Some(f) = self.fds.file_mut(fd) else {
            return Err(errno::EBADF);
        };
        let w = match whence {
            0 => SeekFrom::Start(off),
            1 => SeekFrom::Current(off as i64),
            2 => SeekFrom::End(off as i64),
            _ => return Err(errno::EINVAL),
        };
        match f.seek(w) {
            Ok(p) => {
                self.put_u64(env, result, p)?;
                Ok(0)
            }
            Err(e) => Err(host_errno(e.raw_os_error())),
        }
    }

    /// `pread64`/`pwrite64` の位置。hexagon は LE なので 64 ビット
    /// 引数対は a[3]=下位, a[4]=上位（BE の or1k と逆）。
    pub(super) fn pos64(a: &[u64; 6]) -> u64 {
        (a[3] & 0xffff_ffff) | ((a[4] & 0xffff_ffff) << 32)
    }

    /// `pread64`。ファイル位置を変えずに読む。
    pub(super) fn sys_pread(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
        off: u64,
    ) -> Result<u64, u64> {
        let len = (len as usize).min(1 << 20);
        let Some(f) = self.fds.file_mut(fd) else {
            return Err(errno::EBADF);
        };
        let mut tmp = vec![0u8; len];
        match polyisa_host::pread(f, &mut tmp, off) {
            Ok(n) => {
                self.put_bytes(env, buf, &tmp[..n])?;
                Ok(n as u64)
            }
            Err(e) => Err(host_errno(e.raw_os_error())),
        }
    }

    /// `pwrite64`。ファイル位置を変えずに書く。
    pub(super) fn sys_pwrite(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
        off: u64,
    ) -> Result<u64, u64> {
        let len = (len as usize).min(1 << 20);
        let data = self.get_bytes(env, buf, len)?;
        let Some(f) = self.fds.file_mut(fd) else {
            return Err(errno::EBADF);
        };
        match polyisa_host::pwrite(f, &data, off) {
            Ok(n) => Ok(n as u64),
            Err(e) => Err(host_errno(e.raw_os_error())),
        }
    }

    /// `sendfile64(out, in, off*, count)`。off* は u64（LE）の
    /// 位置ポインタ（NULL なら in の現位置から進める）。
    pub(super) fn sys_sendfile(
        &mut self,
        env: &mut BareEnv,
        out_fd: u32,
        in_fd: u32,
        off: u64,
        count: u64,
    ) -> Result<u64, u64> {
        let count = (count as usize).min(1 << 24);
        let mut pos: Option<u64> = None;
        if off != 0 {
            pos = Some(self.mem_u64(env, off));
        }
        let data = {
            let Some(f) = self.fds.file_mut(in_fd) else {
                return Err(errno::EBADF);
            };
            if let Some(p) = pos
                && f.seek(SeekFrom::Start(p)).is_err()
            {
                return Err(errno::EINVAL);
            }
            let mut buf = vec![0u8; count];
            match f.read(&mut buf) {
                Ok(n) => {
                    buf.truncate(n);
                    buf
                }
                Err(e) => return Err(host_errno(e.raw_os_error())),
            }
        };
        let n = match self.writer(out_fd)? {
            WriteFd::Stdout => {
                self.io.stdout.extend_from_slice(&data);
                let _ = std::io::stdout().write_all(&data);
                data.len()
            }
            WriteFd::Stderr => {
                self.io.stderr.extend_from_slice(&data);
                let _ = std::io::stderr().write_all(&data);
                data.len()
            }
            WriteFd::File => match self.fds.file_mut(out_fd).unwrap().write(&data) {
                Ok(n) => n,
                Err(e) => return Err(host_errno(e.raw_os_error())),
            },
        };
        if off != 0 {
            self.put_u64(env, off, pos.unwrap_or(0) + n as u64)?;
        }
        Ok(n as u64)
    }

    /// `ioctl`。端末判定（TCGETS=0x5401 など）には ENOTTY、
    /// その他は ENOSYS。
    pub(super) fn sys_ioctl(&mut self, _fd: u32, req: u64, _arg: u64) -> Result<u64, u64> {
        match req {
            0x5401 | 0x5402 | 0x5403 | 0x5413 => Err(errno::ENOTTY),
            _ => Err(errno::ENOSYS),
        }
    }

    /// `fcntl64`。F_DUPFD/F_DUPFD_CLOEXEC は複製、GET/SET 系は
    /// 最小受理。
    pub(super) fn sys_fcntl(&mut self, fd: u32, cmd: u64, arg: u64) -> Result<u64, u64> {
        match cmd {
            // F_DUPFD=0, F_DUPFD_CLOEXEC=1030
            0 | 1030 => {
                let Some(f) = self.fds.file(fd) else {
                    return Err(errno::EBADF);
                };
                let nf = f.try_clone().map_err(|e| host_errno(e.raw_os_error()))?;
                let nfd = self.fds.alloc(polyisa_kernel::FdTarget::File(nf));
                if u64::from(nfd) < arg {
                    self.fds.clear(nfd);
                    return Err(errno::EINVAL);
                }
                Ok(u64::from(nfd))
            }
            // F_GETFD=1, F_GETFL=3
            1 => Ok(0),
            3 => Ok(0o2000002), // O_RDWR|O_LARGEFILE
            // F_SETFD=2, F_SETFL=4
            2 | 4 => Ok(0),
            _ => Err(errno::EINVAL),
        }
    }

    /// `dup`。
    pub(super) fn sys_dup(&mut self, fd: u32) -> Result<u64, u64> {
        let Some(f) = self.fds.file(fd) else {
            return Err(errno::EBADF);
        };
        let nf = f.try_clone().map_err(|e| host_errno(e.raw_os_error()))?;
        Ok(u64::from(
            self.fds.alloc(polyisa_kernel::FdTarget::File(nf)),
        ))
    }

    /// `dup3(oldfd, newfd, flags)`。newfd を指定位置へ複製する。
    pub(super) fn sys_dup3(&mut self, old: u32, new: u32, _flags: u64) -> Result<u64, u64> {
        if old == new {
            return Err(errno::EINVAL);
        }
        let Some(f) = self.fds.file(old) else {
            return Err(errno::EBADF);
        };
        let nf = f.try_clone().map_err(|e| host_errno(e.raw_os_error()))?;
        let path = self.fds.path_of(old).map(str::to_string);
        self.fds
            .place_close(new, polyisa_kernel::FdTarget::File(nf));
        if let Some(p) = path {
            self.fds.remember_path(new, p);
        }
        Ok(u64::from(new))
    }

    /// `copy_file_range`（busybox cp/dd の近似: 事前に読んで
    /// 書き出す。fd 位置は off* を使わない場合にだけ進める —
    pub(super) fn sys_copy_file_range(
        &mut self,
        env: &mut BareEnv,
        in_fd: u32,
        in_off: u64,
        out_fd: u32,
        out_off: u64,
        len: u64,
    ) -> Result<u64, u64> {
        let len = (len as usize).min(1 << 24);
        let ipos = if in_off != 0 {
            Some(self.mem_u64(env, in_off))
        } else {
            None
        };
        let opos = if out_off != 0 {
            Some(self.mem_u64(env, out_off))
        } else {
            None
        };
        let data = {
            let Some(f) = self.fds.file_mut(in_fd) else {
                return Err(errno::EBADF);
            };
            if let Some(p) = ipos
                && f.seek(SeekFrom::Start(p)).is_err()
            {
                return Err(errno::EINVAL);
            }
            let mut buf = vec![0u8; len];
            match f.read(&mut buf) {
                Ok(n) => {
                    buf.truncate(n);
                    buf
                }
                Err(e) => return Err(host_errno(e.raw_os_error())),
            }
        };
        let n = {
            let Some(f) = self.fds.file_mut(out_fd) else {
                return Err(errno::EBADF);
            };
            if let Some(p) = opos
                && f.seek(SeekFrom::Start(p)).is_err()
            {
                return Err(errno::EINVAL);
            }
            match f.write(&data) {
                Ok(n) => n,
                Err(e) => return Err(host_errno(e.raw_os_error())),
            }
        };
        if in_off != 0 {
            self.put_u64(env, in_off, ipos.unwrap_or(0) + n as u64)?;
        }
        if out_off != 0 {
            self.put_u64(env, out_off, opos.unwrap_or(0) + n as u64)?;
        }
        Ok(n as u64)
    }
}
