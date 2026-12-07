// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC Linux のファイル記述子管理および入出力システムコールである。

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};

use polyisa_engine::bare::BareEnv;
use polyisa_mem::Endian;

use super::{FdMeta, Linux, host_errno};
use crate::parisc::{errno, oflag};

impl Linux {
    /// fd の上限。RLIMIT_NOFILE と一致させる。
    pub(super) const MAX_FD: u32 = 1024;

    /// fd のホストファイル。0–2 は差し替え分だけ返す。
    pub(super) fn file_of(&self, fd: u32) -> Option<&std::fs::File> {
        if fd < 3 {
            self.std_fds[fd as usize].as_ref()
        } else {
            self.fds.file(fd)
        }
    }

    /// `file_of` の可変版。
    pub(super) fn file_of_mut(&mut self, fd: u32) -> Option<&mut std::fs::File> {
        if fd < 3 {
            self.std_fds[fd as usize].as_mut()
        } else {
            self.fds.file_mut(fd)
        }
    }

    /// fd が読み書き可能に開いているか。0–2 は close 状態を見る。
    pub(super) fn fd_open(&self, fd: u32) -> bool {
        if fd < 3 {
            !self.std_closed[fd as usize]
        } else {
            self.fds.ent(fd).is_some()
        }
    }

    /// fd の fcntl 状態。未記録なら 0–2 の既定値（0=RDONLY、
    /// 1/2=WRONLY、いずれも O_LARGEFILE 付き）を返す。
    pub(super) fn fd_meta_of(&self, fd: u32) -> FdMeta {
        self.fd_meta.get(&fd).copied().unwrap_or_else(|| FdMeta {
            flags: (fd.min(2) & 1) | oflag::LARGEFILE as u32,
            cloexec: false,
            created: false,
            desc: u64::from(fd),
        })
    }

    /// 標準 fd の複製に使うホストファイル。差し替え済みは
    /// `try_clone`、未差し替えは /dev/fd/N を開き直して
    /// dup(0–2) を表す。
    pub(super) fn std_clone(&self, fd: u32) -> Result<std::fs::File, u32> {
        if let Some(f) = self.std_fds[fd as usize].as_ref() {
            return f.try_clone().map_err(host_errno);
        }
        if self.std_closed[fd as usize] {
            return Err(errno::EBADF);
        }
        let p = format!("/dev/fd/{fd}");
        let r = std::fs::OpenOptions::new()
            .read(fd == 0)
            .write(fd != 0)
            .open(&p);
        r.or_else(|_| std::fs::File::open(&p)).map_err(host_errno)
    }

    /// FdTable の最小空き fd（EMFILE の検査用）。
    pub(super) fn next_free_fd(&self) -> u32 {
        self.fds
            .first_hole_where(|_| true)
            .map(|i| 3 + i as u32)
            .unwrap_or(3 + self.fds.len() as u32)
    }

    /// FdTable へ置く。MAX_FD を越えるなら EMFILE。
    pub(super) fn alloc_file(&mut self, f: std::fs::File) -> Result<u32, u32> {
        if self.next_free_fd() >= Self::MAX_FD {
            return Err(errno::EMFILE);
        }
        Ok(self.fds.alloc(polyisa_kernel::FdTarget::File(f)))
    }

    /// 標準入力バッファから `n` バイト取り出す。
    pub(super) fn stdin_read(&mut self, n: usize) -> Vec<u8> {
        let rest = &self.stdin_buf[self.stdin_pos.min(self.stdin_buf.len())..];
        let k = rest.len().min(n);
        let data = rest[..k].to_vec();
        self.stdin_pos += k;
        data
    }

    /// ファイル fd から `n` バイト読む。
    pub(super) fn file_read(&mut self, fd: u32, n: usize) -> Result<Vec<u8>, u32> {
        let f = self.file_of_mut(fd).ok_or(errno::EBADF)?;
        let mut buf = vec![0u8; n];
        let k = f.read(&mut buf).map_err(host_errno)?;
        buf.truncate(k);
        Ok(buf)
    }

    /// `data` を fd へ書く。1/2 は差し替えがなければ
    /// capture＋ホスト出力、それ以外はファイル。
    pub(super) fn out_write(&mut self, fd: u32, data: &[u8]) -> Result<usize, u32> {
        match fd {
            0..=2 => {
                if self.std_closed[fd as usize] {
                    return Err(errno::EBADF);
                }
                if let Some(f) = self.std_fds[fd as usize].as_mut() {
                    return f.write(data).map_err(host_errno);
                }
                match fd {
                    0 => Err(errno::EBADF),
                    1 => {
                        self.io.stdout.extend_from_slice(data);
                        let _ = std::io::stdout().write_all(data);
                        Ok(data.len())
                    }
                    _ => {
                        self.io.stderr.extend_from_slice(data);
                        let _ = std::io::stderr().write_all(data);
                        Ok(data.len())
                    }
                }
            }
            _ => self
                .fds
                .file_mut(fd)
                .ok_or(errno::EBADF)?
                .write(data)
                .map_err(host_errno),
        }
    }

    /// `write`。fd の検査は len==0 の早期リターンより先（vfs_write と同順）。
    pub(super) fn sys_write(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
    ) -> Result<u64, u32> {
        if !self.fd_open(fd) || (fd == 0 && self.std_fds[0].is_none()) {
            return Err(errno::EBADF);
        }
        if fd >= 3 && self.fds.target(fd).is_some() && self.fds.file(fd).is_none() {
            // ファイル以外の対象（eventfd 等）は fd 表経由。
            let mut abi = crate::wait::WaitAbi::generic(4, 4, Endian::Be);
            abi.errno = |e| host_errno(std::io::Error::from_raw_os_error(e as i32));
            let t0 = self.wait_epoch();
            let mono = move || t0.elapsed().as_nanos() as u64;
            return match crate::wait::write_other(&mut self.fds, &abi, env, fd, buf, len, 0, &mono)
            {
                Ok(v) => Ok(v),
                Err(e) => Err((abi.errno)(e)),
            };
        }
        let n = usize::try_from(len).unwrap_or(1 << 20).min(1 << 20);
        let data = self.read_bytes(env, buf, n).ok_or(errno::EFAULT)?;
        self.out_write(fd, &data).map(|n| n as u64)
    }

    /// `read`。fd0 は stdin_buf を順送り（差し替え時はファイル）、
    /// ファイルは FdTable。
    pub(super) fn sys_read(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
    ) -> Result<u64, u32> {
        if !self.fd_open(fd) || ((fd == 1 || fd == 2) && self.std_fds[fd as usize].is_none()) {
            return Err(errno::EBADF);
        }
        let n = usize::try_from(len).unwrap_or(1 << 20).min(1 << 20);
        if n == 0 {
            return Ok(0);
        }
        let data = if fd == 0 && self.std_fds[0].is_none() {
            self.stdin_read(n)
        } else if self.fds.target(fd).is_some() && self.fds.file(fd).is_none() {
            // ファイル以外の対象（eventfd・timerfd 等）は fd 表経由。
            let mut abi = crate::wait::WaitAbi::generic(4, 4, Endian::Be);
            abi.errno = |e| host_errno(std::io::Error::from_raw_os_error(e as i32));
            let t0 = self.wait_epoch();
            let mono = move || t0.elapsed().as_nanos() as u64;
            return match crate::wait::read_other(&mut self.fds, &abi, env, fd, buf, len, 0, &mono) {
                Ok(v) => Ok(v),
                Err(e) => Err((abi.errno)(e)),
            };
        } else {
            self.file_read(fd, n)?
        };
        if !self.write_bytes(env, buf, &data) {
            return Err(errno::EFAULT);
        }
        Ok(data.len() as u64)
    }

    /// `readv`（iovec = {u32 base, u32 len} の配列）。
    pub(super) fn sys_readv(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        iov: u64,
        cnt: u64,
    ) -> Result<u64, u32> {
        if !self.fd_open(fd) || ((fd == 1 || fd == 2) && self.std_fds[fd as usize].is_none()) {
            return Err(errno::EBADF);
        }
        let mut total = 0u64;
        for i in 0..cnt.min(1024) {
            let Some(ia) = iov.checked_add(i * 8) else {
                return if total > 0 {
                    Ok(total)
                } else {
                    Err(errno::EFAULT)
                };
            };
            let base = self.get32(env, ia).ok_or(errno::EFAULT)?;
            let len = self.get32(env, ia + 4).ok_or(errno::EFAULT)?;
            let n = usize::try_from(len).unwrap_or(1 << 20).min(1 << 20);
            let data = if fd == 0 && self.std_fds[0].is_none() {
                self.stdin_read(n)
            } else {
                match self.file_read(fd, n) {
                    Ok(d) => d,
                    Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
                }
            };
            if !self.write_bytes(env, base, &data) {
                return if total > 0 {
                    Ok(total)
                } else {
                    Err(errno::EFAULT)
                };
            }
            total += data.len() as u64;
            if (data.len() as u64) < len {
                break;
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
    ) -> Result<u64, u32> {
        if !self.fd_open(fd) || (fd == 0 && self.std_fds[0].is_none()) {
            return Err(errno::EBADF);
        }
        let mut total = 0u64;
        for i in 0..cnt.min(1024) {
            let Some(ia) = iov.checked_add(i * 8) else {
                return if total > 0 {
                    Ok(total)
                } else {
                    Err(errno::EFAULT)
                };
            };
            let base = self.get32(env, ia).ok_or(errno::EFAULT)?;
            let len = self.get32(env, ia + 4).ok_or(errno::EFAULT)?;
            let n = usize::try_from(len).unwrap_or(1 << 20).min(1 << 20);
            let data = self.read_bytes(env, base, n).ok_or(errno::EFAULT)?;
            match self.out_write(fd, &data) {
                Ok(n) => {
                    total += n as u64;
                    if (n as u64) < len {
                        break;
                    }
                }
                Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
            }
        }
        Ok(total)
    }

    /// `sendfile`/`sendfile64`（out, in, off*, count）。`wide` が真
    /// なら offset は loff_t*(u64)、偽なら off_t*(u32)。in は
    /// ファイル限定、off==NULL は in の現在位置から。
    pub(super) fn sys_sendfile(
        &mut self,
        env: &mut BareEnv,
        out_fd: u32,
        in_fd: u32,
        off_addr: u64,
        count: u64,
        wide: bool,
    ) -> Result<u64, u32> {
        if !self.fd_open(out_fd) {
            return Err(errno::EBADF);
        }
        if self.file_of(in_fd).is_none() {
            return Err(errno::EBADF);
        }
        let mut pos = 0u64;
        let data = if off_addr != 0 {
            pos = if wide {
                self.get64(env, off_addr).ok_or(errno::EFAULT)?
            } else {
                self.get32(env, off_addr).ok_or(errno::EFAULT)?
            };
            let f = self.file_of(in_fd).unwrap();
            let mut buf = vec![0u8; usize::try_from(count).unwrap_or(1 << 20).min(1 << 20)];
            let n = polyisa_host::pread(f, &mut buf, pos).map_err(host_errno)?;
            buf.truncate(n);
            buf
        } else {
            let f = self.file_of_mut(in_fd).unwrap();
            let mut buf = vec![0u8; usize::try_from(count).unwrap_or(1 << 20).min(1 << 20)];
            let n = f.read(&mut buf).map_err(host_errno)?;
            buf.truncate(n);
            buf
        };
        let n = self.out_write(out_fd, &data)? as u64;
        if off_addr != 0 {
            let ok = if wide {
                self.put64(env, off_addr, pos + n)
            } else {
                self.put32(env, off_addr, (pos + n) as u32)
            };
            if !ok {
                return Err(errno::EFAULT);
            }
        }
        Ok(n)
    }

    /// `pread64`。hppa は 64 ビットの off が (hi, lo) の語対で届く
    /// （`parisc_pread64` — generic の lo, hi ではなく hi が先）。
    // Ref: SRC-LINUX (7.3) — parisc_pread64 (sys_parisc32.c)。
    pub(super) fn sys_pread64(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
        off: u64,
    ) -> Result<u64, u32> {
        if (off as i64) < 0 {
            return Err(errno::EINVAL);
        }
        let f = self.file_of(fd).ok_or(errno::EBADF)?;
        let mut data = vec![0u8; usize::try_from(len).unwrap_or(1 << 20).min(1 << 20)];
        let n = polyisa_host::pread(f, &mut data, off).map_err(host_errno)?;
        data.truncate(n);
        if !self.write_bytes(env, buf, &data) {
            return Err(errno::EFAULT);
        }
        Ok(n as u64)
    }

    /// `pwrite64`。pread64 と同じ (hi, lo) の語対で fd の位置を動かさない。
    pub(super) fn sys_pwrite64(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
        off: u64,
    ) -> Result<u64, u32> {
        if (off as i64) < 0 {
            return Err(errno::EINVAL);
        }
        let n = usize::try_from(len).unwrap_or(1 << 20).min(1 << 20);
        let data = self.read_bytes(env, buf, n).ok_or(errno::EFAULT)?;
        let f = self.file_of(fd).ok_or(errno::EBADF)?;
        polyisa_host::pwrite(f, &data, off)
            .map(|n| n as u64)
            .map_err(host_errno)
    }

    /// `lseek`。SEEK_SET/CUR/END = 0/1/2。off は i32 の符号拡張。
    pub(super) fn sys_lseek(
        &mut self,
        _env: &mut BareEnv,
        fd: u32,
        off: i64,
        whence: u64,
    ) -> Result<u64, u32> {
        if whence == 0 && off < 0 {
            return Err(errno::EINVAL);
        }
        if whence == 0 && off == 0 {
            self.dir_scans.remove(&fd);
        }
        if fd < 3 && self.std_fds[fd as usize].is_none() {
            return Err(if self.std_closed[fd as usize] {
                errno::EBADF
            } else {
                errno::ESPIPE
            });
        }
        let f = self.file_of_mut(fd).ok_or(errno::EBADF)?;
        let w = match whence {
            0 => SeekFrom::Start(off as u64),
            1 => SeekFrom::Current(off),
            2 => SeekFrom::End(off),
            _ => return Err(errno::EINVAL),
        };
        match f.seek(w) {
            Ok(p) => Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => Err(errno::EINVAL),
            Err(_) => Err(errno::ESPIPE),
        }
    }

    /// `_llseek(fd, hi, lo, result*, whence)`。hppa32 では hi/lo が
    /// 別引数で届き、結果は 64 ビット値を `result` へ書く。
    pub(super) fn sys_llseek(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        hi: u64,
        lo: u64,
        out: u64,
        whence: u64,
    ) -> Result<u64, u32> {
        let off = ((hi as i64) << 32) | lo as i64;
        if out == 0 {
            return Err(errno::EFAULT);
        }
        if fd < 3 && self.std_fds[fd as usize].is_none() {
            return Err(if self.std_closed[fd as usize] {
                errno::EBADF
            } else {
                errno::ESPIPE
            });
        }
        let w = match whence {
            0 => {
                if off < 0 {
                    return Err(errno::EINVAL);
                }
                self.dir_scans.remove(&fd);
                SeekFrom::Start(off as u64)
            }
            1 => SeekFrom::Current(off),
            2 => SeekFrom::End(off),
            _ => return Err(errno::EINVAL),
        };
        let f = self.file_of_mut(fd).ok_or(errno::EBADF)?;
        match f.seek(w) {
            Ok(p) => {
                if !self.put64(env, out, p) {
                    return Err(errno::EFAULT);
                }
                Ok(0)
            }
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => Err(errno::EINVAL),
            Err(_) => Err(errno::ESPIPE),
        }
    }

    /// `close`。0–2 は差し替えを外して閉じた印を残し、
    /// ファイルはスロットを空ける。
    pub(super) fn sys_close(&mut self, _env: &mut BareEnv, fd: u32) -> Result<u64, u32> {
        if fd < 3 {
            self.std_fds[fd as usize] = None;
            self.std_closed[fd as usize] = true;
            self.fd_meta.remove(&fd);
            return Ok(0);
        }
        if self.fds.file(fd).is_none() {
            return Err(errno::EBADF);
        }
        self.fds.clear(fd);
        self.fds.forget_path(fd);
        self.dir_scans.remove(&fd);
        self.fd_meta.remove(&fd);
        Ok(0)
    }

    /// `open`/`openat` の共通部。hppa の O_* は独自ビット位置
    /// （CREAT=1<<8、EXCL=1<<10、LARGEFILE=1<<11、NOFOLLOW=1<<7、
    /// DIRECTORY=1<<12、NONBLOCK=1<<16、CLOEXEC=1<<21、PATH=1<<22。
    /// TRUNC=1<<9 と ACCMODE=3 は asm-generic）。
    // Ref: SRC-LINUX (7.3) — arch/parisc/include/uapi/asm/fcntl.h.
    pub(super) fn sys_open(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
        flags: u32,
        mode: u32,
    ) -> Result<u64, u32> {
        let path = self.read_cstr(env, path_addr)?;
        if path.is_empty() {
            return Err(errno::ENOENT);
        }
        let host = self.host_path_at(dirfd, &path)?;
        if flags as u64 & oflag::NOFOLLOW != 0
            && std::fs::symlink_metadata(&host)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
        {
            return Err(errno::ELOOP);
        }
        let existed = std::fs::symlink_metadata(&host).is_ok();
        let mut oo = std::fs::OpenOptions::new();
        let accmode = flags as u64 & oflag::ACCMODE;
        oo.read(accmode != 1).write(accmode != 0);
        oo.append(flags as u64 & oflag::APPEND != 0);
        if flags as u64 & oflag::TRUNC != 0 {
            oo.truncate(true);
        }
        if flags as u64 & oflag::CREAT != 0 {
            oo.create(true);
            if flags as u64 & oflag::EXCL != 0 {
                oo.create_new(true);
            }
        }
        match oo.open(&host) {
            Ok(f) => {
                if flags as u64 & oflag::DIRECTORY != 0 {
                    match f.metadata() {
                        Ok(m) if m.is_dir() => {}
                        Ok(_) => return Err(errno::ENOTDIR),
                        Err(e) => return Err(host_errno(e)),
                    }
                }
                if flags as u64 & oflag::CREAT != 0 && !existed {
                    let _ = polyisa_host::fchmod(&f, (mode & 0o7777) & !self.umask);
                }
                let fd = self.alloc_file(f)?;
                self.fds.remember_path(fd, host);
                // filp->f_flags 相当を記録する。32 ビットカーネルは
                // open 時に O_LARGEFILE を必ず立てる
                // （build_open_flags の force_o_largefile）。O_CLOEXEC
                // は f_flags に入らず FD フラグ側へ移る。
                self.fd_meta.insert(
                    fd,
                    FdMeta {
                        flags: (flags | oflag::LARGEFILE as u32) & !(oflag::CLOEXEC as u32),
                        cloexec: flags & oflag::CLOEXEC as u32 != 0,
                        created: flags as u64 & oflag::CREAT != 0 && !existed,
                        desc: self.next_fd_desc,
                    },
                );
                self.next_fd_desc += 1;
                Ok(u64::from(fd))
            }
            Err(e) => Err(host_errno(e)),
        }
    }

    /// `dup`/`dup2`/`dup3`。`strict` は dup3（同値 EINVAL、flags は
    /// O_CLOEXEC のみ許可）。newfd が 0–2 なら標準入出力の差し替え。
    /// `cloexec` は dup3 の O_CLOEXEC — dup/dup2/fcntl-F_DUPFD は偽。
    pub(super) fn sys_dup(
        &mut self,
        _env: &mut BareEnv,
        fd: u32,
        newfd: Option<u32>,
        strict: bool,
        cloexec: bool,
    ) -> Result<u64, u32> {
        let g = if fd < 3 {
            self.std_clone(fd)?
        } else {
            self.fds
                .file(fd)
                .ok_or(errno::EBADF)?
                .try_clone()
                .map_err(|_| errno::EIO)?
        };
        let nfd = match newfd {
            Some(n) => {
                if n == fd {
                    if strict {
                        return Err(errno::EINVAL);
                    }
                    return Ok(u64::from(n));
                }
                if n >= Self::MAX_FD {
                    return Err(errno::EBADF);
                }
                if n < 3 {
                    self.std_fds[n as usize] = Some(g);
                    self.std_closed[n as usize] = false;
                } else {
                    self.fds.place_close(n, polyisa_kernel::FdTarget::File(g));
                    self.dir_scans.remove(&n);
                }
                n
            }
            None => self.alloc_file(g)?,
        };
        if nfd >= 3 {
            match self.fds.path_of(fd).map(str::to_string) {
                Some(p) => self.fds.remember_path(nfd, p),
                None => self.fds.forget_path(nfd),
            }
        }
        // f_flags は複製されるが cloexec は dup3 の O_CLOEXEC だけ立つ
        // （dup/dup2 は必ず外れる）。
        let mut m = self.fd_meta_of(fd);
        m.cloexec = cloexec;
        self.fd_meta.insert(nfd, m);
        Ok(u64::from(nfd))
    }

    /// `fcntl`/`fcntl64`。カーネルの `do_fcntl` が受理するコマンドを
    /// 実装する（`long err = -EINVAL` の既定値どおり、未知コマンドは
    /// EINVAL）。フラグ系は `fd_meta` が追跡する f_flags/cloexec を
    /// 読み書きする（ホストファイルへは反映しない —）。
    // Ref: SRC-LINUX (7.3) — fs/fcntl.c `do_fcntl`。
    pub(super) fn sys_fcntl(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        cmd: u32,
        arg: u64,
    ) -> Result<u64, u32> {
        use crate::parisc::fcntl as fc;
        if !self.fd_open(fd) {
            return Err(errno::EBADF);
        }
        let meta = self.fd_meta_of(fd);
        // O_PATH の fd が許すコマンドは CREATED_QUERY/DUPFD/
        // DUPFD_CLOEXEC/DUPFD_QUERY/GETFD/SETFD/GETFL のみ
        // （check_fcntl_cmd）。
        if meta.flags as u64 & oflag::PATH != 0
            && !matches!(
                cmd,
                fc::CREATED_QUERY
                    | fc::DUPFD
                    | fc::DUPFD_CLOEXEC
                    | fc::DUPFD_QUERY
                    | fc::GETFD
                    | fc::SETFD
                    | fc::GETFL
            )
        {
            return Err(errno::EBADF);
        }
        match cmd {
            fc::DUPFD | fc::DUPFD_CLOEXEC => {
                if arg >= u64::from(Self::MAX_FD) {
                    return Err(errno::EINVAL);
                }
                let g = if fd < 3 {
                    self.std_clone(fd)?
                } else {
                    self.fds
                        .file(fd)
                        .ok_or(errno::EBADF)?
                        .try_clone()
                        .map_err(|_| errno::EIO)?
                };
                let nfd = match self.fds.first_hole_where(|i| (3 + i) as u64 >= arg) {
                    Some(i) => 3 + i as u32,
                    None => (3 + self.fds.len() as u64).max(arg).max(3) as u32,
                };
                if nfd >= Self::MAX_FD {
                    return Err(errno::EMFILE);
                }
                self.fds.place_close(nfd, polyisa_kernel::FdTarget::File(g));
                if let Some(p) = self.fds.path_of(fd).map(str::to_string) {
                    self.fds.remember_path(nfd, p);
                }
                let mut m = self.fd_meta_of(fd);
                m.cloexec = cmd == fc::DUPFD_CLOEXEC;
                self.fd_meta.insert(nfd, m);
                Ok(u64::from(nfd))
            }
            // f_dupfd_query: arg fd が同じ file 記述を指すか。
            fc::DUPFD_QUERY => {
                if !self.fd_open(arg as u32) {
                    return Err(errno::EBADF);
                }
                Ok(u64::from(self.fd_meta_of(arg as u32).desc == meta.desc))
            }
            // FMODE_CREATED — この open が O_CREAT で作ったか。
            fc::CREATED_QUERY => Ok(u64::from(meta.created)),
            fc::GETFD => Ok(u64::from(meta.cloexec)),
            fc::SETFD => {
                let mut m = meta;
                m.cloexec = arg & fc::FD_CLOEXEC != 0;
                self.fd_meta.insert(fd, m);
                Ok(0)
            }
            fc::GETFL => Ok(u64::from(meta.flags)),
            fc::SETFL => {
                // SETFL_MASK = O_APPEND|O_NONBLOCK|O_NDELAY|O_DIRECT|
                // O_NOATIME（hppa 値）。それ以外のビットは保つ。
                let mut m = meta;
                m.flags = ((arg & fc::SETFL_MASK) | (u64::from(m.flags) & !fc::SETFL_MASK)) as u32;
                self.fd_meta.insert(fd, m);
                Ok(0)
            }
            fc::GETLK | fc::GETLK64 | fc::OFD_GETLK => {
                // flock/flock64 とも l_type@0・l_whence@2。
                let ty = self.get16(env, arg).ok_or(errno::EFAULT)? as u16;
                let wh = self.get16(env, arg + 2).ok_or(errno::EFAULT)? as u16;
                if !matches!(ty, fc::RDLCK | fc::WRLCK | fc::UNLCK) || wh > 2 {
                    return Err(errno::EINVAL);
                }
                // 競合ロックはない — l_type = F_UNLCK を書き戻す。
                if !self.put16(env, arg, fc::UNLCK) {
                    return Err(errno::EFAULT);
                }
                Ok(0)
            }
            fc::SETLK
            | fc::SETLK64
            | fc::SETLKW
            | fc::SETLKW64
            | fc::OFD_SETLK
            | fc::OFD_SETLKW => {
                let ty = self.get16(env, arg).ok_or(errno::EFAULT)? as u16;
                let wh = self.get16(env, arg + 2).ok_or(errno::EFAULT)? as u16;
                if !matches!(ty, fc::RDLCK | fc::WRLCK | fc::UNLCK) || wh > 2 {
                    return Err(errno::EINVAL);
                }
                Ok(0)
            }
            fc::GETOWN => Ok(0),
            fc::SETOWN => {
                // who>0 は pid、who<0 は -pgid（INT_MIN は EINVAL）。
                let who = arg as u32 as i32;
                if who == i32::MIN {
                    return Err(errno::EINVAL);
                }
                let pid = i64::from(who.unsigned_abs());
                if pid != 0 && pid != self.pid() as i64 {
                    return Err(errno::ESRCH);
                }
                Ok(0)
            }
            fc::GETOWN_EX => {
                // f_owner_ex {type, pid} = {F_OWNER_TID=0, 0}。
                if !self.put32(env, arg, 0) || !self.put32(env, arg + 4, 0) {
                    return Err(errno::EFAULT);
                }
                Ok(0)
            }
            fc::SETOWN_EX => {
                let ty = self.get32(env, arg).ok_or(errno::EFAULT)? as u32;
                let pid = self.get32(env, arg + 4).ok_or(errno::EFAULT)? as u32;
                if ty > fc::OWNER_PGRP {
                    return Err(errno::EINVAL);
                }
                if pid != 0 && u64::from(pid) != self.pid() {
                    return Err(errno::ESRCH);
                }
                Ok(0)
            }
            fc::GETOWNER_UIDS => {
                // uid/euid（root モデルでは 0,0）。
                if !self.put32(env, arg, 0) || !self.put32(env, arg + 4, 0) {
                    return Err(errno::EFAULT);
                }
                Ok(0)
            }
            fc::GETSIG => Ok(0),
            fc::SETSIG => {
                // valid_signal(signum) — 0..=_NSIG(64)。
                if arg > 64 {
                    return Err(errno::EINVAL);
                }
                Ok(0)
            }
            fc::GETLEASE => Ok(u64::from(fc::UNLCK)),
            fc::SETLEASE => {
                // hppa の l_type は 1=RDLCK/2=WRLCK/3=UNLCK。非 UNLCK
                // のリースは通常ファイルにだけ張れる。
                if !(1..=3).contains(&arg) {
                    return Err(errno::EINVAL);
                }
                if arg != u64::from(fc::UNLCK) {
                    let is_reg = self
                        .file_of(fd)
                        .and_then(|f| polyisa_host::fstat(f).ok())
                        .is_some_and(|m| m.mode & 0o170000 == 0o100000);
                    if !is_reg {
                        return Err(errno::EINVAL);
                    }
                }
                Ok(0)
            }
            fc::NOTIFY => {
                // arg & ~DN_MULTISHOT == 0 は監視解除（常に成功）。
                if arg & !fc::DN_MULTISHOT == 0 {
                    return Ok(0);
                }
                // dnotify はディレクトリのみ。
                match self.file_of(fd) {
                    Some(f) => {
                        let m = polyisa_host::fstat(f).map_err(host_errno)?;
                        if m.mode & 0o170000 == 0o040000 {
                            Ok(0)
                        } else {
                            Err(errno::ENOTDIR)
                        }
                    }
                    None => Err(errno::ENOTDIR),
                }
            }
            fc::SETPIPE_SZ | fc::GETPIPE_SZ => {
                // FIFO（pipe end）以外は EBADF。FIFO なら既定容量。
                let is_fifo = self
                    .file_of(fd)
                    .and_then(|f| polyisa_host::fstat(f).ok())
                    .is_some_and(|m| m.mode & 0o170000 == 0o010000);
                if !is_fifo {
                    return Err(errno::EBADF);
                }
                if cmd == fc::GETPIPE_SZ {
                    Ok(fc::PIPE_SIZE)
                } else if arg < 4096 {
                    Err(errno::EINVAL)
                } else {
                    Ok(arg.div_ceil(4096) * 4096)
                }
            }
            fc::GET_RW_HINT | fc::GET_FILE_RW_HINT => {
                if !self.put64(env, arg, 0) {
                    return Err(errno::EFAULT);
                }
                Ok(0)
            }
            fc::SET_RW_HINT | fc::SET_FILE_RW_HINT => {
                let h = self.get64(env, arg).ok_or(errno::EFAULT)?;
                if h > fc::RW_HINT_MAX {
                    return Err(errno::EINVAL);
                }
                Ok(0)
            }
            _ => Err(errno::EINVAL),
        }
    }

    /// `ioctl`。hppa の ioctl 方向ビットは generic と逆（
    /// `_IOC_READ`=1/`_IOC_WRITE`=2、`uapi/asm/ioctl.h`）だが、
    /// エミュレータは端末を持たないので開いた fd には一律 ENOTTY。
    // Ref: SRC-LINUX (7.3) — arch/parisc/include/uapi/asm/ioctl.h.
    pub(super) fn sys_ioctl(
        &mut self,
        _env: &mut BareEnv,
        fd: u32,
        _req: u64,
        _argp: u64,
    ) -> Result<u64, u32> {
        if !self.fd_open(fd) {
            return Err(errno::EBADF);
        }
        Err(errno::ENOTTY)
    }
}
