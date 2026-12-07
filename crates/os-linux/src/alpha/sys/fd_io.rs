// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Alpha Linux のファイル記述子管理および入出力システムコールである。

use std::io::{Read as _, Seek as _, SeekFrom};

use polyisa_engine::bare::BareEnv;
use polyisa_mem::Endian;

use super::{Linux, host_errno};
use crate::alpha::{errno, oflag};

impl Linux {
    /// fd の上限。GETDTABLESIZE・RLIMIT_NOFILE と一致させる。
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
        use std::io::Write as _;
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
                        let _ = std::io::Write::write_all(&mut std::io::stdout(), data);
                        Ok(data.len())
                    }
                    _ => {
                        self.io.stderr.extend_from_slice(data);
                        let _ = std::io::Write::write_all(&mut std::io::stderr(), data);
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
            let mut abi = crate::wait::WaitAbi::generic(8, 8, Endian::Le);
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
            let mut abi = crate::wait::WaitAbi::generic(8, 8, Endian::Le);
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

    /// `readv`（iovec = {u64 base, u64 len} の配列）。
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
            let Some(ia) = iov.checked_add(i * 16) else {
                return if total > 0 {
                    Ok(total)
                } else {
                    Err(errno::EFAULT)
                };
            };
            let base = self.read_u(env, ia).ok_or(errno::EFAULT)?;
            let len = self.read_u(env, ia + 8).ok_or(errno::EFAULT)?;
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
            let Some(ia) = iov.checked_add(i * 16) else {
                return if total > 0 {
                    Ok(total)
                } else {
                    Err(errno::EFAULT)
                };
            };
            let base = self.read_u(env, ia).ok_or(errno::EFAULT)?;
            let len = self.read_u(env, ia + 8).ok_or(errno::EFAULT)?;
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

    /// `sendfile`(out_fd, in_fd, off*, count)。in はファイル限定、
    /// off==NULL は in の現在位置から。
    pub(super) fn sys_sendfile(
        &mut self,
        env: &mut BareEnv,
        out_fd: u32,
        in_fd: u32,
        off_addr: u64,
        count: u64,
    ) -> Result<u64, u32> {
        if !self.fd_open(out_fd) {
            return Err(errno::EBADF);
        }
        if self.file_of(in_fd).is_none() {
            return Err(errno::EBADF);
        }
        let mut pos = 0u64;
        let data = if off_addr != 0 {
            pos = self.read_u(env, off_addr).ok_or(errno::EFAULT)?;
            // off 指定時は fd の位置を動かさない（read_at）。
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
        if off_addr != 0 && !self.put64(env, off_addr, pos + n) {
            return Err(errno::EFAULT);
        }
        Ok(n)
    }

    /// `pread64`。alpha は off が a3–a4 に跨る ABI だが
    /// レジスタ呼出しではそのまま 64 ビットで届く。
    pub(super) fn sys_pread64(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
        off: u64,
    ) -> Result<u64, u32> {
        // pread は fd の位置を動かさない。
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

    /// `pwrite64`。pread64 と同じ引数配置で fd の位置を動かさない。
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

    /// `lseek`。SEEK_SET/CUR/END = 0/1/2。
    pub(super) fn sys_lseek(
        &mut self,
        _env: &mut BareEnv,
        fd: u32,
        off: i64,
        whence: u64,
    ) -> Result<u64, u32> {
        // SEEK_SET の負オフセットは EINVAL（ラップしない）。
        if whence == 0 && off < 0 {
            return Err(errno::EINVAL);
        }
        if fd < 3 && self.std_fds[fd as usize].is_none() {
            // 未差し替えの標準入出力はシーク不可。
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
            // 位置が負になるのは EINVAL、シーク不可は ESPIPE。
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
            return Ok(0);
        }
        if self.fds.file(fd).is_none() {
            return Err(errno::EBADF);
        }
        self.fds.clear(fd);
        self.fds.forget_path(fd);
        self.dir_scans.remove(&fd);
        Ok(0)
    }

    /// `open`/`openat` の共通部。
    pub(super) fn sys_open(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
        flags: u32,
        mode: u32,
    ) -> Result<u64, u32> {
        let path = self.read_cstr(env, path_addr)?;
        // 空のパス名は ENOENT（AT_EMPTY_PATH は stat 系専用）。
        if path.is_empty() {
            return Err(errno::ENOENT);
        }
        let host = self.host_path_at(dirfd, &path)?;
        // O_NOFOLLOW: 末尾要素がシンボリックリンクなら ELOOP。
        // open 前に検査して O_CREAT と組み合わせたとき実体を
        // 作らせない。
        if flags & oflag::NOFOLLOW != 0
            && std::fs::symlink_metadata(&host)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
        {
            return Err(errno::ELOOP);
        }
        let existed = std::fs::symlink_metadata(&host).is_ok();
        let mut oo = std::fs::OpenOptions::new();
        let accmode = flags & oflag::ACCMODE;
        oo.read(accmode != 1).write(accmode != 0);
        oo.append(flags & oflag::APPEND != 0);
        if flags & oflag::TRUNC != 0 {
            oo.truncate(true);
        }
        if flags & oflag::CREAT != 0 {
            oo.create(true);
            // O_EXCL は O_CREAT と組のときだけ排他生成になる。
            if flags & oflag::EXCL != 0 {
                oo.create_new(true);
            }
        }
        match oo.open(&host) {
            Ok(f) => {
                // O_DIRECTORY: ディレクトリでなければ ENOTDIR。
                if flags & oflag::DIRECTORY != 0 {
                    match f.metadata() {
                        Ok(m) if m.is_dir() => {}
                        Ok(_) => return Err(errno::ENOTDIR),
                        Err(e) => return Err(host_errno(e)),
                    }
                }
                // O_CREAT で新規作成したときだけ mode & ~umask を適用
                // （既存ファイルの mode は変えない）。
                if flags & oflag::CREAT != 0 && !existed {
                    let _ = polyisa_host::fchmod(&f, (mode & 0o7777) & !self.umask);
                }
                let fd = self.alloc_file(f)?;
                self.fds.remember_path(fd, host);
                Ok(u64::from(fd))
            }
            Err(e) => Err(host_errno(e)),
        }
    }

    /// `dup`/`dup2`/`dup3`。`strict` は dup3（同値 EINVAL、flags は
    /// O_CLOEXEC のみ許可）。dup2 は同値でも有効 fd なら成功。
    /// newfd が 0–2 なら標準入出力の差し替え（リダイレクト）。
    pub(super) fn sys_dup(
        &mut self,
        _env: &mut BareEnv,
        fd: u32,
        newfd: Option<u32>,
        strict: bool,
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
            // 複製先に複製元のパスを継承。元にパスがなければ
            // 置き換えた先の古いパスを消す。
            match self.fds.path_of(fd).map(str::to_string) {
                Some(p) => self.fds.remember_path(nfd, p),
                None => self.fds.forget_path(nfd),
            }
        }
        Ok(u64::from(nfd))
    }

    /// `fcntl`。複製（F_DUPFD=0、F_DUPFD_CLOEXEC=1030）だけ実装し、
    /// フラグ系は成功だけ返す。
    pub(super) fn sys_fcntl(
        &mut self,
        _env: &mut BareEnv,
        fd: u32,
        cmd: u32,
        arg: u64,
    ) -> Result<u64, u32> {
        match cmd {
            // F_DUPFD=0 / F_DUPFD_CLOEXEC=1030 は arg 以上の最小空きfd。
            0 | 1030 => {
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
                // arg 未満のスロットは使えない。空きがなければ
                // 表の末尾か arg の大きい方に伸ばす。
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
                Ok(u64::from(nfd))
            }
            1..=4 => Ok(0),
            _ => Err(errno::EINVAL),
        }
    }

    /// `ioctl`。端末の判定に使う TCGETS 系だけ ENOTTY を返す
    /// （エミュレータは端末を持たない）。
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
