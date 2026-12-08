// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! IA-64 Linux のファイル状態・ディレクトリ操作・ファイルシステム情報処理である。

use polyisa_engine::bare::BareEnv;

use super::{Linux, host_errno};
use crate::ia64::errno;

impl Linux {
    /// `stat`/`lstat`/`newfstatat` の共通部。ia64 の struct stat は
    /// 144B の 1 種のみ（stat64 別名は表に無い）。`at_empty` は
    /// AT_EMPTY_PATH — パスが空なら dirfd 自身を対象にする。
    pub(super) fn sys_stat(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
        out: u64,
        lstat: bool,
        at_empty: bool,
    ) -> Result<u64, u64> {
        let path = self.read_cstr(env, path_addr)?;
        let md = if path.is_empty() && at_empty && dirfd >= 0 {
            match self.file_of(dirfd as u32) {
                Some(f) => polyisa_host::fstat(f).map_err(host_errno)?,
                None => return Err(errno::EBADF),
            }
        } else {
            if path.is_empty() {
                return Err(errno::ENOENT);
            }
            let host = self.host_path_at(dirfd, &path)?;
            let r = if lstat {
                polyisa_host::lstat(&host)
            } else {
                polyisa_host::stat(&host)
            };
            r.map_err(host_errno)?
        };
        if self.put_stat(env, out, &md) {
            Ok(0)
        } else {
            Err(errno::EFAULT)
        }
    }

    /// `fstat`。
    pub(super) fn sys_fstat(&mut self, env: &mut BareEnv, fd: u32, out: u64) -> Result<u64, u64> {
        if fd < 3 && self.std_closed[fd as usize] {
            return Err(errno::EBADF);
        }
        let md = match self.file_of(fd) {
            Some(f) => polyisa_host::fstat(f).map_err(host_errno)?,
            None if fd < 3 => polyisa_host::stat("/dev/null").map_err(host_errno)?,
            None => return Err(errno::EBADF),
        };
        if self.put_stat(env, out, &md) {
            Ok(0)
        } else {
            Err(errno::EFAULT)
        }
    }

    /// ia64 の `struct stat`（144B）を書く。
    /// dev0, ino8, nlink16, mode24, uid28, gid32, pad36, rdev40,
    /// size48, atime56, atime_nsec64, mtime72, mtime_nsec80,
    /// ctime88, ctime_nsec96, blksize104, blocks112, unused120–144。
    // Ref: SRC-LINUX-66 — uapi-asm/stat.h.
    pub(super) fn put_stat(&mut self, env: &mut BareEnv, a: u64, m: &polyisa_host::Stat) -> bool {
        let mut ok = true;
        ok &= self.put64(env, a, m.dev);
        ok &= self.put64(env, a + 8, m.ino);
        ok &= self.put64(env, a + 16, m.nlink);
        ok &= self.put32(env, a + 24, m.mode);
        ok &= self.put32(env, a + 28, m.uid);
        ok &= self.put32(env, a + 32, m.gid);
        ok &= self.put32(env, a + 36, 0);
        ok &= self.put64(env, a + 40, m.rdev);
        ok &= self.put64(env, a + 48, m.size);
        ok &= self.put64(env, a + 56, m.atime as u64);
        ok &= self.put64(env, a + 64, m.atime_nsec as u64);
        ok &= self.put64(env, a + 72, m.mtime as u64);
        ok &= self.put64(env, a + 80, m.mtime_nsec as u64);
        ok &= self.put64(env, a + 88, m.ctime as u64);
        ok &= self.put64(env, a + 96, m.ctime_nsec as u64);
        ok &= self.put64(env, a + 104, m.blksize);
        ok &= self.put64(env, a + 112, m.blocks);
        ok &= self.write_bytes(env, a + 120, &[0u8; 24]);
        ok
    }

    /// 単一パス引数のファイル操作（mkdir/rmdir/unlink/truncate 等）。
    pub(super) fn sys_path_op(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
        op: impl FnOnce(&str) -> std::io::Result<()>,
    ) -> Result<u64, u64> {
        let path = self.read_cstr(env, path_addr)?;
        let host = self.host_path_at(dirfd, &path)?;
        op(&host).map(|_| 0).map_err(host_errno)
    }

    /// 2 パス引数のファイル操作（rename/link）。
    pub(super) fn sys_path_op2(
        &mut self,
        env: &mut BareEnv,
        old_dirfd: i64,
        old_addr: u64,
        new_dirfd: i64,
        new_addr: u64,
        op: impl FnOnce(&str, &str) -> std::io::Result<()>,
    ) -> Result<u64, u64> {
        let old_p = self.read_cstr(env, old_addr)?;
        let new_p = self.read_cstr(env, new_addr)?;
        let a = self.host_path_at(old_dirfd, &old_p)?;
        let b = self.host_path_at(new_dirfd, &new_p)?;
        op(&a, &b).map(|_| 0).map_err(host_errno)
    }

    /// `chmod`/`fchmodat`。
    pub(super) fn sys_chmod(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
        mode: u32,
    ) -> Result<u64, u64> {
        let path = self.read_cstr(env, path_addr)?;
        let host = self.host_path_at(dirfd, &path)?;
        polyisa_host::chmod(&host, mode)
            .map(|_| 0)
            .map_err(host_errno)
    }

    /// `access`/`faccessat`（mode: F_OK=0, X_OK=1, W_OK=2, R_OK=4）。
    pub(super) fn sys_access(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
        mode: u64,
    ) -> Result<u64, u64> {
        let path = self.read_cstr(env, path_addr)?;
        let host = self.host_path_at(dirfd, &path)?;
        match polyisa_host::stat(&host) {
            Ok(m) => {
                let need = match mode {
                    0 => 0,
                    1 => 0o111,
                    2 => 0o222,
                    4 => 0o444,
                    5 => 0o555,
                    6 => 0o666,
                    7 => 0o777,
                    _ => return Err(errno::EINVAL),
                };
                if need == 0 || m.mode & need != 0 {
                    Ok(0)
                } else {
                    Err(errno::EACCES)
                }
            }
            Err(e) => Err(host_errno(e)),
        }
    }

    /// `readlink`/`readlinkat`。/proc/self/exe は exe_path、
    /// /proc/self/fd/N は fd のパス、それ以外はホストの readlink。
    pub(super) fn sys_readlink(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
        buf: u64,
        len: u64,
    ) -> Result<u64, u64> {
        let path = self.read_cstr(env, path_addr)?;
        let gs = String::from_utf8_lossy(&path).into_owned();
        let target: Result<String, u64> = if gs == "/proc/self/exe" {
            Ok(self.exe_path.clone())
        } else if let Some(rest) = gs.strip_prefix("/proc/self/fd/") {
            match rest.parse::<u32>() {
                Ok(fd) if fd <= 2 => Ok("/dev/null".to_string()),
                Ok(fd) => self
                    .fds
                    .path_of(fd)
                    .map(str::to_string)
                    .ok_or(errno::ENOENT),
                Err(_) => Err(errno::ENOENT),
            }
        } else {
            let host = self.host_path_at(dirfd, &path)?;
            std::fs::read_link(&host)
                .map(|p| p.display().to_string())
                .map_err(host_errno)
        };
        let t = target?;
        let n = (t.len() as u64).min(len) as usize;
        if !self.write_bytes(env, buf, &t.as_bytes()[..n]) {
            return Err(errno::EFAULT);
        }
        Ok(n as u64)
    }

    /// `getdents64`（linux_dirent64: u64 ino, u64 off, u16 reclen,
    /// u8 type, name\0）を詰める。fd ごとに走査位置を覚え、
    /// 末尾に達したら 0 を返して呼び出し側のループを終わらせる。
    pub(super) fn sys_getdents64(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        count: u64,
    ) -> Result<u64, u64> {
        if self.fds.file(fd).is_none() {
            return Err(errno::EBADF);
        }
        // 1 レコードすら入らない count は EINVAL（EOF ではない）。
        if count < 24 {
            return Err(errno::EINVAL);
        }
        if !self.dir_scans.contains_key(&fd) {
            let path = self
                .fds
                .path_of(fd)
                .map(str::to_string)
                .ok_or(errno::ENOTDIR)?;
            let rd = std::fs::read_dir(&path).map_err(host_errno)?;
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
                        8
                    };
                    (ino, e.file_name().to_string_lossy().into_owned(), t)
                })
                .collect();
            entries.sort_by_key(|e| e.0);
            self.dir_scans.insert(fd, (entries, 0));
        }
        let (entries, pos) = self.dir_scans.get_mut(&fd).unwrap();
        let limit = usize::try_from(count).unwrap_or(usize::MAX);
        let mut out = Vec::new();
        let mut i = *pos;
        while i < entries.len() {
            let (ino, nm, t) = &entries[i];
            let name = nm.as_bytes();
            let reclen = (19 + name.len() + 1).div_ceil(8) * 8;
            if out.len() + reclen > limit {
                break;
            }
            out.extend_from_slice(&ino.to_le_bytes());
            out.extend_from_slice(&(i as u64 + 1).to_le_bytes());
            out.extend_from_slice(&(reclen as u16).to_le_bytes());
            out.push(*t);
            out.extend_from_slice(name);
            out.push(0);
            while out.len() % 8 != 0 {
                out.push(0);
            }
            i += 1;
        }
        *pos = i;
        if !self.write_bytes(env, buf, &out) {
            return Err(errno::EFAULT);
        }
        Ok(out.len() as u64)
    }

    /// `statfs`/`statfs64`。ia64 の LP64 では statfs==statfs64
    /// （u64 フィールドの並び、128B）。`sz` は呼び出し側が宣言する
    /// バッファサイズ（書き込みはそれを越えない）。
    pub(super) fn sys_statfs(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        target: u64,
        is_path: bool,
        sz: u64,
    ) -> Result<u64, u64> {
        if is_path {
            let path = self.read_cstr(env, target)?;
            let host = self.host_path(&path);
            polyisa_host::stat(&host).map_err(host_errno)?; // ENOENT 等
        } else if target < 3 {
            if self.std_closed[target as usize] {
                return Err(errno::EBADF);
            }
        } else if self.fds.file(target as u32).is_none() {
            return Err(errno::EBADF);
        }
        let mut img = [0u8; 128];
        img[..8].copy_from_slice(&0xEF53u64.to_le_bytes());
        img[8..16].copy_from_slice(&0x1000u64.to_le_bytes()); // bsize
        img[16..24].copy_from_slice(&0x10_0000u64.to_le_bytes());
        img[24..32].copy_from_slice(&0x8_0000u64.to_le_bytes());
        img[32..40].copy_from_slice(&0x8_0000u64.to_le_bytes());
        img[40..48].copy_from_slice(&0x1_0000u64.to_le_bytes());
        img[48..56].copy_from_slice(&0x1_0000u64.to_le_bytes());
        img[64..72].copy_from_slice(&255u64.to_le_bytes()); // namelen
        img[72..80].copy_from_slice(&0x1000u64.to_le_bytes()); // frsize
        let n = 128usize.min(usize::try_from(sz).unwrap_or(usize::MAX));
        if !self.write_bytes(env, addr, &img[..n]) {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }

    /// `getcwd`。cwd を絶対パスとして返す（未 chdir なら "/"）。
    pub(super) fn sys_getcwd(&mut self, env: &mut BareEnv, buf: u64, len: u64) -> Result<u64, u64> {
        let s = if self.cwd.is_empty() {
            "/".to_string()
        } else {
            self.cwd.clone()
        };
        let n = s.len() + 1;
        if (n as u64) > len {
            return Err(errno::ERANGE);
        }
        if !self.write_bytes(env, buf, s.as_bytes())
            || !self.write_bytes(env, buf + s.len() as u64, &[0])
        {
            return Err(errno::EFAULT);
        }
        Ok(n as u64)
    }

    /// `chdir`/`fchdir`。ゲストの絶対パスとして cwd を更新する。
    pub(super) fn sys_chdir(&mut self, env: &mut BareEnv, path_addr: u64) -> Result<u64, u64> {
        let path = self.read_cstr(env, path_addr)?;
        let host = self.host_path(&path);
        match polyisa_host::stat(&host) {
            Ok(m) if m.mode & 0o170000 == 0o040000 => {
                let g = String::from_utf8_lossy(&path).into_owned();
                self.cwd = if g.starts_with('/') {
                    g
                } else if self.cwd.is_empty() || self.cwd == "/" {
                    format!("/{g}")
                } else {
                    format!("{}/{g}", self.cwd.trim_end_matches('/'))
                };
                Ok(0)
            }
            Ok(_) => Err(errno::ENOTDIR),
            Err(e) => Err(host_errno(e)),
        }
    }

    /// `utimensat`/`futimesat`/`utimes`。times==NULL は現在時刻。
    // Ref: SRC-LINUX-66 — utimensat(2)。
    pub(super) fn sys_utimens(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
        times_addr: u64,
        timeval: bool,
    ) -> Result<u64, u64> {
        const UTIME_NOW: u64 = (1 << 30) - 1;
        const UTIME_OMIT: u64 = (1 << 30) - 2;
        let now = std::time::SystemTime::now();
        let (mut atime, mut mtime) = (Some(now), Some(now));
        if times_addr != 0 {
            let mut read_ts = |a: u64| -> Result<Option<std::time::SystemTime>, u64> {
                let sec = self.read_u(env, a).ok_or(errno::EFAULT)? as i64;
                let sub = self.read_u(env, a + 8).ok_or(errno::EFAULT)?;
                let nsec = if timeval {
                    sub.checked_mul(1000).ok_or(errno::EINVAL)?
                } else {
                    sub
                };
                Ok(match nsec {
                    UTIME_NOW => Some(now),
                    UTIME_OMIT => None,
                    n if n < 1_000_000_000 => Some(
                        std::time::UNIX_EPOCH
                            + std::time::Duration::new(sec.max(0) as u64, n as u32),
                    ),
                    _ => return Err(errno::EINVAL),
                })
            };
            atime = read_ts(times_addr)?;
            mtime = read_ts(times_addr + 16)?;
        }
        let mut ft = std::fs::FileTimes::new();
        if let Some(a) = atime {
            ft = ft.set_accessed(a);
        }
        if let Some(m) = mtime {
            ft = ft.set_modified(m);
        }
        let path = if path_addr == 0 {
            Vec::new()
        } else {
            self.read_cstr(env, path_addr)?
        };
        if path.is_empty() {
            if dirfd < 0 {
                return Err(errno::EBADF);
            }
            let f = self.fds.file(dirfd as u32).ok_or(errno::EBADF)?;
            return f.set_times(ft).map(|_| 0).map_err(host_errno);
        }
        let host = self.host_path_at(dirfd, &path)?;
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&host)
            .map_err(host_errno)?;
        f.set_times(ft).map(|_| 0).map_err(host_errno)
    }
}
