// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hexagon Linux のファイル状態・ディレクトリ操作・ファイルシステム情報処理である。

use polyisa_engine::bare::BareEnv;

use super::{Linux, errno, host_errno};

impl Linux {
    /// Ref: SRC-LINUX — include/uapi/asm-generic/stat.h.
    pub(super) fn put_stat(
        &self,
        env: &mut BareEnv,
        addr: u64,
        md: &polyisa_host::Stat,
    ) -> Result<(), u64> {
        self.put_u64(env, addr, md.dev)?;
        self.put_u64(env, addr + 8, md.ino)?;
        self.put_u32(env, addr + 16, md.mode)?;
        self.put_u32(env, addr + 20, md.nlink as u32)?;
        self.put_u32(env, addr + 24, md.uid)?;
        self.put_u32(env, addr + 28, md.gid)?;
        self.put_u64(env, addr + 32, md.rdev)?;
        self.put_u64(env, addr + 40, 0)?;
        self.put_u64(env, addr + 48, md.size)?;
        self.put_u32(env, addr + 56, md.blksize as u32)?;
        self.put_u32(env, addr + 60, 0)?;
        self.put_u64(env, addr + 64, md.blocks)?;
        self.put_u32(env, addr + 72, md.atime as u32)?;
        self.put_u32(env, addr + 76, md.atime_nsec as u32)?;
        self.put_u32(env, addr + 80, md.mtime as u32)?;
        self.put_u32(env, addr + 84, md.mtime_nsec as u32)?;
        self.put_u32(env, addr + 88, md.ctime as u32)?;
        self.put_u32(env, addr + 92, md.ctime_nsec as u32)?;
        self.put_u64(env, addr + 96, 0)?;
        Ok(())
    }

    pub(super) fn sys_fstat(&mut self, env: &mut BareEnv, fd: u32, st: u64) -> Result<u64, u64> {
        let md = match fd {
            0..=2 => {
                // 端末・パイプはキャラクタデバイス風の合成 stat。
                let f =
                    std::fs::File::open("/dev/null").map_err(|e| host_errno(e.raw_os_error()))?;
                polyisa_host::fstat(&f).map_err(|e| host_errno(e.raw_os_error()))?
            }
            _ => match self.fds.file(fd) {
                Some(f) => polyisa_host::fstat(f).map_err(|e| host_errno(e.raw_os_error()))?,
                None => return Err(errno::EBADF),
            },
        };
        self.put_stat(env, st, &md).map(|_| 0)
    }

    /// `fstatat64(dirfd, path, stat64*, flags)`。
    /// AT_SYMLINK_NOFOLLOW(0x100) で最終要素のリンク解釈を止める。
    /// AT_EMPTY_PATH+空パス は dirfd 自身を stat する近似
    pub(super) fn sys_fstatat(
        &mut self,
        env: &mut BareEnv,
        dirfd: u64,
        path: u64,
        addr: u64,
        flags: u64,
    ) -> Result<u64, u64> {
        const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
        const AT_EMPTY_PATH: u64 = 0x1000;
        let gpath = self.cstr(env, path)?;
        if gpath.is_empty() && flags & AT_EMPTY_PATH != 0 {
            return self.sys_fstat(env, dirfd as u32, addr);
        }
        let md = if flags & AT_SYMLINK_NOFOLLOW != 0 {
            let Some(full) = self.host_path(dirfd, &gpath) else {
                return Err(errno::EACCES);
            };
            polyisa_host::lstat(&full)
        } else {
            let Some(full) = self.host_path_followed(dirfd, &gpath) else {
                return Err(errno::EACCES);
            };
            polyisa_host::stat(&full)
        }
        .map_err(|e| host_errno(e.raw_os_error()))?;
        self.put_stat(env, addr, &md).map(|_| 0)
    }

    /// `statx`（asm-generic の `struct statx`、256 バイト）。
    /// btime/mnt_id/attributes は未提供。
    /// Ref: SRC-LINUX — include/uapi/linux/stat.h.
    pub(super) fn sys_statx(
        &mut self,
        env: &mut BareEnv,
        dirfd: u64,
        path: u64,
        flags: u64,
        _mask: u64,
        out: u64,
    ) -> Result<u64, u64> {
        let gpath = self.cstr(env, path)?;
        const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
        const AT_EMPTY_PATH: u64 = 0x1000;
        let full = if flags & AT_EMPTY_PATH != 0 && gpath.is_empty() {
            match self.fds.path_of(dirfd as u32) {
                Some(p) => p.to_string(),
                None => return Err(errno::EBADF),
            }
        } else if flags & AT_SYMLINK_NOFOLLOW != 0 {
            match self.host_path(dirfd, &gpath) {
                Some(p) => p,
                None => return Err(errno::EACCES),
            }
        } else {
            match self.host_path_followed(dirfd, &gpath) {
                Some(p) => p,
                None => return Err(errno::EACCES),
            }
        };
        let md = if flags & AT_SYMLINK_NOFOLLOW != 0 {
            polyisa_host::lstat(&full)
        } else {
            polyisa_host::stat(&full)
        }
        .map_err(|e| host_errno(e.raw_os_error()))?;
        let mut b = [0u8; 256];
        let w16 = |v: u16, b: &mut [u8]| b.copy_from_slice(&v.to_le_bytes());
        let w32 = |v: u32, b: &mut [u8]| b.copy_from_slice(&v.to_le_bytes());
        let w64 = |v: u64, b: &mut [u8]| b.copy_from_slice(&v.to_le_bytes());
        // new_encode_dev から major/minor を取る。
        let major = |d: u64| -> u32 { (((d >> 8) & 0xfff) | (d >> 32)) as u32 };
        let minor = |d: u64| -> u32 { ((d & 0xff) | ((d >> 12) & !0xff)) as u32 };
        // UAPI `struct statx`: mask@0, blksize@4, attributes@8,
        // nlink@16, uid@20, gid@24, mode@28, ino@32, size@40,
        // blocks@48, attributes_mask@56, atime@64, btime@80,
        // ctime@96, mtime@112, rdev_{ma,mi}@128/132,
        // dev_{ma,mi}@136/140, mnt_id@144。
        w32(0x7ff, &mut b[0..4]); // mask = STATX_BASIC_STATS
        w32(md.blksize as u32, &mut b[4..8]);
        w32(md.nlink as u32, &mut b[16..20]);
        w32(md.uid, &mut b[20..24]);
        w32(md.gid, &mut b[24..28]);
        w16(md.mode as u16, &mut b[28..30]);
        w64(md.ino, &mut b[32..40]);
        w64(md.size, &mut b[40..48]);
        w64(md.blocks, &mut b[48..56]);
        w64(md.atime as u64, &mut b[64..72]);
        w32(md.atime_nsec as u32, &mut b[72..76]);
        w64(md.ctime as u64, &mut b[96..104]);
        w32(md.ctime_nsec as u32, &mut b[104..108]);
        w64(md.mtime as u64, &mut b[112..120]);
        w32(md.mtime_nsec as u32, &mut b[120..124]);
        w32(major(md.rdev), &mut b[128..132]);
        w32(minor(md.rdev), &mut b[132..136]);
        w32(major(md.dev), &mut b[136..140]);
        w32(minor(md.dev), &mut b[140..144]);
        self.put_bytes(env, out, &b)?;
        Ok(0)
    }

    /// `getdents64`: linux_dirent64 { u64 ino, i64 off, u16 reclen,
    /// u8 type, char name[] } を 8 バイト整列で並べる（LE）。
    /// `.`/`..` を先頭に合成する。fd 毎の読み出し位置で進める近似。
    /// Ref: SRC-LINUX (include/linux/dirent.h).
    pub(super) fn sys_getdents64(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        len: u64,
    ) -> Result<u64, u64> {
        let Some(path) = self.fds.path_of(fd).map(str::to_string) else {
            return Err(errno::EBADF);
        };
        if !std::path::Path::new(&path).is_dir() {
            return Err(errno::ENOTDIR);
        }
        let mut ents: Vec<(u64, u8, Vec<u8>)> = vec![(1, 4, b".".to_vec()), (1, 4, b"..".to_vec())];
        let rd = std::fs::read_dir(&path).map_err(|e| host_errno(e.raw_os_error()))?;
        for e in rd.flatten() {
            let ft = e.file_type().map_err(|e| host_errno(e.raw_os_error()))?;
            let t = if ft.is_dir() {
                4u8
            } else if ft.is_symlink() {
                10
            } else {
                8
            };
            let ino = polyisa_host::dirent_ino(&e);
            ents.push((ino, t, e.file_name().into_encoded_bytes()));
        }
        let mut out = Vec::new();
        let mut pos = self.dir_pos.get(&fd).copied().unwrap_or(0) as usize;
        let mut idx = 0usize;
        for (ino, t, name) in &ents {
            let reclen = (19 + name.len() + 1 + 7) & !7;
            if out.len() + reclen > len as usize {
                break;
            }
            idx += 1;
            if idx <= pos {
                continue;
            }
            let mut rec = Vec::with_capacity(reclen);
            rec.extend_from_slice(&ino.to_le_bytes());
            rec.extend_from_slice(&((idx as u64) as i64).to_le_bytes());
            rec.extend_from_slice(&(reclen as u16).to_le_bytes());
            rec.push(*t);
            rec.extend_from_slice(name);
            rec.push(0);
            while rec.len() < reclen {
                rec.push(0);
            }
            out.extend_from_slice(&rec);
            pos = idx;
        }
        self.dir_pos.insert(fd, pos as u64);
        let n = out.len() as u64;
        if n != 0 {
            self.put_bytes(env, buf, &out)?;
        }
        Ok(n)
    }

    /// `readlinkat`。/proc/self/exe は exe_path を返す。その他は
    /// ホストのリンクを辿る。
    pub(super) fn sys_readlinkat(
        &mut self,
        env: &mut BareEnv,
        dirfd: u64,
        path: u64,
        buf: u64,
        len: u64,
    ) -> Result<u64, u64> {
        let gpath = self.cstr(env, path)?;
        let target = if gpath == "/proc/self/exe" {
            self.exe_path.clone()
        } else {
            let Some(full) = self.host_path(dirfd, &gpath) else {
                return Err(errno::EBADF);
            };
            match std::fs::read_link(&full) {
                Ok(t) => t.to_string_lossy().into_owned(),
                Err(e) => return Err(host_errno(e.raw_os_error())),
            }
        };
        let b = target.as_bytes();
        let n = b.len().min(len as usize);
        self.put_bytes(env, buf, &b[..n])?;
        Ok(n as u64)
    }

    /// `getcwd`。
    pub(super) fn sys_getcwd(
        &mut self,
        env: &mut BareEnv,
        buf: u64,
        size: u64,
    ) -> Result<u64, u64> {
        let cwd = if self.cwd.is_empty() { "/" } else { &self.cwd };
        let mut b = cwd.as_bytes().to_vec();
        b.push(0);
        if b.len() as u64 > size {
            return Err(errno::ERANGE);
        }
        self.put_bytes(env, buf, &b)?;
        Ok(b.len() as u64)
    }

    /// `chdir`。ゲストの cwd を更新するだけ（ホストの cwd は
    /// 触らない）。
    pub(super) fn sys_chdir(&mut self, env: &mut BareEnv, path: u64) -> Result<u64, u64> {
        let gpath = self.cstr(env, path)?;
        let Some(full) = self.host_path_followed((-100i64) as u64, &gpath) else {
            return Err(errno::EACCES);
        };
        match std::fs::metadata(&full) {
            Ok(md) if md.is_dir() => {}
            Ok(_) => return Err(errno::ENOTDIR),
            Err(e) => return Err(host_errno(e.raw_os_error())),
        }
        let cwd = if self.cwd.is_empty() { "/" } else { &self.cwd };
        self.cwd = crate::guest_path::join_guest_path(cwd, &gpath);
        Ok(0)
    }

    /// `fchdir`。fd の記憶パスへ移る。
    pub(super) fn sys_fchdir(&mut self, fd: u32) -> Result<u64, u64> {
        let Some(host) = self.fds.path_of(fd).map(str::to_string) else {
            return Err(errno::EBADF);
        };
        if !std::path::Path::new(&host).is_dir() {
            return Err(errno::ENOTDIR);
        }
        // ゲスト側 cwd は root から剥がした形で覚える（最小近似）。
        let root_trim = self.guest_root.trim_end_matches('/');
        self.cwd = host
            .strip_prefix(root_trim)
            .map_or_else(|| host.clone(), |s| s.to_string());
        if self.cwd.is_empty() {
            self.cwd = "/".to_string();
        }
        Ok(0)
    }

    /// `mkdirat`。
    pub(super) fn sys_mkdirat(
        &mut self,
        env: &mut BareEnv,
        dirfd: u64,
        path: u64,
        _mode: u64,
    ) -> Result<u64, u64> {
        let gpath = self.cstr(env, path)?;
        let Some(full) = self.host_path(dirfd, &gpath) else {
            return Err(errno::EACCES);
        };
        std::fs::create_dir(&full).map_err(|e| host_errno(e.raw_os_error()))?;
        Ok(0)
    }

    /// `unlinkat`。AT_REMOVEDIR（0x200）で `rmdir` 扱い。
    pub(super) fn sys_unlinkat(
        &mut self,
        env: &mut BareEnv,
        dirfd: u64,
        path: u64,
        flags: u64,
    ) -> Result<u64, u64> {
        let gpath = self.cstr(env, path)?;
        let Some(full) = self.host_path(dirfd, &gpath) else {
            return Err(errno::EACCES);
        };
        const AT_REMOVEDIR: u64 = 0x200;
        let r = if flags & AT_REMOVEDIR != 0 {
            std::fs::remove_dir(&full)
        } else {
            std::fs::remove_file(&full)
        };
        r.map_err(|e| host_errno(e.raw_os_error()))?;
        Ok(0)
    }

    /// `renameat`。
    pub(super) fn sys_renameat(
        &mut self,
        env: &mut BareEnv,
        oldfd: u64,
        old: u64,
        newfd: u64,
        new: u64,
    ) -> Result<u64, u64> {
        let old_g = self.cstr(env, old)?;
        let new_g = self.cstr(env, new)?;
        let (Some(oh), Some(nh)) = (self.host_path(oldfd, &old_g), self.host_path(newfd, &new_g))
        else {
            return Err(errno::EACCES);
        };
        std::fs::rename(&oh, &nh).map_err(|e| host_errno(e.raw_os_error()))?;
        Ok(0)
    }

    /// `symlinkat`（ホストの symlink として作る）。
    pub(super) fn sys_symlinkat(
        &mut self,
        env: &mut BareEnv,
        target: u64,
        newdirfd: u64,
        linkpath: u64,
    ) -> Result<u64, u64> {
        let target_g = self.cstr(env, target)?;
        let link_g = self.cstr(env, linkpath)?;
        let Some(lh) = self.host_path(newdirfd, &link_g) else {
            return Err(errno::EACCES);
        };
        polyisa_host::symlink(&target_g, &lh).map_err(|e| host_errno(e.raw_os_error()))?;
        Ok(0)
    }

    /// `linkat`（ホストの hard link として作る）。
    pub(super) fn sys_linkat(
        &mut self,
        env: &mut BareEnv,
        olddirfd: u64,
        old: u64,
        newdirfd: u64,
        new: u64,
    ) -> Result<u64, u64> {
        let old_g = self.cstr(env, old)?;
        let new_g = self.cstr(env, new)?;
        let (Some(oh), Some(nh)) = (
            self.host_path(olddirfd, &old_g),
            self.host_path(newdirfd, &new_g),
        ) else {
            return Err(errno::EACCES);
        };
        std::fs::hard_link(&oh, &nh).map_err(|e| host_errno(e.raw_os_error()))?;
        Ok(0)
    }

    /// `mknodat`。通常ファイルだけ実際に作る（それ以外のノードは
    /// 受理のみ）。
    pub(super) fn sys_mknodat(
        &mut self,
        env: &mut BareEnv,
        dirfd: u64,
        path: u64,
        mode: u64,
        dev: u64,
    ) -> Result<u64, u64> {
        let gpath = self.cstr(env, path)?;
        let Some(full) = self.host_path(dirfd, &gpath) else {
            return Err(errno::EACCES);
        };
        // S_IFREG(0o100000) 以外はホスト特権が要るので受理のみ。
        if mode & 0o170000 != 0o100000 {
            return Ok(0);
        }
        polyisa_host::mknod(&full, (mode & 0o7777) as u32, dev)
            .map_err(|e| host_errno(e.raw_os_error()))?;
        Ok(0)
    }

    /// `ftruncate64`/`truncate64`。
    pub(super) fn sys_truncate(
        &mut self,
        env: &mut BareEnv,
        fd_or_path: u64,
        is_fd: bool,
        dirfd: u64,
        len: u64,
    ) -> Result<u64, u64> {
        if is_fd {
            let Some(f) = self.fds.file_mut(fd_or_path as u32) else {
                return Err(errno::EBADF);
            };
            f.set_len(len).map_err(|e| host_errno(e.raw_os_error()))?;
        } else {
            let gpath = self.cstr(env, fd_or_path)?;
            let Some(full) = self.host_path(dirfd, &gpath) else {
                return Err(errno::EACCES);
            };
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(&full)
                .map_err(|e| host_errno(e.raw_os_error()))?;
            f.set_len(len).map_err(|e| host_errno(e.raw_os_error()))?;
        }
        Ok(0)
    }

    /// `fchmodat`（AT_SYMLINK_NOFOLLOW なしのパスだけ）。
    pub(super) fn sys_fchmodat(
        &mut self,
        env: &mut BareEnv,
        dirfd: u64,
        path: u64,
        mode: u64,
    ) -> Result<u64, u64> {
        let gpath = self.cstr(env, path)?;
        let Some(full) = self.host_path_followed(dirfd, &gpath) else {
            return Err(errno::EACCES);
        };
        polyisa_host::chmod(&full, (mode & 0o7777) as u32)
            .map_err(|e| host_errno(e.raw_os_error()))?;
        Ok(0)
    }

    /// `utimensat`（time32 timespec×2）。times が NULL なら現在
    /// 時刻、mtime だけ std で近似する。
    pub(super) fn sys_utimensat(
        &mut self,
        env: &mut BareEnv,
        dirfd: u64,
        path: u64,
        times: u64,
        flags: u64,
    ) -> Result<u64, u64> {
        let gpath = self.cstr(env, path)?;
        const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
        let full = if flags & AT_SYMLINK_NOFOLLOW != 0 {
            self.host_path(dirfd, &gpath)
        } else {
            self.host_path_followed(dirfd, &gpath)
        };
        let Some(full) = full else {
            return Err(errno::EACCES);
        };
        let mtime = if times == 0 {
            std::time::SystemTime::now()
        } else {
            // timespec32 ×2: atime@{sec i32,nsec i32}, mtime@+8。
            let sec = u64::from(self.mem_u32(env, times + 8));
            let nsec = u64::from(self.mem_u32(env, times + 12));
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::new(sec, nsec as u32)
        };
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&full)
            .map_err(|e| host_errno(e.raw_os_error()))?;
        f.set_modified(mtime)
            .map_err(|e| host_errno(e.raw_os_error()))?;
        Ok(0)
    }

    /// `statfs64`/`fstatfs64` 共通の合成値書き込み
    /// （asm-generic `struct statfs64`・84 バイト。f_type u32@0,
    /// f_bsize u32@4, f_blocks u64@8, f_bfree@16, f_bavail@24,
    /// f_files@32, f_ffree@40, f_fsid@48, f_namelen u32@56,
    /// f_frsize u32@60, f_flags u32@64, f_spare u32[4]@68）。
    /// Ref: SRC-LINUX — include/uapi/asm-generic/statfs.h.
    pub(super) fn put_statfs(&self, env: &mut BareEnv, addr: u64) -> Result<(), u64> {
        let mut b = [0u8; 96];
        let w64 = |v: u64, b: &mut [u8]| b.copy_from_slice(&v.to_le_bytes());
        let w32 = |v: u32, b: &mut [u8]| b.copy_from_slice(&v.to_le_bytes());
        w32(0x0102_1997, &mut b[0..4]); // f_type = TMPFS 風
        w32(4096, &mut b[4..8]); // f_bsize
        w64(1 << 20, &mut b[8..16]); // f_blocks
        w64(1 << 19, &mut b[16..24]); // f_bfree
        w64(1 << 19, &mut b[24..32]); // f_bavail
        w32(255, &mut b[56..60]); // f_namelen
        w32(4096, &mut b[60..64]); // f_frsize
        self.put_bytes(env, addr, &b)
    }

    /// `statfs64`。パスの存在確認だけ行う。
    pub(super) fn sys_statfs(
        &mut self,
        env: &mut BareEnv,
        path: u64,
        _sz: u64,
        addr: u64,
    ) -> Result<u64, u64> {
        let gpath = self.cstr(env, path)?;
        let Some(full) = self.host_path_followed((-100i64) as u64, &gpath) else {
            return Err(errno::EACCES);
        };
        if std::fs::metadata(&full).is_err() {
            return Err(errno::ENOENT);
        }
        self.put_statfs(env, addr)?;
        Ok(0)
    }

    /// `faccessat`/`faccessat2`。実在確認だけ（モードの検査は
    /// しない近似）。AT_EMPTY_PATH+空パスは fd
    /// の存在で代える。
    pub(super) fn sys_faccessat(
        &mut self,
        env: &mut BareEnv,
        dirfd: u64,
        path: u64,
        flags: u64,
    ) -> Result<u64, u64> {
        const AT_EMPTY_PATH: u64 = 0x1000;
        let gpath = self.cstr(env, path)?;
        if gpath.is_empty() && flags & AT_EMPTY_PATH != 0 {
            return if dirfd as u32 <= 2 || self.fds.file(dirfd as u32).is_some() {
                Ok(0)
            } else {
                Err(errno::EBADF)
            };
        }
        let Some(full) = self.host_path_followed(dirfd, &gpath) else {
            return Err(errno::EACCES);
        };
        if std::fs::metadata(&full).is_ok() {
            Ok(0)
        } else {
            Err(errno::ENOENT)
        }
    }
}
