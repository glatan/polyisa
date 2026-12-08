// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SuperH Linux のファイル状態・ディレクトリ走査・ファイルシステム情報処理である。

use polyisa_engine::bare::BareEnv;
use polyisa_mem::Endian;

use super::{Linux, host_errno};
use crate::superh;

impl Linux {
    /// ホストのメタデータをゲストの `stat64`（104B）に写す。
    /// SH-32 のレイアウトは uapi/asm/stat.h の stat64 に従う
    /// （ARM/m68k と同じ形）。
    /// Ref: SRC-LINUX (7.3) — arch/sh/include/uapi/asm/stat.h.
    pub(super) fn put_stat64(
        &self,
        env: &mut BareEnv,
        addr: u64,
        md: &polyisa_host::Stat,
    ) -> Result<(), u64> {
        // 0: u64 dev, 8: pad0(4), 12: u32 __st_ino, 16: u32 mode,
        // 20: u32 nlink, 24: u32 uid, 28: u32 gid, 32: u64 rdev,
        // 40: pad3(4), 44: pad(4), 48: i64 size, 56: u32 blksize,
        // 60: pad(4), 64: u64 blocks, 72: u32 atime, 76: u32 ansec,
        // 80: u32 mtime, 84: u32 mnsec, 88: u32 ctime, 92: u32 cnsec,
        // 96: u64 ino
        self.put64(env, addr, md.dev)?;
        self.put32(env, addr + 12, md.ino as u32)?;
        self.put32(env, addr + 16, md.mode)?;
        self.put32(env, addr + 20, md.nlink as u32)?;
        self.put32(env, addr + 24, md.uid)?;
        self.put32(env, addr + 28, md.gid)?;
        self.put64(env, addr + 32, md.rdev)?;
        self.put64(env, addr + 48, md.size)?;
        self.put32(env, addr + 56, md.blksize as u32)?;
        self.put64(env, addr + 64, md.blocks)?;
        self.put32(env, addr + 72, md.atime as u32)?;
        self.put32(env, addr + 76, md.atime_nsec as u32)?;
        self.put32(env, addr + 80, md.mtime as u32)?;
        self.put32(env, addr + 84, md.mtime_nsec as u32)?;
        self.put32(env, addr + 88, md.ctime as u32)?;
        self.put32(env, addr + 92, md.ctime_nsec as u32)?;
        self.put64(env, addr + 96, md.ino)
    }

    /// ホストのメタデータを旧 `struct stat`（SH-32・60B+pad）に写す。
    /// Ref: SRC-LINUX (7.3) — arch/sh/include/uapi/asm/stat.h.
    pub(super) fn put_stat(
        &self,
        env: &mut BareEnv,
        addr: u64,
        md: &polyisa_host::Stat,
    ) -> Result<(), u64> {
        // u32 dev, u32 ino, u16 mode, u16 nlink, u16 uid, u16 gid,
        // u32 rdev, i32 size, u32 blksize, u32 blocks,
        // u32 atime/ansec/mtime/mnsec/ctime/cnsec, u32 __unused[2]
        self.put32(env, addr, md.dev as u32)?;
        self.put32(env, addr + 4, md.ino as u32)?;
        self.put16(env, addr + 8, md.mode as u16)?;
        self.put16(env, addr + 10, md.nlink as u16)?;
        self.put16(env, addr + 12, md.uid as u16)?;
        self.put16(env, addr + 14, md.gid as u16)?;
        self.put32(env, addr + 16, md.rdev as u32)?;
        self.put32(env, addr + 20, md.size as u32)?;
        self.put32(env, addr + 24, md.blksize as u32)?;
        self.put32(env, addr + 28, md.blocks as u32)?;
        self.put32(env, addr + 32, md.atime as u32)?;
        self.put32(env, addr + 36, md.atime_nsec as u32)?;
        self.put32(env, addr + 40, md.mtime as u32)?;
        self.put32(env, addr + 44, md.mtime_nsec as u32)?;
        self.put32(env, addr + 48, md.ctime as u32)?;
        self.put32(env, addr + 52, md.ctime_nsec as u32)
    }

    /// `statx`（256B）。
    pub(super) fn put_statx(
        &self,
        env: &mut BareEnv,
        addr: u64,
        md: &polyisa_host::Stat,
    ) -> Result<(), u64> {
        // statx: 0 u32 mask, 4 u32 blksize, 8 u64 attributes,
        // 16 u32 nlink, 20 u32 uid, 24 u32 gid, 28 u16 mode, 30 u16 spare,
        // 32 u64 ino, 40 u64 size, 48 u64 blocks, 56 u64 attrs_mask,
        // 64 atime {i64 sec,i32 nsec,i32 reserved}, 80 btime,
        // 96 ctime, 112 mtime,
        // 128 u32 rdev_major, 132 u32 rdev_minor,
        // 136 u32 dev_major, 140 u32 dev_minor,
        // 144 u64 mnt_id, 152 u32 dio_mem_align, 156 u32 dio_off_align,
        // 160 u64 spare[12]。
        // 予約・未対応フィールドは 0 で埋める（btime/mnt_id 等は
        // 未提供）。書き込むのは STATX_BASIC_STATS（0x7ff）の範囲
        // なので mask もそれに合わせる。
        // Ref: SRC-LINUX — include/uapi/linux/stat.h（struct statx）.
        for i in 0..32u64 {
            self.put64(env, addr + i * 8, 0)?;
        }
        // Linux の dev_t 符号化から major/minor を取り出す
        // （new_encode_dev/new_decode_dev の逆）。
        fn major(d: u64) -> u32 {
            (((d >> 8) & 0xfff) | (d >> 32)) as u32
        }
        fn minor(d: u64) -> u32 {
            ((d & 0xff) | ((d >> 12) & !0xff)) as u32
        }
        self.put32(env, addr, 0x07ff)?; // STATX_BASIC_STATS
        self.put32(env, addr + 4, md.blksize as u32)?;
        self.put32(env, addr + 16, md.nlink as u32)?;
        self.put32(env, addr + 20, md.uid)?;
        self.put32(env, addr + 24, md.gid)?;
        self.put16(env, addr + 28, md.mode as u16)?;
        self.put64(env, addr + 32, md.ino)?;
        self.put64(env, addr + 40, md.size)?;
        self.put64(env, addr + 48, md.blocks)?;
        self.put64(env, addr + 64, md.atime as u64)?;
        self.put32(env, addr + 72, md.atime_nsec as u32)?;
        self.put64(env, addr + 96, md.ctime as u64)?;
        self.put32(env, addr + 104, md.ctime_nsec as u32)?;
        self.put64(env, addr + 112, md.mtime as u64)?;
        self.put32(env, addr + 120, md.mtime_nsec as u32)?;
        self.put32(env, addr + 128, major(md.rdev))?;
        self.put32(env, addr + 132, minor(md.rdev))?;
        self.put32(env, addr + 136, major(md.dev))?;
        self.put32(env, addr + 140, minor(md.dev))
    }

    /// stat 系の共通部。`target` は fd かホストパス。レイアウトは
    /// stat/stat64/statx。
    pub(super) fn sys_stat(
        &mut self,
        env: &mut BareEnv,
        target: StatTarget,
        out: u64,
        lstat: bool,
        kind: StatKind,
    ) -> Result<u64, u64> {
        let md = match target {
            StatTarget::Fd(fd) => match fd {
                0..=2 => match polyisa_host::stat("/dev/null") {
                    Ok(m) => m,
                    Err(e) => return Err(host_errno(e.raw_os_error())),
                },
                _ => match self.fds.file(fd) {
                    Some(f) => match polyisa_host::fstat(f) {
                        Ok(m) => m,
                        Err(e) => return Err(host_errno(e.raw_os_error())),
                    },
                    None => return Err(u64::from(superh::errno::EBADF)),
                },
            },
            StatTarget::Path(host) => {
                let r = if lstat {
                    polyisa_host::lstat(&host)
                } else {
                    polyisa_host::stat(&host)
                };
                match r {
                    Ok(m) => m,
                    Err(e) => return Err(host_errno(e.raw_os_error())),
                }
            }
        };
        match kind {
            StatKind::Stat => self.put_stat(env, out, &md)?,
            StatKind::Stat64 => self.put_stat64(env, out, &md)?,
            StatKind::Statx => self.put_statx(env, out, &md)?,
        }
        Ok(0)
    }

    /// dirfd + ゲストパスを stat 対象に解決する。`flags` の
    /// AT_EMPTY_PATH（0x1000）が立った空パスは dirfd 自身を stat
    /// する（busybox が開いた dir fd に fstatat する形）。
    pub(super) fn stat_target(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
        flags: u32,
    ) -> Result<StatTarget, u64> {
        const AT_FDCWD: i64 = -100;
        const AT_EMPTY_PATH: u32 = 0x1000;
        let path = self.get_cstr(env, path_addr)?;
        if path.is_empty() {
            // 空パス: AT_EMPTY_PATH なら dirfd 自身。それ以外の空パスも
            // dirfd の stat に寄せる近似。
            return if dirfd >= 0 {
                let _ = flags & AT_EMPTY_PATH;
                Ok(StatTarget::Fd(dirfd as u32))
            } else {
                Err(u64::from(superh::errno::ENOENT))
            };
        }
        let host = if path.starts_with(b"/") || dirfd == AT_FDCWD {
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
        Ok(StatTarget::Path(host))
    }

    /// `getdents64`。linux_dirent64: u64 d_ino, u64 d_off, u16 d_reclen,
    /// u8 d_type, name\0。`.`/`..` は合成しない（parisc/alpha 先例）。
    pub(super) fn sys_getdents64(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        count: u64,
    ) -> Result<u64, u64> {
        let path = self.fds.path_of(fd).map(str::to_string).unwrap_or_default();
        if path.is_empty() {
            return Err(u64::from(superh::errno::ENOTDIR));
        }
        let rd = match std::fs::read_dir(&path) {
            Ok(r) => r,
            Err(e) => return Err(host_errno(e.raw_os_error())),
        };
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
        let count = (count as usize).min(1 << 20);
        let mut pos = *self.dir_pos.get(&fd).unwrap_or(&0);
        let mut out = Vec::new();
        let le = self.endian == Endian::Le;
        let mut emitted = 0usize;
        for (i, (ino, name, t)) in entries.iter().enumerate().skip(pos) {
            let reclen = 19 + name.len() + 1;
            let aligned = reclen.next_multiple_of(8);
            if out.len() + aligned > count {
                break;
            }
            let push = |out: &mut Vec<u8>, v: u64, w: usize| match (le, w) {
                (true, 2) => out.extend_from_slice(&(v as u16).to_le_bytes()),
                (false, 2) => out.extend_from_slice(&(v as u16).to_be_bytes()),
                (true, _) => out.extend_from_slice(&v.to_le_bytes()),
                (false, _) => out.extend_from_slice(&v.to_be_bytes()),
            };
            push(&mut out, *ino, 8);
            push(&mut out, (i + 1) as u64, 8);
            push(&mut out, u64::from(aligned as u16), 2);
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
        self.put_bytes(env, buf, &out)?;
        Ok(out.len() as u64)
    }

    /// `readlink`/`readlinkat`。/proc/self/exe は exe_path を返す
    /// （GAP-0060。/proc の合成はこれだけ）。
    pub(super) fn sys_readlink(
        &mut self,
        env: &mut BareEnv,
        path_addr: u64,
        buf: u64,
        len: u64,
    ) -> Result<u64, u64> {
        let path = self.get_cstr(env, path_addr)?;
        let host = self.host_path(&path);
        let target = if host == "/proc/self/exe" {
            self.exe_path.clone()
        } else {
            match std::fs::read_link(&host) {
                Ok(t) => t.to_string_lossy().into_owned(),
                Err(e) => return Err(host_errno(e.raw_os_error())),
            }
        };
        let n = target.len().min(len as usize);
        self.put_bytes(env, buf, &target.as_bytes()[..n])?;
        Ok(n as u64)
    }

    /// `statfs64`（88B）と `statfs`（64B）の共通部。値は合成。
    pub(super) fn sys_statfs(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        wide: bool,
    ) -> Result<u64, u64> {
        if wide {
            self.put32(env, addr, 0xEF53)?;
            self.put32(env, addr + 4, 4096)?;
            self.put64(env, addr + 8, 1 << 22)?;
            self.put64(env, addr + 16, 1 << 21)?;
            self.put64(env, addr + 24, 1 << 21)?;
            self.put64(env, addr + 32, 1 << 20)?;
            self.put64(env, addr + 40, 1 << 20)?;
            self.put64(env, addr + 48, 0)?; // fsid
            self.put32(env, addr + 56, 255)?;
            self.put32(env, addr + 60, 4096)?;
            self.put32(env, addr + 64, 0)?;
        } else {
            let fields = [0xEF53u32, 4096, 1 << 22, 1 << 21, 1 << 21, 1 << 20, 1 << 19];
            for (i, v) in fields.iter().enumerate() {
                self.put32(env, addr + (i * 4) as u64, *v)?;
            }
            self.put64(env, addr + 28, 0)?; // fsid
            self.put32(env, addr + 36, 255)?;
        }
        Ok(0)
    }

    /// `access`/`faccessat`/`faccessat2` の共通部（存在確認だけ。
    /// mode ビットの検査はしない —）。
    pub(super) fn sys_access(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
    ) -> Result<u64, u64> {
        const AT_FDCWD: i64 = -100;
        let path = self.get_cstr(env, path_addr)?;
        let host = if path.starts_with(b"/") || dirfd == AT_FDCWD {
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
        match polyisa_host::stat(&host) {
            Ok(_) => Ok(0),
            Err(e) => Err(host_errno(e.raw_os_error())),
        }
    }
}

/// stat 対象。fd か、解決済みのホストパス。
pub(super) enum StatTarget {
    /// ゲスト fd（0..=2 は /dev/null に寄せる）。
    Fd(u32),
    /// 解決済みのホストパス。
    Path(String),
}

/// stat 直列化の種別。
pub(super) enum StatKind {
    /// 旧 `struct stat`（60B+pad）。
    Stat,
    /// `stat64`（104B）。
    Stat64,
    /// `statx`（256B）。
    Statx,
}
