// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! m68k Linux のファイル状態・ディレクトリ走査・ファイルシステム情報処理である。

use polyisa_engine::bare::BareEnv;

use super::{Linux, fail, fail_host, ret};
use crate::m68k;

impl Linux {
    /// ホストのメタデータをゲストの `stat64`（104B）に写す。
    /// m68k のレイアウトは uapi/asm/stat.h の stat64 に従う（E3 で照合）。
    /// Ref: SRC-LINUX (7.3) — arch/arm/include/uapi/asm/stat.h.
    pub(super) fn put_stat64(&self, env: &mut BareEnv, addr: u64, md: &polyisa_host::Stat) -> bool {
        // 0: u64 dev, 8: pad0(4), 12: u32 __st_ino, 16: u32 mode,
        // 20: u32 nlink, 24: u32 uid, 28: u32 gid, 32: u64 rdev,
        // 40: pad3(4), 44: pad(4), 48: i64 size, 56: u32 blksize,
        // 60: pad(4), 64: u64 blocks, 72: u32 atime, 76: u32 ansec,
        // 80: u32 mtime, 84: u32 mnsec, 88: u32 ctime, 92: u32 cnsec,
        // 96: u64 ino
        let mut ok = true;
        ok &= self.put64(env, addr, md.dev);
        ok &= self.put32(env, addr + 12, md.ino as u32);
        ok &= self.put32(env, addr + 16, md.mode);
        ok &= self.put32(env, addr + 20, md.nlink as u32);
        ok &= self.put32(env, addr + 24, md.uid);
        ok &= self.put32(env, addr + 28, md.gid);
        ok &= self.put64(env, addr + 32, md.rdev);
        ok &= self.put64(env, addr + 48, md.size);
        ok &= self.put32(env, addr + 56, md.blksize as u32);
        ok &= self.put64(env, addr + 64, md.blocks);
        ok &= self.put32(env, addr + 72, md.atime as u32);
        ok &= self.put32(env, addr + 76, md.atime_nsec as u32);
        ok &= self.put32(env, addr + 80, md.mtime as u32);
        ok &= self.put32(env, addr + 84, md.mtime_nsec as u32);
        ok &= self.put32(env, addr + 88, md.ctime as u32);
        ok &= self.put32(env, addr + 92, md.ctime_nsec as u32);
        ok &= self.put64(env, addr + 96, md.ino);
        ok
    }

    /// `statx`（256B）。fstatat64 で使う形と同じ値を statx の形で置く。
    /// 使うフィールドだけ立てる（mask には取れた項目の合併を書く）。
    pub(super) fn put_statx(&self, env: &mut BareEnv, addr: u64, md: &polyisa_host::Stat) -> bool {
        // statx: 0 u32 mask, 4 u32 blksize, 8 u64 attributes,
        // 16 u32 nlink, 20 u32 uid, 24 u32 gid, 28 u16 mode, 30 u16 spare,
        // 32 u64 ino, 40 u64 size, 48 u64 blocks, 56 u64 attrs_mask,
        // 64 atime {i64 sec,i32 nsec,u32 pad}, 80 btime, 96 ctime, 112 mtime,
        // 128 u32 rdev_major, 132 u32 rdev_minor,
        // 136 u32 dev_major, 140 u32 dev_minor, 144 u64 spare[14]
        let mut ok = true;
        ok &= self.put32(env, addr, 0x0fff); // STATX_ALL 相当
        ok &= self.put32(env, addr + 4, md.blksize as u32);
        ok &= self.put32(env, addr + 16, md.nlink as u32);
        ok &= self.put32(env, addr + 20, md.uid);
        ok &= self.put32(env, addr + 24, md.gid);
        ok &= self.put16(env, addr + 28, md.mode as u16);
        ok &= self.put64(env, addr + 32, md.ino);
        ok &= self.put64(env, addr + 40, md.size);
        ok &= self.put64(env, addr + 48, md.blocks);
        ok &= self.put64(env, addr + 64, md.atime as u64);
        ok &= self.put32(env, addr + 72, md.atime_nsec as u32);
        ok &= self.put64(env, addr + 96, md.ctime as u64);
        ok &= self.put32(env, addr + 104, md.ctime_nsec as u32);
        ok &= self.put64(env, addr + 112, md.mtime as u64);
        ok &= self.put32(env, addr + 120, md.mtime_nsec as u32);
        ok
    }

    /// `stat` 系の共通部。`dirfd`/`path`/`fd` と statx かの区別を取る。
    pub(super) fn do_stat(
        &mut self,
        env: &mut BareEnv,
        fd: Option<u32>,
        path_addr: Option<u64>,
        out: u64,
        lstat: bool,
        statx: bool,
    ) -> u64 {
        let md = match (fd, path_addr) {
            (Some(fd), _) => match fd {
                0..=2 => match polyisa_host::stat("/dev/null") {
                    Ok(m) => m,
                    Err(e) => return fail_host(e.raw_os_error().unwrap_or(5)),
                },
                _ => match self.fds.file(fd) {
                    Some(f) => match polyisa_host::fstat(f) {
                        Ok(m) => m,
                        Err(e) => {
                            return fail_host(e.raw_os_error().unwrap_or(5));
                        }
                    },
                    None => return fail(m68k::errno::EBADF),
                },
            },
            (None, Some(path_addr)) => {
                let path = match self.read_cstr(env, path_addr) {
                    Ok(p) => p,
                    Err(e) => return fail(e),
                };
                let host = self.host_path(&path);
                let r = if lstat {
                    polyisa_host::lstat(&host)
                } else {
                    polyisa_host::stat(&host)
                };
                match r {
                    Ok(m) => m,
                    Err(e) => {
                        return fail_host(e.raw_os_error().unwrap_or(m68k::errno::EIO as i32));
                    }
                }
            }
            _ => return fail(m68k::errno::EINVAL),
        };
        let ok = if statx {
            self.put_statx(env, out, &md)
        } else {
            self.put_stat64(env, out, &md)
        };
        if ok {
            ret(0)
        } else {
            fail(m68k::errno::EFAULT)
        }
    }

    /// `getdents64`。linux_dirent64: u64 d_ino, u64 d_off, u16 d_reclen,
    /// u8 d_type, name\0。
    pub(super) fn do_getdents64(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        count: u64,
    ) -> u64 {
        let path = self.fds.path_of(fd).map(str::to_string).unwrap_or_default();
        if path.is_empty() {
            return fail(m68k::errno::ENOTDIR);
        }
        let rd = match std::fs::read_dir(&path) {
            Ok(r) => r,
            Err(e) => {
                return fail_host(e.raw_os_error().unwrap_or(m68k::errno::EIO as i32));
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
        let mut all = vec![(1u64, ".".to_string(), 4u8), (1, "..".to_string(), 4u8)];
        all.extend(entries);
        let count = count as usize;
        let mut pos = *self.dir_pos.get(&fd).unwrap_or(&0);
        let mut emitted = 0usize;
        for (i, (ino, name, t)) in all.iter().enumerate().skip(pos) {
            let reclen = 19 + name.len() + 1;
            let aligned = reclen.next_multiple_of(8);
            if out.len() + aligned > count {
                break;
            }
            out.extend_from_slice(&ino.to_be_bytes());
            out.extend_from_slice(&((i + 1) as u64).to_be_bytes());
            out.extend_from_slice(&(aligned as u16).to_be_bytes());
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
            Ok(()) => ret(out.len() as u64),
            Err(e) => fail(e),
        }
    }

    /// `readlink`/`readlinkat`。/proc/self/exe は exe_path を返す。
    pub(super) fn do_readlink(
        &mut self,
        env: &mut BareEnv,
        path_addr: u64,
        buf: u64,
        len: u64,
    ) -> u64 {
        let path = match self.read_cstr(env, path_addr) {
            Ok(p) => p,
            Err(e) => return fail(e),
        };
        let host = self.host_path(&path);
        let target = if host == "/proc/self/exe" {
            self.exe_path.clone()
        } else {
            match std::fs::read_link(&host) {
                Ok(t) => t.to_string_lossy().into_owned(),
                Err(e) => {
                    return fail_host(e.raw_os_error().unwrap_or(m68k::errno::EIO as i32));
                }
            }
        };
        let n = target.len().min(len as usize);
        match self.write_bytes(env, buf, &target.as_bytes()[..n]) {
            Ok(()) => ret(n as u64),
            Err(e) => fail(e),
        }
    }

    /// `statfs64`（88B）と `statfs`（64B）の共通部。
    pub(super) fn do_statfs(&mut self, env: &mut BareEnv, addr: u64, wide: bool) -> u64 {
        let mut ok = true;
        if wide {
            // u32 type, u32 bsize, u64 blocks..ffree, fsid(8B),
            // u32 namelen, u32 frsize, u32 flags, u32 spare[4]。88B。
            ok &= self.put32(env, addr, 0xEF53);
            ok &= self.put32(env, addr + 4, 4096);
            ok &= self.put64(env, addr + 8, 1 << 22);
            ok &= self.put64(env, addr + 16, 1 << 21);
            ok &= self.put64(env, addr + 24, 1 << 21);
            ok &= self.put64(env, addr + 32, 1 << 20);
            ok &= self.put64(env, addr + 40, 1 << 20);
            ok &= self.put64(env, addr + 48, 0); // fsid
            ok &= self.put32(env, addr + 56, 255);
            ok &= self.put32(env, addr + 60, 4096);
            ok &= self.put32(env, addr + 64, 0);
        } else {
            // u32 の列 + fsid(8B) + namelen + spare[6]。64B。
            let fields = [0xEF53u32, 4096, 1 << 22, 1 << 21, 1 << 21, 1 << 20, 1 << 19];
            for (i, v) in fields.iter().enumerate() {
                ok &= self.put32(env, addr + (i * 4) as u64, *v);
            }
            ok &= self.put64(env, addr + 28, 0); // fsid
            ok &= self.put32(env, addr + 36, 255);
        }
        if ok {
            ret(0)
        } else {
            fail(m68k::errno::EFAULT)
        }
    }
}
