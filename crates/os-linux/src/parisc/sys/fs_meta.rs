// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC Linux のファイル属性・ディレクトリ走査・パス操作系システムコールである。

use polyisa_engine::bare::BareEnv;

use super::{AT_FDCWD, Linux, host_errno};
use crate::parisc::{at, errno};

impl Linux {
    /// `stat`/`stat64`/`fstatat64`/`statx` の共通部。`at_empty` は
    /// AT_EMPTY_PATH — パスが空なら dirfd 自身を対象にする。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn sys_stat(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
        out: u64,
        lstat: bool,
        wide: bool,
        at_empty: bool,
    ) -> Result<u64, u32> {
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
        if self.put_stat(env, out, &md, wide) {
            Ok(0)
        } else {
            Err(errno::EFAULT)
        }
    }

    /// `fstat`/`fstat64`。
    pub(super) fn sys_fstat(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        out: u64,
        wide: bool,
    ) -> Result<u64, u32> {
        if fd < 3 && self.std_closed[fd as usize] {
            return Err(errno::EBADF);
        }
        let md = match self.file_of(fd) {
            Some(f) => polyisa_host::fstat(f).map_err(host_errno)?,
            None if fd < 3 => polyisa_host::stat("/dev/null").map_err(host_errno)?,
            None => return Err(errno::EBADF),
        };
        if self.put_stat(env, out, &md, wide) {
            Ok(0)
        } else {
            Err(errno::EFAULT)
        }
    }

    /// `statx`（256B）。fstatat64 で使う形と同じ値を statx の形で置く。
    /// Ref: SRC-LINUX (7.3) — include/uapi/linux/stat.h.
    pub(super) fn sys_statx(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
        flags: u64,
        out: u64,
    ) -> Result<u64, u32> {
        let path = self.read_cstr(env, path_addr)?;
        let at_empty = flags & at::EMPTY_PATH != 0;
        let lstat = flags & at::SYMLINK_NOFOLLOW != 0;
        // flags は AT_SYMLINK_NOFOLLOW|AT_NO_AUTOMOUNT|AT_EMPTY_PATH|
        // AT_STATX_SYNC_TYPE のみ受理（do_statx）。
        if flags & !(at::SYMLINK_NOFOLLOW | at::NO_AUTOMOUNT | at::EMPTY_PATH | at::STATX_SYNC_TYPE)
            != 0
        {
            return Err(errno::EINVAL);
        }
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
        // statx: 0 u32 mask, 4 u32 blksize, 8 u64 attributes,
        // 16 u32 nlink, 20 u32 uid, 24 u32 gid, 28 u16 mode, 30 u16 spare,
        // 32 u64 ino, 40 u64 size, 48 u64 blocks, 56 u64 attrs_mask,
        // 64 atime {i64 sec,u32 nsec,u32 pad}, 80 btime, 96 ctime, 112 mtime,
        // 128 u32 rdev_major, 132 u32 rdev_minor,
        // 136 u32 dev_major, 140 u32 dev_minor, 144 u64 spare[14]
        //
        // カーネルは構造体をゼロ初期化してから埋める。btime はホスト
        // から取れないため mask は STATX_BASIC_STATS(0x7ff) とし、
        // BTIME(0x800) は立てない（未記入領域はゼロ）。
        let mut ok = self.write_bytes(env, out, &[0u8; 256]);
        ok &= self.put32(env, out, 0x07ff);
        ok &= self.put32(env, out + 4, md.blksize as u32);
        ok &= self.put32(env, out + 16, md.nlink as u32);
        ok &= self.put32(env, out + 20, md.uid);
        ok &= self.put32(env, out + 24, md.gid);
        ok &= self.put16(env, out + 28, md.mode as u16);
        ok &= self.put64(env, out + 32, md.ino);
        ok &= self.put64(env, out + 40, md.size);
        ok &= self.put64(env, out + 48, md.blocks);
        ok &= self.put64(env, out + 64, md.atime as u64);
        ok &= self.put32(env, out + 72, md.atime_nsec as u32);
        ok &= self.put64(env, out + 96, md.ctime as u64);
        ok &= self.put32(env, out + 104, md.ctime_nsec as u32);
        ok &= self.put64(env, out + 112, md.mtime as u64);
        ok &= self.put32(env, out + 120, md.mtime_nsec as u32);
        ok &= self.put32(env, out + 128, dev_major(md.rdev));
        ok &= self.put32(env, out + 132, dev_minor(md.rdev));
        ok &= self.put32(env, out + 136, dev_major(md.dev));
        ok &= self.put32(env, out + 140, dev_minor(md.dev));
        if ok { Ok(0) } else { Err(errno::EFAULT) }
    }

    /// `struct stat`（hppa 固有の 104B。16/32 ビット混在で uid/gid
    /// が末尾側に置かれる独自レイアウト）または `struct stat64`
    /// （104B。arm/m68k 型の generic stat64 と同じ並び）を BE で書く。
    // Ref: SRC-LINUX (7.3) — arch/parisc/include/uapi/asm/stat.h。
    pub(super) fn put_stat(
        &mut self,
        env: &mut BareEnv,
        a: u64,
        m: &polyisa_host::Stat,
        wide: bool,
    ) -> bool {
        // カーネルの cp_stat/cp_stat64 は memset で構造体を 0 初期化
        // してから書く — pad・未使用領域・予約フィールドをすべて
        // ゼロにする。
        let mut ok = self.write_bytes(env, a, &[0u8; 104]);
        if wide {
            // stat64: dev u64@0, __pad1@8, __st_ino@12(書かれない),
            // mode@16, nlink@20, uid@24, gid@28, rdev u64@32, __pad2@40,
            // size i64@48, blksize i32@56, pad@60, blocks i64@64,
            // atime@72, ansec@76, mtime@80, mnsec@84, ctime@88,
            // cnsec@92, ino u64@96
            ok &= self.put64(env, a, m.dev);
            ok &= self.put32(env, a + 16, m.mode);
            ok &= self.put32(env, a + 20, m.nlink as u32);
            ok &= self.put32(env, a + 24, m.uid);
            ok &= self.put32(env, a + 28, m.gid);
            ok &= self.put64(env, a + 32, m.rdev);
            ok &= self.put64(env, a + 48, m.size);
            ok &= self.put32(env, a + 56, m.blksize as u32);
            ok &= self.put64(env, a + 64, m.blocks);
            ok &= self.put32(env, a + 72, m.atime as u32);
            ok &= self.put32(env, a + 76, m.atime_nsec as u32);
            ok &= self.put32(env, a + 80, m.mtime as u32);
            ok &= self.put32(env, a + 84, m.mtime_nsec as u32);
            ok &= self.put32(env, a + 88, m.ctime as u32);
            ok &= self.put32(env, a + 92, m.ctime_nsec as u32);
            ok &= self.put64(env, a + 96, m.ino);
        } else {
            // stat: dev u32@0, ino u32@4, mode u16@8, nlink u16@10,
            // reserved1@12, reserved2@14（いずれもゼロ埋め済み）、
            // rdev u32@16, size i32@20,
            // atime@24, ansec@28, mtime@32, mnsec@36, ctime@40, cnsec@44,
            // blksize i32@48, blocks i32@52, unused1-4 u32@56..68,
            // unused5 u16@72, fstype i16@74, realdev u32@76,
            // basemode u16@80, spareshort u16@82, uid u32@84, gid u32@88,
            // spare4 u32[3]@92..104
            ok &= self.put32(env, a, m.dev as u32);
            ok &= self.put32(env, a + 4, m.ino as u32);
            ok &= self.put16(env, a + 8, m.mode as u16);
            ok &= self.put16(env, a + 10, m.nlink as u16);
            ok &= self.put32(env, a + 16, m.rdev as u32);
            ok &= self.put32(env, a + 20, m.size as u32);
            ok &= self.put32(env, a + 24, m.atime as u32);
            ok &= self.put32(env, a + 28, m.atime_nsec as u32);
            ok &= self.put32(env, a + 32, m.mtime as u32);
            ok &= self.put32(env, a + 36, m.mtime_nsec as u32);
            ok &= self.put32(env, a + 40, m.ctime as u32);
            ok &= self.put32(env, a + 44, m.ctime_nsec as u32);
            ok &= self.put32(env, a + 48, m.blksize as u32);
            ok &= self.put32(env, a + 52, m.blocks as u32);
            ok &= self.put32(env, a + 84, m.uid);
            ok &= self.put32(env, a + 88, m.gid);
        }
        ok
    }

    /// 単一パス引数のファイル操作（mkdir/rmdir/unlink/truncate 等）。
    pub(super) fn sys_path_op(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
        op: impl FnOnce(&str) -> std::io::Result<()>,
    ) -> Result<u64, u32> {
        let path = self.read_cstr(env, path_addr)?;
        let host = self.host_path_at(dirfd, &path)?;
        op(&host).map(|_| 0).map_err(host_errno)
    }

    /// 2 パス引数のファイル操作（rename/link）。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn sys_path_op2(
        &mut self,
        env: &mut BareEnv,
        old_dirfd: i64,
        old_addr: u64,
        new_dirfd: i64,
        new_addr: u64,
        op: impl FnOnce(&str, &str) -> std::io::Result<()>,
    ) -> Result<u64, u32> {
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
    ) -> Result<u64, u32> {
        let path = self.read_cstr(env, path_addr)?;
        let host = self.host_path_at(dirfd, &path)?;
        polyisa_host::chmod(&host, mode)
            .map(|_| 0)
            .map_err(host_errno)
    }

    /// `access`/`faccessat`/`faccessat2`（mode: F_OK=0, X_OK=1, W_OK=2, R_OK=4）。
    /// faccessat2 は第4引数 flags（AT_EACCESS/AT_SYMLINK_NOFOLLOW/
    /// AT_EMPTY_PATH）を受理し、それ以外のビットは EINVAL。
    /// access/faccessat は flags を取らないので 0 を渡す。
    // Ref: SRC-LINUX — fs/open.c do_faccessat（flags 検査）。
    pub(super) fn sys_access(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
        mode: u64,
        flags: u64,
    ) -> Result<u64, u32> {
        // faccessat2 の有効 flags = AT_EACCESS|AT_SYMLINK_NOFOLLOW|
        // AT_EMPTY_PATH。access/faccessat は 0。
        if flags & !(at::EACCESS | at::SYMLINK_NOFOLLOW | at::EMPTY_PATH) != 0 {
            return Err(errno::EINVAL);
        }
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
    ) -> Result<u64, u32> {
        let path = self.read_cstr(env, path_addr)?;
        let gs = String::from_utf8_lossy(&path).into_owned();
        let target: Result<String, u32> = if gs == "/proc/self/exe" {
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
    /// u8 type, name\0、BE）を詰める。fd ごとに走査位置を覚え、
    /// 末尾に達したら 0 を返して呼び出し側のループを終わらせる。
    /// `.`/`..` は合成しない（GAP-0058 — alpha/m68k の
    /// heavy_program 系と同じ制限を持つ）。
    pub(super) fn sys_getdents64(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u64,
        count: u64,
    ) -> Result<u64, u32> {
        // fd 検査が先（fd_empty → EBADF）。開いているがディレクトリ
        // でない fd（標準 fd・通常ファイル・パス未記憶）は ENOTDIR
        // （iterate_dir が非ディレクトリで失敗するのと同じ）。
        if !self.fd_open(fd) {
            return Err(errno::EBADF);
        }
        if fd < 3 {
            return Err(errno::ENOTDIR);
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
            out.extend_from_slice(&ino.to_be_bytes());
            out.extend_from_slice(&(i as u64 + 1).to_be_bytes());
            out.extend_from_slice(&(reclen as u16).to_be_bytes());
            out.push(*t);
            out.extend_from_slice(name);
            out.push(0);
            while out.len() % 8 != 0 {
                out.push(0);
            }
            i += 1;
        }
        *pos = i;
        // 残っている最初のエントリがバッファに入らない場合は EINVAL
        // （filldir64 の buf->error = -EINVAL）。何件か書けたか
        // ディレクトリの末尾ならそのまま返す（空ディレクトリでは
        // 小さな count でも 0）。
        if out.is_empty() && i < entries.len() {
            return Err(errno::EINVAL);
        }
        if !self.write_bytes(env, buf, &out) {
            return Err(errno::EFAULT);
        }
        Ok(out.len() as u64)
    }

    /// `mknod`/`mknodat`。カーネルの `may_mknod` どおり REG/CHR/BLK/
    /// FIFO/SOCK/mode 0 を受理し、DIR は EPERM、不明型は EINVAL。
    /// FIFO/SOCK はホストの mknod で実ノードを作る。CHR/BLK は
    /// CAP_MKNOD 相当で許可するが、非 root ホストで作れないときは
    /// 通常ファイルを置く近似。
    // Ref: SRC-LINUX (7.3) — fs/namei.c may_mknod/vfs_mknod。
    pub(super) fn sys_mknod(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
        mode: u32,
        dev: u64,
    ) -> Result<u64, u32> {
        const IFMT: u32 = 0o170000;
        const IFIFO: u32 = 0o010000;
        const IFSOCK: u32 = 0o140000;
        const IFDIR: u32 = 0o040000;
        const IFREG: u32 = 0o100000;
        let ty = mode & IFMT;
        match ty {
            0 | IFREG | IFSOCK | IFIFO | 0o020000 | 0o060000 => {}
            IFDIR => return Err(errno::EPERM),
            _ => return Err(errno::EINVAL),
        }
        let path = self.read_cstr(env, path_addr)?;
        let host = self.host_path_at(dirfd, &path)?;
        if ty == IFSOCK || ty == IFIFO {
            return polyisa_host::mknod(&host, ty | (mode & 0o7777 & !self.umask), dev)
                .map(|_| 0)
                .map_err(host_errno);
        }
        // 0/REG/CHR/BLK: 非 root ホストで CHR/BLK が作れないときは
        // 通常ファイルを置く近似。mode 0 は S_IFREG として扱う。
        let ty2 = if ty == 0 { IFREG } else { ty };
        let r = polyisa_host::mknod(&host, ty2 | (mode & 0o7777 & !self.umask), dev);
        match r {
            Ok(()) => Ok(0),
            Err(_) => std::fs::File::create(&host)
                .and_then(|_| polyisa_host::chmod(&host, (mode & 0o7777) & !self.umask))
                .map(|_| 0)
                .map_err(host_errno),
        }
    }

    /// `statfs`（64B）/`statfs64`（88B）/`fstatfs`/`fstatfs64` の共通部。
    /// hppa32 は asm-generic/statfs.h — statfs は u32 の列+fsid(8B)+
    /// namelen+frsize+flags+spare[4]、statfs64 は u64 フィールド型。
    /// `sz` は statfs64 のバッファ宣言サイズ（statfs は構造体の
    /// 固定サイズ）— 書き込みはそれを越えない。
    // Ref: SRC-LINUX (7.3) — include/uapi/asm-generic/statfs.h.
    pub(super) fn sys_statfs(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        wide: bool,
        target: u64,
        is_path: bool,
        sz: u64,
    ) -> Result<u64, u32> {
        // statfs64 は sz == sizeof(struct statfs64)=88 を要求
        // （sys_statfs64/sys_fstatfs64）。statfs は sz を取らない。
        if wide && sz != 88 {
            return Err(errno::EINVAL);
        }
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
        // カーネルは構造体をゼロ初期化してから埋める — spare 領域
        // と末尾パディングをゼロにする（statfs=64B、statfs64=88B）。
        let mut ok = self.write_bytes(env, addr, &vec![0u8; if wide { 88 } else { 64 }]);
        if wide {
            // statfs64: u32 type, u32 bsize, u64 blocks..ffree,
            // fsid(8B), u32 namelen, u32 frsize, u32 flags, u32 spare[4]。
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
            ok &= self.put32(env, addr + 64, 1); // f_flags = ST_VALID
        } else {
            // statfs: u32 の列 + fsid(8B) + namelen + frsize + flags + spare[4]。
            let fields = [0xEF53u32, 4096, 1 << 22, 1 << 21, 1 << 21, 1 << 20, 1 << 19];
            for (i, v) in fields.iter().enumerate() {
                ok &= self.put32(env, addr + (i * 4) as u64, *v);
            }
            ok &= self.put64(env, addr + 28, 0); // fsid
            ok &= self.put32(env, addr + 36, 255);
            ok &= self.put32(env, addr + 40, 4096);
            ok &= self.put32(env, addr + 44, 1); // f_flags = ST_VALID
        }
        if ok { Ok(0) } else { Err(errno::EFAULT) }
    }

    /// `getcwd`。cwd を絶対パスとして返す（未 chdir なら "/"）。
    pub(super) fn sys_getcwd(&mut self, env: &mut BareEnv, buf: u64, len: u64) -> Result<u64, u32> {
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

    /// `chdir`。ゲストの絶対パスとして cwd を更新する。
    pub(super) fn sys_chdir(&mut self, env: &mut BareEnv, path_addr: u64) -> Result<u64, u32> {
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

    /// `utimensat`/`futimesat`/`utimes`/`utimensat_time64`。
    /// times==NULL は現在時刻。カーネルの do_utimes どおり、
    /// filename==NULL かつ dfd!=AT_FDCWD は fd 経路（flags!=0 は
    /// EINVAL）、それ以外は path 経路で AT_SYMLINK_NOFOLLOW/
    /// AT_EMPTY_PATH のみ受理する。`timeval` は {i32 sec, i32 usec}、
    /// `ts64` は {i64 sec, i64 nsec}、それ以外は {i32 sec, i32 nsec}。
    /// 負の tv_sec は pre-epoch として受理する（timespec64_valid は
    /// utimes 経路では呼ばれない — fs/utimes.c の nsec_valid のみ）。
    // Ref: SRC-LINUX (7.3) — fs/utimes.c do_utimes/do_utimes_fd/
    // do_utimes_path/nsec_valid。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn sys_utimens(
        &mut self,
        env: &mut BareEnv,
        dirfd: i64,
        path_addr: u64,
        times_addr: u64,
        flags: u64,
        timeval: bool,
        ts64: bool,
    ) -> Result<u64, u32> {
        const UTIME_NOW: u64 = (1 << 30) - 1;
        const UTIME_OMIT: u64 = (1 << 30) - 2;
        let now = std::time::SystemTime::now();
        let (mut atime, mut mtime) = (Some(now), Some(now));
        if times_addr != 0 {
            let mut read_ts = |a: u64| -> Result<Option<std::time::SystemTime>, u32> {
                let (sec, sub) = if ts64 {
                    (
                        self.get64(env, a).ok_or(errno::EFAULT)? as i64,
                        self.get64(env, a + 8).ok_or(errno::EFAULT)?,
                    )
                } else {
                    (
                        self.get32(env, a).ok_or(errno::EFAULT)? as u32 as i32 as i64,
                        self.get32(env, a + 4).ok_or(errno::EFAULT)?,
                    )
                };
                let nsec = if timeval {
                    sub.checked_mul(1000).ok_or(errno::EINVAL)?
                } else {
                    sub
                };
                Ok(match nsec {
                    UTIME_NOW => Some(now),
                    UTIME_OMIT => None,
                    n if n < 1_000_000_000 => {
                        // 負の tv_sec は pre-epoch（epoch より前）。
                        let t = if sec >= 0 {
                            std::time::UNIX_EPOCH + std::time::Duration::new(sec as u64, n as u32)
                        } else {
                            std::time::UNIX_EPOCH
                                .checked_sub(std::time::Duration::new(sec.unsigned_abs(), 0))
                                .map(|t| t + std::time::Duration::new(0, n as u32))
                                .ok_or(errno::EINVAL)?
                        };
                        Some(t)
                    }
                    _ => return Err(errno::EINVAL),
                })
            };
            let stride = if ts64 { 16 } else { 8 };
            atime = read_ts(times_addr)?;
            mtime = read_ts(times_addr + stride)?;
        }
        // 両方 UTIME_OMIT なら「何もしない」— パス/fd の検査より
        // 先に成功を返す（カーネルが do_utimes に入る前に return 0
        // するのと同じ）。
        if times_addr != 0 && atime.is_none() && mtime.is_none() {
            return Ok(0);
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
        // do_utimes: filename==NULL && dfd != AT_FDCWD → do_utimes_fd
        // （flags!=0 は EINVAL）。それ以外は do_utimes_path。
        if path_addr == 0 && dirfd != AT_FDCWD {
            if flags != 0 {
                return Err(errno::EINVAL);
            }
            let f = self.file_of(dirfd as u32).ok_or(errno::EBADF)?;
            return f.set_times(ft).map(|_| 0).map_err(host_errno);
        }
        // do_utimes_path: AT_SYMLINK_NOFOLLOW|AT_EMPTY_PATH のみ受理。
        if flags & !(at::SYMLINK_NOFOLLOW | at::EMPTY_PATH) != 0 {
            return Err(errno::EINVAL);
        }
        if path.is_empty() {
            // 空パスは AT_EMPTY_PATH が必須。dirfd のファイルを
            // 対象にする（dfd!=AT_FDCWD ならその fd、FDCWD なら
            // カーネルは cwd を対象とするが、模型では ENOENT でなく
            // cwd 自体を対象にしてもよい — ここでは fd 経路として
            // dirfd を要求する形を維持する）。
            if flags & at::EMPTY_PATH == 0 {
                return Err(errno::ENOENT);
            }
            if dirfd < 0 {
                return Err(errno::EBADF);
            }
            let f = self.file_of(dirfd as u32).ok_or(errno::EBADF)?;
            return f.set_times(ft).map(|_| 0).map_err(host_errno);
        }
        let host = self.host_path_at(dirfd, &path)?;
        if flags & at::SYMLINK_NOFOLLOW != 0 {
            // シンボリックリンク自体の時刻（utimensat(2) の
            // AT_SYMLINK_NOFOLLOW）。
            let to_pair = |t: Option<std::time::SystemTime>| -> Option<(i64, i64)> {
                t.map(|t| match t.duration_since(std::time::UNIX_EPOCH) {
                    Ok(d) => (d.as_secs() as i64, i64::from(d.subsec_nanos())),
                    Err(e) => {
                        let d = e.duration();
                        if d.subsec_nanos() == 0 {
                            (-(d.as_secs() as i64), 0)
                        } else {
                            (
                                -(d.as_secs() as i64) - 1,
                                1_000_000_000 - i64::from(d.subsec_nanos()),
                            )
                        }
                    }
                })
            };
            return polyisa_host::lutimes(&host, to_pair(atime), to_pair(mtime))
                .map(|_| 0)
                .map_err(host_errno);
        }
        // LOOKUP_FOLLOW 経路: File::open（読み）して set_times。
        // futimens は fd の書き許可を要求しないので write(true)
        // では開かない（ディレクトリや R/O ファイルでも成立する）。
        let f = std::fs::File::open(&host).map_err(host_errno)?;
        f.set_times(ft).map(|_| 0).map_err(host_errno)
    }

    /// `utime`。utimbuf = {i32 actime, i32 modtime}（8B）。
    pub(super) fn sys_utime(
        &mut self,
        env: &mut BareEnv,
        path_addr: u64,
        times_addr: u64,
    ) -> Result<u64, u32> {
        let path = self.read_cstr(env, path_addr)?;
        let host = self.host_path(&path);
        let ft = if times_addr == 0 {
            let now = std::time::SystemTime::now();
            std::fs::FileTimes::new()
                .set_accessed(now)
                .set_modified(now)
        } else {
            let a = self.get32(env, times_addr).ok_or(errno::EFAULT)? as u32 as i32;
            let m = self.get32(env, times_addr + 4).ok_or(errno::EFAULT)? as u32 as i32;
            // timespec64_valid は tv_sec<0 を拒む → EINVAL
            // （sys_utime の utimbuf→timespec 変換）。
            if a < 0 || m < 0 {
                return Err(errno::EINVAL);
            }
            let at = std::time::UNIX_EPOCH + std::time::Duration::new(a as u64, 0);
            let mt = std::time::UNIX_EPOCH + std::time::Duration::new(m as u64, 0);
            std::fs::FileTimes::new().set_accessed(at).set_modified(mt)
        };
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&host)
            .map_err(host_errno)?;
        f.set_times(ft).map(|_| 0).map_err(host_errno)
    }
}

/// Linux の dev_t（u64）→ major 番号（gnu_dev_major の式）。
// Ref: SRC-LINUX — include/linux/kdev_t.h の MAJOR 展開規約。
fn dev_major(dev: u64) -> u32 {
    (((dev >> 8) & 0xfff) as u32) | ((dev >> 32) as u32 & !0xfff)
}

/// Linux の dev_t（u64）→ minor 番号（gnu_dev_minor の式）。
fn dev_minor(dev: u64) -> u32 {
    ((dev & 0xff) as u32) | (((dev >> 12) & 0xffff_ff00) as u32)
}
