// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 4.3BSD-Reno VAX のファイル記述子管理および入出力・状態取得システムコールである。

use std::io::{Read as _, Write as _};

use polyisa_engine::bare::BareEnv;

use super::{Bsd, DirFd, Disp, PipeEnd, host_err};
use crate::vax::errno;

impl Bsd {
    pub(super) fn write_stat(&self, env: &mut BareEnv, md: &polyisa_host::Stat, buf: u64) -> Disp {
        let mut st = [0u8; 64];
        {
            let mut l = |off: usize, v: u32| st[off..off + 4].copy_from_slice(&v.to_le_bytes());
            l(0, md.dev.min(u64::from(u32::MAX)) as u32);
            l(4, md.ino.min(u64::from(u32::MAX)) as u32);
            l(16, md.rdev.min(u64::from(u32::MAX)) as u32);
            l(20, md.size.min(u64::from(u32::MAX)) as u32);
            l(24, md.atime.max(0) as u32);
            l(32, md.mtime.max(0) as u32);
            l(40, md.ctime.max(0) as u32);
            l(48, 1024); // st_blksize
            l(52, md.size.div_ceil(512).min(u64::from(u32::MAX)) as u32);
        }
        {
            let mut w = |off: usize, v: u16| st[off..off + 2].copy_from_slice(&v.to_le_bytes());
            w(8, (md.mode & 0xffff) as u16);
            w(10, md.nlink.min(0xffff) as u16);
            w(12, (md.uid & 0xffff) as u16);
            w(14, (md.gid & 0xffff) as u16);
        }
        match self.write_bytes(env, buf, &st) {
            Ok(()) => Disp::Ret(0),
            Err(e) => Disp::Fail(e),
        }
    }

    // ---- BSD struct statfs ----
    // 4.3BSD-Reno（statfs(2)）: f_type(2) f_flags(2) f_fsize(4)
    // f_bsize(4) f_blocks f_bfree f_bavail f_files f_ffree（各4）
    // f_fsid(8) f_spare[6](24) f_mntonname[32] f_mntfromname[32]
    // = 128 B。擬 UFS のルート 1 項目。

    pub(super) fn write_statfs(&self, env: &mut BareEnv, buf: u64) -> Disp {
        let mut s = [0u8; 128];
        s[0..2].copy_from_slice(&1u16.to_le_bytes()); // MOUNT_UFS
        let mut l = |off: usize, v: u32| s[off..off + 4].copy_from_slice(&v.to_le_bytes());
        l(4, 1024); // f_fsize
        l(8, 8192); // f_bsize
        l(12, 100_000); // f_blocks
        l(16, 50_000); // f_bfree
        l(20, 40_000); // f_bavail
        l(24, 20_000); // f_files
        l(28, 18_000); // f_ffree
        let to = "/".as_bytes();
        s[64..64 + to.len()].copy_from_slice(to);
        let from = "/dev/root".as_bytes();
        s[96..96 + from.len()].copy_from_slice(from);
        match self.write_bytes(env, buf, &s) {
            Ok(()) => Disp::Ret(0),
            Err(e) => Disp::Fail(e),
        }
    }

    /// `getdirentries(fd, buf, nbytes, basep)`。
    /// dirent は {u32 fileno, u16 reclen, u16 namlen, name + NUL}
    /// で 4 バイト揃え（dirent.h の正本）。`.`・`..` を先頭に
    /// 合成し、残りはホストの read_dir 順。`pos` は合成ストリーム
    /// 上のオフセットで lseek(SEEK_SET) が触る。
    pub(super) fn sys_getdirentries(
        &mut self,
        env: &mut BareEnv,
        fd: u32,
        buf: u32,
        nbytes: u32,
        basep: u32,
    ) -> Disp {
        let Some(d) = self.dirs.get(&fd) else {
            return Disp::Fail(errno::EBADF);
        };
        let host = d.host.clone();
        let pos = d.pos;
        // 合成ストリームを作る: ".", ".." つづいて read_dir 順。
        let mut names: Vec<(u64, String)> = Vec::new();
        let di = polyisa_host::stat(&host).map(|m| m.ino).unwrap_or(0);
        let pi = polyisa_host::stat(&format!("{host}/.."))
            .map(|m| m.ino)
            .unwrap_or(0);
        names.push((di, ".".to_string()));
        names.push((pi, "..".to_string()));
        match std::fs::read_dir(&host) {
            Ok(rd) => {
                for e in rd.flatten() {
                    if let Ok(name) = e.file_name().into_string() {
                        names.push((polyisa_host::dirent_ino(&e), name));
                    }
                }
            }
            Err(e) => return Disp::Fail(host_err(e.raw_os_error())),
        }
        // pos の位置から、nbytes に収まる分だけ dirent を書く。
        // pos がレコード途中や末尾を越えていても、次のレコード
        // 境界から（または EOF として 0）進める。
        let mut off = 0u64;
        let mut written = 0u64;
        let mut out = Vec::new();
        for (ino, name) in &names {
            let name = &name[..name.len().min(255)];
            let reclen = (8 + name.len() + 1 + 3) & !3;
            if off + reclen as u64 <= pos {
                off += reclen as u64;
                continue;
            }
            if written + reclen as u64 > u64::from(nbytes) {
                break;
            }
            let mut rec = vec![0u8; reclen];
            rec[0..4].copy_from_slice(&(*ino.min(&u64::from(u32::MAX)) as u32).to_le_bytes());
            rec[4..6].copy_from_slice(&(reclen as u16).to_le_bytes());
            rec[6..8].copy_from_slice(&(name.len() as u16).to_le_bytes());
            rec[8..8 + name.len()].copy_from_slice(name.as_bytes());
            out.extend_from_slice(&rec);
            off += reclen as u64;
            written += reclen as u64;
        }
        // basep にはこの呼出しで読み始めた位置を入れる。
        if !Self::w32(env, u64::from(basep), pos.min(u64::from(u32::MAX)) as u32) {
            return Disp::Fail(errno::EFAULT);
        }
        if self.write_bytes(env, u64::from(buf), &out).is_err() {
            return Disp::Fail(errno::EFAULT);
        }
        self.dirs.get_mut(&fd).unwrap().pos = off;
        Disp::Ret(written as u32)
    }

    // ---- syscall 実体 ----

    pub(super) fn sys_read(&mut self, env: &mut BareEnv, fd: u32, buf: u32, n: u32) -> Disp {
        let n = usize::try_from(n).unwrap_or(0);
        if !self.fd_used(fd) {
            return Disp::Fail(errno::EBADF);
        }
        if self.dirs.contains_key(&fd) {
            return Disp::Fail(errno::EISDIR);
        }
        if let Some(p) = self.pipes.get(&fd) {
            if !p.read {
                return Disp::Fail(errno::EBADF);
            }
            let id = p.id;
            return match self.pipe_tab.read(id, n) {
                polyisa_kernel::PipeRead::Bytes(data) => {
                    let k = data.len();
                    if self.write_bytes(env, u64::from(buf), &data).is_err() {
                        Disp::Fail(errno::EFAULT)
                    } else {
                        Disp::Ret(k as u32)
                    }
                }
                // 単一プロセス近似: 書き手の残りなし = EOF と同じ 0。
                polyisa_kernel::PipeRead::Eof | polyisa_kernel::PipeRead::Empty => Disp::Ret(0),
            };
        }
        if let Some(f) = self.file_for(fd) {
            let mut tmp = vec![0u8; n.min(1 << 16)];
            return match f.read(&mut tmp) {
                Ok(got) => {
                    if self.write_bytes(env, u64::from(buf), &tmp[..got]).is_err() {
                        Disp::Fail(errno::EFAULT)
                    } else {
                        Disp::Ret(got as u32)
                    }
                }
                Err(e) => Disp::Fail(host_err(e.raw_os_error())),
            };
        }
        if self.stdio_of(fd) != Some(0) {
            return Disp::Fail(errno::EBADF);
        }
        let rest = &self.io.stdin[self.io.stdin_pos.min(self.io.stdin.len())..];
        let got = rest.len().min(n);
        if self.write_bytes(env, u64::from(buf), &rest[..got]).is_err() {
            return Disp::Fail(errno::EFAULT);
        }
        self.io.stdin_pos += got;
        Disp::Ret(got as u32)
    }

    pub(super) fn sys_write(&mut self, env: &mut BareEnv, fd: u32, buf: u32, n: u32) -> Disp {
        let n = usize::try_from(n).unwrap_or(0);
        if !self.fd_used(fd) {
            return Disp::Fail(errno::EBADF);
        }
        if self.dirs.contains_key(&fd) {
            return Disp::Fail(errno::EISDIR);
        }
        let data = match self.read_bytes(env, u64::from(buf), n) {
            Ok(d) => d,
            Err(e) => return Disp::Fail(e),
        };
        if let Some(p) = self.pipes.get(&fd) {
            if p.read {
                return Disp::Fail(errno::EBADF);
            }
            return match self.pipe_tab.write_unbounded(p.id, &data) {
                Some(k) => Disp::Ret(k as u32),
                None => Disp::Fail(errno::EPIPE),
            };
        }
        let k = data.len() as u32;
        if let Some(f) = self.file_for(fd) {
            return match f.write_all(&data) {
                Ok(()) => Disp::Ret(k),
                Err(e) => Disp::Fail(host_err(e.raw_os_error())),
            };
        }
        match self.stdio_of(fd) {
            Some(1) => {
                self.io.stdout.extend_from_slice(&data);
                let _ = std::io::stdout().write_all(&data);
                Disp::Ret(k)
            }
            Some(2) => {
                self.io.stderr.extend_from_slice(&data);
                let _ = std::io::stderr().write_all(&data);
                Disp::Ret(k)
            }
            _ => Disp::Fail(errno::EBADF),
        }
    }

    pub(super) fn sys_open(&mut self, env: &mut BareEnv, a: &[u32], creat: bool) -> Disp {
        let gpath = match self.read_cstr(env, u64::from(a[0])) {
            Ok(g) => g,
            Err(e) => return Disp::Fail(e),
        };
        let path = match self.resolve(&gpath) {
            Some(p) => p,
            None => return Disp::Fail(errno::EACCES),
        };
        // BSD の open 旗: 0-2 がアクセスモード、O_NDELAY=4・
        // O_APPEND=010・O_CREAT=01000・O_TRUNC=02000・O_EXCL=04000。
        // creat は O_WRONLY|O_CREAT|O_TRUNC（呼び側は 1 を渡すが
        // 明示する）。
        let flags = if creat { 0o1001 } else { a[1] };
        let Some(fd) = self.alloc_fd() else {
            return Disp::Fail(errno::EMFILE);
        };
        let existed = polyisa_host::stat(&path).is_ok();
        let mut o = std::fs::OpenOptions::new();
        match flags & 3 {
            0 => {
                o.read(true);
            }
            1 => {
                o.write(true);
            }
            _ => {
                o.read(true).write(true);
            }
        }
        if flags & 0o10 != 0 {
            o.append(true);
        }
        if creat || flags & 0o1000 != 0 {
            o.create(true);
            if flags & 0o2000 != 0 || creat {
                o.truncate(true);
            }
        }
        if std::fs::metadata(&path)
            .map(|m| m.is_dir())
            .unwrap_or(false)
        {
            // BSD でもディレクトリは open できる（read は EISDIR、
            // 列挙は getdirentries）。
            if flags & 3 != 0 {
                return Disp::Fail(errno::EISDIR);
            }
            self.dirs.insert(
                fd,
                DirFd {
                    host: path,
                    guest: self.guest_abs(&gpath),
                    pos: 0,
                },
            );
            return Disp::Ret(fd);
        }
        match o.open(&path) {
            Ok(f) => {
                if fd <= 2 {
                    self.low_files[fd as usize] = Some(f);
                    self.io.closed[fd as usize] = false;
                } else {
                    self.fds.place_close(fd, polyisa_kernel::FdTarget::File(f));
                }
                if (creat || flags & 0o1000 != 0) && !existed {
                    let perm = a[2] & 0o777 & !self.umask;
                    let _ = polyisa_host::chmod(&path, perm);
                }
                Disp::Ret(fd)
            }
            Err(e) => Disp::Fail(host_err(e.raw_os_error())),
        }
    }

    pub(super) fn sys_stat(
        &mut self,
        env: &mut BareEnv,
        a: &[u32],
        lstat: bool,
        fd_arg: bool,
    ) -> Disp {
        let md = if fd_arg {
            let fd = a[0];
            if !self.fd_used(fd) {
                return Disp::Fail(errno::EBADF);
            }
            if let Some(f) = self.file_for(fd) {
                match polyisa_host::fstat(f) {
                    Ok(m) => m,
                    Err(_) => return Disp::Fail(errno::EIO),
                }
            } else if let Some(p) = self.dirs.get(&fd) {
                match polyisa_host::stat(&p.host) {
                    Ok(m) => m,
                    Err(_) => return Disp::Fail(errno::EIO),
                }
            } else {
                match polyisa_host::stat("/dev/null") {
                    Ok(m) => m,
                    Err(_) => return Disp::Fail(errno::EBADF),
                }
            }
        } else {
            let path = match self.host_path(env, u64::from(a[0])) {
                Ok(p) => p,
                Err(e) => return Disp::Fail(e),
            };
            match if lstat {
                polyisa_host::lstat(&path)
            } else {
                polyisa_host::stat(&path)
            } {
                Ok(m) => m,
                Err(e) => return Disp::Fail(host_err(e.raw_os_error())),
            }
        };
        self.write_stat(env, &md, u64::from(a[1]))
    }

    /// `fd` の実体を `nf` に複写する（dup/dup2/F_DUPFD の共有部）。
    pub(super) fn sys_dup_place(&mut self, fd: u32, nf: u32) -> Disp {
        if let Some(p) = self.pipes.get(&fd) {
            let (id, read) = (p.id, p.read);
            self.pipe_tab.dup(id, read);
            self.pipes.insert(nf, PipeEnd { id, read });
            return Disp::Ret(nf);
        }
        if let Some(p) = self.dirs.get(&fd) {
            let p = p.clone();
            self.dirs.insert(nf, p);
            return Disp::Ret(nf);
        }
        if let Some(f) = self.file_for(fd) {
            return match f.try_clone() {
                Ok(n) => {
                    if nf <= 2 {
                        self.low_files[nf as usize] = Some(n);
                        self.io.closed[nf as usize] = false;
                    } else {
                        self.fds.place_close(nf, polyisa_kernel::FdTarget::File(n));
                    }
                    Disp::Ret(nf)
                }
                Err(e) => Disp::Fail(host_err(e.raw_os_error())),
            };
        }
        // 複写元が stdio —— alias を張って stdio 側へ写す
        // （実体ファイルはないので記録で足す）。
        let s = self.io.alias.get(&fd).copied().unwrap_or(fd);
        if s > 2 {
            return Disp::Fail(errno::EBADF);
        }
        self.io.alias.insert(nf, s);
        if nf <= 2 {
            self.io.closed[nf as usize] = false;
        }
        Disp::Ret(nf)
    }
}
