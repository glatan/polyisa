// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 4.3BSD-Reno VAX の chmk システムコール番号ディスパッチである。

use std::io::{Seek as _, SeekFrom};

use polyisa_engine::bare::BareEnv;
use polyisa_mem::{Perms, VirtAddr};

use super::{Bsd, Disp, NAMES, NOFILE, PipeEnd, STACK_SZ, STACK_TOP, SigEnt, host_err};
use crate::vax::{errno, sig};

impl Bsd {
    /// syscall 番号 `n` を `ap` の引数で実行する。
    pub(super) fn dispatch(&mut self, env: &mut BareEnv, n: u32, ap: u32) -> Disp {
        match n {
            // indir: a[0] が呼ぶ番号、残りが引数（ap を 4 進める）。
            0 => {
                // indir（chmk $0 の arg0 が実 syscall 番号）。再帰は
                // ホストスタックを食うので逐次でたどる。
                let (mut n2, mut ap2) = (Self::ag(env, ap, 0), ap + 4);
                let mut depth = 0;
                while n2 == 0 {
                    if depth > 8 {
                        return Disp::Fail(errno::EINVAL);
                    }
                    n2 = Self::ag(env, ap2, 0);
                    ap2 += 4;
                    depth += 1;
                }
                self.dispatch(env, n2, ap2)
            }
            1 => Disp::Exit(Self::ag(env, ap, 0) & 0xff),
            2 | 66 => Disp::Fail(errno::EAGAIN), // fork/vfork —— 単一プロセス
            7 | 84 => Disp::Fail(errno::ECHILD), // wait4/wait
            3 => self.sys_read(
                env,
                Self::ag(env, ap, 0),
                Self::ag(env, ap, 1),
                Self::ag(env, ap, 2),
            ),
            4 => self.sys_write(
                env,
                Self::ag(env, ap, 0),
                Self::ag(env, ap, 1),
                Self::ag(env, ap, 2),
            ),
            5 => self.sys_open(
                env,
                &[
                    Self::ag(env, ap, 0),
                    Self::ag(env, ap, 1),
                    Self::ag(env, ap, 2),
                ],
                false,
            ),
            8 => self.sys_open(env, &[Self::ag(env, ap, 0), 1, Self::ag(env, ap, 1)], true),
            6 => {
                let fd = Self::ag(env, ap, 0);
                if !self.fd_used(fd) {
                    return Disp::Fail(errno::EBADF);
                }
                self.fds.clear(fd);
                self.dirs.remove(&fd);
                self.io.alias.remove(&fd);
                if fd <= 2 {
                    self.low_files[fd as usize] = None;
                    self.io.closed[fd as usize] = true;
                }
                if let Some(p) = self.pipes.remove(&fd) {
                    self.pipe_tab.close(p.id, p.read);
                }
                Disp::Ret(0)
            }
            9 => {
                let old = match self.host_path(env, u64::from(Self::ag(env, ap, 0))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                let new = match self.host_path(env, u64::from(Self::ag(env, ap, 1))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                match std::fs::hard_link(&old, &new) {
                    Ok(()) => Disp::Ret(0),
                    Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                }
            }
            10 => {
                let path = match self.host_path(env, u64::from(Self::ag(env, ap, 0))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                if std::fs::metadata(&path)
                    .map(|m| m.is_dir())
                    .unwrap_or(false)
                {
                    return Disp::Fail(errno::EPERM);
                }
                match std::fs::remove_file(&path) {
                    Ok(()) => Disp::Ret(0),
                    Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                }
            }
            11 | 59 => self.sys_exec(
                env,
                Self::ag(env, ap, 0),
                Self::ag(env, ap, 1),
                Self::ag(env, ap, 2),
            ),
            12 => {
                let path = match self.host_path(env, u64::from(Self::ag(env, ap, 0))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                match std::fs::metadata(&path) {
                    Ok(m) if m.is_dir() => {
                        let g = self
                            .read_cstr(env, u64::from(Self::ag(env, ap, 0)))
                            .unwrap_or_else(|_| "/".into());
                        self.cwd = if g.starts_with('/') {
                            g
                        } else {
                            format!("{}/{}", self.cwd.trim_end_matches('/'), g)
                        };
                        Disp::Ret(0)
                    }
                    Ok(_) => Disp::Fail(errno::ENOTDIR),
                    Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                }
            }
            13 => {
                // fchdir(fd): ディレクトリ fd の guest パスを cwd に。
                let fd = Self::ag(env, ap, 0);
                match self.dirs.get(&fd) {
                    Some(d) => {
                        self.cwd = d.guest.clone();
                        Disp::Ret(0)
                    }
                    None if self.fd_used(fd) => Disp::Fail(errno::ENOTDIR),
                    None => Disp::Fail(errno::EBADF),
                }
            }
            14 => {
                // mknod: 通常ファイルのみ（デバイスはホスト権限外）。
                let path = match self.host_path(env, u64::from(Self::ag(env, ap, 0))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                let ty = Self::ag(env, ap, 1) & 0o170000;
                // 型なしと S_IFREG(0100000) は作れる。CHR/BLK/FIFO は
                // ホスト権限外。
                if ty != 0 && ty != 0o100000 {
                    return Disp::Fail(errno::EPERM);
                }
                match std::fs::File::create(&path) {
                    Ok(_) => Disp::Ret(0),
                    Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                }
            }
            15 => {
                let path = match self.host_path(env, u64::from(Self::ag(env, ap, 0))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                match polyisa_host::chmod(&path, Self::ag(env, ap, 1) & 0o7777) {
                    Ok(()) => Disp::Ret(0),
                    Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                }
            }
            16 => {
                // chown: root モデルでは成功扱い（存在の検査はする）。
                let path = match self.host_path(env, u64::from(Self::ag(env, ap, 0))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                match polyisa_host::stat(&path) {
                    Ok(_) => Disp::Ret(0),
                    Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                }
            }
            17 => self.sys_brk(env, Self::ag(env, ap, 0), true),
            18 => {
                // getfsstat(buf, bufsize, flags): 単一の擬 UFS 項目。
                // buf==0 なら個数だけ返す。
                let (buf, sz) = (u64::from(Self::ag(env, ap, 0)), Self::ag(env, ap, 1));
                let n = if buf == 0 { 1 } else { (sz / 128).min(1) };
                for i in 0..n {
                    if let d @ Disp::Fail(_) = self.write_statfs(env, buf + 128 * u64::from(i)) {
                        return d;
                    }
                }
                Disp::Ret(n)
            }
            19 => {
                // lseek(fd, off, whence) —— off は 32 ビット符号付き。
                // ディレクトリは SEEK_SET の cookie 移動だけ受理
                // （getdirentries の合成ストリーム上の位置）。
                let fd = Self::ag(env, ap, 0);
                if let Some(d) = self.dirs.get_mut(&fd) {
                    return if Self::ag(env, ap, 2) == 0 {
                        d.pos = u64::from(Self::ag(env, ap, 1));
                        Disp::Ret(Self::ag(env, ap, 1))
                    } else {
                        Disp::Fail(errno::EINVAL)
                    };
                }
                let Some(f) = self.file_for(fd) else {
                    return if self.pipes.contains_key(&fd) || self.stdio_of(fd).is_some() {
                        Disp::Fail(errno::ESPIPE)
                    } else {
                        Disp::Fail(errno::EBADF)
                    };
                };
                let pos = match Self::ag(env, ap, 2) {
                    0 => SeekFrom::Start(u64::from(Self::ag(env, ap, 1))),
                    1 => SeekFrom::Current(i64::from(Self::ag(env, ap, 1) as i32)),
                    2 => SeekFrom::End(i64::from(Self::ag(env, ap, 1) as i32)),
                    _ => return Disp::Fail(errno::EINVAL),
                };
                match f.seek(pos) {
                    Ok(p) => Disp::Ret(p.min(u64::from(u32::MAX)) as u32),
                    Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                }
            }
            20 => Disp::Ret2(self.pid, 1), // getpid: r1 は ppid（親は init 相当）
            23 | 46 | 34 | 44 | 82 | 95 => Disp::Ret(0),
            // ^ setuid/setgid/nice/profil/setpgrp/fsync ——
            //   効かないが成功扱いにする近似。
            96 | 100 => Disp::Ret(0), // setpriority/getpriority —— nice は固定 0 扱い
            83 => {
                // setitimer(which, value, ovalue): タイマは張らないが
                // 旧値の書き戻し（4 timeval 語）は約束する。
                let ov = u64::from(Self::ag(env, ap, 2));
                if ov != 0 && !(0..4).all(|i| Self::w32(env, ov + 4 * i, 0)) {
                    return Disp::Fail(errno::EFAULT);
                }
                Disp::Ret(0)
            }
            48 => {
                // ssig(signo, fun): 旧 signal。旧ハンドラを返す。
                let s = Self::ag(env, ap, 0) as usize;
                if s == 0 || s >= 32 || s == sig::KILL as usize || s == sig::STOP as usize {
                    return Disp::Fail(errno::EINVAL);
                }
                let old = self.sigh[s].handler;
                self.sigh[s] = SigEnt {
                    handler: Self::ag(env, ap, 1),
                    mask: 0,
                    flags: 0,
                };
                Disp::Ret(old)
            }
            103 => Disp::Fail(errno::EINVAL), // sigreturn —— 配送経路なし
            108 => {
                // sigvec(signo, sv, osv): struct sigvec は 12B
                // {handler, mask, flags}。配送はしないが表は保持する。
                let s = Self::ag(env, ap, 0) as usize;
                // 4.3BSD は signo が KILL/STOP なら osv を見る前に EINVAL。
                if s == 0 || s >= 32 || s == sig::KILL as usize || s == sig::STOP as usize {
                    return Disp::Fail(errno::EINVAL);
                }
                let (sv, osv) = (
                    u64::from(Self::ag(env, ap, 1)),
                    u64::from(Self::ag(env, ap, 2)),
                );
                let cur = self.sigh[s];
                if osv != 0 {
                    for (i, v) in [cur.handler, cur.mask, cur.flags].iter().enumerate() {
                        if !Self::w32(env, osv + 4 * i as u64, *v) {
                            return Disp::Fail(errno::EFAULT);
                        }
                    }
                }
                if sv != 0 {
                    let (h, m, f) = (
                        Self::r32(env, sv),
                        Self::r32(env, sv + 4),
                        Self::r32(env, sv + 8),
                    );
                    let (Some(h), Some(m), Some(f)) = (h, m, f) else {
                        return Disp::Fail(errno::EFAULT);
                    };
                    self.sigh[s] = SigEnt {
                        handler: h,
                        mask: m,
                        flags: f,
                    };
                }
                Disp::Ret(0)
            }
            109 => {
                // sigblock(mask): 旧マスクを返し mask を OR する。
                // KILL/STOP は止められない。
                let old = self.sigmask;
                self.sigmask |= Self::ag(env, ap, 0)
                    & !(1 << (sig::KILL as u32 - 1) | 1 << (sig::STOP as u32 - 1));
                Disp::Ret(old)
            }
            110 => {
                // sigsetmask(mask): 旧マスクを返して設定。
                let old = self.sigmask;
                self.sigmask = Self::ag(env, ap, 0)
                    & !(1 << (sig::KILL as u32 - 1) | 1 << (sig::STOP as u32 - 1));
                Disp::Ret(old)
            }
            112 => {
                // sigstack(ss, oss): {ss_sp, ss_onstack} 8B。
                let (ss, oss) = (
                    u64::from(Self::ag(env, ap, 0)),
                    u64::from(Self::ag(env, ap, 1)),
                );
                if oss != 0
                    && !(Self::w32(env, oss, self.sigstack.0)
                        && Self::w32(env, oss + 4, self.sigstack.1))
                {
                    return Disp::Fail(errno::EFAULT);
                }
                if ss != 0 {
                    let (sp, on) = (Self::r32(env, ss), Self::r32(env, ss + 4));
                    let (Some(sp), Some(on)) = (sp, on) else {
                        return Disp::Fail(errno::EFAULT);
                    };
                    self.sigstack = (sp, on);
                }
                Disp::Ret(0)
            }
            24 | 47 => Disp::Ret2(0, 0), // getuid/getgid —— root モデル、r1 は euid/egid
            25 | 122 => Disp::Ret(0),    // stime/settimeofday —— 時計は書かない
            27 => Disp::Ret(0),          // alarm —— タイマなし
            29 | 111 => Disp::Fail(errno::EINTR), // pause/sigsuspend
            30 | 138 => {
                // utime/utimes: 時刻更新は省略。存在の検査はする。
                let path = match self.host_path(env, u64::from(Self::ag(env, ap, 0))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                match polyisa_host::stat(&path) {
                    Ok(_) => Disp::Ret(0),
                    Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                }
            }
            31 | 32 | 54 => Disp::Fail(errno::ENOTTY), // stty/gtty/ioctl
            33 => {
                let path = match self.host_path(env, u64::from(Self::ag(env, ap, 0))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                match polyisa_host::stat(&path) {
                    Ok(md) => {
                        if Self::ag(env, ap, 1) & 1 != 0 && md.mode & 0o111 == 0 {
                            Disp::Fail(errno::EACCES)
                        } else {
                            Disp::Ret(0)
                        }
                    }
                    Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                }
            }
            35 => {
                // ftime: struct timeb {time(4)・millitm(2)・timezone(2)・dstflag(2)}。
                let tp = u64::from(Self::ag(env, ap, 0));
                let t = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                let ok = Self::w32(env, tp, t.as_secs() as u32)
                    && Self::w16(env, tp + 4, t.subsec_millis() as u16)
                    && Self::w16(env, tp + 6, 0)
                    && Self::w16(env, tp + 8, 0);
                if ok {
                    Disp::Ret(0)
                } else {
                    Disp::Fail(errno::EFAULT)
                }
            }
            36 => Disp::Ret(0), // sync
            37 => {
                // kill(pid, sig): 自プロセスのみ。
                let pid = Self::ag(env, ap, 0);
                if pid != self.pid && pid != 0 {
                    return Disp::Fail(errno::ESRCH);
                }
                let s = Self::ag(env, ap, 1);
                if s == 0 {
                    return Disp::Ret(0);
                }
                if s > 31 {
                    return Disp::Fail(errno::EINVAL);
                }
                // 配送経路はないので記録した mask/handler だけ見る:
                // ブロック済み・SIG_IGN 設定済みのものは殺さない。
                if self.sigmask & (1 << (s - 1)) != 0 || self.sigh[s as usize].handler == 1 {
                    return Disp::Ret(0);
                }
                Self::die(s as u8)
            }
            38 => self.sys_stat(
                env,
                &[Self::ag(env, ap, 0), Self::ag(env, ap, 1)],
                false,
                false,
            ),
            40 => self.sys_stat(
                env,
                &[Self::ag(env, ap, 0), Self::ag(env, ap, 1)],
                true,
                false,
            ),
            62 => self.sys_stat(
                env,
                &[Self::ag(env, ap, 0), Self::ag(env, ap, 1)],
                false,
                true,
            ),
            41 => {
                let fd = Self::ag(env, ap, 0);
                if !self.fd_used(fd) {
                    return Disp::Fail(errno::EBADF);
                }
                match self.alloc_fd() {
                    Some(nf) => self.sys_dup_place(fd, nf),
                    None => Disp::Fail(errno::EMFILE),
                }
            }
            90 => {
                // dup2(fd, fd2)。
                let (fd, fd2) = (Self::ag(env, ap, 0), Self::ag(env, ap, 1));
                if !self.fd_used(fd) || fd2 >= NOFILE {
                    return Disp::Fail(errno::EBADF);
                }
                if fd == fd2 {
                    return Disp::Ret(fd);
                }
                self.fds.clear(fd2);
                self.dirs.remove(&fd2);
                self.io.alias.remove(&fd2);
                if fd2 <= 2 {
                    self.low_files[fd2 as usize] = None;
                    self.io.closed[fd2 as usize] = true;
                }
                if let Some(p) = self.pipes.remove(&fd2) {
                    self.pipe_tab.close(p.id, p.read);
                }
                self.sys_dup_place(fd, fd2)
            }
            42 => {
                // pipe() → r0=読み側・r1=書き側。
                let Some(r) = self.alloc_fd() else {
                    return Disp::Fail(errno::EMFILE);
                };
                self.pipes.insert(r, PipeEnd { id: 0, read: true });
                let Some(w) = ((r + 1)..NOFILE).find(|&f| !self.fd_used(f)) else {
                    self.pipes.remove(&r);
                    return Disp::Fail(errno::EMFILE);
                };
                let id = self.pipe_tab.open();
                self.pipes.get_mut(&r).unwrap().id = id;
                self.pipes.insert(w, PipeEnd { id, read: false });
                Disp::Ret2(r, w)
            }
            43 => {
                // times(buf): tms 4×long を 0 で埋める。
                let buf = u64::from(Self::ag(env, ap, 0));
                if (0..4).all(|i| Self::w32(env, buf + 4 * i, 0)) {
                    Disp::Ret(0)
                } else {
                    Disp::Fail(errno::EFAULT)
                }
            }
            57 => {
                // symlink(old, new)。
                let old = match self.read_cstr(env, u64::from(Self::ag(env, ap, 0))) {
                    Ok(s) => s,
                    Err(e) => return Disp::Fail(e),
                };
                let new = match self.host_path(env, u64::from(Self::ag(env, ap, 1))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                match polyisa_host::symlink(&old, &new) {
                    Ok(()) => Disp::Ret(0),
                    Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                }
            }
            58 => {
                // readlink(path, buf, n)。
                let path = match self.host_path(env, u64::from(Self::ag(env, ap, 0))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                match std::fs::read_link(&path) {
                    Ok(t) => {
                        let s = t.to_string_lossy();
                        let n = (Self::ag(env, ap, 2) as usize).min(s.len());
                        if self
                            .write_bytes(env, u64::from(Self::ag(env, ap, 1)), &s.as_bytes()[..n])
                            .is_err()
                        {
                            Disp::Fail(errno::EFAULT)
                        } else {
                            Disp::Ret(n as u32)
                        }
                    }
                    Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                }
            }
            60 => {
                let old = self.umask;
                self.umask = Self::ag(env, ap, 0) & 0o777;
                Disp::Ret(old)
            }
            61 => {
                // chroot: ルートを張り替える。
                let path = match self.host_path(env, u64::from(Self::ag(env, ap, 0))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                match std::fs::metadata(&path) {
                    Ok(m) if m.is_dir() => {
                        self.root = path;
                        self.cwd = "/".to_string();
                        Disp::Ret(0)
                    }
                    Ok(_) => Disp::Fail(errno::ENOTDIR),
                    Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                }
            }
            64 => Disp::Ret(512), // getpagesize —— VAX は 512 B ページ
            69 => self.sys_brk(env, Self::ag(env, ap, 0), false), // sbrk
            81 => Disp::Ret(self.pid), // getpgrp
            86 => {
                // getitimer(which, value): 2 timeval = 16 B を 0 で。
                let v = u64::from(Self::ag(env, ap, 1));
                if (0..4).all(|i| Self::w32(env, v + 4 * i, 0)) {
                    Disp::Ret(0)
                } else {
                    Disp::Fail(errno::EFAULT)
                }
            }
            87 => {
                // gethostname(buf, len)。
                let name = b"vax780\0";
                let n = (Self::ag(env, ap, 1) as usize).min(name.len());
                if self
                    .write_bytes(env, u64::from(Self::ag(env, ap, 0)), &name[..n])
                    .is_ok()
                {
                    Disp::Ret(0)
                } else {
                    Disp::Fail(errno::EFAULT)
                }
            }
            88 => Disp::Ret(0),      // sethostname —— root モデル
            89 => Disp::Ret(NOFILE), // getdtablesize
            92 => {
                // fcntl(fd, cmd, arg): F_DUPFD=0 だけ扱う。
                let (fd, cmd) = (Self::ag(env, ap, 0), Self::ag(env, ap, 1));
                if !self.fd_used(fd) {
                    return Disp::Fail(errno::EBADF);
                }
                if cmd == 0 {
                    let lo = Self::ag(env, ap, 2).max(3);
                    match (lo..NOFILE).find(|&f| !self.fd_used(f)) {
                        Some(nf) => self.sys_dup_place(fd, nf),
                        None => Disp::Fail(errno::EMFILE),
                    }
                } else {
                    Disp::Ret(0)
                }
            }
            116 => {
                // gettimeofday(tv, tz): tv={sec,usec}、tz={minwest,dst}。
                let t = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                let tv = u64::from(Self::ag(env, ap, 0));
                let ok = tv == 0
                    || (Self::w32(env, tv, t.as_secs() as u32)
                        && Self::w32(env, tv + 4, t.subsec_micros()));
                let tz = u64::from(Self::ag(env, ap, 1));
                let ok = ok && (tz == 0 || (Self::w32(env, tz, 0) && Self::w32(env, tz + 4, 0)));
                if ok {
                    Disp::Ret(0)
                } else {
                    Disp::Fail(errno::EFAULT)
                }
            }
            117 => {
                // getrusage(who, ru): rusage = 18 long = 72 B を 0 で埋める。
                let r = u64::from(Self::ag(env, ap, 1));
                if (0..18).all(|i| Self::w32(env, r + 4 * i, 0)) {
                    Disp::Ret(0)
                } else {
                    Disp::Fail(errno::EFAULT)
                }
            }
            120 | 121 => {
                // readv/writev(fd, iov, cnt): iov = {base,len} × cnt。
                let (fd, iov, cnt) = (
                    Self::ag(env, ap, 0),
                    u64::from(Self::ag(env, ap, 1)),
                    Self::ag(env, ap, 2),
                );
                if cnt > 16 {
                    return Disp::Fail(errno::EINVAL);
                }
                let mut total = 0u32;
                for i in 0..cnt {
                    let (Some(base), Some(len)) = (
                        Self::r32(env, iov + 8 * u64::from(i)),
                        Self::r32(env, iov + 8 * u64::from(i) + 4),
                    ) else {
                        return Disp::Fail(errno::EFAULT);
                    };
                    let sub = if n == 120 {
                        self.sys_read(env, fd, base, len)
                    } else {
                        self.sys_write(env, fd, base, len)
                    };
                    match sub {
                        Disp::Ret(k) => {
                            total += k;
                            if k < len {
                                return Disp::Ret(total);
                            }
                        }
                        other => return other,
                    }
                }
                Disp::Ret(total)
            }
            128 => {
                // rename(old, new)。
                let old = match self.host_path(env, u64::from(Self::ag(env, ap, 0))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                let new = match self.host_path(env, u64::from(Self::ag(env, ap, 1))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                match std::fs::rename(&old, &new) {
                    Ok(()) => Disp::Ret(0),
                    Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                }
            }
            129 => {
                // truncate(path, len)。
                let path = match self.host_path(env, u64::from(Self::ag(env, ap, 0))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                match std::fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .and_then(|f| f.set_len(u64::from(Self::ag(env, ap, 1))))
                {
                    Ok(()) => Disp::Ret(0),
                    Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                }
            }
            130 => {
                // ftruncate(fd, len)。
                match self.file_for(Self::ag(env, ap, 0)) {
                    Some(f) => match f.set_len(u64::from(Self::ag(env, ap, 1))) {
                        Ok(()) => Disp::Ret(0),
                        Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                    },
                    None => Disp::Fail(errno::EBADF),
                }
            }
            136 => {
                // mkdir(path, mode)。
                let path = match self.host_path(env, u64::from(Self::ag(env, ap, 0))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                match std::fs::create_dir(&path) {
                    Ok(()) => {
                        let _ =
                            polyisa_host::chmod(&path, Self::ag(env, ap, 1) & 0o777 & !self.umask);
                        Disp::Ret(0)
                    }
                    Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                }
            }
            137 => {
                // rmdir(path)。
                let path = match self.host_path(env, u64::from(Self::ag(env, ap, 0))) {
                    Ok(p) => p,
                    Err(e) => return Disp::Fail(e),
                };
                match std::fs::remove_dir(&path) {
                    Ok(()) => Disp::Ret(0),
                    Err(e) => Disp::Fail(host_err(e.raw_os_error())),
                }
            }
            79 => {
                // getgroups(n, buf): 補助グループはない。
                Disp::Ret(0)
            }
            131 => Disp::Ret(0), // flock —— 単一プロセス近似
            142 => Disp::Ret(0), // gethostid
            143 => Disp::Ret(0), // sethostid —— root モデル
            144 => {
                // getrlimit(res, rlp): {cur,max} 8B。RLIM_INFINITY 相当。
                let rl = u64::from(Self::ag(env, ap, 1));
                if Self::ag(env, ap, 0) > 8 {
                    return Disp::Fail(errno::EINVAL);
                }
                if Self::w32(env, rl, 0x7fff_ffff) && Self::w32(env, rl + 4, 0x7fff_ffff) {
                    Disp::Ret(0)
                } else {
                    Disp::Fail(errno::EFAULT)
                }
            }
            145 => Disp::Ret(0), // setrlimit —— 受理のみ
            146 => {
                // killpg(pgrp, sig): 自プロセスのみ。
                let (pg, s) = (Self::ag(env, ap, 0), Self::ag(env, ap, 1));
                if pg != self.pid && pg != 0 {
                    return Disp::Fail(errno::ESRCH);
                }
                if s == 0 {
                    return Disp::Ret(0);
                }
                if s > 31 {
                    return Disp::Fail(errno::EINVAL);
                }
                if self.sigmask & (1 << (s - 1)) != 0 || self.sigh[s as usize].handler == 1 {
                    return Disp::Ret(0);
                }
                Self::die(s as u8)
            }
            156 => self.sys_getdirentries(
                env,
                Self::ag(env, ap, 0),
                Self::ag(env, ap, 1),
                Self::ag(env, ap, 2),
                Self::ag(env, ap, 3),
            ),
            157 | 158 => {
                // statfs(path|fd, buf): 擬 UFS 項目を 128B で書く。
                if n == 157 {
                    if Self::ag(env, ap, 0) == 0 {
                        return Disp::Fail(errno::EINVAL);
                    }
                    match self.host_path(env, u64::from(Self::ag(env, ap, 0))) {
                        Ok(p) => {
                            if let Err(e) = polyisa_host::stat(&p) {
                                return Disp::Fail(host_err(e.raw_os_error()));
                            }
                        }
                        Err(e) => return Disp::Fail(e),
                    }
                } else if !self.fd_used(Self::ag(env, ap, 0)) {
                    return Disp::Fail(errno::EBADF);
                }
                match self.write_statfs(env, u64::from(Self::ag(env, ap, 1))) {
                    Disp::Fail(e) => Disp::Fail(e),
                    _ => Disp::Ret(0),
                }
            }
            // mount/umount/ptrace/acct/reboot/vhangup/swapon —
            // 特権または模型の外。
            21 | 22 | 26 | 51 | 55 | 76 | 85 => Disp::Fail(errno::EPERM),
            // socket 一族・mmap 一族・select・quotactl 等の
            // 未実装 —— nosys 相当として EINVAL に倒す。
            _ => {
                if !self.reported.contains(&n) {
                    self.reported.push(n);
                    eprintln!(
                        "bsd: 未実装の syscall {n}（{}）",
                        NAMES.get(n as usize).copied().unwrap_or("?")
                    );
                }
                Disp::Fail(errno::EINVAL)
            }
        }
    }

    /// `break`/`sbrk` 共通部。`abs` なら絶対の新ブレーク、
    /// さもなくば増分。戻りは `abs` で 0、増分で旧ブレーク。
    fn sys_brk(&mut self, env: &mut BareEnv, v: u32, abs: bool) -> Disp {
        let old = self.brk;
        let new = if abs { v } else { self.brk.wrapping_add(v) };
        if new < self.data_lo {
            return Disp::Fail(errno::EINVAL);
        }
        if u64::from(new) >= u64::from(STACK_TOP - STACK_SZ) {
            return Disp::Fail(errno::ENOMEM);
        }
        let hi = (u64::from(new) + polyisa_mem::PAGE_SIZE - 1) & !(polyisa_mem::PAGE_SIZE - 1);
        let cur = (u64::from(old) + polyisa_mem::PAGE_SIZE - 1) & !(polyisa_mem::PAGE_SIZE - 1);
        if hi > cur {
            let pages = (hi - cur) / polyisa_mem::PAGE_SIZE;
            let perms = Perms(Perms::R.0 | Perms::W.0);
            if env.backend.mem.map(VirtAddr(cur), pages, perms).is_err() {
                return Disp::Fail(errno::ENOMEM);
            }
        }
        self.brk = new;
        Disp::Ret(if abs { 0 } else { old })
    }
}
