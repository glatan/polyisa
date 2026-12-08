// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SuperH Linux のシステムコール番号ディスパッチである。

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};

use polyisa_engine::bare::BareEnv;
use polyisa_mem::Endian;

use super::fd_io::WriteFd;
use super::fs_meta::{StatKind, StatTarget};
use super::{Linux, host_errno, now_ns, now_secs, now_us};
use crate::superh;

impl Linux {
    /// 番号で振り分ける。`Err(e)` は errno（正の値）で返す。
    #[allow(clippy::too_many_lines)]
    pub(super) fn syscall(&mut self, env: &mut BareEnv, nr: u64, a: &[u64; 6]) -> Result<u64, u64> {
        use superh::errno as E;
        use superh::nr as N;
        let e = |x: u32| u64::from(x);
        match nr {
            // ---- プロセス ----
            N::FORK | N::VFORK | N::CLONE | N::EXECVE | N::EXECVEAT => Err(e(E::ENOSYS)),
            // 子を作れないので wait 系は常に ECHILD。
            N::WAITPID | N::WAIT4 | N::WAITID => Err(e(E::ECHILD)),
            N::GETPID | N::GETTID => Ok(self.pid),
            N::GETPPID => Ok(1),
            N::GETPGRP | N::GETPGID | N::GETSID => Ok(self.pid),
            N::SETPGID | N::SETSID => Ok(self.pid),
            N::GETUID
            | N::GETEUID
            | N::GETGID
            | N::GETEGID
            | N::GETUID32
            | N::GETEUID32
            | N::GETGID32
            | N::GETEGID32 => Ok(0),
            N::GETGROUPS | N::GETGROUPS32 => Ok(0),
            N::SETGROUPS | N::SETGROUPS32 => Ok(0),
            N::GETRESUID | N::GETRESGID | N::GETRESUID32 | N::GETRESGID32 => {
                // (ruid, euid, suid) を三語書く。
                for p in a.iter().take(3) {
                    self.put32(env, *p, 0)?;
                }
                Ok(0)
            }
            N::SETUID
            | N::SETGID
            | N::SETREUID
            | N::SETREGID
            | N::SETRESUID
            | N::SETRESGID
            | N::SETFSUID
            | N::SETFSGID
            | N::SETUID32
            | N::SETGID32
            | N::SETREUID32
            | N::SETREGID32
            | N::SETRESUID32
            | N::SETRESGID32
            | N::SETFSUID32
            | N::SETFSGID32 => Ok(0),
            // ---- ファイル I/O ----
            N::READ => self.sys_read(env, a[0] as u32, a[1], a[2]),
            N::PREAD64 => {
                // pread64(fd, buf, len, pos) — pos は r7:r0 の対
                // （entry-common.S の引数対応で 4・5 番目のスロットが
                // 下位・上位語）。
                let off = (a[3] & 0xffff_ffff) | ((a[4] & 0xffff_ffff) << 32);
                self.sys_pread(env, a[0] as u32, a[1], a[2], off)
            }
            N::PWRITE64 => {
                let off = (a[3] & 0xffff_ffff) | ((a[4] & 0xffff_ffff) << 32);
                self.sys_pwrite(env, a[0] as u32, a[1], a[2], off)
            }
            N::WRITE => self.sys_write(env, a[0] as u32, a[1], a[2]),
            N::READV | N::PREADV => self.sys_readv(env, a[0] as u32, a[1], a[2]),
            N::WRITEV | N::PWRITEV => self.sys_writev(env, a[0] as u32, a[1], a[2]),
            N::OPEN => self.sys_open(env, -100, a[0], a[1] as u32, a[2] as u32),
            N::OPENAT => self.sys_open(env, a[0] as i32 as i64, a[1], a[2] as u32, a[3] as u32),
            N::OPENAT2 => {
                // openat2(dirfd, path, how*, usize) — how の先頭語が
                // flags。近似的に openat と同じ扱い（resolve フラグの
                // 検査はしない —）。
                let flags = self.mem_u(env, a[2]) as u32;
                self.sys_open(env, a[0] as i32 as i64, a[1], flags, 0)
            }
            N::CREAT => {
                let flags = superh::oflag::CREAT | superh::oflag::TRUNC | 1;
                self.sys_open(env, -100, a[0], flags, a[1] as u32)
            }
            N::CLOSE => self.sys_close(a[0] as u32),
            N::LSEEK => self.sys_lseek(a[0] as u32, i64::from(a[1] as u32 as i32), a[2] as u32),
            N::_LLSEEK => {
                // _llseek(fd, hi, lo, result_ptr, whence)
                let fd = a[0] as u32;
                let off = ((a[1] & 0xffff_ffff) << 32) | (a[2] & 0xffff_ffff);
                let ptr = a[3];
                let wh = a[4] as u32;
                let f = self.file_of(fd)?;
                let w = match wh {
                    0 => SeekFrom::Start(off),
                    1 => SeekFrom::Current(off as i64),
                    2 => SeekFrom::End(off as i64),
                    _ => return Err(e(E::EINVAL)),
                };
                match f.seek(w) {
                    Ok(p) => {
                        self.put64(env, ptr, p)?;
                        Ok(0)
                    }
                    Err(err) => Err(host_errno(err.raw_os_error())),
                }
            }
            // ---- stat 系 ----
            N::STAT => {
                let t = self.stat_target(env, -100, a[0], 0)?;
                self.sys_stat(env, t, a[1], false, StatKind::Stat)
            }
            N::LSTAT => {
                let t = self.stat_target(env, -100, a[0], 0)?;
                self.sys_stat(env, t, a[1], true, StatKind::Stat)
            }
            N::FSTAT => self.sys_stat(
                env,
                StatTarget::Fd(a[0] as u32),
                a[1],
                false,
                StatKind::Stat,
            ),
            N::STAT64 => {
                let t = self.stat_target(env, -100, a[0], 0)?;
                self.sys_stat(env, t, a[1], false, StatKind::Stat64)
            }
            N::LSTAT64 => {
                let t = self.stat_target(env, -100, a[0], 0)?;
                self.sys_stat(env, t, a[1], true, StatKind::Stat64)
            }
            N::FSTAT64 => self.sys_stat(
                env,
                StatTarget::Fd(a[0] as u32),
                a[1],
                false,
                StatKind::Stat64,
            ),
            N::FSTATAT64 => {
                // fstatat64(dirfd, path, buf, flags)
                let lstat = a[3] & 0x100 != 0; // AT_SYMLINK_NOFOLLOW
                let t = self.stat_target(env, a[0] as i32 as i64, a[1], a[3] as u32)?;
                self.sys_stat(env, t, a[2], lstat, StatKind::Stat64)
            }
            N::STATX => {
                // statx(dirfd, path, flags, mask, buf)
                let lstat = a[2] & 0x100 != 0;
                let t = self.stat_target(env, a[0] as i32 as i64, a[1], a[2] as u32)?;
                self.sys_stat(env, t, a[4], lstat, StatKind::Statx)
            }
            // ---- アクセス・属性 ----
            N::ACCESS => self.sys_access(env, -100, a[0]),
            N::FACCESSAT => self.sys_access(env, a[0] as i32 as i64, a[1]),
            N::FACCESSAT2 => {
                // faccessat2(dirfd, path, mode, flags)。flags は
                // AT_EACCESS/AT_SYMLINK_NOFOLLOW/AT_EMPTY_PATH を
                // 取る。単一ユーザ・単一プロセス近似では効かせられ
                // ないので、flags=0 のみ faccessat と同じ扱いにし、
                // 非 0 は ENOSYS とする。
                // Ref: SRC-LINUX — fs/open.c（do_faccessat）.
                if a[3] != 0 {
                    Err(e(E::ENOSYS))
                } else {
                    self.sys_access(env, a[0] as i32 as i64, a[1])
                }
            }
            N::CHMOD | N::FCHMOD | N::FCHMODAT => Ok(0),
            N::CHOWN
            | N::FCHOWN
            | N::LCHOWN
            | N::FCHOWNAT
            | N::LCHOWN32
            | N::FCHOWN32
            | N::CHOWN32 => Ok(0),
            // ---- ディレクトリと名前 ----
            N::GETDENTS64 => self.sys_getdents64(env, a[0] as u32, a[1], a[2]),
            N::GETDENTS => Err(e(E::ENOSYS)),
            N::GETCWD => {
                let cwd = if self.cwd.is_empty() {
                    std::env::current_dir()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| "/".to_string())
                } else {
                    self.cwd.clone()
                };
                let b = cwd.as_bytes();
                let n = (b.len() + 1).min(a[1] as usize);
                self.put_bytes(env, a[0], &b[..n.min(b.len())])?;
                if n > 0 {
                    self.put_bytes(env, a[0].wrapping_add((n - 1) as u64), &[0])?;
                }
                Ok(n as u64)
            }
            N::CHDIR => {
                let path = self.get_cstr(env, a[0])?;
                let host = self.host_path(&path);
                if polyisa_host::stat(&host)
                    .map(|m| m.mode & 0o170000 == 0o040000)
                    .unwrap_or(false)
                {
                    self.cwd = host;
                    Ok(0)
                } else {
                    Err(e(E::ENOENT))
                }
            }
            N::FCHDIR => Ok(0),
            N::MKDIR | N::MKDIRAT => {
                let idx = if nr == N::MKDIR { 0 } else { 1 };
                if nr == N::MKDIRAT && a[0] as i32 != -100 {
                    return Err(e(E::EBADF));
                }
                let path = self.get_cstr(env, a[idx])?;
                match std::fs::create_dir(self.host_path(&path)) {
                    Ok(()) => Ok(0),
                    Err(err) => Err(host_errno(err.raw_os_error())),
                }
            }
            N::RMDIR => {
                let path = self.get_cstr(env, a[0])?;
                match std::fs::remove_dir(self.host_path(&path)) {
                    Ok(()) => Ok(0),
                    Err(err) => Err(host_errno(err.raw_os_error())),
                }
            }
            N::UNLINK | N::UNLINKAT => {
                let idx = if nr == N::UNLINK { 0 } else { 1 };
                if nr == N::UNLINKAT && a[0] as i32 != -100 {
                    return Err(e(E::EBADF));
                }
                let path = self.get_cstr(env, a[idx])?;
                match std::fs::remove_file(self.host_path(&path)) {
                    Ok(()) => Ok(0),
                    Err(err) => Err(host_errno(err.raw_os_error())),
                }
            }
            N::RENAME | N::RENAMEAT => {
                let (x, y) = if nr == N::RENAME {
                    (a[0], a[1])
                } else {
                    if a[0] as i32 != -100 || a[2] as i32 != -100 {
                        return Err(e(E::EBADF));
                    }
                    (a[1], a[3])
                };
                let from = self.get_cstr(env, x)?;
                let to = self.get_cstr(env, y)?;
                match std::fs::rename(self.host_path(&from), self.host_path(&to)) {
                    Ok(()) => Ok(0),
                    Err(err) => Err(host_errno(err.raw_os_error())),
                }
            }
            N::LINK | N::LINKAT => {
                let (x, y) = if nr == N::LINK {
                    (a[0], a[1])
                } else {
                    if a[0] as i32 != -100 || a[2] as i32 != -100 {
                        return Err(e(E::EBADF));
                    }
                    (a[1], a[3])
                };
                let from = self.get_cstr(env, x)?;
                let to = self.get_cstr(env, y)?;
                match std::fs::hard_link(self.host_path(&from), self.host_path(&to)) {
                    Ok(()) => Ok(0),
                    Err(err) => Err(host_errno(err.raw_os_error())),
                }
            }
            N::SYMLINK | N::SYMLINKAT => {
                let (x, y) = if nr == N::SYMLINK {
                    (a[0], a[1])
                } else {
                    if a[1] as i32 != -100 {
                        return Err(e(E::EBADF));
                    }
                    (a[0], a[2])
                };
                let from = self.get_cstr(env, x)?;
                let to = self.get_cstr(env, y)?;
                match polyisa_host::symlink(&String::from_utf8_lossy(&from), &self.host_path(&to)) {
                    Ok(()) => Ok(0),
                    Err(err) => Err(host_errno(err.raw_os_error())),
                }
            }
            N::READLINK => self.sys_readlink(env, a[0], a[1], a[2]),
            N::READLINKAT => {
                if a[0] as i32 != -100 {
                    return Err(e(E::EBADF));
                }
                self.sys_readlink(env, a[1], a[2], a[3])
            }
            N::TRUNCATE | N::TRUNCATE64 => {
                let path = self.get_cstr(env, a[0])?;
                // truncate64 は len が 64 ビットで a[1]:a[2]。
                let len = if nr == N::TRUNCATE {
                    a[1]
                } else {
                    (a[1] & 0xffff_ffff) | ((a[2] & 0xffff_ffff) << 32)
                };
                match std::fs::OpenOptions::new()
                    .write(true)
                    .open(self.host_path(&path))
                    .and_then(|f| f.set_len(len))
                {
                    Ok(()) => Ok(0),
                    Err(err) => Err(host_errno(err.raw_os_error())),
                }
            }
            N::FTRUNCATE | N::FTRUNCATE64 => {
                let fd = a[0] as u32;
                let len = if nr == N::FTRUNCATE {
                    a[1]
                } else {
                    (a[1] & 0xffff_ffff) | ((a[2] & 0xffff_ffff) << 32)
                };
                match self.file_of(fd).and_then(|f| {
                    f.set_len(len).map_err(|_| e(E::EIO))?;
                    Ok(())
                }) {
                    Ok(()) => Ok(0),
                    Err(err) => Err(err),
                }
            }
            // ---- モード・マウント等（EPERM）----
            N::MKNOD
            | N::MKNODAT
            | N::MOUNT
            | N::UMOUNT
            | N::UMOUNT2
            | N::PIVOT_ROOT
            | N::CHROOT
            | N::REBOOT
            | N::ACCT
            | N::INIT_MODULE
            | N::DELETE_MODULE
            | N::FINIT_MODULE
            | N::SWAPON
            | N::SWAPOFF
            | N::SETDOMAINNAME
            | N::SETHOSTNAME => Err(e(E::EPERM)),
            N::UMASK => {
                let old = self.umask;
                self.umask = a[0] as u32 & 0o777;
                Ok(u64::from(old))
            }
            // ---- ディスクリプタ操作 ----
            N::DUP => match self.fds.file(a[0] as u32) {
                Some(f) => match f.try_clone() {
                    Ok(g) => {
                        let nfd = self.fds.alloc(polyisa_kernel::FdTarget::File(g));
                        let p = self.fds.path_of(a[0] as u32).map(str::to_string);
                        if let Some(p) = p {
                            self.fds.remember_path(nfd, p);
                        }
                        Ok(u64::from(nfd))
                    }
                    Err(err) => Err(host_errno(err.raw_os_error())),
                },
                None => Err(e(E::EBADF)),
            },
            N::DUP2 | N::DUP3 => {
                let (old, new) = (a[0] as u32, a[1] as u32);
                if old == new {
                    return Ok(u64::from(new));
                }
                let p = self.fds.path_of(old).map(str::to_string);
                let g = match self.fds.file(old).and_then(|f| f.try_clone().ok()) {
                    Some(g) => g,
                    None => return Err(e(E::EBADF)),
                };
                self.fds.place_close(new, polyisa_kernel::FdTarget::File(g));
                if let Some(p) = p {
                    self.fds.remember_path(new, p);
                }
                Ok(u64::from(new))
            }
            N::FCNTL | N::FCNTL64 => self.sys_fcntl(a[0] as u32, a[1] as u32, a[2]),
            N::IOCTL => self.sys_ioctl(env, a[0] as u32, a[1], a[2]),
            N::PIPE | N::PIPE2 => Err(e(E::ENOSYS)),
            N::SENDFILE64 => {
                // sendfile64(out, in, off*, count)。off* は 64 ビット。
                // off==NULL なら in のファイル位置を進める（read を使う）。
                let (out_fd, in_fd, offp, count) =
                    (a[0] as u32, a[1] as u32, a[2], a[3].min(1 << 24));
                let mut pos = if offp != 0 {
                    let b = self.get_bytes(env, offp, 8)?;
                    match self.endian {
                        Endian::Le => u64::from_le_bytes(b.try_into().unwrap_or([0; 8])),
                        Endian::Be => u64::from_be_bytes(b.try_into().unwrap_or([0; 8])),
                    }
                } else {
                    0
                };
                let mut sent = 0u64;
                while sent < count {
                    let n = (count - sent).min(64 * 1024) as usize;
                    let mut buf = vec![0u8; n];
                    let got = match self.fds.file_mut(in_fd) {
                        Some(f) => {
                            let r = if offp != 0 {
                                polyisa_host::pread(f, &mut buf, pos)
                            } else {
                                f.read(&mut buf)
                            };
                            match r {
                                Ok(g) => g,
                                Err(err) => {
                                    return if sent > 0 {
                                        Ok(sent)
                                    } else {
                                        Err(host_errno(err.raw_os_error()))
                                    };
                                }
                            }
                        }
                        None => return Err(e(E::EBADF)),
                    };
                    if got == 0 {
                        break;
                    }
                    // バッファ経由で writer に直接書く。
                    let w = match self.writer(out_fd) {
                        Ok(w) => w,
                        Err(err) => {
                            return if sent > 0 { Ok(sent) } else { Err(err) };
                        }
                    };
                    let wn = match w {
                        WriteFd::Stdout => {
                            self.io.stdout.extend_from_slice(&buf[..got]);
                            let _ = std::io::stdout().write_all(&buf[..got]);
                            got
                        }
                        WriteFd::Stderr => {
                            self.io.stderr.extend_from_slice(&buf[..got]);
                            let _ = std::io::stderr().write_all(&buf[..got]);
                            got
                        }
                        WriteFd::File(f) => match f.write(&buf[..got]) {
                            Ok(n) => n,
                            Err(err) => {
                                return if sent > 0 {
                                    Ok(sent)
                                } else {
                                    Err(host_errno(err.raw_os_error()))
                                };
                            }
                        },
                    };
                    sent += wn as u64;
                    pos += got as u64;
                    if wn < got {
                        break;
                    }
                }
                if offp != 0 {
                    self.put64(env, offp, pos)?;
                }
                Ok(sent)
            }
            // ---- メモリ ----
            N::BRK => Ok(self.sys_brk(env, a[0])),
            N::MMAP => {
                // sys_mmap(addr,len,prot,flags,fd,off) — off はバイト。
                let pgoff = a[5] / 4096;
                self.sys_mmap(
                    env,
                    a[0],
                    a[1],
                    a[2] as u32,
                    a[3] as u32,
                    a[4] as i32 as i64,
                    pgoff,
                )
            }
            N::MMAP2 => {
                // mmap2 の offset はページ単位。
                self.sys_mmap(
                    env,
                    a[0],
                    a[1],
                    a[2] as u32,
                    a[3] as u32,
                    a[4] as i32 as i64,
                    a[5],
                )
            }
            N::MUNMAP => Ok(self.sys_munmap(env, a[0], a[1])),
            N::MPROTECT => self.sys_mprotect(env, a[0], a[1], a[2] as u32),
            N::MREMAP => Err(e(E::ENOMEM)),
            N::MADVISE
            | N::MINCORE
            | N::MSYNC
            | N::MLOCK
            | N::MUNLOCK
            | N::MLOCKALL
            | N::MUNLOCKALL
            | N::MLOCK2
            | N::FADVISE64
            | N::FADVISE64_64
            | N::READAHEAD
            | N::FALLOCATE => Ok(0),
            N::UNAME => self.sys_uname(env, a[0]),
            N::SYSINFO => self.sys_sysinfo(env, a[0]),
            N::CACHEFLUSH => Ok(0), // フラットメモリモデルでは nop
            // ---- 時間 ----
            N::TIME => {
                let secs = now_secs();
                let tp = a[0];
                if tp != 0 {
                    self.put32(env, tp, secs as u32)?;
                }
                Ok(secs)
            }
            N::GETTIMEOFDAY => {
                let (sec, usec) = now_us();
                self.put32(env, a[0], sec as u32)?;
                self.put32(env, a[0] + 4, usec as u32)?;
                Ok(0)
            }
            N::STIME | N::SETTIMEOFDAY => Ok(0),
            N::CLOCK_GETTIME | N::CLOCK_GETTIME64 => {
                let mono = a[0] == 1; // CLOCK_MONOTONIC
                let (sec, nsec) = if mono {
                    let us = self.mono_us();
                    (us / 1_000_000, (us % 1_000_000) * 1000)
                } else {
                    now_ns()
                };
                if nr == N::CLOCK_GETTIME {
                    self.put_timespec(env, a[1], sec, nsec)?;
                } else {
                    // __kernel_timespec { i64 sec, i64 nsec }。
                    self.put64(env, a[1], sec)?;
                    self.put64(env, a[1] + 8, nsec)?;
                }
                Ok(0)
            }
            N::CLOCK_GETRES | N::CLOCK_GETRES_TIME64 => {
                if nr == N::CLOCK_GETRES {
                    self.put_timespec(env, a[1], 0, 1)?;
                } else {
                    self.put64(env, a[1], 0)?;
                    self.put64(env, a[1] + 8, 1)?;
                }
                Ok(0)
            }
            N::CLOCK_SETTIME | N::CLOCK_SETTIME64 | N::CLOCK_ADJTIME | N::ADJTIMEX => Ok(0),
            N::NANOSLEEP | N::CLOCK_NANOSLEEP | N::CLOCK_NANOSLEEP_TIME64 => Ok(0),
            N::TIMES => {
                // tms { utime, stime, cutime, cstime } u32×4。
                for i in 0..4 {
                    self.put32(env, a[0] + i * 4, 0)?;
                }
                Ok(self.mono_us() / 10_000)
            }
            N::UTIME | N::UTIMES | N::UTIMENSAT | N::UTIMENSAT_TIME64 | N::FUTIMESAT => Ok(0),
            // ---- 資源 ----
            N::GETRLIMIT | N::UGETRLIMIT => {
                // rlimit { u32 cur, u32 max }。RLIMIT_INFINITY 相当。
                self.put32(env, a[1], 0xffff_ffff)?;
                self.put32(env, a[1] + 4, 0xffff_ffff)?;
                Ok(0)
            }
            N::PRLIMIT64 => {
                // rlimit64 { u64 cur, u64 max }。
                if a[3] != 0 {
                    self.put64(env, a[3], 0xffff_ffff_ffff_ffff)?;
                    self.put64(env, a[3] + 8, 0xffff_ffff_ffff_ffff)?;
                }
                Ok(0)
            }
            N::SETRLIMIT => Ok(0),
            N::GETRUSAGE => {
                if a[1] != 0 {
                    let _ = self.put32(env, a[1], 0);
                }
                Ok(0)
            }
            // getpriority(which, who) は nice 値を返す。最小権限の 20 を返す。
            N::GETPRIORITY => Ok(20),
            N::SETPRIORITY | N::NICE => Ok(0),
            N::SCHED_SETPARAM | N::SCHED_SETSCHEDULER | N::SCHED_YIELD => Ok(0),
            N::SCHED_GETPARAM | N::SCHED_GETSCHEDULER => {
                if a[1] != 0 {
                    let _ = self.put32(env, a[1], 0);
                }
                Ok(0)
            }
            N::SCHED_GET_PRIORITY_MAX => Ok(99),
            N::SCHED_GET_PRIORITY_MIN => Ok(1),
            N::SCHED_RR_GET_INTERVAL | N::SCHED_RR_GET_INTERVAL_TIME64 => {
                let _ = self.put_timespec(env, a[1], 0, 1_000_000);
                Ok(0)
            }
            N::SCHED_SETAFFINITY => Ok(0),
            N::SCHED_GETAFFINITY => {
                // cpu0 だけのマスク。
                let mut b = vec![0u8; a[1].min(128) as usize];
                if !b.is_empty() {
                    b[0] = 1;
                }
                self.put_bytes(env, a[2], &b)?;
                Ok(0)
            }
            N::GETCPU => {
                if a[0] != 0 {
                    let _ = self.put32(env, a[0], 0);
                }
                if a[1] != 0 {
                    let _ = self.put32(env, a[1], 0);
                }
                Ok(0)
            }
            N::IOPRIO_SET => Ok(0),
            N::IOPRIO_GET => Ok(0),
            N::GETITIMER | N::SETITIMER | N::ALARM => Ok(0),
            // ---- シグナル（受理するだけ。配送経路はない —）----
            N::SIGACTION
            | N::RT_SIGACTION
            | N::SIGPROCMASK
            | N::RT_SIGPROCMASK
            | N::SIGPENDING
            | N::RT_SIGPENDING
            | N::SIGSUSPEND
            | N::RT_SIGSUSPEND
            | N::RT_SIGTIMEDWAIT
            | N::RT_SIGTIMEDWAIT_TIME64
            | N::RT_SIGQUEUEINFO
            | N::SIGALTSTACK
            | N::RT_TGSIGQUEUEINFO => Ok(0),
            N::SIGRETURN | N::RT_SIGRETURN => Ok(0),
            N::KILL | N::TKILL | N::TGKILL => {
                if a[0] == 0 || a[0] == self.pid {
                    Ok(0)
                } else {
                    Err(e(E::ESRCH))
                }
            }
            // ---- スレッド・同期 ----
            N::FUTEX | N::FUTEX_TIME64 => {
                // 単一スレッド。WAKE は 0、WAIT は EAGAIN と同義で即抜け。
                Ok(0)
            }
            N::SET_TID_ADDRESS => {
                let pid = self.pid as u32;
                if a[0] != 0 {
                    let _ = self.put32(env, a[0], pid);
                }
                Ok(u64::from(pid))
            }
            N::SET_ROBUST_LIST => Ok(0),
            N::GET_ROBUST_LIST => Err(e(E::ENOSYS)),
            // ---- 選択・poll・epoll・eventfd・timerfd は wait 正準層へ ----
            N::_NEWSELECT
            | N::POLL
            | N::PSELECT6
            | N::PSELECT6_TIME64
            | N::PPOLL
            | N::PPOLL_TIME64
            | N::EPOLL_PWAIT2
            | N::EPOLL_CREATE
            | N::EPOLL_CTL
            | N::EPOLL_WAIT
            | N::EPOLL_CREATE1
            | N::EPOLL_PWAIT
            | N::TIMERFD_CREATE
            | N::TIMERFD_SETTIME
            | N::TIMERFD_GETTIME
            | N::TIMERFD_SETTIME64
            | N::TIMERFD_GETTIME64
            | N::EVENTFD
            | N::EVENTFD2
            | N::SIGNALFD
            | N::SIGNALFD4
            | N::MEMFD_CREATE => self.wait_call(env, nr, a),
            N::PAUSE => Ok(0),
            // ---- ファイルシステム情報 ----
            N::STATFS | N::FSTATFS => self.sys_statfs(env, a[1], false),
            N::STATFS64 | N::FSTATFS64 => self.sys_statfs(env, a[2], true),
            N::USTAT => Ok(0),
            // ---- 属性拡張 ----
            N::SETXATTR | N::LSETXATTR | N::FSETXATTR => Ok(0),
            N::GETXATTR
            | N::LGETXATTR
            | N::FGETXATTR
            | N::LISTXATTR
            | N::LLISTXATTR
            | N::FLISTXATTR => Err(e(E::ENOTSUP)),
            N::REMOVEXATTR | N::LREMOVEXATTR | N::FREMOVEXATTR => Ok(0),
            // ---- 認証・機能 ----
            N::CAPGET | N::CAPSET => Ok(0),
            N::PERSONALITY => Ok(0),
            N::PRCTL | N::SECCOMP => Ok(0),
            N::SYNC | N::FSYNC | N::FDATASYNC | N::SYNCFS | N::FLOCK => Ok(0),
            N::GETRANDOM => self.sys_getrandom(env, a[0], a[1]),
            // ---- ソケット（socketcall 副番号 + 直番号）----
            N::SOCKETCALL
            | N::SOCKET
            | N::BIND
            | N::CONNECT
            | N::LISTEN
            | N::ACCEPT
            | N::GETSOCKNAME
            | N::GETPEERNAME
            | N::SOCKETPAIR
            | N::SEND
            | N::SENDTO
            | N::RECV
            | N::RECVFROM
            | N::SHUTDOWN
            | N::SETSOCKOPT
            | N::GETSOCKOPT
            | N::SENDMSG
            | N::RECVMSG
            | N::ACCEPT4 => self.sock_call(env, nr, a),
            // ---- 未対応群（ENOSYS）----
            N::IPC => Err(e(E::ENOSYS)),
            N::SYSLOG
            | N::QUOTACTL
            | N::QUOTACTL_FD
            | N::PTRACE
            | N::USELIB
            | N::VHANGUP
            | N::SYSFS
            | N::BDFLUSH
            | N::NFSSERVCTL
            | N::_SYSCTL
            | N::ADD_KEY
            | N::REQUEST_KEY
            | N::KEYCTL
            | N::KEXEC_LOAD
            | N::LOOKUP_DCOOKIE
            | N::REMAP_FILE_PAGES
            | N::MBIND
            | N::GET_MEMPOLICY
            | N::SET_MEMPOLICY
            | N::MIGRATE_PAGES
            | N::MOVE_PAGES
            | N::UNSHARE
            | N::MOUNT_SETATTR
            | N::OPEN_TREE
            | N::MOVE_MOUNT
            | N::FSOPEN
            | N::FSCONFIG
            | N::FSMOUNT
            | N::FSPICK
            | N::PIDFD_OPEN
            | N::PIDFD_SEND_SIGNAL
            | N::PIDFD_GETFD
            | N::CLOSE_RANGE
            | N::PROCESS_MADVISE
            | N::KCMP
            | N::PROCESS_VM_READV
            | N::PROCESS_VM_WRITEV
            | N::SETNS
            | N::FANOTIFY_INIT
            | N::FANOTIFY_MARK
            | N::BPF
            | N::USERFAULTFD
            | N::PERF_EVENT_OPEN
            | N::IO_SETUP
            | N::IO_DESTROY
            | N::IO_GETEVENTS
            | N::IO_SUBMIT
            | N::IO_CANCEL
            | N::IO_URING_SETUP
            | N::IO_URING_ENTER
            | N::IO_URING_REGISTER
            | N::MEMBARRIER
            | N::RSEQ
            | N::COPY_FILE_RANGE
            | N::SPLICE
            | N::TEE
            | N::VMSPLICE => Err(e(E::ENOSYS)),
            N::INOTIFY_INIT
            | N::INOTIFY_ADD_WATCH
            | N::INOTIFY_RM_WATCH
            | N::INOTIFY_INIT1
            | N::TIMER_CREATE
            | N::TIMER_SETTIME
            | N::TIMER_GETTIME
            | N::TIMER_GETOVERRUN
            | N::TIMER_DELETE
            | N::TIMER_SETTIME64
            | N::TIMER_GETTIME64
            | N::MQ_OPEN
            | N::MQ_UNLINK
            | N::MQ_TIMEDSEND
            | N::MQ_TIMEDRECEIVE
            | N::MQ_NOTIFY
            | N::MQ_GETSETATTR
            | N::MQ_TIMEDSEND_TIME64
            | N::MQ_TIMEDRECEIVE_TIME64
            | N::RESTART_SYSCALL => Err(e(E::ENOSYS)),
            _ => {
                if !self.reported.contains(&nr) {
                    self.reported.push(nr);
                    let name = superh::name(nr).unwrap_or("?");
                    eprintln!("superh: 未実装の syscall {nr}（{name}）");
                }
                Err(e(E::ENOSYS))
            }
        }
    }
}
