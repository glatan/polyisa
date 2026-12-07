// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux の stat・ファイル記述子操作系システムコール（無状態ハンドラ）。
//!
//! `stat`/`statx`/`getdents64` の構造体構築とシーク・切り詰め等を扱う実装である。

use super::*;
use crate::TrapOutcome;
use polyisa_engine::bare::BareEnv;
use polyisa_kernel::FdTable;
use polyisa_mem::VirtAddr;

pub fn sys_flock(env: &mut BareEnv, _cx: &SysCtx) -> Option<TrapOutcome> {
    // flock(fd, op) の 32bit アーキ用適合層。x86-64 は sys.rs が host
    // pass-through で実装する。fd 表に触れないこちらは従来どおり成功を返す。
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub fn sys_inotify_add_watch(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    set64(env, Gpr(0), cx.neg(EPERM));
    Some(TrapOutcome::Handled)
}

pub fn sys_inotify_init1(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // inotify。監視は持たず EPERM。inotifyd の失敗形合わせ。
    set64(env, Gpr(0), cx.neg(EPERM));
    Some(TrapOutcome::Handled)
}

pub fn sys_ioctl(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // ioctl(fd, request, ...)。端末要求は ENOTTY。
    // FS_IOC_GETFLAGS はフラグなしを返す。lsattr がこれでダッシュを出す。
    // Ref: SRC-LINUX (7.3). linux/fs.h の _IOR('f', 1, long)。
    const FS_IOC_GETFLAGS: u32 = 0x8008_6601;
    // compat（x32）では _IOR の型が 4 バイトになり要求値が変わる。
    const FS_IOC_GETFLAGS32: u32 = 0x8004_6601;
    if cx.is64 && !cx.x32 && get64(env, cx.r_b) as u32 == FS_IOC_GETFLAGS {
        let ptr = get64(env, cx.r_c);
        if env.backend.mem.write(VirtAddr(ptr), &[0u8; 8]).is_err() {
            return Some(TrapOutcome::Unimplemented);
        }
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    if cx.x32 && get64(env, cx.r_b) as u32 == FS_IOC_GETFLAGS32 {
        let ptr = get64(env, cx.r_c);
        if env.backend.mem.write(VirtAddr(ptr), &[0u8; 4]).is_err() {
            return Some(TrapOutcome::Unimplemented);
        }
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), cx.neg(ENOTTY));
    Some(TrapOutcome::Handled)
}
/// ホストファイルでない fd 用の合成 stat。st_mode と ino だけを
/// 正しく入れ、残りはゼロでよい（jobserver の FIFO 判定などが用途）。
pub fn synth_stat(fd: u32, mode: u32, is64: bool) -> Vec<u8> {
    let ino = u64::from(fd) | 1;
    if is64 {
        let mut st = vec![0u8; 144];
        st[8..16].copy_from_slice(&ino.to_le_bytes());
        st[24..28].copy_from_slice(&mode.to_le_bytes());
        st
    } else {
        let mut st = vec![0u8; 96];
        st[8..16].copy_from_slice(&ino.to_le_bytes());
        st[16..20].copy_from_slice(&mode.to_le_bytes());
        st
    }
}

fn perm_bits(m: &std::fs::Metadata) -> u32 {
    polyisa_host::stat_of_metadata(m).mode & 0o7777
}

pub fn stat144(m: &std::fs::Metadata, ino: u64) -> [u8; 144] {
    let mut st = [0u8; 144];
    // S_IFDIR/S_IFREG/S_IFLNK。fifo 等の判別は可搬 API にないため、
    // ディレクトリでもシンボリックリンクでもなければ通常ファイルとみなす。
    // 許可ビットは所有者の読み書き実行を仮定する（試作）。
    const S_IFDIR: u32 = 0o040000;
    const S_IFREG: u32 = 0o100000;
    const S_IFLNK: u32 = 0o120000;
    let ft = m.file_type();
    let kind = if ft.is_dir() {
        S_IFDIR
    } else if ft.is_symlink() {
        S_IFLNK
    } else {
        S_IFREG
    };
    st[8..16].copy_from_slice(&ino.to_le_bytes());
    st[24..28].copy_from_slice(&(kind | perm_bits(m)).to_le_bytes());
    st[48..56].copy_from_slice(&(m.len() as i64).to_le_bytes());
    // atime/mtime/ctime。x86-64 struct stat は {sec i64, nsec i64} の対を
    // 72/88/104 に持つ。statx と一致させ cargo の fingerprint が効くようにする。
    let hs = polyisa_host::stat_of_metadata(m);
    for (off, sec, nsec) in [
        (72usize, hs.atime, hs.atime_nsec),
        (88, hs.mtime, hs.mtime_nsec),
        (104, hs.ctime, hs.ctime_nsec),
    ] {
        st[off..off + 8].copy_from_slice(&sec.to_le_bytes());
        st[off + 8..off + 16].copy_from_slice(&nsec.to_le_bytes());
    }
    st
}

/// i386 の `struct stat64`（96B）。stat144 と同じ最小限の実値を入れる。
/// レイアウト: dev@0 ino@8 mode@16 nlink@20 uid@24 gid@28 rdev@32 pad@40
/// size@48 blksize@56 pad@60 blocks@64 atime@72/+4 mtime@80/+4 ctime@88/+4.
/// Ref: SRC-LINUX (7.3). arch/x86/include/uapi/asm/stat.h.
pub fn stat64(m: &std::fs::Metadata, ino: u64) -> [u8; 96] {
    let mut st = [0u8; 96];
    const S_IFDIR: u32 = 0o040000;
    const S_IFREG: u32 = 0o100000;
    const S_IFLNK: u32 = 0o120000;
    let ft = m.file_type();
    let kind = if ft.is_dir() {
        S_IFDIR
    } else if ft.is_symlink() {
        S_IFLNK
    } else {
        S_IFREG
    };
    st[8..16].copy_from_slice(&ino.to_le_bytes());
    st[16..20].copy_from_slice(&(kind | perm_bits(m)).to_le_bytes());
    st[48..56].copy_from_slice(&(m.len() as i64).to_le_bytes());
    // atime/mtime/ctime。i386 stat64 は {sec u32, nsec u32} の対を
    // 72/80/88 に持つ。statx/stat144 と同じ実時刻を入れる。
    let hs = polyisa_host::stat_of_metadata(m);
    for (off, sec, nsec) in [
        (72usize, hs.atime, hs.atime_nsec),
        (80, hs.mtime, hs.mtime_nsec),
        (88, hs.ctime, hs.ctime_nsec),
    ] {
        st[off..off + 4].copy_from_slice(&(sec as u32).to_le_bytes());
        st[off + 4..off + 8].copy_from_slice(&(nsec as u32).to_le_bytes());
    }
    st
}

/// ABI に合う struct stat バイト列を選ぶ。stat64/struct stat のみ対応。
pub fn stat_buf(m: &std::fs::Metadata, ino: u64, is64: bool) -> Vec<u8> {
    if is64 {
        stat144(m, ino).to_vec()
    } else {
        stat64(m, ino).to_vec()
    }
}

pub fn sys_stat(
    root: &str,
    cwd: &str,
    exe_path: &str,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // stat(path, statbuf)。作業ディレクトリから辿り、struct stat (144B) を書く。
    // シンボリックリンクは辿る。Ref: SRC-LINUX (7.3).
    let path_addr = get64(env, cx.r_a);
    let stat_addr = get64(env, cx.r_b);
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let Some(path) = resolve_guest_path(root, cwd, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    let path = guest_exe_redirect(exe_path, &path).unwrap_or(path);
    let m = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(e) => {
            let no = match e.kind() {
                std::io::ErrorKind::NotFound => ENOENT,
                std::io::ErrorKind::PermissionDenied => EACCES,
                _ => EINVAL,
            };
            set64(env, Gpr(0), cx.neg(no));
            return Some(TrapOutcome::Handled);
        }
    };
    let st = stat_buf(&m, path_ino(&path), cx.is64);
    if env.backend.mem.write(VirtAddr(stat_addr), &st).is_err() {
        return Some(TrapOutcome::Unimplemented);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn sys_lstat(
    root: &str,
    cwd: &str,
    exe_path: &str,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // lstat(path, statbuf)。リンク自体の struct stat (144B) を書く。
    // Ref: SRC-LINUX (7.3).
    let path_addr = get64(env, cx.r_a);
    let stat_addr = get64(env, cx.r_b);
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let Some(path) = resolve_guest_path(root, cwd, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    let path = guest_exe_redirect(exe_path, &path).unwrap_or(path);
    let m = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) => {
            let no = match e.kind() {
                std::io::ErrorKind::NotFound => ENOENT,
                std::io::ErrorKind::PermissionDenied => EACCES,
                _ => EINVAL,
            };
            set64(env, Gpr(0), cx.neg(no));
            return Some(TrapOutcome::Handled);
        }
    };
    let st = stat_buf(&m, path_ino(&path), cx.is64);
    if env.backend.mem.write(VirtAddr(stat_addr), &st).is_err() {
        return Some(TrapOutcome::Unimplemented);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

/// newfstatat(dirfd, path, statbuf, flags)。AT_FDCWD+絶対パスのみ。
/// ホスト metadata から ABI 幅の struct stat を書いて 0 を返す。
/// flags (AT_SYMLINK_NOFOLLOW 等) は無視してたどる。
/// Ref: SRC-LINUX (7.3).
pub fn sys_newfstatat(
    root: &str,
    cwd: &str,
    exe_path: &str,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let _dirfd = get64(env, cx.r_a);
    let path_addr = get64(env, cx.r_b);
    let stat_addr = get64(env, cx.r_c);
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let path = match resolve_guest_path(root, cwd, &path) {
        Some(p) => guest_exe_redirect(exe_path, &p).unwrap_or(p),
        None => {
            set64(env, Gpr(0), cx.neg(EPERM));
            return Some(TrapOutcome::Handled);
        }
    };
    let m = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(e) => {
            let no = match e.kind() {
                std::io::ErrorKind::NotFound => ENOENT,
                std::io::ErrorKind::PermissionDenied => EACCES,
                _ => EINVAL,
            };
            set64(env, Gpr(0), cx.neg(no));
            return Some(TrapOutcome::Handled);
        }
    };
    let st = stat_buf(&m, path_ino(&path), cx.is64);
    if env.backend.mem.write(VirtAddr(stat_addr), &st).is_err() {
        return Some(TrapOutcome::Unimplemented);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

/// statx(dirfd, path, flags, mask, buf) の実体。`struct statx` は
/// 256B。書くのは STATX_BASIC_STATS が覆う基本項目で、時刻は
/// host のメタデータから取る。btime（生成時刻）は可搬 API にない
///ので mask に含めない。AT_SYMLINK_NOFOLLOW ならリンク自身を見る。
// Ref: SRC-LINUX (7.3). include/uapi/linux/stat.h.
/// statx のバッファ充填。`sys_statx_impl` と fd 解決を行う os-linux
/// 側の両方が使う。`m` はホストのメタデータ、`ino` は stx_ino に置く値
/// （パス由来の安定 id）。
pub fn statx_fill_buf(env: &mut BareEnv, buf: u64, m: &polyisa_host::Stat, ino: u64) -> bool {
    let mut st = [0u8; 256];
    const STATX_BASIC_STATS: u32 = 0x07ff;
    fn put32(st: &mut [u8; 256], off: usize, v: u32) {
        st[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(st: &mut [u8; 256], off: usize, v: u64) {
        st[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    put32(&mut st, 0x00, STATX_BASIC_STATS); // stx_mask
    put32(&mut st, 0x04, m.blksize as u32); // stx_blksize
    put32(&mut st, 0x10, m.nlink as u32); // stx_nlink
    put32(&mut st, 0x14, m.uid); // stx_uid
    put32(&mut st, 0x18, m.gid); // stx_gid
    st[0x1c..0x1e].copy_from_slice(&(m.mode as u16).to_le_bytes()); // stx_mode
    put64(&mut st, 0x20, ino); // stx_ino
    put64(&mut st, 0x28, m.size); // stx_size
    put64(&mut st, 0x30, m.blocks); // stx_blocks
    // 時刻。statx_timestamp は {i64 sec, u32 nsec, u32 pad} の 16B。
    // 並びは atime/btime/ctime/mtime で btime は 0 のまま残す。
    for (off, sec, nsec) in [
        (0x40usize, m.atime, m.atime_nsec),
        (0x60, m.ctime, m.ctime_nsec),
        (0x70, m.mtime, m.mtime_nsec),
    ] {
        st[off..off + 8].copy_from_slice(&sec.to_le_bytes());
        st[off + 8..off + 12].copy_from_slice(&(nsec as u32).to_le_bytes());
    }
    put32(&mut st, 0x80, (m.rdev >> 8) as u32); // stx_rdev_major は近似
    put32(&mut st, 0x84, (m.rdev & 0xff) as u32);
    put32(&mut st, 0x88, (m.dev >> 8) as u32); // stx_dev_major も近似
    put32(&mut st, 0x8c, (m.dev & 0xff) as u32);
    env.backend.mem.write(VirtAddr(buf), &st).is_ok()
}

pub fn sys_statx_impl(
    root: &str,
    cwd: &str,
    exe_path: &str,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let _dirfd = get64(env, cx.r_a);
    let path_addr = get64(env, cx.r_b);
    let flags = get64(env, cx.r_c);
    let buf = get64(env, cx.r_e);
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let path = match resolve_guest_path(root, cwd, &path) {
        Some(p) => guest_exe_redirect(exe_path, &p).unwrap_or(p),
        None => {
            set64(env, Gpr(0), cx.neg(EPERM));
            return Some(TrapOutcome::Handled);
        }
    };
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    let m = match if flags & AT_SYMLINK_NOFOLLOW != 0 {
        polyisa_host::lstat(&path)
    } else {
        polyisa_host::stat(&path)
    } {
        Ok(m) => m,
        Err(e) => {
            let no = match e.kind() {
                std::io::ErrorKind::NotFound => ENOENT,
                std::io::ErrorKind::PermissionDenied => EACCES,
                _ => EINVAL,
            };
            set64(env, Gpr(0), cx.neg(no));
            return Some(TrapOutcome::Handled);
        }
    };
    if !statx_fill_buf(env, buf, &m, path_ino(&path)) {
        return Some(TrapOutcome::Unimplemented);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
/// fstat(fd, struct stat *)。x86-64 struct stat (144B) を書く。
/// レイアウトは musl/glibc 共通のカーネル ABI 由来である。
/// ホスト依存の詳細は std の可搬 API だけでは取れないため、
/// 種別 (st_mode) と大きさ (st_size) のみ実値を入れ、残りは 0 とする。
/// Ref: SRC-LINUX (7.3).
pub fn sys_fstat(
    fds: &FdTable,
    std: Option<&std::fs::File>,
    std_paths: &[Option<String>; 3],
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let fd = get64(env, cx.r_a) as u32;
    let stat_addr = get64(env, cx.r_b);
    let meta: std::io::Result<std::fs::Metadata> = if fd < 3 {
        // 付け替えた標準 fd はファイルのメタデータを返す。
        match std {
            Some(f) => f.metadata(),
            None => std::fs::metadata(format!("/proc/self/fd/{fd}")),
        }
    } else {
        match fds.file(fd) {
            Some(f) => f.metadata(),
            None => {
                // ホストファイルでない対象（パイプ・ペアソケットなど）は
                // 種別に応じた合成 stat を返す。jobserver クレートは
                // fstat で FIFO かどうかを確かめるので、EBADF ではなく
                // 正しい種別を返す必要がある。
                use polyisa_kernel::FdTarget;
                let mode: Option<u32> = match fds.target(fd) {
                    Some(FdTarget::PipeEnd { .. }) => Some(0o010000 | 0o600),
                    Some(FdTarget::PairSock { .. }) => Some(0o140000 | 0o777),
                    #[cfg(unix)]
                    Some(FdTarget::HostSock(_)) => Some(0o140000 | 0o777),
                    Some(_) => Some(0o100000 | 0o600),
                    None => None,
                };
                match mode {
                    Some(mode) => {
                        let st = synth_stat(fd, mode, cx.is64);
                        if env.backend.mem.write(VirtAddr(stat_addr), &st).is_err() {
                            return Some(TrapOutcome::Unimplemented);
                        }
                        set64(env, Gpr(0), 0);
                        return Some(TrapOutcome::Handled);
                    }
                    None => {
                        set64(env, Gpr(0), cx.neg(EBADF));
                        return Some(TrapOutcome::Handled);
                    }
                }
            }
        }
    };
    let m = match meta {
        Ok(m) => m,
        Err(_) => {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        }
    };
    let ino = if fd < 3 {
        std_paths
            .get(fd as usize)
            .and_then(|p| p.as_deref())
            .map(path_ino)
    } else {
        fds.path_of(fd).map(path_ino)
    }
    .unwrap_or(u64::from(fd) | 1);
    let st = stat_buf(&m, ino, cx.is64);
    if env.backend.mem.write(VirtAddr(stat_addr), &st).is_err() {
        return Some(TrapOutcome::Unimplemented);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub fn dir_cursor(dir_pos: &[(u32, usize)], fd: u32) -> usize {
    dir_pos
        .iter()
        .find(|(id, _)| *id == fd)
        .map(|(_, n)| *n)
        .unwrap_or(0)
}
pub fn set_dir_cursor(dir_pos: &mut Vec<(u32, usize)>, fd: u32, next: usize) {
    if let Some(slot) = dir_pos.iter_mut().find(|(id, _)| *id == fd) {
        slot.1 = next;
    } else {
        dir_pos.push((fd, next));
    }
}
pub fn sys_fallocate(
    fds: &mut FdTable,
    std: Option<&mut std::fs::File>,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // fallocate(fd, mode, offset, len)。長さを offset+len まで伸ばす。
    // mode が 0 以外（穴あけ等）は EOPNOTSUPP。
    let fd = get64(env, cx.r_a) as u32;
    let mode = get64(env, cx.r_b);
    let offset = get64(env, cx.r_c);
    let len = get64(env, cx.r_d);
    const EOPNOTSUPP: u32 = 95;
    if mode != 0 {
        set64(env, Gpr(0), cx.neg(EOPNOTSUPP));
        return Some(TrapOutcome::Handled);
    }
    let Some(end) = offset.checked_add(len) else {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    };
    let file = if fd < 3 { std } else { fds.file_mut(fd) };
    let Some(file) = file else {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    };
    let cur = match file.metadata() {
        Ok(m) => m.len(),
        Err(_) => {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        }
    };
    if end > cur {
        if file.set_len(end).is_err() {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        if end > 0 {
            use std::io::{Seek, Write};
            if file.seek(std::io::SeekFrom::Start(end - 1)).is_err()
                || file.write_all(&[0]).is_err()
            {
                set64(env, Gpr(0), cx.neg(EINVAL));
                return Some(TrapOutcome::Handled);
            }
        }
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn sys_ftruncate(
    fds: &mut FdTable,
    std: Option<&mut std::fs::File>,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // ftruncate(fd, length)。truncate -s で使う。ホストの set_len に直結する。
    let fd = get64(env, cx.r_a) as u32;
    let len = get64(env, cx.r_b);
    let file = if fd < 3 { std } else { fds.file_mut(fd) };
    let Some(file) = file else {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    };
    Some(match file.set_len(len) {
        Ok(()) => {
            set64(env, Gpr(0), 0);
            TrapOutcome::Handled
        }
        Err(e) if e.raw_os_error() == Some(EBADF as i32) => {
            set64(env, Gpr(0), cx.neg(EBADF));
            TrapOutcome::Handled
        }
        Err(e) => {
            let no = match e.kind() {
                std::io::ErrorKind::NotFound => ENOENT,
                std::io::ErrorKind::PermissionDenied => EACCES,
                _ => EINVAL,
            };
            set64(env, Gpr(0), cx.neg(no));
            TrapOutcome::Handled
        }
    })
}
pub fn sys_lseek(
    fds: &mut FdTable,
    std: Option<&mut std::fs::File>,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // lseek(fd, offset, whence)。opened fd の位置を動かし、新位置を返す。
    // Ref: SRC-LINUX (7.3).
    use std::io::Seek;
    let fd = get64(env, cx.r_a) as u32;
    let offset = get64(env, cx.r_b) as i64;
    let whence = get64(env, cx.r_c) as u32;
    let file = if fd < 3 { std } else { fds.file_mut(fd) };
    let Some(file) = file else {
        // ファイル以外の対象（memfd 等）は fd 表の seek へ。
        if fd >= 3 && fds.target(fd).is_some() {
            match fds.seek(fd, offset, whence) {
                polyisa_kernel::FdSeek::Pos(p) => set64(env, Gpr(0), p),
                polyisa_kernel::FdSeek::Pipe => set64(env, Gpr(0), cx.neg(ESPIPE)),
                polyisa_kernel::FdSeek::Inval => set64(env, Gpr(0), cx.neg(EINVAL)),
                polyisa_kernel::FdSeek::Host(_) => set64(env, Gpr(0), cx.neg(EIO)),
            }
        } else {
            set64(env, Gpr(0), cx.neg(EBADF));
        }
        return Some(TrapOutcome::Handled);
    };
    let pos = match whence {
        0 => std::io::SeekFrom::Start(offset as u64),
        1 => std::io::SeekFrom::Current(offset),
        2 => std::io::SeekFrom::End(offset),
        _ => {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
    };
    match file.seek(pos) {
        Ok(n) => set64(env, Gpr(0), n),
        Err(_) => set64(env, Gpr(0), cx.neg(EINVAL)),
    }
    Some(TrapOutcome::Handled)
}
/// _llseek(fd, offset_hi, offset_lo, result*, whence)。i386 の 64 ビットシーク。
/// 成功時は result に 8 バイトを書き、戻り値は 0。fd 3 未満は標準入出力の付け替え先を見る。
pub fn sys_llseek(
    fds: &mut FdTable,
    std: Option<&mut std::fs::File>,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    use std::io::Seek;
    let fd = get64(env, cx.r_a) as u32;
    let off = (get64(env, cx.r_b) << 32) | get64(env, cx.r_c);
    let res = get64(env, cx.r_d);
    let whence = get64(env, cx.r_e) as u32;
    let file = if fd < 3 { std } else { fds.file_mut(fd) };
    let Some(file) = file else {
        // ファイル以外の対象（memfd 等）は fd 表の seek へ。
        if fd >= 3 && fds.target(fd).is_some() {
            match fds.seek(fd, off as i64, whence) {
                polyisa_kernel::FdSeek::Pos(n) => {
                    if env
                        .backend
                        .mem
                        .write(VirtAddr(res), &n.to_le_bytes())
                        .is_err()
                    {
                        set64(env, Gpr(0), cx.neg(EFAULT));
                    } else {
                        set64(env, Gpr(0), 0);
                    }
                }
                polyisa_kernel::FdSeek::Pipe => set64(env, Gpr(0), cx.neg(ESPIPE)),
                polyisa_kernel::FdSeek::Inval => set64(env, Gpr(0), cx.neg(EINVAL)),
                polyisa_kernel::FdSeek::Host(_) => set64(env, Gpr(0), cx.neg(EIO)),
            }
        } else {
            set64(env, Gpr(0), cx.neg(EBADF));
        }
        return Some(TrapOutcome::Handled);
    };
    let pos = match whence {
        0 => std::io::SeekFrom::Start(off),
        1 => std::io::SeekFrom::Current(off as i64),
        2 => std::io::SeekFrom::End(off as i64),
        _ => {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
    };
    match file.seek(pos) {
        Ok(n) => {
            if env
                .backend
                .mem
                .write(VirtAddr(res), &n.to_le_bytes())
                .is_err()
            {
                set64(env, Gpr(0), cx.neg(EFAULT));
            } else {
                set64(env, Gpr(0), 0);
            }
        }
        Err(_) => set64(env, Gpr(0), cx.neg(EINVAL)),
    }
    Some(TrapOutcome::Handled)
}
pub fn sys_fchdir(
    fds: &FdTable,
    std_paths: &[Option<String>; 3],
    cwd: &mut String,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // fchdir(fd)。覚えたパスがディレクトリなら cwd にする。envdir が使う。
    // Ref: SRC-LINUX (7.3).
    let fd = get64(env, cx.r_a) as u32;
    let path = if fd < 3 {
        std_paths.get(fd as usize).and_then(|p| p.as_deref())
    } else {
        fds.path_of(fd)
    };
    let Some(path) = path.map(str::to_owned) else {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    };
    let errno = match std::fs::metadata(&path) {
        Ok(meta) if meta.is_dir() => {
            cwd.clear();
            cwd.push_str(&path);
            set64(env, Gpr(0), 0);
            return Some(TrapOutcome::Handled);
        }
        Ok(_) => ENOTDIR,
        Err(err) => match err.kind() {
            std::io::ErrorKind::NotFound => ENOENT,
            std::io::ErrorKind::PermissionDenied => EACCES,
            _ => ENOENT,
        },
    };
    set64(env, Gpr(0), cx.neg(errno));
    Some(TrapOutcome::Handled)
}
pub fn sys_getdents64(
    fds: &FdTable,
    std_paths: &[Option<String>; 3],
    dir_pos: &mut Vec<(u32, usize)>,
    dir_done: &mut Vec<u32>,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // getdents64(fd, dirp, count)。ホストのディレクトリ列挙を
    // linux_dirent64 形式で書く。入り切った分だけ返し、残りは次の呼び出しに残す。
    // 1 件も入らなければ EINVAL で、読み位置は進めない。最後まで読んだあとは 0 を返す。
    // d_ino は 0、d_off は累積オフセット、種別は dir/file/link のみ判別する。
    // Ref: SRC-LINUX (7.3).
    let fd = get64(env, cx.r_a) as u32;
    let dirp = get64(env, cx.r_b);
    let count = get64(env, cx.r_c);
    if dir_done.contains(&fd) {
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    // opened fd のみ受け付ける。stdin/stdout (0-2) は、パスを覚えていなければ EBADF。
    // ゲスト fd を /proc/self/fd のホスト fd とみなすと、別の記述子を開く。
    let dir_path = if fd < 3 {
        std_paths.get(fd as usize).and_then(|p| p.as_deref())
    } else {
        fds.path_of(fd)
    };
    let Some(dir_path) = dir_path.map(std::path::PathBuf::from) else {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    };
    let rd = match std::fs::read_dir(&dir_path) {
        Ok(rd) => rd,
        Err(e) => {
            let no = match e.kind() {
                std::io::ErrorKind::NotFound => ENOENT,
                std::io::ErrorKind::PermissionDenied => EACCES,
                _ => EINVAL,
            };
            set64(env, Gpr(0), cx.neg(no));
            return Some(TrapOutcome::Handled);
        }
    };
    // "." と ".." を先頭に置く（カーネルと同様）。
    let mut names: Vec<(Vec<u8>, u8)> = vec![(b".".to_vec(), 4), (b"..".to_vec(), 4)];
    let proc_root = dir_path == std::path::Path::new("/proc");
    let proc_one_task = dir_path == std::path::Path::new("/proc/1/task")
        || dir_path == std::path::Path::new("/proc/self/task");
    let scsi_devices = dir_path == std::path::Path::new("/sys/bus/scsi/devices")
        || dir_path == std::path::Path::new("/sys/bus/scsi/devices/.");
    if proc_root {
        // ホストの PID は隠す。ps/top の期待値を固定するため pid 1 と self だけ返す。
        names.push((b"1".to_vec(), 4));
        names.push((b"self".to_vec(), 10));
        names.push((b"diskstats".to_vec(), 8));
        names.push((b"loadavg".to_vec(), 8));
        names.push((b"meminfo".to_vec(), 8));
        names.push((b"stat".to_vec(), 8));
        names.push((b"uptime".to_vec(), 8));
    } else if proc_one_task {
        names.push((b"1".to_vec(), 4));
    } else if scsi_devices {
        names.push((b"0:0:0:0".to_vec(), 4));
    } else {
        for ent in rd.flatten() {
            let name = ent
                .file_name()
                .into_string()
                .unwrap_or_default()
                .into_bytes();
            if name.is_empty() {
                continue;
            }
            let ty = ent
                .file_type()
                .map(|t| {
                    if t.is_dir() {
                        4u8
                    } else if t.is_symlink() {
                        10u8
                    } else {
                        8u8
                    }
                })
                .unwrap_or(0);
            names.push((name, ty));
        }
    }
    // 名前順に並べ替えて決定的にする（カーネルの順序は不定だが、ls は自前で整列する）。
    names[2..].sort_by(|a, b| a.0.cmp(&b.0));
    let start = dir_cursor(dir_pos, fd);
    if start >= names.len() {
        if !dir_done.contains(&fd) {
            dir_done.push(fd);
        }
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    let mut out = Vec::new();
    let mut off = 0u64;
    let mut taken = 0usize;
    for (name, ty) in names.iter().skip(start) {
        let reclen = ((19 + name.len() + 1) as u64).next_multiple_of(8);
        if out.len() as u64 + reclen > count {
            break;
        }
        off += reclen;
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&(reclen as u16).to_le_bytes());
        out.push(*ty);
        out.extend_from_slice(name);
        out.push(0);
        while !(out.len() as u64).is_multiple_of(8) {
            out.push(0);
        }
        taken += 1;
    }
    if taken == 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if env.backend.mem.write(VirtAddr(dirp), &out).is_err() {
        return Some(TrapOutcome::Unimplemented);
    }
    let next = start + taken;
    if next >= names.len() {
        dir_done.push(fd);
        dir_pos.retain(|(id, _)| *id != fd);
    } else {
        set_dir_cursor(dir_pos, fd, next);
    }
    set64(env, Gpr(0), out.len() as u64);
    Some(TrapOutcome::Handled)
}

pub fn sys_inotify_init(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_inotify_init1(env, cx)
}
pub fn sys_fsync(valid: bool, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // fsync(fd)。ホストへは流さず、開いている fd なら 0。
    // Ref: SRC-LINUX (7.3).
    if !valid {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub fn sys_fcntl(valid: bool, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // fcntl(fd, cmd, ...)。接続中・付け替え中の標準 fd と opened fd に対して 0 を返す。
    // printf の stdout 設定などで呼ばれる。複製やロックは行わない。
    if !valid {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub fn sys_fdatasync(valid: bool, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // fdatasync(fd)。shred が毎回呼ぶ。実体は fsync と同じ。
    sys_fsync(valid, env, cx)
}
