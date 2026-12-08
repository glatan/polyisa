// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux のファイルシステム・パス操作系システムコール（無状態ハンドラ）。
//!
//! パス解決・権限・リンク・ディレクトリ操作・属性設定・inotify スタブを扱う実装である。

use super::*;
use crate::TrapOutcome;
use polyisa_engine::bare::BareEnv;
use polyisa_kernel::FdTable;
use polyisa_mem::VirtAddr;

fn chmod_errno(e: &std::io::Error) -> u32 {
    match e.kind() {
        std::io::ErrorKind::NotFound => ENOENT,
        std::io::ErrorKind::PermissionDenied => EACCES,
        _ => e.raw_os_error().map(|n| n as u32).unwrap_or(EIO),
    }
}

fn chmod_host(env: &mut BareEnv, cx: &SysCtx, host: &str, mode: u32) -> Option<TrapOutcome> {
    match polyisa_host::chmod(host, mode) {
        Ok(()) => set64(env, Gpr(0), 0),
        Err(e) => set64(env, Gpr(0), cx.neg(chmod_errno(&e))),
    }
    Some(TrapOutcome::Handled)
}

pub fn sys_chmod_impl(
    root: &str,
    cwd: &str,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let (path_addr, mode) = (get64(env, cx.r_a), get64(env, cx.r_b));
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
    };
    let Some(host) = resolve_guest_path(root, cwd, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    chmod_host(env, cx, &host, mode as u32)
}

pub fn sys_fchmodat_impl(
    root: &str,
    cwd: &str,
    fds_path: &dyn Fn(u32) -> Option<String>,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let (dirfd, path_addr, mode) = (get64(env, cx.r_a), get64(env, cx.r_b), get64(env, cx.r_c));
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
    };
    let base = if cx.is_at_fdcwd(dirfd) {
        cwd.to_string()
    } else {
        match fds_path(dirfd as u32) {
            Some(p) => p,
            None => {
                set64(env, Gpr(0), cx.neg(EBADF));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    let Some(host) = resolve_guest_path(root, &base, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    chmod_host(env, cx, &host, mode as u32)
}

pub fn sys_fchmod_impl(
    fds_path: &dyn Fn(u32) -> Option<String>,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let (fd, mode) = (get64(env, cx.r_a), get64(env, cx.r_b));
    let Some(host) = fds_path(fd as u32) else {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    };
    chmod_host(env, cx, &host, mode as u32)
}

pub fn sys_chown(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_fchown(env, cx)
}

pub fn sys_lchown(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_fchown(env, cx)
}

pub fn sys_fchown(env: &mut BareEnv, _cx: &SysCtx) -> Option<TrapOutcome> {
    // chown/lchown/fchown。所有者変更を無視して 0 を返す。
    // tar の展開が chown を呼ぶ。dos2unix は fchown で所有者を戻す。
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub fn sys_chroot(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // chroot(path)。ルートは移さず EPERM。サンドボックスのホストと同じ。
    let _ = get64(env, cx.r_a);
    set64(env, Gpr(0), cx.neg(EPERM));
    Some(TrapOutcome::Handled)
}

pub fn sys_sync(env: &mut BareEnv, _cx: &SysCtx) -> Option<TrapOutcome> {
    // sync()。ゲストの書き込みは既にホストのファイルへ届いている。dirty な頁は持たない。
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

// ゲストパス解決は feature 非依存のため `guest_path` が正本。
// 既存の呼び出し経路（crate::x86::*）のため再エクスポートする。
pub use crate::guest_path::{join_guest_path, resolve_guest_path};
pub fn sys_access(root: &str, cwd: &str, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // access(path, mode)。存在確認のみ行い、存在すれば 0 を返す。
    // X_OK 等の実行権限の厳密判定はしない（試作の割り切り）。
    let path_addr = get64(env, cx.r_a);
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let Some(path) = resolve_guest_path(root, cwd, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    Some(match std::fs::metadata(&path) {
        Ok(_) => {
            set64(env, Gpr(0), 0);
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
pub fn sys_faccessat(root: &str, cwd: &str, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // faccessat(dirfd, path, mode)。AT_FDCWD のみ、存在確認のみ行う。
    let (_dirfd, path_addr) = if cx.is64 {
        (get64(env, Gpr(7)), get64(env, Gpr(6)))
    } else {
        (
            u64::from(env.backend.get(Gpr(3).state())),
            u64::from(env.backend.get(Gpr(1).state())),
        )
    };
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let Some(path) = resolve_guest_path(root, cwd, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    Some(match std::fs::metadata(&path) {
        Ok(_) => {
            set64(env, Gpr(0), 0);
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
pub fn sys_link(root: &str, cwd: &str, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // link(oldpath, newpath)。ハードリンク。busybox の `link` が使う。
    let old_addr = get64(env, cx.r_a);
    let new_addr = get64(env, cx.r_b);
    let old_path = match guest_c_string(env, old_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let new_path = match guest_c_string(env, new_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let Some(old_path) = resolve_guest_path(root, cwd, &old_path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    let Some(new_path) = resolve_guest_path(root, cwd, &new_path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    Some(match std::fs::hard_link(&old_path, &new_path) {
        Ok(()) => {
            set64(env, Gpr(0), 0);
            TrapOutcome::Handled
        }
        Err(e) => {
            let no = match e.kind() {
                std::io::ErrorKind::NotFound => ENOENT,
                std::io::ErrorKind::AlreadyExists => 17,
                std::io::ErrorKind::PermissionDenied => EACCES,
                _ => EINVAL,
            };
            set64(env, Gpr(0), cx.neg(no));
            TrapOutcome::Handled
        }
    })
}
pub fn sys_rename(root: &str, cwd: &str, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // rename(oldpath, newpath)。ホストの rename に直結する。
    let old_addr = get64(env, cx.r_a);
    let new_addr = get64(env, cx.r_b);
    let old_path = match guest_c_string(env, old_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let new_path = match guest_c_string(env, new_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let Some(old_path) = resolve_guest_path(root, cwd, &old_path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    let Some(new_path) = resolve_guest_path(root, cwd, &new_path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    Some(match std::fs::rename(&old_path, &new_path) {
        Ok(()) => {
            set64(env, Gpr(0), 0);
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
pub fn sys_rmdir(root: &str, cwd: &str, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // rmdir(path)。ホストの remove_dir に直結する。
    let path_addr = get64(env, cx.r_a);
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let Some(path) = resolve_guest_path(root, cwd, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    Some(match std::fs::remove_dir(&path) {
        Ok(()) => {
            set64(env, Gpr(0), 0);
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
pub fn sys_unlink(root: &str, cwd: &str, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // unlink(path)。chdir 後の相対パスは作業ディレクトリから外す。
    let path_addr = get64(env, cx.r_a);
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let Some(path) = resolve_guest_path(root, cwd, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    Some(match std::fs::remove_file(&path) {
        Ok(()) => {
            set64(env, Gpr(0), 0);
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
pub fn sys_mkdir(root: &str, cwd: &str, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // mkdir(path, mode)。chdir 後の相対パスは作業ディレクトリから作る。
    let path_addr = get64(env, cx.r_a);
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let Some(path) = resolve_guest_path(root, cwd, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    Some(match std::fs::create_dir(&path) {
        Ok(()) => {
            set64(env, Gpr(0), 0);
            TrapOutcome::Handled
        }
        Err(e) => {
            let no = match e.kind() {
                std::io::ErrorKind::NotFound => ENOENT,
                std::io::ErrorKind::AlreadyExists => 17,
                std::io::ErrorKind::PermissionDenied => EACCES,
                _ => EINVAL,
            };
            set64(env, Gpr(0), cx.neg(no));
            TrapOutcome::Handled
        }
    })
}
pub fn sys_mkdirat(root: &str, cwd: &str, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // mkdirat(dirfd, path, mode)。AT_FDCWD の相対パスは作業ディレクトリから作る。
    let (_dirfd, path_addr) = (get64(env, cx.r_a), get64(env, cx.r_b));
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let Some(path) = resolve_guest_path(root, cwd, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    Some(match std::fs::create_dir(&path) {
        Ok(()) => {
            set64(env, Gpr(0), 0);
            TrapOutcome::Handled
        }
        Err(e) => {
            let no = match e.kind() {
                std::io::ErrorKind::NotFound => ENOENT,
                std::io::ErrorKind::AlreadyExists => 17,
                std::io::ErrorKind::PermissionDenied => EACCES,
                _ => EINVAL,
            };
            set64(env, Gpr(0), cx.neg(no));
            TrapOutcome::Handled
        }
    })
}
pub fn sys_mknod(
    root: &str,
    cwd: &str,
    umask: u32,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // mknod(path, mode, dev)。名前付きパイプだけ作る。デバイスノードは EPERM。
    // このクレートは unsafe を使わないので、ホストの mkfifo に委譲する。
    let path_addr = get64(env, cx.r_a);
    let mode = get64(env, cx.r_b) as u32;
    const S_IFMT: u32 = 0o170000;
    const S_IFIFO: u32 = 0o010000;
    if mode & S_IFMT != S_IFIFO {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    }
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let Some(path) = resolve_guest_path(root, cwd, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    mknod_spawn(&path, mode, umask, env, cx)
}

/// 解決済みパスに FIFO を作る共通部。mknod/mknodat が共有する。
fn mknod_spawn(
    path: &str,
    mode: u32,
    umask: u32,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let perm = (mode & 0o777) & !umask;
    let status = std::process::Command::new("mkfifo")
        .arg("-m")
        .arg(format!("{perm:03o}"))
        .arg(path)
        .status();
    let no = match status {
        Ok(st) if st.success() => {
            set64(env, Gpr(0), 0);
            return Some(TrapOutcome::Handled);
        }
        Ok(_) if std::fs::metadata(path).is_ok() => 17,
        Ok(_)
            if std::fs::metadata(
                std::path::Path::new(path)
                    .parent()
                    .unwrap_or(std::path::Path::new(".")),
            )
            .is_err() =>
        {
            ENOENT
        }
        _ => EACCES,
    };
    set64(env, Gpr(0), cx.neg(no));
    Some(TrapOutcome::Handled)
}

pub fn sys_mknodat(
    root: &str,
    cwd: &str,
    umask: u32,
    fds: &FdTable,
    std_paths: &[Option<String>; 3],
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // mknodat(dirfd, path, mode, dev)。mknod と同じく FIFO だけ作る。
    // 現行の libc は mkfifo/mknod を mknodat で出すのでこちらが主経路。
    let (dirfd, path_addr, mode, dev) = if cx.is64 {
        (
            get64(env, cx.r_a),
            get64(env, cx.r_b),
            get64(env, cx.r_c) as u32,
            get64(env, cx.r_d),
        )
    } else {
        (
            u64::from(env.backend.get(Gpr(3).state())),
            u64::from(env.backend.get(Gpr(1).state())),
            env.backend.get(Gpr(2).state()),
            u64::from(env.backend.get(Gpr(6).state())),
        )
    };
    // カーネルの may_mknod どおり REG/CHR/BLK/FIFO/SOCK を許し、
    // DIR は EPERM、それ以外の型は EINVAL。FIFO 専用だった近似を
    // 直す（入れ子で parisc 等の mknod 単体テストが SOCK を作る）。
    const S_IFMT: u32 = 0o170000;
    const S_IFIFO: u32 = 0o010000;
    const S_IFSOCK: u32 = 0o140000;
    const S_IFDIR: u32 = 0o040000;
    const S_IFREG: u32 = 0o100000;
    let ty = mode & S_IFMT;
    match ty {
        0 | S_IFREG | S_IFSOCK | S_IFIFO | 0o020000 | 0o060000 => {}
        S_IFDIR => {
            set64(env, Gpr(0), cx.neg(EPERM));
            return Some(TrapOutcome::Handled);
        }
        _ => {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
    }
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    // dirfd の基点は unlinkat と同じ規則（cwd・std_paths・fd の記憶パス）。
    let base = if cx.is_at_fdcwd(dirfd) {
        cwd.to_string()
    } else if dirfd < 3 {
        match std_paths.get(dirfd as usize).and_then(|p| p.as_ref()) {
            Some(p) => p.clone(),
            None => {
                set64(env, Gpr(0), cx.neg(EBADF));
                return Some(TrapOutcome::Handled);
            }
        }
    } else {
        match fds.path_of(dirfd as u32) {
            Some(p) => p.to_string(),
            None => {
                set64(env, Gpr(0), cx.neg(EBADF));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    let Some(path) = resolve_guest_path(root, &base, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    // FIFO/SOCK はホストの mknod で実ノードを作る。REG/CHR/BLK は
    // 非 root ホストで作れないとき通常ファイルを置く近似
    // (parisc 層と同じ規則)。mode 0 は S_IFREG として扱う。errno は
    // ホスト Linux とゲスト x86 で同じ番号なのでそのまま通す。
    let he = |e: &std::io::Error| e.raw_os_error().map(|n| n as u32).unwrap_or(EACCES);
    let perm = mode & 0o7777 & !umask;
    if ty == S_IFIFO || ty == S_IFSOCK {
        let r = polyisa_host::mknod(&path, ty | perm, dev);
        let no = match r {
            Ok(()) => 0,
            Err(e) => he(&e),
        };
        set64(env, Gpr(0), cx.neg(no));
        return Some(TrapOutcome::Handled);
    }
    let ty2 = if ty == 0 { S_IFREG } else { ty };
    let no = match polyisa_host::mknod(&path, ty2 | perm, dev) {
        Ok(()) => 0,
        Err(_) => match std::fs::File::create(&path) {
            Ok(_) => 0,
            Err(e) => he(&e),
        },
    };
    set64(env, Gpr(0), cx.neg(no));
    Some(TrapOutcome::Handled)
}
pub fn sys_utimensat(
    root: &str,
    cwd: &str,
    fds: &FdTable,
    std_paths: &[Option<String>; 3],
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // utimensat(dirfd, path, times, flags)。カーネルの do_utimes どおり
    // times を先に検査し、path==NULL かつ dirfd!=AT_FDCWD は fd 経路
    // （flags!=0 は EINVAL）、それ以外は path 経路で
    // AT_SYMLINK_NOFOLLOW/AT_EMPTY_PATH のみ受理する。負の tv_sec は
    // pre-epoch として受理する（nsec_valid は nsec だけを見る）。
    // Ref: fs/utimes.c do_utimes/nsec_valid。
    const UTIME_NOW: u64 = (1 << 30) - 1;
    const UTIME_OMIT: u64 = (1 << 30) - 2;
    let (dirfd, path_addr, times_addr, flags) = if cx.is64 {
        (
            get64(env, Gpr(7)),
            get64(env, Gpr(6)),
            get64(env, Gpr(2)),
            get64(env, cx.r_d),
        )
    } else {
        (
            u64::from(env.backend.get(Gpr(3).state())),
            u64::from(env.backend.get(Gpr(1).state())),
            u64::from(env.backend.get(Gpr(2).state())),
            u64::from(env.backend.get(Gpr(6).state())),
        )
    };
    // timespec を読む。64bit は {i64,i64} stride16、32bit は
    // {i32,i32} stride 8。nsec は [0,1e9) か UTIME_NOW/OMIT だけ。
    let acc = data_access();
    let read_ts = |a: u64| -> Result<Option<(i64, i64)>, u32> {
        let (sec, nsec) = if cx.is64 {
            let mut b8 = [0u8; 16];
            if env.backend.mem.read(VirtAddr(a), &mut b8, acc).is_err() {
                return Err(EFAULT);
            }
            (
                i64::from_le_bytes(b8[0..8].try_into().unwrap()),
                u64::from_le_bytes(b8[8..16].try_into().unwrap()),
            )
        } else {
            let mut b8 = [0u8; 8];
            if env.backend.mem.read(VirtAddr(a), &mut b8, acc).is_err() {
                return Err(EFAULT);
            }
            (
                i64::from(i32::from_le_bytes(b8[0..4].try_into().unwrap())),
                u64::from(u32::from_le_bytes(b8[4..8].try_into().unwrap())),
            )
        };
        match nsec {
            UTIME_NOW | UTIME_OMIT => Ok(Some((sec, nsec as i64))),
            n if n < 1_000_000_000 => Ok(Some((sec, n as i64))),
            _ => Err(EINVAL),
        }
    };
    let (mut atime, mut mtime) = (None, None);
    if times_addr != 0 {
        atime = match read_ts(times_addr) {
            Ok(t) => t,
            Err(no) => {
                set64(env, Gpr(0), cx.neg(no));
                return Some(TrapOutcome::Handled);
            }
        };
        let stride = if cx.is64 { 16 } else { 8 };
        mtime = match read_ts(times_addr + stride) {
            Ok(t) => t,
            Err(no) => {
                set64(env, Gpr(0), cx.neg(no));
                return Some(TrapOutcome::Handled);
            }
        };
    }
    // (sec,nsec) を host::utimes/lutimes の形に直す。UTIME_NOW は
    // 呼び出し時点の現在時刻、UTIME_OMIT は None（触らない）、
    // times==NULL は両方 UTIME_NOW と同じ意味になる。
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() as i64, i64::from(d.subsec_nanos())))
        .unwrap_or((0, 0));
    let conv = |t: Option<(i64, i64)>| -> Option<(i64, i64)> {
        match t {
            Some((_, n)) if n as u64 == UTIME_NOW => Some(now),
            Some((_, n)) if n as u64 == UTIME_OMIT => None,
            Some((s, n)) => Some((s, n)),
            None => None,
        }
    };
    let (at, mt) = if times_addr == 0 {
        (Some(now), Some(now))
    } else {
        (conv(atime), conv(mtime))
    };
    // fd 経路: path==NULL かつ dirfd!=AT_FDCWD。flags!=0 は EINVAL。
    if path_addr == 0 && !cx.is_at_fdcwd(dirfd) {
        if flags != 0 {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        let Some(host) = fds.path_of(dirfd as u32).map(|p| p.to_string()) else {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        };
        let r = polyisa_host::utimes(&host, at, mt);
        let no = match r {
            Ok(()) => 0,
            Err(e) => e.raw_os_error().map(|n| n as u32).unwrap_or(EIO),
        };
        set64(env, Gpr(0), cx.neg(no));
        return Some(TrapOutcome::Handled);
    }
    // path 経路: AT_SYMLINK_NOFOLLOW|AT_EMPTY_PATH のみ受理。
    const SYMLINK_NOFOLLOW: u64 = 0x100;
    const EMPTY_PATH: u64 = 0x1000;
    if flags & !(SYMLINK_NOFOLLOW | EMPTY_PATH) != 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
    };
    let base = if cx.is_at_fdcwd(dirfd) {
        cwd.to_string()
    } else if dirfd < 3 {
        match std_paths.get(dirfd as usize).and_then(|p| p.as_ref()) {
            Some(p) => p.clone(),
            None => {
                set64(env, Gpr(0), cx.neg(EBADF));
                return Some(TrapOutcome::Handled);
            }
        }
    } else {
        match fds.path_of(dirfd as u32) {
            Some(p) => p.to_string(),
            None => {
                set64(env, Gpr(0), cx.neg(EBADF));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    let Some(host) = resolve_guest_path(root, &base, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    let r = if flags & SYMLINK_NOFOLLOW != 0 {
        polyisa_host::lutimes(&host, at, mt)
    } else {
        polyisa_host::utimes(&host, at, mt)
    };
    let no = match r {
        Ok(()) => 0,
        Err(e) => e.raw_os_error().map(|n| n as u32).unwrap_or(EIO),
    };
    set64(env, Gpr(0), cx.neg(no));
    Some(TrapOutcome::Handled)
}

pub fn sys_fsetxattr(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // fsetxattr(fd, ...)。fd 経由でも属性は付けず EPERM。
    set64(env, Gpr(0), cx.neg(EPERM));
    Some(TrapOutcome::Handled)
}
pub fn path_ino(path: &str) -> u64 {
    let folded = fold_path(path);
    let mut h = 0xcbf29ce484222325u64;
    for b in folded.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h | 1
}
pub fn fold_path(path: &str) -> String {
    let abs = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if parts.pop().is_none() && !abs {
                parts.push("..");
            }
            continue;
        }
        parts.push(part);
    }
    if abs {
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}
pub fn guest_exe_redirect(exe_path: &str, path: &str) -> Option<String> {
    if path == "/proc/self/exe" && !exe_path.is_empty() {
        return Some(exe_path.to_string());
    }
    None
}
pub fn sys_mount(root: &str, cwd: &str, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // mount(source, target, ...)。実マウントはせず、無い道は ENOENT、有る道は EPERM。
    let src_addr = get64(env, cx.r_a);
    let tgt_addr = get64(env, cx.r_b);
    let src = match guest_c_string(env, src_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let tgt = match guest_c_string(env, tgt_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let Some(src_host) = resolve_guest_path(root, cwd, &src) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    let Some(tgt_host) = resolve_guest_path(root, cwd, &tgt) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    let err =
        if std::path::Path::new(&src_host).exists() && std::path::Path::new(&tgt_host).exists() {
            EPERM
        } else {
            ENOENT
        };
    set64(env, Gpr(0), cx.neg(err));
    Some(TrapOutcome::Handled)
}
pub fn sys_umount2(root: &str, cwd: &str, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // umount2(target, flags)。実アンマウントはせず、無い道は ENOENT、有る道は EPERM。
    let addr = get64(env, cx.r_a);
    let path = match guest_c_string(env, addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let Some(host) = resolve_guest_path(root, cwd, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    let err = if std::path::Path::new(&host).exists() {
        EPERM
    } else {
        ENOENT
    };
    set64(env, Gpr(0), cx.neg(err));
    Some(TrapOutcome::Handled)
}
pub fn sys_setxattr(root: &str, cwd: &str, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // setxattr(path, ...)。属性は付けず、無い道は ENOENT、有る道は EPERM。
    let addr = get64(env, cx.r_a);
    let path = match guest_c_string(env, addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let Some(host) = resolve_guest_path(root, cwd, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    let err = if std::path::Path::new(&host).exists() {
        EPERM
    } else {
        ENOENT
    };
    set64(env, Gpr(0), cx.neg(err));
    Some(TrapOutcome::Handled)
}
pub fn sys_chdir(
    root: &str,
    cwd: &mut String,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let path_addr = get64(env, cx.r_a);
    let Some(path) = guest_c_string(env, path_addr) else {
        return Some(TrapOutcome::Unimplemented);
    };
    if path.is_empty() {
        set64(env, Gpr(0), cx.neg(ENOENT));
        return Some(TrapOutcome::Handled);
    }
    let Some(host) = resolve_guest_path(root, cwd, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    let errno = match std::fs::metadata(&host) {
        Ok(meta) if meta.is_dir() => {
            cwd.clear();
            cwd.push_str(&host);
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
pub fn sys_getcwd(cwd: &str, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // getcwd(buf, size)。プロセスの作業ディレクトリを返し、NUL 込み長さを返す。
    let buf = get64(env, cx.r_a);
    let size = get64(env, cx.r_b);
    if buf == 0 || size == 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let bytes = cwd.as_bytes();
    let need = (bytes.len() as u64) + 1;
    if size < need {
        set64(env, Gpr(0), cx.neg(ERANGE));
        return Some(TrapOutcome::Handled);
    }
    if env
        .backend
        .mem
        .write(polyisa_mem::VirtAddr(buf), bytes)
        .is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    if env
        .backend
        .mem
        .write(polyisa_mem::VirtAddr(buf + bytes.len() as u64), &[0u8])
        .is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    set64(env, Gpr(0), need);
    Some(TrapOutcome::Handled)
}
pub fn sys_umask(umask: &mut u32, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // umask(mask)。旧マスクを返して更新する。mkdir -p の保存・復元で使う。
    // ホストの umask は触らない。
    let mask = get64(env, cx.r_a) as u32 & 0o777;
    let old = *umask;
    *umask = mask;
    set64(env, Gpr(0), u64::from(old));
    Some(TrapOutcome::Handled)
}
pub fn guest_readlink_target(
    root: &str,
    cwd: &str,
    exe_path: &str,
    fds: &FdTable,
    std_paths: &[Option<String>; 3],
    path: &str,
) -> Result<String, u32> {
    // /proc/self/exe はゲスト実行ファイルのホストパスへ読み替える。
    if path == "/proc/self/exe" && !exe_path.is_empty() {
        return Ok(exe_path.to_string());
    }
    // musl の realpath は開いた fd を /proc/self/fd/N の readlink で読む。
    // ホストの同じ番号は別物なので、開いたときに覚えたパスを返す。
    // 標準 fd は付け替え先のパスを見る。
    if let Some(rest) = path.strip_prefix("/proc/self/fd/")
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
        && let Ok(fd) = rest.parse::<u32>()
    {
        let found = if fd < 3 {
            std_paths.get(fd as usize).and_then(|p| p.as_deref())
        } else {
            fds.path_of(fd)
        };
        return match found {
            Some(p) => Ok(p.to_string()),
            None => Err(ENOENT),
        };
    }
    // それ以外のパスはゲストルート配下で解決する。はみ出しは EPERM。
    let path = match resolve_guest_path(root, cwd, path) {
        Some(p) => p,
        None => return Err(EPERM),
    };
    match std::fs::read_link(&path) {
        Ok(p) => Ok(p.into_os_string().into_string().unwrap_or_default()),
        Err(e) => Err(match e.kind() {
            std::io::ErrorKind::NotFound => ENOENT,
            std::io::ErrorKind::PermissionDenied => EACCES,
            _ => EINVAL,
        }),
    }
}
pub fn sys_readlink(
    root: &str,
    cwd: &str,
    exe_path: &str,
    fds: &FdTable,
    std_paths: &[Option<String>; 3],
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // readlink(pathname, buf, bufsiz)。readlinkat から dirfd 検証を除いた形。
    let (path_addr, buf, bufsiz) = if cx.is64 {
        (get64(env, Gpr(7)), get64(env, Gpr(6)), get64(env, Gpr(2)))
    } else {
        (
            u64::from(env.backend.get(Gpr(3).state())),
            u64::from(env.backend.get(Gpr(1).state())),
            u64::from(env.backend.get(Gpr(2).state())),
        )
    };
    if bufsiz == 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    const MAX_READLINK: u64 = 4096;
    if bufsiz > MAX_READLINK {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let target = match guest_readlink_target(root, cwd, exe_path, fds, std_paths, &path) {
        Ok(p) => p,
        Err(no) => {
            set64(env, Gpr(0), cx.neg(no));
            return Some(TrapOutcome::Handled);
        }
    };
    let bytes = target.as_bytes();
    let take = (bytes.len() as u64).min(bufsiz) as usize;
    if env
        .backend
        .mem
        .write(polyisa_mem::VirtAddr(buf), &bytes[..take])
        .is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    set64(env, Gpr(0), take as u64);
    Some(TrapOutcome::Handled)
}
pub fn sys_readlinkat(
    root: &str,
    cwd: &str,
    exe_path: &str,
    fds: &FdTable,
    std_paths: &[Option<String>; 3],
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // readlinkat(dirfd, pathname, buf, bufsiz)。AT_FDCWD+絶対パスのみ。
    // ホストの read_link に直結し、切詰めて返す（NUL 終端なし）。
    let (_dirfd, path_addr, buf, bufsiz) = if cx.is64 {
        (
            get64(env, Gpr(7)),
            get64(env, Gpr(6)),
            get64(env, Gpr(2)),
            get64(env, Gpr(10)),
        )
    } else {
        (
            u64::from(env.backend.get(Gpr(3).state())),
            u64::from(env.backend.get(Gpr(1).state())),
            u64::from(env.backend.get(Gpr(2).state())),
            u64::from(env.backend.get(Gpr(6).state())),
        )
    };
    if bufsiz == 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    // 拡張しすぎは失敗扱い。
    const MAX_READLINK: u64 = 4096;
    if bufsiz > MAX_READLINK {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // /proc/self/exe はゲスト実行ファイル自身を返す (ホスト exe ではない).
    // 空の exe_path (単体テスト) ではホストに直結する。
    let target = match guest_readlink_target(root, cwd, exe_path, fds, std_paths, &path) {
        Ok(p) => p,
        Err(no) => {
            set64(env, Gpr(0), cx.neg(no));
            return Some(TrapOutcome::Handled);
        }
    };
    let bytes = target.as_bytes();
    let take = (bytes.len() as u64).min(bufsiz) as usize;
    if env
        .backend
        .mem
        .write(polyisa_mem::VirtAddr(buf), &bytes[..take])
        .is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    set64(env, Gpr(0), take as u64);
    Some(TrapOutcome::Handled)
}
pub fn sys_unlinkat(
    root: &str,
    cwd: &str,
    fds: &FdTable,
    std_paths: &[Option<String>; 3],
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // unlinkat(dirfd, path, flags)。flags は 0/AT_REMOVEDIR(0x200)。
    // AT_FDCWD は作業ディレクトリ、開いたディレクトリは覚えたパスから外す。
    let (dirfd, path_addr, flags) = if cx.is64 {
        (get64(env, Gpr(7)), get64(env, Gpr(6)), get64(env, Gpr(2)))
    } else {
        (
            u64::from(env.backend.get(Gpr(3).state())),
            u64::from(env.backend.get(Gpr(1).state())),
            u64::from(env.backend.get(Gpr(2).state())),
        )
    };
    if flags & !0x200 != 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let base = if cx.is_at_fdcwd(dirfd) {
        cwd.to_string()
    } else if dirfd < 3 {
        match std_paths.get(dirfd as usize).and_then(|p| p.as_ref()) {
            Some(p) => p.clone(),
            None => {
                set64(env, Gpr(0), cx.neg(EBADF));
                return Some(TrapOutcome::Handled);
            }
        }
    } else {
        match fds.path_of(dirfd as u32) {
            Some(p) => p.to_string(),
            None => {
                set64(env, Gpr(0), cx.neg(EBADF));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    let Some(path) = resolve_guest_path(root, &base, &path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    let res = if flags & 0x200 != 0 {
        std::fs::remove_dir(&path)
    } else {
        std::fs::remove_file(&path)
    };
    Some(match res {
        Ok(()) => {
            set64(env, Gpr(0), 0);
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
pub fn sys_lsetxattr(root: &str, cwd: &str, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // lsetxattr(path, ...) は setxattr と同じ扱いにする。
    // シンボリックリンク自体への付与は区別しない（試作の割り切り...）。方針は呼び出し側と同じ。
    sys_setxattr(root, cwd, env, cx)
}

pub fn sys_inotify_init(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_inotify_init1(env, cx)
}

pub fn sys_inotify_init1(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // inotify。監視は持たず EPERM。inotifyd の失敗形合わせ。
    set64(env, Gpr(0), cx.neg(EPERM));
    Some(TrapOutcome::Handled)
}

pub fn sys_inotify_add_watch(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    set64(env, Gpr(0), cx.neg(EPERM));
    Some(TrapOutcome::Handled)
}
