// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux のファイルシステム・パス・stat・ディレクトリ操作系システムコール。
//!
//! getcwd/chdir・stat/statx/getdents64・lseek・リンク/属性/権限/マウント等を扱う実装である。

use super::*;
use crate::TrapOutcome;
use crate::x86::{
    EACCES, EBADF, EFAULT, EINVAL, ENOENT, EPERM, ESPIPE, SysCtx, get64, guest_c_string, set64,
};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::VirtAddr;

pub(super) fn sys_pivot_root(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_pivot_root(env, cx)
}

pub(super) fn sys_umount2(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_umount2(&root, &cwd, env, cx)
}

pub(super) fn sys_setxattr(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_setxattr(&root, &cwd, env, cx)
}

pub(super) fn sys_lsetxattr(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    // lsetxattr はシンボリックリンク自体に付けるが、試作では区別しない。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_lsetxattr(&root, &cwd, env, cx)
}

pub(super) fn sys_fsetxattr(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_fsetxattr(env, cx)
}

pub(super) fn sys_mount(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_mount(&root, &cwd, env, cx)
}

pub(super) fn sys_inotify_init1(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_inotify_init1(env, cx)
}

pub(super) fn sys_inotify_init(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は os-linux に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_inotify_init(env, cx)
}

pub(super) fn sys_inotify_add_watch(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_inotify_add_watch(env, cx)
}

pub(super) fn sys_getcwd(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let cwd = sys.cwd.clone();
    crate::x86::sys_getcwd(&cwd, env, cx)
}

pub(super) fn sys_chdir(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    crate::x86::sys_chdir(&root, &mut sys.cwd, env, cx)
}

pub(super) fn sys_fchdir(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let mut cwd = sys.cwd.clone();
    let r = crate::x86::sys_fchdir(&sys.fds.borrow_mut(), &sys.std_paths, &mut cwd, env, cx);
    sys.cwd = cwd;
    r
}

pub(super) fn sys_chroot(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_chroot(env, cx)
}

pub(super) fn sys_getdents64(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getdents64(
        &sys.fds.borrow_mut(),
        &sys.std_paths,
        &mut sys.dir_pos,
        &mut sys.dir_done,
        env,
        cx,
    )
}

pub(super) fn sys_fstat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let fd = get64(env, cx.r_a) as u32;
    let std = if fd < 3 {
        match sys.std_targets[fd as usize].as_ref() {
            Some(polyisa_kernel::FdTarget::File(f)) => Some(f),
            _ => None,
        }
    } else {
        None
    };
    crate::x86::sys_fstat(&sys.fds.borrow_mut(), std, &sys.std_paths, env, cx)
}

pub(super) fn sys_stat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    let exe = sys.exe_path.clone();
    crate::x86::sys_stat(&root, &cwd, &exe, env, cx)
}

pub(super) fn sys_lstat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    let exe = sys.exe_path.clone();
    crate::x86::sys_lstat(&root, &cwd, &exe, env, cx)
}

pub(super) fn sys_newfstatat(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    // AT_FDCWD+絶対パスは従来の正規経路。AT_EMPTY_PATH と dirfd 相対は
    // statx と同じく fd 由来の解決が要るのでここで引き当てる。
    // fts 系の実プログラムは dirfd 相対で stat する。
    const AT_EMPTY_PATH: u64 = 0x1000;
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    let dirfd = get64(env, cx.r_a);
    let path_addr = get64(env, cx.r_b);
    let stat_addr = get64(env, cx.r_c);
    let flags = get64(env, cx.r_d);
    let path_bytes = crate::x86::guest_c_string(env, path_addr).unwrap_or_default();
    let is_empty = path_bytes.is_empty();
    let is_relative = !path_bytes.starts_with('/');
    if cx.is_at_fdcwd(dirfd) || (!is_relative && !is_empty) {
        sys.ensure_cwd();
        let root = sys.guest_root.clone();
        let cwd = sys.cwd.clone();
        let exe = sys.exe_path.clone();
        return crate::x86::sys_newfstatat(&root, &cwd, &exe, env, cx);
    }
    let host_path: String = {
        let fds = sys.fds.borrow();
        let Some(file) = fds.file(dirfd as u32) else {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        };
        let Some(base) = polyisa_host::fd_path(file) else {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        };
        if is_empty && flags & AT_EMPTY_PATH != 0 {
            base
        } else {
            format!("{base}/{path_bytes}")
        }
    };
    let m = match if flags & AT_SYMLINK_NOFOLLOW != 0 {
        std::fs::symlink_metadata(&host_path)
    } else {
        std::fs::metadata(&host_path)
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
    let st = crate::x86::stat_buf(&m, crate::x86::path_ino(&host_path), cx.is64);
    if env.backend.mem.write(VirtAddr(stat_addr), &st).is_err() {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_statx(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // statx(dirfd, path, flags, mask, buf)。glibc 2.28 以降の coreutils
    // は stat 系の主経路として使う。実体は statx_buf に置く。
    // AT_FDCWD かつ絶対パスは既存の正規経路。AT_EMPTY_PATH と dirfd
    // 相対は fd 由来の解決が要るのでここで host 側に引き当てる。
    // Rust std は fd のメタデータ取得に statx(fd, "", AT_EMPTY_PATH)
    // を使い、これが通らないと fs::copy が EINVAL で死ぬ。
    const AT_EMPTY_PATH: u64 = 0x1000;
    let dirfd = get64(env, cx.r_a);
    let flags = get64(env, cx.r_c);
    let path_addr = get64(env, cx.r_b);
    let path_bytes = crate::x86::guest_c_string(env, path_addr).unwrap_or_default();
    let is_empty = path_bytes.is_empty();
    let is_relative = !path_bytes.starts_with('/');
    // AT_FDCWD の相対パスは cwd 相対で解決するのが Linux の規約。
    // fd 解決に流すと AT_FDCWD(-100) を fd 番号と誤認して EBADF になる。
    let fd_stat = is_empty && flags & AT_EMPTY_PATH != 0;
    if cx.is_at_fdcwd(dirfd) && !fd_stat {
        sys.ensure_cwd();
        let root = sys.guest_root.clone();
        let cwd = sys.cwd.clone();
        let exe = sys.exe_path.clone();
        return crate::x86::sys_statx_impl(&root, &cwd, &exe, env, cx);
    }
    // fd 解決が必要な形。host の /proc/self/fd 経由で実パスを引く。
    // 絶対パスは dirfd を無視するので既存の正規経路に流す。
    let buf = get64(env, cx.r_e);
    if !is_relative && !is_empty {
        sys.ensure_cwd();
        let root = sys.guest_root.clone();
        let cwd = sys.cwd.clone();
        let exe = sys.exe_path.clone();
        return crate::x86::sys_statx_impl(&root, &cwd, &exe, env, cx);
    }
    let host_path: String = {
        let fds = sys.fds.borrow();
        let Some(file) = fds.file(dirfd as u32) else {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        };
        let Some(base) = polyisa_host::fd_path(file) else {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        };
        if is_empty && flags & AT_EMPTY_PATH != 0 {
            // fd そのものを stat する。readlink の解決先は実パス。
            base
        } else {
            // dirfd 相対。ディレクトリにゲストパスを継ぐ。
            let rel = path_bytes.clone();
            format!("{base}/{rel}")
        }
    };
    // ゲストの root より外のホストパスを直接 stat する。/tmp 等の
    // 通常の配置では root は / 相当なので実パスがそのまま使える。
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    let m = match if flags & AT_SYMLINK_NOFOLLOW != 0 {
        polyisa_host::lstat(&host_path)
    } else {
        polyisa_host::stat(&host_path)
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
    let ino = crate::x86::path_ino(&host_path);
    if !crate::x86::statx_fill_buf(env, buf, &m, ino) {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_lseek(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    // 標準 fd かは cx.r_a（第1引数の fd）で判定する。実体側と同じ番号を使う。
    let fd = get64(env, cx.r_a) as u32;
    // パイプ端は fd 番号に関わらず ESPIPE。fd<3 にパイプが付くと
    // File でないので実体側は EBADF に落ちていた（busybox head が
    // パイプ入力のシーク可否の判定に失敗していた）。
    if sys.pipe_end(fd).is_some() {
        set64(env, Gpr(0), cx.neg(ESPIPE));
        return Some(TrapOutcome::Handled);
    }
    let std = if fd < 3 {
        match sys.std_targets[fd as usize].as_mut() {
            Some(polyisa_kernel::FdTarget::File(f)) => Some(f),
            _ => None,
        }
    } else {
        None
    };
    crate::x86::sys_lseek(&mut sys.fds.borrow_mut(), std, env, cx)
}

pub(super) fn sys_llseek(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // _llseek。標準 fd かは cx.r_a（第1引数の fd）で判定する。実体側と同じ番号を使う。
    let fd = get64(env, cx.r_a) as u32;
    let std = if fd < 3 {
        match sys.std_targets[fd as usize].as_mut() {
            Some(polyisa_kernel::FdTarget::File(f)) => Some(f),
            _ => None,
        }
    } else {
        None
    };
    crate::x86::sys_llseek(&mut sys.fds.borrow_mut(), std, env, cx)
}

pub(super) fn sys_ftruncate(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    // 標準 fd かは実体と同じ番号（cx.r_a）で判定する。
    let fd = get64(env, cx.r_a) as u32;
    let std = if fd < 3 {
        match sys.std_targets[fd as usize].as_mut() {
            Some(polyisa_kernel::FdTarget::File(f)) => Some(f),
            _ => None,
        }
    } else {
        None
    };
    crate::x86::sys_ftruncate(&mut sys.fds.borrow_mut(), std, env, cx)
}

pub(super) fn sys_fallocate(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    // 標準 fd かは実体と同じ番号（cx.r_a）で判定する。
    let fd = get64(env, cx.r_a) as u32;
    let std = if fd < 3 {
        match sys.std_targets[fd as usize].as_mut() {
            Some(polyisa_kernel::FdTarget::File(f)) => Some(f),
            _ => None,
        }
    } else {
        None
    };
    crate::x86::sys_fallocate(&mut sys.fds.borrow_mut(), std, env, cx)
}

pub(super) fn sys_fstatat64(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // fstatat64。i386 の newfstatat。実体は `os-linux` に置く。
    crate::x86::sys_newfstatat(&sys.guest_root, &sys.cwd, &sys.exe_path, env, cx)
}

/// statfs/fstatfs。ファイルシステムの統計。cargo が一時領域の
/// 空きを確かめる程度の用途なので、健全な固定値を返す。
/// struct statfs は i64 十五個（120 バイト）。
pub(super) fn write_statfs(env: &mut BareEnv, ptr: u64) -> bool {
    let mut buf = [0u8; 120];
    let vals: [i64; 11] = [
        0xEF53,    // f_type: ext 系
        4096,      // f_bsize
        0x1000000, // f_blocks
        0x800000,  // f_bfree
        0x800000,  // f_bavail
        0x100000,  // f_files
        0x80000,   // f_ffree
        0,         // f_fsid
        255,       // f_namelen
        4096,      // f_frsize
        0,         // f_flags
    ];
    for (i, v) in vals.iter().enumerate() {
        buf[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    env.backend
        .mem
        .write(polyisa_mem::VirtAddr(ptr), &buf)
        .is_ok()
}

/// linkat(olddirfd, oldpath, newdirfd, newpath, flags)。
/// rustc がインクリメンタルキャッシュへオブジェクトを複製するときの
/// ハードリンクに使う。シンボリックリンクは辿る（flags は無視する近似）。
pub(super) fn sys_linkat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    let olddirfd = get64(env, cx.r_a);
    let oldpath = get64(env, cx.r_b);
    let newdirfd = get64(env, cx.r_c);
    let newpath = get64(env, cx.r_d);
    fn resolve(
        env: &mut BareEnv,
        root: &str,
        sys: &Linux,
        cx: &SysCtx,
        dirfd: u64,
        addr: u64,
    ) -> Option<String> {
        let p = crate::x86::guest_c_string(env, addr)?;
        // AT_FDCWD はゲストが int として渡すので上位の拡張が揺れる。
        // is_at_fdcwd の 32 ビット比較で判定する。
        let base = if cx.is_at_fdcwd(dirfd) {
            sys.cwd.clone()
        } else {
            sys.fds.borrow().path_of(dirfd as u32)?.to_string()
        };
        crate::x86::resolve_guest_path(root, &base, &p)
    }
    let Some(oldp) = resolve(env, &root, sys, cx, olddirfd, oldpath) else {
        set64(env, Gpr(0), cx.neg(ENOENT));
        return Some(TrapOutcome::Handled);
    };
    let Some(newp) = resolve(env, &root, sys, cx, newdirfd, newpath) else {
        set64(env, Gpr(0), cx.neg(ENOENT));
        return Some(TrapOutcome::Handled);
    };
    let _ = &cwd;
    match std::fs::hard_link(&oldp, &newp) {
        Ok(()) => set64(env, Gpr(0), 0),
        Err(e) => set64(env, Gpr(0), cx.neg(host_io_errno(&e))),
    }
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_statfs(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let ptr = get64(env, cx.r_b);
    if !write_statfs(env, ptr) {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_fstatfs(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_statfs(_sys, env, cx)
}

pub(super) fn sys_mkdir(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_mkdir(&root, &cwd, env, cx)
}

pub(super) fn sys_mknod(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    let umask = sys.umask;
    crate::x86::sys_mknod(&root, &cwd, umask, env, cx)
}

pub(super) fn sys_mknodat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    let umask = sys.umask;
    crate::x86::sys_mknodat(
        &root,
        &cwd,
        umask,
        &sys.fds.borrow_mut(),
        &sys.std_paths,
        env,
        cx,
    )
}

pub(super) fn sys_mkdirat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_mkdirat(&root, &cwd, env, cx)
}

pub(super) fn sys_rename(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_rename(&root, &cwd, env, cx)
}

pub(super) fn sys_sync(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_sync(env, cx)
}

pub(super) fn sys_link(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_link(&root, &cwd, env, cx)
}

pub(super) fn sys_symlink(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // symlink(oldpath, newpath)。`ln -s` で使う。
    // 標準ライブラリに可搬 API がないため、実体は `polyisa-host` の補助関数を呼ぶ。
    // 作成先パスのみゲストルート解決し、リンク先文字列はそのまま保持する。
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
    sys.ensure_cwd();
    let Some(new_path) = sys.resolve_path(&new_path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    Some(match polyisa_host::symlink(&old_path, &new_path) {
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

pub(super) fn sys_symlinkat(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // symlinkat(target, newdirfd, linkpath)。指し先は verbatim に保ち、
    // リンクの作成先だけ newdirfd を基点に解決する。現行の libc は
    // symlink を symlinkat で出すのでこちらが主経路（入れ子で
    // polyisa_host::symlink が失敗していた）。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let target_addr = get64(env, cx.r_a);
    let newdirfd = get64(env, cx.r_b);
    let link_addr = get64(env, cx.r_c);
    let target = match guest_c_string(env, target_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let link = match guest_c_string(env, link_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let base = if cx.is_at_fdcwd(newdirfd) {
        sys.cwd.clone()
    } else {
        match sys.fds.borrow().path_of(newdirfd as u32) {
            Some(p) => p.to_string(),
            None => {
                set64(env, Gpr(0), cx.neg(EBADF));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    let Some(link) = crate::x86::resolve_guest_path(&root, &base, &link) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    Some(match polyisa_host::symlink(&target, &link) {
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

pub(super) fn sys_rmdir(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_rmdir(&root, &cwd, env, cx)
}

pub(super) fn sys_unlink(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_unlink(&root, &cwd, env, cx)
}

pub(super) fn sys_unlinkat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_unlinkat(&root, &cwd, &sys.fds.borrow_mut(), &sys.std_paths, env, cx)
}

pub(super) fn sys_access(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_access(&root, &cwd, env, cx)
}

pub(super) fn sys_faccessat(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_faccessat(&root, &cwd, env, cx)
}

pub(super) fn sys_utimensat(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_utimensat(&root, &cwd, &sys.fds.borrow(), &sys.std_paths, env, cx)
}

pub(super) fn sys_chmod(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys.ensure_cwd();
    crate::x86::sys_chmod_impl(&sys.guest_root.clone(), &sys.cwd.clone(), env, cx)
}

pub(super) fn sys_fchmod(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let std_paths = sys.std_paths.clone();
    let fds = sys.fds.clone();
    let f = move |fd: u32| -> Option<String> {
        if fd < 3 {
            std_paths[fd as usize].clone()
        } else {
            fds.borrow().path_of(fd).map(str::to_string)
        }
    };
    crate::x86::sys_fchmod_impl(&f, env, cx)
}

pub(super) fn sys_fchmodat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    let std_paths = sys.std_paths.clone();
    let fds = sys.fds.clone();
    let f = move |fd: u32| -> Option<String> {
        if fd < 3 {
            std_paths[fd as usize].clone()
        } else {
            fds.borrow().path_of(fd).map(str::to_string)
        }
    };
    crate::x86::sys_fchmodat_impl(&root, &cwd, &f, env, cx)
}

pub(super) fn sys_chown(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_chown(env, cx)
}

pub(super) fn sys_lchown(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_lchown(env, cx)
}

pub(super) fn sys_fchown(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_fchown(env, cx)
}

pub(super) fn sys_umask(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let mut v = sys.umask;
    let r = crate::x86::sys_umask(&mut v, env, cx);
    sys.umask = v;
    r
}
