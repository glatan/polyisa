// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ホスト依存の機能。標準ライブラリにないものだけを自前の FFI で補う。
//!
//! 実行可能メモリ（`exec_mem`）、ソケット操作（`sock`）、および端末・時刻等の
//! Unix 向け補助関数を安全な API で提供する。

// unsafe 許可クレート（docs/architecture/workspace.md「`unsafe` の扱い」）。
// 自前の FFI 宣言を呼ぶため。
#![allow(unsafe_code)]

pub mod exec_mem;
pub mod sock;

pub use sock::{RawFd, SockAddr, SockFd, SockReady};

/// ホストの flock(2)。open file description 単位の競合を host kernel
/// が裁く。エミュレータをまたぐ multiprocess で共有されるファイル
/// （cargo の package cache 等）のロックに使う。呼び出し側で op を
/// 調整する（エミュレータ内デッドロックを避けるため LOCK_NB 強制は
/// 呼び出し側の責務）。
#[cfg(unix)]
pub fn flock(file: &std::fs::File, op: i32) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    unsafe extern "C" {
        fn flock(fd: i32, op: i32) -> i32;
    }
    // SAFETY: flock は fd を消費せず、file は呼び出し中借用により生存している。
    let rc = unsafe { flock(file.as_raw_fd(), op) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// 非 Unix ホストでは成功だけ返す。wasm 自己ホストは単一プロセスで
/// エミュレータをまたぐ共有が起きない(chmod と同じ扱い)。
#[cfg(not(unix))]
pub fn flock(_file: &std::fs::File, _op: i32) -> std::io::Result<()> {
    Ok(())
}

/// glibc mallinfo2 の struct レイアウト（x86-64 size_t × 10）。
#[cfg(target_os = "linux")]
#[repr(C)]
struct Mallinfo2 {
    arena: usize,
    ordblks: usize,
    smblks: usize,
    hblks: usize,
    hblkhd: usize,
    usmblks: usize,
    fsmblks: usize,
    uordblks: usize,
    fordblks: usize,
    keepcost: usize,
}

/// (使用中バイト, arena 滞留バイト, mmap 塊バイト) を返す。
/// RSS の分解用: uordblks が malloc 経由の使用中、fordblks が
/// 解放済みだが OS に返っていない滞留、hblkhd が mmap 由来の塊。
/// linux/glibc でのみ意味を持つ。他環境では (0,0,0)。
#[cfg(target_os = "linux")]
#[must_use]
pub fn malloc_stats() -> (u64, u64, u64) {
    unsafe extern "C" {
        fn mallinfo2() -> Mallinfo2;
    }
    // SAFETY: Mallinfo2 は glibc の struct mallinfo2 と同じ C レイアウトを持ち、mallinfo2 は引数を取らず状態を読むだけ。
    let mi = unsafe { mallinfo2() };
    (mi.uordblks as u64, mi.fordblks as u64, mi.hblkhd as u64)
}

/// linux 以外ではゼロを返す。
#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn malloc_stats() -> (u64, u64, u64) {
    (0, 0, 0)
}

/// 開いているファイルの実パスを /proc/self/fd 経由で引く。
/// fd 由来のパス解決（statx の AT_EMPTY_PATH や dirfd 相対）に使う。
/// 削除済みファイルやパスを持たない fd（socket 等）では None。
#[cfg(target_os = "linux")]
#[must_use]
pub fn fd_path(file: &std::fs::File) -> Option<String> {
    use std::os::fd::AsRawFd as _;
    let link = format!("/proc/self/fd/{}", file.as_raw_fd());
    let base = std::fs::read_link(link).ok()?;
    Some(base.to_string_lossy().into_owned())
}

/// linux 以外ではパスを引けない。
#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn fd_path(_file: &std::fs::File) -> Option<String> {
    None
}

/// 利用可能な並列数。作業スレッドの数の目安に使う。
#[must_use]
pub fn parallelism() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

/// シンボリックリンクを作る。`ln -s` の仮想カーネル実装が使う。
/// 可搬な std には作成 API がないためホスト依存としてここに置く。
#[cfg(unix)]
pub fn symlink(old: &str, new: &str) -> std::io::Result<()> {
    std::os::unix::fs::symlink(old, new)
}

/// 非 Unix ホストでは未対応の旨を返す。
#[cfg(not(unix))]
pub fn symlink(_old: &str, _new: &str) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "symlink is not supported on this host",
    ))
}

/// 指定されたオプションと許可ビット（`mode`）でファイルを開く。
/// 非 Unix ホストでは `mode` を無視して開く。
#[cfg(unix)]
pub fn open_with_mode(
    path: &str,
    acc_read: bool,
    create: bool,
    create_new: bool,
    truncate: bool,
    append: bool,
    mode: u32,
) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(acc_read).write(true);
    if create_new {
        opts.create_new(true);
    } else if create {
        opts.create(true);
    }
    opts.truncate(truncate).append(append);
    if create || create_new {
        opts.mode(mode);
    }
    opts.open(path)
}

#[cfg(not(unix))]
pub fn open_with_mode(
    path: &str,
    acc_read: bool,
    create: bool,
    create_new: bool,
    truncate: bool,
    append: bool,
    _mode: u32,
) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(acc_read).write(true);
    if create_new {
        opts.create_new(true);
    } else if create {
        opts.create(true);
    }
    opts.truncate(truncate).append(append);
    opts.open(path)
}

/// パスの許可ビットを変える（chmod）。ゲストの chmod 系実装が使う。
/// 非 Unix ホストでは成功だけ返す。
#[cfg(unix)]
pub fn chmod(path: &str, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// 非 Unix ホストでは成功だけ返す。
#[cfg(not(unix))]
pub fn chmod(_path: &str, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

/// 開いたファイルの許可ビットを変える。`O_CREAT` で作ったファイルへ
/// mode を適用する用途で、非 Unix ホストでは成功だけ返す。
#[cfg(unix)]
pub fn fchmod(f: &std::fs::File, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    f.set_permissions(std::fs::Permissions::from_mode(mode))
}

/// 非 Unix ホストでは成功だけ返す。
#[cfg(not(unix))]
pub fn fchmod(_f: &std::fs::File, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

/// 特殊ファイルを作る（mknod）。`mode` は S_IFMT の型ビット込み、
/// `dev` は S_IFCHR/S_IFBLK のデバイス番号。std に可搬 API がないため
/// Unix では libc mknod を直接呼ぶ。非 Unix ホストでは Unsupported。
#[cfg(unix)]
pub fn mknod(path: &str, mode: u32, dev: u64) -> std::io::Result<()> {
    unsafe extern "C" {
        fn mknod(path: *const std::ffi::c_char, mode: u32, dev: u64) -> i32;
    }
    let c = std::ffi::CString::new(path)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    // SAFETY: c は NUL 終端を保証した生きたバッファ。mknod は呼び出し
    // 中だけ読む。
    let r = unsafe { mknod(c.as_ptr(), mode, dev) };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// 非 Unix ホストでは Unsupported を返す。
#[cfg(not(unix))]
pub fn mknod(_path: &str, _mode: u32, _dev: u64) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "mknod is not supported on this host",
    ))
}

/// シンボリックリンク自体の時刻を変える（utimensat の
/// AT_SYMLINK_NOFOLLOW 相当）。`atime`/`mtime` は (sec, nsec) の
/// Option で、None は「その時刻を触らない」（UTIME_OMIT 相当）。
/// std にはリンク自身の時刻を変える API がないため Unix では
/// libc utimensat を直接呼ぶ。非 Unix ホストでは Unsupported。
#[cfg(unix)]
pub fn lutimes(
    path: &str,
    atime: Option<(i64, i64)>,
    mtime: Option<(i64, i64)>,
) -> std::io::Result<()> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }
    unsafe extern "C" {
        fn utimensat(
            dirfd: i32,
            path: *const std::ffi::c_char,
            times: *const Timespec,
            flags: i32,
        ) -> i32;
    }
    const UTIME_OMIT: i64 = (1 << 30) - 2;
    let ts = [
        atime.map_or(
            Timespec {
                tv_sec: 0,
                tv_nsec: UTIME_OMIT,
            },
            |(s, n)| Timespec {
                tv_sec: s,
                tv_nsec: n,
            },
        ),
        mtime.map_or(
            Timespec {
                tv_sec: 0,
                tv_nsec: UTIME_OMIT,
            },
            |(s, n)| Timespec {
                tv_sec: s,
                tv_nsec: n,
            },
        ),
    ];
    let c = std::ffi::CString::new(path)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    // SAFETY: c は NUL 終端を保証した生きたバッファ。ts は呼び出し中だけ
    // 読まれる正しいレイアウトの配列。AT_FDCWD=-100・AT_SYMLINK_NOFOLLOW
    // =0x100。
    let r = unsafe { utimensat(-100, c.as_ptr(), ts.as_ptr(), 0x100) };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// ファイルの時刻を変える（utimensat のシンボリックリンクを辿る形）。
/// `atime`/`mtime` は (sec, nsec) の Option で、None は「その時刻を
/// 触らない」（UTIME_OMIT 相当）。`lutimes` と同じく Unix では libc
/// utimensat を直接呼ぶ。非 Unix ホストでは Unsupported。
#[cfg(unix)]
pub fn utimes(
    path: &str,
    atime: Option<(i64, i64)>,
    mtime: Option<(i64, i64)>,
) -> std::io::Result<()> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }
    unsafe extern "C" {
        fn utimensat(
            dirfd: i32,
            path: *const std::ffi::c_char,
            times: *const Timespec,
            flags: i32,
        ) -> i32;
    }
    const UTIME_OMIT: i64 = (1 << 30) - 2;
    let pick = |t: Option<(i64, i64)>| {
        t.map_or(
            Timespec {
                tv_sec: 0,
                tv_nsec: UTIME_OMIT,
            },
            |(s, n)| Timespec {
                tv_sec: s,
                tv_nsec: n,
            },
        )
    };
    let ts = [pick(atime), pick(mtime)];
    let c = std::ffi::CString::new(path)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    // SAFETY: lutimes と同じ。flags=0 でリンクを辿る。
    let r = unsafe { utimensat(-100, c.as_ptr(), ts.as_ptr(), 0) };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// 非 Unix ホストでは Unsupported を返す。
#[cfg(not(unix))]
pub fn utimes(
    _path: &str,
    _atime: Option<(i64, i64)>,
    _mtime: Option<(i64, i64)>,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "utimes is not supported on this host",
    ))
}

/// 非 Unix ホストでは Unsupported を返す。
#[cfg(not(unix))]
pub fn lutimes(
    _path: &str,
    _atime: Option<(i64, i64)>,
    _mtime: Option<(i64, i64)>,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "lutimes is not supported on this host",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_least_one() {
        assert!(parallelism() >= 1);
    }
}

/// ホストの `metadata` を移植可能な形で返す。ゲストの `stat` 系を組み立てる
/// ために `os-linux` が使う。フィールドは Unix の stat に揃え、
/// 取れない値は 0 にする（Windows でもコンパイルできるようにするため）。
#[derive(Clone, Copy, Debug, Default)]
pub struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u64,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: u64,
    pub blksize: u64,
    pub blocks: u64,
    pub atime: i64,
    pub atime_nsec: i64,
    pub mtime: i64,
    pub mtime_nsec: i64,
    pub ctime: i64,
    pub ctime_nsec: i64,
}

#[cfg(unix)]
fn fill_stat_impl(md: &std::fs::Metadata) -> Stat {
    use std::os::unix::fs::MetadataExt as _;
    Stat {
        dev: md.dev(),
        ino: md.ino(),
        mode: md.mode(),
        nlink: md.nlink(),
        uid: md.uid(),
        gid: md.gid(),
        rdev: md.rdev(),
        size: md.size(),
        blksize: md.blksize(),
        blocks: md.blocks(),
        atime: md.atime(),
        atime_nsec: md.atime_nsec(),
        mtime: md.mtime(),
        mtime_nsec: md.mtime_nsec(),
        ctime: md.ctime(),
        ctime_nsec: md.ctime_nsec(),
    }
}

#[cfg(not(unix))]
fn fill_stat_impl(md: &std::fs::Metadata) -> Stat {
    Stat {
        size: md.len(),
        ..Stat::default()
    }
}

/// `std::fs::metadata` の移植版。
pub fn stat(path: &str) -> std::io::Result<Stat> {
    std::fs::metadata(path).map(|m| fill_stat_impl(&m))
}

/// `std::fs::symlink_metadata` の移植版。
pub fn lstat(path: &str) -> std::io::Result<Stat> {
    std::fs::symlink_metadata(path).map(|m| fill_stat_impl(&m))
}

/// `File::metadata` の移植版。
pub fn fstat(f: &std::fs::File) -> std::io::Result<Stat> {
    f.metadata().map(|m| fill_stat_impl(&m))
}

/// `std::fs::Metadata` からの変換。os-linux が stat 系 ABI を
/// 埋めるときに使う。
pub fn stat_of_metadata(md: &std::fs::Metadata) -> Stat {
    fill_stat_impl(md)
}

/// `FileExt::read_at` の移植版。
#[cfg(unix)]
pub fn pread(f: &std::fs::File, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt as _;
    f.read_at(buf, off)
}

#[cfg(not(unix))]
pub fn pread(f: &std::fs::File, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut f = f.try_clone()?;
    f.seek(SeekFrom::Start(off))?;
    f.read(buf)
}

/// `FileExt::write_at` の移植版。
#[cfg(unix)]
pub fn pwrite(f: &std::fs::File, buf: &[u8], off: u64) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt as _;
    f.write_at(buf, off)
}

#[cfg(not(unix))]
pub fn pwrite(f: &std::fs::File, buf: &[u8], off: u64) -> std::io::Result<usize> {
    use std::io::{Seek as _, SeekFrom, Write as _};
    let mut f = f.try_clone()?;
    f.seek(SeekFrom::Start(off))?;
    f.write(buf)
}

/// `DirEntry` の inode。`getdents` の d_ino に使う。
#[cfg(unix)]
pub fn dirent_ino(e: &std::fs::DirEntry) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    e.metadata().map(|m| m.ino()).unwrap_or(0)
}

#[cfg(not(unix))]
pub fn dirent_ino(_e: &std::fs::DirEntry) -> u64 {
    0
}
