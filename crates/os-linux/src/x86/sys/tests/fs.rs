// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ファイルシステム・パス・stat・ディレクトリ操作の単体テスト。
//!
//! chdir/getcwd・stat/statx/getdents64・リンク/権限・guest_root 隔離の検証である。

use super::*;
use crate::TrapOutcome;
use crate::x86::{
    AT_FDCWD_U32, EBADF, EINVAL, ENOENT, EPERM, ERANGE, data_access, get64, neg_errno64, set64,
};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};

#[test]
fn getdents64_lists_dir() {
    use crate::x86_64 as abi;
    // 一時ディレクトリを作り、openat 経由で開いて列挙する。
    let dir = std::env::temp_dir().join(format!("polyisa-getdents-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("a.txt"), b"hi").unwrap();
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let path = dir.to_str().unwrap().to_string() + "\0";
    env.backend
        .mem
        .write(VirtAddr(0x100), path.as_bytes())
        .unwrap();
    // openat(AT_FDCWD, dir, O_RDONLY) -> fd 3。
    set64(&mut env, Gpr(0), abi::OPENAT);
    set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
    // 1 件も入らない count は EINVAL。読み位置は進めない。
    set64(&mut env, Gpr(0), abi::GETDENTS64);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0x400);
    set64(&mut env, Gpr(2), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    // "." 1 件だけ入る。残りは次の呼び出しに残る。
    set64(&mut env, Gpr(0), abi::GETDENTS64);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0x400);
    set64(&mut env, Gpr(2), 24);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 24);
    // getdents64(3, 0x400, 0x500) は残りの件数を返す。
    set64(&mut env, Gpr(0), abi::GETDENTS64);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0x400);
    set64(&mut env, Gpr(2), 0x500);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let n = get64(&mut env, Gpr(0));
    assert!(n > 0 && n < 0x1_0000, "getdents64 returned {n:#x}");
    let mut back = vec![0u8; n as usize];
    env.backend
        .mem
        .read(VirtAddr(0x400), &mut back, data_access())
        .unwrap();
    // "a.txt" が含まれること。
    assert!(back.windows(5).any(|w| w == b"a.txt"));
    // 2回目は 0 (EOF)。
    set64(&mut env, Gpr(0), abi::GETDENTS64);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0x400);
    set64(&mut env, Gpr(2), 0x500);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn i386_statx_fills_mode_and_size() {
    // i386 statx テーブル追加（d60bb145）の回帰: nr 383 で statx が
    // 呼べ、stx_mode/stx_size が実値で埋まる。
    use crate::x86_32 as abi;
    let path = std::env::temp_dir().join(format!("polyisa-unit-statx32-{}", std::process::id()));
    std::fs::write(&path, b"abcdef").unwrap();
    let mut sys = Linux::x86_32();
    let mut env = bare();
    env.backend.mem.map(VirtAddr(0x2000), 2, Perms::RW).unwrap();
    let g = path.to_str().unwrap();
    let mut pb = g.as_bytes().to_vec();
    pb.push(0);
    env.backend.mem.write(VirtAddr(0x2100), &pb).unwrap();
    sys.ensure_cwd();
    // statx(AT_FDCWD, path, flags=0, mask=STATX_BASIC_STATS=0x7ff, buf)。
    set64(&mut env, Gpr(0), abi::STATX);
    set64(&mut env, Gpr(3), -100i64 as u64); // AT_FDCWD
    set64(&mut env, Gpr(1), 0x2100);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(6), 0x7ff);
    set64(&mut env, Gpr(7), 0x2200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0, "statx は成功");
    let mut md = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x2200 + 0x1c), &mut md, data_access())
        .unwrap();
    let mode = u16::from_le_bytes(md);
    assert_eq!(mode & 0o170000, 0o100000, "通常ファイルの種別ビット");
    let mut sz = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x2200 + 0x28), &mut sz, data_access())
        .unwrap();
    assert_eq!(u64::from_le_bytes(sz), 6, "stx_size は実値");
    std::fs::remove_file(&path).ok();
}

#[test]
fn getcwd_returns_host_cwd() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::GETCWD);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let n = get64(&mut env, Gpr(0)) as usize;
    assert!(n > 1);
    let mut back = vec![0u8; n];
    env.backend
        .mem
        .read(
            VirtAddr(0x100),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[n - 1], 0);
    // ERANGE: サイズ不足。
    set64(&mut env, Gpr(0), abi::GETCWD);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ERANGE));
}

#[test]
fn chdir_updates_getcwd_and_relative_openat() {
    use crate::x86_64 as abi;
    let dir = std::env::temp_dir().join(format!("polyisa-chdir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("note"), b"Q").unwrap();
    let path = dir.to_str().unwrap();

    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::GETCWD);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let n = get64(&mut env, Gpr(0)) as usize;
    let mut back = vec![0u8; n];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut back, data_access())
        .unwrap();
    let host = std::env::current_dir().unwrap();
    assert_eq!(&back[..n - 1], host.to_str().unwrap().as_bytes());

    env.backend
        .mem
        .write(VirtAddr(0x300), path.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x300 + path.len() as u64), &[0])
        .unwrap();
    set64(&mut env, Gpr(0), abi::CHDIR);
    set64(&mut env, Gpr(7), 0x300);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);

    set64(&mut env, Gpr(0), abi::GETCWD);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let n = get64(&mut env, Gpr(0)) as usize;
    let mut back = vec![0u8; n];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut back, data_access())
        .unwrap();
    assert_eq!(&back[..n - 1], path.as_bytes());

    env.backend.mem.write(VirtAddr(0x400), b"note\0").unwrap();
    set64(&mut env, Gpr(0), abi::OPENAT);
    set64(&mut env, Gpr(7), u64::from(AT_FDCWD_U32));
    set64(&mut env, Gpr(6), 0x400);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let fd = get64(&mut env, Gpr(0));
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), fd);
    set64(&mut env, Gpr(6), 0x500);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1);
    let mut byte = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x500), &mut byte, data_access())
        .unwrap();
    assert_eq!(byte, *b"Q");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn guest_root_confines_openat_and_chdir() {
    use crate::x86_64 as abi;
    let root = std::env::temp_dir().join(format!("polyisa-jail-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let jail = root.join("jail");
    std::fs::create_dir_all(jail.join("sub")).unwrap();
    std::fs::write(jail.join("f"), b"Q").unwrap();
    std::fs::write(root.join("evil"), b"X").unwrap();

    let mut sys = Linux::x86_64();
    sys.guest_root = jail.to_str().unwrap().to_string();
    sys.cwd = "/".to_string();
    let mut env = bare();
    // openat("f") は jail/f を開く。
    env.backend.mem.write(VirtAddr(0x300), b"f\0").unwrap();
    set64(&mut env, Gpr(0), abi::OPENAT);
    set64(&mut env, Gpr(7), u64::from(AT_FDCWD_U32));
    set64(&mut env, Gpr(6), 0x300);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let fd = get64(&mut env, Gpr(0));
    assert!(fd < 0x1000, "openat jail/f: {fd:#x}");
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), fd);
    set64(&mut env, Gpr(6), 0x500);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1);
    let mut byte = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x500), &mut byte, data_access())
        .unwrap();
    assert_eq!(byte, *b"Q");
    // jail 外への脱出は EPERM。兄弟の evil は開かない。
    env.backend
        .mem
        .write(VirtAddr(0x300), b"../evil\0")
        .unwrap();
    set64(&mut env, Gpr(0), abi::OPENAT);
    set64(&mut env, Gpr(7), u64::from(AT_FDCWD_U32));
    set64(&mut env, Gpr(6), 0x300);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
    // chdir("sub") は成功、"/" からの ".." は EPERM。
    env.backend.mem.write(VirtAddr(0x300), b"sub\0").unwrap();
    set64(&mut env, Gpr(0), abi::CHDIR);
    set64(&mut env, Gpr(7), 0x300);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    sys.cwd = "/".to_string();
    env.backend.mem.write(VirtAddr(0x300), b"..\0").unwrap();
    set64(&mut env, Gpr(0), abi::CHDIR);
    set64(&mut env, Gpr(7), 0x300);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn utimensat_resolves_relative_to_cwd() {
    use crate::x86_64 as abi;
    let dir = std::env::temp_dir().join(format!("polyisa-utime-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut sys = Linux::x86_64();
    sys.cwd = dir.to_str().unwrap().to_string();
    let mut env = bare();
    // カーネルどおり: 存在するパスは 0、存在しないパスは ENOENT
    // （touch は open(O_CREAT) が作るのであって、utimensat は
    // 作らない）。相対パスは cwd 配下に解決する。
    std::fs::write(dir.join("newfile"), b"x").unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x300), b"newfile\0")
        .unwrap();
    set64(&mut env, Gpr(0), abi::UTIMENSAT);
    set64(&mut env, Gpr(7), u64::from(AT_FDCWD_U32));
    set64(&mut env, Gpr(6), 0x300);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(1), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    env.backend.mem.write(VirtAddr(0x300), b"nofile\0").unwrap();
    // rax は直前の返り値で潰れているので syscall 番号から入れ直す。
    set64(&mut env, Gpr(0), abi::UTIMENSAT);
    set64(&mut env, Gpr(7), u64::from(AT_FDCWD_U32));
    set64(&mut env, Gpr(6), 0x300);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(1), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOENT));
    // guest_root 配下からの脱出は EPERM。
    sys.guest_root = dir.to_str().unwrap().to_string();
    sys.cwd = "/".to_string();
    env.backend
        .mem
        .write(VirtAddr(0x300), b"../evil\0")
        .unwrap();
    set64(&mut env, Gpr(0), abi::UTIMENSAT);
    set64(&mut env, Gpr(7), u64::from(AT_FDCWD_U32));
    set64(&mut env, Gpr(6), 0x300);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(1), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn relative_fs_ops_resolve_under_cwd_and_jail() {
    use crate::x86_64 as abi;
    let root = std::env::temp_dir().join(format!("polyisa-relfs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let jail = root.join("jail");
    std::fs::create_dir_all(&jail).unwrap();
    std::fs::write(jail.join("f"), b"ab\n").unwrap();

    let mut sys = Linux::x86_64();
    sys.guest_root = jail.to_str().unwrap().to_string();
    sys.cwd = "/".to_string();
    let mut env = bare();
    let cstr = |env: &mut BareEnv, addr: u64, s: &[u8]| {
        env.backend.mem.write(VirtAddr(addr), s).unwrap();
        env.backend
            .mem
            .write(VirtAddr(addr + s.len() as u64), &[0])
            .unwrap();
    };
    // access("f") は jail/f を見る。
    cstr(&mut env, 0x300, b"f");
    set64(&mut env, Gpr(0), abi::ACCESS);
    set64(&mut env, Gpr(7), 0x300);
    set64(&mut env, Gpr(6), 4);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // link("f", "hard") は jail 内で成功する。
    cstr(&mut env, 0x300, b"f");
    cstr(&mut env, 0x310, b"hard");
    set64(&mut env, Gpr(0), abi::LINK);
    set64(&mut env, Gpr(7), 0x300);
    set64(&mut env, Gpr(6), 0x310);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(std::fs::read(jail.join("hard")).unwrap(), b"ab\n");
    // rename("hard", "g") は jail 内で成功する。
    cstr(&mut env, 0x300, b"hard");
    cstr(&mut env, 0x310, b"g");
    set64(&mut env, Gpr(0), abi::RENAME);
    set64(&mut env, Gpr(7), 0x300);
    set64(&mut env, Gpr(6), 0x310);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert!(jail.join("g").is_file());
    // symlink は作成先だけ解決し、指し先は verbatim。
    cstr(&mut env, 0x300, b"g");
    cstr(&mut env, 0x310, b"ln");
    set64(&mut env, Gpr(0), abi::SYMLINK);
    set64(&mut env, Gpr(7), 0x300);
    set64(&mut env, Gpr(6), 0x310);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(
        std::fs::read_link(jail.join("ln")).unwrap(),
        std::path::PathBuf::from("g")
    );
    // rmdir("..") の脱出は EPERM。
    cstr(&mut env, 0x300, b"..");
    set64(&mut env, Gpr(0), abi::RMDIR);
    set64(&mut env, Gpr(7), 0x300);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn fchdir_sets_cwd_from_dir_fd() {
    use crate::x86_64 as abi;
    let dir = std::env::temp_dir().join(format!("polyisa-fchdir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.to_str().unwrap();
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let mut cpath = path.as_bytes().to_vec();
    cpath.push(0);
    env.backend.mem.write(VirtAddr(0x200), &cpath).unwrap();
    set64(&mut env, Gpr(0), abi::OPENAT);
    set64(&mut env, Gpr(7), u64::from(AT_FDCWD_U32));
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let fd = get64(&mut env, Gpr(0));
    assert!(fd >= 3);
    set64(&mut env, Gpr(0), abi::FCHDIR);
    set64(&mut env, Gpr(7), fd);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(sys.cwd, path);
    set64(&mut env, Gpr(0), abi::FCHDIR);
    set64(&mut env, Gpr(7), 99);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fstat_stdout_writes_stat() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // fstat(1, 0x100) は 0 を返し、struct stat (144B) を書く。
    set64(&mut env, Gpr(0), abi::FSTAT);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut back = [0u8; 144];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut back, data_access())
        .unwrap();
    // st_mode (オフセット 24) は何かしら非0のはず。
    assert_ne!(u32::from_le_bytes(back[24..28].try_into().unwrap()), 0);
    // 不正 fd は EBADF。
    set64(&mut env, Gpr(0), abi::FSTAT);
    set64(&mut env, Gpr(7), 99);
    set64(&mut env, Gpr(6), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
}

#[test]
fn chmod_fchmod_update_stat_mode() {
    use crate::x86_64 as abi;
    // chmod/fchmod 実装（53074b01）と stat の mode 実値報告（1965c3bf）の回帰。
    // 旧実装は chmod が無害化スタブ、stat の mode は kind|0o700 の固定値だった。
    let dir = std::env::temp_dir().join(format!("polyisa-unit-chmod-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("f.txt"), b"x").unwrap();
    let path_s = dir.join("f.txt").to_string_lossy().into_owned();
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend
        .mem
        .write(VirtAddr(0x100), path_s.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100 + path_s.len() as u64), &[0])
        .unwrap();
    // chmod(path, 0o600) -> 0。
    set64(&mut env, Gpr(0), abi::CHMOD);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0o600);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // stat(path, 0x200) の st_mode（offset 24）& 0o777 は 0o600。
    set64(&mut env, Gpr(0), abi::STAT);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut back = [0u8; 144];
    env.backend
        .mem
        .read(VirtAddr(0x200), &mut back, data_access())
        .unwrap();
    let mode = u32::from_le_bytes(back[24..28].try_into().unwrap());
    assert_eq!(mode & 0o777, 0o600, "st_mode={mode:o}");
    // openat で開いて fchmod(3, 0o640) -> 0、fstat で 0o640 を確認。
    set64(&mut env, Gpr(0), abi::OPENAT);
    set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
    set64(&mut env, Gpr(0), abi::FCHMOD);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0o640);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    set64(&mut env, Gpr(0), abi::FSTAT);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    env.backend
        .mem
        .read(VirtAddr(0x200), &mut back, data_access())
        .unwrap();
    let mode = u32::from_le_bytes(back[24..28].try_into().unwrap());
    assert_eq!(mode & 0o777, 0o640, "st_mode={mode:o}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stat_root_is_dir() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend.mem.write(VirtAddr(0x100), b"/\0").unwrap();
    // stat("/", 0x200) は 0 を返し、st_mode に S_IFDIR を書く。
    set64(&mut env, Gpr(0), abi::STAT);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x218), &mut back, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(back) & 0o170000, 0o040000);
    let mut ino = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x208), &mut ino, data_access())
        .unwrap();
    let root_ino = u64::from_le_bytes(ino);
    assert_ne!(root_ino, 0);
    set64(&mut env, Gpr(0), abi::STAT);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x300);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    env.backend
        .mem
        .read(VirtAddr(0x308), &mut ino, data_access())
        .unwrap();
    assert_eq!(u64::from_le_bytes(ino), root_ino);
    env.backend.mem.write(VirtAddr(0x100), b"/..\0").unwrap();
    set64(&mut env, Gpr(0), abi::STAT);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x300);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    env.backend
        .mem
        .read(VirtAddr(0x308), &mut ino, data_access())
        .unwrap();
    assert_eq!(u64::from_le_bytes(ino), root_ino);
    // 存在しないパスは ENOENT。
    env.backend
        .mem
        .write(VirtAddr(0x100), b"/no/such/file\0")
        .unwrap();
    set64(&mut env, Gpr(0), abi::STAT);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOENT));
}

#[test]
fn lstat_sees_the_link() {
    use crate::x86_64 as abi;
    let dir = std::env::temp_dir().join(format!("polyisa-lstat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let target = dir.join("file");
    let link = dir.join("link");
    std::fs::write(&target, b"ab").unwrap();
    polyisa_host::symlink(
        target.to_str().expect("utf-8"),
        link.to_str().expect("utf-8"),
    )
    .unwrap();
    let mut path = link.into_os_string().into_encoded_bytes();
    path.push(0);
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend.mem.write(VirtAddr(0x100), &path).unwrap();
    set64(&mut env, Gpr(0), abi::LSTAT);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x218), &mut back, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(back) & 0o170000, 0o120000);
    set64(&mut env, Gpr(0), abi::STAT);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    env.backend
        .mem
        .read(VirtAddr(0x218), &mut back, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(back) & 0o170000, 0o100000);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn newfstatat_root_is_dir() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend.mem.write(VirtAddr(0x100), b"/\0").unwrap();
    // newfstatat(AT_FDCWD, "/", 0x200, 0) は 0 を返し、st_mode に S_IFDIR を書く。
    set64(&mut env, Gpr(0), abi::NEWFSTATAT);
    set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 0x200);
    set64(&mut env, Gpr(10), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x218), &mut back, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(back) & 0o170000, 0o040000);
    // 存在しないパスは ENOENT。
    env.backend
        .mem
        .write(VirtAddr(0x100), b"/no/such/file\0")
        .unwrap();
    set64(&mut env, Gpr(0), abi::NEWFSTATAT);
    set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 0x200);
    set64(&mut env, Gpr(10), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOENT));
}

#[test]
fn mkdir_rmdir_roundtrip() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let path = format!("/tmp/polyisa_mkdir_{}", std::process::id());
    let _ = std::fs::remove_dir(&path);
    env.backend
        .mem
        .write(VirtAddr(0x100), path.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100 + path.len() as u64), &[0])
        .unwrap();
    // mkdir(path) は 0 を返す。
    set64(&mut env, Gpr(0), abi::MKDIR);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0o777);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert!(std::fs::metadata(&path).is_ok());
    // 二重作成は EEXIST (17).
    set64(&mut env, Gpr(0), abi::MKDIR);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0o777);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(17));
    // rmdir(path) は 0 を返す。
    set64(&mut env, Gpr(0), abi::RMDIR);
    set64(&mut env, Gpr(7), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn mknod_fifo_and_rejects_device() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let path = format!("/tmp/polyisa_fifo_{}", std::process::id());
    let _ = std::fs::remove_file(&path);
    env.backend
        .mem
        .write(VirtAddr(0x100), path.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100 + path.len() as u64), &[0])
        .unwrap();
    set64(&mut env, Gpr(0), abi::MKNOD);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0o010000 | 0o666);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let kind = std::process::Command::new("stat")
        .args(["-c", "%F", &path])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8(kind.stdout).unwrap().trim(), "fifo");
    set64(&mut env, Gpr(0), abi::MKNOD);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0o020000 | 0o666);
    set64(&mut env, Gpr(2), 0x103);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn umask_roundtrip() {
    // umask(mask) は旧マスクを返して更新する。mkdir -p の保存・復元で使う。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.umask = 0o22;
    // umask(0o77) -> 0o22。
    set64(&mut env, Gpr(0), abi::UMASK);
    set64(&mut env, Gpr(7), 0o77);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0o22);
    // umask(0o22) -> 0o77。
    set64(&mut env, Gpr(0), abi::UMASK);
    set64(&mut env, Gpr(7), 0o22);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0o77);
}

#[test]
fn ftruncate_roundtrip() {
    // ftruncate(fd, len) は長さを変えて 0 を返す。truncate -s で使う。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let path = format!("/tmp/polyisa_ftruncate_{}", std::process::id());
    std::fs::write(&path, b"abcdef").unwrap();
    let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    assert_eq!(
        sys.fds
            .borrow_mut()
            .alloc(polyisa_kernel::FdTarget::File(f)),
        3
    );
    // ftruncate(3, 3) -> 0、大きさ 3.
    set64(&mut env, Gpr(0), abi::FTRUNCATE);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 3);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 3);
    // 不正 fd は EBADF。
    set64(&mut env, Gpr(0), abi::FTRUNCATE);
    set64(&mut env, Gpr(7), 99);
    set64(&mut env, Gpr(6), 3);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn fallocate_extends_file() {
    // fallocate(fd, 0, 0, 8) は長さ 8 にする。mode が 0 以外は EOPNOTSUPP。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let path = format!("/tmp/polyisa_fallocate_{}", std::process::id());
    let _ = std::fs::remove_file(&path);
    let f = std::fs::File::create(&path).unwrap();
    assert_eq!(
        sys.fds
            .borrow_mut()
            .alloc(polyisa_kernel::FdTarget::File(f)),
        3
    );
    set64(&mut env, Gpr(0), abi::FALLOCATE);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 8);
    set64(&mut env, Gpr(0), abi::FALLOCATE);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 1);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(95));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn rename_roundtrip() {
    // rename(old, new) は移動して 0 を返す。mv で使う。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let old = format!("/tmp/polyisa_rename_old_{}", std::process::id());
    let new = format!("/tmp/polyisa_rename_new_{}", std::process::id());
    let _ = std::fs::remove_file(&new);
    std::fs::write(&old, b"data").unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100), old.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100 + old.len() as u64), &[0])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x200), new.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x200 + new.len() as u64), &[0])
        .unwrap();
    // rename(old, new) -> 0、old は消えて new ができる。
    set64(&mut env, Gpr(0), abi::RENAME);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert!(std::fs::metadata(&old).is_err());
    assert_eq!(std::fs::read(&new).unwrap(), b"data");
    // 存在しない old は ENOENT。
    let missing = format!("/tmp/polyisa_rename_missing_{}", std::process::id());
    env.backend
        .mem
        .write(VirtAddr(0x100), missing.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100 + missing.len() as u64), &[0])
        .unwrap();
    set64(&mut env, Gpr(0), abi::RENAME);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOENT));
    let _ = std::fs::remove_file(&new);
}

#[test]
fn symlink_roundtrip() {
    // symlink(old, new) はリンクを作って 0 を返す。`ln -s` で使う。
    // 実体は host helper のためここでは番号経路と結果の写像を確かめる。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let old = String::from("/tmp/symlink_target_exists");
    let new = format!("/tmp/polyisa_symlink_{}", std::process::id());
    let _ = std::fs::remove_file(&new);
    env.backend
        .mem
        .write(VirtAddr(0x100), old.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100 + old.len() as u64), &[0])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x200), new.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x200 + new.len() as u64), &[0])
        .unwrap();
    // symlink(old, new) -> 0、new は old へのリンク。
    set64(&mut env, Gpr(0), abi::SYMLINK);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(
        std::fs::read_link(&new).unwrap(),
        std::path::PathBuf::from(old.as_str())
    );
    // 同じ new の再作成は EEXIST(17)。
    set64(&mut env, Gpr(0), abi::SYMLINK);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(17));
    // 存在しない親の下は ENOENT。
    let bad = format!("/tmp/polyisa_no_dir_{}/link", std::process::id());
    env.backend
        .mem
        .write(VirtAddr(0x200), bad.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x200 + bad.len() as u64), &[0])
        .unwrap();
    set64(&mut env, Gpr(0), abi::SYMLINK);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOENT));
    let _ = std::fs::remove_file(&new);
}

#[test]
fn link_roundtrip() {
    // link(old, new) はハードリンクを作って 0 を返す。busybox の `link` で使う。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let old = format!("/tmp/polyisa_link_old_{}", std::process::id());
    let new = format!("/tmp/polyisa_link_new_{}", std::process::id());
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    std::fs::write(&old, b"ab").unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100), old.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100 + old.len() as u64), &[0])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x200), new.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x200 + new.len() as u64), &[0])
        .unwrap();
    set64(&mut env, Gpr(0), abi::LINK);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(std::fs::read(&new).unwrap(), b"ab");
    set64(&mut env, Gpr(0), abi::LINK);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(17));
    let _ = std::fs::remove_file(&old);
    assert_eq!(std::fs::read(&new).unwrap(), b"ab");
    let missing = format!("/tmp/polyisa_link_missing_{}", std::process::id());
    env.backend
        .mem
        .write(VirtAddr(0x100), missing.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100 + missing.len() as u64), &[0])
        .unwrap();
    set64(&mut env, Gpr(0), abi::LINK);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOENT));
    let _ = std::fs::remove_file(&new);
}

#[test]
fn unlink_access_utimensat_roundtrip() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let path = format!("/tmp/polyisa_utimens_{}", std::process::id());
    let _ = std::fs::remove_file(&path);
    env.backend
        .mem
        .write(VirtAddr(0x100), path.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100 + path.len() as u64), &[0])
        .unwrap();
    // utimensat(AT_FDCWD, path) は存在するファイルの時刻を変えて
    // 0 を返す（カーネルどおり作成はしない）。
    std::fs::write(&path, b"x").unwrap();
    set64(&mut env, Gpr(0), abi::UTIMENSAT);
    set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert!(std::fs::metadata(&path).is_ok());
    // access(path) は 0 を返す。
    set64(&mut env, Gpr(0), abi::ACCESS);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // unlink(path) は 0 を返す。
    set64(&mut env, Gpr(0), abi::UNLINK);
    set64(&mut env, Gpr(7), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // 存在しない access は ENOENT.
    set64(&mut env, Gpr(0), abi::ACCESS);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOENT));
}

#[test]
fn readlinkat_proc_self_exe() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend
        .mem
        .write(VirtAddr(0x100), b"/proc/self/exe\0")
        .unwrap();
    set64(&mut env, Gpr(0), abi::READLINKAT);
    set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 0x200);
    set64(&mut env, Gpr(10), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let n = get64(&mut env, Gpr(0));
    assert!(n > 0 && n < 0x100);
    let mut back = vec![0u8; n as usize];
    env.backend
        .mem
        .read(VirtAddr(0x200), &mut back, data_access())
        .unwrap();
    assert!(back.starts_with(b"/"));
    // bufsiz=0 は EINVAL。
    set64(&mut env, Gpr(0), abi::READLINKAT);
    set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 0x200);
    set64(&mut env, Gpr(10), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn readlink_proc_self_exe() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    sys.exe_path = "/tmp/opencode/work/busybox-1.37.0/busybox".to_string();
    let mut env = bare();
    env.backend
        .mem
        .write(VirtAddr(0x100), b"/proc/self/exe\0")
        .unwrap();
    set64(&mut env, Gpr(0), abi::READLINK);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let n = get64(&mut env, Gpr(0));
    assert_eq!(n, 0x29);
    let mut back = vec![0u8; n as usize];
    env.backend
        .mem
        .read(VirtAddr(0x200), &mut back, data_access())
        .unwrap();
    assert_eq!(&back, b"/tmp/opencode/work/busybox-1.37.0/busybox");
}

#[test]
fn readlink_proc_self_fd_returns_opened_path() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let path = std::env::temp_dir().join(format!("polyisa-fdlink-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let file = std::fs::File::create(&path).unwrap();
    let fd = sys.alloc_fd(file);
    let host = path.to_str().unwrap().to_string();
    sys.remember_path(fd, host.clone());
    let proc = format!("/proc/self/fd/{fd}\0");
    env.backend
        .mem
        .write(VirtAddr(0x100), proc.as_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::READLINK);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let n = get64(&mut env, Gpr(0));
    assert_eq!(n, host.len() as u64);
    let mut back = vec![0u8; n as usize];
    env.backend
        .mem
        .read(VirtAddr(0x200), &mut back, data_access())
        .unwrap();
    assert_eq!(back, host.as_bytes());
    drop(sys);
    let _ = std::fs::remove_file(&path);
}
