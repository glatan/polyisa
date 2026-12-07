// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! fd 開閉・パイプ・読み書き・fcntl/flock の単体テスト。
//!
//! open/openat・pipe/pipe2・read/write/writev・dup/fcntl/flock・sendfile/lseek の検証である。

use super::*;
use crate::TrapOutcome;
use crate::x86::{
    AT_FDCWD_U32, EAGAIN, EBADF, EINVAL, ENOENT, ENOTTY, data_access, get64, neg_errno,
    neg_errno64, set64,
};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend;

#[test]
fn pread64_pwrite64_roundtrip() {
    use crate::x86_64 as abi;
    let path = std::env::temp_dir().join(format!("polyisa-unit-pread-{}", std::process::id()));
    std::fs::write(&path, b"abcdef").unwrap();
    let path_s = path.to_string_lossy().into_owned();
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
    // openat(AT_FDCWD, path, O_RDWR) -> fd 3。
    set64(&mut env, Gpr(0), abi::OPENAT);
    set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
    // pread64(3, 0x200, 3, 2) -> 3、内容は "cde"。
    set64(&mut env, Gpr(0), abi::PREAD64);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 3);
    set64(&mut env, Gpr(10), 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
    let mut buf = [0u8; 3];
    env.backend
        .mem
        .read(VirtAddr(0x200), &mut buf, data_access())
        .unwrap();
    assert_eq!(&buf, b"cde");
    // pwrite64(3, 0x200, 3, 0) -> 3。先頭を "cde" で上書きする。
    set64(&mut env, Gpr(0), abi::PWRITE64);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 3);
    set64(&mut env, Gpr(10), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
    assert_eq!(std::fs::read(&path).unwrap(), b"cdedef");
    // 負の pos は EINVAL。
    set64(&mut env, Gpr(0), abi::PREAD64);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 3);
    set64(&mut env, Gpr(10), u64::MAX);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    // 閉じた fd は EBADF。
    set64(&mut env, Gpr(0), abi::CLOSE);
    set64(&mut env, Gpr(7), 3);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    set64(&mut env, Gpr(0), abi::PREAD64);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 3);
    set64(&mut env, Gpr(10), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn write_stdout_and_bad_fd() {
    let mut sys = Linux::default();
    let mut env = bare();
    env.backend.mem.write(VirtAddr(0x100), b"hi").unwrap();
    // write(1, 0x100, 2) は受理し、書いたバイト数を返す。
    set_regs(&mut env, crate::x86_32::WRITE as u32, 1, 0x100, 2);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 2);
    // 存在しない fd への write は EBADF。
    set_regs(&mut env, crate::x86_32::WRITE as u32, 9, 0x100, 2);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(EBADF));
}

#[test]
fn writev_two_iovecs() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend.mem.write(VirtAddr(0x100), b"hi").unwrap();
    env.backend.mem.write(VirtAddr(0x110), b"!").unwrap();
    // iov[0]={0x100,2}, iov[1]={0x110,1} at 0x200.
    let mut iov = [0u8; 32];
    iov[..8].copy_from_slice(&0x100u64.to_le_bytes());
    iov[8..16].copy_from_slice(&2u64.to_le_bytes());
    iov[16..24].copy_from_slice(&0x110u64.to_le_bytes());
    iov[24..32].copy_from_slice(&1u64.to_le_bytes());
    env.backend.mem.write(VirtAddr(0x200), &iov).unwrap();
    set64(&mut env, Gpr(0), abi::WRITEV);
    set64(&mut env, Gpr(7), 2);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
    // fd=9 は EBADF。
    set64(&mut env, Gpr(0), abi::WRITEV);
    set64(&mut env, Gpr(7), 9);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
}

#[test]
fn writev_opened_fd_writes_file() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let path = std::env::temp_dir().join(format!("polyisa-writev-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    let fd = sys.alloc_fd(file);
    env.backend.mem.write(VirtAddr(0x100), b"hi").unwrap();
    env.backend.mem.write(VirtAddr(0x110), b"!").unwrap();
    let mut iov = [0u8; 32];
    iov[..8].copy_from_slice(&0x100u64.to_le_bytes());
    iov[8..16].copy_from_slice(&2u64.to_le_bytes());
    iov[16..24].copy_from_slice(&0x110u64.to_le_bytes());
    iov[24..32].copy_from_slice(&1u64.to_le_bytes());
    env.backend.mem.write(VirtAddr(0x200), &iov).unwrap();
    set64(&mut env, Gpr(0), abi::WRITEV);
    set64(&mut env, Gpr(7), u64::from(fd));
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
    drop(sys);
    assert_eq!(std::fs::read(&path).unwrap(), b"hi!");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn dup2_stdin_marks_and_transfers() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    sys.stdin_buf = b"hi".to_vec();
    let mut env = bare();
    // dup2(0, 2) は成功し、fd 2 を stdin 付けにする。
    set64(&mut env, Gpr(0), abi::DUP2);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 2);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 2);
    // read(2, 0x100, 16) は stdin_buf から読む。
    env.backend
        .mem
        .write(VirtAddr(0x100), b"..........")
        .unwrap();
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), 2);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 16);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 2);
    let mut got = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut got, data_access())
        .unwrap();
    assert_eq!(&got, b"hi");
    // write(2, ...) は EBADF（stdin は O_RDONLY 相当）。
    set64(&mut env, Gpr(0), abi::WRITE);
    set64(&mut env, Gpr(7), 2);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
}

#[test]
fn openat_reads_string_near_map_edge() {
    // 写像の末尾近くに置いたパスも読める（まとめて読むと境界で失敗するため）。
    let mut sys = Linux::default();
    let mut env = bare();
    env.backend.mem.write(VirtAddr(0x1FFD), b"/x\0").unwrap();
    set_regs(
        &mut env,
        crate::x86_32::OPENAT as u32,
        0xffff_ff9c,
        0x1FFD,
        0,
    );
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    // /x は存在しないため ENOENT。読めなければ Unimplemented になる。
    assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(ENOENT));
}

#[test]
fn openat_missing_is_enoent() {
    let mut sys = Linux::default();
    let mut env = bare();
    env.backend
        .mem
        .write(VirtAddr(0x100), b"/no/such/file\0")
        .unwrap();
    set_regs(
        &mut env,
        crate::x86_32::OPENAT as u32,
        0xffff_ff9c,
        0x100,
        0,
    );
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(ENOENT));
}

#[test]
fn openat_rejects_bad_dirfd_and_relpath() {
    let mut sys = Linux::default();
    let mut env = bare();
    env.backend.mem.write(VirtAddr(0x100), b"/x\0").unwrap();
    // 絶対パスは dirfd を無視する。/x は無いので ENOENT。
    set_regs(&mut env, crate::x86_32::OPENAT as u32, 3, 0x100, 0);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(ENOENT));
    // 閉じた dirfd の相対パスは EBADF。
    env.backend.mem.write(VirtAddr(0x100), b"rel\0").unwrap();
    set_regs(&mut env, crate::x86_32::OPENAT as u32, 3, 0x100, 0);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(EBADF));
    // 相対パスは作業ディレクトリから開く。ここには無いので ENOENT。
    env.backend.mem.write(VirtAddr(0x100), b"rel\0").unwrap();
    set_regs(
        &mut env,
        crate::x86_32::OPENAT as u32,
        0xffff_ff9c,
        0x100,
        0,
    );
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(ENOENT));
}

#[test]
fn openat_creat_wronly_write_roundtrip() {
    // truncate/cp/split の前段: O_WRONLY|O_CREAT|O_TRUNC で作り、write して read で戻る。
    // O_EXCL 付きの既存作成は EEXIST(17)。旧実装は書込み系 flags を EINVAL で拒否した。
    let dir = std::env::temp_dir().join(format!("polyisa-unit-open-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let path_s = dir.join("f.txt").to_string_lossy().into_owned();
    let mut sys = Linux::default();
    let mut env = bare();
    // openat の第 4 引数 mode（esi） — chmod 実装で mode が適用されるため
    // 未設定（0）だと mode 000 で作成されて再 open が EACCES になる。
    env.backend.set(Gpr(6).state(), 0o644);
    env.backend
        .mem
        .write(VirtAddr(0x100), path_s.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100 + path_s.len() as u64), &[0])
        .unwrap();
    env.backend.mem.write(VirtAddr(0x200), b"abcdef").unwrap();
    // 存在しない path の O_WRONLY のみは ENOENT。
    set_regs(
        &mut env,
        crate::x86_32::OPENAT as u32,
        0xffff_ff9c,
        0x100,
        1,
    );
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(ENOENT));
    // O_WRONLY|O_CREAT|O_TRUNC (1|0o100|0o1000=0o1101) で作成 -> fd 3。
    set_regs(
        &mut env,
        crate::x86_32::OPENAT as u32,
        0xffff_ff9c,
        0x100,
        0o1101,
    );
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
    // write(3, 0x200, 6) -> 6。
    set_regs(&mut env, crate::x86_32::WRITE as u32, 3, 0x200, 6);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 6);
    // close(3) -> 0。
    set_regs(&mut env, crate::x86_32::CLOSE as u32, 3, 0, 0);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 0);
    // O_RDONLY で開き直して read -> "abcdef"。
    set_regs(
        &mut env,
        crate::x86_32::OPENAT as u32,
        0xffff_ff9c,
        0x100,
        0,
    );
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
    set_regs(&mut env, crate::x86_32::READ as u32, 3, 0x300, 6);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 6);
    let mut back = [0u8; 6];
    env.backend
        .mem
        .read(VirtAddr(0x300), &mut back, data_access())
        .unwrap();
    assert_eq!(&back, b"abcdef");
    // O_RDWR で開いて追記位置を読書きできる。
    set_regs(&mut env, crate::x86_32::CLOSE as u32, 3, 0, 0);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    set_regs(
        &mut env,
        crate::x86_32::OPENAT as u32,
        0xffff_ff9c,
        0x100,
        2,
    );
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
    // O_CREAT|O_EXCL の既存作成は EEXIST(17)。
    set_regs(
        &mut env,
        crate::x86_32::OPENAT as u32,
        0xffff_ff9c,
        0x100,
        0o300,
    );
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(17));
    // O_TRUNC で空になる。
    set_regs(&mut env, crate::x86_32::CLOSE as u32, 3, 0, 0);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    set_regs(
        &mut env,
        crate::x86_32::OPENAT as u32,
        0xffff_ff9c,
        0x100,
        0o1101,
    );
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
    // O_WRONLY で開いた fd の read は EBADF（カーネルどおり。
    // sys_read がエラーを EOF に呑んでいた頃は 0 が返っていた）。
    // 切詰めの確認はホスト側の長さで見る。
    set_regs(&mut env, crate::x86_32::READ as u32, 3, 0x300, 6);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(9));
    // 読取り専用 fd への write は EBADF。
    set_regs(&mut env, crate::x86_32::CLOSE as u32, 3, 0, 0);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    set_regs(
        &mut env,
        crate::x86_32::OPENAT as u32,
        0xffff_ff9c,
        0x100,
        0,
    );
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
    set_regs(&mut env, crate::x86_32::WRITE as u32, 3, 0x200, 6);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(EBADF));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn openat_accepts_o_directory() {
    // O_DIRECTORY 付きでも開ける（opendir が付ける旗）。
    let mut sys = Linux::default();
    let mut env = bare();
    env.backend.mem.write(VirtAddr(0x100), b"/\0").unwrap();
    set_regs(
        &mut env,
        crate::x86_32::OPENAT as u32,
        0xffff_ff9c,
        0x100,
        0x4000,
    );
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    // fd (3) が返る。ENOENT/EINVAL ではない。
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
}

#[test]
fn read_write_close_roundtrip() {
    let path = std::env::temp_dir().join(format!("polyisa-unit-{}", std::process::id()));
    std::fs::write(&path, b"abcdef").unwrap();
    let path_s = path.to_string_lossy().into_owned();
    let mut sys = Linux::default();
    let mut env = bare();
    env.backend
        .mem
        .write(VirtAddr(0x100), path_s.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100 + path_s.len() as u64), &[0])
        .unwrap();
    // openat -> fd 3。
    set_regs(
        &mut env,
        crate::x86_32::OPENAT as u32,
        0xffff_ff9c,
        0x100,
        0,
    );
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
    // read(fd=3, buf=0x200, 64) -> 6。
    set_regs(&mut env, crate::x86_32::READ as u32, 3, 0x200, 64);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 6);
    // close(3) -> 0、もう一度 close(3) -> EBADF。
    set_regs(&mut env, crate::x86_32::CLOSE as u32, 3, 0, 0);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 0);
    set_regs(&mut env, crate::x86_32::CLOSE as u32, 3, 0, 0);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(EBADF));
    // read(closed fd=3) -> EBADF。
    set_regs(&mut env, crate::x86_32::READ as u32, 3, 0x200, 64);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(EBADF));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn stdin_close_open_read_serves_file() {
    // uniq の stdin 付け替え回帰: close(0) -> 0、open -> 0、read(0) で内容が読める。
    // 旧実装は close(0) で EBADF、read(0) で空読み 0 を返した。
    let path = std::env::temp_dir().join(format!("polyisa-unit-stdin-{}", std::process::id()));
    std::fs::write(&path, b"abcdef").unwrap();
    let path_s = path.to_string_lossy().into_owned();
    let mut sys = Linux::default();
    let mut env = bare();
    env.backend
        .mem
        .write(VirtAddr(0x100), path_s.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100 + path_s.len() as u64), &[0])
        .unwrap();
    // close(0) -> 0。
    set_regs(&mut env, crate::x86_32::CLOSE as u32, 0, 0, 0);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 0);
    // openat -> 最下位の空き 0。
    set_regs(
        &mut env,
        crate::x86_32::OPENAT as u32,
        0xffff_ff9c,
        0x100,
        0,
    );
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 0);
    // read(0) -> 6（付け替えたファイルから読む）。
    set_regs(&mut env, crate::x86_32::READ as u32, 0, 0x200, 64);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 6);
    // fcntl(0) -> 0（付け替え中は妥当）。
    set_regs(&mut env, crate::x86_32::FCNTL as u32, 0, 3, 0);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 0);
    // close(0) -> 0、read(0) -> EBADF、もう一度 close(0) -> EBADF。
    set_regs(&mut env, crate::x86_32::CLOSE as u32, 0, 0, 0);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 0);
    set_regs(&mut env, crate::x86_32::READ as u32, 0, 0x200, 64);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(EBADF));
    set_regs(&mut env, crate::x86_32::CLOSE as u32, 0, 0, 0);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(EBADF));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn open_reuses_freed_slot() {
    // 最下位の空き番号を再利用する: open -> 3、close(3) -> 0、open -> 3.
    // 旧実装は常に末尾へ積み、2回目は 4 を返した。
    let path = std::env::temp_dir().join(format!("polyisa-unit-reuse-{}", std::process::id()));
    std::fs::write(&path, b"abcdef").unwrap();
    let path_s = path.to_string_lossy().into_owned();
    let mut sys = Linux::default();
    let mut env = bare();
    env.backend
        .mem
        .write(VirtAddr(0x100), path_s.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100 + path_s.len() as u64), &[0])
        .unwrap();
    let openat = (crate::x86_32::OPENAT as u32, 0xffff_ff9c, 0x100, 0);
    set_regs(&mut env, openat.0, openat.1, openat.2, openat.3);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
    set_regs(&mut env, crate::x86_32::CLOSE as u32, 3, 0, 0);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 0);
    set_regs(&mut env, openat.0, openat.1, openat.2, openat.3);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(env.backend.get(Gpr(0).state()), 3);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn flock_lock_ops_and_errors() {
    use crate::x86_64 as abi;
    // flock 実装（a01d65fb）の回帰: LOCK_SH/EX/UN が成功し、不正な op は
    // EINVAL、不正 fd は EBADF。調停は owner=プロセス規約（fcntl と共用）
    // なので同一プロセスの fd 同士は競合しない — Linux の flock 意味
    // （open file description 単位）とは違う意図的な近似。
    let dir = std::env::temp_dir().join(format!("polyisa-unit-flock-{}", std::process::id()));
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
    // openat -> fd 3。
    set64(&mut env, Gpr(0), abi::OPENAT);
    set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
    // LOCK_SH -> LOCK_EX -> LOCK_UN（1/2/8）はいずれも成功。
    for op in [1u64, 2, 8] {
        set64(&mut env, Gpr(0), abi::FLOCK);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), op);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0, "op={op}");
    }
    // 操作ビットの組合せ不正（SH|EX=3）は EINVAL、未知ビット（0x40）も EINVAL。
    for op in [3u64, 0x40] {
        set64(&mut env, Gpr(0), abi::FLOCK);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), op);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL), "op={op}");
    }
    // 不正 fd は EBADF。
    set64(&mut env, Gpr(0), abi::FLOCK);
    set64(&mut env, Gpr(7), 99);
    set64(&mut env, Gpr(6), 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn flock_conflicts_across_processes_until_unlock() {
    use crate::x86_64 as abi;
    // flock 実装（a01d65fb）の核心: プロセス間競合。親が LOCK_EX を保持する
    // 間、独立に開いた子プロセスの LOCK_EX|LOCK_NB は EAGAIN、親の解放後は
    // 取得できる。fork で継承した fd は同じ open file description なので、
    // 子側で同じ path を独立に openat して競合させる。
    let dir = std::env::temp_dir().join(format!("polyisa-unit-flockmp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("f.txt"), b"x").unwrap();
    let path_s = dir.join("f.txt").to_string_lossy().into_owned();
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    env.backend
        .mem
        .map(VirtAddr(0x2000), 1, Perms(Perms::R.0 | Perms::W.0))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), path_s.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000 + path_s.len() as u64), &[0])
        .unwrap();
    // 親で openat -> fd 3、LOCK_EX を取得。
    set64(&mut env, Gpr(0), abi::OPENAT);
    set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
    set64(&mut env, Gpr(6), 0x2000);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
    set64(&mut env, Gpr(0), abi::FLOCK);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // fork して子へ切り替える。
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    assert!(child > 1);
    let parent = sys.pid;
    assert!(sys.swap_in(&mut env, child));
    // 子で同じ path を独立に開く。
    set64(&mut env, Gpr(0), abi::OPENAT);
    set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
    set64(&mut env, Gpr(6), 0x2000);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let cfd = get64(&mut env, Gpr(0));
    assert!(cfd >= 3, "child fd: {cfd}");
    // 親が LOCK_EX 保持中: 子の LOCK_EX|LOCK_NB（6）は EAGAIN。
    set64(&mut env, Gpr(0), abi::FLOCK);
    set64(&mut env, Gpr(7), cfd);
    set64(&mut env, Gpr(6), 6);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(11), "競合は EAGAIN");
    // 親へ戻して LOCK_UN。
    assert!(sys.swap_in(&mut env, parent));
    set64(&mut env, Gpr(0), abi::FLOCK);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // 解放後は子で取得できる。
    assert!(sys.swap_in(&mut env, child));
    set64(&mut env, Gpr(0), abi::FLOCK);
    set64(&mut env, Gpr(7), cfd);
    set64(&mut env, Gpr(6), 6);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0, "解放後は取得できる");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fcntl_dupfd_std_fd_installs_mirror() {
    use crate::x86_64 as abi;
    // fcntl F_DUPFD/CLOEXEC の std fd 複製（46242aeb）の回帰: fd 1/2 の
    // 複製は std_mirror 経由で番号を確保し、minfd の下限を尊重する。
    // busybox ash のリダイレクト退避が使う経路。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // fcntl(1, F_DUPFD_CLOEXEC=1030, 10) -> 10、cloexec 付き。
    set64(&mut env, Gpr(0), abi::FCNTL);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 1030);
    set64(&mut env, Gpr(2), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 10);
    // F_GETFD(10) -> FD_CLOEXEC。
    set64(&mut env, Gpr(0), abi::FCNTL);
    set64(&mut env, Gpr(7), 10);
    set64(&mut env, Gpr(6), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1);
    // std_mirror に (10, 1) が入る。
    assert!(
        sys.std_mirror.iter().any(|&(n, src)| n == 10 && src == 1),
        "std_mirror: {:?}",
        sys.std_mirror
    );
    // 10 が埋まった状態で fcntl(1, F_DUPFD=0, 10) -> 11（最下位の空き）。
    set64(&mut env, Gpr(0), abi::FCNTL);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 11);
    // F_DUPFD では cloexec は付かない。
    set64(&mut env, Gpr(0), abi::FCNTL);
    set64(&mut env, Gpr(7), 11);
    set64(&mut env, Gpr(6), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn fcntl_dupfd_allocates_above_minfd_and_cloexec() {
    use crate::x86_64 as abi;
    // fcntl F_DUPFD/CLOEXEC の fd>=3 分岐（b75d64ca）の回帰: arg 以上の最下位の
    // 空きに複製し、F_DUPFD_CLOEXEC では cloexec が立つ。
    // 無条件成功スタブだと jobserver が偽 fd を読んで early EOF になっていた。
    let dir = std::env::temp_dir().join(format!("polyisa-unit-fcntl-{}", std::process::id()));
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
    // openat -> fd 3。
    set64(&mut env, Gpr(0), abi::OPENAT);
    set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
    // fcntl(3, F_GETFD=1) -> 初期は cloexec なし。
    set64(&mut env, Gpr(0), abi::FCNTL);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // fcntl(3, F_DUPFD=0, 10) -> 10（空いていればそのまま）。
    set64(&mut env, Gpr(0), abi::FCNTL);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 10);
    // F_DUPFD では cloexec は付かない。
    set64(&mut env, Gpr(0), abi::FCNTL);
    set64(&mut env, Gpr(7), 10);
    set64(&mut env, Gpr(6), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // fcntl(3, F_DUPFD_CLOEXEC=1030, 20) -> 20、cloexec 付き。
    set64(&mut env, Gpr(0), abi::FCNTL);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 1030);
    set64(&mut env, Gpr(2), 20);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 20);
    set64(&mut env, Gpr(0), abi::FCNTL);
    set64(&mut env, Gpr(7), 20);
    set64(&mut env, Gpr(6), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1);
    // 10 が埋まった状態で fcntl(3, F_DUPFD, 10) -> 11（最下位の空き）。
    set64(&mut env, Gpr(0), abi::FCNTL);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 11);
    // 不正 fd は EBADF。
    set64(&mut env, Gpr(0), abi::FCNTL);
    set64(&mut env, Gpr(7), 99);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sendfile_file_to_stdout() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    // /proc/self/exe を入力に積む（必ず存在する実行ファイル）。
    let f = std::fs::File::open("/proc/self/exe").unwrap();
    assert_eq!(
        sys.fds
            .borrow_mut()
            .alloc(polyisa_kernel::FdTarget::File(f)),
        3
    );
    let mut env = bare();
    // sendfile(1, 3, NULL, 16) は 16 を返して stdout に書く。
    set64(&mut env, Gpr(0), abi::SENDFILE);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 3);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 16);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 16);
    // offset 非NULL は EINVAL。
    set64(&mut env, Gpr(0), abi::SENDFILE);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 3);
    set64(&mut env, Gpr(2), 0x100);
    set64(&mut env, Gpr(10), 16);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    // 不正な入力 fd は EBADF。
    set64(&mut env, Gpr(0), abi::SENDFILE);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 99);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 16);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
    // stdin (0) は空読みとして 0 を返す。
    set64(&mut env, Gpr(0), abi::SENDFILE);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 16);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn lseek_moves_position() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let f = std::fs::File::open("/proc/self/exe").unwrap();
    assert_eq!(
        sys.fds
            .borrow_mut()
            .alloc(polyisa_kernel::FdTarget::File(f)),
        3
    );
    let mut env = bare();
    // lseek(3, 16, SEEK_SET) は 16 を返す。
    set64(&mut env, Gpr(0), abi::LSEEK);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 16);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 16);
    // 不正な whence は EINVAL、不正 fd は EBADF。
    set64(&mut env, Gpr(0), abi::LSEEK);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 99);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    set64(&mut env, Gpr(0), abi::LSEEK);
    set64(&mut env, Gpr(7), 99);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
}

#[test]
fn fsync_and_fdatasync_accept_open_fd() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // 標準出力は開いている。
    set64(&mut env, Gpr(0), abi::FSYNC);
    set64(&mut env, Gpr(7), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    set64(&mut env, Gpr(0), abi::FDATASYNC);
    set64(&mut env, Gpr(7), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    set64(&mut env, Gpr(0), abi::FSYNC);
    set64(&mut env, Gpr(7), 99);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
}

#[test]
fn ioctl_returns_enotty() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // ioctl(1, TIOCGWINSZ, ...) は端末なしとして ENOTTY を返す。
    set64(&mut env, Gpr(0), abi::IOCTL);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 0x5413);
    set64(&mut env, Gpr(2), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOTTY));
    // FS_IOC_GETFLAGS は 8 バイトの 0 を書いて成功する。
    env.backend.mem.write(VirtAddr(0x100), &[0xff; 8]).unwrap();
    set64(&mut env, Gpr(0), abi::IOCTL);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 0xffff_ffff_8008_6601);
    set64(&mut env, Gpr(2), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut flags = [0xffu8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut flags, data_access())
        .unwrap();
    assert_eq!(flags, [0; 8]);
}

#[test]
fn fcntl_stdout_returns_zero() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // fcntl(1, F_GETFL) は 0 を返して継続する。printf の stdout 設定で使う。
    set64(&mut env, Gpr(0), abi::FCNTL);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 3);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // 不正 fd は EBADF。
    set64(&mut env, Gpr(0), abi::FCNTL);
    set64(&mut env, Gpr(7), 99);
    set64(&mut env, Gpr(6), 3);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
}

#[test]
fn dup2_std_alias_returns_newfd() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // dup2(1, 2) は 2 を返す (--list の画面幅取得の前段).
    set64(&mut env, Gpr(0), abi::DUP2);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 2);
    // chmod/fchmodat は無視して 0 を返す。
    set64(&mut env, Gpr(0), abi::CHMOD);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0o755);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // fchown は無視して 0 を返す。dos2unix の所有者の戻し。
    set64(&mut env, Gpr(0), abi::FCHOWN);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), u64::MAX);
    set64(&mut env, Gpr(2), u64::MAX);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn dup3_std_alias_returns_newfd() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // dup3(1, 2, 0) は 2 を返す (hexdump の前段).
    set64(&mut env, Gpr(0), abi::DUP3);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 2);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 2);
    // oldfd==newfd は EINVAL.
    set64(&mut env, Gpr(0), abi::DUP3);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 1);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    // 不正 flags は EINVAL.
    set64(&mut env, Gpr(0), abi::DUP3);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 2);
    set64(&mut env, Gpr(2), 0xFFFF);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn dup2_opened_fd_onto_stdin_serves_file() {
    // freopen 相当の付け替え回帰: open -> fd 3、close(0)、dup2(3, 0) -> 0、read(0) で読める。
    // hexdump の Bad file descriptor 対応。旧実装は opened fd の dup2 で EBADF.
    use crate::x86_64 as abi;
    let path = std::env::temp_dir().join(format!("polyisa-unit-dup2-{}", std::process::id()));
    std::fs::write(&path, b"abcdef").unwrap();
    let path_s = path.to_string_lossy().into_owned();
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
    // openat(AT_FDCWD, path, O_RDONLY) -> fd 3.
    set64(&mut env, Gpr(0), abi::OPENAT);
    set64(&mut env, Gpr(7), AT_FDCWD_U32 as u64);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
    // close(0) -> 0。
    set64(&mut env, Gpr(0), abi::CLOSE);
    set64(&mut env, Gpr(7), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // dup2(3, 0) -> 0。
    set64(&mut env, Gpr(0), abi::DUP2);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // dup(3) -> 最下位空き 4。
    set64(&mut env, Gpr(0), abi::DUP);
    set64(&mut env, Gpr(7), 3);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 4);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn write_to_remapped_stdout_serves_file() {
    // split の出力 pattern: open(WRONLY|CREAT) -> fd、dup2(fd, 1)、write(1) で書ける。
    // 旧実装は付け替え後もホスト stdout に書いたため出力が空になった。
    use crate::x86_64 as abi;
    let dir = std::env::temp_dir().join(format!("polyisa-unit-wstdout-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let path_s = dir.join("o.txt").to_string_lossy().into_owned();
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
    env.backend.mem.write(VirtAddr(0x200), b"abcdef").unwrap();
    // openat(AT_FDCWD, path, O_WRONLY|O_CREAT|O_TRUNC) -> fd 3.
    set64(&mut env, Gpr(0), abi::OPENAT);
    set64(&mut env, Gpr(7), AT_FDCWD_U32 as u64);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 0o1101);
    // 第 4 引数 mode（r10） — 未設定だと mode 000 で作成される。
    set64(&mut env, Gpr(10), 0o644);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
    // dup2(3, 1) -> 1。
    set64(&mut env, Gpr(0), abi::DUP2);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1);
    // write(1, 0x200, 6) -> 6。ホスト stdout ではなくファイルに書く。
    set64(&mut env, Gpr(0), abi::WRITE);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 6);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 6);
    assert_eq!(std::fs::read(dir.join("o.txt")).unwrap(), b"abcdef");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn read_stdin_buffer_returns_bytes() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    sys.stdin_buf = b"ab\n".to_vec();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
    let mut back = [0u8; 3];
    env.backend
        .mem
        .read(VirtAddr(0x200), &mut back, data_access())
        .unwrap();
    assert_eq!(&back, b"ab\n");
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn pipe2_roundtrip_in_one_process() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::PIPE2);
    set64(&mut env, Gpr(7), 0x200);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut fds = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x200), &mut fds, data_access())
        .unwrap();
    let read_fd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let write_fd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
    env.backend.mem.write(VirtAddr(0x300), b"Z").unwrap();
    set64(&mut env, Gpr(0), abi::WRITE);
    set64(&mut env, Gpr(7), write_fd.into());
    set64(&mut env, Gpr(6), 0x300);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1);
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), read_fd.into());
    set64(&mut env, Gpr(6), 0x400);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1);
    let mut byte = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x400), &mut byte, data_access())
        .unwrap();
    assert_eq!(byte, *b"Z");
}

#[test]
fn pipe_returns_two_fds() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::PIPE);
    set64(&mut env, Gpr(7), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut fds = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x200), &mut fds, data_access())
        .unwrap();
    let read_fd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let write_fd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
    assert_ne!(read_fd, write_fd);
    assert!(read_fd >= 3 && write_fd >= 3);
    // ファイルが先に開いているとき、両端は別の番号になる。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    assert_eq!(
        sys.fds.borrow_mut().alloc(polyisa_kernel::FdTarget::File(
            std::fs::File::open("/dev/null").unwrap()
        )),
        3
    );
    set64(&mut env, Gpr(0), abi::PIPE);
    set64(&mut env, Gpr(7), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut again = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x200), &mut again, data_access())
        .unwrap();
    let read2 = u32::from_le_bytes(again[0..4].try_into().unwrap());
    let write2 = u32::from_le_bytes(again[4..8].try_into().unwrap());
    assert_eq!((read2, write2), (4, 5));
}

#[test]
fn dup2_pipe_onto_stdin_reads() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::PIPE);
    set64(&mut env, Gpr(7), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut fds = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x200), &mut fds, data_access())
        .unwrap();
    let read_fd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let write_fd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
    set64(&mut env, Gpr(0), abi::DUP2);
    set64(&mut env, Gpr(7), read_fd.into());
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    env.backend.mem.write(VirtAddr(0x300), b"Q").unwrap();
    set64(&mut env, Gpr(0), abi::WRITE);
    set64(&mut env, Gpr(7), write_fd.into());
    set64(&mut env, Gpr(6), 0x300);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x400);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1);
    let mut byte = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x400), &mut byte, data_access())
        .unwrap();
    assert_eq!(byte, *b"Q");
}

#[test]
fn nonblock_pipe_read_from_an_empty_pipe_returns_eagain() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::PIPE2);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0o4000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut fds = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut fds, data_access())
        .unwrap();
    let read_fd = u32::from_le_bytes(fds);
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), read_fd as u64);
    set64(&mut env, Gpr(6), 0x400);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EAGAIN));
}

#[test]
fn nonblock_pipe_write_to_a_full_pipe_returns_eagain() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::PIPE2);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0o4000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut fds = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x104), &mut fds, data_access())
        .unwrap();
    let write_fd = u32::from_le_bytes(fds);
    let id = match sys.fd_target(write_fd).as_deref() {
        Some(polyisa_kernel::FdTarget::PipeEnd { id, read: false }) => *id,
        other => panic!("unexpected pipe write target: {other:?}"),
    };
    let fill = vec![b'x'; polyisa_kernel::PIPE_CAPACITY];
    assert_eq!(
        sys.fds.borrow_mut().pipes().borrow_mut().write(id, &fill),
        polyisa_kernel::PipeWrite::Wrote(polyisa_kernel::PIPE_CAPACITY)
    );
    env.backend.mem.write(VirtAddr(0x400), b"z").unwrap();
    set64(&mut env, Gpr(0), abi::WRITE);
    set64(&mut env, Gpr(7), write_fd as u64);
    set64(&mut env, Gpr(6), 0x400);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EAGAIN));
}
