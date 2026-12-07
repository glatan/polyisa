// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC Linux syscall 状態機械と LWS 原子的操作の単体テストである。

use super::*;
use crate::parisc::{lws, nr, oflag, sig};
use polyisa_guest_parisc::CpuState;
use polyisa_mem::Perms;

fn env() -> BareEnv {
    BareEnv::new(core::mem::size_of::<CpuState>())
}

fn set_r(env: &mut BareEnv, r: u8, v: u64) {
    env.backend.set(sem::Gr(r).state(), v);
}

fn get_r(env: &mut BareEnv, r: u8) -> u64 {
    env.backend.get(sem::Gr(r).state())
}

/// `syscall.tbl` の表と `syscall_name` の ABI 引きが一致する。
#[test]
fn parisc_syscall_table_matches_guest_abi() {
    assert_eq!(
        crate::syscall_name(crate::GuestAbi::PariscLinux, 4),
        Some("write")
    );
    assert_eq!(
        crate::syscall_name(crate::GuestAbi::PariscLinux, 59),
        Some("uname")
    );
    assert_eq!(
        crate::syscall_name(crate::GuestAbi::PariscLinux, 222),
        Some("exit_group")
    );
    assert_eq!(
        crate::syscall_name(crate::GuestAbi::PariscLinux, 9999),
        None
    );
    // 表は番号昇順（binary_search が成り立つ）。
    for w in crate::parisc::SYSCALLS.windows(2) {
        assert!(w[0].0 < w[1].0, "表が昇順でない: {w:?}");
    }
}

/// 未実装 syscall は ENOSYS を r28 に返して続ける。
#[test]
fn unimplemented_syscall_returns_enosys_and_continues() {
    let mut sys = Linux::new();
    let mut env = env();
    set_r(&mut env, 20, 9999);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::SYSCALL),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 28), (-(errno::ENOSYS as i64)) as u64);
}

/// `exit_group` は Exit として返る（r28 は触らない）。
#[test]
fn exit_group_returns_exit_outcome() {
    let mut sys = Linux::new();
    let mut env = env();
    set_r(&mut env, 20, crate::parisc::nr::EXIT_GROUP);
    set_r(&mut env, 26, 7);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::SYSCALL),
        TrapOutcome::Exit(7)
    ));
}

/// write(1,…) は stdout に乗り、戻り値はバイト数。
#[test]
fn write_captures_stdout() {
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x4000), b"ok\n\0").unwrap();
    set_r(&mut env, 20, crate::parisc::nr::WRITE);
    set_r(&mut env, 26, 1);
    set_r(&mut env, 25, 0x4000);
    set_r(&mut env, 24, 3);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::SYSCALL),
        TrapOutcome::Handled
    ));
    assert_eq!(sys.io.stdout, b"ok\n");
    assert_eq!(get_r(&mut env, 28), 3);
}

/// open/read/close の FdTable 往復。
#[test]
fn open_read_close_roundtrip() {
    let dir = std::env::temp_dir().join("polyisa-parisc-open");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("t.txt");
    std::fs::write(&p, b"hello").unwrap();
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    let ps = p.to_str().unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x4000), ps.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x4000 + ps.len() as u64), &[0])
        .unwrap();
    // open(path, O_RDONLY=0)
    set_r(&mut env, 20, crate::parisc::nr::OPEN);
    set_r(&mut env, 26, 0x4000);
    set_r(&mut env, 25, 0);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::SYSCALL),
        TrapOutcome::Handled
    ));
    let fd = get_r(&mut env, 28);
    assert_eq!(fd, 3);
    // read(fd, buf, 5)
    set_r(&mut env, 20, crate::parisc::nr::READ);
    set_r(&mut env, 26, fd);
    set_r(&mut env, 25, 0x8000);
    set_r(&mut env, 24, 5);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::SYSCALL),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 28), 5);
    assert_eq!(sys.read_bytes(&mut env, 0x8000, 5).unwrap(), b"hello");
    // close(fd)
    set_r(&mut env, 20, crate::parisc::nr::CLOSE);
    set_r(&mut env, 26, fd);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::SYSCALL),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 28), 0);
    // 再 read は EBADF。
    set_r(&mut env, 20, crate::parisc::nr::READ);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::SYSCALL),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 28), (-(errno::EBADF as i64)) as u64);
}

/// stat64（104B）のレイアウト: dev u64@0, mode@16, uid@24,
/// size i64@48, ino u64@96。
// Ref: SRC-LINUX (7.3) — arch/parisc/include/uapi/asm/stat.h.
#[test]
fn stat64_layout_matches_hppa() {
    let dir = std::env::temp_dir().join("polyisa-parisc-stat");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("s.txt");
    std::fs::write(&p, b"xyz").unwrap();
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    let ps = p.to_str().unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x4000), ps.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x4000 + ps.len() as u64), &[0])
        .unwrap();
    // stat64(path, buf)
    set_r(&mut env, 20, crate::parisc::nr::STAT64);
    set_r(&mut env, 26, 0x4000);
    set_r(&mut env, 25, 0x8000);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::SYSCALL),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 28), 0);
    let mode = sys.get32(&mut env, 0x8000 + 16).unwrap();
    assert_eq!(mode & 0o170000, 0o100000, "通常ファイル");
    assert_eq!(sys.get64(&mut env, 0x8000 + 48), Some(3), "size");
    assert_ne!(sys.get64(&mut env, 0x8000 + 96), Some(0), "ino");
}

/// getdents64（linux_dirent64、BE）: reclen は 8 整列、末尾に
/// 達したら 0。`.`/`..` は合成しない。
#[test]
fn getdents64_records_be() {
    let dir = std::env::temp_dir().join("polyisa-parisc-dents");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a"), b"").unwrap();
    std::fs::write(dir.join("b"), b"").unwrap();
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x8000), 4, Perms::RW).unwrap();
    let ps = dir.to_str().unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x4000), ps.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x4000 + ps.len() as u64), &[0])
        .unwrap();
    // open(dir, O_RDONLY|O_DIRECTORY(1<<12))
    set_r(&mut env, 20, crate::parisc::nr::OPEN);
    set_r(&mut env, 26, 0x4000);
    set_r(&mut env, 25, 1 << 12);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::SYSCALL),
        TrapOutcome::Handled
    ));
    let fd = get_r(&mut env, 28);
    assert_eq!(fd, 3);
    // getdents64(fd, buf, 4096)
    set_r(&mut env, 20, crate::parisc::nr::GETDENTS64);
    set_r(&mut env, 26, fd);
    set_r(&mut env, 25, 0x8000);
    set_r(&mut env, 24, 4096);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::SYSCALL),
        TrapOutcome::Handled
    ));
    let n = get_r(&mut env, 28);
    assert!(n >= 48, "2 エントリ分以上: {n}");
    // 先頭レコードの reclen（u16 @+16、BE）が 8 整列。
    let reclen = sys.get16(&mut env, 0x8000 + 16).unwrap();
    assert_eq!(reclen % 8, 0);
    assert!(reclen >= 24);
    // 2 回目は 0（走査位置の終端）。
    assert!(matches!(
        sys.handle_trap(&mut env, gate::SYSCALL),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 28), 0);
}

/// fstatat64（AT_FDCWD + AT_SYMLINK_NOFOLLOW）と pread64 の
/// (hi,lo) 語対。
#[test]
fn fstatat64_and_pread64_hi_lo() {
    let dir = std::env::temp_dir().join("polyisa-parisc-fstatat");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("f.txt");
    std::fs::write(&p, b"0123456789").unwrap();
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    let ps = p.to_str().unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x4000), ps.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x4000 + ps.len() as u64), &[0])
        .unwrap();
    // fstatat64(AT_FDCWD=-100, path, buf, 0)
    set_r(&mut env, 20, crate::parisc::nr::FSTATAT64);
    set_r(&mut env, 26, (-100i64) as u64);
    set_r(&mut env, 25, 0x4000);
    set_r(&mut env, 24, 0x8000);
    set_r(&mut env, 23, 0);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::SYSCALL),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 28), 0);
    assert_eq!(sys.get64(&mut env, 0x8000 + 48), Some(10));
    // open + pread64(fd, buf, 4, hi=0, lo=3) → "3456"
    set_r(&mut env, 20, crate::parisc::nr::OPEN);
    set_r(&mut env, 26, 0x4000);
    set_r(&mut env, 25, 0);
    sys.handle_trap(&mut env, gate::SYSCALL);
    let fd = get_r(&mut env, 28);
    set_r(&mut env, 20, crate::parisc::nr::PREAD64);
    set_r(&mut env, 26, fd);
    set_r(&mut env, 25, 0x8100);
    set_r(&mut env, 24, 4);
    set_r(&mut env, 23, 0); // poshi
    set_r(&mut env, 22, 3); // poslo
    assert!(matches!(
        sys.handle_trap(&mut env, gate::SYSCALL),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 28), 4);
    assert_eq!(sys.read_bytes(&mut env, 0x8100, 4).unwrap(), b"3456");
}

/// getrlimit（u32×2）は NOFILE=7 で FdTable 上限を返す。
#[test]
fn getrlimit_writes_hppa32_rlimit() {
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    set_r(&mut env, 20, crate::parisc::nr::GETRLIMIT);
    set_r(&mut env, 26, crate::parisc::res::NOFILE); // 7
    set_r(&mut env, 25, 0x4000);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::SYSCALL),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 28), 0);
    assert_eq!(sys.get32(&mut env, 0x4000), Some(1024));
    assert_eq!(sys.get32(&mut env, 0x4004), Some(1024));
}

/// fork/clone/execve/wait4 は ENOSYS。
#[test]
fn process_syscalls_are_enosys() {
    let mut sys = Linux::new();
    let mut env = env();
    for &n in &[
        crate::parisc::nr::FORK,
        crate::parisc::nr::CLONE,
        crate::parisc::nr::EXECVE,
        crate::parisc::nr::WAIT4,
    ] {
        set_r(&mut env, 20, n);
        assert!(matches!(
            sys.handle_trap(&mut env, gate::SYSCALL),
            TrapOutcome::Handled
        ));
        assert_eq!(
            get_r(&mut env, 28),
            (-(errno::ENOSYS as i64)) as u64,
            "nr {n}"
        );
    }
}

/// 0x100/0xb0 以外のゲートウェイ番地は Unimplemented。
#[test]
fn unknown_gateway_offset_is_unimplemented() {
    let mut sys = Linux::new();
    let mut env = env();
    assert!(matches!(
        sys.handle_trap(&mut env, 0x00),
        TrapOutcome::Unimplemented
    ));
    assert!(matches!(
        sys.handle_trap(&mut env, 0x400),
        TrapOutcome::Unimplemented
    ));
}

/// LWS which=1（ELF64 CAS 入口）は 32 ビットカーネルどおり
/// ENOSYS を r21 に返す。which<5 のディスパッチ前に
/// `ldo R%lws_table(%r1),%r28` が走るため r28 は lws_table の
/// 番地で破壊される。
// Ref: SRC-LINUX — syscall.S `lws_compare_and_swap64` は
// !CONFIG_64BIT で `lws_exit_nosys` に分岐。`lws_start` の
// "Scratch use of r28"（syscall.S:514）。
#[test]
fn lws_cas64_is_enosys_on_32bit() {
    let mut sys = Linux::new();
    let mut env = env();
    set_r(&mut env, 20, lws::CAS64);
    set_r(&mut env, 28, 0xdead_beef);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::LWS),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 21), (-(errno::ENOSYS as i64)) as u64);
    assert_eq!(get_r(&mut env, 28), lws::TABLE_ADDR);
}

/// which>=5 の ENOSYS は `comiclr,>>`→`b,n lws_exit_nosys` が
/// `ldo R%lws_table,%r28` より先に分岐するため r28 は不変。
// Ref: SRC-LINUX — syscall.S `lws_start`（syscall.S:509-514）。
#[test]
fn lws_invalid_which_is_enosys_and_keeps_r28() {
    let mut sys = Linux::new();
    let mut env = env();
    set_r(&mut env, 20, lws::ENTRIES); // which=5
    set_r(&mut env, 28, 0xdead_beef);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::LWS),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 21), (-(errno::ENOSYS as i64)) as u64);
    assert_eq!(get_r(&mut env, 28), 0xdead_beef);
}

/// LWS which=0（CAS）のプローブ域フォルトは r28=1・r21=-EFAULT
/// （カーネルの lws_fault と同じ）。
// Ref: SRC-LINUX — syscall.S `lws_fault`: ldo 1,%r28 / -EFAULT,%r21。
#[test]
fn lws_cas_fault_sets_r28_and_errno() {
    let mut sys = Linux::new();
    let mut env = env();
    set_r(&mut env, 20, lws::CAS);
    set_r(&mut env, 26, 0x5000); // 未写像
    set_r(&mut env, 25, 1);
    set_r(&mut env, 24, 2);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::LWS),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 28), 1);
    assert_eq!(get_r(&mut env, 21), (-(errno::EFAULT as i64)) as u64);
    // 未写像の非整列 adr も読みプローブ（ldw）で EFAULT + r28=1。
    let mut env2 = BareEnv::new(core::mem::size_of::<CpuState>());
    set_r(&mut env2, 20, lws::CAS);
    set_r(&mut env2, 26, 0x5002);
    assert!(matches!(
        sys.handle_trap(&mut env2, gate::LWS),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env2, 28), 1);
    assert_eq!(get_r(&mut env2, 21), (-(errno::EFAULT as i64)) as u64);
}

/// LWS which=0（CAS）は読み取り専用ページでは不一致・一致に
/// 関わらず比較前の `stbys,e` 書込プローブで r28=1・r21=-EFAULT
/// （正本は比較の前に書込可否を検査する）。
// Ref: SRC-LINUX — syscall.S `lws_compare_and_swap` の
// `stbys,e %r0,0(%r26)`（extable → lws_fault）。
#[test]
fn lws_cas_write_probe_faults_on_read_only() {
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x4000), &0x1111_2222u32.to_be_bytes())
        .unwrap();
    env.backend
        .mem
        .protect(VirtAddr(0x4000), 1, Perms::R)
        .unwrap();
    set_r(&mut env, 20, lws::CAS);
    set_r(&mut env, 26, 0x4000);
    set_r(&mut env, 25, 0x9999_9999); // 不一致でも
    set_r(&mut env, 24, 0x3333_4444);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::LWS),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 28), 1);
    assert_eq!(get_r(&mut env, 21), (-(errno::EFAULT as i64)) as u64);
    // 読めるので元値は破壊されない（proberi ではなく
    // lws_fault の ldo 1,%r28 が来る）。
    assert_eq!(sys.get32(&mut env, 0x4000), Some(0x1111_2222));
}

/// LWS which=0（CAS）の非整列 adr は写像+許可があれば非整列
/// エミュレート（正本の handle_unaligned）で成立する。
/// `stbys,e %r0,0(%r26)` は語先頭〜adr 未満を 0 で埋める副作用を
/// 持つ（SPEC-PARISC-11 §5-52）。
// Ref: SRC-LINUX — traps.c/unaligned.c の非整列エミュレート経路。
#[test]
fn lws_cas_unaligned_succeeds_on_mapped() {
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x4000), &0xaabb_ccddu32.to_be_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x4004), &0x1122_3344u32.to_be_bytes())
        .unwrap();
    set_r(&mut env, 20, lws::CAS);
    set_r(&mut env, 26, 0x4002); // 非整列
    set_r(&mut env, 25, 0xccdd_1122); // old = [0x4002,0x4006)
    set_r(&mut env, 24, 0x5566_7788); // new
    assert!(matches!(
        sys.handle_trap(&mut env, gate::LWS),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 28), 0xccdd_1122); // 元値
    assert_eq!(get_r(&mut env, 21), 0);
    // 交差した語内容: stbys,e が [0x4000,0x4002) を 0 書きし、
    // CAS が [0x4002,0x4006) に new を書く。
    assert_eq!(sys.get32(&mut env, 0x4000), Some(0x0000_5566));
    assert_eq!(sys.get32(&mut env, 0x4004), Some(0x7788_3344));
}

/// LWS which=0（CAS）のクリティカル部フォルトは `lws_pagefault`
/// の r28=3・r21=-EAGAIN（プローブ域の r28=1・-EFAULT と区別）。
/// プローブを通った後の `stw` がページ跨ぎで後半だけ書込不可の
/// 場合に到達する。
// Ref: SRC-LINUX — syscall.S `lws_pagefault`（critical region の
// fixup → ldo 3,%r28 / -EAGAIN,%r21）。
#[test]
fn lws_cas_critical_fault_sets_r28_eagain() {
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x5000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x4ffe), &0x1122u16.to_be_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x5000), &0x3344u16.to_be_bytes())
        .unwrap();
    env.backend
        .mem
        .protect(VirtAddr(0x5000), 1, Perms::R)
        .unwrap();
    set_r(&mut env, 20, lws::CAS);
    set_r(&mut env, 26, 0x4ffe); // [0x4ffe,0x5002) に跨る
    set_r(&mut env, 25, 0x1122_3344); // 一致
    set_r(&mut env, 24, 0x5566_7788);
    assert!(matches!(
        sys.handle_trap(&mut env, gate::LWS),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 28), 3);
    assert_eq!(get_r(&mut env, 21), (-(errno::EAGAIN as i64)) as u64);
}

/// LWS which=2（CAS2）も比較の前に語整列した r26 の `ldw`+
/// `stbys,e` を無条件実行する。読み取り専用ページでは不一致で
/// あっても r28=1・r21=-EFAULT。
// Ref: SRC-LINUX — syscall.S `cas2_lock_start`（ldw/proberi/
// stbys,e → lws_fault）。
#[test]
fn lws_cas2_write_probe_faults_on_read_only() {
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x5000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x4100), &0x11u32.to_be_bytes())
        .unwrap(); // old
    env.backend
        .mem
        .write(VirtAddr(0x4200), &0x22u32.to_be_bytes())
        .unwrap(); // new
    env.backend
        .mem
        .write(VirtAddr(0x5000), &0x33u32.to_be_bytes())
        .unwrap(); // cur != old
    env.backend
        .mem
        .protect(VirtAddr(0x5000), 1, Perms::R)
        .unwrap();
    set_r(&mut env, 20, lws::CAS2);
    set_r(&mut env, 26, 0x5000); // R-only かつ不一致
    set_r(&mut env, 25, 0x4100);
    set_r(&mut env, 24, 0x4200);
    set_r(&mut env, 23, 2); // 32bit
    assert!(matches!(
        sys.handle_trap(&mut env, gate::LWS),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 28), 1);
    assert_eq!(get_r(&mut env, 21), (-(errno::EFAULT as i64)) as u64);
}

/// LWS which=3（atomic_xchg）: `*r23 = *r26` してから
/// `*r26 = *r24`。r28=0・r21=0。
// Ref: SRC-LINUX — syscall.S `lws_atomic_xchg`。
#[test]
fn lws_atomic_xchg_swaps_via_old_out() {
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x4100), &0x1122_3344u32.to_be_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x4200), &0xaabb_ccddu32.to_be_bytes())
        .unwrap();
    set_r(&mut env, 20, lws::XCHG);
    set_r(&mut env, 26, 0x4100); // exchange address
    set_r(&mut env, 25, 2); // size: 32bit
    set_r(&mut env, 24, 0x4200); // new value ptr
    set_r(&mut env, 23, 0x4300); // old value out ptr
    assert!(matches!(
        sys.handle_trap(&mut env, gate::LWS),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 28), 0);
    assert_eq!(get_r(&mut env, 21), 0);
    assert_eq!(sys.get32(&mut env, 0x4300), Some(0x1122_3344));
    assert_eq!(sys.get32(&mut env, 0x4100), Some(0xaabb_ccdd));

    // サイズコード >=4 は ENOSYS。which<5 のディスパッチ前に
    // `ldo R%lws_table,%r28` が走るので r28 は lws_table 番地で
    // 破壊される。
    let mut env2 = BareEnv::new(core::mem::size_of::<CpuState>());
    env2.backend
        .mem
        .map(VirtAddr(0x4000), 1, Perms::RW)
        .unwrap();
    set_r(&mut env2, 20, lws::XCHG);
    set_r(&mut env2, 26, 0x4100);
    set_r(&mut env2, 25, 4);
    set_r(&mut env2, 28, 0xdead_beef);
    assert!(matches!(
        sys.handle_trap(&mut env2, gate::LWS),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env2, 21), (-(errno::ENOSYS as i64)) as u64);
    assert_eq!(get_r(&mut env2, 28), lws::TABLE_ADDR);
}

/// LWS which=4（atomic_store）: `*r26 = *r24`。r28=0・r21=0。
// Ref: SRC-LINUX — syscall.S `lws_atomic_store`。
#[test]
fn lws_atomic_store_writes_value() {
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x4200), &[0x77u8]).unwrap();
    set_r(&mut env, 20, lws::STORE);
    set_r(&mut env, 26, 0x4100); // dest
    set_r(&mut env, 25, 0); // size: 8bit
    set_r(&mut env, 24, 0x4200); // value ptr
    assert!(matches!(
        sys.handle_trap(&mut env, gate::LWS),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env, 28), 0);
    assert_eq!(get_r(&mut env, 21), 0);
    let mut b = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x4100), &mut b, sys.acc(AccessKind::DataRead))
        .unwrap();
    assert_eq!(b, [0x77, 0, 0, 0]);

    // 未写像の書き込み先は r28=1・r21=-EFAULT。
    let mut env2 = BareEnv::new(core::mem::size_of::<CpuState>());
    env2.backend
        .mem
        .map(VirtAddr(0x4000), 1, Perms::RW)
        .unwrap();
    env2.backend
        .mem
        .write(VirtAddr(0x4200), &0x77u32.to_be_bytes())
        .unwrap();
    set_r(&mut env2, 20, lws::STORE);
    set_r(&mut env2, 26, 0x9100); // 未写像
    set_r(&mut env2, 25, 2);
    set_r(&mut env2, 24, 0x4200);
    assert!(matches!(
        sys.handle_trap(&mut env2, gate::LWS),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env2, 28), 1);
    assert_eq!(get_r(&mut env2, 21), (-(errno::EFAULT as i64)) as u64);

    // 書込専用ページも `ldw` の読みプローブで r28=1・r21=-EFAULT
    // （正本は `atomic_store_start` で語整列した r26 の `ldw`+
    // `stbys,e` を実行する）。
    let mut env3 = BareEnv::new(core::mem::size_of::<CpuState>());
    env3.backend
        .mem
        .map(VirtAddr(0x4000), 1, Perms::RW)
        .unwrap();
    env3.backend
        .mem
        .write(VirtAddr(0x4200), &0x77u32.to_be_bytes())
        .unwrap();
    env3.backend.mem.map(VirtAddr(0x8000), 1, Perms::W).unwrap();
    set_r(&mut env3, 20, lws::STORE);
    set_r(&mut env3, 26, 0x8000);
    set_r(&mut env3, 25, 2);
    set_r(&mut env3, 24, 0x4200);
    assert!(matches!(
        sys.handle_trap(&mut env3, gate::LWS),
        TrapOutcome::Handled
    ));
    assert_eq!(get_r(&mut env3, 28), 1);
    assert_eq!(get_r(&mut env3, 21), (-(errno::EFAULT as i64)) as u64);
}

/// メモリ上のゲスト文字列を書く補助（パス引数用）。
fn put_cstr(env: &mut BareEnv, addr: u64, s: &str) {
    env.backend.mem.write(VirtAddr(addr), s.as_bytes()).unwrap();
    env.backend
        .mem
        .write(VirtAddr(addr + s.len() as u64), &[0])
        .unwrap();
}

fn err_of(env: &mut BareEnv) -> u32 {
    (-(get_r(env, 28) as i64)) as u32
}

/// mknod FIFO/SOCK/REG は非特権でも許可（may_mknod）。
/// S_IFDIR は EPERM、不明型は EINVAL。
// Ref: SRC-LINUX — fs/namei.c may_mknod。
#[test]
fn mknod_allows_fifo_socket_and_regular_but_not_dir() {
    let dir = std::env::temp_dir().join("polyisa-parisc-mknod");
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["fifo-node", "sock-node", "reg-node", "dir-node", "bad-node"] {
        let _ = std::fs::remove_file(dir.join(name));
    }
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    let base = dir.to_str().unwrap();
    // mknod(path, S_IFIFO|0o644, 0) → 0（非特権で FIFO 可）。
    let p = format!("{base}/fifo-node");
    put_cstr(&mut env, 0x4000, &p);
    set_r(&mut env, 20, nr::MKNOD);
    set_r(&mut env, 26, 0x4000);
    set_r(&mut env, 25, 0o010000 | 0o644);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(get_r(&mut env, 28), 0, "FIFO mknod");
    // mknod(path, S_IFSOCK|0o644, 0) → 0。
    let p = format!("{base}/sock-node");
    put_cstr(&mut env, 0x4000, &p);
    set_r(&mut env, 25, 0o140000 | 0o644);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(get_r(&mut env, 28), 0, "SOCK mknod");
    // mknod(path, S_IFREG|0o644, 0) → 0。
    let p = format!("{base}/reg-node");
    put_cstr(&mut env, 0x4000, &p);
    set_r(&mut env, 25, 0o100000 | 0o644);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(get_r(&mut env, 28), 0, "REG mknod");
    // mknod(path, S_IFDIR, 0) → EPERM。
    let p = format!("{base}/dir-node");
    put_cstr(&mut env, 0x4000, &p);
    set_r(&mut env, 25, 0o040000 | 0o755);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(err_of(&mut env), errno::EPERM, "DIR mknod");
    // 不明な型ビット（S_IFMT の残り、例 0o030000=LNK）は EINVAL。
    let p = format!("{base}/bad-node");
    put_cstr(&mut env, 0x4000, &p);
    set_r(&mut env, 25, 0o030000 | 0o777);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(err_of(&mut env), errno::EINVAL, "unknown type mknod");
}

/// host_errno: generic 134 → hppa EFTYPE(258)。
/// generic 41 は穴（ENOMSG ではない — 穴は EIO に落ちる設計は
/// カーネルの errno 変換ではなく写像表の不在として扱う）。
#[test]
fn host_errno_maps_eftype_and_holes() {
    assert_eq!(
        host_errno(std::io::Error::from_raw_os_error(134)),
        errno::EFTYPE
    );
    // generic 42–57 の写像先（代表: 42→ENOMSG, 43→EIDRM）。
    assert_eq!(
        host_errno(std::io::Error::from_raw_os_error(42)),
        errno::ENOMSG
    );
    assert_eq!(
        host_errno(std::io::Error::from_raw_os_error(43)),
        errno::EIDRM
    );
    // generic 133 → EHWPOISON(257)。
    assert_eq!(
        host_errno(std::io::Error::from_raw_os_error(133)),
        errno::EHWPOISON
    );
}

/// statx は構造体をゼロ初期化し、mask は書き込んだ領域のみ
/// （STATX_BASIC_STATS=0x7ff、BTIME 0x800 は立てない）。btime・
/// spare 領域はゼロ。
#[test]
fn statx_mask_and_zeroed_btime() {
    let dir = std::env::temp_dir().join("polyisa-parisc-statx");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("x.txt");
    std::fs::write(&p, b"abc").unwrap();
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x8000), 2, Perms::RW).unwrap();
    // 出力域を非ゼロで汚しておき、ゼロ初期化を検査する。
    env.backend
        .mem
        .write(VirtAddr(0x8000), &[0xAAu8; 256])
        .unwrap();
    put_cstr(&mut env, 0x4000, p.to_str().unwrap());
    set_r(&mut env, 20, nr::STATX);
    set_r(&mut env, 26, (-100i64) as u64); // AT_FDCWD
    set_r(&mut env, 25, 0x4000);
    set_r(&mut env, 24, 0); // flags
    set_r(&mut env, 23, 0xfff); // mask（要求は自由）
    set_r(&mut env, 22, 0x8000);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(get_r(&mut env, 28), 0);
    // mask は BASIC_STATS(0x7ff) のみ（btime 未供給）。
    assert_eq!(sys.get32(&mut env, 0x8000), Some(0x7ff));
    // btime 領域（80..96）はゼロ。
    assert_eq!(sys.get64(&mut env, 0x8000 + 80), Some(0));
    assert_eq!(sys.get64(&mut env, 0x8000 + 88), Some(0));
    // size@40 = 3。
    assert_eq!(sys.get64(&mut env, 0x8000 + 40), Some(3));
    // spare[14]（144 以降）はゼロ。
    assert_eq!(sys.get64(&mut env, 0x8000 + 144), Some(0));
    assert_eq!(sys.get64(&mut env, 0x8000 + 248), Some(0));
}

/// stat/stat64 は pad・予約領域をゼロ初期化する。
/// stat64: __pad1@8、__st_ino@12、__pad2@40、pad@60。
#[test]
fn stat64_zeroes_padding() {
    let dir = std::env::temp_dir().join("polyisa-parisc-statpad");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("p.txt");
    std::fs::write(&p, b"q").unwrap();
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x8000), &[0xBBu8; 104])
        .unwrap();
    put_cstr(&mut env, 0x4000, p.to_str().unwrap());
    set_r(&mut env, 20, nr::STAT64);
    set_r(&mut env, 26, 0x4000);
    set_r(&mut env, 25, 0x8000);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(get_r(&mut env, 28), 0);
    assert_eq!(sys.get64(&mut env, 0x8000 + 8), Some(0), "__pad1");
    assert_eq!(sys.get32(&mut env, 0x8000 + 12), Some(0), "__st_ino");
    assert_eq!(sys.get64(&mut env, 0x8000 + 40), Some(0), "__pad2");
    assert_eq!(sys.get32(&mut env, 0x8000 + 60), Some(0), "pad");
}

/// fcntl: 未知コマンドは EINVAL、F_GETFL は open の status
/// フラグ（O_LARGEFILE 強制込み）、F_SETFL は SETFL_MASK のみ。
// Ref: SRC-LINUX — fs/fcntl.c do_fcntl（err=-EINVAL の既定）。
#[test]
fn fcntl_getfl_setfl_and_unknown_cmd() {
    let dir = std::env::temp_dir().join("polyisa-parisc-fcntl");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("f.bin");
    std::fs::write(&p, b"").unwrap();
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    put_cstr(&mut env, 0x4000, p.to_str().unwrap());
    // open(path, O_RDWR=2)
    set_r(&mut env, 20, nr::OPEN);
    set_r(&mut env, 26, 0x4000);
    set_r(&mut env, 25, 2);
    sys.handle_trap(&mut env, gate::SYSCALL);
    let fd = get_r(&mut env, 28);
    // F_GETFL(3): O_RDWR|O_LARGEFILE(0o4000)。
    set_r(&mut env, 20, nr::FCNTL);
    set_r(&mut env, 26, fd);
    set_r(&mut env, 25, 3);
    sys.handle_trap(&mut env, gate::SYSCALL);
    let fl = get_r(&mut env, 28);
    assert_eq!(fl & 0o3, 2, "access mode");
    assert_ne!(fl & oflag::LARGEFILE, 0, "O_LARGEFILE 強制");
    // 未知コマンド（9999）→ EINVAL。
    set_r(&mut env, 25, 9999);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(err_of(&mut env), errno::EINVAL, "unknown fcntl");
    // F_SETFL(4) で O_APPEND(0o10) を立てる → F_GETFL に反映。
    set_r(&mut env, 25, 4);
    set_r(&mut env, 24, oflag::APPEND);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(get_r(&mut env, 28), 0);
    set_r(&mut env, 25, 3);
    set_r(&mut env, 24, 0);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_ne!(get_r(&mut env, 28) & oflag::APPEND, 0);
    // F_GETFD(1) / F_SETFD(2) の cloexec。
    set_r(&mut env, 25, 1);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(get_r(&mut env, 28), 0, "初期 cloexec なし");
    set_r(&mut env, 25, 2);
    set_r(&mut env, 24, 1); // FD_CLOEXEC
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(get_r(&mut env, 28), 0);
    set_r(&mut env, 25, 1);
    set_r(&mut env, 24, 0);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(get_r(&mut env, 28), 1, "FD_CLOEXEC 設定後");
}

/// sigpending は pending（空）を返す — blocked マスクではない。
/// SIGKILL/SIGSTOP はブロック不可（mask から落ちる）。
#[test]
fn sigpending_is_empty_and_kill_unblockable() {
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    // rt_sigprocmask(SIG_SETMASK=2, {KILL|STOP|USR1}, NULL, 8)
    let m = sig::bit(sig::KILL) | sig::bit(sig::STOP) | sig::bit(sig::USR1);
    env.backend
        .mem
        .write(VirtAddr(0x4000), &m.to_be_bytes())
        .unwrap();
    set_r(&mut env, 20, nr::RT_SIGPROCMASK);
    set_r(&mut env, 26, 2);
    set_r(&mut env, 25, 0x4000);
    set_r(&mut env, 24, 0);
    set_r(&mut env, 23, 8);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(get_r(&mut env, 28), 0);
    // mask から KILL/STOP が落ちて USR1 だけ残る。
    assert_eq!(sys.sig_mask, sig::bit(sig::USR1));
    // rt_sigpending(buf, 8) → pending=0（blocked ではない）。
    set_r(&mut env, 20, nr::RT_SIGPENDING);
    set_r(&mut env, 26, 0x8000);
    set_r(&mut env, 25, 8);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(get_r(&mut env, 28), 0);
    assert_eq!(sys.get64(&mut env, 0x8000), Some(0), "pending は空");
    // sigpending は sigsetsize を取らない（旧型 u32）。
    set_r(&mut env, 20, nr::SIGPENDING);
    set_r(&mut env, 26, 0x8000);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(get_r(&mut env, 28), 0);
    assert_eq!(sys.get32(&mut env, 0x8000), Some(0));
}

/// getrlimit/setrlimit は resource >= RLIM_NLIMITS(16) で EINVAL。
#[test]
fn rlimit_rejects_invalid_resource() {
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    // getrlimit(16, buf) → EINVAL。
    set_r(&mut env, 20, nr::GETRLIMIT);
    set_r(&mut env, 26, 16);
    set_r(&mut env, 25, 0x4000);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(err_of(&mut env), errno::EINVAL);
    // setrlimit(16, buf) → EINVAL。
    set_r(&mut env, 20, nr::SETRLIMIT);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(err_of(&mut env), errno::EINVAL);
    // setrlimit(7=NOFILE) → 0。
    set_r(&mut env, 26, res::NOFILE);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(get_r(&mut env, 28), 0);
}

/// statfs64 は sz != 88 で EINVAL。
#[test]
fn statfs64_validates_size() {
    let dir = std::env::temp_dir().join("polyisa-parisc-statfs");
    std::fs::create_dir_all(&dir).unwrap();
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    put_cstr(&mut env, 0x4000, dir.to_str().unwrap());
    // statfs64(path, sz=88, buf) → 0。
    set_r(&mut env, 20, nr::STATFS64);
    set_r(&mut env, 26, 0x4000);
    set_r(&mut env, 25, 88);
    set_r(&mut env, 24, 0x8000);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(get_r(&mut env, 28), 0, "sz=88 は成功");
    assert_eq!(sys.get32(&mut env, 0x8000), Some(0xEF53));
    // statfs64(path, sz=64, buf) → EINVAL。
    set_r(&mut env, 25, 64);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(err_of(&mut env), errno::EINVAL, "sz=64 は EINVAL");
}

/// capget は root の CAP_FULL_SET を返す（V1/V2/V3 で tocopy が
/// 変わる。version 不正は EINVAL + V3 書き戻し）。
// Ref: SRC-LINUX — kernel/capability.c sys_capget。
#[test]
fn capget_returns_full_capability_set() {
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    // cap_user_header {version=0x20080522, pid=0}
    env.backend
        .mem
        .write(VirtAddr(0x4000), &0x2008_0522u32.to_be_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x4004), &0i32.to_be_bytes())
        .unwrap();
    set_r(&mut env, 20, nr::CAPGET);
    set_r(&mut env, 26, 0x4000);
    set_r(&mut env, 25, 0x8000);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(get_r(&mut env, 28), 0);
    // data[0]: effective=0xffffffff, permitted=0xffffffff,
    // inheritable=0。
    assert_eq!(sys.get32(&mut env, 0x8000), Some(0xffff_ffff));
    assert_eq!(sys.get32(&mut env, 0x8004), Some(0xffff_ffff));
    assert_eq!(sys.get32(&mut env, 0x8008), Some(0));
    // data[1]: effective=0x1ff（CAP_LAST_CAP=40）。
    assert_eq!(sys.get32(&mut env, 0x800c), Some(0x1ff));
    // 不正 version → EINVAL + hdr に V3 を書き戻す。
    env.backend
        .mem
        .write(VirtAddr(0x4000), &0xDEAD_BEEFu32.to_be_bytes())
        .unwrap();
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(err_of(&mut env), errno::EINVAL);
    assert_eq!(sys.get32(&mut env, 0x4000), Some(0x2008_0522));
}

/// utimensat: 不明 flags は EINVAL、fd 経路で flags≠0 は
/// EINVAL、負の tv_sec は受理（pre-epoch）。
// Ref: SRC-LINUX — fs/utimes.c do_utimes/do_utimes_fd。
#[test]
fn utimensat_validates_flags_and_negative_sec() {
    let dir = std::env::temp_dir().join("polyisa-parisc-utime");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("u.txt");
    std::fs::write(&p, b"z").unwrap();
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    put_cstr(&mut env, 0x4000, p.to_str().unwrap());
    // 不明 flags（例 0x1000=AT_EMPTY_PATH 以外の 0x8000）→ EINVAL。
    set_r(&mut env, 20, nr::UTIMENSAT);
    set_r(&mut env, 26, (-100i64) as u64);
    set_r(&mut env, 25, 0x4000);
    set_r(&mut env, 24, 0x8000); // times
    set_r(&mut env, 23, 0x8000); // 無効 flag
    // timespec {sec=1000,nsec=0}×2 を書く。
    for i in 0..2 {
        env.backend
            .mem
            .write(VirtAddr(0x8000 + i * 8), &1000i32.to_be_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x8004 + i * 8), &0i32.to_be_bytes())
            .unwrap();
    }
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(err_of(&mut env), errno::EINVAL, "不明 flags");
    // 有効 flags=0、負 tv_sec=-1 は受理される（pre-epoch）。
    env.backend
        .mem
        .write(VirtAddr(0x8000), &(-1i32).to_be_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x8008), &(-1i32).to_be_bytes())
        .unwrap();
    set_r(&mut env, 23, 0);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(get_r(&mut env, 28), 0, "負 tv_sec は受理");
}

/// getdents64: 開いた通常ファイルの fd は ENOTDIR、未オープンは
/// EBADF。ディレクトリでバッファ不足でも EINVAL。
#[test]
fn getdents64_enotdir_and_buffer_errors() {
    let dir = std::env::temp_dir().join("polyisa-parisc-dents2");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("reg.txt");
    std::fs::write(&p, b"r").unwrap();
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x8000), 2, Perms::RW).unwrap();
    put_cstr(&mut env, 0x4000, p.to_str().unwrap());
    // open(通常ファイル) → fd=3
    set_r(&mut env, 20, nr::OPEN);
    set_r(&mut env, 26, 0x4000);
    set_r(&mut env, 25, 0);
    sys.handle_trap(&mut env, gate::SYSCALL);
    let fd = get_r(&mut env, 28);
    assert_eq!(fd, 3);
    // getdents64(通常ファイル fd, buf, 1024) → ENOTDIR。
    set_r(&mut env, 20, nr::GETDENTS64);
    set_r(&mut env, 26, fd);
    set_r(&mut env, 25, 0x8000);
    set_r(&mut env, 24, 1024);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(err_of(&mut env), errno::ENOTDIR);
    // getdents64(未オープン 99, …) → EBADF。
    set_r(&mut env, 26, 99);
    sys.handle_trap(&mut env, gate::SYSCALL);
    assert_eq!(err_of(&mut env), errno::EBADF);
}
