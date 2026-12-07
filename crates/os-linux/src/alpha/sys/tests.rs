// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Alpha Linux syscall 状態機械と PAL コールの単体テストである。

use super::*;
use crate::alpha::{errno, nr, oflag};
use polyisa_mem::Perms;

fn env() -> BareEnv {
    BareEnv::new(core::mem::size_of::<polyisa_guest_alpha::CpuState>())
}

fn callsys(sys: &mut Linux, env: &mut BareEnv, n: u64, args: [u64; 6]) -> TrapOutcome {
    set_reg(env, 0, n);
    for (i, a) in args.iter().enumerate() {
        set_reg(env, 16 + i as u8, *a);
    }
    sys.handle_trap(env, pal::CALLSYS)
}

#[test]
fn callsys_write_captures_stdout() {
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x8000), b"hi\n").unwrap();
    let mut sys = Linux::new();
    match callsys(&mut sys, &mut env, nr::WRITE, [1, 0x8000, 3, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), 3);
    assert_eq!(reg(&mut env, 19), 0);
    assert_eq!(sys.io.stdout, b"hi\n");
}

#[test]
fn callsys_write_bad_fd_sets_a3() {
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x8000), b"hi").unwrap();
    let mut sys = Linux::new();
    match callsys(&mut sys, &mut env, nr::WRITE, [9, 0x8000, 2, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    // Alpha の失敗規約は a3=1 で v0 が正の errno。
    assert_eq!(reg(&mut env, 0), u64::from(errno::EBADF));
    assert_eq!(reg(&mut env, 19), 1);
}

#[test]
fn callsys_exit_group_returns_exit() {
    let mut env = env();
    let mut sys = Linux::new();
    match callsys(&mut sys, &mut env, nr::EXIT_GROUP, [7, 0, 0, 0, 0, 0]) {
        TrapOutcome::Exit(7) => {}
        o => panic!("{o:?}"),
    }
}

#[test]
fn callsys_unknown_nr_is_enosys() {
    let mut env = env();
    let mut sys = Linux::new();
    match callsys(&mut sys, &mut env, 9999, [0; 6]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    // Alpha の ENOSYS は 78（汎用の 38 ではない）。
    assert_eq!(reg(&mut env, 0), u64::from(errno::ENOSYS));
    assert_eq!(reg(&mut env, 19), 1);
}

#[test]
fn callsys_brk_grows_and_maps() {
    let mut env = env();
    let mut sys = Linux::new();
    sys.init_brk(0x1_0000);
    // 照会は現在値を返す。
    match callsys(&mut sys, &mut env, nr::BRK, [0; 6]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), 0x1_0000);
    // 伸長すると新ブレークを返し、範囲は写像される。
    match callsys(&mut sys, &mut env, nr::BRK, [0x2_0000, 0, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), 0x2_0000);
    assert!(
        env.backend
            .mem
            .is_mapped(polyisa_mem::PageNo(0x1_0000 / 4096))
    );
    let data = [0xaa; 8];
    env.backend.mem.write(VirtAddr(0x1_8000), &data).unwrap();
}

#[test]
fn pal_rduniq_wruniq_roundtrip() {
    let mut env = env();
    let mut sys = Linux::new();
    // wruniq a0 → 保持域へ。
    set_reg(&mut env, 16, 0xdead_beef);
    match sys.handle_trap(&mut env, pal::WRUNIQ) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(env.backend.get(sem::uniq_ref()), 0xdead_beef);
    // rduniq → v0 に戻る。
    set_reg(&mut env, 0, 0);
    match sys.handle_trap(&mut env, pal::RDUNIQ) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), 0xdead_beef);
}

#[test]
fn pal_imb_cflush_draina_are_noop() {
    let mut env = env();
    let mut sys = Linux::new();
    for code in [pal::IMB, pal::CFLUSH, pal::DRAINA] {
        match sys.handle_trap(&mut env, code) {
            TrapOutcome::Handled => {}
            o => panic!("{code:#x}: {o:?}"),
        }
    }
}

#[test]
fn pal_unknown_code_is_unimplemented() {
    let mut env = env();
    let mut sys = Linux::new();
    // PAL_halt（0x00）や未割当番号はこの段階では未実装。
    for code in [0x00, 0x81, 0xaa, 0xbe] {
        match sys.handle_trap(&mut env, code) {
            TrapOutcome::Unimplemented => {}
            o => panic!("{code:#x}: {o:?}"),
        }
    }
}

/// テスト用の一時ファイル。ドロップで削除する。
struct TmpFile(std::path::PathBuf);
impl TmpFile {
    fn new(name: &str, data: &[u8]) -> Self {
        let p = std::env::temp_dir().join(format!("polyisa_alpha_{}_{}", std::process::id(), name));
        std::fs::write(&p, data).unwrap();
        Self(p)
    }
    /// ゲストメモリへ書き込める C 文字列（絶対パス）。
    fn cstr(&self) -> Vec<u8> {
        let mut v = self.0.display().to_string().into_bytes();
        v.push(0);
        v
    }
}
impl Drop for TmpFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn callsys_open_read_roundtrip() {
    let tmp = TmpFile::new("open_read", b"abcdef");
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 2, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x8000), &tmp.cstr())
        .unwrap();
    let mut sys = Linux::new();
    // open(path, O_RDONLY=0)。
    match callsys(&mut sys, &mut env, nr::OPEN, [0x8000, 0, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 19), 0);
    let fd = reg(&mut env, 0) as u32;
    assert!(fd >= 3);
    // read(fd, 0x9000, 4)。
    match callsys(
        &mut sys,
        &mut env,
        nr::READ,
        [u64::from(fd), 0x9000, 4, 0, 0, 0],
    ) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), 4);
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x9000), &mut buf, Linux::acc(AccessKind::DataRead))
        .unwrap();
    assert_eq!(&buf, b"abcd");
}

#[test]
fn callsys_writev_captures_stdout() {
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 2, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x8000), b"hello").unwrap();
    env.backend.mem.write(VirtAddr(0x8100), b"world").unwrap();
    // iovec[2] = {{0x8000,5},{0x8100,5}}。
    for (i, (b, l)) in [(0x8000u64, 5u64), (0x8100, 5)].iter().enumerate() {
        env.backend
            .mem
            .write(VirtAddr(0x8200 + i as u64 * 16), &b.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x8200 + i as u64 * 16 + 8), &l.to_le_bytes())
            .unwrap();
    }
    let mut sys = Linux::new();
    match callsys(&mut sys, &mut env, nr::WRITEV, [1, 0x8200, 2, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), 10);
    assert_eq!(sys.io.stdout, b"helloworld");
}

#[test]
fn callsys_stat64_layout() {
    let tmp = TmpFile::new("stat64", b"1234567890");
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 3, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x8000), &tmp.cstr())
        .unwrap();
    let mut sys = Linux::new();
    match callsys(&mut sys, &mut env, nr::STAT64, [0x8000, 0x9000, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), 0);
    // size は stat64 レイアウトの offset 24。
    let mut b = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x9000 + 24),
            &mut b,
            Linux::acc(AccessKind::DataRead),
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(b), 10);
    // mode は offset 40（u32）。通常ファイル 0o100xxx。
    let mut m = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x9000 + 40),
            &mut m,
            Linux::acc(AccessKind::DataRead),
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(m) & 0o170000, 0o100000);
}

#[test]
fn callsys_getdents64_paginates() {
    let dir = std::env::temp_dir().join(format!("polyisa_alpha_dir_{}", std::process::id()));
    // エミュレータでは guest pid が毎回同じため、前回実行の残りで EEXIST に
    // なる。先に削除してから作成する。
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("a"), b"1").unwrap();
    std::fs::write(dir.join("b"), b"2").unwrap();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 4, Perms::RW).unwrap();
    let mut c = dir.display().to_string().into_bytes();
    c.push(0);
    env.backend.mem.write(VirtAddr(0x8000), &c).unwrap();
    let mut sys = Linux::new();
    match callsys(&mut sys, &mut env, nr::OPEN, [0x8000, 0, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    let fd = reg(&mut env, 0);
    // 1 回目は >0 バイト、2 回目（同じ count）は末尾なら 0。
    match callsys(
        &mut sys,
        &mut env,
        nr::GETDENTS64,
        [fd, 0x9000, 512, 0, 0, 0],
    ) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert!(reg(&mut env, 0) > 0);
    match callsys(
        &mut sys,
        &mut env,
        nr::GETDENTS64,
        [fd, 0xA000, 512, 0, 0, 0],
    ) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn callsys_mmap_anonymous_maps_memory() {
    let mut env = env();
    let mut sys = Linux::new();
    sys.init_brk(0x1_0000);
    // mmap(0, 8192, RW=3, MAP_ANON(0x10)|MAP_PRIVATE(2), -1, 0)。
    let neg1 = u64::MAX;
    match callsys(&mut sys, &mut env, nr::MMAP, [0, 8192, 3, 0x12, neg1, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    let base = reg(&mut env, 0);
    assert_eq!(reg(&mut env, 19), 0);
    assert!(base > 0x1_0000);
    env.backend.mem.write(VirtAddr(base), &[0xaa; 4]).unwrap();
}

#[test]
fn callsys_rt_sigprocmask_roundtrip() {
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x8000), &0x40u64.to_le_bytes())
        .unwrap();
    let mut sys = Linux::new();
    // SIG_SETMASK=2 で mask=0x40 を設定し、old に旧値を書く。
    match callsys(
        &mut sys,
        &mut env,
        nr::RT_SIGPROCMASK,
        [2, 0x8000, 0x8010, 8, 0, 0],
    ) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), 0);
    let mut b = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x8010), &mut b, Linux::acc(AccessKind::DataRead))
        .unwrap();
    assert_eq!(u64::from_le_bytes(b), 0); // 旧マスクは 0
    // 照会（set=NULL, old あり）。
    match callsys(
        &mut sys,
        &mut env,
        nr::RT_SIGPROCMASK,
        [2, 0, 0x8018, 8, 0, 0],
    ) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    env.backend
        .mem
        .read(VirtAddr(0x8018), &mut b, Linux::acc(AccessKind::DataRead))
        .unwrap();
    assert_eq!(u64::from_le_bytes(b), 0x40);
}

/// パス文字列をゲストメモリに置いて open し、fd を返す。
fn open_tmp(sys: &mut Linux, env: &mut BareEnv, tmp: &TmpFile) -> u64 {
    env.backend
        .mem
        .write(VirtAddr(0x8000), &tmp.cstr())
        .unwrap();
    match callsys(sys, env, nr::OPEN, [0x8000, 0, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(env, 19), 0);
    reg(env, 0)
}

#[test]
fn callsys_pread64_preserves_fd_position() {
    let tmp = TmpFile::new("pread_pos", b"0123456789");
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 4, Perms::RW).unwrap();
    let mut sys = Linux::new();
    let fd = open_tmp(&mut sys, &mut env, &tmp);
    // pread64(fd, buf, 2, off=8) は位置を動かさない。
    match callsys(&mut sys, &mut env, nr::PREAD64, [fd, 0x9000, 2, 8, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), 2);
    // 直後の read はオフセット0から読む（位置が保持される）。
    match callsys(&mut sys, &mut env, nr::READ, [fd, 0x9100, 2, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    let mut b = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x9100), &mut b, Linux::acc(AccessKind::DataRead))
        .unwrap();
    assert_eq!(&b, b"01");
    // 負オフセットは EINVAL。
    match callsys(
        &mut sys,
        &mut env,
        nr::PREAD64,
        [fd, 0x9000, 2, u64::MAX, 0, 0],
    ) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), u64::from(errno::EINVAL));
}

#[test]
fn callsys_sendfile_keeps_input_position() {
    let tmp = TmpFile::new("sendfile_pos", b"0123456789");
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 4, Perms::RW).unwrap();
    let mut sys = Linux::new();
    let fd = open_tmp(&mut sys, &mut env, &tmp);
    env.backend
        .mem
        .write(VirtAddr(0x9500), &8u64.to_le_bytes())
        .unwrap();
    // sendfile(stdout, in, &off=8, 2): off は8→10 に進み、
    // fd の位置は動かない。
    match callsys(&mut sys, &mut env, nr::SENDFILE, [1, fd, 0x9500, 2, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), 2);
    assert_eq!(sys.io.stdout, b"89");
    let mut b = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x9500), &mut b, Linux::acc(AccessKind::DataRead))
        .unwrap();
    assert_eq!(u64::from_le_bytes(b), 10);
    // fd の現在位置は変わっていない。
    match callsys(&mut sys, &mut env, nr::READ, [fd, 0x9100, 2, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    env.backend
        .mem
        .read(
            VirtAddr(0x9100),
            &mut b[..2],
            Linux::acc(AccessKind::DataRead),
        )
        .unwrap();
    assert_eq!(&b[..2], b"01");
}

#[test]
fn callsys_dup2_same_fd_succeeds_dup3_rejects() {
    let tmp = TmpFile::new("dup_same", b"x");
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 2, Perms::RW).unwrap();
    let mut sys = Linux::new();
    let fd = open_tmp(&mut sys, &mut env, &tmp);
    // dup2(fd, fd) は成功して fd を返す。
    match callsys(&mut sys, &mut env, nr::DUP2, [fd, fd, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), fd);
    assert_eq!(reg(&mut env, 19), 0);
    // dup3(fd, fd, 0) は EINVAL。
    match callsys(&mut sys, &mut env, nr::DUP3, [fd, fd, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), u64::from(errno::EINVAL));
    // dup3 に O_CLOEXEC 以外の旗は EINVAL。
    match callsys(&mut sys, &mut env, nr::DUP3, [fd, 5, 1, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), u64::from(errno::EINVAL));
    // 上限を超える newfd は EBADF。
    match callsys(&mut sys, &mut env, nr::DUP2, [fd, 0x1_0000, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), u64::from(errno::EBADF));
}

#[test]
fn callsys_munmap_rejects_bad_args() {
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    let mut sys = Linux::new();
    for (a, l) in [(0x8001u64, 0x1000), (0x8000, 0), (0x8000, u64::MAX)] {
        match callsys(&mut sys, &mut env, nr::MUNMAP, [a, l, 0, 0, 0, 0]) {
            TrapOutcome::Handled => {}
            o => panic!("{o:?}"),
        }
        assert_eq!(reg(&mut env, 19), 1, "munmap({a:#x},{l:#x})");
        assert!(
            reg(&mut env, 0) == u64::from(errno::EINVAL)
                || reg(&mut env, 0) == u64::from(errno::ENOMEM)
        );
    }
}

#[test]
fn callsys_times_propagates_efault() {
    let mut env = env();
    let mut sys = Linux::new();
    // 未写像の buf は EFAULT（以前は 0 成功に化けていた）。
    match callsys(&mut sys, &mut env, nr::TIMES, [0xdead_0000, 0, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), u64::from(errno::EFAULT));
    assert_eq!(reg(&mut env, 19), 1);
}

#[test]
fn callsys_getdents64_validates_args() {
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
    let mut sys = Linux::new();
    // 未オープン fd は EBADF（count の検査より先）。
    match callsys(
        &mut sys,
        &mut env,
        nr::GETDENTS64,
        [9, 0x8000, 512, 0, 0, 0],
    ) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), u64::from(errno::EBADF));
    // 開いた fd で、1 レコード入らない count は EINVAL。
    env.backend.mem.write(VirtAddr(0x9000), b"/tmp\0").unwrap();
    match callsys(
        &mut sys,
        &mut env,
        nr::OPEN,
        [0x9000, u64::from(oflag::DIRECTORY), 0, 0, 0, 0],
    ) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    let fd = reg(&mut env, 0);
    assert_eq!(reg(&mut env, 19), 0);
    match callsys(&mut sys, &mut env, nr::GETDENTS64, [fd, 0x8000, 8, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), u64::from(errno::EINVAL));
}

#[test]
fn callsys_statfs64_respects_declared_size() {
    // df の実害: statfs64(path, sz=0x58, buf) が宣言を越えて
    // 書き込み、呼び出し側のスタックを破壊していた。
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 2, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x8000), b"/tmp\0").unwrap();
    // buf 後方の canary。
    env.backend
        .mem
        .write(VirtAddr(0x8900), &[0xaa; 64])
        .unwrap();
    let mut sys = Linux::new();
    match callsys(
        &mut sys,
        &mut env,
        nr::STATFS64,
        [0x8000, 0x58, 0x8880, 0, 0, 0],
    ) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 19), 0, "v0={}", reg(&mut env, 0));
    // 0x8880+0x58 = 0x88d8 まで書く。0x8900 以降は無傷のはず。
    let mut buf = [0u8; 64];
    env.backend
        .mem
        .read(VirtAddr(0x8900), &mut buf, Linux::acc(AccessKind::DataRead))
        .unwrap();
    assert_eq!(buf, [0xaa; 64]);
}

#[test]
fn callsys_getrlimit_uses_alpha_resource_numbers() {
    // RLIMIT_NOFILE は Alpha では 6（汎用の 7 ではない）。
    // RLIM_INFINITY は 0x7fffffffffffffff。
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    let mut sys = Linux::new();
    match callsys(&mut sys, &mut env, nr::GETRLIMIT, [6, 0x8000, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 19), 0);
    let mut b = [0u8; 16];
    env.backend
        .mem
        .read(VirtAddr(0x8000), &mut b, Linux::acc(AccessKind::DataRead))
        .unwrap();
    assert_eq!(u64::from_le_bytes(b[..8].try_into().unwrap()), 1024);
    assert_eq!(u64::from_le_bytes(b[8..].try_into().unwrap()), 1024);
    // 4 は CORE — NOFILE ではない。
    match callsys(&mut sys, &mut env, nr::GETRLIMIT, [4, 0x8000, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    env.backend
        .mem
        .read(VirtAddr(0x8000), &mut b, Linux::acc(AccessKind::DataRead))
        .unwrap();
    assert_eq!(
        u64::from_le_bytes(b[..8].try_into().unwrap()),
        0x7fff_ffff_ffff_ffff
    );
}

#[test]
fn callsys_osf_sigaction_is_three_arg() {
    // nr 156 は3引数（sigsetsize なし）。rt 版と同じ経路に
    // すると a3 のゴミで EINVAL になっていた。
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    let mut sys = Linux::new();
    match callsys(
        &mut sys,
        &mut env,
        nr::SIGACTION,
        [2, 0, 0x8000, 0xffff_ffff, 0, 0],
    ) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), 0);
    assert_eq!(reg(&mut env, 19), 0);
    // rt 版は sigsetsize != 8 を EINVAL にする。
    match callsys(&mut sys, &mut env, nr::RT_SIGACTION, [2, 0, 0, 4, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), u64::from(errno::EINVAL));
}

#[test]
fn callsys_dup2_to_stdout_redirects() {
    // dup2(fd,1) が成功を返しながら無視される問題の回帰。
    use std::io::Read as _;
    let dir = std::env::temp_dir();
    let p = dir.join(format!("polyisa_t_{}", std::process::id()));
    std::fs::write(&p, b"x").unwrap();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x8000), p.to_str().unwrap().as_bytes())
        .unwrap();
    let mut sys = Linux::new();
    // 書き込み用に開き直す。
    match callsys(&mut sys, &mut env, nr::OPEN, [0x8000, 1, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    let fd = reg(&mut env, 0);
    assert_eq!(reg(&mut env, 19), 0);
    match callsys(&mut sys, &mut env, nr::DUP2, [fd, 1, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), 1);
    env.backend.mem.write(VirtAddr(0x8000), b"rdr").unwrap();
    match callsys(&mut sys, &mut env, nr::WRITE, [1, 0x8000, 3, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), 3);
    // ホスト capture には入らず、ファイルへ書かれる（位置 0 からの上書き）。
    assert!(sys.io.stdout.is_empty());
    let mut s = String::new();
    std::fs::File::open(&p)
        .unwrap()
        .read_to_string(&mut s)
        .unwrap();
    assert_eq!(s, "rdr");
    let _ = std::fs::remove_file(&p);
}

#[test]
fn callsys_openat_empty_path_is_enoent() {
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x8000), &[0u8; 4]).unwrap();
    let mut sys = Linux::new();
    match callsys(
        &mut sys,
        &mut env,
        nr::OPENAT,
        [-100i64 as u64, 0x8000, 0, 0, 0, 0],
    ) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), u64::from(errno::ENOENT));
    assert_eq!(reg(&mut env, 19), 1);
}

#[test]
fn callsys_kill_self_succeeds() {
    let mut env = env();
    let mut sys = Linux::new();
    // 自分（pid=1）への kill は成功。
    match callsys(&mut sys, &mut env, nr::KILL, [1, 0, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), 0);
    // 他の pid は ESRCH。
    match callsys(&mut sys, &mut env, nr::KILL, [2, 0, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), u64::from(errno::ESRCH));
}

#[test]
fn callsys_gettimeofday_zeroes_tz() {
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x8080), &[0xff; 16])
        .unwrap();
    let mut sys = Linux::new();
    match callsys(
        &mut sys,
        &mut env,
        nr::GETTIMEOFDAY,
        [0x8000, 0x8080, 0, 0, 0, 0],
    ) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 19), 0);
    let mut b = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x8080), &mut b, Linux::acc(AccessKind::DataRead))
        .unwrap();
    assert_eq!(b, [0; 8]);
}

#[test]
fn callsys_nanosleep_validates_nsec() {
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    let mut sys = Linux::new();
    // tv_nsec = 1e9 は EINVAL。
    env.backend
        .mem
        .write(VirtAddr(0x8000), &0u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x8008), &1_000_000_000u64.to_le_bytes())
        .unwrap();
    match callsys(&mut sys, &mut env, nr::NANOSLEEP, [0x8000, 0, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), u64::from(errno::EINVAL));
}

#[test]
fn callsys_utimes_overflow_is_einval_not_panic() {
    // usec の u64 最大値は sub*1000 で溢れる — パニックせず EINVAL。
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 2, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x8000), b"/tmp/polyisa_ut\0")
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x8080), &u64::MAX.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x8088), &u64::MAX.to_le_bytes())
        .unwrap();
    let mut sys = Linux::new();
    match callsys(&mut sys, &mut env, nr::UTIMES, [0x8000, 0x8080, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), u64::from(errno::EINVAL));
    assert_eq!(reg(&mut env, 19), 1);
}

#[test]
fn callsys_pwrite64_writes_at_offset() {
    let dir = std::env::temp_dir();
    let p = dir.join(format!("polyisa_pw_{}", std::process::id()));
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x8000), p.to_str().unwrap().as_bytes())
        .unwrap();
    let mut sys = Linux::new();
    // O_RDWR|O_CREAT で新規作成する。
    match callsys(
        &mut sys,
        &mut env,
        nr::OPEN,
        [0x8000, u64::from(2 | oflag::CREAT), 0o644, 0, 0, 0],
    ) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    let fd = reg(&mut env, 0);
    assert_eq!(reg(&mut env, 19), 0, "v0={}", reg(&mut env, 0));
    env.backend.mem.write(VirtAddr(0x8000), b"xy").unwrap();
    match callsys(&mut sys, &mut env, nr::PWRITE64, [fd, 0x8000, 2, 4, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), 2);
    assert_eq!(std::fs::read(&p).unwrap(), b"\0\0\0\0xy");
    let _ = std::fs::remove_file(&p);
}

#[test]
fn callsys_brk_reports_collision_with_mmap() {
    // ヒープの成長が先行 mmap を踏む場合は ENOMEM。
    let mut env = env();
    let mut sys = Linux::new();
    sys.init_brk(0x1_0000);
    // brk_start+64MiB に 1 ページの mmap を置く。
    let base = 0x2000 + 0x400_0000;
    env.backend.mem.map(VirtAddr(base), 1, Perms::RW).unwrap();
    match callsys(&mut sys, &mut env, nr::BRK, [base + 0x2000, 0, 0, 0, 0, 0]) {
        TrapOutcome::Handled => {}
        o => panic!("{o:?}"),
    }
    assert_eq!(reg(&mut env, 0), u64::from(errno::ENOMEM));
    assert_eq!(reg(&mut env, 19), 1);
}
