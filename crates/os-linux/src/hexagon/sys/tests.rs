// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hexagon Linux syscall 状態機械の単体テストである。

use std::io::Seek as _;

use super::*;
use polyisa_guest_hexagon::CpuState;

fn env() -> BareEnv {
    BareEnv::new(core::mem::size_of::<CpuState>())
}

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("polyisa-hexagon-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// trap0(#1) で r6=番号・r0-r5=引数・r0=戻り値の規約。
/// Ref: SRC-LINUX-HEXAGON-UAPI — kernel-asm/syscall.h.
#[test]
fn trap0_one_dispatches_syscall_via_r6_r0() {
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    // getpid → r0 に pid が返る。
    sys.rset(&mut env, 6, nr::GETPID);
    let r = sys.handle_trap(&mut env, 1);
    assert_eq!(r, TrapOutcome::Handled);
    assert_eq!(sys.rget(&mut env, 0), sys.pid);
    // write(1, buf, len) は a=r0..r2、戻り値 r0=len。
    env.backend.mem.write(VirtAddr(0x4000), b"hi").unwrap();
    sys.rset(&mut env, 6, nr::WRITE);
    sys.rset(&mut env, 0, 1);
    sys.rset(&mut env, 1, 0x4000);
    sys.rset(&mut env, 2, 2);
    assert_eq!(sys.handle_trap(&mut env, 1), TrapOutcome::Handled);
    assert_eq!(sys.rget(&mut env, 0), 2);
    assert_eq!(sys.io.stdout, b"hi");
    // exit_group は Exit で返す（レジスタ経路は使わない）。
    sys.rset(&mut env, 6, nr::EXIT_GROUP);
    sys.rset(&mut env, 0, 7);
    assert_eq!(sys.handle_trap(&mut env, 1), TrapOutcome::Exit(7));
    // trap0(#0)/(#2) など 1 以外は未実装で止める。
    assert_eq!(sys.handle_trap(&mut env, 0), TrapOutcome::Unimplemented);
    assert_eq!(sys.handle_trap(&mut env, 2), TrapOutcome::Unimplemented);
}

/// `llseek(fd, hi, lo, result*, whence)` — result* に u64(LE)
/// を書いて 0 を返す（asm-generic 32 ビット規約）。
/// Ref: SRC-LINUX — fs/read_write.c sys_llseek.
#[test]
fn llseek_writes_result_pointer_le() {
    let dir = tmpdir("llseek");
    let f = dir.join("f");
    std::fs::write(&f, b"0123456789abcdef").unwrap();
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    let fd = sys.fds.alloc(polyisa_kernel::FdTarget::File(
        std::fs::File::open(&f).unwrap(),
    ));
    // SEEK_SET で off=0x1_0000_0006（hi=1, lo=6）。
    let r = sys.sys_llseek(&mut env, fd, 1, 6, 0x2000, 0);
    assert_eq!(r, Ok(0));
    let pos = sys.fds.file_mut(fd).unwrap().stream_position().unwrap();
    let b = sys.get_bytes(&mut env, 0x2000, 8).unwrap();
    assert_eq!(u64::from_le_bytes(b.try_into().unwrap()), pos);
    assert_eq!(pos, 0x1_0000_0006);
    let r = sys.sys_llseek(&mut env, fd, 0, 0, 0x2000, 2);
    assert_eq!(r, Ok(0));
    let b = sys.get_bytes(&mut env, 0x2000, 8).unwrap();
    assert_eq!(u64::from_le_bytes(b.try_into().unwrap()), 16);
    assert_eq!(
        sys.sys_llseek(&mut env, fd, 0, 0, 0x2000, 9),
        Err(errno::EINVAL)
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// `mmap2` の pgoff は 4KiB ページ単位（sys_mmap_pgoff）。
/// pgoff=2 ならファイルの 0x2000 から読む。
/// Ref: SRC-LINUX — mm/mmap.c sys_mmap2,
/// kernel/syscalltab.c（sys_mmap2→sys_mmap_pgoff）。
#[test]
fn mmap2_pgoff_is_page_units() {
    let dir = tmpdir("mmap2");
    let f = dir.join("f");
    let mut data = vec![0u8; 0x4000];
    for (i, b) in data.iter_mut().enumerate() {
        *b = (i >> 8) as u8;
    }
    std::fs::write(&f, &data).unwrap();
    let mut sys = Linux::new();
    let mut env = env();
    let fd = sys.fds.alloc(polyisa_kernel::FdTarget::File(
        std::fs::File::open(&f).unwrap(),
    ));
    // MAP_PRIVATE|MAP_FIXED, prot=R, pgoff=2 → 0x8000 に
    // data[0x2000..] を載せる。
    let a = [0x8000, 0x1000, 1, 0x12, u64::from(fd), 2];
    let r = sys.sys_mmap2(&mut env, a);
    assert_eq!(r, Ok(0x8000));
    let got = sys.get_bytes(&mut env, 0x8000, 0x10).unwrap();
    assert_eq!(&got[..], &data[0x2000..0x2010]);
    // 読み取り専用の要求では W は立たない（protect で戻す）。
    assert!(sys.put_bytes(&mut env, 0x8000, &[0xaa]).is_err());
    // 匿名写像はページゼロ。
    let a = [0, 0x1000, 3, 0x22, u64::MAX, 0];
    let r = sys.sys_mmap2(&mut env, a).unwrap();
    let got = sys.get_bytes(&mut env, r, 4).unwrap();
    assert_eq!(got, [0, 0, 0, 0]);
    std::fs::remove_dir_all(&dir).ok();
}

/// asm-generic `struct stat64`（104B・LE）のレイアウト。
/// Ref: SRC-LINUX — include/uapi/asm-generic/stat.h.
#[test]
fn stat64_layout_asm_generic_le() {
    let dir = tmpdir("stat64");
    let f = dir.join("f");
    std::fs::write(&f, b"abc").unwrap();
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    let fd = sys.fds.alloc(polyisa_kernel::FdTarget::File(
        std::fs::File::open(&f).unwrap(),
    ));
    let r = sys.sys_fstat(&mut env, fd, 0x4000);
    assert_eq!(r, Ok(0));
    let b = sys.get_bytes(&mut env, 0x4000, 104).unwrap();
    let r32 = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let r64 = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    let md = polyisa_host::stat(&f.to_string_lossy()).unwrap();
    assert_eq!(r64(0), md.dev, "st_dev @0");
    assert_eq!(r64(8), md.ino, "st_ino @8");
    assert_eq!(r32(16) & 0o170000, 0o100000, "st_mode S_IFREG @16");
    assert_eq!(r32(24), md.uid, "st_uid @24");
    assert_eq!(r64(48), 3, "st_size @48");
    assert_eq!(r32(56), md.blksize as u32, "st_blksize @56");
    assert_eq!(r64(64), md.blocks, "st_blocks @64");
    assert_eq!(r32(72), md.atime as u32, "st_atime @72");
    assert_eq!(r32(80), md.mtime as u32, "st_mtime @80");
    assert_eq!(r32(88), md.ctime as u32, "st_ctime @88");
    std::fs::remove_dir_all(&dir).ok();
}

/// `pread64` の pos は LE の 64 ビット引数対（a[3]=下位,
/// a[4]=上位）。回帰: BE の or1k と逆。
#[test]
fn pread64_offset_pair_le() {
    let dir = tmpdir("pread");
    let f = dir.join("f");
    std::fs::write(&f, b"0123456789abcdef").unwrap();
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x5000), 1, Perms::RW).unwrap();
    let fd = sys.fds.alloc(polyisa_kernel::FdTarget::File(
        std::fs::File::open(&f).unwrap(),
    ));
    // pos = 0x0000_0001_0000_0004 → a[3]=4（下位）, a[4]=1（上位）。
    let a = [u64::from(fd), 0x5000, 4, 4, 1, 0];
    let off = Linux::pos64(&a);
    assert_eq!(off, 0x1_0000_0004);
    let r = sys.sys_pread(&mut env, fd, 0x5000, 4, 4);
    assert_eq!(r, Ok(4));
    assert_eq!(sys.get_bytes(&mut env, 0x5000, 4).unwrap(), b"4567");
    assert_eq!(sys.fds.file_mut(fd).unwrap().stream_position().unwrap(), 0);
    std::fs::remove_dir_all(&dir).ok();
}

/// `prlimit64` は old に rlimit64（u64×2 無限・LE）を書く。
#[test]
fn prlimit64_writes_rlimit() {
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x6000), 1, Perms::RW).unwrap();
    assert_eq!(sys.sys_prlimit64(&mut env, 7, 0, 0x6000), Ok(0));
    let b = sys.get_bytes(&mut env, 0x6000, 16).unwrap();
    assert_eq!(u64::from_le_bytes(b[0..8].try_into().unwrap()), u64::MAX);
    assert_eq!(u64::from_le_bytes(b[8..16].try_into().unwrap()), u64::MAX);
    assert_eq!(
        sys.sys_prlimit64(&mut env, 16, 0, 0x6000),
        Err(errno::EINVAL)
    );
}

/// `rt_sigprocmask` は sigsetsize=8 必須で blocked マスクを
/// 往復する（SIGKILL/SIGSTOP は落ちる・LE）。
#[test]
fn rt_sigprocmask_roundtrip() {
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x7000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x7000),
            &(1u64 << 8 | 1u64 << 3 | 1u64 << 18).to_le_bytes(),
        )
        .unwrap();
    let r = sys.sys_rt_sigprocmask(&mut env, 2, 0x7000, 0x7008, 8);
    assert_eq!(r, Ok(0));
    let b = sys.get_bytes(&mut env, 0x7008, 8).unwrap();
    assert_eq!(u64::from_le_bytes(b.try_into().unwrap()), 0);
    assert_eq!(sys.sig_mask, 1 << 3);
    assert_eq!(
        sys.sys_rt_sigprocmask(&mut env, 2, 0, 0, 4),
        Err(errno::EINVAL)
    );
}

/// `uname` の machine は "hexagon"。
#[test]
fn uname_machine_is_hexagon() {
    let mut sys = Linux::new();
    let mut env = env();
    env.backend.mem.map(VirtAddr(0x8000), 1, Perms::RW).unwrap();
    assert_eq!(sys.sys_uname(&mut env, 0x8000), Ok(0));
    let b = sys.get_bytes(&mut env, 0x8000 + 65 * 4, 7).unwrap();
    assert_eq!(&b[..], b"hexagon");
}
