// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS Linux syscall 状態機械（o32/n32/n64）の単体テストである。

use super::*;
use polyisa_mem::Perms;

fn env() -> BareEnv {
    BareEnv::new(core::mem::size_of::<polyisa_guest_mips::CpuState>())
}

fn set_reg(env: &mut BareEnv, i: u8, v: u64) {
    super::set_reg(env, i, v);
}

fn map(env: &mut BareEnv, addr: u64, pages: u64) {
    env.backend
        .mem
        .map(VirtAddr(addr), pages, Perms::RW)
        .unwrap();
}

fn acc() -> Access {
    Access {
        endian: Endian::Le,
        align: Align::Unaligned,
        kind: AccessKind::DataRead,
    }
}

fn put32(env: &mut BareEnv, addr: u64, v: u32) {
    env.backend
        .mem
        .write(VirtAddr(addr), &v.to_le_bytes())
        .unwrap();
}

fn tmpfile(data: &[u8]) -> std::path::PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!(
        "polyisa-mips-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::write(&p, data).unwrap();
    p
}

/// o32 の pread64 は 64 ビット引数がスタックの語対（a3 はパッド）。
/// sp+16/sp+20 を読み、a3 をパッドとして扱う回帰。
#[test]
fn o32_pread64_reads_offset_from_stack() {
    let p = tmpfile(b"0123456789abcdef");
    let mut sys = Linux::o32(Endian::Le);
    let mut env = env();
    let fd = sys.fds.alloc(polyisa_kernel::FdTarget::File(
        std::fs::File::open(&p).unwrap(),
    ));
    map(&mut env, 0x5000, 1); // buf
    map(&mut env, 0x9000, 1); // スタック
    set_reg(&mut env, 29, 0x9000);
    put32(&mut env, 0x9010, 6); // pos_lo
    put32(&mut env, 0x9014, 0); // pos_hi
    set_reg(&mut env, 2, 4200);
    set_reg(&mut env, 4, u64::from(fd));
    set_reg(&mut env, 5, 0x5000);
    set_reg(&mut env, 6, 8);
    set_reg(&mut env, 7, 0xdead_beef); // a3 = パッド（値は読まない）
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(reg(&mut env, 7), 0, "成功は a3=0");
    assert_eq!(reg(&mut env, 2), 8);
    let mut out = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x5000), &mut out, acc())
        .unwrap();
    assert_eq!(&out, b"6789abcd");
}

/// o32 の truncate64 は長さが奇数位置なので a1 にパッド、a2/a3 の語対。
#[test]
fn o32_truncate64_uses_aligned_pair() {
    let p = tmpfile(b"0123456789abcdef");
    let mut sys = Linux::o32(Endian::Le);
    let mut env = env();
    map(&mut env, 0x6000, 1);
    let s = p.to_str().unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x6000), s.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x6000 + s.len() as u64), &[0])
        .unwrap();
    set_reg(&mut env, 2, 4211);
    set_reg(&mut env, 4, 0x6000);
    set_reg(&mut env, 5, 0); // a1 = パッド
    set_reg(&mut env, 6, 7); // len_lo
    set_reg(&mut env, 7, 0); // len_hi
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(reg(&mut env, 7), 0);
    assert_eq!(std::fs::metadata(&p).unwrap().len(), 7);
}

/// n64/n32 の pread64 は pos を一本のレジスタ（a3）で受ける。
#[test]
fn n64_pread64_single_word_offset() {
    let p = tmpfile(b"0123456789abcdef");
    let mut sys = Linux::n64(Endian::Le);
    let mut env = env();
    let fd = sys.fds.alloc(polyisa_kernel::FdTarget::File(
        std::fs::File::open(&p).unwrap(),
    ));
    map(&mut env, 0x5000, 1);
    set_reg(&mut env, 2, 5016);
    set_reg(&mut env, 4, u64::from(fd));
    set_reg(&mut env, 5, 0x5000);
    set_reg(&mut env, 6, 8);
    set_reg(&mut env, 7, 6); // pos
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(reg(&mut env, 7), 0);
    assert_eq!(reg(&mut env, 2), 8);
    let mut out = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x5000), &mut out, acc())
        .unwrap();
    assert_eq!(&out, b"6789abcd");
}

/// o32 の mmap=90 は fd/offset をスタック引数（sp+16/sp+20）で受ける。
#[test]
fn o32_mmap_takes_stack_args() {
    let mut sys = Linux::o32(Endian::Le);
    let mut env = env();
    sys.init_brk(0x1_0000);
    map(&mut env, 0x9000, 1);
    set_reg(&mut env, 29, 0x9000);
    put32(&mut env, 0x9010, 0xffff_ffff); // fd
    put32(&mut env, 0x9014, 0); // offset
    set_reg(&mut env, 2, 4090);
    set_reg(&mut env, 4, 0);
    set_reg(&mut env, 5, 0x1000);
    set_reg(&mut env, 6, 3); // R|W
    set_reg(
        &mut env,
        7,
        u64::from(mips::mflag::PRIVATE | mips::mflag::ANONYMOUS),
    );
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(reg(&mut env, 7), 0, "無名 mmap は成功");
    assert_ne!(reg(&mut env, 2), 0);
    // ファイル写像は ENODEV（スタックの fd を読む経路に入る）。
    set_reg(&mut env, 2, 4090);
    set_reg(&mut env, 7, u64::from(mips::mflag::PRIVATE));
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(reg(&mut env, 7), 1);
    assert_eq!(reg(&mut env, 2), u64::from(mips::errno::ENODEV));
}

/// statfs 系のレイアウト。o32 statfs=68B、statfs64=92B、n64 statfs=128B。
#[test]
fn statfs_layouts() {
    let mut sys = Linux::o32(Endian::Le);
    let mut env = env();
    map(&mut env, 0x5000, 1);
    // o32 statfs（68B）: namelen は offset 40。
    assert_eq!(sys.do_statfs(&mut env, 0x5000, FsLayout::Short), 0);
    let mut b = [0u8; 68];
    env.backend
        .mem
        .read(VirtAddr(0x5000), &mut b, acc())
        .unwrap();
    assert_eq!(u32::from_le_bytes(b[0..4].try_into().unwrap()), 0xEF53);
    assert_eq!(u32::from_le_bytes(b[4..8].try_into().unwrap()), 4096);
    assert_eq!(u32::from_le_bytes(b[8..12].try_into().unwrap()), 4096);
    assert_eq!(u32::from_le_bytes(b[40..44].try_into().unwrap()), 255);
    // statfs64（92B）: pad の後ろに u64 群、namelen は offset 64。
    assert_eq!(sys.do_statfs(&mut env, 0x5000, FsLayout::W64), 0);
    let mut b = [0u8; 92];
    env.backend
        .mem
        .read(VirtAddr(0x5000), &mut b, acc())
        .unwrap();
    assert_eq!(u32::from_le_bytes(b[0..4].try_into().unwrap()), 0xEF53);
    assert_eq!(u64::from_le_bytes(b[16..24].try_into().unwrap()), 1 << 22);
    assert_eq!(u32::from_le_bytes(b[64..68].try_into().unwrap()), 255);
    // n64（128B）: namelen は offset 72。
    let mut sys64 = Linux::n64(Endian::Le);
    assert_eq!(sys64.do_statfs(&mut env, 0x5000, FsLayout::Full), 0);
    let mut b = [0u8; 128];
    env.backend
        .mem
        .read(VirtAddr(0x5000), &mut b, acc())
        .unwrap();
    assert_eq!(u64::from_le_bytes(b[0..8].try_into().unwrap()), 0xEF53);
    assert_eq!(u64::from_le_bytes(b[72..80].try_into().unwrap()), 255);
}

/// iovec の要素は {base,len} の対。n64 では 1 要素 16B。
/// ストライドを 8B と誤ると前要素の len を base として読む回帰。
#[test]
fn n64_readv_iovec_stride() {
    let p = tmpfile(b"0123456789abcdef");
    let mut sys = Linux::n64(Endian::Le);
    let mut env = env();
    let fd = sys.fds.alloc(polyisa_kernel::FdTarget::File(
        std::fs::File::open(&p).unwrap(),
    ));
    map(&mut env, 0x6000, 1); // iov
    map(&mut env, 0x7000, 1); // buf0
    map(&mut env, 0x8000, 1); // buf1
    let put64 = |env: &mut BareEnv, addr: u64, v: u64| {
        env.backend
            .mem
            .write(VirtAddr(addr), &v.to_le_bytes())
            .unwrap();
    };
    put64(&mut env, 0x6000, 0x7000);
    put64(&mut env, 0x6008, 4);
    put64(&mut env, 0x6010, 0x8000);
    put64(&mut env, 0x6018, 4);
    set_reg(&mut env, 2, 5018); // readv
    set_reg(&mut env, 4, u64::from(fd));
    set_reg(&mut env, 5, 0x6000);
    set_reg(&mut env, 6, 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(reg(&mut env, 7), 0);
    assert_eq!(reg(&mut env, 2), 8);
    let mut b = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x7000), &mut b, acc())
        .unwrap();
    assert_eq!(&b, b"0123");
    env.backend
        .mem
        .read(VirtAddr(0x8000), &mut b, acc())
        .unwrap();
    assert_eq!(&b, b"4567");
}

/// getdents64 は呼び出しごとにディレクトリ位置を進める。
/// 先頭から返し続けると readdir ループが終わらない。
#[test]
fn getdents64_advances_position() {
    let dir = std::env::temp_dir().join(format!("polyisa-dir-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a"), b"x").unwrap();
    let mut sys = Linux::o32(Endian::Le);
    let mut env = env();
    map(&mut env, 0x6000, 1);
    let s = dir.to_str().unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x6000), s.as_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x6000 + s.len() as u64), &[0])
        .unwrap();
    set_reg(&mut env, 2, 4005); // open
    set_reg(&mut env, 4, 0x6000);
    set_reg(&mut env, 5, 0); // O_RDONLY
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let fd = reg(&mut env, 2) as u32;
    map(&mut env, 0x8000, 1);
    let getdents = |sys: &mut Linux, env: &mut BareEnv| -> u64 {
        set_reg(env, 2, 4219);
        set_reg(env, 4, u64::from(fd));
        set_reg(env, 5, 0x8000);
        set_reg(env, 6, 0x800);
        assert!(matches!(sys.handle_trap(env, 0), TrapOutcome::Handled));
        reg(env, 2)
    };
    let n1 = getdents(&mut sys, &mut env);
    assert!(n1 > 0, "初回はエントリあり: {n1}");
    let mut n = n1;
    for _ in 0..8 {
        let k = getdents(&mut sys, &mut env);
        if k == 0 {
            break;
        }
        n += k;
    }
    assert_eq!(getdents(&mut sys, &mut env), 0, "末尾で 0 を返す");
    let _ = std::fs::remove_file(dir.join("a"));
    let _ = std::fs::remove_dir(&dir);
    let _ = n;
}
