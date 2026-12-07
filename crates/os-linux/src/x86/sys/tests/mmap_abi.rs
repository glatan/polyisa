// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! mmap・brk・arch_prctl・syscall 表・x32 ABI の単体テスト。
//!
//! メモリ写像・TLS/xcomp・syscall 番号表・x32 構造体幅の検証である。

use super::*;
use crate::TrapOutcome;
use crate::x86::{
    EBADF, EFAULT, EINVAL, ENOMEM, EOPNOTSUPP, EPERM, ESRCH, data_access, get64, neg_errno,
    neg_errno64, set64,
};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend;

#[test]
fn mmap_file_backed_reads_content() {
    use crate::x86_64 as abi;
    // ld.so がライブラリを置く経路。offset 付きで内容が読め、
    // EOF より後はゼロ、prot が効くことを見る。
    let path = std::env::temp_dir().join(format!("polyisa-unit-mmapf-{}", std::process::id()));
    // offset はページアライン必須なので 0x1000 以降に内容を置く。
    let mut img = vec![0u8; 0x1000];
    img.extend_from_slice(b"0123456789abcdef");
    std::fs::write(&path, &img).unwrap();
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
    // openat(AT_FDCWD, path, O_RDONLY) -> fd 3。
    set64(&mut env, Gpr(0), abi::OPENAT);
    set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
    // mmap(NULL, 0x1000, PROT_READ, MAP_PRIVATE, 3, 0x1000) -> arena 基盤。
    // offset 0x1000 からなので "0123456789abcdef" が頭に来る。
    set64(&mut env, Gpr(0), abi::MMAP);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x1000);
    set64(&mut env, Gpr(2), 1);
    set64(&mut env, Gpr(10), 0x2);
    set64(&mut env, Gpr(8), 3);
    set64(&mut env, Gpr(9), 0x1000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let base = get64(&mut env, Gpr(0));
    assert_eq!(base, 0x8000_0000);
    let mut back = [0u8; 16];
    env.backend
        .mem
        .read(VirtAddr(base), &mut back, data_access())
        .unwrap();
    // ファイル末尾までの 16 バイトが読める。
    assert_eq!(&back, b"0123456789abcdef");
    // fd 位置は動かない（pread ベース）。read(3) は先頭から読める。
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 4);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 4);
    let mut head = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x200), &mut head, data_access())
        .unwrap();
    assert_eq!(&head, &[0u8; 4]);
    // 閉じた fd の mmap は EBADF。
    set64(&mut env, Gpr(0), abi::CLOSE);
    set64(&mut env, Gpr(7), 3);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    set64(&mut env, Gpr(0), abi::MMAP);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x1000);
    set64(&mut env, Gpr(2), 1);
    set64(&mut env, Gpr(10), 0x2);
    set64(&mut env, Gpr(8), 3);
    set64(&mut env, Gpr(9), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn mmap_prot_is_honored() {
    use crate::x86_64 as abi;
    // non-fixed mmap でも prot が効く（D1 の非対称解消）。
    // PROT_NONE で置いたページは読めない。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::MMAP);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x1000);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 0x22);
    set64(&mut env, Gpr(8), 0xffff_ffff_ffff_ffff);
    set64(&mut env, Gpr(9), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let base = get64(&mut env, Gpr(0));
    assert_eq!(base, 0x8000_0000);
    let mut byte = [0u8; 1];
    assert!(
        env.backend
            .mem
            .read(VirtAddr(base), &mut byte, data_access())
            .is_err(),
        "PROT_NONE のページは読めない"
    );
}

#[test]
fn mmap_anonymous_returns_addr() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    sys.mmap_base = 0x6000_0000;
    let mut env = bare();
    // mmap(NULL, 0x1000, PROT_READ|WRITE, MAP_PRIVATE|ANONYMOUS, -1, 0).
    set64(&mut env, Gpr(0), abi::MMAP);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x1000);
    set64(&mut env, Gpr(2), 3);
    set64(&mut env, Gpr(10), 0x22);
    set64(&mut env, Gpr(8), 0xffff_ffff_ffff_ffff);
    set64(&mut env, Gpr(9), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let base = get64(&mut env, Gpr(0));
    assert_eq!(base, 0x6000_0000);
    // len=0 は EINVAL。
    set64(&mut env, Gpr(0), abi::MMAP);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn mmap_null_skips_mapped() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    sys.mmap_base = 0x6000_0000;
    let mut env = bare();
    // 先に 0x60000000 を写像して内容を書く（縮小で残った写像を模す）。
    env.backend
        .mem
        .map(VirtAddr(0x6000_0000), 1, Perms::RW)
        .unwrap();
    env.backend.mem.write(VirtAddr(0x6000_0000), b"hi").unwrap();
    // mmap(NULL, 0x1000, ...) は占有を避けて次のページを返す。
    set64(&mut env, Gpr(0), abi::MMAP);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x1000);
    set64(&mut env, Gpr(2), 3);
    set64(&mut env, Gpr(10), 0x22);
    set64(&mut env, Gpr(8), 0xffff_ffff_ffff_ffff);
    set64(&mut env, Gpr(9), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0x6000_1000);
    // 既存内容は残っている。
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x6000_0000), &mut back, data_access())
        .unwrap();
    assert_eq!(&back, b"hi");
}

#[test]
fn mmap_anonymous_stays_clear_of_brk() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    sys.init_brk(0x1234);
    let mut env = bare();
    // brk でヒープを伸ばしても mmap 基底には触れない。
    set64(&mut env, Gpr(0), abi::BRK);
    set64(&mut env, Gpr(7), 0x4000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(sys.heap_end, 0x4000);
    // mmap(NULL, ...) はヒープ末尾ではなく mmap 領域から取る。
    set64(&mut env, Gpr(0), abi::MMAP);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x2000);
    set64(&mut env, Gpr(2), 3);
    set64(&mut env, Gpr(10), 0x22);
    set64(&mut env, Gpr(8), 0xffff_ffff_ffff_ffff);
    set64(&mut env, Gpr(9), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0x8000_0000);
    // 2 回目はその続き。ヒープ領域には割り当てない。
    set64(&mut env, Gpr(0), abi::MMAP);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0x8000_2000);
    // mmap はブレークを動かさない。brk 側も mmap 基底を動かさない。
    assert_eq!(sys.heap_end, 0x4000);
    assert_eq!(sys.mmap_base, 0x8000_4000);
}

#[test]
fn mmap_fixed_and_hint_leave_cursor() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    sys.init_brk(0x1234);
    let mut env = bare();
    // MAP_FIXED は要求番地に写像し、割り当て基底は動かさない。
    set64(&mut env, Gpr(0), abi::MMAP);
    set64(&mut env, Gpr(7), 0x7000_0000);
    set64(&mut env, Gpr(6), 0x1000);
    set64(&mut env, Gpr(2), 3);
    set64(&mut env, Gpr(10), 0x32);
    set64(&mut env, Gpr(8), 0xffff_ffff_ffff_ffff);
    set64(&mut env, Gpr(9), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0x7000_0000);
    assert_eq!(sys.mmap_base, 0);
    // ヒント付き（FIXED なし）も同様。次の mmap(NULL) は基底から取る。
    set64(&mut env, Gpr(0), abi::MMAP);
    set64(&mut env, Gpr(7), 0x8000_0000);
    set64(&mut env, Gpr(10), 0x22);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0x8000_0000);
    assert_eq!(sys.mmap_base, 0);
    set64(&mut env, Gpr(0), abi::MMAP);
    set64(&mut env, Gpr(7), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    // arena 基盤はヒントで占有済みなので次のページを返す。
    assert_eq!(get64(&mut env, Gpr(0)), 0x8000_1000);
}

#[test]
fn mmap_anonymous_stays_in_guest_space() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // 32 ビット空間（i386）では割り当て基底も空間内に取る。
    env.backend.addr_mask = 0xffff_ffff;
    set64(&mut env, Gpr(0), abi::MMAP);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x1000);
    set64(&mut env, Gpr(2), 3);
    set64(&mut env, Gpr(10), 0x22);
    set64(&mut env, Gpr(8), 0xffff_ffff_ffff_ffff);
    set64(&mut env, Gpr(9), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0x8000_0000);
    // bump カーソルが末尾に達しても、低位に空きがあれば再利用する。
    sys.mmap_base = 0xffff_f000;
    set64(&mut env, Gpr(0), abi::MMAP);
    set64(&mut env, Gpr(6), 0x2000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0x8000_1000);
}

#[test]
fn brk_query_extend_shrink() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    sys.init_brk(0x1234);
    assert_eq!(sys.heap_end, 0x2000);
    let mut env = bare();
    // brk(0) は問い合わせであり現ブレークを返す。
    set64(&mut env, Gpr(0), abi::BRK);
    set64(&mut env, Gpr(7), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0x2000);
    // brk(0x2100) は 0x3000 まで拡張する。
    set64(&mut env, Gpr(0), abi::BRK);
    set64(&mut env, Gpr(7), 0x2100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0x3000);
    assert_eq!(sys.heap_end, 0x3000);
    // 拡張域は零初期化され、読み書きできる。
    env.backend.mem.write(VirtAddr(0x2FF0), b"hi").unwrap();
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x2FF0), &mut back, data_access())
        .unwrap();
    assert_eq!(&back, b"hi");
    // 縮小は受け付ける。
    set64(&mut env, Gpr(0), abi::BRK);
    set64(&mut env, Gpr(7), 0x2000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0x2000);
    // 拡張しすぎは失敗扱い（現ブレークを返す）。
    set64(&mut env, Gpr(0), abi::BRK);
    set64(&mut env, Gpr(7), 0x2000 + 256 * 1024 * 1024 + 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0x2000);
    assert_eq!(sys.heap_end, 0x2000);
}

#[test]
fn brk_shrink_regrow_keeps_data() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    sys.init_brk(0x1234);
    let mut env = bare();
    // brk で 0x3000 まで拡張し、書き込んでから縮小・再拡張する。
    set64(&mut env, Gpr(0), abi::BRK);
    set64(&mut env, Gpr(7), 0x3000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0x3000);
    env.backend.mem.write(VirtAddr(0x2FF0), b"hi").unwrap();
    set64(&mut env, Gpr(0), abi::BRK);
    set64(&mut env, Gpr(7), 0x2000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0x2000);
    set64(&mut env, Gpr(0), abi::BRK);
    set64(&mut env, Gpr(7), 0x3000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0x3000);
    // 縮小前の内容が残っている（ゼロ化されない）。
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x2FF0), &mut back, data_access())
        .unwrap();
    assert_eq!(&back, b"hi");
}

#[test]
fn arch_prctl_set_get_fs() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // ARCH_SET_FS(0x1002) は base を記録して 0 を返す。
    set64(&mut env, Gpr(0), abi::ARCH_PRCTL);
    set64(&mut env, Gpr(7), 0x1002);
    set64(&mut env, Gpr(6), 0x5000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::fs_base_ref()),
        0x5000
    );
    // ARCH_GET_FS(0x1003) は記録値を [addr] に書いて 0 を返す。
    set64(&mut env, Gpr(0), abi::ARCH_PRCTL);
    set64(&mut env, Gpr(7), 0x1003);
    set64(&mut env, Gpr(6), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut back, data_access())
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 0x5000);
    // 不明な op は EINVAL。
    set64(&mut env, Gpr(0), abi::ARCH_PRCTL);
    set64(&mut env, Gpr(7), 0x9999);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn arch_prctl_xcomp() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let mut prctl = |env: &mut BareEnv, op: u64, arg: u64| {
        set64(env, Gpr(0), abi::ARCH_PRCTL);
        set64(env, Gpr(7), op);
        set64(env, Gpr(6), arg);
        sys.handle_trap(env, 0);
        get64(env, Gpr(0))
    };
    // 対応=3（x87+SSE。amx_tile なしの既定モデル）、許可=3。
    env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 3);
    env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 3);
    assert_eq!(prctl(&mut env, 0x1021, 0x100), 0); // GET_XCOMP_SUPP
    assert_eq!(rd8(&mut env, 0x100), 3);
    assert_eq!(prctl(&mut env, 0x1022, 0x108), 0); // GET_XCOMP_PERM
    assert_eq!(rd8(&mut env, 0x108), 3);
    // 未対応の XTILEDATA(18)/APX(19)/SCALEDATA(20) は EOPNOTSUPP、上限超は EINVAL。
    assert_eq!(prctl(&mut env, 0x1023, 18), neg_errno64(EOPNOTSUPP));
    assert_eq!(prctl(&mut env, 0x1023, 19), neg_errno64(EOPNOTSUPP));
    assert_eq!(prctl(&mut env, 0x1023, 20), neg_errno64(EOPNOTSUPP));
    assert_eq!(prctl(&mut env, 0x1023, 21), neg_errno64(EINVAL));
    // amx_tile 相当の対応マスクにすると要求が通る。
    env.backend
        .set(polyisa_guest_x86::sem::xcomp_supp_ref(), 0x6_0003);
    // XTILEDATA の要求は依存する XTILECFG もまとめて許可する。
    assert_eq!(prctl(&mut env, 0x1023, 18), 0);
    assert_eq!(prctl(&mut env, 0x1023, 17), 0);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::xcomp_perm_ref()),
        0x6_0003
    );
    // 動的成分の許可は XCR0 にも反映される。
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::xcr0_ref()),
        0x6_0000
    );
    // 書き込み先が未写像なら EFAULT。
    assert_eq!(prctl(&mut env, 0x1021, 0x1_0000_0000), neg_errno64(EFAULT));
}

#[test]
fn sysinfo_writes_fixed_layout() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::SYSINFO);
    set64(&mut env, Gpr(7), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut buf = [0u8; 112];
    env.backend
        .mem
        .read(
            VirtAddr(0x200),
            &mut buf,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(i64::from_le_bytes(buf[0..8].try_into().unwrap()), 3600);
    assert_eq!(
        u64::from_le_bytes(buf[32..40].try_into().unwrap()),
        1024 * 1024 * 1024
    );
    assert_eq!(
        u64::from_le_bytes(buf[40..48].try_into().unwrap()),
        512 * 1024 * 1024
    );
    assert_eq!(u16::from_le_bytes(buf[80..82].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(buf[104..108].try_into().unwrap()), 1);
}

#[test]
fn uname_writes_utsname() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::UNAME);
    set64(&mut env, Gpr(7), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut back = [0u8; 65 * 6];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut back, data_access())
        .unwrap();
    assert_eq!(&back[..6], b"Linux\0");
    assert_eq!(&back[65..75], b"localhost\0");
    assert_eq!(&back[65 * 5..65 * 5 + 12], b"localdomain\0");
}

#[test]
fn getuid_gid_return_zero() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    for nr in [abi::GETUID, abi::GETGID, abi::GETEUID, abi::GETEGID] {
        set64(&mut env, Gpr(0), nr);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }
}

#[test]
fn memfd_create_write_mmap_read() {
    use crate::x86_64 as abi;
    // memfd の mmap（2e56d3e9）の回帰。元用途の wasmtime は MAP_PRIVATE で
    // 使う。内容は mmap 時のスナップショットで、後の書き込みは映らず、
    // offset は効く（実装コメントの近似意味を固定する）。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend.mem.write(VirtAddr(0x100), b"u\0").unwrap();
    // ステージング: 先頭に "head"、ページ境界（0x1000）に "page1mk"。
    env.backend.mem.write(VirtAddr(0x200), b"head").unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x200 + 0x1000), b"page1mk")
        .unwrap();
    // memfd_create("u", 0) -> fd 3。
    set64(&mut env, Gpr(0), abi::MEMFD_CREATE);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
    // write(3, 0x200, 0x1010) -> 0x1010。head\0…\0page1mk\0… の並び。
    set64(&mut env, Gpr(0), abi::WRITE);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 0x1010);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0x1010);
    // mmap(NULL, 0x2000, PROT_READ=1, MAP_PRIVATE=2, 3, 0) -> 領域。
    set64(&mut env, Gpr(0), abi::MMAP);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x2000);
    set64(&mut env, Gpr(2), 1);
    set64(&mut env, Gpr(10), 2);
    set64(&mut env, Gpr(8), 3);
    set64(&mut env, Gpr(9), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let a0 = get64(&mut env, Gpr(0));
    assert!(a0 < u64::MAX - 4095, "mmap が errno: {a0:#x}");
    // 先頭の内容が読める。
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(a0), &mut buf, data_access())
        .unwrap();
    assert_eq!(&buf, b"head");
    // mmap 後に write(3, "zz", 2) で memfd を変更しても、スナップショット側は
    // 不変。pos は 0x1010 にあるので append され、写像内の同位置はゼロのまま
    // でなければならない（不変性）。
    env.backend.mem.write(VirtAddr(0x300), b"zz").unwrap();
    set64(&mut env, Gpr(0), abi::WRITE);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0x300);
    set64(&mut env, Gpr(2), 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 2);
    let mut after = [0xffu8; 2];
    env.backend
        .mem
        .read(VirtAddr(a0 + 0x1010), &mut after, data_access())
        .unwrap();
    assert_eq!(after, [0, 0], "スナップショットは後の書き込みを映さない");
    // offset 0x1000 の mmap はページ境界の内容から始まる。
    set64(&mut env, Gpr(0), abi::MMAP);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x1000);
    set64(&mut env, Gpr(2), 1);
    set64(&mut env, Gpr(10), 2);
    set64(&mut env, Gpr(8), 3);
    set64(&mut env, Gpr(9), 0x1000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let a1 = get64(&mut env, Gpr(0));
    assert!(a1 < u64::MAX - 4095, "offset mmap が errno: {a1:#x}");
    let mut pg = [0u8; 7];
    env.backend
        .mem
        .read(VirtAddr(a1), &mut pg, data_access())
        .unwrap();
    assert_eq!(&pg, b"page1mk", "offset は memfd 内の位置として効く");
}

#[test]
fn mmap_large_reservation_succeeds() {
    use crate::x86_64 as abi;
    // mmap 上限引き上げ（b0ed0a18）の回帰: 1GiB 超の仮想予約が ENOMEM に
    // ならない。wasmtime 級のランタイムは wasm 線形メモリ用に 4GiB 超を
    // PROT_NONE で予約する。ページは遅延確保なので実コストはほぼ無い。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // mmap(NULL, 5GiB, PROT_NONE=0, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0)。
    set64(&mut env, Gpr(0), abi::MMAP);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x1_4000_0000); // 5GiB — 4GiB 超退行も捉える
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 0x22);
    set64(&mut env, Gpr(8), u64::MAX);
    set64(&mut env, Gpr(9), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let addr = get64(&mut env, Gpr(0));
    assert!(addr < u64::MAX - 4095, "5GiB mmap が errno: {addr:#x}");
    // 上限 32GiB を超える予約は ENOMEM（12）。
    set64(&mut env, Gpr(0), abi::MMAP);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x8_8000_0000);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 0x22);
    set64(&mut env, Gpr(8), u64::MAX);
    set64(&mut env, Gpr(9), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(12));
}

#[test]
fn getsockopt_so_error_success_returns_zero() {
    use crate::x86_64 as abi;
    // getsockopt(SO_ERROR) の成功値 0 が EINVAL に化けていた修正（51607771）の回帰。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // socket(AF_INET=2, SOCK_STREAM=1, 0) -> fd 3。
    set64(&mut env, Gpr(0), abi::SOCKET);
    set64(&mut env, Gpr(7), 2);
    set64(&mut env, Gpr(6), 1);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
    // getsockopt(3, SOL_SOCKET=1, SO_ERROR=4, 0x100, 0x108) -> 0、値は 0。
    env.backend
        .mem
        .write(VirtAddr(0x108), &4u32.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::GETSOCKOPT);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 1);
    set64(&mut env, Gpr(2), 4);
    set64(&mut env, Gpr(10), 0x100);
    set64(&mut env, Gpr(8), 0x108);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut buf, data_access())
        .unwrap();
    assert_eq!(buf, [0; 4]);
}

#[test]
fn time_returns_host_secs() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // time(NULL) は 0 より大きい秒を返す。
    set64(&mut env, Gpr(0), abi::TIME);
    set64(&mut env, Gpr(7), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let secs = get64(&mut env, Gpr(0));
    assert!(secs > 0);
    // time(0x100) は同じ秒を [0x100] に書く。
    set64(&mut env, Gpr(0), abi::TIME);
    set64(&mut env, Gpr(7), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), secs);
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut back, data_access())
        .unwrap();
    assert_eq!(i64::from_le_bytes(back) as u64, secs);
}

#[test]
fn getgroups_returns_root() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // getgroups(0, NULL) は必要数 1 を返す。
    set64(&mut env, Gpr(0), abi::GETGROUPS);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1);
    // getgroups(1, 0x100) は 1 を返し、GID 0 を書く。
    set64(&mut env, Gpr(0), abi::GETGROUPS);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1);
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut back, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0);
}

#[test]
fn setsid_returns_pid() {
    use crate::x86_64 as abi;
    // 初期プロセスはプロセスグループの先頭なので setsid は EPERM。
    // fork した子は先頭ではないので新しいセッションを作れる。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::SETSID);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(
        get64(&mut env, Gpr(0)),
        neg_errno64(EPERM),
        "グループリーダの setsid は EPERM"
    );
    // fork 子はリーダではないので成功し、自分の pid を返す。
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    assert!(child > 1);
    assert!(sys.swap_in(&mut env, child));
    set64(&mut env, Gpr(0), abi::SETSID);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), child, "子は新セッションを作れる");
}

#[test]
fn getpriority_returns_niceness_plus_twenty() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::GETPRIORITY);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 20);
    set64(&mut env, Gpr(0), abi::SETPRIORITY);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    set64(&mut env, Gpr(0), abi::SETPRIORITY);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 1);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
    set64(&mut env, Gpr(0), abi::GETPRIORITY);
    set64(&mut env, Gpr(7), 3);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn sched_priority_bounds_for_other_and_fifo() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::SCHED_GET_PRIORITY_MAX);
    set64(&mut env, Gpr(7), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    set64(&mut env, Gpr(0), abi::SCHED_GET_PRIORITY_MAX);
    set64(&mut env, Gpr(7), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 99);
    set64(&mut env, Gpr(0), abi::SCHED_GET_PRIORITY_MIN);
    set64(&mut env, Gpr(7), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1);
    set64(&mut env, Gpr(0), abi::SCHED_GET_PRIORITY_MAX);
    set64(&mut env, Gpr(7), 9);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    env.backend
        .mem
        .write(VirtAddr(0x200), &0i32.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::SCHED_SETSCHEDULER);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn personality_returns_previous() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::PERSONALITY);
    set64(&mut env, Gpr(7), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    set64(&mut env, Gpr(0), abi::PERSONALITY);
    set64(&mut env, Gpr(7), 0xffff_ffff);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 8);
}

#[test]
fn sched_setaffinity_accepts_cpu0() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend
        .mem
        .write(VirtAddr(0x200), &1u64.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::SCHED_SETAFFINITY);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 8);
    set64(&mut env, Gpr(2), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    env.backend
        .mem
        .write(VirtAddr(0x200), &0u64.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::SCHED_SETAFFINITY);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn ioprio_set_and_get_roundtrip() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // 未設定なら best-effort の 4。
    set64(&mut env, Gpr(0), abi::IOPRIO_GET);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), (2 << 13) | 4);
    // IDLE class 3。
    set64(&mut env, Gpr(0), abi::IOPRIO_SET);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 3 << 13);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    set64(&mut env, Gpr(0), abi::IOPRIO_GET);
    set64(&mut env, Gpr(7), 1);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3 << 13);
    // 未知のクラスは EINVAL。
    set64(&mut env, Gpr(0), abi::IOPRIO_SET);
    set64(&mut env, Gpr(2), 7 << 13);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn unshare_accepts_zero_flags() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::UNSHARE);
    set64(&mut env, Gpr(7), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    set64(&mut env, Gpr(0), abi::UNSHARE);
    set64(&mut env, Gpr(7), 0x20000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
}

#[test]
fn setgroups_and_chroot_return_eperm() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::SETGROUPS);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
    set64(&mut env, Gpr(0), abi::CHROOT);
    set64(&mut env, Gpr(7), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
}

#[test]
fn chown_returns_zero() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::CHOWN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    set64(&mut env, Gpr(0), abi::LCHOWN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn sync_returns_zero() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::SYNC);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn sched_getaffinity_copies_host_mask() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let want = crate::x86::host_affinity_mask();
    // sched_getaffinity(0, 128, 0x200) はホストのマスクを書き、バイト数を返す。
    set64(&mut env, Gpr(0), abi::SCHED_GETAFFINITY);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 128);
    set64(&mut env, Gpr(2), 0x200);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), want.len() as u64);
    let mut back = vec![0u8; want.len()];
    env.backend
        .mem
        .read(VirtAddr(0x200), &mut back, data_access())
        .unwrap();
    assert_eq!(back, want);
    // 長さ 0 は EINVAL。知らない pid は ESRCH。
    set64(&mut env, Gpr(0), abi::SCHED_GETAFFINITY);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    set64(&mut env, Gpr(0), abi::SCHED_GETAFFINITY);
    set64(&mut env, Gpr(7), 0x1000);
    set64(&mut env, Gpr(6), 128);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ESRCH));
}

#[test]
fn mprotect_munmap_return_zero() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // bare() は VirtAddr(0) に 2 ページを写像済み。写像済みの
    // ページへの mprotect(0, 0x1000, PROT_NONE) は 0 を返す。
    set64(&mut env, Gpr(0), abi::MPROTECT);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x1000);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // len=0 は EINVAL。
    set64(&mut env, Gpr(0), abi::MPROTECT);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    // 未写像のページは ENOMEM。
    set64(&mut env, Gpr(0), abi::MPROTECT);
    set64(&mut env, Gpr(7), 0x4000);
    set64(&mut env, Gpr(6), 0x1000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOMEM));
    // munmap(0, 0x1000) は写像済みなので 0。len=0 は EINVAL。
    set64(&mut env, Gpr(0), abi::MUNMAP);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x1000);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    set64(&mut env, Gpr(0), abi::MUNMAP);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn rseq_records_addr() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::RSEQ);
    set64(&mut env, Gpr(7), 0x5000);
    set64(&mut env, Gpr(6), 32);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(sys.rseq_addr, 0x5000);
    // 長さが 32 でなければ EINVAL。
    set64(&mut env, Gpr(0), abi::RSEQ);
    set64(&mut env, Gpr(7), 0x5000);
    set64(&mut env, Gpr(6), 16);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn getrandom_fills_random() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::GETRANDOM);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 8);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 8);
    // 実乱数を供給する。2 回の呼び出しが一致しないことを見る
    // （一致する確率は 2^-64 で、決定的な失敗ではない）。
    let mut back = [0xFFu8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut back, data_access())
        .unwrap();
    assert_ne!(back, [0u8; 8]);
    env.backend.mem.write(VirtAddr(0x108), &[0u8; 8]).unwrap();
    set64(&mut env, Gpr(0), abi::GETRANDOM);
    set64(&mut env, Gpr(7), 0x108);
    set64(&mut env, Gpr(6), 8);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut second = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x108), &mut second, data_access())
        .unwrap();
    assert_ne!(back, second);
    // 不明な flags は EINVAL。
    set64(&mut env, Gpr(0), abi::GETRANDOM);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 8);
    set64(&mut env, Gpr(2), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn neg_errno_sign_extends() {
    // 負 errno は符号拡張する。x86-64 の誤り (+errno) を回帰で防ぐ。
    assert_eq!(neg_errno(22), 0xFFFF_FFEAu32);
    assert_eq!(neg_errno64(22), 0xFFFF_FFFF_FFFF_FFEAu64);
    assert_eq!(neg_errno64(0), 0);
}

#[test]
fn prlimit64_writes_infinity() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::PRLIMIT64);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 3);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut back = [0u8; 16];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut back, data_access())
        .unwrap();
    assert_eq!(
        u64::from_le_bytes(back[..8].try_into().unwrap()),
        0xFFFF_FFFF_FFFF_FFFF
    );
    assert_eq!(
        u64::from_le_bytes(back[8..].try_into().unwrap()),
        0xFFFF_FFFF_FFFF_FFFF
    );
    // resource 範囲外は EINVAL。
    set64(&mut env, Gpr(0), abi::PRLIMIT64);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 16);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn reboot_returns_eperm() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::REBOOT);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
}

#[test]
fn syslog_read_all_writes_fixed_line() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::SYSLOG);
    set64(&mut env, Gpr(7), 3);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 64);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 23);
    let mut back = [0u8; 23];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut back, data_access())
        .unwrap();
    assert_eq!(&back, b"[    0.000000] polyisa\n");
}

#[test]
fn set_robust_list_records_head() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::SET_ROBUST_LIST);
    set64(&mut env, Gpr(7), 0x5000);
    set64(&mut env, Gpr(6), 24);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(sys.robust_head, 0x5000);
    // 長さが 24 でなければ EINVAL。
    set64(&mut env, Gpr(0), abi::SET_ROBUST_LIST);
    set64(&mut env, Gpr(7), 0x5000);
    set64(&mut env, Gpr(6), 16);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn syscall_tables_are_unique_and_named_in_os_linux() {
    assert_syscall_table(X86_64_SYSCALLS, crate::GuestAbi::X86_64Linux);
    assert_syscall_table(X86_32_SYSCALLS, crate::GuestAbi::X86_32Linux);
    // x32 は x86-64 と同じハンドラ表を使う（番号表だけが別）。
    assert_syscall_table(X86_64_SYSCALLS, crate::GuestAbi::X32Linux);
}
#[test]
fn unimplemented_syscall_returns_enosys_and_continues() {
    // 未知番号は一度だけ報告し、ENOSYS を返して実行を続ける（docs/architecture/os-layer.md）。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), 9999);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(crate::ENOSYS));
}

#[test]
fn unimplemented_syscall_returns_enosys_x86_32() {
    let mut sys = Linux::x86_32();
    let mut env = bare();
    set64(&mut env, Gpr(0), 9999);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), u64::from(neg_errno(crate::ENOSYS)));
}

#[test]
fn x32_table_names() {
    // x32 専用番号（SYSCALL_BIT|512〜）は x32 の表を引く。
    assert_eq!(
        crate::syscall_name(crate::GuestAbi::X32Linux, crate::x86_x32::RT_SIGACTION),
        Some("rt_sigaction")
    );
    assert_eq!(
        crate::syscall_name(crate::GuestAbi::X32Linux, crate::x86_x32::WRITEV),
        Some("writev")
    );
    assert_eq!(
        crate::syscall_name(crate::GuestAbi::X32Linux, crate::x86_x32::EXECVE),
        Some("execve")
    );
    // ビットのない番号は x86-64 と同じ表を使う。
    assert_eq!(
        crate::syscall_name(crate::GuestAbi::X32Linux, crate::x86_64::EXIT_GROUP),
        Some("exit_group")
    );
    assert_eq!(
        crate::syscall_name(crate::GuestAbi::X32Linux, crate::x86_64::MMAP),
        Some("mmap")
    );
    // x32 は全呼び出しでビットを立てる。ベース 0-511 は
    // x86-64 と同じ表を引く（0x40000001 = write）。
    assert_eq!(
        crate::syscall_name(crate::GuestAbi::X32Linux, crate::x86_x32::SYSCALL_BIT | 1),
        Some("write")
    );
    assert_eq!(
        crate::syscall_name(
            crate::GuestAbi::X32Linux,
            crate::x86_x32::SYSCALL_BIT | crate::x86_64::EXIT_GROUP
        ),
        Some("exit_group")
    );
    // ビットありで 512-547 の範囲外は未定義。
    assert!(
        crate::syscall_name(crate::GuestAbi::X32Linux, crate::x86_x32::SYSCALL_BIT | 548).is_none()
    );
}

#[test]
fn x32_common_nr_with_bit_dispatches() {
    // 0x40000001 = x32 の write（ベース 1 → x86-64 表）。
    let mut sys = Linux::x86_x32();
    let mut env = bare();
    env.backend.mem.write(VirtAddr(0x100), b"hi").unwrap();
    set64(&mut env, Gpr(0), crate::x86_x32::SYSCALL_BIT | 1);
    set64(&mut env, Gpr(7), 2);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 2);
}

#[test]
fn x32_writev_uses_8byte_iovec() {
    let mut sys = Linux::x86_x32();
    let mut env = bare();
    env.backend.mem.write(VirtAddr(0x100), b"hi").unwrap();
    env.backend.mem.write(VirtAddr(0x110), b"!").unwrap();
    // x32 の iovec は {u32 base, u32 len} の 8 バイト。
    let mut iov = [0u8; 16];
    iov[..4].copy_from_slice(&0x100u32.to_le_bytes());
    iov[4..8].copy_from_slice(&2u32.to_le_bytes());
    iov[8..12].copy_from_slice(&0x110u32.to_le_bytes());
    iov[12..16].copy_from_slice(&1u32.to_le_bytes());
    env.backend.mem.write(VirtAddr(0x200), &iov).unwrap();
    // writev(2, 0x200, 2) を x32 番号で呼ぶ。
    set64(&mut env, Gpr(0), crate::x86_x32::WRITEV);
    set64(&mut env, Gpr(7), 2);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 3);
}

#[test]
fn x32_rt_sigaction_uses_20byte_act() {
    let mut sys = Linux::x86_x32();
    let mut env = bare();
    // x32 の kernel_sigaction は i386 と同じ 20 バイト
    // {handler u32, flags u32, restorer u32, mask u64}。
    let mut act = [0u8; 20];
    act[0..4].copy_from_slice(&0x1000u32.to_le_bytes());
    act[4..8].copy_from_slice(&(crate::x86::SA_RESTORER as u32).to_le_bytes());
    act[8..12].copy_from_slice(&0x2000u32.to_le_bytes());
    env.backend.mem.write(VirtAddr(0x300), &act).unwrap();
    // rt_sigaction(SIGUSR1=10, 0x300, 0, 8) で設定する。
    set64(&mut env, Gpr(0), crate::x86_x32::RT_SIGACTION);
    set64(&mut env, Gpr(7), 10);
    set64(&mut env, Gpr(6), 0x300);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // oldact=0x400 に 20 バイトで書き戻される。
    set64(&mut env, Gpr(0), crate::x86_x32::RT_SIGACTION);
    set64(&mut env, Gpr(7), 10);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0x400);
    set64(&mut env, Gpr(10), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut out = [0u8; 20];
    env.backend
        .mem
        .read(VirtAddr(0x400), &mut out, crate::x86::data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(out[0..4].try_into().unwrap()), 0x1000);
    assert_eq!(u32::from_le_bytes(out[8..12].try_into().unwrap()), 0x2000);
}
