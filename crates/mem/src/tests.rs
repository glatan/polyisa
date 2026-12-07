// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ゲストメモリの単体テストである。

use super::*;
use std::sync::Arc;

#[test]
fn map_read_write() {
    let mut aspace = AddressSpace::new();
    aspace.map(VirtAddr(0x1000), 1, Perms::RW).unwrap();
    aspace.write(VirtAddr(0x1000), &[1, 2, 3, 4]).unwrap();
    let mut buf = [0u8; 4];
    aspace
        .read(VirtAddr(0x1000), &mut buf, Access::DATA_LE)
        .unwrap();
    assert_eq!(buf, [1, 2, 3, 4]);
}

#[test]
fn unmapped_is_fault() {
    let aspace = AddressSpace::new();
    let mut buf = [0u8; 1];
    assert_eq!(
        aspace.read(VirtAddr(0x0), &mut buf, Access::DATA_LE),
        Err(MemError::PageFault)
    );
}

#[test]
fn is_mapped_reports_occupancy() {
    let mut aspace = AddressSpace::new();
    assert!(!aspace.is_mapped(PageNo(1)));
    aspace.map(VirtAddr(0x1000), 1, Perms::RW).unwrap();
    assert!(aspace.is_mapped(PageNo(1)));
    assert!(!aspace.is_mapped(PageNo(2)));
    aspace.unmap(VirtAddr(0x1000), 1);
    assert!(!aspace.is_mapped(PageNo(1)));
}

#[test]
fn endian_values_and_align() {
    let mut aspace = AddressSpace::new();
    aspace.map(VirtAddr(0x1000), 1, Perms::RW).unwrap();
    let le = Access {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::DataRead,
    };
    aspace
        .write_value(VirtAddr(0x1000), 0x1234_5678, 4, le)
        .unwrap();
    assert_eq!(
        aspace.read_value(VirtAddr(0x1000), 4, le).unwrap(),
        0x1234_5678
    );
    let be = Access {
        endian: Endian::Be,
        ..le
    };
    aspace
        .write_value(VirtAddr(0x1000), 0x1234_5678, 4, be)
        .unwrap();
    assert_eq!(
        aspace.read_value(VirtAddr(0x1000), 4, be).unwrap(),
        0x1234_5678
    );
    // 自然整列の違反。
    assert_eq!(
        aspace.read_value(VirtAddr(0x1001), 4, le),
        Err(MemError::NotAligned)
    );
    // 非整列可なら通る。
    let un = Access {
        align: Align::Unaligned,
        ..le
    };
    assert!(aspace.read_value(VirtAddr(0x1001), 4, un).is_ok());
}

#[test]
fn fork_shares_frame() {
    let mut parent = AddressSpace::new();
    parent.map(VirtAddr(0x0), 1, Perms::RW).unwrap();
    parent.write(VirtAddr(0x0), &[9]).unwrap();
    let mut child = parent.fork();
    let mut buf = [0u8; 1];
    child
        .read(VirtAddr(0x0), &mut buf, Access::DATA_LE)
        .unwrap();
    assert_eq!(buf, [9]);
    child.write(VirtAddr(0x0), &[7]).unwrap();
    child
        .read(VirtAddr(0x0), &mut buf, Access::DATA_LE)
        .unwrap();
    assert_eq!(buf, [7]);
    parent
        .read(VirtAddr(0x0), &mut buf, Access::DATA_LE)
        .unwrap();
    assert_eq!(buf, [9]);
}

#[test]
fn fork_isolates_parent_writes_and_drops_tlb() {
    let mut parent = AddressSpace::new();
    parent.map(VirtAddr(0x0), 1, Perms::RW).unwrap();
    parent.write(VirtAddr(0x0), &[9]).unwrap();
    // 親の shadow TLB を充填させる（read/write 経由で項目ができる）。
    let mut buf = [0u8; 1];
    parent
        .read(VirtAddr(0x0), &mut buf, Access::DATA_LE)
        .unwrap();
    let child = parent.fork();
    // fork は親の jit_tlb を全項目無効化する。無効化しないと
    // JIT の fast path が共有フレームへ検査なしに書き込み、
    // 親の書き込みが子に見える。
    assert!(
        parent.jit_tlb.borrow().iter().all(|e| e.tag == u64::MAX),
        "parent jit_tlb must be invalidated after fork"
    );
    // 子は独立した space_id を持つ。
    assert_ne!(parent.space_id, child.space_id);
    drop(child);
}

#[test]
fn fork_parent_write_not_visible_to_child() {
    let mut parent = AddressSpace::new();
    parent.map(VirtAddr(0x0), 1, Perms::RW).unwrap();
    parent.write(VirtAddr(0x0), &[9]).unwrap();
    let child = parent.fork();
    // fork 後に親が書き込んでも子には見えない（親→子方向の分離）。
    parent.write(VirtAddr(0x0), &[5]).unwrap();
    let mut buf = [0u8; 1];
    child
        .read(VirtAddr(0x0), &mut buf, Access::DATA_LE)
        .unwrap();
    assert_eq!(buf, [9], "child must still see pre-fork value");
    parent
        .read(VirtAddr(0x0), &mut buf, Access::DATA_LE)
        .unwrap();
    assert_eq!(buf, [5]);
}

#[test]
fn protect_changes_perms() {
    let mut aspace = AddressSpace::new();
    aspace.map(VirtAddr(0x1000), 2, Perms::RW).unwrap();
    let fetch = Access {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::Fetch,
    };
    // X なしでは fetch が失敗する。
    let mut buf = [0u8; 1];
    assert_eq!(
        aspace.read(VirtAddr(0x1000), &mut buf, fetch),
        Err(MemError::PageFault)
    );
    // 許可を足すと通る。未写像には失敗する。
    aspace
        .protect(
            VirtAddr(0x1000),
            2,
            Perms(Perms::R.0 | Perms::W.0 | Perms::X.0),
        )
        .unwrap();
    assert!(aspace.read(VirtAddr(0x1000), &mut buf, fetch).is_ok());
    assert_eq!(
        aspace.protect(VirtAddr(0x3000), 1, Perms::R),
        Err(MemError::PageFault)
    );
    // 非整列の base は拒否する。
    assert_eq!(
        aspace.protect(VirtAddr(0x1001), 1, Perms::R),
        Err(MemError::NotAligned)
    );
}

#[test]
fn protect_partial_failure_still_invalidates() {
    let mut aspace = AddressSpace::new();
    aspace.map(VirtAddr(0x1000), 2, Perms::RW).unwrap();
    aspace.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    // 未写像領域（0x3000）を跨ぐ範囲への RWX 変更は途中失敗するが、
    // 適用済みページの許可変更は世代に反映されなければならない。
    let g0 = aspace.generation();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    assert_eq!(
        aspace.protect(VirtAddr(0x1000), 4, rwx),
        Err(MemError::PageFault)
    );
    assert!(
        aspace.generation() > g0,
        "途中失敗でも世代は進む: {} -> {}",
        g0,
        aspace.generation()
    );
    // 適用済みページには新しい許可が載っている。
    let fetch = Access {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::Fetch,
    };
    let mut buf = [0u8; 1];
    assert!(aspace.read(VirtAddr(0x1000), &mut buf, fetch).is_ok());
    // 穴の先は未適用のまま。
    assert_eq!(
        aspace.read(VirtAddr(0x4000), &mut buf, fetch),
        Err(MemError::PageFault)
    );
}

#[test]
fn tlb_insert_lookup_invalidate() {
    let mut tlb = Tlb::new(8);
    let f = PageFrame::zeroed();
    tlb.insert(PageNo(3), f, Perms::R);
    assert!(tlb.lookup(PageNo(3)).is_some());
    assert!(tlb.lookup(PageNo(4)).is_none());
    tlb.invalidate_all();
    assert!(tlb.lookup(PageNo(3)).is_none());
}

#[test]
fn anon_pages_share_zero_frame() {
    let mut aspace = AddressSpace::new();
    aspace.map(VirtAddr(0x1000), 3, Perms::RW).unwrap();
    // 共有ゼロフレームは静的に保持されるため参照数は 2 以上
    // （直接書き込み可の対象にならない）。
    let e0 = aspace.pages.get(&PageNo(1)).unwrap();
    assert!(e0.frame.strong_count() >= 2);
    // 片方への書き込みは COW で私物化され、他ページはゼロのまま。
    aspace.write(VirtAddr(0x1000), &[7]).unwrap();
    let mut buf = [0u8; 1];
    aspace
        .read(VirtAddr(0x2000), &mut buf, Access::DATA_LE)
        .unwrap();
    assert_eq!(buf, [0]);
    aspace
        .read(VirtAddr(0x1000), &mut buf, Access::DATA_LE)
        .unwrap();
    assert_eq!(buf, [7]);
}

#[test]
fn mark_code_on_shared_zero_does_not_leak() {
    let mut aspace = AddressSpace::new();
    aspace.map(VirtAddr(0x1000), 2, Perms::RW).unwrap();
    aspace.mark_code(VirtAddr(0x1000));
    // 印は PageFrame 自身のもので、共有実体を介して他ページに
    // 波及しない。
    assert!(aspace.may_contain_code(VirtAddr(0x1000)));
    assert!(!aspace.may_contain_code(VirtAddr(0x2000)));
}

fn temp_file(bytes: &[u8]) -> (std::path::PathBuf, Arc<std::fs::File>) {
    let path = std::env::temp_dir().join(format!(
        "polyisa-mem-test-{}-{}",
        std::process::id(),
        bytes.len()
    ));
    std::fs::write(&path, bytes).unwrap();
    let f = Arc::new(std::fs::File::open(&path).unwrap());
    (path, f)
}

#[test]
fn map_file_fills_pages_lazily() {
    let mut img = vec![0u8; PAGE_SIZE as usize];
    img.extend_from_slice(b"page1-content");
    img.extend_from_slice(&[0u8; PAGE_SIZE as usize]);
    img.extend_from_slice(b"page3-tail");
    let (path, file) = temp_file(&img);
    let mut aspace = AddressSpace::new();
    // len は 2 ページ目まで。3 ページ目は長さ外で共有ゼロページ。
    aspace
        .map_file(
            VirtAddr(0x8000),
            3,
            Perms::RW,
            file,
            0,
            (PAGE_SIZE * 2) + 10,
            false,
        )
        .unwrap();
    // 未アクセスでは実体化しない。
    assert!(!aspace.page_needs_writeback(PageNo(8)));
    let mut buf = [0u8; 16];
    aspace
        .read(VirtAddr(0x9000), &mut buf, Access::DATA_LE)
        .unwrap();
    assert_eq!(&buf[..13], b"page1-content");
    // 3 ページ目は len 外でゼロ。
    let mut z = [1u8; 8];
    aspace
        .read(VirtAddr(0xa000), &mut z, Access::DATA_LE)
        .unwrap();
    assert_eq!(z, [0u8; 8]);
    // 書き込みは私物化しても裏付けの内容を引き継ぐ。
    aspace.write(VirtAddr(0x9000), b"XX").unwrap();
    aspace
        .read(VirtAddr(0x9000), &mut buf, Access::DATA_LE)
        .unwrap();
    assert_eq!(&buf[..13], b"XXge1-content");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn map_file_fork_shares_fill_not_writes() {
    let (path, file) = temp_file(b"shared-file-page");
    let mut parent = AddressSpace::new();
    parent
        .map_file(VirtAddr(0x5000), 1, Perms::RW, file, 0, 16, false)
        .unwrap();
    let child = parent.fork();
    // 子が先に読むと fill は共有 Arc の内側で行われ、親からも
    // 同じ内容が見える。
    let mut buf = [0u8; 16];
    child
        .read(VirtAddr(0x5000), &mut buf, Access::DATA_LE)
        .unwrap();
    assert_eq!(&buf, b"shared-file-page");
    parent
        .read(VirtAddr(0x5000), &mut buf, Access::DATA_LE)
        .unwrap();
    assert_eq!(&buf, b"shared-file-page");
    // 親の書き込みは私物化され子には見えない。
    parent.write(VirtAddr(0x5000), b"ZZ").unwrap();
    child
        .read(VirtAddr(0x5000), &mut buf, Access::DATA_LE)
        .unwrap();
    assert_eq!(&buf, b"shared-file-page");
    parent
        .read(VirtAddr(0x5000), &mut buf, Access::DATA_LE)
        .unwrap();
    assert_eq!(&buf[..2], b"ZZ");
    let _ = std::fs::remove_file(&path);
}

#[cfg(unix)]
#[test]
fn map_file_fill_error_is_pagefault() {
    // ディレクトリを開くと read_at が失敗する（EISDIR）。
    let dir = std::env::temp_dir();
    let file = Arc::new(std::fs::File::open(&dir).unwrap());
    let mut aspace = AddressSpace::new();
    aspace
        .map_file(VirtAddr(0x4000), 1, Perms::RW, file, 0, 16, false)
        .unwrap();
    let mut buf = [0u8; 4];
    assert_eq!(
        aspace.read(VirtAddr(0x4000), &mut buf, Access::DATA_LE),
        Err(MemError::PageFault)
    );
    assert_eq!(
        aspace.write(VirtAddr(0x4000), &[1]),
        Err(MemError::PageFault)
    );
}

#[test]
fn shared_file_writeback_predicate() {
    let (path, file) = temp_file(b"abcdefgh");
    let mut aspace = AddressSpace::new();
    aspace
        .map_file(VirtAddr(0x3000), 1, Perms::RW, file, 0, 8, true)
        .unwrap();
    // 未アクセスは書き戻し対象ではない（内容はファイルと同一）。
    assert!(!aspace.page_needs_writeback(PageNo(3)));
    let mut buf = [0u8; 1];
    aspace
        .read(VirtAddr(0x3000), &mut buf, Access::DATA_LE)
        .unwrap();
    assert!(aspace.page_needs_writeback(PageNo(3)));
    let _ = std::fs::remove_file(&path);
}
