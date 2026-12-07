// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux の仮想メモリ管理系システムコール。
//!
//! mmap・mprotect・mremap・munmap・brk・madvise・fadvise64 を扱う実装である。

use super::*;
use crate::TrapOutcome;
use crate::x86::{EBADF, EFAULT, EINVAL, EIO, ENODEV, ENOMEM, SysCtx, data_access, get64, set64};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::VirtAddr;

pub(super) fn sys_mmap(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let mmap_timing = sys.agg.is_some().then(std::time::Instant::now);
    // mmap(addr, len, prot, flags, fd, offset)。
    // ファイル裏付けは lazy ページで、各ページは初アクセスで fd の
    // offset から 1 ページぶんだけ読む。BSS（EOF より後）はゼロのまま。
    // MAP_SHARED は munmap でホストファイルへ書き戻す。
    // dynamic loader がライブラリを置く主経路。
    use polyisa_mem::{PAGE_SIZE, Perms};
    let addr = get64(env, cx.r_a);
    let len = get64(env, cx.r_b);
    let prot = get64(env, cx.r_c);
    let flags = get64(env, cx.r_d);
    let fd = get64(env, cx.r_e) as i64;
    let offset = get64(env, cx.r_f);
    const MAP_ANONYMOUS: u64 = 0x20;
    const MAP_FIXED: u64 = 0x10;
    if len == 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if offset & (PAGE_SIZE - 1) != 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // 拡張しすぎは失敗扱い。ただし wasmtime 級のランタイムは wasm 線形
    // メモリ用に 4GiB 超の仮想予約（PROT_NONE + ガード）を行う。ページは
    // 遅延確保のため仮想予約の実コストはほぼなく、カノニカルユーザー空間に
    // 比べ十分小さい範囲で許容する。
    const MAX_MMAP: u64 = 32 * 1024 * 1024 * 1024;
    if len > MAX_MMAP {
        set64(env, Gpr(0), cx.neg(ENOMEM));
        return Some(TrapOutcome::Handled);
    }
    let file_backed = flags & MAP_ANONYMOUS == 0;
    if std::env::var_os("POLYISA_MMAP_DEBUG").is_some() {
        eprintln!(
            "mmap addr={addr:#x} len={len:#x} prot={prot:#x} flags={flags:#x} fd={fd} off={offset:#x}"
        );
    }
    // ファイル裏付けは複製ハンドルを lazy ページの裏付けとして渡し、
    // 内容は各ページの初アクセスで 1 ページぶんだけ読む（写像時に
    // 全量は読まない）。複製ハンドルを持てないときだけ従来通り
    // 写像時に全量を読む。
    const MAP_SHARED_BIT: u64 = 0x01;
    let want_shared = file_backed && flags & MAP_SHARED_BIT != 0 && flags & 0x02 == 0;
    let mut backing_file: Option<std::sync::Arc<std::fs::File>> = None;
    // memfd 等の仮想 fd はホストファイルを持たない。内容は仮想
    // ストアから mmap 時にスナップショットとして読む（MAP_PRIVATE の
    // スナップショット相当の近似。MAP_SHARED の書き戻しは効かない）。
    let memfd_image: Option<Vec<u8>> = if file_backed && fd >= 0 {
        match sys.fd_target(fd as u32) {
            Some(t) => match &*t {
                polyisa_kernel::FdTarget::MemFd(rc) => {
                    let mf = rc.borrow();
                    let start = (offset as usize).min(mf.data.len());
                    let avail = &mf.data[start..];
                    let mut v = vec![0u8; len as usize];
                    let take = avail.len().min(len as usize);
                    v[..take].copy_from_slice(&avail[..take]);
                    Some(v)
                }
                _ => None,
            },
            None => None,
        }
    } else {
        None
    };
    let data: Option<Vec<u8>> = if file_backed {
        if fd < 0 {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        }
        if let Some(image) = memfd_image {
            if let Some(agg) = &sys.agg {
                agg.borrow_mut().mmap_copy_bytes += image.len() as u64;
            }
            Some(image)
        } else {
            let Some(file) = sys.file_ref(fd as u32) else {
                let err = if sys.fd_valid(fd as u32) {
                    ENODEV
                } else {
                    EBADF
                };
                set64(env, Gpr(0), cx.neg(err));
                return Some(TrapOutcome::Handled);
            };
            let host_file: &std::fs::File = match &file {
                FileRef::Table(r) => r,
                FileRef::Std(f) => f,
            };
            // fd の生存に依存しない複製ハンドル。MAP_PRIVATE でも
            // ゲストは mmap 後に fd を close するのが普通なので必要。
            // ただし try_clone の複製はファイル位置を共有し、lazy fill の
            // シークがゲスト fd の位置を壊すので、パスが取れるなら独立に
            // 開き直す。パスが取れない（削除済み等）ときだけ複製に落ちる。
            backing_file = polyisa_host::fd_path(host_file)
                .and_then(|p| {
                    // MAP_SHARED は munmap の書き戻しでホストファイルへ
                    // 書くので、開き直しは読み書き両用にする。読み取り
                    // 専用で開くと書き戻しが全部失敗して黙って捨てる
                    // （開けないときは非共有と同じ読み取り専用に落ち、
                    // 書き戻しはやはり効かないがそれは開けないこと自体が
                    // 異常なので、write 権なしの写像として正しい近似）。
                    if want_shared {
                        std::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open(&p)
                            .ok()
                            .or_else(|| std::fs::File::open(&p).ok())
                    } else {
                        std::fs::File::open(&p).ok()
                    }
                })
                .or_else(|| host_file.try_clone().ok())
                .map(std::sync::Arc::new);
            if backing_file.is_some() {
                None
            } else {
                let need = len as usize;
                let mut data = vec![0u8; need];
                let mut filled = 0usize;
                while filled < need {
                    let take = (need - filled).min(IO_CHUNK);
                    match polyisa_host::pread(
                        host_file,
                        &mut data[filled..filled + take],
                        offset + filled as u64,
                    ) {
                        Ok(0) => break,
                        Ok(n) => {
                            filled += n;
                            if let Some(agg) = &sys.agg {
                                agg.borrow_mut().mmap_pread_bytes += n as u64;
                            }
                        }
                        Err(e) => {
                            set64(
                                env,
                                Gpr(0),
                                cx.neg(e.raw_os_error().unwrap_or(EIO as i32) as u32),
                            );
                            return Some(TrapOutcome::Handled);
                        }
                    }
                }
                data.truncate(filled);
                if let Some(agg) = &sys.agg {
                    let mut a = agg.borrow_mut();
                    a.mmap_copy_bytes += filled as u64;
                }
                Some(data)
            }
        }
    } else {
        None
    };
    if let Some(agg) = &sys.agg
        && let Some(t) = mmap_timing
    {
        agg.borrow_mut().mmap_time += t.elapsed();
    }
    let mut p = 0u8;
    if prot & 1 != 0 {
        p |= Perms::R.0;
    }
    if prot & 2 != 0 {
        p |= Perms::W.0;
    }
    if prot & 4 != 0 {
        p |= Perms::X.0;
    }
    let aligned_len = len.next_multiple_of(PAGE_SIZE);
    let count = aligned_len / PAGE_SIZE;
    // 置き場の決定。MAP_FIXED は要求番地（既存を置換）、ヒントは空きが
    // あれば採用、なければ arena から first-fit。
    let base = if flags & MAP_FIXED != 0 {
        if addr & (PAGE_SIZE - 1) != 0 {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        env.backend.mem.unmap(VirtAddr(addr), count);
        addr
    } else if addr != 0 {
        let hint = addr & !(PAGE_SIZE - 1);
        let hint_free = {
            use polyisa_mem::PageNo;
            let mut i = 0u64;
            while i < count {
                let page = (hint / PAGE_SIZE).checked_add(i);
                match page {
                    Some(no) if !env.backend.mem.is_mapped(PageNo(no)) => i += 1,
                    _ => break,
                }
            }
            i == count
        };
        if hint_free {
            hint
        } else {
            match mmap_arena_alloc(&mut sys.mmap_base, env, cx.is64 && !cx.x32, count) {
                Some(b) => b,
                None => {
                    set64(env, Gpr(0), cx.neg(ENOMEM));
                    return Some(TrapOutcome::Handled);
                }
            }
        }
    } else {
        match mmap_arena_alloc(&mut sys.mmap_base, env, cx.is64 && !cx.x32, count) {
            Some(b) => b,
            None => {
                set64(env, Gpr(0), cx.neg(ENOMEM));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    // ファイル裏付けは lazy ページで最終権限のまま置き、匿名と
    // eager fallback は書き込みのため最初は RW で置いてから絞る。
    let mapped = if let Some(f) = &backing_file {
        env.backend.mem.map_file(
            VirtAddr(base),
            count,
            Perms(p),
            std::sync::Arc::clone(f),
            offset,
            len,
            want_shared,
        )
    } else {
        env.backend
            .mem
            .map(VirtAddr(base), count, Perms(Perms::R.0 | Perms::W.0))
    };
    if mapped.is_err() {
        if std::env::var_os("POLYISA_MMAP_DEBUG").is_some() {
            eprintln!("  -> ENOMEM (map failed base={base:#x} count={count:#x})");
        }
        set64(env, Gpr(0), cx.neg(ENOMEM));
        return Some(TrapOutcome::Handled);
    }
    if let Some(data) = data
        && !data.is_empty()
        && env.backend.mem.write(VirtAddr(base), &data).is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    if backing_file.is_none()
        && p != (Perms::R.0 | Perms::W.0)
        && env
            .backend
            .mem
            .protect(VirtAddr(base), count, Perms(p))
            .is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    if let Some(file) = &backing_file
        && want_shared
    {
        sys.shared_maps.push(SharedMap {
            base,
            len: aligned_len,
            file_offset: offset,
            host: std::sync::Arc::clone(file),
        });
    }
    if std::env::var_os("POLYISA_MMAP_DEBUG").is_some() {
        eprintln!("  -> {base:#x}");
    }
    set64(env, Gpr(0), base);
    Some(TrapOutcome::Handled)
}

/// 匿名・ファイル backed 共通の arena 割り当て。`mmap_base` から
/// 空きを探して写像はせず番地だけ返す（写像は呼び出し側）。
/// x86-64 では EIP u32 制約からすべて 4GiB 未満に収める（D0 の
/// 配置政策。実行されうるメモリを低メモリに限る）。
pub(super) fn mmap_arena_alloc(
    mmap_base: &mut u64,
    env: &BareEnv,
    is64: bool,
    count: u64,
) -> Option<u64> {
    use polyisa_mem::PAGE_SIZE;
    if *mmap_base == 0 {
        // D0 の配置政策: x86-64 の arena は 0x8000_0000（主スタックの
        // 直上）から昇順。32ビットは従来どおり 0x4000_0000。
        *mmap_base = if is64 { 0x8000_0000 } else { 0x4000_0000 };
    }
    let aligned_len = count * PAGE_SIZE;
    // x86-64 の arena 上限。rustc 級の大型プロセスは 2GiB 幅の
    // 旧上限（0x1_0000_0000）を使い切って mmap が ENOMEM になるため、
    // ユーザー空間の canonical 域より手前まで拡げる。
    // プロセスの実効アドレス幅（addr_mask）でも絞る。x32 相当の
    // 狭い空間ではそちらが効く。
    let hard = if is64 { 0x7fff_0000_0000u64 } else { u64::MAX };
    let mask_limit = env.backend.addr_mask.wrapping_add(1);
    let arena_limit = if mask_limit == 0 {
        hard
    } else {
        hard.min(mask_limit)
    };
    let start = *mmap_base;
    let mut base = crate::x86::find_free_run(env, start, count);
    // bump 探索が上限に達したら arena の先頭から空きを再利用する。
    if base.is_none_or(|b| b >= arena_limit || aligned_len > arena_limit - b) {
        base = crate::x86::find_free_run(env, if is64 { 0x8000_0000 } else { 0x4000_0000 }, count);
    }
    let base = base?;
    if arena_limit != 0 && (base >= arena_limit || aligned_len > arena_limit - base) {
        return None;
    }
    *mmap_base = base + aligned_len;
    Some(base)
}

pub(super) fn sys_mprotect(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_mprotect(env, cx)
}

/// mremap(old_addr, old_size, new_size, flags, new_addr)。縮小は末尾を
/// 解除し、拡張は連続する空きがあればその場で伸ばす。MAYMOVE があれば
/// arena から新しい番地を取ってフレームごと移す（内容のコピーは無く
/// lazy 裏付けも引き継ぐ）。realloc の大サイズ経路が使う。
/// Ref: SRC-LINUX (7.3) mremap(2)。
pub(super) fn sys_mremap(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    use polyisa_mem::{PAGE_SIZE, PageNo, VirtAddr};
    const MREMAP_MAYMOVE: u64 = 1;
    const MREMAP_FIXED: u64 = 2;
    let old_addr = get64(env, cx.r_a);
    let old_size = get64(env, cx.r_b);
    let new_size = get64(env, cx.r_c);
    let flags = get64(env, cx.r_d);
    let new_addr = get64(env, cx.r_e);
    if old_addr & (PAGE_SIZE - 1) != 0 || new_size == 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if flags & MREMAP_FIXED != 0 && flags & MREMAP_MAYMOVE == 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if flags & !(MREMAP_MAYMOVE | MREMAP_FIXED) != 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let old_count = old_size.div_ceil(PAGE_SIZE);
    let new_count = new_size.div_ceil(PAGE_SIZE);
    let first = PageNo(old_addr / PAGE_SIZE);
    if !env.backend.mem.is_mapped(first) {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    // 縮小・同寸。縮小ぶんの末尾を解除する。MAP_SHARED の書き戻しは
    // 行わない近似(対象は稀で、縮小自体は正しく効く)。
    if new_count <= old_count {
        if new_count < old_count {
            let tail = old_addr + new_count * PAGE_SIZE;
            env.backend.mem.unmap(VirtAddr(tail), old_count - new_count);
        }
        set64(env, Gpr(0), if new_count == 0 { 0 } else { old_addr });
        return Some(TrapOutcome::Handled);
    }
    let ext_count = new_count - old_count;
    let ext_base = old_addr + old_count * PAGE_SIZE;
    // その場拡張: 連続する空きがあれば許可を引き継いで伸ばす。
    let mut free = true;
    for i in 0..ext_count {
        if env.backend.mem.is_mapped(PageNo(ext_base / PAGE_SIZE + i)) {
            free = false;
            break;
        }
    }
    let perms = env
        .backend
        .mem
        .perms_of(first)
        .unwrap_or(polyisa_mem::Perms(0));
    if free {
        if env
            .backend
            .mem
            .map(VirtAddr(ext_base), ext_count, perms)
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(ENOMEM));
            return Some(TrapOutcome::Handled);
        }
        set64(env, Gpr(0), old_addr);
        return Some(TrapOutcome::Handled);
    }
    if flags & MREMAP_MAYMOVE == 0 {
        set64(env, Gpr(0), cx.neg(ENOMEM));
        return Some(TrapOutcome::Handled);
    }
    // 移動。FIXED では指定番地、なければ arena から取る。移動先は空きが要る。
    let target = if flags & MREMAP_FIXED != 0 {
        if new_addr & (PAGE_SIZE - 1) != 0 {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        new_addr
    } else {
        match mmap_arena_alloc(&mut sys.mmap_base, env, cx.is64 && !cx.x32, new_count) {
            Some(base) => base,
            None => {
                set64(env, Gpr(0), cx.neg(ENOMEM));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    // 移動先の空きを検査する。旧範囲との重なりは許さない。
    let old_end = old_addr + old_count * PAGE_SIZE;
    let new_end = target + new_count * PAGE_SIZE;
    if target < old_end && old_addr < new_end {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    for i in 0..new_count {
        if env.backend.mem.is_mapped(PageNo(target / PAGE_SIZE + i)) {
            set64(env, Gpr(0), cx.neg(ENOMEM));
            return Some(TrapOutcome::Handled);
        }
    }
    env.backend
        .mem
        .move_range(VirtAddr(old_addr), old_count, VirtAddr(target));
    // 拡張ぶんはゼロページで写像する。
    let grow_at = target + old_count * PAGE_SIZE;
    if env
        .backend
        .mem
        .map(VirtAddr(grow_at), ext_count, perms)
        .is_err()
    {
        set64(env, Gpr(0), cx.neg(ENOMEM));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), target);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_munmap(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // MAP_SHARED の写像は外れる前にホストファイルへ書き戻す。
    // 部分解除では記録を前後に分割し、外れる区間だけ流す。
    let addr = get64(env, cx.r_a);
    let len = get64(env, cx.r_b);
    if len != 0 && !sys.shared_maps.is_empty() {
        use polyisa_mem::{PAGE_MASK, PAGE_SIZE, PageNo};
        let end = addr.wrapping_add(len);
        let mut kept = Vec::new();
        for rec in std::mem::take(&mut sys.shared_maps) {
            let rec_end = rec.base + rec.len;
            let s = addr.max(rec.base);
            let e = end.min(rec_end);
            if s < e {
                // 実体化済みページだけ書き戻す。lazy で未アクセスの
                // ページは内容がファイルと同一なので書き戻し不要。
                let mut cur = s;
                while cur < e {
                    let n = (PAGE_SIZE - (cur & PAGE_MASK)).min(e - cur) as usize;
                    if env
                        .backend
                        .mem
                        .page_needs_writeback(PageNo(cur / PAGE_SIZE))
                    {
                        let mut buf = vec![0u8; n];
                        if env
                            .backend
                            .mem
                            .read(VirtAddr(cur), &mut buf, data_access())
                            .is_ok()
                        {
                            let off = rec.file_offset + (cur - rec.base);
                            let mut done = 0usize;
                            while done < buf.len() {
                                match polyisa_host::pwrite(
                                    &rec.host,
                                    &buf[done..],
                                    off + done as u64,
                                ) {
                                    Ok(0) | Err(_) => break,
                                    Ok(m) => done += m,
                                }
                            }
                        }
                    }
                    cur += n as u64;
                }
                // 残る区間を記録し直す。
                if rec.base < s {
                    kept.push(SharedMap {
                        base: rec.base,
                        len: s - rec.base,
                        file_offset: rec.file_offset,
                        host: std::sync::Arc::clone(&rec.host),
                    });
                }
                if e < rec_end {
                    kept.push(SharedMap {
                        base: e,
                        len: rec_end - e,
                        file_offset: rec.file_offset + (e - rec.base),
                        host: std::sync::Arc::clone(&rec.host),
                    });
                }
            } else {
                kept.push(rec);
            }
        }
        sys.shared_maps = kept;
    }
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_munmap(env, cx)
}

/// madvise(addr, len, advice)。MADV_DONTNEED だけは内容を捨てる
/// 意味論があるのでネイティブにゼロ化する。エミュレートされた memset
/// に比べて桁違いに速く、jemalloc の probes が通って decommit の
/// memset フォールバックを避けられる（rustc のような割当て主体の
/// 負荷で効く）。それ以外の助言は性能ヒントなので成功で返す。
/// fadvise64(fd, offset, len, advice)。アクセスパターンの助言で
/// 意味論を変えないので成功で返す。no-op は正しい実装。
pub(super) fn sys_fadvise64(
    _sys: &mut Linux,
    env: &mut BareEnv,
    _cx: &SysCtx,
) -> Option<TrapOutcome> {
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_madvise(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    const MADV_DONTNEED: u64 = 4;
    let addr = get64(env, cx.r_a);
    let len = get64(env, cx.r_b);
    let advice = get64(env, cx.r_c);
    if advice == MADV_DONTNEED && len > 0 {
        // チャンクごとにゼロを書く。巨大な len でもホスト側の確保は
        // 定数で済む。書けない範囲（未写像）は助言なので気にしない。
        let zeros = [0u8; 65536];
        let mut off = 0u64;
        while off < len {
            let n = (len - off).min(zeros.len() as u64) as usize;
            if env
                .backend
                .mem
                .write(VirtAddr(addr + off), &zeros[..n])
                .is_err()
            {
                break;
            }
            off += n as u64;
        }
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_brk(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_brk(&mut sys.heap_end, env, cx)
}
