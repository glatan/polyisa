// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 疎なゲスト仮想アドレス空間とページ操作（map・protect・fork）である。

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::diag::{
    MEM_INSTANCES, MEM_READ_NS, MEM_READS, MEM_WRITE_NS, MEM_WRITES, PAGE_ENTRIES, TLB_HITS,
    TLB_MISSES, jit_tlb_disabled, mem_prof, paranoid_write_bump, prof_now, rlog, tlb_check,
    tlb_disabled, wlog,
};
use crate::frame::{FileBacking, PageFrame};
use crate::tlb::{TlbEntry, new_tlb, tlb_index};
use crate::{
    Access, AccessKind, Align, Endian, JIT_TLB_DIRECT_W, JIT_TLB_ENTRIES, JIT_TLB_INVALID,
    JitTlbEntry, MemError, PAGE_SIZE, PageNo, Perms, VirtAddr,
};

/// ページ表の項目。
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    pub(crate) frame: PageFrame,
    perms: Perms,
    cow: bool,
}

/// 疎なアドレス空間。ページ番号から項目への写像を持つ。
#[derive(Clone, Debug)]
pub struct AddressSpace {
    pub(crate) pages: BTreeMap<PageNo, Entry>,
    /// 確保済みフレーム総量の上限。`None` は無制限。
    pub frame_limit: Option<u64>,
    /// 読み出しの変換キャッシュ。書き込み・構造変更で無効化する。
    ///
    /// 項目はページフレームの `Arc` を共有するため、書き込み側は
    /// `make_mut` の前に必ず項目を落とす。そうしないと参照数が
    /// 増えて毎回複製が起きるうえ、COW で分かれたあとに古い
    /// フレームを読み続ける。
    tlb: RefCell<Vec<Option<TlbEntry>>>,
    /// JIT 用の固定レイアウトの写像。本体 `tlb` の鏡で、本体に
    /// 項目があるときだけ有効な項目を持つ。生成コードはこれを
    /// 直接読む。
    pub(crate) jit_tlb: RefCell<Vec<JitTlbEntry>>,
    /// この空間の一意 id。fork や execve の差し替えで別空間の
    /// ブロックと鍵が衝突しないように、JIT の鍵に混ぜる。
    pub(crate) space_id: u64,
    /// 実行可能な内容が変わった回数。JIT のブロック鍵に混ぜる。
    ///
    /// コードになりうるページへの書き込みと構造変更で進む。
    /// execve のようにページ表ごと差し替えるときは差し替え側が
    /// 古い値を引き継いで進める。
    generation: std::cell::Cell<u64>,
    /// いずれかの vCPU に有効な予約（load-linked の予約）がある。
    /// ある間は JIT TLB の DIRECT_W を充填しない。fastmem の直接
    /// ストアは予約の解除を経由できないため、予約が有効な間は
    /// ストアを低速経路に誘導して正しく予約を潰させる。
    resv_active: std::cell::Cell<bool>,
}

fn next_space_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl AddressSpace {
    /// この空間の一意 id。JIT がブロックの鍵に混ぜる。
    #[must_use]
    pub fn space_id(&self) -> u64 {
        self.space_id
    }

    /// 実行可能な内容の世代。JIT がブロックの鍵に混ぜる。
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.get()
    }

    /// 世代を進める。ページ表ごとの差し替え（execve）で使う。
    pub fn bump_generation(&self) {
        self.generation.set(self.generation.get() + 1);
    }

    /// 世代を設定する。差し替え前の空間の世代を引き継ぐときに使う。
    pub fn set_generation(&self, g: u64) {
        self.generation.set(g);
    }
}

impl Default for AddressSpace {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for AddressSpace {
    fn drop(&mut self) {
        PAGE_ENTRIES.fetch_sub(self.pages.len() as u64, Ordering::Relaxed);
        MEM_INSTANCES.fetch_sub(1, Ordering::Relaxed);
    }
}

impl AddressSpace {
    #[must_use]
    pub fn new() -> Self {
        MEM_INSTANCES.fetch_add(1, Ordering::Relaxed);
        Self {
            pages: BTreeMap::new(),
            frame_limit: None,
            tlb: new_tlb(),
            jit_tlb: RefCell::new(vec![JIT_TLB_INVALID; JIT_TLB_ENTRIES]),
            space_id: next_space_id(),
            generation: std::cell::Cell::new(0),
            resv_active: std::cell::Cell::new(false),
        }
    }

    /// ページ数を数える。
    #[must_use]
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// ページが写像済みかどうか。許可は問わない。
    /// brk 縮小後の再拡張や mmap の空き探索で既存内容の保護に使う。
    #[must_use]
    pub fn is_mapped(&self, page: PageNo) -> bool {
        self.pages.contains_key(&page)
    }

    /// 範囲を写像する。範囲はページ境界に整列しているとする。
    pub fn map(&mut self, base: VirtAddr, count: u64, perms: Perms) -> Result<(), MemError> {
        if !base.0.is_multiple_of(PAGE_SIZE) {
            return Err(MemError::NotAligned);
        }
        if let Some(limit) = self.frame_limit
            && (self.pages.len() as u64) + count > limit
        {
            return Err(MemError::OutOfMemory);
        }
        let mut touches_code = perms.contains(Perms::X);
        // anon ページは全プロセス共有のゼロフレームで置き、最初の
        // 書き込みの COW で私物化する。写像時にページの実体は作らない。
        let zero = PageFrame::shared_zero();
        for i in 0..count {
            let no = PageNo(base.0 / PAGE_SIZE + i);
            // MAP_FIXED 等で既存のコードページを上書きする場合も
            // 世代を進める必要がある。
            if let Some(old) = self.pages.get(&no)
                && (old.perms.contains(Perms::X) || old.frame.has_code)
            {
                touches_code = true;
            }
            if self
                .pages
                .insert(
                    no,
                    Entry {
                        frame: zero.clone(),
                        perms,
                        cow: false,
                    },
                )
                .is_none()
            {
                PAGE_ENTRIES.fetch_add(1, Ordering::Relaxed);
            }
        }
        // データ専用の mmap は世代に触れない。malloc 主体の負荷で
        // ブロック鍵が毎回変わると JIT が再コンパイルに沈む。
        self.invalidate_tlb_exec(touches_code);
        Ok(())
    }

    /// ファイル裏付けで範囲を写像する。`file` の `offset` から
    /// `len` バイトが内容で、各ページは初アクセスで 1 ページぶん
    /// だけ読む（写像時に全量は読まない）。`len` 未満の末尾ページの
    /// 残りと `len` 以降のページは共有ゼロページになる。
    /// `file` はゲスト fd の生存に依存しない複製ハンドルを渡すこと。
    /// `shared` は MAP_SHARED の書き戻し対象の印。
    // Gap: GAP-0033
    #[allow(clippy::too_many_arguments)]
    pub fn map_file(
        &mut self,
        base: VirtAddr,
        count: u64,
        perms: Perms,
        file: Arc<std::fs::File>,
        offset: u64,
        len: u64,
        shared: bool,
    ) -> Result<(), MemError> {
        if !base.0.is_multiple_of(PAGE_SIZE) {
            return Err(MemError::NotAligned);
        }
        if let Some(limit) = self.frame_limit
            && (self.pages.len() as u64) + count > limit
        {
            return Err(MemError::OutOfMemory);
        }
        let mut touches_code = perms.contains(Perms::X);
        let zero = PageFrame::shared_zero();
        for i in 0..count {
            let no = PageNo(base.0 / PAGE_SIZE + i);
            if let Some(old) = self.pages.get(&no)
                && (old.perms.contains(Perms::X) || old.frame.has_code)
            {
                touches_code = true;
            }
            let avail = len.saturating_sub(i * PAGE_SIZE).min(PAGE_SIZE) as u32;
            let mut frame = if avail == 0 {
                zero.clone()
            } else {
                PageFrame::lazy(FileBacking {
                    file: Arc::clone(&file),
                    offset: offset + i * PAGE_SIZE,
                    len: avail,
                })
            };
            // 共有印は lazy ページにだけ立てる。ゼロの末尾ページは
            // ファイル内容を持たないので書き戻し対象にしない。
            frame.shared_file = shared && avail > 0;
            if self
                .pages
                .insert(
                    no,
                    Entry {
                        frame,
                        perms,
                        cow: false,
                    },
                )
                .is_none()
            {
                PAGE_ENTRIES.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.invalidate_tlb_exec(touches_code);
        Ok(())
    }

    /// MAP_SHARED の書き戻し対象か（共有印あり・実体化済み）。
    /// lazy で未アクセスのページは内容がファイルと同一なので
    /// 書き戻し不要。fill は起こさない。
    #[must_use]
    pub fn page_needs_writeback(&self, no: PageNo) -> bool {
        self.pages
            .get(&no)
            .is_some_and(|e| e.frame.shared_file && e.frame.is_materialized())
    }

    /// JIT 用 shadow TLB の先頭ポインタ。生成コードが直接読む。
    /// 中身は invalidation で書き換わるが、Vec の確保は固定なので
    /// ポインタ自体は空間の寿命いっぱい有効。
    #[must_use]
    pub fn jit_tlb_ptr(&self) -> *const JitTlbEntry {
        self.jit_tlb.borrow().as_ptr()
    }

    /// 予約の有効状態を記録する。変化時に JIT TLB を全無効化し、
    /// 既存の DIRECT_W 項目を剥がす（有効化）か再充填可能にする
    /// （無効化）。予約は稀なので全無効化のコストは問題にならない。
    pub fn set_resv_active(&self, on: bool) {
        if self.resv_active.get() == on {
            return;
        }
        self.resv_active.set(on);
        for e in self.jit_tlb.borrow_mut().iter_mut() {
            *e = JIT_TLB_INVALID;
        }
    }

    /// 予約が有効か。JIT TLB への DIRECT_W 充填可否の判定に使う。
    pub fn resv_active(&self) -> bool {
        self.resv_active.get()
    }

    /// 範囲の写像を外す。
    pub fn unmap(&mut self, base: VirtAddr, count: u64) {
        let mut had_code = false;
        for i in 0..count {
            if let Some(e) = self
                .pages
                .remove(&PageNo(base.0 / PAGE_SIZE + i))
                .inspect(|_| {
                    PAGE_ENTRIES.fetch_sub(1, Ordering::Relaxed);
                })
                && (e.perms.contains(Perms::X) || e.frame.has_code)
            {
                had_code = true;
            }
        }
        self.invalidate_tlb_exec(had_code);
    }

    /// ページの許可を返す。未写像は None。mremap の拡張が引き継ぐ。
    #[must_use]
    pub fn perms_of(&self, no: PageNo) -> Option<Perms> {
        self.pages.get(&no).map(|e| e.perms)
    }

    /// 範囲の写像を新しいベースへ移す（mremap の移動）。移動元に無い
    /// ページは移さず、移動先は空いていること。フレームは共有されるので
    /// 内容のコピーは起こらず、lazy ページの裏付けもそのまま引き継ぐ。
    pub fn move_range(&mut self, old_base: VirtAddr, count: u64, new_base: VirtAddr) {
        let mut moved = Vec::new();
        let mut had_code = false;
        for i in 0..count {
            let no = PageNo(old_base.0 / PAGE_SIZE + i);
            if let Some(e) = self.pages.remove(&no).inspect(|_| {
                PAGE_ENTRIES.fetch_sub(1, Ordering::Relaxed);
            }) {
                if e.perms.contains(Perms::X) || e.frame.has_code {
                    had_code = true;
                }
                moved.push((i, e));
            }
        }
        for (i, e) in moved {
            if self
                .pages
                .insert(PageNo(new_base.0 / PAGE_SIZE + i), e)
                .is_none()
            {
                PAGE_ENTRIES.fetch_add(1, Ordering::Relaxed);
            }
        }
        // 移動元と移動先の両方で TLB を無効化する。move は稀なので
        // 粗く全無効化する。
        self.invalidate_tlb_exec(true);
        let _ = had_code;
    }

    /// 写像済み範囲の許可を変える（mprotect 相当）。範囲はページ境界に
    /// 整列しているとする。未写像のページがあれば `PageFault` で失敗し、
    /// そのページより前の変更は残る。OS パーソナリティの mprotect 実装と、
    /// PMP のない M モードを模すテストハーネスが使う。
    pub fn protect(&mut self, base: VirtAddr, count: u64, perms: Perms) -> Result<(), MemError> {
        if !base.0.is_multiple_of(PAGE_SIZE) {
            return Err(MemError::NotAligned);
        }
        let mut touches_code = perms.contains(Perms::X);
        let mut result = Ok(());
        for i in 0..count {
            let Some(entry) = self.pages.get_mut(&PageNo(base.0 / PAGE_SIZE + i)) else {
                result = Err(MemError::PageFault);
                break;
            };
            if entry.perms.contains(Perms::X) || entry.frame.has_code {
                touches_code = true;
            }
            entry.perms = perms;
        }
        // 途中失敗でも適用済みのページがあるので無効化は必ず行う。
        // これを飛ばすと RW→RX 等の変更が TLB・世代に反映されず、
        // 古い許可や翻訳が残る。
        self.invalidate_tlb_exec(touches_code);
        result
    }

    /// TLB の全項目を落とす。`exec` — 実行可能な内容に影響するとき —
    /// なら世代も進める。構造変更で呼ぶ。
    fn invalidate_tlb_exec(&self, exec: bool) {
        for e in self.tlb.borrow_mut().iter_mut() {
            *e = None;
        }
        for e in self.jit_tlb.borrow_mut().iter_mut() {
            *e = JIT_TLB_INVALID;
        }
        if exec {
            self.bump_generation();
        }
    }

    /// バイト列を読む。未写像や許可不足ではエラーを返す。
    pub fn read(&self, addr: VirtAddr, buf: &mut [u8], acc: Access) -> Result<(), MemError> {
        MEM_READS.fetch_add(1, Ordering::Relaxed);
        let r = if mem_prof() {
            let t0 = prof_now();
            let r = self.read_body(addr, buf, acc);
            MEM_READ_NS.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
            r
        } else {
            self.read_body(addr, buf, acc)
        };
        // 診断: データ読み取り（fetch 以外）の読取値を記録する（成功時のみ）。
        if r.is_ok() && !matches!(acc.kind, AccessKind::Fetch) {
            rlog(addr, buf);
        }
        r
    }

    /// `read` の本体（区間計測の外側）。
    fn read_body(&self, addr: VirtAddr, buf: &mut [u8], acc: Access) -> Result<(), MemError> {
        let kind_perm = match acc.kind {
            AccessKind::DataRead | AccessKind::AtomicRw | AccessKind::LoadReserved => Perms::R,
            AccessKind::Fetch => Perms::X,
            // probe(addr,len,DataWrite/StoreConditional) は「書き込み
            // 系アクセスが可能か」の検査なので、読み出し経路でも
            // W を要求する（実際の store 側の検査と揃える）。
            AccessKind::DataWrite | AccessKind::StoreConditional => Perms::W,
        };
        let mut off = 0;
        while off < buf.len() {
            let (no, page_off) = VirtAddr(addr.0 + off as u64).split();
            let idx = tlb_index(no);
            let n = ((PAGE_SIZE as usize) - (page_off as usize)).min(buf.len() - off);
            let hit = !tlb_disabled() && {
                let tlb = self.tlb.borrow();
                match &tlb[idx] {
                    Some(e) if e.tag == no && e.perms.contains(kind_perm) => {
                        TLB_HITS.fetch_add(1, Ordering::Relaxed);
                        // 診断: エントリのフレームがページ表の現行フレームと
                        // 一致するか照合する。不一致なら無効化漏れの古いエントリ。
                        if tlb_check() {
                            let fresh = self
                                .pages
                                .get(&no)
                                .map(|en| en.frame.as_slice().as_ptr() as usize);
                            let cached = e.frame.as_slice().as_ptr() as usize;
                            if fresh != Some(cached) {
                                eprintln!(
                                    "TLBCHK: stale entry page={:#x} cached={:#x} fresh={:?}",
                                    addr.0 + off as u64,
                                    cached,
                                    fresh
                                );
                            }
                        }
                        buf[off..off + n].copy_from_slice(
                            &e.frame.as_slice()[page_off as usize..page_off as usize + n],
                        );
                        true
                    }
                    _ => false,
                }
            };
            if !hit {
                let entry = self.pages.get(&no).ok_or(MemError::PageFault)?;
                if !entry.perms.contains(kind_perm) {
                    return Err(MemError::PageFault);
                }
                // lazy fill の失敗は PageFault（実 OS の SIGBUS 相当）。
                if entry.frame.faulted() {
                    return Err(MemError::PageFault);
                }
                TLB_MISSES.fetch_add(1, Ordering::Relaxed);
                buf[off..off + n].copy_from_slice(
                    &entry.frame.as_slice()[page_off as usize..page_off as usize + n],
                );
                // 直接書き込みの可否は mem-TLB に clone する前の
                // 参照数で判定する（1 ならページ表だけが持つ独占）。
                let direct_w = if entry.perms.contains(Perms::W)
                    && !entry.perms.contains(Perms::X)
                    && !entry.frame.has_code
                    && !entry.frame.shared_file
                    && entry.frame.strong_count() == 1
                    && !self.resv_active.get()
                {
                    JIT_TLB_DIRECT_W
                } else {
                    0
                };
                self.tlb.borrow_mut()[idx] = Some(TlbEntry {
                    tag: no,
                    frame: entry.frame.clone(),
                    perms: entry.perms,
                });
                if jit_tlb_disabled() {
                    self.jit_tlb.borrow_mut()[idx] = JIT_TLB_INVALID;
                } else {
                    self.jit_tlb.borrow_mut()[idx] = JitTlbEntry {
                        tag: no.0,
                        host: entry.frame.as_slice().as_ptr() as u64,
                        perms: u64::from(entry.perms.0) | direct_w,
                        pad: 0,
                    };
                }
            }
            off += n;
        }
        Ok(())
    }

    /// バイト列を書く。COW の複製はここで行う。
    pub fn write(&mut self, addr: VirtAddr, buf: &[u8]) -> Result<(), MemError> {
        MEM_WRITES.fetch_add(1, Ordering::Relaxed);
        if mem_prof() {
            let t0 = prof_now();
            let r = self.write_body(addr, buf);
            MEM_WRITE_NS.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
            return r;
        }
        self.write_body(addr, buf)
    }

    /// `write` の本体（区間計測の外側）。
    fn write_body(&mut self, addr: VirtAddr, buf: &[u8]) -> Result<(), MemError> {
        wlog(addr, buf);
        let mut off = 0;
        while off < buf.len() {
            let (no, page_off) = VirtAddr(addr.0 + off as u64).split();
            // `make_mut` の参照数判定の前に TLB の共有を外す。
            let ti = tlb_index(no);
            self.tlb.borrow_mut()[ti] = None;
            let entry = self.pages.get_mut(&no).ok_or(MemError::PageFault)?;
            if !entry.perms.contains(Perms::W) {
                return Err(MemError::PageFault);
            }
            // lazy fill の失敗は PageFault。fill を確定させてから
            // make_mut の私物化へ進む。
            if entry.frame.faulted() {
                return Err(MemError::PageFault);
            }
            let is_code = entry.perms.contains(Perms::X) || entry.frame.has_code;
            let n = ((PAGE_SIZE as usize) - (page_off as usize)).min(buf.len() - off);
            // shadow TLB は本体への参照を持たない（生ポインタだけ）ので
            // `make_mut` の判定には影響しない。退避が要るのは実際に
            // 複製が起きて古い buffer が死ぬときだけで、それはコピー
            // 前後のポインタ比較で分かる。独占フレームへの連続した
            // 書き込みで項目を残し、JIT の直接アクセスを機能させる。
            let before = entry.frame.as_slice().as_ptr();
            let frame = entry.frame.make_mut();
            frame[page_off as usize..page_off as usize + n].copy_from_slice(&buf[off..off + n]);
            if frame.as_ptr() != before {
                self.jit_tlb.borrow_mut()[ti] = JIT_TLB_INVALID;
            } else {
                // 書き込み済みの独占フレームは直接書き込みの対象に
                // なる。充填しておくと store fast path が初回から
                // 動く。make_mut 済みなので参照数は常に 1。
                let direct_w = if !is_code
                    && !entry.frame.shared_file
                    && entry.frame.strong_count() == 1
                    && !self.resv_active.get()
                {
                    JIT_TLB_DIRECT_W
                } else {
                    0
                };
                if jit_tlb_disabled() {
                    self.jit_tlb.borrow_mut()[ti] = JIT_TLB_INVALID;
                } else {
                    self.jit_tlb.borrow_mut()[ti] = JitTlbEntry {
                        tag: no.0,
                        host: entry.frame.as_slice().as_ptr() as u64,
                        perms: u64::from(entry.perms.0) | direct_w,
                        pad: 0,
                    };
                }
            }
            entry.cow = false;
            // 借用が終わってから世代を進める。
            // 診断: POLYISA_MEM_PARANOID 指定時は全書き込みで世代を進める
            // （無効化漏れが原因か切り分けるため。これで再現するなら無効化漏れではない）。
            if is_code || paranoid_write_bump() {
                self.bump_generation();
            }
            off += n;
        }
        Ok(())
    }

    /// 多バイト値を読む。`acc` のエンディアンで変換し、整列を検査する。
    pub fn read_value(
        &self,
        addr: VirtAddr,
        width_bytes: usize,
        acc: Access,
    ) -> Result<u64, MemError> {
        if width_bytes == 0 || width_bytes > 8 {
            return Err(MemError::NotAligned);
        }
        if acc.align == Align::Natural && !addr.0.is_multiple_of(width_bytes as u64) {
            return Err(MemError::NotAligned);
        }
        let mut buf = [0u8; 8];
        self.read(addr, &mut buf[..width_bytes], acc)?;
        let v = match acc.endian {
            Endian::Le => polyisa_bits::read_le(&buf[..width_bytes], width_bytes),
            Endian::Be => polyisa_bits::read_be(&buf[..width_bytes], width_bytes),
        };
        v.ok_or(MemError::PageFault)
    }

    /// 多バイト値を書く。`read_value` と対称の変換と検査を行う。
    pub fn write_value(
        &mut self,
        addr: VirtAddr,
        value: u64,
        width_bytes: usize,
        acc: Access,
    ) -> Result<(), MemError> {
        if width_bytes == 0 || width_bytes > 8 {
            return Err(MemError::NotAligned);
        }
        if acc.align == Align::Natural && !addr.0.is_multiple_of(width_bytes as u64) {
            return Err(MemError::NotAligned);
        }
        // 書き込み権限の検査は `write` が行う。ここでは変換だけして渡す。
        let mut buf = [0u8; 8];
        let ok = match acc.endian {
            Endian::Le => polyisa_bits::write_le(&mut buf[..width_bytes], value, width_bytes),
            Endian::Be => polyisa_bits::write_be(&mut buf[..width_bytes], value, width_bytes),
        };
        if !ok {
            return Err(MemError::NotAligned);
        }
        self.write(addr, &buf[..width_bytes])
    }

    /// `fork` のための複製。書き込み可のページを COW にする。
    ///
    /// 親子でページフレームの `Arc` を共有し、最初の書き込みで
    /// [`PageFrame::make_mut`] が複製する。親側の印の付け替えは不要である。
    /// lazy フレームの fill は Arc の内側（`OnceCell`）で行うため、
    /// 片方の実体化は他方にも見えるが内容は裏付けが決める同じ値で、
    /// COW 意味論は保たれる。
    #[must_use]
    pub fn fork(&self) -> Self {
        MEM_INSTANCES.fetch_add(1, Ordering::Relaxed);
        let mut child = Self {
            pages: BTreeMap::new(),
            frame_limit: self.frame_limit,
            tlb: new_tlb(),
            jit_tlb: RefCell::new(vec![JIT_TLB_INVALID; JIT_TLB_ENTRIES]),
            // 子は別空間として扱う。写りは一致していても、独立に
            // 進む世代では親のブロックと衝突しうるため。
            space_id: next_space_id(),
            generation: std::cell::Cell::new(0),
            resv_active: std::cell::Cell::new(self.resv_active.get()),
        };
        for (no, e) in &self.pages {
            let cow = e.perms.contains(Perms::W);
            if child
                .pages
                .insert(
                    *no,
                    Entry {
                        frame: e.frame.clone(),
                        perms: e.perms,
                        cow,
                    },
                )
                .is_none()
            {
                PAGE_ENTRIES.fetch_add(1, Ordering::Relaxed);
            }
        }
        // 書き込み時の複製は `PageFrame::make_mut`（`Arc::make_mut`）が行う。
        // `cow` 印は将来の低速経路の分岐のために残す。
        //
        // ここからフレームは親子で共有される。親の shadow TLB に
        // ある直接書き込み可の項目はもう安全でない（COW を介さず
        // 書くと子に見えてしまう）ので全項目を落とす。fork は
        // 稀なので粗く落とす。read の充填は共有後の参照数で
        // DIRECT_W を立てないため、以後の充填は安全になる。
        for e in self.jit_tlb.borrow_mut().iter_mut() {
            *e = JIT_TLB_INVALID;
        }
        child
    }

    /// 指定のページにコード印を付ける。
    ///
    /// `has_code` は PageFrame 自身の印で共有バッファ（Arc）の内側に
    /// は入らない。共有ゼロフレームや lazy フレームの複製は Arc だけを
    /// 共有するため、印を付けても同じ実体を共有する他のページには
    /// 波及しない。私物化は不要で、以後の書き込みは `make_mut` が
    /// 印を落として私物化する。
    pub fn mark_code(&mut self, addr: VirtAddr) {
        let (no, _) = addr.split();
        if let Some(e) = self.pages.get_mut(&no) {
            e.frame.has_code = true;
            // データ時代に直接書き込み可で充填された項目が残って
            // いると、JIT がコードページへ検査なしに書いてしまい
            // 再コンパイルを逃す。読み出しには影響しないので、
            // 項目は残して直接書き込みビットだけ落とす。
            let ti = tlb_index(no);
            let mut jt = self.jit_tlb.borrow_mut();
            if jt[ti].tag == no.0 {
                jt[ti].perms &= !JIT_TLB_DIRECT_W;
            }
        }
    }

    /// `addr` のあるページがコードとして使われたか、実行許可を持つか。
    /// JIT が自己書き換えコード（書き込み→実行）の検出に使う。
    #[must_use]
    pub fn may_contain_code(&self, addr: VirtAddr) -> bool {
        let (no, _) = addr.split();
        match self.pages.get(&no) {
            Some(e) => e.perms.contains(Perms::X) || e.frame.has_code,
            None => false,
        }
    }
}
