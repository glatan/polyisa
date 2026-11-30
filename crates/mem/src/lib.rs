// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ゲストメモリ。ソフトウェアページ表、ページフレーム、ソフトウェア TLB。
//!
//! 詳しくは [ゲストメモリ](../../docs/architecture/memory.md) を見る。

// unsafe 許可クレート（docs/architecture/workspace.md「`unsafe` の扱い」）。
// TLB 高速経路でページフレームのホストポインタを直接読み書きするため。
#![allow(unsafe_code)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// read/write の呼び出し回数（POLYISA_STATS のメモリ経路計測）。
/// 計測のためだけの診断で、Relaxed の 1 加算だけがコスト。
static MEM_READS: AtomicU64 = AtomicU64::new(0);
static MEM_WRITES: AtomicU64 = AtomicU64::new(0);
static TLB_HITS: AtomicU64 = AtomicU64::new(0);
static TLB_MISSES: AtomicU64 = AtomicU64::new(0);

/// TLB の命中・不命中の累計を返す（診断用）。
#[must_use]
pub fn tlb_counts() -> (u64, u64) {
    (
        TLB_HITS.load(Ordering::Relaxed),
        TLB_MISSES.load(Ordering::Relaxed),
    )
}

/// アドレス空間ごとの直接写像 TLB の段数。2 冪とする。
const TLB_ENTRIES: usize = 4096;

/// 読み出し・書き込みの累計回数を返す（診断用）。
#[must_use]
pub fn access_counts() -> (u64, u64) {
    (
        MEM_READS.load(Ordering::Relaxed),
        MEM_WRITES.load(Ordering::Relaxed),
    )
}

/// 管理の単位。ゲストのページはこの整数倍として扱う。
pub const PAGE_SIZE: u64 = 4096;
/// ページ内オフセットのマスク。
pub const PAGE_MASK: u64 = PAGE_SIZE - 1;

/// ゲストの仮想アドレス。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct VirtAddr(pub u64);

/// ページ番号（アドレスを [`PAGE_SIZE`] で割った値）。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct PageNo(pub u64);

impl VirtAddr {
    /// ページ番号とページ内オフセットに分ける。
    #[must_use]
    pub const fn split(self) -> (PageNo, u32) {
        (PageNo(self.0 / PAGE_SIZE), (self.0 % PAGE_SIZE) as u32)
    }
}

/// バイト列の解釈。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Endian {
    Le,
    Be,
}

/// アライメントの扱い。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Align {
    /// 自然な境界を要求する。違反は例外になる。
    Natural,
    /// 要求しない。境界をまたぐ場合は両ページの許可を確かめる。
    Unaligned,
}

/// アクセスの種類。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AccessKind {
    DataRead,
    DataWrite,
    Fetch,
    AtomicRw,
    LoadReserved,
    StoreConditional,
}

/// 意味論がアクセスごとに指定する属性。デコード時に決まる。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Access {
    pub endian: Endian,
    pub align: Align,
    pub kind: AccessKind,
}

impl Access {
    pub const DATA_LE: Self = Self {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::DataRead,
    };
}

/// 読み書き実行の許可。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Perms(pub u8);

impl Perms {
    pub const NONE: Self = Self(0);
    pub const R: Self = Self(1);
    pub const W: Self = Self(2);
    pub const X: Self = Self(4);
    pub const RW: Self = Self(1 | 2);
    pub const RX: Self = Self(1 | 4);

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// 4 KiB のゲストのデータ。複数のアドレス空間で共有できる。
#[derive(Clone, Debug)]
pub struct PageFrame {
    data: Arc<Vec<u8>>,
    /// デコード済みのブロックを含む。書き込みは低速経路を通る。
    pub has_code: bool,
    /// 共有のファイル写像に属する。書き戻しの対象になる。
    pub shared_file: bool,
}

impl PageFrame {
    /// ゼロ埋めのフレームを作る。
    #[must_use]
    pub fn zeroed() -> Self {
        Self {
            data: Arc::new(vec![0u8; PAGE_SIZE as usize]),
            has_code: false,
            shared_file: false,
        }
    }

    /// 内容を指定して作る。長さは [`PAGE_SIZE`] とする。
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PAGE_SIZE as usize {
            return None;
        }
        Some(Self {
            data: Arc::new(bytes.to_vec()),
            has_code: false,
            shared_file: false,
        })
    }

    /// 読み出し専用のバイト列。
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// 書き込み用に取り出す。共有されているときは複製する（COW）。
    pub fn make_mut(&mut self) -> &mut Vec<u8> {
        self.has_code = false;
        Arc::make_mut(&mut self.data)
    }

    /// 共有の参照数。COW の判定に使う。
    #[must_use]
    pub fn strong_count(&self) -> usize {
        Arc::strong_count(&self.data)
    }
}

/// ページ表の項目。
#[derive(Clone, Debug)]
struct Entry {
    frame: PageFrame,
    perms: Perms,
    cow: bool,
}

/// JIT の生成コードから直接引くための固定レイアウト TLB 項目。
/// 32 バイトちょうど。`tag` はページ番号で、無効は `u64::MAX`
/// （有効なページ番号になり得ない）。`host` はフレームの先頭を
/// 指す生ポインタで、命は本体側の TLB 項目の `Arc` が握る。
/// 本体の項目が死ぬとき必ず同時にこちらも無効化するので、
/// 生ポインタが dangling になることはない。
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct JitTlbEntry {
    pub tag: u64,
    pub host: u64,
    pub perms: u64,
    pub pad: u64,
}

/// shadow 項目の `perms` に載せる直接書き込み可能ビット（bit 8）。
/// 生成コードの store fast path はこのビットがある項目にだけ
/// 直接書く。フレームが独占で、コードでもファイル共有でもない
/// ときだけ充填時に立てる。
pub const JIT_TLB_DIRECT_W: u64 = 0x100;

/// 無効な項目。
pub const JIT_TLB_INVALID: JitTlbEntry = JitTlbEntry {
    tag: u64::MAX,
    host: 0,
    perms: 0,
    pad: 0,
};

/// shadow TLB の段数。本体と同じにする。
pub const JIT_TLB_ENTRIES: usize = TLB_ENTRIES;

/// 疎なアドレス空間。ページ番号から項目への写像を持つ。
#[derive(Clone, Debug)]
pub struct AddressSpace {
    pages: BTreeMap<PageNo, Entry>,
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
    jit_tlb: RefCell<Vec<JitTlbEntry>>,
    /// この空間の一意 id。fork や execve の差し替えで別空間の
    /// ブロックと鍵が衝突しないように、JIT の鍵に混ぜる。
    space_id: u64,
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

fn new_tlb() -> RefCell<Vec<Option<TlbEntry>>> {
    RefCell::new(vec![None; TLB_ENTRIES])
}

fn tlb_disabled() -> bool {
    use std::sync::OnceLock;
    static V: OnceLock<bool> = OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_MEM_NOTLB").is_some())
}

fn tlb_index(no: PageNo) -> usize {
    (no.0 as usize) & (TLB_ENTRIES - 1)
}

impl AddressSpace {
    #[must_use]
    pub fn new() -> Self {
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
    /// brk 縮小後の再拡張や mmap の空き探索で既存内容の保護に使う.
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
        for i in 0..count {
            let no = PageNo(base.0 / PAGE_SIZE + i);
            // MAP_FIXED 等で既存のコードページを上書きする場合も
            // 世代を進める必要がある。
            if let Some(old) = self.pages.get(&no)
                && (old.perms.contains(Perms::X) || old.frame.has_code)
            {
                touches_code = true;
            }
            self.pages.insert(
                no,
                Entry {
                    frame: PageFrame::zeroed(),
                    perms,
                    cow: false,
                },
            );
        }
        // データ専用の mmap は世代に触れない。malloc 主体の負荷で
        // ブロック鍵が毎回変わると JIT が再コンパイルに沈む。
        self.invalidate_tlb_exec(touches_code);
        Ok(())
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
            if let Some(e) = self.pages.remove(&PageNo(base.0 / PAGE_SIZE + i))
                && (e.perms.contains(Perms::X) || e.frame.has_code)
            {
                had_code = true;
            }
        }
        self.invalidate_tlb_exec(had_code);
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
        for i in 0..count {
            let entry = self
                .pages
                .get_mut(&PageNo(base.0 / PAGE_SIZE + i))
                .ok_or(MemError::PageFault)?;
            if entry.perms.contains(Perms::X) || entry.frame.has_code {
                touches_code = true;
            }
            entry.perms = perms;
        }
        self.invalidate_tlb_exec(touches_code);
        Ok(())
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
                self.jit_tlb.borrow_mut()[idx] = JitTlbEntry {
                    tag: no.0,
                    host: entry.frame.as_slice().as_ptr() as u64,
                    perms: u64::from(entry.perms.0) | direct_w,
                    pad: 0,
                };
            }
            off += n;
        }
        Ok(())
    }

    /// バイト列を書く。COW の複製はここで行う。
    pub fn write(&mut self, addr: VirtAddr, buf: &[u8]) -> Result<(), MemError> {
        MEM_WRITES.fetch_add(1, Ordering::Relaxed);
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
                self.jit_tlb.borrow_mut()[ti] = JitTlbEntry {
                    tag: no.0,
                    host: entry.frame.as_slice().as_ptr() as u64,
                    perms: u64::from(entry.perms.0) | direct_w,
                    pad: 0,
                };
            }
            entry.cow = false;
            // 借用が終わってから世代を進める。
            if is_code {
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
    #[must_use]
    pub fn fork(&self) -> Self {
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
            child.pages.insert(
                *no,
                Entry {
                    frame: e.frame.clone(),
                    perms: e.perms,
                    cow,
                },
            );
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

/// メモリ操作の失敗。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemError {
    PageFault,
    NotAligned,
    OutOfMemory,
}

/// vCPU ごとの変換キャッシュ。直接写像の小さな表として持つ。
#[derive(Clone, Debug)]
pub struct Tlb {
    entries: Vec<Option<TlbEntry>>,
}

#[derive(Clone, Debug)]
struct TlbEntry {
    tag: PageNo,
    frame: PageFrame,
    perms: Perms,
}

impl Tlb {
    #[must_use]
    pub fn new(size: usize) -> Self {
        Self {
            entries: vec![None; size.max(1)],
        }
    }

    /// 添字を計算する。タグの比較は呼び出し側で行う。
    #[must_use]
    pub fn index(&self, no: PageNo) -> usize {
        (no.0 as usize) % self.entries.len()
    }

    /// 項目を更新する。
    pub fn insert(&mut self, no: PageNo, frame: PageFrame, perms: Perms) {
        let i = self.index(no);
        self.entries[i] = Some(TlbEntry {
            tag: no,
            frame,
            perms,
        });
    }

    /// 項目を探す。タグが一致しなければ `None`。
    #[must_use]
    pub fn lookup(&self, no: PageNo) -> Option<(&PageFrame, Perms)> {
        let i = self.index(no);
        match &self.entries[i] {
            Some(e) if e.tag == no => Some((&e.frame, e.perms)),
            _ => None,
        }
    }

    /// すべて無効化する。写像の変更、ブロックの無効化で呼ぶ。
    pub fn invalidate_all(&mut self) {
        for e in self.entries.iter_mut() {
            *e = None;
        }
    }
}

/// 予約付きロードの予約。vCPU ごとに一つ持つ。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Reservation {
    pub addr: VirtAddr,
    pub len: u32,
    pub valid: bool,
}

impl Reservation {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            addr: VirtAddr(0),
            len: 0,
            valid: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn tlb_insert_lookup_invalidate() {
        let mut tlb = Tlb::new(8);
        let f = PageFrame::zeroed();
        tlb.insert(PageNo(3), f, Perms::R);
        assert!(tlb.lookup(PageNo(3)).is_some());
        assert!(tlb.lookup(PageNo(4)).is_none());
        tlb.invalidate_all();
        assert!(tlb.lookup(PageNo(3)).is_none());
    }
}
