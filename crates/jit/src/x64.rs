// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! IR を x86-64 の機械語にする。
//!
//! ISADL のエンコーダはまだスタブなので、使う命令だけを手で焼く
//! （段階 9 の判断として `docs/architecture/execution.md` に記す）。
//! 値はフレーム内の 16 バイトのスロットに置き、よく触る状態の
//! フィールドは r12-r15 に固定する。それ以外の演算・メモリは
//! `rt.rs` の関数へ呼び出しにする（正しさ優先）。
//!
//! 生成する関数の形：`unsafe extern "sysv64" fn(*mut RtCtx)`。
//! フレーム内配置：
//! ```text
//! rsp+0   : ctrl（最後の Jump/Branch が書く、出口の既定の次）
//! rsp+16  : ヘルパー呼び出し用の 64 バイトのスクラッチ
//! rsp+80  : 値スロット（16 バイト × 値番号）
//! ```
//! サブフレーム後の rsp は 16 の倍数なので、`u128` を載せる
//! スクラッチと値スロットは 16 の倍数の番地に置く。

use polyisa_host::exec_mem::ExecMem;
use polyisa_ir::{BinOp, Ext, Id, Inst, Recorded, UnOp, Wid};
use polyisa_sem::Cmp;

use crate::ctx::RtCtx;
use crate::rt;

// レジスタ番号。
const RAX: u8 = 0;
const RCX: u8 = 1;
const RDX: u8 = 2;
const RBX: u8 = 3;
const RSP: u8 = 4;
const RBP: u8 = 5;
const RSI: u8 = 6;
const RDI: u8 = 7;
const R8: u8 = 8;
const R9: u8 = 9;
const R12: u8 = 12;
const R13: u8 = 13;
const R14: u8 = 14;
const R15: u8 = 15;

/// verify は最終メモリ状態の照合に対して行うため fast memory path を
/// 抑制しない。production 経路のコードをそのまま検証できる。
fn mem_fast_enabled() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_JIT_NOFASTMEM").is_none())
}

/// ctx の最終アクセスページキャッシュ（`mem_ld_*`/`mem_st_*`）を
/// 生成コードで使うか。`POLYISA_JIT_NOPGCACHE` で無効化。
fn pcache_enabled() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_JIT_NOPGCACHE").is_none())
}

// コンパイルされたブロック中の fast-path 適格メモリ操作の計数は
// `crate::{MEMFAST_BLOCKS, MEMFAST_LD, MEMFAST_ST}`（POLYISA_STATS で出力）。

/// `ops`（と If の腕）中の fast-path 適格 Load/Store を数える。
fn memfast_scan(ops: &[Inst]) -> (u64, u64) {
    use polyisa_mem::{AccessKind, Align, Endian};
    let mut ld = 0u64;
    let mut st = 0u64;
    for i in ops {
        match i {
            Inst::Load { acc, .. }
                if acc.endian == Endian::Le
                    && acc.align != Align::Natural
                    && acc.kind == AccessKind::DataRead =>
            {
                ld += 1;
            }
            Inst::Store { acc, .. }
                if acc.endian == Endian::Le
                    && acc.align != Align::Natural
                    && acc.kind == AccessKind::DataWrite =>
            {
                st += 1;
            }
            Inst::If { t, f, .. } => {
                let (l2, s2) = memfast_scan(t);
                let (l3, s3) = memfast_scan(f);
                ld += l2 + l3;
                st += s2 + s3;
            }
            _ => {}
        }
    }
    (ld, st)
}

/// フレーム内の値スロットの先頭。16 の倍数（`u128` の整列）。
const VALS: i32 = 80;
/// ヘルパー呼び出しのスクラッチ領域。16 の倍数（`u128` の整列）。
const SCRATCH: i32 = 16;

/// `RtCtx` のフィールド番地。
macro_rules! coff {
    ($f:ident) => {
        core::mem::offset_of!(RtCtx, $f) as i32
    };
}

/// ブロック関数の形。
pub type BlockFn = unsafe extern "sysv64" fn(*mut RtCtx);

/// コンパイル済みブロック。`mem` は RX のコード領域。
pub struct Compiled {
    mem: polyisa_host::exec_mem::FinalMem,
    /// chain entry（entry1）のオフセット。0 なら連結非対応のブロック。
    chain_off: u32,
    /// chain entry 経由で入るのに必要なフレームのバイト数。
    req_frame: u32,
}

impl Compiled {
    /// 先頭から実行する。
    ///
    /// # 安全性
    /// `ctx` は有効な `RtCtx` を指す必要がある。生成コードは
    /// `ctx.backend`/`ctx.state` の指す先を読み書きする。
    pub unsafe fn call(&self, ctx: *mut RtCtx) {
        // SAFETY: `mem` は `compile` が置いたこの形の関数。
        let f: BlockFn = unsafe { core::mem::transmute(self.mem.ptr()) };
        // SAFETY: 呼び出し元が ctx とその backend/state の有効性を保証しており、f は sysv64 ABI に従う実行可能コード。
        unsafe { f(ctx) };
    }

    /// chain entry の番地。連結非対応なら `None`。
    /// entry1 は push・rsp 確保・ctx/state の読み込みを飛ばし、
    /// 呼び出し元のフレーム・rbx/rbp を共有して本体に入る。
    #[must_use]
    pub fn chain_addr(&self) -> Option<usize> {
        (self.chain_off != 0).then(|| self.mem.ptr() as usize + self.chain_off as usize)
    }

    /// chain entry が要求するフレームサイズ。
    #[must_use]
    pub fn req_frame(&self) -> u32 {
        self.req_frame
    }

    /// 遅延パッチ: `rx` がこのブロック内のサイト番地なら RW に開けて
    /// `f` にサイト先頭のポインタを渡す（戻すとき RX へ）。
    /// `rx` は生成コードが `lea` で渡すサイト先頭。
    pub fn patch_at(&self, rx: usize, f: impl FnOnce(*mut u8)) -> Option<()> {
        let base = self.mem.ptr() as usize;
        let end = base + self.mem.len();
        if rx < base || rx + crate::ctx::chain_site::LEN > end {
            return None;
        }
        // SAFETY: rx+LEN は検査済みで `f` はサイト内しか触らない約束。
        self.mem.patch(|w| unsafe { f(w.add(rx - base)) })
    }

    /// サイトのデータフィールドを読むだけの検査。RW に開けず RX の
    /// まま読むので、張り替えが不要かの判断に安く使える。
    /// `rx` はサイト先頭、`off` は `chain_site` のオフセット。
    #[must_use]
    pub fn site_read(&self, rx: usize, off: usize) -> Option<u64> {
        let base = self.mem.ptr() as usize;
        let end = base + self.mem.len();
        if rx < base
            || rx + crate::ctx::chain_site::LEN > end
            || off + 8 > crate::ctx::chain_site::LEN
        {
            return None;
        }
        // SAFETY: 範囲は検査済み。RX のまま読むだけなので書き込み窓は
        // 要らない。
        Some(unsafe { ((rx + off) as *const u64).read_unaligned() })
    }
}

/// `Recorded` を機械語にする。実行可能メモリが取れなければ `None`。
/// `chain` が立つとブロックは
/// 共通 ABI（r12-r15 常時退避・chain_sp/chain_frame 公開・Next 出口の
/// hook 呼び出し）で生成され、`chain_addr` が有効になる。
pub fn compile_opts(rec: &Recorded, chain: bool) -> Option<Compiled> {
    // deadstore 解析: emission を伴わない状態遷移の走査でパス 2 の
    // 値レジスタキャッシュを再現し、スロットが一度も読まれない値を
    // 洗い出す（旧来は捨て emission の Gen::build で同じ
    // シミュレーションを回していた）。
    // SAFETY: x86-64 の基本命令 RDTSC は常に利用可能でメモリに触れない。
    let t0 = unsafe { core::arch::x86_64::_rdtsc() };
    let tabs = scan_tables(&rec.ir);
    let deadstore = if std::env::var_os("POLYISA_JIT_NODEADSTORE").is_some() {
        None
    } else {
        let ds = dead_scan(&rec.ir, &tabs);
        if dscheck_enabled() {
            assert_eq!(
                deadstore_by_emission(rec),
                ds,
                "deadstore 解析が emission シミュレーションとずれる (entry={:#x})",
                rec.entry
            );
        }
        Some(ds)
    };
    // SAFETY: x86-64 の基本命令 RDTSC は常に利用可能でメモリに触れない。
    let t1 = unsafe { core::arch::x86_64::_rdtsc() };
    {
        let (ld, st) = memfast_scan(&rec.ir.ops);
        use core::sync::atomic::Ordering::Relaxed as R;
        crate::MEMFAST_BLOCKS.fetch_add(1, R);
        crate::MEMFAST_LD.fetch_add(ld, R);
        crate::MEMFAST_ST.fetch_add(st, R);
    }
    let mut g = Gen::new(rec, tabs, false);
    g.deadstore = deadstore.clone();
    g.e.deadstore = deadstore;
    g.chain = chain;
    if !nofuse_enabled() {
        // SAFETY: x86-64 の基本命令 RDTSC は常に利用可能でメモリに触れない。
        let ft0 = unsafe { core::arch::x86_64::_rdtsc() };
        let (skip, br) = detect_flag_fuse(&rec.ir, &g.uses);
        crate::PROF_FUSE_TICKS.fetch_add(
            // SAFETY: x86-64 の基本命令 RDTSC は常に利用可能でメモリに触れない。
            unsafe { core::arch::x86_64::_rdtsc() } - ft0,
            core::sync::atomic::Ordering::Relaxed,
        );
        g.fuse_skip = skip;
        g.fuse_br = br;
    }
    let code = g.build();
    // SAFETY: x86-64 の基本命令 RDTSC は常に利用可能でメモリに触れない。
    let t2 = unsafe { core::arch::x86_64::_rdtsc() };
    if std::env::var_os("POLYISA_JIT_DUMP_CODE").is_some() {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(format!("/tmp/jitcode-{:x}.bin", rec.entry))
            .unwrap();
        f.write_all(&code).unwrap();
    }
    let mut mem = ExecMem::new(code.len().max(64))?;
    mem.write(&code)?;
    let mem = mem.finalize()?;
    // SAFETY: x86-64 の基本命令 RDTSC は常に利用可能でメモリに触れない。
    let t3 = unsafe { core::arch::x86_64::_rdtsc() };
    crate::PROF_C_PASS1.fetch_add(t1 - t0, core::sync::atomic::Ordering::Relaxed);
    crate::PROF_C_PASS2.fetch_add(t2 - t1, core::sync::atomic::Ordering::Relaxed);
    crate::PROF_C_MEM.fetch_add(t3 - t2, core::sync::atomic::Ordering::Relaxed);
    Some(Compiled {
        mem,
        chain_off: g.chain_off,
        req_frame: g.frame as u32,
    })
}

/// コード生成の状態。
struct Gen<'a> {
    e: Em,
    rec: &'a Recorded,
    /// ((off, w), 固定レジスタ)。番号順に r12.. を割り当てる。
    cache: Vec<((u32, Wid), u8)>,
    /// 固定レジスタに書かれた（戻す必要がある）もの。
    dirty: [bool; 4],
    /// エピローグへ飛ぶジャンプの位置。
    epi: Vec<usize>,
    /// フレームサイズ。
    frame: i32,
    /// 値レジスタキャッシュ。write-through なのでスロットは常に
    /// 正しく、これは読み出しの省略だけに使う。SSA で値は再定義
    /// されないので、レジスタが上書きされない限り有効。
    vreg: Vec<Option<u8>>,
    /// レジスタ→そのレジスタを保持する値の連結リスト頭。
    /// 値に別名（Ext の再利用などで同じレジスタを指す値）が
    /// ありうるので 1 本とは限らない。vclobber を常駐値分だけに
    /// するためのもので、emission 結果には影響しない。
    rhead: [u32; 16],
    /// 値→同じレジスタを保持する次の値（rhead のチェイン）。
    vnext: Vec<u32>,
    /// 定数値の写像。Const op で定義される値は被演算子として
    /// メモリやレジスタを介さず即値で使える。
    kmap: Vec<Option<u128>>,
    /// 値ごとの使用回数。複数回使われる値は永続レジスタに載せる。
    uses: Vec<u32>,
    /// 永続レジスタの round-robin 指針。
    prot: usize,
    /// 値ごとの最終使用位置。
    lastuse: Vec<u32>,
    /// いま生成している op の位置（トップレベル番号）。
    pos: u32,
    /// If 本体のネスト深さ。ネスト内では pos が衝突するので
    /// 破壊的 emission をしない。
    depth: u32,
    /// 破壊的 emission の可否（POLYISA_JIT_NODESTRUCT で off）。
    destruct: bool,
    /// 記録: スロットが読まれた値（キャッシュミス・メモリ被演算子・
    /// 非 aware 経路の読み出し）。`track` のときだけ確保する。
    slotread: Vec<bool>,
    /// 静的エスケープ解析: aware な Bin の被演算子以外で使われる値。
    /// エスケープした値はスロットが通信路なのでストアを消せない。
    escaped: Vec<bool>,
    /// clobber を `rhead` ではなく `vreg` 全走査で行う。
    /// deadstore 計画の照合用オラクル（`deadstore_by_emission`）が
    /// `Sim` の連結リストとは別実装として意味論を交差検査する
    /// ためのもの。普通の生成経路では false。
    naive: bool,
    /// `dead_scan` の除去計画。立っている値のストアを消す。
    deadstore: Option<Vec<bool>>,
    /// 機械連結対応の共通 ABI で生成するか。立つと push/pop が
    /// 常に 6 個、epilogue は chain_sp 復元、Next 出口は hook 呼び出し。
    chain: bool,
    /// chain entry（entry1）のオフセット。0=連結非対応。
    chain_off: u32,
    /// 末端 If の方向別サイト化: Some((taken_pc, fall_pc))。
    /// 両方向の pc が静的既知のとき、ctrl スロットを介さずに
    /// 腕ごとの遅延パッチサイトを立てる。
    tail2: Option<(u64, u64)>,
    /// FlagsX86→抽出連鎖→分岐 の融合計画。`fuse_skip` が立つ位置の
    /// op（抽出連鎖の純粋 op）は発行しない。`fuse_br[pos]` が
    /// `Some` なら If/Branch を host flag-set + jcc にする。
    fuse_skip: Vec<bool>,
    fuse_br: Vec<Option<FusedBr>>,
}

/// エミッタ。
struct Em {
    c: Vec<u8>,
    /// デッドストア除去の計画（パス 2 のみ）。値 id で索引し、
    /// true ならその値のスロットへのストアを省略する。
    /// キャッシュ登録は残るのでレジスタ経由の使用は動く。
    deadstore: Option<Vec<bool>>,
}

impl Em {
    fn new() -> Self {
        Self {
            c: Vec::with_capacity(512),
            deadstore: None,
        }
    }
    fn u8(&mut self, v: u8) {
        self.c.push(v);
    }
    fn i32(&mut self, v: i32) {
        self.c.extend(v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.c.extend(v.to_le_bytes());
    }
    fn pos(&self) -> usize {
        self.c.len()
    }
    /// `pos` の rel32 を現在位置へ向かせる。
    fn patch(&mut self, pos: usize) {
        let rel = self.c.len() - pos - 4;
        self.c[pos..pos + 4].copy_from_slice(&(rel as i32).to_le_bytes());
    }
    /// `pos` の rel32 を `target` の位置へ向かせる。
    fn patch_to(&mut self, pos: usize, target: usize) {
        let rel = target as isize - pos as isize - 4;
        self.c[pos..pos + 4].copy_from_slice(&(rel as i32).to_le_bytes());
    }

    /// REX。`r` は reg フィールド、`m` は r/m フィールドの拡張。
    fn rex(&mut self, w: bool, r: u8, m: u8) {
        let v = 0x40 | ((w as u8) << 3) | (((r >> 3) & 1) << 2) | ((m >> 3) & 1);
        if v != 0x40 {
            self.u8(v);
        }
    }

    /// `[base + off]` の modrm(+sib)+disp。reg フィールドは `reg`。
    fn rm_mem(&mut self, reg: u8, base: u8, off: i32) {
        let mdo = if off == 0 && base != RBP {
            0u8
        } else if (-128..128).contains(&off) {
            1
        } else {
            2
        };
        let sib = base & 7 == 4;
        self.u8(mdo << 6 | (reg & 7) << 3 | if sib { 4 } else { base & 7 });
        if sib {
            // scale=0, index=100 (なし), base
            self.u8(0x20 | (base & 7));
        }
        match mdo {
            1 => self.u8(off as u8),
            2 => self.i32(off),
            _ => {}
        }
    }

    // ---- 基本の転送 ----

    /// `mov r64, imm64`。
    fn mov_ri(&mut self, r: u8, v: u64) {
        self.rex(true, 0, r);
        self.u8(0xB8 | (r & 7));
        self.u64(v);
    }
    /// `mov r64, r64`。
    fn mov_rr(&mut self, d: u8, s: u8) {
        self.rex(true, s, d);
        self.u8(0x89);
        self.u8(0xC0 | (s & 7) << 3 | (d & 7));
    }
    /// 32 ビットの mov。上位 32 ビットはゼロに正準化される。
    fn mov_rr32(&mut self, d: u8, s: u8) {
        self.rex(false, s, d);
        self.u8(0x89);
        self.u8(0xC0 | (s & 7) << 3 | (d & 7));
    }
    /// `mov r64, [base+off]`。
    fn mov_rm(&mut self, r: u8, base: u8, off: i32) {
        self.rex(true, r, base);
        self.u8(0x8B);
        self.rm_mem(r, base, off);
    }
    /// `mov [base+off], r64`。
    fn mov_mr(&mut self, base: u8, off: i32, r: u8) {
        self.rex(true, r, base);
        self.u8(0x89);
        self.rm_mem(r, base, off);
    }
    /// `mov r32, [base+off]`（上位は 0）。
    fn mov_rm32(&mut self, r: u8, base: u8, off: i32) {
        self.rex(false, r, base);
        self.u8(0x8B);
        self.rm_mem(r, base, off);
    }
    /// `mov [base+off], r32`。
    fn mov_mr32(&mut self, base: u8, off: i32, r: u8) {
        self.rex(false, r, base);
        self.u8(0x89);
        self.rm_mem(r, base, off);
    }
    /// `mov [base+off], r8`。sil/dil/spl/bpl（r>=4）は REX 必須。
    fn mov_mr8(&mut self, base: u8, off: i32, r: u8) {
        self.rex_b(r, base);
        self.u8(0x88);
        self.rm_mem(r, base, off);
    }
    /// `mov [base+off], r16`。
    fn mov_mr16(&mut self, base: u8, off: i32, r: u8) {
        self.u8(0x66);
        self.rex(false, r, base);
        self.u8(0x89);
        self.rm_mem(r, base, off);
    }
    fn movzx8(&mut self, r: u8, base: u8, off: i32) {
        self.rex(false, r, base);
        self.u8(0x0F);
        self.u8(0xB6);
        self.rm_mem(r, base, off);
    }
    fn movzx16(&mut self, r: u8, base: u8, off: i32) {
        self.rex(false, r, base);
        self.u8(0x0F);
        self.u8(0xB7);
        self.rm_mem(r, base, off);
    }
    fn movsx8(&mut self, r: u8, base: u8, off: i32) {
        // REX.W が要る: なしだと movsx r32,m8 になり上位 32 ビットが
        // 0 で埋まる。値は 64 ビット正規化の契約なので符号拡張は
        // 常に 64 ビットまで伸ばす。
        self.rex(true, r, base);
        self.u8(0x0F);
        self.u8(0xBE);
        self.rm_mem(r, base, off);
    }
    fn movsx16(&mut self, r: u8, base: u8, off: i32) {
        // movsx8 と同じく REX.W が要る。
        self.rex(true, r, base);
        self.u8(0x0F);
        self.u8(0xBF);
        self.rm_mem(r, base, off);
    }
    fn movsxd(&mut self, r: u8, base: u8, off: i32) {
        self.rex(true, r, base);
        self.u8(0x63);
        self.rm_mem(r, base, off);
    }
    /// `mov [base+off], r8`。sil/dil/spl/bpl（r>=4）は REX 必須。
    fn st8(&mut self, base: u8, off: i32, r: u8) {
        self.rex_b(r, base);
        self.u8(0x88);
        self.rm_mem(r, base, off);
    }
    /// `mov [base+off], r16`。
    fn st16(&mut self, base: u8, off: i32, r: u8) {
        self.u8(0x66);
        self.rex(false, r, base);
        self.u8(0x89);
        self.rm_mem(r, base, off);
    }
    /// `mov qword [base+off], imm32`（符号拡張される）。
    fn st_imm32(&mut self, base: u8, off: i32, v: i32) {
        self.rex(true, 0, base);
        self.u8(0xC7);
        self.rm_mem(0, base, off);
        self.i32(v);
    }
    /// `lea r64, [base+off]`。
    fn lea(&mut self, r: u8, base: u8, off: i32) {
        self.rex(true, r, base);
        self.u8(0x8D);
        self.rm_mem(r, base, off);
    }

    /// 幅 `w` の値を `[base+off]` から `r` へ読む（`signed` で符号拡張）。
    fn load(&mut self, r: u8, base: u8, off: i32, w: Wid, signed: bool) {
        match (w.bytes(), signed) {
            (1, true) => self.movsx8(r, base, off),
            (1, false) => self.movzx8(r, base, off),
            (2, true) => self.movsx16(r, base, off),
            (2, false) => self.movzx16(r, base, off),
            (4, true) => self.movsxd(r, base, off),
            (4, false) => self.mov_rm32(r, base, off),
            _ => self.mov_rm(r, base, off),
        }
    }
    /// `r` の値を幅 `w` で `[base+off]` へ書く。
    fn store(&mut self, base: u8, off: i32, r: u8, w: Wid) {
        match w.bytes() {
            1 => self.st8(base, off, r),
            2 => self.st16(base, off, r),
            4 => self.mov_mr32(base, off, r),
            _ => self.mov_mr(base, off, r),
        }
    }

    // ---- 演算・分岐 ----

    /// `add/sub/and/or/xor r64, [base+off]`。
    fn alu_rm(&mut self, opcode: u8, r: u8, base: u8, off: i32) {
        self.rex(true, r, base);
        self.u8(opcode);
        self.rm_mem(r, base, off);
    }
    /// `not r64`。
    fn not_r(&mut self, r: u8) {
        self.rex(true, 2, r);
        self.u8(0xF7);
        self.u8(0xC0 | 2 << 3 | (r & 7));
    }
    /// `cmp r64, imm32`。
    fn cmp_ri(&mut self, r: u8, v: i32) {
        self.rex(true, 7, r);
        self.u8(0x81);
        self.u8(0xC0 | 7 << 3 | (r & 7));
        self.i32(v);
    }
    /// `cmp byte [base+off], 0`。
    fn cmp8_m(&mut self, base: u8, off: i32) {
        self.u8(0x80);
        self.rm_mem(7, base, off);
        self.u8(0);
    }
    /// `cmp r64, r64`。
    fn cmp_rr(&mut self, a: u8, b: u8) {
        self.rex(true, b, a);
        self.u8(0x39);
        self.u8(0xC0 | (b & 7) << 3 | (a & 7));
    }
    /// 幅正確な cmp。a - b の旗を立てる。wide=false なら 32 ビット。
    /// 上位ビットを見ないので被演算子の正準形を仮定しない。
    fn cmp_rr_w(&mut self, wide: bool, a: u8, b: u8) {
        self.rex(wide, b, a);
        self.u8(0x39);
        self.u8(0xC0 | (b & 7) << 3 | (a & 7));
    }
    /// 幅正確な cmp r, imm32。wide=false なら 32 ビットで、
    /// 定数はゲスト幅の生ビットをそのまま入れればよい。
    fn cmp_ri_w(&mut self, wide: bool, a: u8, imm: i32) {
        self.rex(wide, 0, a);
        self.u8(0x81);
        self.u8(0xC0 | 7 << 3 | (a & 7));
        self.i32(imm);
    }
    /// byte レジスタアクセス用の REX。sil/dil/spl/bpl（index 4-7）は
    /// REX なしだと ah/ch/dh/bh を意味するので、index 4 以上では
    /// ビットが立っていなくても REX を出す。
    fn rex_b(&mut self, r: u8, m: u8) {
        let v = 0x40 | (((r >> 3) & 1) << 2) | ((m >> 3) & 1);
        if v != 0x40 || r >= 4 || m >= 4 {
            self.u8(v);
        }
    }
    /// setcc を任意レジスタの下位バイトへ。上位は変えないので、
    /// 正準化が要るなら事前に xor でゼロしておくこと。
    fn setcc_rb(&mut self, cc: u8, r: u8) {
        self.rex_b(0, r);
        self.u8(0x0F);
        self.u8(0x90 | cc);
        self.u8(0xC0 | (r & 7));
    }
    /// バイト test r,r。条件値の判定用（!= 0）。
    fn test8_rr(&mut self, r: u8) {
        self.rex_b(r, r);
        self.u8(0x84);
        self.u8(0xC0 | (r & 7) << 3 | (r & 7));
    }
    /// 幅正確な cmovcc d, s。wide=false の 32 ビット形は
    /// 上位 32 ビットをクリアするので W32 の正準化にもなる。
    fn cmovcc_w(&mut self, wide: bool, cc: u8, d: u8, s: u8) {
        self.rex(wide, d, s);
        self.u8(0x0F);
        self.u8(0x40 | cc);
        self.u8(0xC0 | (d & 7) << 3 | (s & 7));
    }
    /// `mul r/m`（F7 /4、符号なし rdx:rax = rax * src）。
    fn mul1_rm(&mut self, wide: bool, base: u8, off: i32) {
        self.rex(wide, 4, base);
        self.u8(0xF7);
        self.rm_mem(4, base, off);
    }
    /// `imul r/m`（F7 /5 の 1 被演算子形、符号あり rdx:rax = rax * src）。
    fn imul1_rm(&mut self, wide: bool, base: u8, off: i32) {
        self.rex(wide, 5, base);
        self.u8(0xF7);
        self.rm_mem(5, base, off);
    }
    /// `div r/m`（F7 /6、符号なし rdx:rax / src → 商 rax・剰余 rdx）。
    fn div1_rm(&mut self, wide: bool, base: u8, off: i32) {
        self.rex(wide, 6, base);
        self.u8(0xF7);
        self.rm_mem(6, base, off);
    }
    /// `idiv r/m`（F7 /7、符号あり）。
    fn idiv1_rm(&mut self, wide: bool, base: u8, off: i32) {
        self.rex(wide, 7, base);
        self.u8(0xF7);
        self.rm_mem(7, base, off);
    }
    /// `neg r/m`（F7 /3）。wide=false なら 32 ビットで上位は 0 に正準化。
    fn neg_r(&mut self, wide: bool, r: u8) {
        self.rex(wide, 3, r);
        self.u8(0xF7);
        self.u8(0xC0 | 3 << 3 | (r & 7));
    }
    /// `cqo`/`cdq`（rdx:rax への符号拡張。wide=false なら cdq）。
    fn cqo(&mut self, wide: bool) {
        if wide {
            self.u8(0x48);
        }
        self.u8(0x99);
    }
    /// `imul r64, [base+off]`。
    fn imul_rm(&mut self, r: u8, base: u8, off: i32) {
        self.rex(true, r, base);
        self.u8(0x0F);
        self.u8(0xAF);
        self.rm_mem(r, base, off);
    }
    /// `shr r64, imm8`。
    fn shr_ri(&mut self, r: u8, v: u8) {
        self.rex(true, 5, r);
        self.u8(0xC1);
        self.u8(0xC0 | 5 << 3 | (r & 7));
        self.u8(v);
    }
    /// `shl r64, imm8`。
    fn shl_ri(&mut self, r: u8, v: u8) {
        self.rex(true, 4, r);
        self.u8(0xC1);
        self.u8(0xC0 | 4 << 3 | (r & 7));
        self.u8(v);
    }
    /// `and r64, imm32`。
    fn and_ri(&mut self, r: u8, v: i32) {
        self.rex(true, 4, r);
        self.u8(0x81);
        self.u8(0xC0 | 4 << 3 | (r & 7));
        self.i32(v);
    }
    /// `test byte [base+off], imm8`。
    fn test8_mi(&mut self, base: u8, off: i32, v: u8) {
        self.u8(0xF6);
        self.rm_mem(0, base, off);
        self.u8(v);
    }
    /// `shl/shr/sar r64, cl`。`kind` は 4/5/7。
    fn shift_cl(&mut self, kind: u8, r: u8) {
        self.rex(true, kind, r);
        self.u8(0xD3);
        self.u8(0xC0 | (kind & 7) << 3 | (r & 7));
    }
    /// `shld d, s, cl` / `shrd d, s, cl`。d を s のビットで埋めながら
    /// cl だけずらす。128 ビットシフトの構成要素。
    fn shd_cl(&mut self, right: bool, d: u8, s: u8) {
        self.rex(true, s, d);
        self.u8(0x0F);
        self.u8(if right { 0xAD } else { 0xA5 });
        self.u8(0xC0 | (s & 7) << 3 | (d & 7));
    }
    /// `sar r64, imm8`。
    fn sar_ri(&mut self, r: u8, v: u8) {
        self.rex(true, 7, r);
        self.u8(0xC1);
        self.u8(0xC0 | 7 << 3 | (r & 7));
        self.u8(v);
    }
    /// `setcc al`（`cc` は 0..=0xf）。
    fn setcc_al(&mut self, cc: u8) {
        self.u8(0x0F);
        self.u8(0x90 | cc);
        self.u8(0xC0);
    }
    /// `cmovcc r64, r64`。
    fn cmovcc(&mut self, cc: u8, d: u8, s: u8) {
        self.rex(true, d, s);
        self.u8(0x0F);
        self.u8(0x40 | cc);
        self.u8(0xC0 | (d & 7) << 3 | (s & 7));
    }
    /// `jcc rel32`（`cc` は 0..=0xf）。位置を返す。
    fn jcc(&mut self, cc: u8) -> usize {
        self.u8(0x0F);
        self.u8(0x80 | cc);
        let p = self.pos();
        self.i32(0);
        p
    }
    /// `jmp rel32`。位置を返す。
    fn jmp(&mut self) -> usize {
        self.u8(0xE9);
        let p = self.pos();
        self.i32(0);
        p
    }
    /// `jmp rax`。
    fn jmp_rax(&mut self) {
        self.u8(0xFF);
        self.u8(0xE0);
    }
    /// `call rax`。
    fn call_rax(&mut self) {
        self.u8(0xFF);
        self.u8(0xD0);
    }
    /// `cmp r64, [rip+rel32]`。rel32 の位置を返す。
    fn cmp_rip(&mut self, r: u8) -> usize {
        self.rex(true, r, 0);
        self.u8(0x3B);
        self.u8((r & 7) << 3 | 5);
        let p = self.pos();
        self.i32(0);
        p
    }
    /// `lea r, [rip+rel32]`。rel32 の位置を返す。
    fn lea_rip(&mut self, r: u8) -> usize {
        self.rex(true, r, 0);
        self.u8(0x8D);
        self.u8((r & 7) << 3 | 5);
        let p = self.pos();
        self.i32(0);
        p
    }
    /// `jmp qword [rip+rel32]`（絶対番地の間接 jmp）。rel32 の位置を返す。
    fn jmp_rip(&mut self) -> usize {
        self.u8(0xFF);
        self.u8(0x25);
        let p = self.pos();
        self.i32(0);
        p
    }
    /// disp32 固定の `[base+off]` modrm+disp（patch site で命令長を
    /// フィールド番地に依らず固定するため）。
    fn rm_mem32(&mut self, reg: u8, base: u8, off: i32) {
        self.u8(2 << 6 | (reg & 7) << 3 | if base & 7 == 4 { 4 } else { base & 7 });
        if base & 7 == 4 {
            self.u8(0x20 | (base & 7));
        }
        self.i32(off);
    }
    /// `mov r64, [base+off]`（disp32 固定）。
    fn mov_rm32d(&mut self, r: u8, base: u8, off: i32) {
        self.rex(true, r, base);
        self.u8(0x8B);
        self.rm_mem32(r, base, off);
    }
    /// `add/sub/and/or/xor r64, [base+off]`（disp32 固定）。
    fn alu_rm32d(&mut self, opcode: u8, r: u8, base: u8, off: i32) {
        self.rex(true, r, base);
        self.u8(opcode);
        self.rm_mem32(r, base, off);
    }
    /// `cmp byte [base+off], 0`（disp32 固定）。
    fn cmp8_m32(&mut self, base: u8, off: i32) {
        self.u8(0x80);
        self.rm_mem32(7, base, off);
        self.u8(0);
    }
    /// `add qword [base+off], imm32`（disp32 固定）。imm32 の位置を返す。
    fn add_mi32(&mut self, base: u8, off: i32, v: i32) -> usize {
        self.rex(true, 0, base);
        self.u8(0x81);
        self.rm_mem32(0, base, off);
        let p = self.pos();
        self.i32(v);
        p
    }
    /// `test r64, r64`。
    fn test_rr(&mut self, a: u8, b: u8) {
        self.rex(true, b, a);
        self.u8(0x85);
        self.u8(0xC0 | (b & 7) << 3 | (a & 7));
    }
    /// `xor r64, r64`。
    fn xor_rr(&mut self, a: u8, b: u8) {
        self.rex(true, b, a);
        self.u8(0x31);
        self.u8(0xC0 | (b & 7) << 3 | (a & 7));
    }
    /// `add/sub/and/or/xor r64, imm32`（81 /r — sub 拡張は opcode 依存）。
    /// `opcode` は 03 系の値で、対応する /r 拡張番号に写す。
    fn alu_ri(&mut self, opcode: u8, d: u8, v: i32) {
        let subop = match opcode {
            0x03 => 0, // add
            0x0B => 1, // or
            0x23 => 4, // and
            0x2B => 5, // sub
            0x33 => 6, // xor
            _ => unreachable!(),
        };
        self.rex(true, subop, d);
        self.u8(0x81);
        self.u8(0xC0 | subop << 3 | (d & 7));
        self.i32(v);
    }

    /// `add/sub r, [base+off]`。`wide` で REX.W、さもなくば 32 ビット。
    /// opcode は add=0x03・sub=0x2B。
    fn alu_rm_w(&mut self, wide: bool, opcode: u8, r: u8, base: u8, off: i32) {
        // wide でなくても r8+ や高い base を使うときは REX が要る。
        // さもないと reg フィールドが 3 ビットに潰れて違うレジスタを
        // 演算してしまう（32 ビット演算でも REX.R/B は必要）。
        if wide {
            self.rex(true, r, base);
        } else if r >= 8 || base >= 8 {
            self.rex(false, r, base);
        }
        self.u8(opcode);
        self.rm_mem(r, base, off);
    }
    /// `add/sub/and/or/xor r, r`（wide で 64、さもなくば 32 ビット）。
    /// 03 系 opcode（reg がデスト）。
    fn alu_rr_w(&mut self, wide: bool, opcode: u8, d: u8, s: u8) {
        if wide {
            self.rex(true, d, s);
        } else if d >= 8 || s >= 8 {
            self.rex(false, d, s);
        }
        self.u8(opcode);
        self.u8(0xC0 | (d & 7) << 3 | (s & 7));
    }
    /// `add/sub/and/or/xor r32, imm32`。
    fn alu_ri32(&mut self, opcode: u8, d: u8, v: i32) {
        let subop = match opcode {
            0x03 => 0,
            0x0B => 1,
            0x23 => 4,
            0x2B => 5,
            0x33 => 6,
            _ => unreachable!(),
        };
        if d >= 8 {
            self.rex(false, subop, d);
        }
        self.u8(0x81);
        self.u8(0xC0 | subop << 3 | (d & 7));
        self.i32(v);
    }
    /// `test r, r`（wide/32 ビット）。
    fn test_rr_w(&mut self, wide: bool, r: u8) {
        if wide {
            self.rex(true, r, r);
        }
        self.u8(0x85);
        self.u8(0xC0 | (r & 7) << 3 | (r & 7));
    }
    /// `lahf`。ah に SF:ZF:0:AF:0:PF:1:CF を読む。
    fn lahf(&mut self) {
        self.u8(0x9F);
    }
    /// `setcc r8`（下位バイトレジスタのみ）。
    fn setcc_r(&mut self, cc: u8, r: u8) {
        self.u8(0x0F);
        self.u8(0x90 | cc);
        self.u8(0xC0 | (r & 7));
    }
    /// `movzx r32, r8`（下位レジスタのみ・REX なし）。
    fn movzx_r32_r8(&mut self, d: u8, s: u8) {
        self.rex_b(d, s);
        self.u8(0x0F);
        self.u8(0xB6);
        self.u8(0xC0 | (d & 7) << 3 | (s & 7));
    }
    /// `movzx eax, ah` — 上位バイト専用の特別形。
    fn movzx_eax_ah(&mut self) {
        self.u8(0x0F);
        self.u8(0xB6);
        self.u8(0xC4);
    }
    /// `shl r32, imm8`。
    fn shl_ri32(&mut self, r: u8, v: u8) {
        self.u8(0xC1);
        self.u8(0xC0 | 4 << 3 | (r & 7));
        self.u8(v);
    }
    /// `and r32, imm32`。
    fn and_ri32(&mut self, r: u8, v: i32) {
        self.u8(0x81);
        self.u8(0xC0 | 4 << 3 | (r & 7));
        self.i32(v);
    }
    /// `or r32, r32`。
    fn or_rr32(&mut self, a: u8, b: u8) {
        self.u8(0x09);
        self.u8(0xC0 | (b & 7) << 3 | (a & 7));
    }
    fn push(&mut self, r: u8) {
        if r >= 8 {
            self.u8(0x41);
        }
        self.u8(0x50 | (r & 7));
    }
    fn pop(&mut self, r: u8) {
        if r >= 8 {
            self.u8(0x41);
        }
        self.u8(0x58 | (r & 7));
    }
    fn ret(&mut self) {
        self.u8(0xC3);
    }

    // ---- 値スロット ----

    /// 値を `r` に読む（`W1`/`W8`..`W64`、0 拡張）。
    fn vload(&mut self, r: u8, id: Id, w: Wid) {
        self.load(r, RSP, slot(id), w, false);
    }
    /// 値を符号拡張して読む。
    fn vsload(&mut self, r: u8, id: Id, w: Wid) {
        self.load(r, RSP, slot(id), w, true);
    }
    /// `r` をスロットへ書く。
    fn vstore(&mut self, id: Id, r: u8, w: Wid) {
        if self
            .deadstore
            .as_ref()
            .is_some_and(|ds| ds.get(id as usize).copied().unwrap_or(false))
        {
            return;
        }
        self.store(RSP, slot(id), r, w);
    }
    /// `c` の値（バイト）を 0 と比べる。
    fn test_cond(&mut self, c: Id) {
        self.cmp8_m(RSP, slot(c));
    }
}

/// 値の使用回数を数える（remap_ref の写し — opt.rs は private）。
fn count_uses(i: &Inst, uses: &mut Vec<u32>) {
    let mut bump = |id: Id| {
        if (id as usize) < uses.len() {
            uses[id as usize] += 1;
        }
    };
    match i {
        Inst::Const { .. } | Inst::Get { .. } | Inst::Exit { .. } | Inst::Unimpl { .. } => {}
        Inst::Set { v, .. } => bump(*v),
        Inst::GetIx { ix, .. } => bump(*ix),
        Inst::SetIx { ix, v, .. } => {
            bump(*ix);
            bump(*v);
        }
        Inst::Un { a, .. } => bump(*a),
        Inst::Bin { a, b, .. } | Inst::Cmp { a, b, .. } | Inst::FpCmp { a, b, .. } => {
            bump(*a);
            bump(*b);
        }
        Inst::Tri { a, b, c, .. } | Inst::Adc { a, b, c, .. } => {
            bump(*a);
            bump(*b);
            bump(*c);
        }
        Inst::Sel { c, t, f, .. } => {
            bump(*c);
            bump(*t);
            bump(*f);
        }
        Inst::FlagsX86 { x, y, v, .. } => {
            bump(*x);
            bump(*y);
            bump(*v);
        }
        Inst::Ext { a, .. } | Inst::Cvt { a, .. } => bump(*a),
        Inst::Load { addr, .. } | Inst::Probe { addr, .. } | Inst::LdRes { addr, .. } => {
            bump(*addr)
        }
        Inst::Store { addr, v, .. } | Inst::StCond { addr, v, .. } => {
            bump(*addr);
            bump(*v);
        }
        Inst::Cmpx { addr, old, new, .. } => {
            bump(*addr);
            bump(*old);
            bump(*new);
        }
        Inst::If { c, t, f } => {
            bump(*c);
            for x in t.iter().chain(f.iter()) {
                count_uses(x, uses);
            }
        }
        Inst::Jump { v } | Inst::Branch { c: v, .. } => bump(*v),
        Inst::Hint { v, .. } => bump(*v),
    }
}

/// op の使う値を全部集める（If のネスト内も潰して含める）。
fn collect_uses(i: &Inst, out: &mut Vec<Id>) {
    match i {
        Inst::Const { .. } | Inst::Get { .. } | Inst::Exit { .. } | Inst::Unimpl { .. } => {}
        Inst::Set { v, .. } => out.push(*v),
        Inst::GetIx { ix, .. } => out.push(*ix),
        Inst::SetIx { ix, v, .. } => {
            out.push(*ix);
            out.push(*v);
        }
        Inst::Un { a, .. } => out.push(*a),
        Inst::Bin { a, b, .. } | Inst::Cmp { a, b, .. } | Inst::FpCmp { a, b, .. } => {
            out.push(*a);
            out.push(*b);
        }
        Inst::Tri { a, b, c, .. } | Inst::Adc { a, b, c, .. } => {
            out.push(*a);
            out.push(*b);
            out.push(*c);
        }
        Inst::Sel { c, t, f, .. } => {
            out.push(*c);
            out.push(*t);
            out.push(*f);
        }
        Inst::FlagsX86 { x, y, v, .. } => {
            out.push(*x);
            out.push(*y);
            out.push(*v);
        }
        Inst::Ext { a, .. } | Inst::Cvt { a, .. } => out.push(*a),
        Inst::Load { addr, .. } | Inst::Probe { addr, .. } | Inst::LdRes { addr, .. } => {
            out.push(*addr)
        }
        Inst::Store { addr, v, .. } | Inst::StCond { addr, v, .. } => {
            out.push(*addr);
            out.push(*v);
        }
        Inst::Cmpx { addr, old, new, .. } => {
            out.push(*addr);
            out.push(*old);
            out.push(*new);
        }
        Inst::If { c, t, f } => {
            out.push(*c);
            for x in t.iter().chain(f.iter()) {
                collect_uses(x, out);
            }
        }
        Inst::Jump { v } | Inst::Branch { c: v, .. } => out.push(*v),
        Inst::Hint { v, .. } => out.push(*v),
    }
}

/// 値ごとの最終使用位置（トップレベルの op 番号）。If 内での使用は
/// その If の位置に潰す（保守的 — 延びるぶんには壊さないだけ）。
fn compute_lastuse(ir: &polyisa_ir::Ir) -> Vec<u32> {
    let n = ir.wids.len();
    let mut last = vec![0u32; n];
    let mut tmp = Vec::new();
    for (pos, i) in ir.ops.iter().enumerate() {
        collect_uses(i, &mut tmp);
        for &u in &tmp {
            if (u as usize) < n {
                last[u as usize] = pos as u32;
            }
        }
        tmp.clear();
    }
    last
}

/// 静的エスケープ解析。aware な Bin（Add/Sub/And/Or/Xor の W32/W64）
/// の被演算子としてだけ使われる値はスロットを介さずに済む可能性が
/// ある。それ以外の使用（Cmp/Sel/シフト/rt_call/Set/test_cond 等）は
/// すべてスロットを通信路にするので escape とみなす。
fn scan_escape(ir: &polyisa_ir::Ir) -> Vec<bool> {
    let mut esc = vec![false; ir.wids.len()];
    let mut tmp = Vec::new();
    fn aware(i: &Inst) -> bool {
        match i {
            Inst::Bin {
                op: BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor,
                w: Wid::W32 | Wid::W64,
                ..
            } => true,
            // Cmp/Sel は aware emission がレジスタから読み、
            // スロットを読む fallback でも slotread を立てる。
            Inst::Cmp {
                w: Wid::W32 | Wid::W64,
                ..
            }
            | Inst::Sel {
                w: Wid::W32 | Wid::W64,
                ..
            } => true,
            // 非 W128 の Set も cload 経由。W128 はスロット直読み。
            Inst::Set { w, .. } => *w != Wid::W128,
            _ => false,
        }
    }
    fn walk(i: &Inst, esc: &mut [bool], tmp: &mut Vec<Id>) {
        if aware(i) {
            return;
        }
        if let Inst::If { c: _, t, f } = i {
            // 条件は gtest_cond が読む。キャッシュミスでは slotread が
            // 立つので escape しなくてよい。
            for x in t.iter().chain(f.iter()) {
                walk(x, esc, tmp);
            }
            return;
        }
        collect_uses(i, tmp);
        for &u in tmp.iter() {
            if (u as usize) < esc.len() {
                esc[u as usize] = true;
            }
        }
        tmp.clear();
    }
    for i in ir.ops.iter() {
        walk(i, &mut esc, &mut tmp);
    }
    esc
}

/// この op の emission が rt_call（ヘルパー）を通るか。
/// 通るものは全スクラッチレジスタを壊す。inline になるのは
/// W128 でない整数の算術・シフト・乗算と Not だけ。
fn op_has_rt_call(i: &Inst) -> bool {
    match i {
        Inst::Cmp { w, .. } | Inst::Sel { w, .. } => *w == Wid::W128,
        Inst::Ext { to, .. } => *to == Wid::W128,
        Inst::Un { op, w, .. } => *op != UnOp::Not || *w == Wid::W128,
        Inst::Bin { op, w, .. } => {
            *w == Wid::W128
                || !matches!(
                    op,
                    BinOp::Add
                        | BinOp::Sub
                        | BinOp::And
                        | BinOp::Or
                        | BinOp::Xor
                        | BinOp::Mul
                        | BinOp::Shl
                        | BinOp::ShrL
                        | BinOp::ShrA
                )
        }
        Inst::Const { .. }
        | Inst::Get { .. }
        | Inst::Set { .. }
        | Inst::FlagsX86 { .. }
        | Inst::Jump { .. }
        | Inst::Branch { .. }
        | Inst::Exit { .. }
        | Inst::Unimpl { .. }
        | Inst::Hint { .. } => false,
        // If は本体の emission に再帰し、中で何でも起こり得る。
        Inst::If { .. } => true,
        _ => true,
    }
}

/// 値スロットの番地。
fn slot(id: Id) -> i32 {
    VALS + id as i32 * 16
}

/// 遷移先 pc の材料。`Slot` は [rsp+0] の合流 ctrl、`Imm` は
/// 静的既知の値（末端 If の方向別サイト）。
#[derive(Clone, Copy)]
enum CtrlSrc {
    Slot,
    Imm(u64),
}

/// `POLYISA_JIT_NOCHAIN2`: 末端 If の方向別サイト化を止める
/// （全ブロックが合流点 ctrl を読む単一サイトに戻る）。
pub(crate) fn chain2_enabled() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_JIT_NOCHAIN2").is_none())
}

/// `POLYISA_JIT_NORAN`: サイトの `chain_ran` RMW を発行しない。
/// 統計専用のカウンタなので `mc_ran`/`avg_len` は hook 分だけを
/// 数えるようになる（機能を殺す診断用の殺しスイッチではない）。
pub(crate) fn ran_stats_enabled() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_JIT_NORAN").is_none())
}

/// 腕の末尾の `Jump` を取り除く（方向別サイトが pc を即値で担う
/// ので [rsp+0] への書き戻し自体が不要になる）。
fn strip_jump(ops: &[Inst]) -> &[Inst] {
    match ops.last() {
        Some(Inst::Jump { .. }) => &ops[..ops.len() - 1],
        _ => ops,
    }
}

/// `If` の腕の出口 pc: 末尾が `Jump{konst}` ならその定数、ctrl を
/// 書かない腕は上位（= `fall`）を継ぐ。それ以外は静的に決まらない。
fn arm_pc(ops: &[Inst], kmap: &[Option<u128>], wids: &[Wid], fall: u64) -> Option<u64> {
    match ops.last() {
        Some(Inst::Jump { v }) => {
            let w = *wids.get(*v as usize)?;
            if w == Wid::W128 {
                return None;
            }
            // `Jump` の引数の定義は SSA の支配関係上、(a) `If` より前の
            // 上位 op（`kmap` がカバー）か (b) 同じ腕内の先行 op のみ。
            // x86 sem は前者、腕内に Const を置く構成もあるので両方見る。
            let k = kmap.get(*v as usize).copied().flatten().or_else(|| {
                ops[..ops.len() - 1].iter().find_map(|i| match i {
                    Inst::Const { d, v: k, .. } if *d == *v => Some(*k),
                    _ => None,
                })
            })?;
            Some((k & w.mask()) as u64)
        }
        _ if !ops.iter().any(Inst::has_flow) => Some(fall),
        _ => None,
    }
}

/// ブロック末尾が「両方向の pc が静的既知の条件分岐」なら
/// (taken_pc, fall_pc) を返す。方向別に遅延パッチサイトを 2 本
/// 立て、第2方向も直跳び hit にするための判定。末端 If 以外に
/// ctrl を書く op が残っていると合流値が不確定になるので対象外
/// （各腕が末尾 `Jump{konst}` で上書きする分には腕内の中間的な
/// Jump は許す）。
fn two_site_pcs(rec: &Recorded, kmap: &[Option<u128>]) -> Option<(u64, u64)> {
    let ops = &rec.ir.ops;
    let Some(Inst::If { t, f, .. }) = ops.last() else {
        return None;
    };
    if ops[..ops.len() - 1].iter().any(Inst::has_flow) {
        return None;
    }
    let tp = arm_pc(t, kmap, &rec.ir.wids, rec.fall)?;
    let fp = arm_pc(f, kmap, &rec.ir.wids, rec.fall)?;
    // 両方向が同じ pc なら方向別にする意味がなく、サイト 1 本のままが得。
    (tp != fp).then_some((tp, fp))
}

/// `rt_call` の引数。
#[derive(Clone, Copy)]
enum Arg {
    /// 定数。
    Imm(u64),
    /// 値スロットの番地。
    Ptr(Id),
    /// 値スロットの `u64` の値。
    Val(Id),
    /// 値スロットの `u8` の値。
    Val8(Id),
    /// スクラッチ領域の番地。
    Scratch,
}

/// 前計算表。deadstore 解析（`Sim`）と `Gen` で共有する。
struct ScanTabs {
    /// 固定レジスタに載せるフィールド（`pick_cache`）。
    cache: Vec<((u32, Wid), u8)>,
    /// 定数値の写像。
    kmap: Vec<Option<u128>>,
    /// 値ごとの使用回数。
    uses: Vec<u32>,
    /// 値ごとの最終使用位置。
    lastuse: Vec<u32>,
}

fn scan_tables(ir: &polyisa_ir::Ir) -> ScanTabs {
    let mut kmap = vec![None; ir.wids.len()];
    for i in &ir.ops {
        if let Inst::Const { d, v, .. } = *i {
            kmap[d as usize] = Some(v);
        }
    }
    let mut uses = vec![0u32; ir.wids.len()];
    for i in &ir.ops {
        count_uses(i, &mut uses);
    }
    ScanTabs {
        cache: pick_cache(ir),
        kmap,
        uses,
        lastuse: compute_lastuse(ir),
    }
}

impl Gen<'_> {
    /// `track` を立てると `slotread`/`escaped` を記録する
    /// （emission シミュレーションによる deadstore 計画用）。
    /// パス 2 の通常生成では不要なので空のままにする。
    fn new(rec: &Recorded, t: ScanTabs, track: bool) -> Gen<'_> {
        let n = rec.ir.wids.len();
        Gen {
            e: Em::new(),
            rec,
            cache: t.cache,
            dirty: [false; 4],
            epi: Vec::new(),
            frame: 0,
            vreg: vec![None; n],
            rhead: [u32::MAX; 16],
            vnext: vec![u32::MAX; n],
            kmap: t.kmap,
            uses: t.uses,
            prot: 0,
            lastuse: t.lastuse,
            pos: 0,
            depth: 0,
            destruct: std::env::var_os("POLYISA_JIT_NODESTRUCT").is_none(),
            slotread: if track { vec![false; n] } else { Vec::new() },
            escaped: if track {
                scan_escape(&rec.ir)
            } else {
                Vec::new()
            },
            naive: false,
            deadstore: None,
            chain: false,
            chain_off: 0,
            tail2: None,
            fuse_skip: Vec::new(),
            fuse_br: Vec::new(),
        }
    }

    fn build(&mut self) -> Vec<u8> {
        let nvals = self.rec.ir.wids.len() as i32;
        // 呼び出し規約の整列（呼び出し時点で rsp ≡ 8 mod 16）に合わせる。
        self.frame = ((VALS + 16 * nvals + 15) & !15) + 8;
        // プロローグ。callee-saved を退避し ctx/state を rbx/rbp に。
        self.e.push(RBX);
        self.e.push(RBP);
        // r12-r15 はフィールドキャッシュ専用。キャッシュが無い
        // ブロックでは退避自体を省く。連結対応では push/pop を chain
        // 頭と末端で一致させる必要があるため常に退避する。
        let use_hi = !self.cache.is_empty() || self.chain;
        if use_hi {
            self.e.push(R12);
            self.e.push(R13);
            self.e.push(R14);
            self.e.push(R15);
        }
        self.e.mov_rr(RBX, RDI);
        self.e.mov_rm(RBP, RBX, coff!(state));
        if self.chain {
            // 連結中は entry1 がこれらを読み飛ばすため、復元に要る
            // 情報を ctx に公開する。chain_sp は push 直後の値。
            self.e.mov_mr(RBX, coff!(chain_sp), RSP);
            self.st_ctx_imm(coff!(chain_frame), u64::from(self.frame as u32));
        }
        self.sub_rsp();
        // chain entry: rbx=ctx・rbp=state・フレーム確保済みで入れる
        // 入口。chain 頭が push したレジスタはそのまま使い回す。
        self.chain_off = u32::try_from(self.e.pos()).unwrap_or(0) * u32::from(self.chain);
        // 末端 If が両方向とも静的 pc（方向別サイト化の対象）なら、
        // サイトが pc を即値で担うので ctrl スロットの読み手が残らず、
        // 初期化ごと省ける（chain entry で毎回通る 2 命令）。
        self.tail2 = if self.chain && chain2_enabled() {
            two_site_pcs(self.rec, &self.kmap)
        } else {
            None
        };
        if self.tail2.is_none() {
            // ctrl = fall
            self.e.mov_ri(RAX, self.rec.fall);
            self.e.mov_mr(RSP, 0, RAX);
        }
        // キャッシュしたフィールドをレジスタへ読む。
        for ((off, w), r) in self.cache.clone() {
            self.e.load(r, RBP, off as i32, w, false);
        }
        let armed2 = self.tail2.is_some();
        let ops = self.rec.ir.ops.clone();
        self.gen_ops(&ops);
        // フォールスルー出口。pc = ctrl, next = ctrl, code = 0。
        if self.chain {
            // 機械連結: dirty フィールドを state へ戻し（連結先が
            // r12-r15 を自前のフィールドで読み直すため）、遅延パッチ
            // サイトへ入る。サイトは hook が一度解決した遷移を
            // (ctrl,epoch) 検査つきの直跳びに張り替え、検査が合わ
            // なければ hook 経路（従来の完全鍵 lookup）へ落ちる。
            // 末端 If を二サイト化したブロックでは出口が腕内に
            // 済んでおり、ここへ来るのは合流点 ctrl を読む形だけ。
            if armed2 {
                assert!(
                    self.tail2.is_none(),
                    "末端 If の二サイト化が消費されなかった (entry={:#x})",
                    self.rec.entry
                );
            } else {
                self.emit_tail(CtrlSrc::Slot);
            }
        } else {
            self.e.mov_rm(RAX, RSP, 0);
            self.e.mov_mr(RBX, coff!(pc), RAX);
            self.e.mov_mr(RBX, coff!(next), RAX);
            self.e.mov_ri(RAX, 0);
            self.e.mov_mr(RBX, coff!(code), RAX);
        }
        // エピローグ。汚れた固定レジスタを状態へ戻す。
        let epi = self.e.pos();
        for p in core::mem::take(&mut self.epi) {
            self.e.patch_to(p, epi);
        }
        for (i, ((off, w), r)) in self.cache.clone().iter().enumerate() {
            if self.dirty[i] {
                self.e.store(RBP, *off as i32, *r, *w);
            }
        }
        if self.chain {
            // 連結中はフレームが chain 頭のものなので、自前の
            // frame ではなく退避した rsp へ戻る。
            self.e.mov_rm(RSP, RBX, coff!(chain_sp));
        } else {
            self.add_rsp();
        }
        if use_hi {
            self.e.pop(R15);
            self.e.pop(R14);
            self.e.pop(R13);
            self.e.pop(R12);
        }
        self.e.pop(RBP);
        self.e.pop(RBX);
        self.e.ret();
        core::mem::take(&mut self.e.c)
    }

    fn sub_rsp(&mut self) {
        // sub rsp, imm32（81 /5）。
        self.e.rex(true, 5, RSP);
        self.e.u8(0x81);
        self.e.u8(0xC0 | 5 << 3 | RSP);
        self.e.i32(self.frame);
    }
    fn add_rsp(&mut self) {
        // add rsp, imm32（81 /0）。
        self.e.rex(true, 0, RSP);
        self.e.u8(0x81);
        self.e.u8(0xC0 | RSP);
        self.e.i32(self.frame);
    }

    /// `off` の `u64` を `[rbx+off]` へ書く。
    fn st_ctx_imm(&mut self, off: i32, v: u64) {
        if let Ok(v32) = i32::try_from(v as i64)
            && i64::from(v32) == v as i64
        {
            self.e.st_imm32(RBX, off, v32);
        } else {
            self.e.mov_ri(RAX, v);
            self.e.mov_mr(RBX, off, RAX);
        }
    }

    /// 遅延パッチサイト本体（検査 + RMW + TGT 間接 jmp + データ 5 語）。
    /// 入力: RAX = 遷移先 pc（EXP 検査が比較する）。
    /// 戻り値は (サイト先頭, miss へ飛ぶ jcc, hook へ飛ぶ jcc)。
    /// レイアウトは `ctx::chain_site` の固定オフセットに合わせる
    /// （`chain_lookup` がオフセット直書きで張り替える）。
    fn emit_site(&mut self) -> (usize, [usize; 2], [usize; 3]) {
        use crate::ctx::chain_site as s;
        let site = self.e.pos();
        self.e.cmp8_m32(RBX, coff!(invalidate));
        let miss1 = self.e.jcc(0x5); // jnz: 破棄要求が残っている
        let r_exp = self.e.cmp_rip(RAX);
        let hook1 = self.e.jcc(0x5); // jne: 未パッチ/多形態の別先
        self.e.mov_rm32d(RDX, RBX, coff!(chain_epoch));
        let r_epo = self.e.cmp_rip(RDX);
        let hook2 = self.e.jcc(0x5); // jne: エポックが古い（invalidate 等）
        self.e.mov_rm32d(RDX, RBX, coff!(chain_frame));
        let r_req = self.e.cmp_rip(RDX);
        let hook3 = self.e.jcc(0x2); // jb: フレームが足りない
        self.e.mov_rm32d(RDX, RBX, coff!(chain_insns));
        self.e.alu_rm32d(0x3B, RDX, RBX, coff!(chain_budget));
        let miss2 = self.e.jcc(0x3); // jae: 量子を使い切った
        let p_insns = self.e.add_mi32(RBX, coff!(chain_insns), 0);
        if ran_stats_enabled() {
            self.e.add_mi32(RBX, coff!(chain_ran), 1);
        } else {
            // サイト配置（後続の EXP 以降のオフセット）を変えないため
            // `add [rbx+chain_ran],1` と同じ 11 バイトの NOP を敷く。
            // 66 66 66 0f 1f 84 00 00000000 = nop dword [rax+rax]。
            self.e
                .c
                .extend_from_slice(&[0x66, 0x66, 0x66, 0x0F, 0x1F, 0x84, 0, 0, 0, 0, 0]);
        }
        let r_tgt = self.e.jmp_rip();
        debug_assert_eq!(p_insns - site, s::INSNS);
        let exp = self.e.pos();
        debug_assert_eq!(exp - site, s::EXP);
        self.e.u64(0); // EXP
        debug_assert_eq!(self.e.pos() - site, s::EPO);
        self.e.u64(0); // EPO
        debug_assert_eq!(self.e.pos() - site, s::REQ);
        self.e.u64(0); // REQ
        debug_assert_eq!(self.e.pos() - site, s::TGT);
        self.e.u64(0); // TGT
        debug_assert_eq!(self.e.pos() - site, s::CNT);
        self.e.u64(0); // CNT
        debug_assert_eq!(self.e.pos() - site, s::LEN);
        // サイト内の rip-relative 参照をデータフィールドへ向ける。
        self.e.patch_to(r_exp, exp);
        self.e.patch_to(r_epo, exp + 8);
        self.e.patch_to(r_req, exp + 16);
        self.e.patch_to(r_tgt, exp + 24);
        (site, [miss1, miss2], [hook1, hook2, hook3])
    }

    /// 機械連結の出口一式: dirty write-back → RAX=pc → サイト →
    /// hook 呼出 → miss 退路（pc/next/code を書いてリターンへ）。
    /// `src` は遷移先 pc の材料: `Slot` は [rsp+0] の合流 ctrl、
    /// `Imm` は静的既知の値（方向別サイト）。
    /// 呼び出し後もコードは続く（miss が直後に落ちる）ので、腕の中で
    /// 使う場合は呼び出し側がエピローグへの jmp を足す。
    fn emit_tail(&mut self, src: CtrlSrc) {
        // dirty フィールドを state へ戻す。
        for (i, ((off, w), r)) in self.cache.clone().iter().enumerate() {
            if self.dirty[i] {
                self.e.store(RBP, *off as i32, *r, *w);
            }
        }
        match src {
            CtrlSrc::Slot => self.e.mov_rm(RAX, RSP, 0),
            CtrlSrc::Imm(p) => self.e.mov_ri(RAX, p),
        }
        let (site, misses, hooks) = self.emit_site();
        // hook 経路: 未解決・検査不一致は従来どおり hook を呼ぶ。
        // hook は site と src_entry を手がかりに遅延パッチを試みる。
        let hook = self.e.pos();
        self.e.mov_rm(RAX, RBX, coff!(chain_hook));
        self.e.test_rr(RAX, RAX);
        let miss3 = self.e.jcc(0x4); // jz: hook なし
        self.e.mov_rr(RDI, RBX);
        match src {
            CtrlSrc::Slot => self.e.mov_rm(RSI, RSP, 0),
            CtrlSrc::Imm(p) => self.e.mov_ri(RSI, p),
        }
        let r_site = self.e.lea_rip(RDX);
        self.e.mov_ri(RCX, self.rec.entry);
        self.e.call_rax();
        self.e.test_rr(RAX, RAX);
        let miss4 = self.e.jcc(0x4); // jz: 連結不可
        self.e.jmp_rax();
        self.e.patch_to(r_site, site);
        // miss 退路: pc = ctrl, next = ctrl, code = 0。pc ストアは
        // hit が読まないので退路側だけに置く（hook は自ら ctx.pc を
        // 書くので hook 経路は二重に書くだけで結果は同じ）。
        let miss = self.e.pos();
        for p in misses {
            self.e.patch_to(p, miss);
        }
        self.e.patch_to(miss3, miss);
        self.e.patch_to(miss4, miss);
        for p in hooks {
            self.e.patch_to(p, hook);
        }
        match src {
            CtrlSrc::Slot => self.e.mov_rm(RAX, RSP, 0),
            CtrlSrc::Imm(p) => self.e.mov_ri(RAX, p),
        }
        self.e.mov_mr(RBX, coff!(pc), RAX);
        self.e.mov_mr(RBX, coff!(next), RAX);
        self.e.mov_ri(RAX, 0);
        self.e.mov_mr(RBX, coff!(code), RAX);
    }

    /// 例外出口のコード。`write_exc` と同じ内容を焼き込む。
    fn exit_stub(&mut self, e: polyisa_sem::GuestException, pc: u64, next: u64) {
        let kind = match e.kind {
            polyisa_sem::ExceptionKind::Undefined => 0,
            polyisa_sem::ExceptionKind::PageFault => 1,
            polyisa_sem::ExceptionKind::Align => 2,
            polyisa_sem::ExceptionKind::DivZero => 3,
            polyisa_sem::ExceptionKind::Fp => 4,
            polyisa_sem::ExceptionKind::Break => 5,
            polyisa_sem::ExceptionKind::Trap => 6,
            polyisa_sem::ExceptionKind::Protection => 7,
        };
        self.st_ctx_imm(coff!(exc_kind), kind);
        self.st_ctx_imm(coff!(exc_code), e.code);
        let flags = u64::from(e.addr.is_some()) | (u64::from(e.in_delay_slot) << 1);
        self.st_ctx_imm(coff!(exc_flags), flags);
        self.st_ctx_imm(coff!(exc_addr), e.addr.unwrap_or(0));
        self.st_ctx_imm(coff!(pc), pc);
        self.st_ctx_imm(coff!(next), next);
        self.st_ctx_imm(coff!(code), 1);
        let p = self.e.jmp();
        self.epi.push(p);
    }

    /// 未実装出口。
    fn unimpl_stub(&mut self, pc: u64) {
        self.st_ctx_imm(coff!(pc), pc);
        self.st_ctx_imm(coff!(next), pc);
        self.st_ctx_imm(coff!(code), 2);
        let p = self.e.jmp();
        self.epi.push(p);
    }

    /// ヘルパー呼び出しの後のフォールト検査。`rax != 0` で例外出口へ。
    fn fault_check(&mut self, pc: u64, next: u64) {
        self.e.test_rr(RAX, RAX);
        let ok = self.e.jcc(0x4); // jz -> ok
        // code は fault() が例外の種別に応じて書く。ここで上書きすると
        // Unimpl が Raise に潰れる。
        self.st_ctx_imm(coff!(pc), pc);
        self.st_ctx_imm(coff!(next), next);
        let p = self.e.jmp();
        self.epi.push(p);
        self.e.patch(ok);
    }

    /// 実行時関数を呼ぶ。`rdi` = ctx のあと `args` の順。
    /// — 規約: guest の写像・TLB・DIRECT_W を変えうる mem 系
    /// helper(rt_load/rt_store/rt_probe/rt_cmpx/rt_ldres/rt_stcond)は
    /// 必ず `rt_call_mem` で呼ぶこと。rt_call で呼ぶとページキャッシュの
    /// stale delta が残る(M5 レビュー指摘)。
    fn rt_call(&mut self, f: *const (), args: &[Arg]) {
        const REGS: [u8; 5] = [RSI, RDX, RCX, R8, R9];
        self.e.mov_rr(RDI, RBX);
        for (i, a) in args.iter().enumerate() {
            match *a {
                Arg::Imm(v) => self.e.mov_ri(REGS[i], v),
                Arg::Ptr(id) => self.e.lea(REGS[i], RSP, slot(id)),
                Arg::Val(id) => {
                    // スロット上位の stale ゴミを読まないよう id の幅で
                    // zero-extend して読む。W64 なら従来どおり 8 バイト。
                    let w = self.rec.ir.wids[id as usize];
                    self.e.load(REGS[i], RSP, slot(id), w, false);
                }
                Arg::Val8(id) => self.e.movzx8(REGS[i], RSP, slot(id)),
                Arg::Scratch => self.e.lea(REGS[i], RSP, SCRATCH),
            }
        }
        self.e.mov_ri(RAX, f as u64);
        self.e.call_rax();
    }

    /// `Set` の書き込み先。値は rax に用意済み。
    /// フィールドレジスタの幅を守るコピー。W32 は 32 ビット mov で
    /// 上位をゼロに正準化する（エイリアスの読み手が幅をまたぐため）。
    fn mov_w(&mut self, dst: u8, src: u8, w: Wid) {
        if w == Wid::W64 {
            self.e.mov_rr(dst, src);
        } else {
            self.e.mov_rr32(dst, src);
        }
    }
    fn set_field(&mut self, off: u32, w: Wid, rsrc: u8) {
        match self.cache.iter().position(|(f, _)| *f == (off, w)) {
            Some(i) => {
                self.dirty[i] = true;
                let r = self.cache[i].1;
                if rsrc != r {
                    self.mov_w(r, rsrc, w);
                }
                // フィールドレジスタをエイリアスしている値は古い
                // ままになるので落とす（スロットは write-through で
                // 正しい）。
                self.vclobber(r);
            }
            None => {
                self.e.store(RBP, off as i32, rsrc, w);
            }
        }
    }

    /// `Get` の読み出し。結果は rax。
    fn get_field(&mut self, off: u32, w: Wid) {
        match self.cache.iter().find(|(f, _)| *f == (off, w)) {
            Some(&(_, r)) => {
                self.e.mov_rr(RAX, r);
            }
            None => {
                self.e.load(RAX, RBP, off as i32, w, false);
            }
        }
    }

    fn gen_ops(&mut self, ops: &[Inst]) {
        self.depth += 1;
        for (pos, i) in ops.iter().enumerate() {
            self.pos = pos as u32;
            // 融合で発行を省く抽出連鎖の op（トップレベル位置のみ）。
            // If 腕内の pos はトップレベルと衝突するので depth==1 に限る。
            if self.depth == 1 && self.fuse_skip.get(pos).copied().unwrap_or(false) {
                continue;
            }
            // キャッシュ対応は Bin の inline 算術だけ。それ以外は
            // レジスタを黙って使うので先に落とす（write-through なので
            // 落とすだけで正しさは保たれる）。
            let aware = matches!(
                i,
                Inst::Bin {
                    op: BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor,
                    w,
                    ..
                } if matches!(*w, Wid::W32 | Wid::W64)
            ) || matches!(
                i,
                Inst::Cmp { w, .. } | Inst::Sel { w, .. } if matches!(*w, Wid::W32 | Wid::W64)
            );
            if !aware {
                match i {
                    Inst::Const { .. } => self.vclobber(RAX),
                    // Get/Set は aware: キャッシュ利用時はレジスタを
                    // 壊さず、壊す経路では個別に vclobber する。
                    Inst::Get { .. } | Inst::Set { .. } => {}
                    _ => {
                        for r in [RAX, RCX, RDX] {
                            self.vclobber(r);
                        }
                        if op_has_rt_call(i) {
                            self.vflush();
                        }
                    }
                }
            }
            self.gen_inst(i);
        }
        self.depth -= 1;
    }

    fn gen_inst(&mut self, i: &Inst) {
        match *i {
            Inst::Const { d, w, v } => {
                if w == Wid::W128 {
                    self.e.mov_ri(RAX, v as u64);
                    self.e.mov_mr(RSP, slot(d), RAX);
                    self.e.mov_ri(RAX, (v >> 64) as u64);
                    self.e.mov_mr(RSP, slot(d) + 8, RAX);
                } else {
                    let v = v & w.mask();
                    if let Ok(v32) = i32::try_from(v as i64)
                        && i64::from(v32) == v as i64
                    {
                        self.e.st_imm32(RSP, slot(d), v32);
                    } else {
                        self.e.mov_ri(RAX, v as u64);
                        self.e.mov_mr(RSP, slot(d), RAX);
                    }
                }
            }
            Inst::Get { d, off, w } => {
                if w == Wid::W128 {
                    // 128bit は 2 回に分けて動かす。
                    self.e.mov_rm(RAX, RBP, off as i32);
                    self.e.mov_mr(RSP, slot(d), RAX);
                    self.e.mov_rm(RAX, RBP, off as i32 + 8);
                    self.e.mov_mr(RSP, slot(d) + 8, RAX);
                    self.vclobber(RAX);
                } else if std::env::var_os("POLYISA_JIT_GETALIAS").is_some()
                    && let Some(&(_, fr)) = self.cache.iter().find(|(f, _)| *f == (off, w))
                {
                    // フィールドキャッシュに載っている: コピーせず
                    // フィールドレジスタにエイリアスする。r12-r15 は
                    // スクラッチ対象外なので追い出されず、Set での
                    // 上書き時は set_field が vclobber で落とす。
                    // write-through のストアでスロットは常に正しい。
                    let dead = self
                        .deadstore
                        .as_ref()
                        .is_some_and(|ds| ds.get(d as usize).copied().unwrap_or(false));
                    if !dead {
                        self.e.store(RSP, slot(d), fr, w);
                    }
                    self.vreg[d as usize] = Some(fr);
                    self.track(d, fr);
                } else {
                    self.get_field(off, w);
                    self.vclobber(RAX);
                    self.e.vstore(d, RAX, w);
                }
            }
            Inst::Set { off, w, v } => {
                if w == Wid::W128 {
                    self.e.mov_rm(RAX, RSP, slot(v));
                    self.e.mov_mr(RBP, off as i32, RAX);
                    self.e.mov_rm(RAX, RSP, slot(v) + 8);
                    self.e.mov_mr(RBP, off as i32 + 8, RAX);
                    self.vclobber(RAX);
                } else {
                    // cload で任意レジスタから直接書く。キャッシュ
                    // ミスでは slotread が立つ。
                    let rv = self.cload(RAX, v, w);
                    self.set_field(off, w, rv);
                }
            }
            Inst::GetIx {
                d,
                base,
                stride,
                ix,
                w,
            } => {
                self.rt_call(
                    rt::rt_get_ix as *const (),
                    &[
                        Arg::Imm(u64::from(base)),
                        Arg::Imm(u64::from(stride)),
                        Arg::Val(ix),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Ptr(d),
                    ],
                );
            }
            Inst::SetIx {
                base,
                stride,
                ix,
                v,
                w,
            } => {
                self.rt_call(
                    rt::rt_set_ix as *const (),
                    &[
                        Arg::Imm(u64::from(base)),
                        Arg::Imm(u64::from(stride)),
                        Arg::Val(ix),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Ptr(v),
                    ],
                );
            }
            Inst::Un { d, op, a, w } => {
                if op == UnOp::Not && w != Wid::W128 {
                    self.e.vload(RAX, a, w);
                    self.e.not_r(RAX);
                    self.e.vstore(d, RAX, w);
                } else {
                    self.rt_call(
                        rt::rt_una as *const (),
                        &[
                            Arg::Imm(rt::un_code(op)),
                            Arg::Imm(u64::from(w.bits())),
                            Arg::Ptr(a),
                            Arg::Ptr(d),
                        ],
                    );
                }
            }
            Inst::Bin { d, op, a, b, w } => self.gen_bin(d, op, a, b, w),
            Inst::FlagsX86 {
                d,
                kind,
                x,
                y,
                v,
                w,
            } => self.gen_flags_x86(d, kind, x, y, v, w),
            Inst::Tri { d, a, b, c, w, .. } => {
                self.rt_call(
                    rt::rt_tri as *const (),
                    &[
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Ptr(a),
                        Arg::Ptr(b),
                        Arg::Ptr(c),
                        Arg::Ptr(d),
                    ],
                );
            }
            Inst::Adc {
                d,
                dc,
                dv,
                a,
                b,
                c,
                w,
            } => {
                self.rt_call(
                    rt::rt_adc as *const (),
                    &[
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Ptr(a),
                        Arg::Ptr(b),
                        Arg::Val8(c),
                        Arg::Scratch,
                    ],
                );
                self.e.mov_rm(RAX, RSP, SCRATCH);
                self.e.vstore(d, RAX, w);
                self.e.mov_rm(RAX, RSP, SCRATCH + 16);
                self.e.vstore(dc, RAX, Wid::W1);
                self.e.mov_rm(RAX, RSP, SCRATCH + 32);
                self.e.vstore(dv, RAX, Wid::W1);
            }
            Inst::Cmp { d, op, a, b, w } => self.gen_cmp(d, op, a, b, w),
            Inst::FpCmp { d, op, a, b, w } => {
                self.rt_call(
                    rt::rt_fcmp as *const (),
                    &[
                        Arg::Imm(rt::fcmp_code(op)),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Ptr(a),
                        Arg::Ptr(b),
                    ],
                );
                self.e.vstore(d, RAX, Wid::W1);
            }
            Inst::Sel { d, c, t, f, w } => {
                if w == Wid::W128 {
                    self.e.mov_rm(RAX, RSP, slot(f));
                    self.e.mov_rm(RCX, RSP, slot(t));
                    self.e.test_cond(c);
                    self.e.cmovcc(0x5, RAX, RCX);
                    self.e.mov_mr(RSP, slot(d), RAX);
                    self.e.mov_rm(RAX, RSP, slot(f) + 8);
                    self.e.mov_rm(RCX, RSP, slot(t) + 8);
                    self.e.test_cond(c);
                    self.e.cmovcc(0x5, RAX, RCX);
                    self.e.mov_mr(RSP, slot(d) + 8, RAX);
                } else if std::env::var_os("POLYISA_JIT_NOSEL").is_some() {
                    // 診断: cmov を使わず分岐で選ぶ。
                    self.e.test_cond(c);
                    let els = self.e.jcc(0x4); // jz -> f
                    self.e.vload(RAX, t, w);
                    let done = self.e.jmp();
                    self.e.patch(els);
                    self.e.vload(RAX, f, w);
                    self.e.patch(done);
                    self.e.vstore(d, RAX, w);
                } else if matches!(w, Wid::W32 | Wid::W64) {
                    // aware: 被演算子を任意レジスタで受け、コピーなしで
                    // cmov。極性の規律: cmov は条件不成立で書かないので
                    // dest の初期値が結果になる。dest=f なら cmovne、
                    // dest=t なら cmove でなければならない。
                    let wide = w == Wid::W64;
                    // c がキャッシュにいるなら eviction 対象から外し、
                    // test をレジスタで行えるようにする。
                    let cexcl: Vec<u8> = self
                        .vreg
                        .get(c as usize)
                        .copied()
                        .flatten()
                        .into_iter()
                        .collect();
                    let rf = self.cload_excl(RAX, f, w, &[]);
                    let mut excl = vec![rf];
                    excl.extend_from_slice(&cexcl);
                    let rt = self.cload_excl(RCX, t, w, &excl);
                    self.gtest_cond(c);
                    let dead_f = false;
                    let dead_t = false;
                    let rd = if dead_f {
                        self.e.cmovcc_w(wide, 0x5, rf, rt); // cmovne: c!=0 なら t
                        rf
                    } else if dead_t {
                        self.e.cmovcc_w(wide, 0x4, rt, rf); // cmove: c==0 なら f
                        rt
                    } else {
                        let rd = [RAX, RCX, RDX]
                            .into_iter()
                            .find(|r| Some(*r) != Some(rf) && Some(*r) != Some(rt))
                            .unwrap_or(RDX);
                        self.e.mov_rr(rd, rf);
                        self.e.cmovcc_w(wide, 0x5, rd, rt);
                        rd
                    };
                    self.vclobber(rd);
                    self.cstore(d, rd, w);
                } else {
                    let rf = self.cload(RAX, f, w);
                    if rf != RAX {
                        self.e.mov_rr(RAX, rf);
                        self.vclobber(RAX);
                    }
                    let rt = self.cload(RCX, t, w);
                    if rt != RCX {
                        self.e.mov_rr(RCX, rt);
                        self.vclobber(RCX);
                    }
                    self.e.test_cond(c);
                    self.e.cmovcc(0x5, RAX, RCX);
                    self.vclobber(RAX);
                    self.cstore(d, RAX, w);
                }
            }
            Inst::Ext { d, op, a, from, to } => {
                if to == Wid::W128 {
                    // 下位はソースの幅で読んで置き、上位は Zext なら 0、
                    // Sext なら符号の複製で埋める。
                    match op {
                        Ext::Zext => {
                            self.e.vload(RAX, a, from);
                            self.e.store(RSP, slot(d), RAX, Wid::W64);
                            self.e.xor_rr(RAX, RAX);
                            self.e.store(RSP, slot(d) + 8, RAX, Wid::W64);
                        }
                        Ext::Sext => {
                            self.e.vsload(RAX, a, from);
                            self.e.store(RSP, slot(d), RAX, Wid::W64);
                            self.e.mov_rr(RCX, RAX);
                            self.e.sar_ri(RCX, 63);
                            self.e.store(RSP, slot(d) + 8, RCX, Wid::W64);
                        }
                        // Trunc で W128 行きはない（窄まない）が、
                        // 念のため下位を写して上位を 0 にする。
                        Ext::Trunc => {
                            self.e.vload(RAX, a, from);
                            self.e.store(RSP, slot(d), RAX, Wid::W64);
                            self.e.xor_rr(RAX, RAX);
                            self.e.store(RSP, slot(d) + 8, RAX, Wid::W64);
                        }
                    }
                } else {
                    // キャッシュにソースがあるとき、Zext はレジスタの値が
                    // そのまま結果になる（載っている値は正準形 — 幅で上位が
                    // 切られている）ので読み直しなしで写せる。Trunc はダメ:
                    // 元値の上位ビットが残ったままで、zext 等で幅をまたぐと
                    // ゴミが伝播する。
                    let ra = if matches!(op, Ext::Zext) {
                        self.cached(a)
                    } else {
                        None
                    };
                    if let Some(ra) = ra {
                        self.cstore(d, ra, to);
                    } else {
                        match op {
                            // 0 拡張は from 幅で読めば上位は 0。
                            Ext::Zext => self.e.vload(RAX, a, from),
                            Ext::Sext => {
                                self.e.vsload(RAX, a, from);
                                // 正準形（幅より上は 0）に直す。符号拡張は
                                // 上位全ビットに符号を複製するので、to 幅で
                                // 切れば値は正しい。これを怠ると 0xffffffffffffffff
                                // のような値がキャッシュに載り、Zext の
                                // キャッシュ再利用前提（載っている値は正準形）
                                // を壊す。
                                match to {
                                    Wid::W32 => self.e.mov_rr32(RAX, RAX),
                                    Wid::W16 => self.e.and_ri32(RAX, 0xffff),
                                    Wid::W8 | Wid::W1 => self.e.and_ri32(RAX, 0xff),
                                    _ => {}
                                }
                            }
                            // Trunc は min(from, to) 幅で読む。窄める向きでは
                            // 低位ビットがそのまま結果で上位は 0 の正準形。
                            // 拡げる向き（IR では zext 相当の意味）では
                            // スロットは from 幅ぶんしか有効でないため、
                            // from 幅で読まないと隣のゴミを拾う。
                            Ext::Trunc => self.e.vload(
                                RAX,
                                a,
                                if to.bits() < from.bits() { to } else { from },
                            ),
                        }
                        self.vclobber(RAX);
                        self.cstore(d, RAX, to);
                    }
                }
            }
            Inst::Cvt {
                d,
                op,
                a,
                from,
                to,
                rm,
            } => {
                let of = rt::cvt_code(op)
                    | u64::from(from.bits()) << 8
                    | u64::from(to.bits()) << 16
                    | u64::from(rm) << 24;
                self.rt_call(
                    rt::rt_cvt as *const (),
                    &[Arg::Imm(of), Arg::Ptr(a), Arg::Ptr(d)],
                );
            }
            Inst::Load {
                d,
                addr,
                w,
                acc,
                pc,
                next,
            } => {
                // 高速経路: shadow TLB を生成コードで直接引くのは、
                // リトルエンディアンで整列検査のないデータ読みのとき。
                // それ以外と TLB 不命中は従来どおりヘルパーへ。
                use polyisa_mem::{AccessKind, Align, Endian};
                let fast = mem_fast_enabled()
                    && acc.endian == Endian::Le
                    && acc.align != Align::Natural
                    && acc.kind == AccessKind::DataRead;
                if fast {
                    self.load_fast(d, addr, w, acc);
                } else {
                    self.rt_call_mem(
                        rt::rt_load as *const (),
                        &[
                            Arg::Val(addr),
                            Arg::Imm(u64::from(w.bits())),
                            Arg::Imm(rt::pack_access(acc)),
                            Arg::Ptr(d),
                        ],
                    );
                }
                self.fault_check(pc, next);
            }
            Inst::Store {
                addr,
                v,
                w,
                acc,
                pc,
                next,
            } => {
                // load と同じ条件で shadow TLB を直接引く。W128 は
                // 8 バイト 2 連装で書く（SSE の memset/memcpy 経路が
                // rt_store フォールバックの 99.5% を占める実測あり）。
                use polyisa_mem::{AccessKind, Align, Endian};
                let fast = mem_fast_enabled()
                    && acc.endian == Endian::Le
                    && acc.align != Align::Natural
                    && acc.kind == AccessKind::DataWrite;
                if fast {
                    self.store_fast(addr, v, w, acc);
                } else {
                    self.rt_call_mem(
                        rt::rt_store as *const (),
                        &[
                            Arg::Val(addr),
                            Arg::Imm(u64::from(w.bits())),
                            Arg::Imm(rt::pack_access(acc)),
                            Arg::Ptr(v),
                        ],
                    );
                }
                self.fault_check(pc, next);
            }
            Inst::Probe {
                addr,
                len,
                acc,
                pc,
                next,
            } => {
                self.rt_call_mem(
                    rt::rt_probe as *const (),
                    &[
                        Arg::Val(addr),
                        Arg::Imm(u64::from(len)),
                        Arg::Imm(rt::pack_access(acc)),
                    ],
                );
                self.fault_check(pc, next);
            }
            Inst::Cmpx {
                d,
                addr,
                old,
                new,
                w,
                acc,
                pc,
                next,
            } => {
                // io = {old, new, out} をスクラッチに組む。
                self.e.mov_rm(RAX, RSP, slot(old));
                self.e.mov_mr(RSP, SCRATCH, RAX);
                self.e.mov_rm(RAX, RSP, slot(old) + 8);
                self.e.mov_mr(RSP, SCRATCH + 8, RAX);
                self.e.mov_rm(RAX, RSP, slot(new));
                self.e.mov_mr(RSP, SCRATCH + 16, RAX);
                self.e.mov_rm(RAX, RSP, slot(new) + 8);
                self.e.mov_mr(RSP, SCRATCH + 24, RAX);
                self.rt_call_mem(
                    rt::rt_cmpx as *const (),
                    &[
                        Arg::Val(addr),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Imm(rt::pack_access(acc)),
                        Arg::Scratch,
                    ],
                );
                self.fault_check(pc, next);
                self.e.mov_rm(RAX, RSP, SCRATCH + 32);
                self.e.mov_mr(RSP, slot(d), RAX);
                self.e.mov_rm(RAX, RSP, SCRATCH + 40);
                self.e.mov_mr(RSP, slot(d) + 8, RAX);
            }
            Inst::LdRes {
                d,
                addr,
                w,
                acc,
                pc,
                next,
            } => {
                self.rt_call_mem(
                    rt::rt_ldres as *const (),
                    &[
                        Arg::Val(addr),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Imm(rt::pack_access(acc)),
                        Arg::Ptr(d),
                    ],
                );
                self.fault_check(pc, next);
            }
            Inst::StCond {
                d,
                addr,
                v,
                w,
                acc,
                pc,
                next,
            } => {
                self.rt_call_mem(
                    rt::rt_stcond as *const (),
                    &[
                        Arg::Val(addr),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Imm(rt::pack_access(acc)),
                        Arg::Ptr(v),
                        Arg::Scratch,
                    ],
                );
                self.fault_check(pc, next);
                self.e.mov_rm(RAX, RSP, SCRATCH);
                self.e.st8(RSP, slot(d), RAX);
            }
            Inst::If { c, ref t, ref f } => {
                // 末端 If の方向別サイト化: 両方向の pc が静的既知なら
                // 腕ごとにパッチサイトを立てる。サイトの形は共通
                // （chain_site のオフセットは不変）で、方向はどの
                // サイトが実行されたかで決まる。第2方向も遅延パッチで
                // 直跳び hit になり、ctrl スロットの往復も消える。
                if self.depth == 1
                    && self.tail2.is_some()
                    && self.pos as usize + 1 == self.rec.ir.ops.len()
                {
                    let (tpc, fpc) = self.tail2.take().expect("checked");
                    let els =
                        if let Some(fb) = self.fuse_br.get(self.pos as usize).copied().flatten() {
                            self.gen_flag_set(fb);
                            self.e.jcc(fb.cc ^ 1)
                        } else {
                            self.gtest_cond(c);
                            self.e.jcc(0x4) // jz -> else
                        };
                    let dirty0 = self.dirty;
                    self.gen_ops(strip_jump(t));
                    self.vflush();
                    self.emit_tail(CtrlSrc::Imm(tpc));
                    // t 腕内の早期出口(exit/unimpl/fault)はエピローグに
                    // write-back を委譲するので、t 側の汚れは最終の
                    // エピローグ集合へ合流させる必要がある。
                    let dirty_t = self.dirty;
                    let p = self.e.jmp();
                    self.epi.push(p);
                    // f 経路の write-back は If 以前・f 自身の汚れ
                    // だけでよい（t の汚れは t 側のサイト前に書いた）。
                    self.dirty = dirty0;
                    self.e.patch(els);
                    self.gen_ops(strip_jump(f));
                    self.vflush();
                    self.emit_tail(CtrlSrc::Imm(fpc));
                    // キャッシュレジスタは常に対応フィールドの現値を
                    // 持つので、エピローグの集合を保守的に広げても
                    // 書き戻す値は正しい。
                    for i in 0..4 {
                        self.dirty[i] |= dirty_t[i];
                    }
                    return;
                }
                if self.depth == 1
                    && let Some(fb) = self.fuse_br.get(self.pos as usize).copied().flatten()
                {
                    // 融合: ホスト算術で旗を立て直し jcc にする。
                    // 条件が偽(取らない)側へ飛ぶので cc を反転する。
                    self.gen_flag_set(fb);
                    let els = self.e.jcc(fb.cc ^ 1);
                    self.gen_ops(t);
                    self.vflush();
                    let end = self.e.jmp();
                    self.e.patch(els);
                    self.gen_ops(f);
                    self.vflush();
                    self.e.patch(end);
                    return;
                }
                self.gtest_cond(c);
                let els = self.e.jcc(0x4); // jz -> else
                self.gen_ops(t);
                // then 腕の中で立てたキャッシュは、実行時に then を
                // 通ったときだけロードが行われる。コンパイル時の状態を
                // そのまま else 腕・合流へ持ち越すと、通っていない経路で
                // 「レジスタにあるはず」の値が入っていない。腕の境界と
                // 合流で落とす（write-through なので落とすだけで正しい）。
                self.vflush();
                let end = self.e.jmp();
                self.e.patch(els);
                self.gen_ops(f);
                self.vflush();
                self.e.patch(end);
            }
            Inst::Jump { v } => {
                // スロット上位の stale ゴミを読まないよう幅で読む。
                let w = self.rec.ir.wids[v as usize];
                self.e.load(RAX, RSP, slot(v), w, false);
                self.e.mov_mr(RSP, 0, RAX);
            }
            Inst::Branch { c, target } => {
                if self.depth == 1
                    && let Some(fb) = self.fuse_br.get(self.pos as usize).copied().flatten()
                {
                    self.gen_flag_set(fb);
                    let skip = self.e.jcc(fb.cc ^ 1);
                    self.e.mov_ri(RAX, target);
                    self.e.mov_mr(RSP, 0, RAX);
                    self.e.patch(skip);
                    return;
                }
                self.gtest_cond(c);
                let skip = self.e.jcc(0x4);
                self.e.mov_ri(RAX, target);
                self.e.mov_mr(RSP, 0, RAX);
                self.e.patch(skip);
            }
            Inst::Exit { e, pc, next } => self.exit_stub(e, pc, next),
            Inst::Unimpl { pc } => self.unimpl_stub(pc),
            Inst::Hint { .. } => {}
        }
    }

    /// load の高速経路。shadow TLB を生成コードで直接引き、
    /// 不命中・権限不足・ページ跨ぎはヘルパーへ落ちる。
    /// エントリは 32 バイト: +0 tag（無効は u64::MAX）、+8 host、
    /// +16 perms。読み出しは写像が生きているかぎり正しい。
    /// 書き込み側は複製前に項目を落とすので stale にならない。
    fn load_fast(&mut self, d: Id, addr: Id, w: Wid, acc: polyisa_mem::Access) {
        if pcache_enabled() {
            self.load_fast_pc(d, addr, w, acc);
            return;
        }
        let bytes = w.bytes() as i32;
        self.e.vload(RAX, addr, Wid::W64);
        // rcx = 項目の番地、rdx = ページ番号。
        self.e.mov_rr(RCX, RAX);
        self.e.shr_ri(RCX, 12);
        self.e.mov_rr(RDX, RCX);
        self.e.and_ri(RCX, 4095);
        self.e.shl_ri(RCX, 5);
        self.e.alu_rm(0x03, RCX, RBX, coff!(tlb_base)); // add rcx, [ctx.tlb]
        // タグ一致の検査。
        self.e.alu_rm(0x3B, RDX, RCX, 0); // cmp rdx, [rcx]
        let slow1 = self.e.jcc(0x5); // jne -> slow
        // 読み許可（Perms::R = 1）の検査。
        self.e.test8_mi(RCX, 16, 1);
        let slow2 = self.e.jcc(0x4); // jz -> slow
        // ページ跨ぎの検査: offset + bytes <= 4096。
        self.e.mov_rr(RDX, RAX);
        self.e.and_ri(RDX, 4095);
        self.e.cmp_ri(RDX, 4097 - bytes);
        let slow3 = self.e.jcc(0x3); // jae -> slow
        // host 番地を作って読む。
        self.e.and_ri(RAX, 4095);
        self.e.alu_rm(0x03, RAX, RCX, 8); // add rax, [rcx+8] (host base)
        match w {
            Wid::W8 => {
                self.e.movzx8(RAX, RAX, 0);
                self.e.vstore(d, RAX, w);
            }
            Wid::W16 => {
                self.e.movzx16(RAX, RAX, 0);
                self.e.vstore(d, RAX, w);
            }
            Wid::W32 => {
                self.e.mov_rm32(RAX, RAX, 0);
                self.e.vstore(d, RAX, w);
            }
            Wid::W64 => {
                self.e.mov_rm(RAX, RAX, 0);
                self.e.vstore(d, RAX, w);
            }
            Wid::W128 => {
                self.e.mov_rm(RCX, RAX, 8);
                self.e.mov_rm(RAX, RAX, 0);
                self.e.store(RSP, slot(d), RAX, Wid::W64);
                self.e.store(RSP, slot(d) + 8, RCX, Wid::W64);
            }
            Wid::W1 => unreachable!("1 ビットの load はない"),
        }
        // この先の fault_check はヘルパーの戻り値（rax）を検査する。
        // 高速経路の rax は読んだ値そのものなので、非零だと偽の
        // 故障になる。値はすでにスロットに収めたので rax を 0 に
        // してから合流する。
        self.e.xor_rr(RAX, RAX);
        let done = self.e.jmp();
        // 低速経路: ヘルパーへ。
        let slow = self.e.pos();
        self.e.patch_to(slow1, slow);
        self.e.patch_to(slow2, slow);
        self.e.patch_to(slow3, slow);
        self.rt_call(
            rt::rt_load as *const (),
            &[
                Arg::Val(addr),
                Arg::Imm(u64::from(w.bits())),
                Arg::Imm(rt::pack_access(acc)),
                Arg::Ptr(d),
            ],
        );
        self.e.patch(done);
    }

    /// `src` の指すホスト番地から `d` に幅 `w` で読む。
    /// `src` と `d` の受け側（rcx）が被らないよう内部で避ける。
    fn emit_load_data(&mut self, src: u8, d: Id, w: Wid) {
        match w {
            Wid::W8 => {
                self.e.movzx8(src, src, 0);
                self.e.vstore(d, src, w);
            }
            Wid::W16 => {
                self.e.movzx16(src, src, 0);
                self.e.vstore(d, src, w);
            }
            Wid::W32 => {
                self.e.mov_rm32(src, src, 0);
                self.e.vstore(d, src, w);
            }
            Wid::W64 => {
                self.e.mov_rm(src, src, 0);
                self.e.vstore(d, src, w);
            }
            Wid::W128 => {
                let hi = if src == RCX { RDX } else { RCX };
                self.e.mov_rm(hi, src, 8);
                self.e.mov_rm(src, src, 0);
                self.e.store(RSP, slot(d), src, Wid::W64);
                self.e.store(RSP, slot(d) + 8, hi, Wid::W64);
            }
            Wid::W1 => unreachable!("1 ビットの load はない"),
        }
    }

    /// `ptr` の指すホスト番地へ値 `v` を幅 `w` で書く。
    /// 値の一時レジスタは `ptr` 以外を使う。
    fn emit_store_data(&mut self, ptr: u8, v: Id, w: Wid) {
        let tmp = if ptr == RAX { RDX } else { RAX };
        if w == Wid::W128 {
            // 16 バイトは 8 バイトずつ 2 連装で書く。値は
            // write-through のスロットにあるので半分ずつ読める。
            self.e.load(tmp, RSP, slot(v), Wid::W64, false);
            self.e.mov_mr(ptr, 0, tmp);
            self.e.load(tmp, RSP, slot(v) + 8, Wid::W64, false);
            self.e.mov_mr(ptr, 8, tmp);
        } else {
            self.e.vload(tmp, v, w);
            match w {
                Wid::W8 => self.e.mov_mr8(ptr, 0, tmp),
                Wid::W16 => self.e.mov_mr16(ptr, 0, tmp),
                Wid::W32 => self.e.mov_mr32(ptr, 0, tmp),
                Wid::W64 => self.e.mov_mr(ptr, 0, tmp),
                _ => unreachable!("store fast path は W128 まで"),
            }
        }
    }

    /// 最終アクセスページキャッシュを捨てる。写像・フレームの
    /// 私物化（COW）・DIRECT_W 充填可否を変えうるヘルパーを
    /// 呼んだあとに焼く（ページ番号を u64::MAX に戻す）。
    fn pcache_nuke(&mut self) {
        self.e.st_imm32(RBX, coff!(mem_ld_page), -1);
        self.e.st_imm32(RBX, coff!(mem_st_page), -1);
    }

    /// メモリ空間を触りうるヘルパーの呼び出し。戻ったあとの
    /// ページキャッシュは必ず捨てる（参照するのは高速経路の
    /// 生成だけだが、無効でも 2 命令なので一括で処理する）。
    fn rt_call_mem(&mut self, f: *const (), args: &[Arg]) {
        self.rt_call(f, args);
        if pcache_enabled() {
            self.pcache_nuke();
        }
    }

    /// ページキャッシュつきの load 高速経路。
    ///
    /// 最初は ctx の `mem_ld_page` とページ番号を比べ、一致すれば
    /// TLB 添字形成・タグ/許可検査を省いて `mem_ld_delta` を足すだけ。
    /// delta は「タグ一致・R 許可」を通った項目からだけ充填するので
    /// ページの写像そのものへの言及になる。充填以降に写像や host を
    /// 変えうるのはメモリヘルパー（rt_load/rt_store/rt_cmpx/…）だけで、
    /// その帰り道は必ず `pcache_nuke` が割り込むため、ヒット側は
    /// 検査を再実行しなくてよい。
    /// `mem_ld_page` は u64::MAX が空を表す（ページ番号は 2^52
    /// 未満）。呼び出しは `call_block` ごとなのでキャッシュの寿命は
    /// 連結チェーン 1 本ぶん — 連結内の別ブロックのアクセスにも効く。
    fn load_fast_pc(&mut self, d: Id, addr: Id, w: Wid, acc: polyisa_mem::Access) {
        let bytes = w.bytes() as i32;
        let mut dones: Vec<usize> = Vec::new();
        let mut slows: Vec<usize> = Vec::new();
        self.e.vload(RAX, addr, Wid::W64);
        // rdx = ページ番号。
        self.e.mov_rr(RDX, RAX);
        self.e.shr_ri(RDX, 12);
        // 直前に検査したページなら delta を足すだけ。
        self.e.alu_rm(0x3B, RDX, RBX, coff!(mem_ld_page)); // cmp rdx,[ctx]
        let full0 = self.e.jcc(0x5); // jne -> full
        self.e.mov_rr(RDX, RAX);
        self.e.and_ri(RDX, 4095);
        self.e.cmp_ri(RDX, 4097 - bytes);
        slows.push(self.e.jcc(0x3)); // jae -> slow（ページ跨ぎ）
        self.e.alu_rm(0x03, RAX, RBX, coff!(mem_ld_delta)); // add rax,[ctx]
        self.emit_load_data(RAX, d, w);
        self.e.xor_rr(RAX, RAX);
        dones.push(self.e.jmp());
        // 通常経路: shadow TLB を引く。rdx はページ番号のまま生きる。
        let full = self.e.pos();
        self.e.patch_to(full0, full);
        self.e.mov_rr(RCX, RDX);
        self.e.and_ri(RCX, 4095);
        self.e.shl_ri(RCX, 5);
        self.e.alu_rm(0x03, RCX, RBX, coff!(tlb_base)); // add rcx, [ctx.tlb]
        self.e.alu_rm(0x3B, RDX, RCX, 0); // cmp rdx, [rcx]
        slows.push(self.e.jcc(0x5)); // jne -> slow
        // 読み許可（Perms::R = 1）の検査。
        self.e.test8_mi(RCX, 16, 1);
        slows.push(self.e.jcc(0x4)); // jz -> slow
        // 検査を通った項目から {page, delta} を充填する。
        // delta = host_base - page_base。
        self.e.mov_mr(RBX, coff!(mem_ld_page), RDX);
        self.e.shl_ri(RDX, 12);
        self.e.neg_r(true, RDX);
        self.e.alu_rm(0x03, RDX, RCX, 8); // add rdx, [rcx+8]
        self.e.mov_mr(RBX, coff!(mem_ld_delta), RDX);
        // ページ跨ぎの検査: offset + bytes <= 4096。
        self.e.mov_rr(RDX, RAX);
        self.e.and_ri(RDX, 4095);
        self.e.cmp_ri(RDX, 4097 - bytes);
        slows.push(self.e.jcc(0x3)); // jae -> slow
        // host 番地 = host_base + offset を rdx に作って読む。
        self.e.alu_rm(0x03, RDX, RCX, 8); // add rdx, [rcx+8]
        self.emit_load_data(RDX, d, w);
        // fault_check 合流の前に rax を 0 にする（値はスロットに収めた）。
        self.e.xor_rr(RAX, RAX);
        dones.push(self.e.jmp());
        // 低速経路: ヘルパーへ。戻り道でキャッシュを捨てる
        // （lazy 充填・複製・許可変更がありうる）。
        let slow = self.e.pos();
        for p in slows {
            self.e.patch_to(p, slow);
        }
        self.rt_call_mem(
            rt::rt_load as *const (),
            &[
                Arg::Val(addr),
                Arg::Imm(u64::from(w.bits())),
                Arg::Imm(rt::pack_access(acc)),
                Arg::Ptr(d),
            ],
        );
        let done = self.e.pos();
        for p in dones {
            self.e.patch_to(p, done);
        }
    }

    /// store の高速経路。shadow TLB の項目がタグ一致・W 許可・
    /// 直接書き込み可（DIRECT_W）でページ内に収まるときだけ、
    /// ホストメモリへ直接書く。外れるときはヘルパーへ落ちる
    /// （COW の複製・コード書き込み検出・許可検査はそちら）。
    fn store_fast(&mut self, addr: Id, v: Id, w: Wid, acc: polyisa_mem::Access) {
        if pcache_enabled() {
            self.store_fast_pc(addr, v, w, acc);
            return;
        }
        let bytes = w.bytes() as i32;
        self.e.vload(RAX, addr, Wid::W64);
        // rcx = 項目の番地、rdx = ページ番号。
        self.e.mov_rr(RCX, RAX);
        self.e.shr_ri(RCX, 12);
        self.e.mov_rr(RDX, RCX);
        self.e.and_ri(RCX, 4095);
        self.e.shl_ri(RCX, 5);
        self.e.alu_rm(0x03, RCX, RBX, coff!(tlb_base)); // add rcx, [ctx.tlb]
        self.e.alu_rm(0x3B, RDX, RCX, 0); // cmp rdx, [rcx]
        let slow1 = self.e.jcc(0x5); // jne -> slow
        // 書き許可（Perms::W = 2）の検査。
        self.e.test8_mi(RCX, 16, 2);
        let slow2 = self.e.jcc(0x4); // jz -> slow
        // 直接書き込み可ビット（bit 8 = 2 バイト目の bit 0）の検査。
        self.e.test8_mi(RCX, 17, 1);
        let slow3 = self.e.jcc(0x4); // jz -> slow
        // ページ跨ぎの検査。
        self.e.mov_rr(RDX, RAX);
        self.e.and_ri(RDX, 4095);
        self.e.cmp_ri(RDX, 4097 - bytes);
        let slow4 = self.e.jcc(0x3); // jae -> slow
        // host 番地を作り、値を rdx に読んで書く。
        self.e.and_ri(RAX, 4095);
        self.e.alu_rm(0x03, RAX, RCX, 8); // add rax, [rcx+8] (host base)
        if w == Wid::W128 {
            // 16 バイトは 8 バイトずつ 2 連装で書く。値は
            // write-through のスロットにあるので半分ずつ読める。
            self.e.load(RDX, RSP, slot(v), Wid::W64, false);
            self.e.mov_mr(RAX, 0, RDX);
            self.e.load(RDX, RSP, slot(v) + 8, Wid::W64, false);
            self.e.mov_mr(RAX, 8, RDX);
        } else {
            self.e.vload(RDX, v, w);
            match w {
                Wid::W8 => self.e.mov_mr8(RAX, 0, RDX),
                Wid::W16 => self.e.mov_mr16(RAX, 0, RDX),
                Wid::W32 => self.e.mov_mr32(RAX, 0, RDX),
                Wid::W64 => self.e.mov_mr(RAX, 0, RDX),
                _ => unreachable!("store fast path は W128 まで"),
            }
        }
        // load と同じく fault_check 合流の前に rax を 0 にする。
        self.e.xor_rr(RAX, RAX);
        let done = self.e.jmp();
        let slow = self.e.pos();
        self.e.patch_to(slow1, slow);
        self.e.patch_to(slow2, slow);
        self.e.patch_to(slow3, slow);
        self.e.patch_to(slow4, slow);
        self.rt_call(
            rt::rt_store as *const (),
            &[
                Arg::Val(addr),
                Arg::Imm(u64::from(w.bits())),
                Arg::Imm(rt::pack_access(acc)),
                Arg::Ptr(v),
            ],
        );
        self.e.patch(done);
    }

    /// ページキャッシュつきの store 高速経路。考え方は
    /// `load_fast_pc` と同じで、`mem_st_*` は W+DIRECT_W の
    /// 検査を通った項目だけが充填する。DIRECT_W が充填後に
    /// 落ちうるのは予約の有効化（LdRes のヘルパー）・コード印
    /// （mark_code・コンパイル側の仕事で実行中には走らない）
    /// ・COW 複製（rt_store 等）だけで、いずれもヘルパー呼び出し
    /// 経路に乗るため帰り道の nuke で担保する。
    fn store_fast_pc(&mut self, addr: Id, v: Id, w: Wid, acc: polyisa_mem::Access) {
        let bytes = w.bytes() as i32;
        let mut dones: Vec<usize> = Vec::new();
        let mut slows: Vec<usize> = Vec::new();
        self.e.vload(RAX, addr, Wid::W64);
        // rdx = ページ番号。
        self.e.mov_rr(RDX, RAX);
        self.e.shr_ri(RDX, 12);
        // 直前に検査したページなら delta を足して書くだけ。
        self.e.alu_rm(0x3B, RDX, RBX, coff!(mem_st_page)); // cmp rdx,[ctx]
        let full0 = self.e.jcc(0x5); // jne -> full
        self.e.mov_rr(RDX, RAX);
        self.e.and_ri(RDX, 4095);
        self.e.cmp_ri(RDX, 4097 - bytes);
        slows.push(self.e.jcc(0x3)); // jae -> slow
        self.e.alu_rm(0x03, RAX, RBX, coff!(mem_st_delta)); // add rax,[ctx]
        self.emit_store_data(RAX, v, w);
        self.e.xor_rr(RAX, RAX);
        dones.push(self.e.jmp());
        // 通常経路: shadow TLB。
        let full = self.e.pos();
        self.e.patch_to(full0, full);
        self.e.mov_rr(RCX, RDX);
        self.e.and_ri(RCX, 4095);
        self.e.shl_ri(RCX, 5);
        self.e.alu_rm(0x03, RCX, RBX, coff!(tlb_base)); // add rcx, [ctx.tlb]
        self.e.alu_rm(0x3B, RDX, RCX, 0); // cmp rdx, [rcx]
        slows.push(self.e.jcc(0x5)); // jne -> slow
        // 書き許可（Perms::W = 2）と直接書き込み可（bit 8）の検査。
        self.e.test8_mi(RCX, 16, 2);
        slows.push(self.e.jcc(0x4)); // jz -> slow
        self.e.test8_mi(RCX, 17, 1);
        slows.push(self.e.jcc(0x4)); // jz -> slow
        // 検査を通った項目から {page, delta} を充填する。
        self.e.mov_mr(RBX, coff!(mem_st_page), RDX);
        self.e.shl_ri(RDX, 12);
        self.e.neg_r(true, RDX);
        self.e.alu_rm(0x03, RDX, RCX, 8); // add rdx, [rcx+8]
        self.e.mov_mr(RBX, coff!(mem_st_delta), RDX);
        // ページ跨ぎの検査。
        self.e.mov_rr(RDX, RAX);
        self.e.and_ri(RDX, 4095);
        self.e.cmp_ri(RDX, 4097 - bytes);
        slows.push(self.e.jcc(0x3)); // jae -> slow
        // host 番地を rdx に作って書く。
        self.e.alu_rm(0x03, RDX, RCX, 8); // add rdx, [rcx+8]
        self.emit_store_data(RDX, v, w);
        self.e.xor_rr(RAX, RAX);
        dones.push(self.e.jmp());
        // 低速経路。rt_store は COW・予約解除・コード検出で
        // 写像や DIRECT_W を変えうるので帰り道で nuke する。
        let slow = self.e.pos();
        for p in slows {
            self.e.patch_to(p, slow);
        }
        self.rt_call_mem(
            rt::rt_store as *const (),
            &[
                Arg::Val(addr),
                Arg::Imm(u64::from(w.bits())),
                Arg::Imm(rt::pack_access(acc)),
                Arg::Ptr(v),
            ],
        );
        let done = self.e.pos();
        for p in dones {
            self.e.patch_to(p, done);
        }
    }

    /// `Bin` のコード生成。
    /// キャッシュを全部落とす。rt_call・未変換の op・分岐など
    /// レジスタを黙って壊すものの前で呼ぶ。write-through なので
    /// 落とすだけで正しさは保たれる。
    fn vflush(&mut self) {
        if self.naive {
            for v in self.vreg.iter_mut() {
                *v = None;
            }
            self.rhead = [u32::MAX; 16];
            return;
        }
        for r in 0..16u8 {
            self.vclobber(r);
        }
    }
    /// レジスタ `r` の追跡だけを消す（r が壊れたとき）。
    /// 値は複数のエイリアスを持ち得る（Ext の no-op 化など）ので
    /// 1 本とは限らない `rhead` のチェインを辿って消す。
    /// `naive` では `vreg` の全走査で消す（照合用）。
    fn vclobber(&mut self, r: u8) {
        if self.naive {
            for v in self.vreg.iter_mut() {
                if *v == Some(r) {
                    *v = None;
                }
            }
            self.rhead[r as usize] = u32::MAX;
            return;
        }
        let mut v = self.rhead[r as usize];
        while v != u32::MAX {
            self.vreg[v as usize] = None;
            v = self.vnext[v as usize];
        }
        self.rhead[r as usize] = u32::MAX;
    }
    /// `vreg[id] = Some(r)` の連結リスト側への反映。値→レジスタ
    /// の代入は常にキャッシュにいない値にだけ起きる（def は新規、
    /// cload はミス時のみ）ので push で整合する。
    fn track(&mut self, id: Id, r: u8) {
        self.vnext[id as usize] = self.rhead[r as usize];
        self.rhead[r as usize] = id;
    }
    /// `id` の値を優先レジスタで返す。キャッシュにあれば
    /// そのレジスタを返し、なければ prefer に読んで記憶する。
    /// 呼び出し側は返ったレジスタをそのまま被演算子に使える。
    fn cload(&mut self, prefer: u8, id: Id, w: Wid) -> u8 {
        self.cload_excl(prefer, id, w, &[])
    }
    /// `excl` のレジスタは in-flight の被演算子が入っている
    /// 可能性があるので eviction 対象から外す。
    fn cload_excl(&mut self, prefer: u8, id: Id, w: Wid, excl: &[u8]) -> u8 {
        if let Some(r) = self.vreg.get(id as usize).copied().flatten() {
            return r;
        }
        // 複数回使われる値は永続レジスタ（rsi/rdi/r8/r9）に載せる。
        // 非算術 op が rax/rcx/rdx を壊しても生き残る。
        const PERSIST: [u8; 4] = [RSI, RDI, R8, R9];
        let multi = self.uses.get(id as usize).copied().unwrap_or(0) >= 2;
        // prefer が excl に入っている（in-flight の被演算子がいる）
        // なら別のスクラッチを選ぶ。選ばないとロードで被演算子を
        // 上書きする。
        let prefer = if excl.contains(&prefer) {
            [RAX, RCX, RDX]
                .into_iter()
                .find(|r| !excl.contains(r))
                .unwrap_or(prefer)
        } else {
            prefer
        };
        let r = if multi {
            let mut picked = None;
            for k in 0..PERSIST.len() {
                let cand = PERSIST[(self.prot + k) % PERSIST.len()];
                if !excl.contains(&cand) {
                    picked = Some(cand);
                    self.prot += k + 1;
                    break;
                }
            }
            picked.unwrap_or(prefer)
        } else {
            prefer
        };
        self.vclobber(r);
        self.e.load(r, RSP, slot(id), w, false);
        if (id as usize) < self.slotread.len() {
            self.slotread[id as usize] = true;
        }
        self.vreg[id as usize] = Some(r);
        self.track(id, r);
        r
    }
    /// 破壊的 reuse が許されるレジスタか。r12-r15 はフィールド
    /// キャッシュで、Get のエイリアスで値が載りうるが、書き込むと
    /// フィールドそのものが壊れるので対象外。
    fn scratch_reg(r: u8) -> bool {
        !matches!(r, R12 | R13 | R14 | R15)
    }

    /// 条件値のテスト。キャッシュにあればレジスタのバイト test、
    /// なければスロットを読むが slotread を立てる（deadstore の
    /// 不変条件: スロットを読む経路はすべて記録する）。
    fn gtest_cond(&mut self, c: Id) {
        if let Some(r) = self.vreg.get(c as usize).copied().flatten() {
            self.e.test8_rr(r);
        } else {
            self.e.cmp8_m(RSP, slot(c));
            if (c as usize) < self.slotread.len() {
                self.slotread[c as usize] = true;
            }
        }
    }
    /// write-through の書き出し。スロットに書いたうえで、
    /// レジスタが値を保持していることを記憶する。
    fn cstore(&mut self, id: Id, r: u8, w: Wid) {
        let dead = self
            .deadstore
            .as_ref()
            .is_some_and(|ds| ds.get(id as usize).copied().unwrap_or(false));
        if !dead {
            self.e.store(RSP, slot(id), r, w);
        }
        // 同じ値を保持していた他レジスタの記憶を消す
        // （重複はないはずだが幅違いの読みに備えて単独にする）。
        self.vreg[id as usize] = Some(r);
        self.track(id, r);
    }
    /// `id` がキャッシュにあるときのレジスタ。
    fn cached(&self, id: Id) -> Option<u8> {
        self.vreg.get(id as usize).copied().flatten()
    }

    /// Cmp の emission。W128 はヘルパー。W32/W64 は aware:
    /// 被演算子をキャッシュから任意レジスタで受け、幅正確に比較し、
    /// 死んだ被演算子のレジスタに結果を破壊的に置く。
    /// 幅正確 cmp なので被演算子の正準形を仮定しない。
    /// 結果は setcc+movzx で全ビット正準化（0/1）してから cstore。
    fn gen_cmp(&mut self, d: Id, op: Cmp, a: Id, b: Id, w: Wid) {
        if w == Wid::W128 {
            // x86 ゲストの 64 ビット除算はガード検査が W128 比較に
            // なるので頻出する。hi の比較で決着し、等しければ lo で
            // 決める。符号ありは hi を符号比較し、lo は hi が共通の
            // 定数だけずれるので符号なし比較でよい。Eq/Ne は xor で
            // 畳んで分岐なし。
            if matches!(op, Cmp::Eq | Cmp::Ne) {
                self.e.load(RAX, RSP, slot(a), Wid::W64, false);
                self.e.alu_rm(0x33, RAX, RSP, slot(b)); // xor rax, [b.lo]
                self.e.load(RDX, RSP, slot(a) + 8, Wid::W64, false);
                self.e.alu_rm(0x33, RDX, RSP, slot(b) + 8);
                self.e.alu_rr_w(true, 0x0B, RAX, RDX); // or rax, rdx
                let cc = Self::cmp_cc(op);
                self.e.setcc_al(cc);
                self.vclobber(RAX);
                self.vclobber(RDX);
                self.e.st8(RSP, slot(d), RAX);
                return;
            }
            // hi の決着条件: 方向別に「これなら真」「これなら偽」。
            let (cc_true, cc_false) = match op {
                Cmp::LtU | Cmp::LeU => (0x2u8, 0x7u8), // jb / ja
                Cmp::GtU | Cmp::GeU => (0x7, 0x2),
                Cmp::LtS | Cmp::LeS => (0xC, 0xF), // jl / jg
                _ => (0xF, 0xC),
            };
            // hi 比較。cmp rax, [b.hi]。
            self.e.load(RAX, RSP, slot(a) + 8, Wid::W64, false);
            self.e.alu_rm(0x3B, RAX, RSP, slot(b) + 8);
            let to_true = self.e.jcc(cc_true);
            let to_false = self.e.jcc(cc_false);
            // hi が等しい: lo は符号なし比較。signed の op は
            // unsigned の対応に読み替える。
            let fine = match op {
                Cmp::LtS => Cmp::LtU,
                Cmp::LeS => Cmp::LeU,
                Cmp::GtS => Cmp::GtU,
                Cmp::GeS => Cmp::GeU,
                _ => op,
            };
            self.e.load(RAX, RSP, slot(a), Wid::W64, false);
            self.e.alu_rm(0x3B, RAX, RSP, slot(b));
            let cc = Self::cmp_cc(fine);
            self.e.setcc_al(cc);
            let done = self.e.jmp();
            // 決着パス: 真なら 1、偽なら 0。
            let tpos = self.e.pos();
            self.e.patch(to_true);
            let _ = tpos;
            self.e.mov_ri(RAX, 1);
            let done2 = self.e.jmp();
            self.e.patch(to_false);
            self.e.xor_rr(RAX, RAX);
            self.e.patch(done);
            self.e.patch(done2);
            self.vclobber(RAX);
            self.vclobber(RDX);
            self.e.st8(RSP, slot(d), RAX);
            return;
        }
        if !matches!(w, Wid::W32 | Wid::W64) {
            // W8/W16 はスロット経由。signed 比較は符号拡張で読む:
            // 0 拡張のまま 64 ビット cmp すると負の値が巨大な正数に
            // 見えて順序が逆転する。unsigned は 0 拡張どうしなので
            // 64 ビット cmp で大小が保たれる。
            let signed = matches!(op, Cmp::LtS | Cmp::GtS | Cmp::LeS | Cmp::GeS);
            if signed {
                self.e.vsload(RAX, a, w);
                self.e.vsload(RCX, b, w);
            } else {
                self.e.vload(RAX, a, w);
                self.e.vload(RCX, b, w);
            }
            self.e.cmp_rr(RAX, RCX);
            let cc = Self::cmp_cc(op);
            self.e.setcc_al(cc);
            self.vclobber(RAX);
            self.e.st8(RSP, slot(d), RAX);
            return;
        }
        let wide = w == Wid::W64;
        let cc = Self::cmp_cc(op);
        let ra = self.cload_excl(RAX, a, w, &[]);
        // 定数被演算子の即値折り込み。W32 は生ビットがそのまま
        // 入るので常に畳める。W64 は符号拡張 imm32 で表せるときだけ。
        let kb = self.kmap.get(b as usize).copied().flatten();
        let imm = kb.and_then(|v| {
            if wide {
                let v32 = v as u64 as i64 as i32;
                if i64::from(v32) == v as u64 as i64 {
                    Some(v32)
                } else {
                    None
                }
            } else {
                Some(v as u32 as i32)
            }
        });
        let rb = if imm.is_none() {
            Some(self.cload_excl(RCX, b, w, &[ra]))
        } else {
            None
        };
        // 比較は読むだけなので、cmp を先に出せば結果レジスタは
        // 被演算子を壊してよいかだけで決められる。
        if let Some(v32) = imm {
            self.e.cmp_ri_w(wide, ra, v32);
        } else {
            self.e.cmp_rr_w(wide, ra, rb.unwrap());
        }
        // 結果の置き場: この位置で死ぬ被演算子のレジスタを破壊的に
        // 使う。両方生きていれば被演算子と被らないスクラッチ。
        // 破壊的 reuse は無効化中: cmp 単独（maxpos=0 で Bin を全止め）
        // では verify クリーン、Bin 単独でもクリーンだが、両方有効だと
        // 0x47a547（flags 合成ブロック）で divergence する。相互作用の
        // 構造は未解明 — plan7 の記録を参照。
        let dead_a = false;
        let dead_b = false;
        let rd = if dead_a {
            ra
        } else if dead_b && rb.is_some() {
            rb.unwrap()
        } else {
            [RAX, RCX, RDX]
                .into_iter()
                .find(|r| Some(*r) != Some(ra) && Some(*r) != rb)
                .unwrap_or(RDX)
        };
        // setcc は下位バイトだけ書く。movzx で全ビット正準化する。
        // movzx は旗を壊さないので setcc の結果に影響しない。
        self.e.setcc_rb(cc, rd);
        self.e.movzx_r32_r8(rd, rd);
        self.vclobber(rd);
        self.cstore(d, rd, Wid::W1);
    }

    /// 比較演算に対応する x86 コンディションコード。
    fn cmp_cc(op: Cmp) -> u8 {
        match op {
            Cmp::Eq => 0x4,
            Cmp::Ne => 0x5,
            Cmp::LtU => 0x2,
            Cmp::LtS => 0xC,
            Cmp::GtU => 0x7,
            Cmp::GtS => 0xF,
            Cmp::LeU => 0x6,
            Cmp::LeS => 0xE,
            Cmp::GeU => 0x3,
            Cmp::GeS => 0xD,
        }
    }

    /// x86 融合旗 op。被演算子でホストの算術を再実行し、
    /// ホストの旗を lahf/seto で抽出する。x86-on-x86 では
    /// 旗の意味が一致するので、IR での数十命令の展開が
    /// 十数命令の抜き出しで済む。出力は 6 旗のビットだけで、
    /// 旧フラグとの併合は IR 側の通常の命令が行う
    /// （併合を IR に残すと flags_chain が連鎖を切断できる）。
    /// W32/W64 のみ。logic の AF はホストでは不定なのでマスクで外す。
    fn gen_flags_x86(&mut self, d: Id, kind: u8, x: Id, y: Id, v: Id, w: Wid) {
        let wide = w == Wid::W64;
        let xv = if kind == 2 { v } else { x };
        if wide {
            self.e.mov_rm(RCX, RSP, slot(xv));
        } else {
            self.e.mov_rm32(RCX, RSP, slot(xv));
        }
        match kind {
            0 => self.e.alu_rm_w(wide, 0x03, RCX, RSP, slot(y)), // add
            1 => self.e.alu_rm_w(wide, 0x2B, RCX, RSP, slot(y)), // sub
            _ => self.e.test_rr_w(wide, RCX),
        }
        // 旗を抜き出す。ah = SF:ZF:0:AF:0:PF:1:CF。
        self.e.lahf();
        self.e.setcc_r(0x0, RCX); // seto cl
        self.e.movzx_r32_r8(RCX, RCX);
        self.e.shl_ri32(RCX, 11);
        self.e.movzx_eax_ah();
        let mask: i32 = if kind == 2 { 0xC5 } else { 0xD5 };
        self.e.and_ri32(RAX, mask);
        self.e.or_rr32(RAX, RCX);
        self.e.mov_mr32(RSP, slot(d), RAX);
    }

    /// 融合分岐の旗立て。`gen_flags_x86` の再実行部だけを行い、
    /// ホスト旗を生きたままにする（直後に jcc が続く）。
    fn gen_flag_set(&mut self, fb: FusedBr) {
        if fb.wide {
            self.e.mov_rm(RCX, RSP, slot(fb.xv));
        } else {
            self.e.mov_rm32(RCX, RSP, slot(fb.xv));
        }
        match fb.kind {
            0 => self.e.alu_rm_w(fb.wide, 0x03, RCX, RSP, slot(fb.y)), // add
            1 => self.e.alu_rm_w(fb.wide, 0x2B, RCX, RSP, slot(fb.y)), // sub
            _ => self.e.test_rr_w(fb.wide, RCX),
        }
        self.vclobber(RCX);
    }

    fn gen_bin(&mut self, d: Id, op: BinOp, a: Id, b: Id, w: Wid) {
        // キャッシュ対応でないパス（W128・シフト・ヘルパー）は
        // レジスタを黙って使うので先に落とす。
        let aware = matches!(
            op,
            BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor
        ) && w != Wid::W128;
        if !aware {
            self.vflush();
        }
        // W128 のシフト。カウントで 3 分岐: <64 は shld/shrd で跨ぎ
        // ビットを運び、64〜127 は半分がそのまま移動、128 以上は 0。
        // x86 のシフトはカウントを 6 ビットにマスクするので 64〜127 の
        // 経路では引かずにそのまま cl を使える。
        if matches!(op, BinOp::Shl | BinOp::ShrL) && w == Wid::W128 {
            let right = op == BinOp::ShrL;
            self.e.load(RCX, RSP, slot(b), Wid::W64, false);
            self.e.load(RAX, RSP, slot(b) + 8, Wid::W64, false);
            self.e.cmp_ri(RAX, 0);
            let to_zero1 = self.e.jcc(0x5); // jne -> zero
            self.e.cmp_ri(RCX, 128);
            let to_zero2 = self.e.jcc(0x3); // jae -> zero
            self.e.cmp_ri(RCX, 64);
            let to_ge64 = self.e.jcc(0x3); // jae -> ge64
            // c < 64: 跨ぎビットあり。
            self.e.load(RAX, RSP, slot(a), Wid::W64, false);
            self.e.load(RDX, RSP, slot(a) + 8, Wid::W64, false);
            if right {
                // lo = (alo >> c) | (ahi << (64-c))、hi = ahi >> c。
                self.e.shd_cl(true, RAX, RDX);
                self.e.shift_cl(5, RDX);
                self.e.store(RSP, slot(d), RAX, Wid::W64);
                self.e.store(RSP, slot(d) + 8, RDX, Wid::W64);
            } else {
                // hi = (ahi << c) | (alo >> (64-c))、lo = alo << c。
                self.e.shd_cl(false, RDX, RAX);
                self.e.shift_cl(4, RAX);
                self.e.store(RSP, slot(d), RAX, Wid::W64);
                self.e.store(RSP, slot(d) + 8, RDX, Wid::W64);
            }
            let done1 = self.e.jmp();
            // 64 <= c < 128: 半分がそのまま反対側へ。
            self.e.patch(to_ge64);
            self.e.load(
                RAX,
                RSP,
                slot(a) + if right { 8 } else { 0 },
                Wid::W64,
                false,
            );
            self.e.shift_cl(if right { 5 } else { 4 }, RAX);
            self.e.xor_rr(RDX, RDX);
            if right {
                self.e.store(RSP, slot(d), RAX, Wid::W64);
                self.e.store(RSP, slot(d) + 8, RDX, Wid::W64);
            } else {
                self.e.store(RSP, slot(d) + 8, RAX, Wid::W64);
                self.e.store(RSP, slot(d), RDX, Wid::W64);
            }
            let done2 = self.e.jmp();
            // c >= 128 またはカウント上位が非零: 0。
            self.e.patch(to_zero1);
            self.e.patch(to_zero2);
            self.e.xor_rr(RAX, RAX);
            self.e.store(RSP, slot(d), RAX, Wid::W64);
            self.e.store(RSP, slot(d) + 8, RAX, Wid::W64);
            self.e.patch(done1);
            self.e.patch(done2);
            return;
        }
        // W128 の加減算は add/adc（sub/sbb）の連鎖。下位の CF を
        // 上位にそのまま繋げる。途中で host の旗を壊す命令を挟まない。
        if matches!(op, BinOp::Add | BinOp::Sub) && w == Wid::W128 {
            let (opcode, cfc) = match op {
                BinOp::Add => (0x03, 0x13), // add / adc
                _ => (0x2B, 0x1B),          // sub / sbb
            };
            self.e.load(RAX, RSP, slot(a), Wid::W64, false);
            self.e.alu_rm(opcode, RAX, RSP, slot(b));
            self.e.load(RCX, RSP, slot(a) + 8, Wid::W64, false);
            // load は旗を壊さないので adc/sbb に CF が届く。
            self.e.alu_rm(cfc, RCX, RSP, slot(b) + 8);
            self.e.store(RSP, slot(d), RAX, Wid::W64);
            self.e.store(RSP, slot(d) + 8, RCX, Wid::W64);
            return;
        }
        // ビット単位の演算は幅に無関係なので、W128 は上下 64 ビットの
        // 2 回に分けて inline できる。
        if matches!(op, BinOp::And | BinOp::Or | BinOp::Xor) && w == Wid::W128 {
            let opcode = match op {
                BinOp::And => 0x23,
                BinOp::Or => 0x0B,
                _ => 0x33,
            };
            for half in 0..2i32 {
                let off = half * 8;
                self.e.load(RAX, RSP, slot(a) + off, Wid::W64, false);
                self.e.alu_rm(opcode, RAX, RSP, slot(b) + off);
                self.e.store(RSP, slot(d) + off, RAX, Wid::W64);
            }
            return;
        }
        match op {
            BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor
                if matches!(w, Wid::W8 | Wid::W16) =>
            {
                let opcode = match op {
                    BinOp::Add => 0x03,
                    BinOp::Sub => 0x2B,
                    BinOp::And => 0x23,
                    BinOp::Or => 0x0B,
                    _ => 0x33,
                };
                self.e.vload(RAX, a, w);
                self.e.alu_rm(opcode, RAX, RSP, slot(b));
                self.e.vstore(d, RAX, w);
            }
            // W8/W16 は正準形を保てないので caching/破壊の対象外:
            // 8/16 ビット演算は上位をクリアしない partial write で、
            // 32 ビット演算では幅を超えたゴミが残る。常にスロット経由の
            // 素直な emission にする（write-through で常に正しい）。
            BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor
                if matches!(w, Wid::W32 | Wid::W64) =>
            {
                let opcode = match op {
                    BinOp::Add => 0x03,
                    BinOp::Sub => 0x2B,
                    BinOp::And => 0x23,
                    BinOp::Or => 0x0B,
                    _ => 0x33,
                };
                // 値レジスタキャッシュ経由。スロットは write-through で
                // 常に正しいので、レジスタにある被演算子は読み直さない。
                // 定数は即値に折り込み、可換なら後ろの被演算子に回す。
                let commutative = !matches!(op, BinOp::Sub);
                let (a, b) = if commutative
                    && self.kmap.get(a as usize).copied().flatten().is_some()
                    && self.kmap.get(b as usize).copied().flatten().is_none()
                {
                    (b, a)
                } else {
                    (a, b)
                };
                let kb = self.kmap.get(b as usize).copied().flatten();
                let imm = kb.and_then(|v| {
                    let v32 = v as u64 as i64 as i32;
                    if i64::from(v32) == v as u64 as i64 {
                        Some(v32)
                    } else {
                        None
                    }
                });
                // 静的 liveness で a がこの op で死ぬなら、a のレジスタで
                // 破壊的に演算する — write-through でスロットは常に正しい
                // ので壊しても読み直せる。連鎖ではコピーが要らない。
                // 幅正確な演算にするのは正準形のため: W32 の 32 ビット
                // 演算は上位を自動で 0 にし、レジスタの値がつねに
                // ゼロ拡張済みになる（64 ビット演算だと W32 値の桁上がりで
                // 上位が汚れ、cmp 等にゴミが伝播する）。
                let wide = w == Wid::W64;
                let maxpos = std::env::var("POLYISA_JIT_DESTRUCT_MAXPOS")
                    .ok()
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or(u32::MAX);
                let ra = self.cload_excl(RAX, a, w, &[]);
                let dead_a = self.destruct
                    && self.depth == 1
                    && a != b
                    && self.pos < maxpos
                    && Self::scratch_reg(ra)
                    && self.lastuse.get(a as usize).copied().unwrap_or(0) == self.pos;
                let dst = if dead_a {
                    ra
                } else {
                    if ra != RAX {
                        self.e.mov_rr(RAX, ra);
                    }
                    RAX
                };
                if let Some(v32) = imm {
                    if wide {
                        self.e.alu_ri(opcode, dst, v32);
                    } else {
                        self.e.alu_ri32(opcode, dst, v32);
                    }
                } else if let Some(rb) = self.cached(b) {
                    if rb != dst {
                        self.e.alu_rr_w(wide, opcode, dst, rb);
                    } else {
                        if (b as usize) < self.slotread.len() {
                            self.slotread[b as usize] = true;
                        }
                        self.e.alu_rm_w(wide, opcode, dst, RSP, slot(b));
                    }
                } else {
                    if (b as usize) < self.slotread.len() {
                        self.slotread[b as usize] = true;
                    }
                    self.e.alu_rm_w(wide, opcode, dst, RSP, slot(b));
                }
                // 演算は dst を壊す（a の値はスロットから読み直せる）。
                self.vclobber(dst);
                self.cstore(d, dst, w);
            }
            // 乗算の上位。x86 の 1 被演算子 mul/imul は rdx:rax に
            // 全桁を出すので上位は rdx を取るだけ。ヘルパーだと
            // 1 回 10-20ns の ABI 呼び出しで、hot loop の除算
            // （magic number 除算は mulh にコンパイルされる）を
            // 直撃する。W32/W64 のみ — W8/W16 は partial write を
            // 避けてヘルパーのまま。Mulhsu は符号の混ざる修正項が
            // 要るので後回し。
            BinOp::Mulh | BinOp::Mulhu if matches!(w, Wid::W32 | Wid::W64) => {
                let wide = w == Wid::W64;
                self.e.vload(RAX, a, w);
                if matches!(op, BinOp::Mulhu) {
                    self.e.mul1_rm(wide, RSP, slot(b));
                } else {
                    self.e.imul1_rm(wide, RSP, slot(b));
                }
                self.vclobber(RAX);
                self.vclobber(RDX);
                self.e.vstore(d, RDX, w);
            }
            BinOp::Mul if w != Wid::W128 => {
                self.e.vload(RAX, a, w);
                self.e.imul_rm(RAX, RSP, slot(b));
                self.e.vstore(d, RAX, w);
            }
            // 除算・剰余。IR は全域定義（0 除算: 商は全ビット 1・剰余は
            // 被除数、MIN/-1 は wrapping）なので host の div/idiv は
            // #DE を起こさないようガードして使う。ヘルパー落ちだと
            // vflush つきの ABI 呼出が乗り、hash や magic number を
            // 伴わない生の除算を直撃する。W8/W16 は partial write を
            // 避けてヘルパーのまま。
            // W128 の除算。x86 ゲストの 64 ビット除算は rdx:rax/除数の
            // 構造上 W128 で IR に載るが、実際は hi が正準形(符号なしは 0、
            // 符号ありは lo の符号拡張)であることが殆ど。その場合は
            // 64 ビットのネイティブ除算に縮退できる（cpubench では
            // rt_alu の実質全部がこの経路）。非正準はヘルパーへ。
            BinOp::Udiv | BinOp::Urem if w == Wid::W128 => {
                // 正準形の検査: a.hi == 0 && b.hi == 0。
                self.e.load(RDX, RSP, slot(b) + 8, Wid::W64, false);
                self.e.test_rr(RDX, RDX);
                let slow1 = self.e.jcc(0x5); // jnz -> slow
                self.e.load(RDX, RSP, slot(a) + 8, Wid::W64, false);
                self.e.test_rr(RDX, RDX);
                let slow2 = self.e.jcc(0x5); // jnz -> slow
                // narrow: lo 同士の 64 ビット符号なし除算。
                self.e.load(RCX, RSP, slot(b), Wid::W64, false);
                self.e.test_rr(RCX, RCX);
                let zero = self.e.jcc(0x4); // jz -> 0 除算
                self.e.load(RAX, RSP, slot(a), Wid::W64, false);
                self.e.xor_rr(RDX, RDX);
                self.e.div1_rm(true, RSP, slot(b));
                if op == BinOp::Urem {
                    self.e.mov_rr(RAX, RDX);
                }
                // 結果の hi は 0（商も剰余も 64 ビットに収まる）。
                self.e.xor_rr(RDX, RDX);
                let done1 = self.e.jmp();
                self.e.patch(zero);
                if op == BinOp::Udiv {
                    // 商は 128 ビット全て 1。
                    self.e.alu_ri(0x0B, RAX, -1);
                    self.e.mov_rr(RDX, RAX);
                } else {
                    // 剰余は被除数そのもの（hi は検査済みで 0）。
                    self.e.load(RAX, RSP, slot(a), Wid::W64, false);
                    self.e.xor_rr(RDX, RDX);
                }
                self.e.patch(done1);
                let donefast = self.e.jmp();
                // slow: ヘルパーへ。
                self.e.patch(slow1);
                self.e.patch(slow2);
                self.rt_call(
                    rt::rt_alu as *const (),
                    &[
                        Arg::Imm(rt::bin_code(op)),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Ptr(a),
                        Arg::Ptr(b),
                        Arg::Ptr(d),
                    ],
                );
                let doneslow = self.e.jmp();
                // 合流: RAX/RDX に lo/hi が乗っている経路だけ書く。
                self.e.patch(donefast);
                self.e.store(RSP, slot(d), RAX, Wid::W64);
                self.e.store(RSP, slot(d) + 8, RDX, Wid::W64);
                self.vclobber(RAX);
                self.vclobber(RCX);
                self.vclobber(RDX);
                self.e.patch(doneslow);
            }
            BinOp::Udiv | BinOp::Urem if matches!(w, Wid::W32 | Wid::W64) => {
                let wide = w == Wid::W64;
                self.e.vload(RCX, b, w);
                self.e.test_rr(RCX, RCX);
                let zero = self.e.jcc(0x4); // jz -> 0 除算
                self.e.vload(RAX, a, w);
                self.e.xor_rr(RDX, RDX);
                self.e.div1_rm(wide, RSP, slot(b));
                if op == BinOp::Urem {
                    self.e.mov_rr(RAX, RDX);
                }
                let done = self.e.jmp();
                self.e.patch(zero);
                match op {
                    BinOp::Udiv => self.e.alu_ri(0x0B, RAX, -1), // or rax,-1
                    _ => self.e.vload(RAX, a, w),                // 剰余は被除数
                }
                self.e.patch(done);
                self.vclobber(RAX);
                self.vclobber(RDX);
                self.e.vstore(d, RAX, w);
            }
            BinOp::Sdiv | BinOp::Srem if w == Wid::W128 => {
                // 正準形: hi は lo の bit63 の符号拡張。xor で潰して
                // ZF を見る（cmp のレジスタ形がないため）。
                // 除数の検査。
                self.e.load(RDX, RSP, slot(b) + 8, Wid::W64, false);
                self.e.load(RCX, RSP, slot(b), Wid::W64, false);
                self.e.mov_rr(RAX, RCX);
                self.e.sar_ri(RAX, 63);
                self.e.xor_rr(RDX, RAX);
                let slow1 = self.e.jcc(0x5); // jnz -> slow
                // 被除数の検査。RAX に lo を残す（dividend として使う）。
                self.e.load(RDX, RSP, slot(a) + 8, Wid::W64, false);
                self.e.load(RAX, RSP, slot(a), Wid::W64, false);
                self.e.mov_rr(RCX, RAX);
                self.e.sar_ri(RCX, 63);
                self.e.xor_rr(RDX, RCX);
                let slow2 = self.e.jcc(0x5); // jnz -> slow
                // narrow。RAX = dividend lo。除数の 0 と -1 を検査。
                self.e.load(RCX, RSP, slot(b), Wid::W64, false);
                self.e.test_rr(RCX, RCX);
                let zero = self.e.jcc(0x4); // jz -> 0 除算
                self.e.cmp_ri(RCX, -1);
                let dodiv = self.e.jcc(0x5); // jnz -> 通常除算
                // 除数 -1: 商は 0-a（wrapping neg）、剰余は 0。
                if op == BinOp::Sdiv {
                    self.e.neg_r(true, RAX);
                } else {
                    self.e.xor_rr(RAX, RAX);
                }
                let writehi1 = self.e.jmp();
                self.e.patch(dodiv);
                // cqo は hi を正しく符号拡張する（正準形なので一致）。
                self.e.cqo(true);
                self.e.idiv1_rm(true, RSP, slot(b));
                if op == BinOp::Srem {
                    self.e.mov_rr(RAX, RDX);
                }
                self.e.patch(writehi1);
                // 結果は i64 に収まる — hi は符号拡張。
                self.e.mov_rr(RDX, RAX);
                self.e.sar_ri(RDX, 63);
                let done1 = self.e.jmp();
                self.e.patch(zero);
                if op == BinOp::Sdiv {
                    self.e.alu_ri(0x0B, RAX, -1);
                    self.e.mov_rr(RDX, RAX);
                } else {
                    // 剰余は被除数そのもの（hi も残す）。
                    self.e.load(RAX, RSP, slot(a), Wid::W64, false);
                    self.e.load(RDX, RSP, slot(a) + 8, Wid::W64, false);
                }
                self.e.patch(done1);
                let donefast = self.e.jmp();
                self.e.patch(slow1);
                self.e.patch(slow2);
                self.rt_call(
                    rt::rt_alu as *const (),
                    &[
                        Arg::Imm(rt::bin_code(op)),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Ptr(a),
                        Arg::Ptr(b),
                        Arg::Ptr(d),
                    ],
                );
                let doneslow = self.e.jmp();
                self.e.patch(donefast);
                self.e.store(RSP, slot(d), RAX, Wid::W64);
                self.e.store(RSP, slot(d) + 8, RDX, Wid::W64);
                self.vclobber(RAX);
                self.vclobber(RCX);
                self.vclobber(RDX);
                self.e.patch(doneslow);
            }
            BinOp::Sdiv | BinOp::Srem if matches!(w, Wid::W32 | Wid::W64) => {
                let wide = w == Wid::W64;
                // 除数は符号拡張で読み -1 との比較を 64 ビットで揃える。
                self.e.vsload(RCX, b, w);
                self.e.test_rr(RCX, RCX);
                let zero = self.e.jcc(0x4); // jz -> 0 除算
                self.e.cmp_ri(RCX, -1);
                let minus1 = self.e.jcc(0x5); // jnz -> 通常の除算
                // 除数 -1: 商は 0-a（wrapping neg — MIN/-1 も MIN に
                // 潰れて正しい）、剰余は 0。
                match op {
                    BinOp::Sdiv => {
                        self.e.vload(RAX, a, w);
                        self.e.neg_r(wide, RAX);
                    }
                    _ => self.e.xor_rr(RAX, RAX),
                }
                let done1 = self.e.jmp();
                self.e.patch(minus1);
                self.e.vload(RAX, a, w);
                self.e.cqo(wide);
                self.e.idiv1_rm(wide, RSP, slot(b));
                if op == BinOp::Srem {
                    self.e.mov_rr(RAX, RDX);
                }
                let done2 = self.e.jmp();
                self.e.patch(zero);
                match op {
                    BinOp::Sdiv => self.e.alu_ri(0x0B, RAX, -1),
                    _ => self.e.vload(RAX, a, w),
                }
                self.e.patch(done1);
                self.e.patch(done2);
                self.vclobber(RAX);
                self.vclobber(RDX);
                self.e.vstore(d, RAX, w);
            }
            BinOp::Shl | BinOp::ShrL | BinOp::ShrA
                if w != Wid::W128 && std::env::var_os("POLYISA_JIT_NOSHIFT").is_none() =>
            {
                // 回数が定数なら cmp+jae+xor の分岐ごと消える。
                // c < 幅なら即値シフト 1 命令、c >= 幅なら 0/符号埋めだけ。
                if let Some(kc) = self.kmap.get(b as usize).copied().flatten() {
                    let wb = u128::from(w.bits());
                    match op {
                        BinOp::ShrA => self.e.vsload(RAX, a, w),
                        _ => self.e.vload(RAX, a, w),
                    }
                    if kc < wb {
                        if kc != 0 {
                            match op {
                                BinOp::Shl => self.e.shl_ri(RAX, kc as u8),
                                BinOp::ShrL => self.e.shr_ri(RAX, kc as u8),
                                _ => self.e.sar_ri(RAX, kc as u8),
                            }
                        }
                    } else {
                        match op {
                            // 符号ビットの複製だけが残る。
                            BinOp::ShrA => self.e.sar_ri(RAX, 63),
                            _ => self.e.xor_rr(RAX, RAX),
                        }
                    }
                    self.e.vstore(d, RAX, w);
                    return;
                }
                match op {
                    BinOp::ShrA => self.e.vsload(RAX, a, w),
                    _ => self.e.vload(RAX, a, w),
                }
                self.e.vload(RCX, b, w);
                self.e.cmp_ri(RCX, w.bits() as i32);
                // n >= w は別扱い。
                let big = self.e.jcc(0x3); // jae
                match op {
                    BinOp::Shl => self.e.shift_cl(4, RAX),
                    BinOp::ShrL => self.e.shift_cl(5, RAX),
                    _ => self.e.shift_cl(7, RAX),
                }
                let done = self.e.jmp();
                self.e.patch(big);
                match op {
                    // 符号埋め。
                    BinOp::ShrA => self.e.sar_ri(RAX, 63),
                    _ => self.e.xor_rr(RAX, RAX),
                }
                self.e.patch(done);
                self.e.vstore(d, RAX, w);
            }
            _ => {
                // 幅 128・除算・mulh・浮動小数点はヘルパーへ。
                self.rt_call(
                    rt::rt_alu as *const (),
                    &[
                        Arg::Imm(rt::bin_code(op)),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Ptr(a),
                        Arg::Ptr(b),
                        Arg::Ptr(d),
                    ],
                );
            }
        }
    }
}

/// POLYISA_JIT_DSCHECK: deadstore 解析の結果を旧来の捨て emission
/// シミュレーションと照合する診断。ずれたら panic（意味論一致の
/// 検査は正しさの要点なので黙って進めない）。
fn dscheck_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_JIT_DSCHECK").is_some())
}

/// deadstore 解析: `Gen` が emission 中に回している値レジスタ
/// キャッシュ（`vreg`）の状態遷移だけを再生し、スロットを読む値を
/// `slotread` に記録する。バイトは出さない。
/// `gen_ops`/`gen_inst`/`gen_bin`/`gen_cmp`/`Sel` の分岐構造と
/// 状態効果を 1 対 1 で対応させることが正しさの要点。対応関係は
/// `dead_scan_matches_emission`（テスト）と POLYISA_JIT_DSCHECK
/// （実 IR での実行時照合）が検査する。
/// `Gen` の `vclobber`/`vflush` は値に別レジスタの別名が載りうる
/// （Ext の再利用など）ために `vreg` 全走査で消しており、それが
/// パス 1 のコストの本体だった。ここではレジスタ→値の連結リスト
/// （`rhead`/`vnext`）を別途持って clobber を常駐値分だけにする。
/// 値→レジスタの代入は常に空の値にだけ起きる（def は新規・cload
/// はミス時のみ）ので、代入点で push・消去点でリストを辿って
/// 消せば `vreg` と整合する。`Gen` 側の `rval` は emission で
/// 読まれないので持たない。
struct Sim<'a> {
    t: &'a ScanTabs,
    /// 値レジスタキャッシュ（`Gen::vreg` に対応）。
    vreg: Vec<Option<u8>>,
    /// レジスタ→そのレジスタを保持する値の連結リスト頭。
    rhead: [u32; 16],
    /// 値→同じレジスタを保持する次の値（rhead のチェイン）。
    vnext: Vec<u32>,
    /// スロットが読まれた値（`Gen::slotread` に対応）。
    slotread: Vec<bool>,
    /// 永続レジスタの round-robin 指針。
    prot: usize,
    /// いま処理している op の位置（トップレベル番号）。
    pos: u32,
    /// If 本体のネスト深さ。
    depth: u32,
    /// 破壊的 emission の可否（POLYISA_JIT_NODESTRUCT で off）。
    destruct: bool,
    /// 破壊的 emission の位置上限（POLYISA_JIT_DESTRUCT_MAXPOS）。
    maxpos: u32,
    /// POLYISA_JIT_GETALIAS。
    getalias: bool,
    /// POLYISA_JIT_NOSEL。
    nosel: bool,
}

impl<'a> Sim<'a> {
    fn new(ir: &polyisa_ir::Ir, t: &'a ScanTabs) -> Self {
        Sim {
            t,
            vreg: vec![None; ir.wids.len()],
            rhead: [u32::MAX; 16],
            vnext: vec![u32::MAX; ir.wids.len()],
            slotread: vec![false; ir.wids.len()],
            prot: 0,
            pos: 0,
            depth: 0,
            destruct: std::env::var_os("POLYISA_JIT_NODESTRUCT").is_none(),
            maxpos: std::env::var("POLYISA_JIT_DESTRUCT_MAXPOS")
                .ok()
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(u32::MAX),
            getalias: std::env::var_os("POLYISA_JIT_GETALIAS").is_some(),
            nosel: std::env::var_os("POLYISA_JIT_NOSEL").is_some(),
        }
    }

    /// `id` のスロット読み出しを記録する。
    fn mark_read(&mut self, id: Id) {
        if (id as usize) < self.slotread.len() {
            self.slotread[id as usize] = true;
        }
    }

    /// `Gen::vflush` に対応。rt_call・未変換の op などレジスタを
    /// 黙って壊すものの前のキャッシュ破棄。フィールドレジスタへの
    /// エイリアスも落ちるので 16 本すべてを辿る。
    fn vflush(&mut self) {
        for r in 0..16u8 {
            self.vclobber(r);
        }
    }
    /// `Gen::vclobber` に対応。r が壊れたときの追跡消去。
    /// `rhead` のチェインを辿るので保持値の数だけで済む。
    fn vclobber(&mut self, r: u8) {
        let mut v = self.rhead[r as usize];
        while v != u32::MAX {
            self.vreg[v as usize] = None;
            v = self.vnext[v as usize];
        }
        self.rhead[r as usize] = u32::MAX;
    }
    /// `vreg[id] = Some(r)` の rmap 側への反映。
    fn track(&mut self, id: Id, r: u8) {
        self.vnext[id as usize] = self.rhead[r as usize];
        self.rhead[r as usize] = id;
    }
    /// `Gen::cload` に対応。
    fn cload(&mut self, prefer: u8, id: Id) -> u8 {
        self.cload_excl(prefer, id, &[])
    }
    /// `Gen::cload_excl` に対応。キャッシュ命中ならそのレジスタ、
    /// ミスなら選んだレジスタに読むとして `slotread` を立てる。
    fn cload_excl(&mut self, prefer: u8, id: Id, excl: &[u8]) -> u8 {
        if let Some(r) = self.vreg.get(id as usize).copied().flatten() {
            return r;
        }
        const PERSIST: [u8; 4] = [RSI, RDI, R8, R9];
        let multi = self.t.uses.get(id as usize).copied().unwrap_or(0) >= 2;
        let prefer = if excl.contains(&prefer) {
            [RAX, RCX, RDX]
                .into_iter()
                .find(|r| !excl.contains(r))
                .unwrap_or(prefer)
        } else {
            prefer
        };
        let r = if multi {
            let mut picked = None;
            for k in 0..PERSIST.len() {
                let cand = PERSIST[(self.prot + k) % PERSIST.len()];
                if !excl.contains(&cand) {
                    picked = Some(cand);
                    self.prot += k + 1;
                    break;
                }
            }
            picked.unwrap_or(prefer)
        } else {
            prefer
        };
        self.vclobber(r);
        self.mark_read(id);
        self.vreg[id as usize] = Some(r);
        self.track(id, r);
        r
    }
    /// `Gen::gtest_cond` に対応。キャッシュミスならスロットを読む。
    fn gtest_cond(&mut self, c: Id) {
        if self.vreg.get(c as usize).copied().flatten().is_none() {
            self.mark_read(c);
        }
    }
    /// `Gen::cstore` に対応。スロットへの書き出しは計画対象だが
    /// キャッシュ登録は常に起きる。Gen と同じく保持中のレジスタは
    /// 消さない（Ext 系のエイリアス経路では既保持が残る）。
    fn cstore(&mut self, id: Id, r: u8) {
        self.vreg[id as usize] = Some(r);
        self.track(id, r);
    }
    /// `Gen::cached` に対応。
    fn cached(&self, id: Id) -> Option<u8> {
        self.vreg.get(id as usize).copied().flatten()
    }
    /// `Gen::scratch_reg` に対応。
    fn scratch_reg(r: u8) -> bool {
        !matches!(r, R12 | R13 | R14 | R15)
    }

    /// `Gen::gen_ops` に対応。
    fn scan_ops(&mut self, ops: &[Inst]) {
        self.depth += 1;
        for (pos, i) in ops.iter().enumerate() {
            self.pos = pos as u32;
            // キャッシュ対応でない op はレジスタを黙って使うので
            // 先に落とす（write-through なので落とすだけで正しい）。
            let aware = matches!(
                i,
                Inst::Bin {
                    op: BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor,
                    w,
                    ..
                } if matches!(*w, Wid::W32 | Wid::W64)
            ) || matches!(
                i,
                Inst::Cmp { w, .. } | Inst::Sel { w, .. } if matches!(*w, Wid::W32 | Wid::W64)
            );
            if !aware {
                match i {
                    Inst::Const { .. } => self.vclobber(RAX),
                    // Get/Set は aware: 壊す経路は個別に処理する。
                    Inst::Get { .. } | Inst::Set { .. } => {}
                    _ => {
                        for r in [RAX, RCX, RDX] {
                            self.vclobber(r);
                        }
                        if op_has_rt_call(i) {
                            self.vflush();
                        }
                    }
                }
            }
            self.scan_inst(i);
        }
        self.depth -= 1;
    }

    /// `Gen::gen_inst` のキャッシュ状態効果だけを再現する。
    /// スロットを読む非 aware 経路（rt_call 引数・vload 等）は
    /// `scan_escape` が escape として拾うので、ここでは
    /// aware 経路の読み出しとキャッシュ遷移だけを扱う。
    fn scan_inst(&mut self, i: &Inst) {
        match *i {
            Inst::Get { d, off, w } => {
                if w == Wid::W128 {
                    self.vclobber(RAX);
                } else if self.getalias
                    && let Some(&(_, fr)) = self.t.cache.iter().find(|(f, _)| *f == (off, w))
                {
                    // フィールドレジスタへのエイリアス（POLYISA_JIT_GETALIAS）。
                    self.vreg[d as usize] = Some(fr);
                    self.track(d, fr);
                } else {
                    self.vclobber(RAX);
                }
            }
            Inst::Set { off, w, v } => {
                if w == Wid::W128 {
                    self.vclobber(RAX);
                } else {
                    self.cload(RAX, v);
                    // キャッシュ対象フィールドのレジスタはエイリアスして
                    // いる値を落とす（set_field の vclobber）。
                    if let Some(&(_, r)) = self.t.cache.iter().find(|(f, _)| *f == (off, w)) {
                        self.vclobber(r);
                    }
                }
            }
            Inst::Bin { d, op, a, b, w } => self.scan_bin(d, op, a, b, w),
            Inst::Cmp { d, a, b, w, .. } => self.scan_cmp(d, a, b, w),
            Inst::Sel { d, c, t, f, w } => self.scan_sel(d, c, t, f, w),
            Inst::Ext { d, op, a, to, .. } => {
                if to != Wid::W128 {
                    // Zext はキャッシュの正準形をそのまま再利用できる。
                    let ra = matches!(op, Ext::Zext).then(|| self.cached(a)).flatten();
                    if let Some(ra) = ra {
                        self.cstore(d, ra);
                    } else {
                        self.vclobber(RAX);
                        self.cstore(d, RAX);
                    }
                }
            }
            Inst::If { c, ref t, ref f } => {
                // 前処理の vflush のあと条件を読むので常にミスになる。
                self.gtest_cond(c);
                self.scan_ops(t);
                // 腕の境界と合流で落とす（Gen と同じく）。
                self.vflush();
                self.scan_ops(f);
                self.vflush();
            }
            Inst::Branch { c, .. } => self.gtest_cond(c),
            _ => {}
        }
    }

    /// `Gen::gen_cmp` に対応。
    fn scan_cmp(&mut self, d: Id, a: Id, b: Id, w: Wid) {
        if w == Wid::W128 {
            return; // ヘルパー呼び出し（前処理で flush 済み）。
        }
        if !matches!(w, Wid::W32 | Wid::W64) {
            // スロット経由。結果を置く rax の追跡だけ消す。
            self.vclobber(RAX);
            return;
        }
        let wide = w == Wid::W64;
        let ra = self.cload_excl(RAX, a, &[]);
        // 定数被演算子の即値折り込み（Gen と同じ条件）。
        let kb = self.t.kmap.get(b as usize).copied().flatten();
        let imm = kb.and_then(|v| {
            if wide {
                let v32 = v as u64 as i64 as i32;
                (i64::from(v32) == v as u64 as i64).then_some(v32)
            } else {
                Some(v as u32 as i32)
            }
        });
        let rb = if imm.is_none() {
            Some(self.cload_excl(RCX, b, &[ra]))
        } else {
            None
        };
        // 結果の置き場: dead_a/dead_b の破壊的 reuse は現状無効なので
        // 被演算子と被らないスクラッチ（Gen と同じ選択）。
        let rd = [RAX, RCX, RDX]
            .into_iter()
            .find(|r| Some(*r) != Some(ra) && Some(*r) != rb)
            .unwrap_or(RDX);
        self.vclobber(rd);
        self.cstore(d, rd);
    }

    /// `Gen::gen_inst` の `Sel` 腕に対応。
    fn scan_sel(&mut self, d: Id, c: Id, t: Id, f: Id, w: Wid) {
        if w == Wid::W128 || self.nosel {
            // W128 はスロット直読み、NOSEL は分岐形。どちらも
            // キャッシュ状態効果はない（スロット読みは escape 側）。
            return;
        }
        if matches!(w, Wid::W32 | Wid::W64) {
            // aware: c がキャッシュにいるなら eviction 対象から外す
            // （Gen が cexcl に入れるのと同じ順序で読む）。
            let cr = self.cached(c);
            let rf = self.cload_excl(RAX, f, &[]);
            let mut excl = [rf, 0];
            let mut exn = 1;
            if let Some(cr) = cr {
                excl[1] = cr;
                exn = 2;
            }
            let rt = self.cload_excl(RCX, t, &excl[..exn]);
            self.gtest_cond(c);
            // dead_f/dead_t は現状無効 — 被演算子と被らないスクラッチ。
            let rd = [RAX, RCX, RDX]
                .into_iter()
                .find(|r| *r != rf && *r != rt)
                .unwrap_or(RDX);
            self.vclobber(rd);
            self.cstore(d, rd);
        } else {
            let rf = self.cload(RAX, f);
            if rf != RAX {
                self.vclobber(RAX);
            }
            let rt = self.cload(RCX, t);
            if rt != RCX {
                self.vclobber(RCX);
            }
            self.vclobber(RAX);
            self.cstore(d, RAX);
        }
    }

    /// `Gen::gen_bin` に対応。
    fn scan_bin(&mut self, d: Id, op: BinOp, a: Id, b: Id, w: Wid) {
        let arith = matches!(
            op,
            BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor
        );
        // キャッシュ対応でないパス（W128・シフト・ヘルパー）は
        // レジスタを黙って使うので先に落とす。
        if !(arith && w != Wid::W128) {
            self.vflush();
        }
        if !(arith && matches!(w, Wid::W32 | Wid::W64)) {
            return;
        }
        // aware: 定数被演算子は即値に折り込み、可換なら後ろに回す。
        let commutative = !matches!(op, BinOp::Sub);
        let (a, b) = if commutative
            && self.t.kmap.get(a as usize).copied().flatten().is_some()
            && self.t.kmap.get(b as usize).copied().flatten().is_none()
        {
            (b, a)
        } else {
            (a, b)
        };
        let kb = self.t.kmap.get(b as usize).copied().flatten();
        let imm = kb.and_then(|v| {
            let v32 = v as u64 as i64 as i32;
            (i64::from(v32) == v as u64 as i64).then_some(v32)
        });
        let ra = self.cload_excl(RAX, a, &[]);
        let dead_a = self.destruct
            && self.depth == 1
            && a != b
            && self.pos < self.maxpos
            && Self::scratch_reg(ra)
            && self.t.lastuse.get(a as usize).copied().unwrap_or(0) == self.pos;
        let dst = if dead_a { ra } else { RAX };
        if imm.is_none() && self.cached(b).is_none_or(|rb| rb == dst) {
            // メモリ被演算子としてスロットを読む。
            self.mark_read(b);
        }
        self.vclobber(dst);
        self.cstore(d, dst);
    }
}

// ---- host EFLAGS の producer→consumer 融合 ----

/// `FlagsX86 → 併合 → Set → 抽出連鎖 → If/Branch` の典型形で、
/// 抽出連鎖の emission を全部省いて分岐直前にホスト算術を再実行し、
/// host jcc に置き換える。フラグワードの物質化・併合・Set は
/// そのまま発行する（eflags の状態更新は観測され得るので省けない;
/// 省けるのは抽出側だけ）。融合の枝情報。
#[derive(Clone, Copy)]
struct FusedBr {
    /// FlagsX86 の kind（0=add 1=sub 2=logic）。
    kind: u8,
    /// ホスト算術の左被演算子。kind 0/1 は x、2 は v。
    xv: Id,
    /// kind 0/1 の右被演算子 y。kind 2 では未使用。
    y: Id,
    /// 幅は W32/W64 だけ（FlagsX86 の約束）。
    wide: bool,
    /// guest 条件が真 ⇔ この cc の host jcc が取られる（0-F）。
    cc: u8,
}

/// `fuse_cone` の使い回しバッファ（分岐ごとの alloc を避ける）。
/// `mark` は世代スタンプ: `== epoch` で走査済み、`epoch+1` で併合 f 葉、
/// `epoch+2` で bits 葉。呼ぶたびに epoch を 3 進めるので消去が要らない。
#[derive(Default)]
struct FuseScratch {
    epoch: u32,
    mark: Vec<u32>,
    inuse: Vec<u32>,
    order: Vec<u32>,
    vals: Vec<u128>,
    stack: Vec<Id>,
    tmp: Vec<Id>,
}

impl FuseScratch {
    fn reset(&mut self, n: usize) {
        self.epoch += 3;
        if self.epoch == u32::MAX {
            // スタンプが回り切ったら全部 0 にして再開（実際には
            // 届かないが形式化しておく）。
            self.mark.iter_mut().for_each(|x| *x = 0);
            self.epoch = 3;
        }
        self.mark.resize(n, 0);
        self.inuse.resize(n, 0);
        self.order.clear();
        self.vals.resize(n, 0);
        self.stack.clear();
        self.tmp.clear();
    }
}

/// `or(and(x,k), flags)` / `or(flags, and(x,k))` の形から
/// FlagsX86 の定義位置を取り出す。and 側は定数マスクで旗ビット
/// （0x8D5）を含まないこと（= 併合で bits の旗がそのまま残る）。
fn merge_flags_pos(ops: &[Inst], defs: &[u32], a: Id, b: Id) -> Option<u32> {
    let def_of = |u: Id| -> Option<&Inst> {
        let p = *defs.get(u as usize)?;
        (p != u32::MAX).then(|| &ops[p as usize])
    };
    let const_of = |u: Id| -> Option<u128> {
        match def_of(u)? {
            Inst::Const { v, w, .. } => Some(*v & w.mask()),
            _ => None,
        }
    };
    let side = |x: Id, y: Id| -> Option<u32> {
        if !matches!(def_of(y)?, Inst::FlagsX86 { .. }) {
            return None;
        }
        if let Inst::Bin {
            op: BinOp::And,
            a: xa,
            b: xb,
            ..
        } = def_of(x)?
        {
            let ok = [*xa, *xb]
                .iter()
                .any(|&k| const_of(k).is_some_and(|k| k & 0x8D5 == 0));
            if ok {
                return Some(defs[y as usize]);
            }
        }
        None
    };
    side(a, b).or(side(b, a))
}

/// 分岐条件 `c` の依存錐を辿り、FlagsX86 派生の純粋な旗条件なら
/// 融合情報と「発行を省ける錐の値 Id 列」を返す。
/// 葉は `FlagsX86` の出力（bits）か、それを旧旗と併合した
/// `or(and(old, !0x8D5 部分集合), bits)`（フラグワード f）に限る。
/// それ以外の葉（Get や別の演算結果）が混ざれば None。
/// `okcone[c]` が落ちている時点で return する（分岐ごとの DFS を省く）。
fn fuse_cone(
    ir: &polyisa_ir::Ir,
    defs: &[u32],
    uses: &[u32],
    okcone: &[bool],
    c: Id,
    s: &mut FuseScratch,
) -> Option<(FusedBr, Vec<Id>)> {
    if !okcone.get(c as usize).copied().unwrap_or(false) {
        return None;
    }
    let ops = &ir.ops;
    let n = ir.wids.len();
    s.reset(n);
    let epoch = s.epoch;
    let FuseScratch {
        mark,
        inuse,
        order,
        vals,
        stack,
        tmp,
        ..
    } = &mut *s;
    // `or(and, flags)` の形か。flags 側の FlagsX86 の位置を返す。
    let merge_src = |a: Id, b: Id| merge_flags_pos(ops, defs, a, b);
    // 依存錐を DFS。発行を省く錐の値は `cone`、フラグワードとして
    // 入力を与える葉は `leaf_is_f`（true=併合結果 f・false=bits）。
    let mut cone: Vec<Id> = Vec::new();
    let mut src: Option<(u8, Id, Id, Id, Wid)> = None;
    stack.push(c);
    while let Some(u) = stack.pop() {
        if u as usize >= n {
            return None;
        }
        if mark[u as usize] >= epoch {
            continue;
        }
        mark[u as usize] = epoch;
        order.push(u);
        let p = *defs.get(u as usize)?;
        if p == u32::MAX {
            return None;
        }
        match *ops.get(p as usize)? {
            Inst::Const { .. } => {}
            Inst::FlagsX86 {
                kind, x, y, v, w, ..
            } => {
                match src {
                    Some((k0, x0, y0, v0, w0))
                        if k0 != kind || x0 != x || y0 != y || v0 != v || w0 != w =>
                    {
                        return None;
                    }
                    _ => src = Some((kind, x, y, v, w)),
                }
                mark[u as usize] = epoch + 2;
            }
            Inst::Bin {
                op: BinOp::Or,
                a,
                b,
                w: Wid::W32,
                ..
            } if merge_src(a, b).is_some() || merge_src(b, a).is_some() => {
                let p2 = merge_src(a, b).or(merge_src(b, a))?;
                let Inst::FlagsX86 {
                    kind, x, y, v, w, ..
                } = *ops.get(p2 as usize)?
                else {
                    return None;
                };
                match src {
                    Some((k0, x0, y0, v0, w0))
                        if k0 != kind || x0 != x || y0 != y || v0 != v || w0 != w =>
                    {
                        return None;
                    }
                    _ => src = Some((kind, x, y, v, w)),
                }
                mark[u as usize] = epoch + 1;
            }
            // 純粋な op だけ錐に入れる（評価で再現できるもの）。
            Inst::Bin { a, b, .. } | Inst::Cmp { a, b, .. } => {
                cone.push(u);
                stack.push(a);
                stack.push(b);
            }
            Inst::Sel { c: cc, t, f, .. } => {
                cone.push(u);
                stack.push(cc);
                stack.push(t);
                stack.push(f);
            }
            Inst::Un {
                op: UnOp::Not, a, ..
            } => {
                cone.push(u);
                stack.push(a);
            }
            Inst::Ext { a, .. } => {
                cone.push(u);
                stack.push(a);
            }
            _ => return None,
        }
    }
    let (kind, x, y, v, w) = src?;
    if !matches!(w, Wid::W32 | Wid::W64) || ir.wids[c as usize] != Wid::W1 {
        return None;
    }
    // 融合枝が読む被演算子の値が錐に入ると、その定義 op を省くので
    // スロットが古い値のままになる。
    if cone.contains(&x) || cone.contains(&y) || cone.contains(&v) {
        return None;
    }
    // 錐の値の全使用が錐 ∪ {c の分岐} に収まるか。錐の op の発行を
    // 省くので、他から読まれる値のスロットを空にできない。
    // 錐内部の使用回数を数え、全体使用回数と比較する。
    // inuse は前回呼び出しの値が残るので読む要素だけ 0 に戻す。
    for &u in &cone {
        inuse[u as usize] = 0;
    }
    for &u in &cone {
        collect_uses(&ops[defs[u as usize] as usize], tmp);
        for &u2 in tmp.iter() {
            inuse[u2 as usize] += 1;
        }
        tmp.clear();
    }
    for &u in &cone {
        let need = inuse[u as usize] + u32::from(u == c);
        if uses.get(u as usize).copied().unwrap_or(0) != need {
            return None;
        }
    }
    // 評価順: 葉・定数・錐の定義位置を昇順に。
    for u in order.iter_mut() {
        *u = defs[*u as usize];
    }
    order.sort_unstable();
    order.dedup();
    let eval = |vals: &mut [u128], input: &dyn Fn(Id) -> u128| -> u128 {
        for &p in order.iter() {
            match ops[p as usize] {
                Inst::Const { d, v, w } => vals[d as usize] = v & w.mask(),
                Inst::FlagsX86 { d, .. } => vals[d as usize] = input(d),
                Inst::Bin { d, op, a, b, w } => {
                    vals[d as usize] = if mark[d as usize] > epoch {
                        input(d)
                    } else {
                        polyisa_ir::opt::eval_bin(op, w, vals[a as usize], vals[b as usize])
                    };
                }
                Inst::Cmp { d, op, a, b, w } => {
                    vals[d as usize] = u128::from(polyisa_ir::opt::eval_cmp(
                        op,
                        w,
                        vals[a as usize],
                        vals[b as usize],
                    ));
                }
                Inst::Sel {
                    d,
                    c: cc,
                    t,
                    f: ff,
                    w,
                } => {
                    let v = if vals[cc as usize] != 0 {
                        vals[t as usize]
                    } else {
                        vals[ff as usize]
                    };
                    vals[d as usize] = v & w.mask();
                }
                Inst::Un { d, op, a, w } => {
                    debug_assert_eq!(op, UnOp::Not);
                    vals[d as usize] = !vals[a as usize] & w.mask();
                }
                Inst::Ext { d, op, a, from, to } => {
                    vals[d as usize] = polyisa_ir::opt::eval_ext(op, from, to, vals[a as usize]);
                }
                _ => unreachable!("錐に入れたのは純粋 op のみ"),
            }
        }
        vals[c as usize] & 1
    };
    // host jcc の条件関数。cc は 0-F。
    let host_cc = |o: u8, h: u32| -> bool {
        let cf = h & 1 != 0;
        let pf = h >> 2 & 1 != 0;
        let zf = h >> 6 & 1 != 0;
        let sf = h >> 7 & 1 != 0;
        let of = h >> 11 & 1 != 0;
        match o {
            0x0 => of,
            0x1 => !of,
            0x2 => cf,
            0x3 => !cf,
            0x4 => zf,
            0x5 => !zf,
            0x6 => cf || zf,
            0x7 => !(cf || zf),
            0x8 => sf,
            0x9 => !sf,
            0xA => pf,
            0xB => !pf,
            0xC => sf != of,
            0xD => sf == of,
            0xE => zf || sf != of,
            _ => !zf && sf == of,
        }
    };
    // 実現可能なフラグワード値を列挙。kind 0/1 は 6 旗すべて実、
    // kind 2(logic)は CF/OF/AF が 0 で SZP のみ動く。
    let combos: &[u32] = match kind {
        0 | 1 => &(0..64u32)
            .map(|b| {
                (b & 1)
                    | ((b & 2) << 1)
                    | ((b & 4) << 2)
                    | ((b & 8) << 3)
                    | ((b & 16) << 3)
                    | ((b & 32) << 6)
            })
            .collect::<Vec<u32>>(),
        2 => &(0..8u32)
            .map(|b| ((b & 1) << 2) | ((b & 2) << 5) | ((b & 4) << 5))
            .collect::<Vec<u32>>(),
        _ => return None,
    };
    // 条件錐の真理値表を 1 パスで作る。同時に f 系の葉の非旗ビットを
    // 全立ちでプローブし、錐が非旗ビットを読む形（=旗だけの関数で
    // ないもの）を除く。
    const JUNK: u32 = !0x8D5;
    // 非旗ビットへの依存検出は多点プローブにする。2 点(0/全立ち)だけだと
    // 両端で一致する対称述語を抜く理論上の抜け穴がある(M4 レビュー指摘)。
    const JUNK_ALT: u32 = JUNK & 0x5555;
    let mut tt = 0u128;
    for (i, &b) in combos.iter().enumerate() {
        let base = eval(vals.as_mut_slice(), &|_| u128::from(b));
        for junk in [JUNK, JUNK_ALT] {
            let probed = eval(vals.as_mut_slice(), &|u| {
                u128::from(if mark[u as usize] == epoch + 1 {
                    b | junk
                } else {
                    b
                })
            });
            if probed != base {
                return None;
            }
        }
        tt |= base << i;
    }
    // 真理値表が一致する host cc を探す（cc 側の表はこの場で作る。
    // eval 1 回分より安い）。
    let cc = (0u8..16).find(|&o| {
        combos
            .iter()
            .enumerate()
            .all(|(i, &b)| (tt >> i & 1 != 0) == host_cc(o, b))
    })?;
    Some((
        FusedBr {
            kind,
            xv: if kind == 2 { v } else { x },
            y,
            wide: w == Wid::W64,
            cc,
        },
        cone,
    ))
}
/// ブロック全体の融合計画。分岐 op の位置 → `FusedBr`、省く op の
/// 位置の集合を返す。
/// ブロック全体の融合計画。分岐 op の位置 → `FusedBr`、省く op の
/// 位置の集合を返す。`uses` は `ScanTabs` で計算済みのものを使う。
fn detect_flag_fuse(ir: &polyisa_ir::Ir, uses: &[u32]) -> (Vec<bool>, Vec<Option<FusedBr>>) {
    let ops = &ir.ops;
    let n = ir.wids.len();
    // 分岐か FlagsX86 がなければ仕事がない（op 走査自体も省く）。
    if !ops
        .iter()
        .any(|i| matches!(i, Inst::If { .. } | Inst::Branch { .. }))
        || !ops.iter().any(|i| matches!(i, Inst::FlagsX86 { .. }))
    {
        return (Vec::new(), Vec::new());
    }
    // 値→定義位置の表と「純粋旗錐の前置き判定」を 1 パスで作る。
    // 葉が Const/FlagsX86/併合 Or だけの錐だけが融合対象になるので、
    // 非旗条件の分岐（大半）は分岐ごとの DFS を呼ばずに O(1) で落ちる。
    let mut defs = vec![u32::MAX; n];
    let mut okcone = vec![false; n];
    for (p, i) in ops.iter().enumerate() {
        let ok = match *i {
            Inst::Const { .. } | Inst::FlagsX86 { .. } => true,
            Inst::Bin {
                op: BinOp::Or,
                a,
                b,
                w: Wid::W32,
                ..
            } if merge_flags_pos(ops, &defs, a, b).is_some() => true,
            Inst::Bin { a, b, .. } | Inst::Cmp { a, b, .. } => {
                okcone.get(a as usize).copied().unwrap_or(false)
                    && okcone.get(b as usize).copied().unwrap_or(false)
            }
            Inst::Sel { c, t, f, .. } => {
                okcone.get(c as usize).copied().unwrap_or(false)
                    && okcone.get(t as usize).copied().unwrap_or(false)
                    && okcone.get(f as usize).copied().unwrap_or(false)
            }
            Inst::Un {
                op: UnOp::Not, a, ..
            }
            | Inst::Ext { a, .. } => okcone.get(a as usize).copied().unwrap_or(false),
            _ => false,
        };
        polyisa_ir::opt::each_out(i, |d| {
            defs[d as usize] = p as u32;
            okcone[d as usize] = ok;
        });
    }
    // hit しないブロック（大半）では配列を確保しない。
    let mut skip: Vec<bool> = Vec::new();
    let mut br: Vec<Option<FusedBr>> = Vec::new();
    let mut any = false;
    let mut scratch = FuseScratch::default();
    for (q, i) in ops.iter().enumerate() {
        let c = match *i {
            Inst::If { c, .. } | Inst::Branch { c, .. } => c,
            _ => continue,
        };
        if let Some((fb, cone)) = fuse_cone(ir, &defs, uses, &okcone, c, &mut scratch) {
            if !any {
                any = true;
                skip.resize(ops.len(), false);
                br.resize_with(ops.len(), || None);
            }
            for &u in &cone {
                skip[defs[u as usize] as usize] = true;
            }
            br[q] = Some(fb);
            crate::PROF_FUSE_HIT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        } else {
            crate::PROF_FUSE_MISS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            if okcone.get(c as usize).copied().unwrap_or(false) {
                crate::PROF_FUSE_FAIL.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            }
            if fusetrace_enabled() && cone_has_flags(ir, &defs, c) {
                eprintln!("fusetrace miss entry? op[{q}]={i:?}");
                for (j, o) in ops.iter().enumerate() {
                    eprintln!("  {j}: {o:?}");
                }
            }
        }
    }
    (skip, br)
}

fn nofuse_enabled() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_JIT_NOFUSE").is_some())
}

/// POLYISA_JIT_FUSETRACE: 融合できなかった旗由来の分岐を IR ごと出す。
fn fusetrace_enabled() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_JIT_FUSETRACE").is_some())
}

/// `c` の依存をたどって FlagsX86/eflags Get が絡むか（診断用）。
fn cone_has_flags(ir: &polyisa_ir::Ir, defs: &[u32], c: Id) -> bool {
    let ops = &ir.ops;
    let mut seen = vec![false; ir.wids.len()];
    let mut stack = vec![c];
    while let Some(u) = stack.pop() {
        if u as usize >= ir.wids.len() || seen[u as usize] {
            continue;
        }
        seen[u as usize] = true;
        let p = defs.get(u as usize).copied().unwrap_or(u32::MAX);
        if p == u32::MAX {
            continue;
        }
        match ops[p as usize] {
            Inst::FlagsX86 { .. } => return true,
            Inst::Get { off: 68, .. } => return true,
            _ => collect_uses(&ops[p as usize], &mut stack),
        }
    }
    false
}

/// deadstore 計画を emission なしの状態遷移走査で計算する。
/// 戻り値の `ds[i]` は「値 `i` のスロットが一度も読まれない」
/// （escape もスロット読み出しもない）こと。
fn dead_scan(ir: &polyisa_ir::Ir, t: &ScanTabs) -> Vec<bool> {
    let mut s = Sim::new(ir, t);
    s.scan_ops(&ir.ops);
    let esc = scan_escape(ir);
    s.slotread
        .iter()
        .zip(esc.iter())
        .map(|(&r, &e)| !r && !e)
        .collect()
}

/// 旧来のパス 1: 捨て emission でキャッシュシミュレーションを回し、
/// スロットが読まれた値を洗い出す。`dead_scan` の照合用（診断と
/// テストで使う。ストアの有無はキャッシュの状態遷移に影響しない
/// ので、パス 2 と同じシミュレーションになる）。
fn deadstore_by_emission(rec: &Recorded) -> Vec<bool> {
    let mut g = Gen::new(rec, scan_tables(&rec.ir), true);
    // オラクルは `Sim` とは別実装（vreg 全走査）で意味論を再現する。
    g.naive = true;
    let _ = g.build();
    (0..rec.ir.wids.len())
        .map(|i| !g.escaped[i] && !g.slotread[i])
        .collect()
}

/// 固定レジスタに載せるフィールドを選ぶ。条件：
/// - 幅が 64 ビット以下
/// - 同じ範囲を別の幅で読み書きしない（重複を避ける）
/// - 動的添字アクセスがブロックにない（何にでも当たり得るため）
/// - アクセス数の多い順に 4 つまで
fn pick_cache(ir: &polyisa_ir::Ir) -> Vec<((u32, Wid), u8)> {
    use std::collections::{HashMap, HashSet};
    let mut count: HashMap<(u32, Wid), u32> = HashMap::new();
    let mut has_ix = false;
    fn walk(ops: &[Inst], count: &mut HashMap<(u32, Wid), u32>, has_ix: &mut bool) {
        for i in ops {
            match *i {
                Inst::Get { off, w, .. } | Inst::Set { off, w, .. } => {
                    *count.entry((off, w)).or_insert(0) += 1;
                }
                Inst::GetIx { .. } | Inst::SetIx { .. } => *has_ix = true,
                Inst::If { ref t, ref f, .. } => {
                    walk(t, count, has_ix);
                    walk(f, count, has_ix);
                }
                _ => {}
            }
        }
    }
    walk(&ir.ops, &mut count, &mut has_ix);
    if has_ix || std::env::var_os("POLYISA_JIT_NOCACHE").is_some() {
        return Vec::new();
    }
    // 重なり合う範囲の読み書きが別幅であるフィールドは外す。
    let fields: Vec<(u32, Wid)> = count.keys().copied().collect();
    let mut bad = HashSet::new();
    for &(a, wa) in &fields {
        for &(b, wb) in &fields {
            if (a, wa) == (b, wb) {
                continue;
            }
            let (a0, a1) = (a as u64, a as u64 + u64::from(wa.bytes()));
            let (b0, b1) = (b as u64, b as u64 + u64::from(wb.bytes()));
            if a0 < b1 && b0 < a1 {
                bad.insert((a, wa));
            }
        }
    }
    const REGS: [u8; 4] = [R12, R13, R14, R15];
    let mut cand: Vec<((u32, Wid), u32)> = count
        .into_iter()
        .filter(|(f, _)| f.1 != Wid::W128 && !bad.contains(f))
        .collect();
    cand.sort_by_key(|(_, n)| core::cmp::Reverse(*n));
    cand.into_iter()
        .take(4)
        .zip(REGS)
        .map(|((f, _), r)| (f, r))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REX 退行の再発防止: wide=false のメモリ被演算子で r8/r9 を
    /// 使うとき REX.R が出なければ reg フィールドが 3 ビットに潰れて
    /// 別レジスタを壊す（verify の divergence から発見したバグ）。
    #[test]
    fn alu_rm_w_emits_rex_for_high_regs() {
        let mut e = Em::new();
        e.alu_rm_w(false, 0x33, R8, RSP, 0x10); // xor r8d, [rsp+0x10]
        let c = &e.c;
        assert_eq!(c[0], 0x44, "REX.R 必須: {:02x?}", c);
        assert_eq!(c[1], 0x33);
        // wide=false で低位レジスタなら REX なし
        let mut e = Em::new();
        e.alu_rm_w(false, 0x33, RSI, RSP, 0x10);
        assert_eq!(e.c[0], 0x33, "低位は REX 不要: {:02x?}", e.c);
        // wide=true は常に REX.W
        let mut e = Em::new();
        e.alu_rm_w(true, 0x33, RSI, RSP, 0x10);
        assert_eq!(e.c[0] & 0xF0, 0x40);
        assert!(e.c[0] & 0x8 != 0, "REX.W 必須");
    }

    /// alu_rr_w / alu_ri32 も高位レジスタで REX が要る。
    #[test]
    fn width_ops_emit_rex_for_high_regs() {
        let mut e = Em::new();
        e.alu_rr_w(false, 0x03, R9, R8); // add r9d, r8d
        assert_eq!(e.c[0], 0x45, "REX.RB: {:02x?}", e.c);
        let mut e = Em::new();
        e.alu_ri32(0x03, R8, 7); // add r8d, 7
        assert_eq!(e.c[0], 0x41, "REX.B: {:02x?}", e.c);
    }

    /// deadstore 解析の意味論一致検査: emission を伴わない状態遷移
    /// 走査（`dead_scan`）が、捨て emission の旧シミュレーション
    /// （`deadstore_by_emission`）と全値で同じ計画を返すことを、
    /// 乱択した IR 列で照合する。一致しないとパス 2 のストア省略が
    /// 生成コードの読み出しと矛盾しうる。
    /// 環境変数の別経路（GETALIAS/NOSEL 等）はフラグを立てて同じ
    /// テストを回せば同様に照合できる。
    #[test]
    fn dead_scan_matches_emission() {
        let niter = std::env::var("DSSCAN_ITER")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(400);
        let mut seed = std::env::var("DSSCAN_SEED")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0x9e37_79b9_7f4a_7c15);
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let ws = [Wid::W8, Wid::W16, Wid::W32, Wid::W64, Wid::W128];
        let offs = [0u32, 8, 16, 24, 32, 40];
        let mut dead_seen = 0usize;
        for it in 0..niter {
            let mut g = IrGen::default();
            // 初期値: フィールド読みと定数をまく。
            for _ in 0..6 {
                let (off, w) = (
                    offs[(rnd() as usize) % offs.len()],
                    ws[(rnd() as usize) % 4],
                );
                let d = g.def(w);
                g.ops.push(Inst::Get { d, off, w });
            }
            for _ in 0..3 {
                let w = ws[(rnd() as usize) % ws.len()];
                let d = g.def(w);
                g.ops.push(Inst::Const {
                    d,
                    w,
                    v: rnd() as u128 | (rnd() as u128) << 64,
                });
            }
            let nops = 24 + rnd() % 40;
            for _ in 0..nops {
                g.op(&mut rnd, &ws, &offs, 0);
            }
            // 末尾に分岐を混ぜる（条件を読む経路のカバー）。
            if let Some(c) = g.pick(Wid::W1, rnd()) {
                g.ops.push(Inst::Branch { c, target: 0x200 });
            }
            // optimize は載らない op×幅の組合せがあるので生のまま使う
            // （計画の一致は IR の形だけに依存する）。
            let rec = Recorded {
                entry: 0x100,
                fall: 0x104,
                ir: polyisa_ir::Ir {
                    opt: false,
                    wids: g.wids,
                    ops: g.ops,
                },
                insns: 1,
            };
            let scan = dead_scan(&rec.ir, &scan_tables(&rec.ir));
            let emit = deadstore_by_emission(&rec);
            dead_seen += scan.iter().filter(|&&d| d).count();
            if scan != emit {
                for (i, op) in rec.ir.ops.iter().enumerate() {
                    eprintln!("{i}: {op:?}");
                }
                let diff: Vec<usize> = scan
                    .iter()
                    .zip(emit.iter())
                    .enumerate()
                    .filter_map(|(i, (a, b))| (a != b).then_some(i))
                    .collect();
                panic!("iter={it}: deadstore plan mismatch at ids {diff:?}");
            }
        }
        assert!(dead_seen > 0, "deadstore が一度も立たず検査が空振り");
    }

    /// 乱択 IR 生成。`wids` 順の `Id` を種類別に引けるだけの簡単な
    /// ヘルパー（意味の正しさは要らず、形の多様性だけを追う）。
    #[derive(Default)]
    struct IrGen {
        ops: Vec<Inst>,
        wids: Vec<Wid>,
        by: [Vec<Id>; 6],
    }

    fn wi(w: Wid) -> usize {
        match w {
            Wid::W1 => 0,
            Wid::W8 => 1,
            Wid::W16 => 2,
            Wid::W32 => 3,
            Wid::W64 => 4,
            Wid::W128 => 5,
        }
    }

    impl IrGen {
        fn def(&mut self, w: Wid) -> Id {
            let d = self.wids.len() as Id;
            self.wids.push(w);
            self.by[wi(w)].push(d);
            d
        }
        fn pick(&self, w: Wid, r: u64) -> Option<Id> {
            let v = &self.by[wi(w)];
            if v.is_empty() {
                None
            } else {
                Some(v[(r as usize) % v.len()])
            }
        }
        /// 幅 `w` の被演算子を調達する。なければ Const で作る。
        fn arg(&mut self, w: Wid, rnd: &mut impl FnMut() -> u64) -> Id {
            if let Some(id) = self.pick(w, rnd()) {
                return id;
            }
            let d = self.def(w);
            self.ops.push(Inst::Const {
                d,
                w,
                v: rnd() as u128 & w.mask(),
            });
            d
        }
        fn w1(&mut self, rnd: &mut impl FnMut() -> u64) -> Id {
            if let Some(id) = self.pick(Wid::W1, rnd()) {
                return id;
            }
            // 比較で W1 を作る。
            let w = [Wid::W32, Wid::W64][(rnd() as usize) % 2];
            let (a, b) = (self.arg(w, rnd), self.arg(w, rnd));
            let d = self.def(Wid::W1);
            self.ops.push(Inst::Cmp {
                d,
                op: Cmp::Eq,
                a,
                b,
                w,
            });
            d
        }
        fn mem_acc(
            kind: polyisa_mem::AccessKind,
            rnd: &mut impl FnMut() -> u64,
        ) -> polyisa_mem::Access {
            polyisa_mem::Access {
                endian: if rnd().is_multiple_of(4) {
                    polyisa_mem::Endian::Be
                } else {
                    polyisa_mem::Endian::Le
                },
                align: if rnd().is_multiple_of(3) {
                    polyisa_mem::Align::Natural
                } else {
                    polyisa_mem::Align::Unaligned
                },
                kind,
            }
        }
        fn op(
            &mut self,
            rnd: &mut impl FnMut() -> u64,
            ws: &[Wid; 5],
            offs: &[u32; 6],
            depth: u32,
        ) {
            let w = ws[(rnd() as usize) % ws.len()];
            match rnd() % 24 {
                0 => {
                    let d = self.def(w);
                    self.ops.push(Inst::Const {
                        d,
                        w,
                        v: (rnd() as u128 | (rnd() as u128) << 64) & w.mask(),
                    });
                }
                1 => {
                    let (off, w) = (
                        offs[(rnd() as usize) % offs.len()],
                        ws[(rnd() as usize) % ws.len()],
                    );
                    let d = self.def(w);
                    self.ops.push(Inst::Get { d, off, w });
                }
                2 | 3 => {
                    let (off, w) = (
                        offs[(rnd() as usize) % offs.len()],
                        ws[(rnd() as usize) % 4],
                    );
                    let v = self.arg(w, rnd);
                    self.ops.push(Inst::Set { off, w, v });
                }
                4..=9 => {
                    // bin。幅を揃えた被演算子 2 つ。
                    let ops = [
                        BinOp::Add,
                        BinOp::Sub,
                        BinOp::And,
                        BinOp::Or,
                        BinOp::Xor,
                        BinOp::Shl,
                        BinOp::ShrL,
                        BinOp::ShrA,
                        BinOp::Udiv,
                        BinOp::Urem,
                        BinOp::Mul,
                        BinOp::Mulh,
                        BinOp::Mulhu,
                        BinOp::Sdiv,
                    ];
                    let op = ops[(rnd() as usize) % ops.len()];
                    let (a, b) = (self.arg(w, rnd), self.arg(w, rnd));
                    let d = self.def(w);
                    self.ops.push(Inst::Bin { d, op, a, b, w });
                }
                10 => {
                    let ops = [Cmp::Eq, Cmp::Ne, Cmp::LtS, Cmp::GeU, Cmp::LtU, Cmp::GeS];
                    let op = ops[(rnd() as usize) % ops.len()];
                    let (a, b) = (self.arg(w, rnd), self.arg(w, rnd));
                    let d = self.def(Wid::W1);
                    self.ops.push(Inst::Cmp { d, op, a, b, w });
                }
                11 => {
                    let c = self.w1(rnd);
                    let (t, f) = (self.arg(w, rnd), self.arg(w, rnd));
                    let d = self.def(w);
                    self.ops.push(Inst::Sel { d, c, t, f, w });
                }
                12 => {
                    let op = [Ext::Zext, Ext::Sext, Ext::Trunc][(rnd() as usize) % 3];
                    let from = ws[(rnd() as usize) % 4];
                    let to = ws[(rnd() as usize) % ws.len()];
                    let a = self.arg(from, rnd);
                    let d = self.def(to);
                    self.ops.push(Inst::Ext { d, op, a, from, to });
                }
                13 => {
                    let op = [UnOp::Not, UnOp::Fsqrt, UnOp::Fclass][(rnd() as usize) % 3];
                    let a = self.arg(w, rnd);
                    let d = self.def(w);
                    self.ops.push(Inst::Un { d, op, a, w });
                }
                14 => {
                    let (a, b, c) = (self.arg(w, rnd), self.arg(w, rnd), self.arg(w, rnd));
                    let (d, dc, dv) = (self.def(w), self.def(Wid::W1), self.def(Wid::W1));
                    self.ops.push(Inst::Adc {
                        d,
                        dc,
                        dv,
                        a,
                        b,
                        c,
                        w,
                    });
                }
                15 => {
                    let (a, b, c) = (self.arg(w, rnd), self.arg(w, rnd), self.arg(w, rnd));
                    let d = self.def(w);
                    self.ops.push(Inst::Tri {
                        d,
                        op: polyisa_ir::TriOp::Fmadd,
                        a,
                        b,
                        c,
                        w,
                    });
                }
                16 => {
                    let (a, b) = (self.arg(w, rnd), self.arg(w, rnd));
                    let d = self.def(Wid::W1);
                    self.ops.push(Inst::FpCmp {
                        d,
                        op: polyisa_ir::FpCmp::Flt,
                        a,
                        b,
                        w,
                    });
                }
                17 => {
                    let addr = self.arg(Wid::W64, rnd);
                    let (d, w) = (self.def(w), w);
                    self.ops.push(Inst::Load {
                        d,
                        addr,
                        w,
                        acc: Self::mem_acc(polyisa_mem::AccessKind::DataRead, rnd),
                        pc: 0x100,
                        next: 0x104,
                    });
                }
                18 => {
                    let (addr, v) = (self.arg(Wid::W64, rnd), self.arg(w, rnd));
                    self.ops.push(Inst::Store {
                        addr,
                        v,
                        w,
                        acc: Self::mem_acc(polyisa_mem::AccessKind::DataWrite, rnd),
                        pc: 0x100,
                        next: 0x104,
                    });
                }
                19 => {
                    let v = self.arg(Wid::W64, rnd);
                    self.ops.push(Inst::Jump { v });
                }
                20 => {
                    let c = self.w1(rnd);
                    self.ops.push(Inst::Branch { c, target: 0x200 });
                }
                21 => {
                    let v = self.arg(w, rnd);
                    self.ops.push(Inst::Hint { key: 0, v });
                }
                22 => {
                    if depth < 2 && rnd().is_multiple_of(2) {
                        // If: 腕の中でも状態遷移する列を入れる。
                        let c = self.w1(rnd);
                        let mut t = Vec::new();
                        let mut f = Vec::new();
                        for _ in 0..1 + rnd() % 4 {
                            let saved = core::mem::take(&mut self.ops);
                            self.op(rnd, ws, offs, depth + 1);
                            t.append(&mut core::mem::replace(&mut self.ops, saved));
                        }
                        for _ in 0..1 + rnd() % 4 {
                            let saved = core::mem::take(&mut self.ops);
                            self.op(rnd, ws, offs, depth + 1);
                            f.append(&mut core::mem::replace(&mut self.ops, saved));
                        }
                        self.ops.push(Inst::If { c, t, f });
                    } else {
                        let (a, b, v) = (self.arg(w, rnd), self.arg(w, rnd), self.arg(w, rnd));
                        let d = self.def(Wid::W32);
                        self.ops.push(Inst::FlagsX86 {
                            d,
                            kind: (rnd() % 3) as u8,
                            x: a,
                            y: b,
                            v,
                            w,
                        });
                    }
                }
                _ => match rnd() % 8 {
                    0 => {
                        let (addr, old, new) =
                            (self.arg(Wid::W64, rnd), self.arg(w, rnd), self.arg(w, rnd));
                        let d = self.def(w);
                        self.ops.push(Inst::Cmpx {
                            d,
                            addr,
                            old,
                            new,
                            w,
                            acc: Self::mem_acc(polyisa_mem::AccessKind::DataRead, rnd),
                            pc: 0x100,
                            next: 0x104,
                        });
                    }
                    1 => {
                        let addr = self.arg(Wid::W64, rnd);
                        self.ops.push(Inst::Probe {
                            addr,
                            len: rnd() as u32 % 64,
                            acc: Self::mem_acc(polyisa_mem::AccessKind::DataRead, rnd),
                            pc: 0x100,
                            next: 0x104,
                        });
                    }
                    2 => {
                        let addr = self.arg(Wid::W64, rnd);
                        let d = self.def(w);
                        self.ops.push(Inst::LdRes {
                            d,
                            addr,
                            w,
                            acc: Self::mem_acc(polyisa_mem::AccessKind::DataRead, rnd),
                            pc: 0x100,
                            next: 0x104,
                        });
                    }
                    3 => {
                        let (addr, v) = (self.arg(Wid::W64, rnd), self.arg(w, rnd));
                        let d = self.def(Wid::W1);
                        self.ops.push(Inst::StCond {
                            d,
                            addr,
                            v,
                            w,
                            acc: Self::mem_acc(polyisa_mem::AccessKind::DataWrite, rnd),
                            pc: 0x100,
                            next: 0x104,
                        });
                    }
                    4 => {
                        let ix = self.arg(Wid::W32, rnd);
                        let d = self.def(w);
                        self.ops.push(Inst::GetIx {
                            d,
                            base: 64,
                            stride: 16,
                            ix,
                            w,
                        });
                    }
                    5 => {
                        let (ix, v) = (self.arg(Wid::W32, rnd), self.arg(w, rnd));
                        self.ops.push(Inst::SetIx {
                            base: 64,
                            stride: 16,
                            ix,
                            v,
                            w,
                        });
                    }
                    6 => {
                        let to = ws[(rnd() as usize) % 4];
                        let a = self.arg(w, rnd);
                        let d = self.def(to);
                        self.ops.push(Inst::Cvt {
                            d,
                            op: polyisa_ir::Cvt::S64,
                            a,
                            from: w,
                            to,
                            rm: 0,
                        });
                    }
                    _ => {
                        if rnd().is_multiple_of(2) {
                            self.ops.push(Inst::Unimpl { pc: 0x100 });
                        } else {
                            self.ops.push(Inst::Exit {
                                e: polyisa_sem::GuestException {
                                    kind: polyisa_sem::ExceptionKind::Undefined,
                                    code: 0,
                                    addr: None,
                                    in_delay_slot: false,
                                },
                                pc: 0x100,
                                next: 0x104,
                            });
                        }
                    }
                },
            }
        }
    }

    /// FlagsX86→抽出→If の典型形で融合が検出され、ZF 条件が
    /// host の jz (cc=0x4) に写像されることを見る(M4)。
    #[test]
    fn fuse_opt_cmp_jcc() {
        let mut wids: Vec<Wid> = Vec::new();
        let mut ops: Vec<Inst> = Vec::new();
        let mut def = |w: Wid| -> Id {
            let d = wids.len() as Id;
            wids.push(w);
            d
        };
        let x = def(Wid::W32);
        ops.push(Inst::Get {
            d: x,
            off: 0,
            w: Wid::W32,
        });
        let y = def(Wid::W32);
        ops.push(Inst::Const {
            d: y,
            w: Wid::W32,
            v: 3,
        });
        let v = def(Wid::W32);
        ops.push(Inst::Bin {
            d: v,
            op: BinOp::Sub,
            a: x,
            b: y,
            w: Wid::W32,
        });
        let old = def(Wid::W32);
        ops.push(Inst::Get {
            d: old,
            off: 68,
            w: Wid::W32,
        });
        let bits = def(Wid::W32);
        ops.push(Inst::FlagsX86 {
            d: bits,
            kind: 1,
            x,
            y,
            v,
            w: Wid::W32,
        });
        let km = def(Wid::W32);
        ops.push(Inst::Const {
            d: km,
            w: Wid::W32,
            v: !0x8D5u64 as u128,
        });
        let cleared = def(Wid::W32);
        ops.push(Inst::Bin {
            d: cleared,
            op: BinOp::And,
            a: old,
            b: km,
            w: Wid::W32,
        });
        let f = def(Wid::W32);
        ops.push(Inst::Bin {
            d: f,
            op: BinOp::Or,
            a: cleared,
            b: bits,
            w: Wid::W32,
        });
        ops.push(Inst::Set {
            off: 68,
            w: Wid::W32,
            v: f,
        });
        // その間に別の op があることもある(cmove 用 cmp など)
        let flags = def(Wid::W32);
        ops.push(Inst::Get {
            d: flags,
            off: 68,
            w: Wid::W32,
        });
        let kzf = def(Wid::W32);
        ops.push(Inst::Const {
            d: kzf,
            w: Wid::W32,
            v: 0x40,
        });
        let masked = def(Wid::W32);
        ops.push(Inst::Bin {
            d: masked,
            op: BinOp::And,
            a: flags,
            b: kzf,
            w: Wid::W32,
        });
        let k0 = def(Wid::W32);
        ops.push(Inst::Const {
            d: k0,
            w: Wid::W32,
            v: 0,
        });
        let zf = def(Wid::W1);
        ops.push(Inst::Cmp {
            d: zf,
            op: Cmp::Ne,
            a: masked,
            b: k0,
            w: Wid::W32,
        });
        let k1 = def(Wid::W32);
        ops.push(Inst::Const {
            d: k1,
            w: Wid::W32,
            v: 1,
        });
        let k0b = def(Wid::W32);
        ops.push(Inst::Const {
            d: k0b,
            w: Wid::W32,
            v: 0,
        });
        let zsel = def(Wid::W32);
        ops.push(Inst::Sel {
            d: zsel,
            c: zf,
            t: k1,
            f: k0b,
            w: Wid::W32,
        });
        let cc = def(Wid::W1);
        ops.push(Inst::Cmp {
            d: cc,
            op: Cmp::Eq,
            a: zsel,
            b: k0b,
            w: Wid::W32,
        });
        let t32 = def(Wid::W32);
        ops.push(Inst::Const {
            d: t32,
            w: Wid::W32,
            v: 0x4066e1,
        });
        let t64 = def(Wid::W64);
        ops.push(Inst::Const {
            d: t64,
            w: Wid::W64,
            v: 0x4066e1,
        });
        ops.push(Inst::If {
            c: cc,
            t: vec![
                Inst::Set {
                    off: 64,
                    w: Wid::W32,
                    v: t32,
                },
                Inst::Jump { v: t64 },
            ],
            f: vec![],
        });
        let mut ir = polyisa_ir::Ir {
            wids,
            ops,
            opt: false,
        };
        polyisa_ir::optimize(&mut ir);
        let mut uses = vec![0u32; ir.wids.len()];
        for i in &ir.ops {
            count_uses(i, &mut uses);
        }
        let (skip, br) = detect_flag_fuse(&ir, &uses);
        let ifpos = ir
            .ops
            .iter()
            .position(|i| matches!(i, Inst::If { .. }))
            .expect("If が残っている");
        let fb = br[ifpos].expect("融合が検出される");
        // 組んだ条件は zsel==0 ⇔ ZF=0 なので host jnz (0x5)。
        assert_eq!(fb.cc, 0x5, "ZF=0 条件は host jnz");
        assert_eq!(fb.kind, 1);
        // 抽出錐(And→Cmp→Sel→Cmp)の 4 op が skip に入る。
        let skipped = skip.iter().filter(|&&s| s).count();
        assert_eq!(skipped, 4);
    }
}
