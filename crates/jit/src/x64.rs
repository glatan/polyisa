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
use polyisa_ir::{Inst, Recorded};

use crate::ctx::RtCtx;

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

mod alu;
mod analysis;
mod codegen;
mod emit;
mod fastmem;
mod flag_fuse;

use analysis::{dead_scan, deadstore_by_emission, dscheck_enabled, scan_tables};
use codegen::Gen;
#[cfg(test)]
pub(crate) use codegen::{chain2_enabled, ran_stats_enabled};
use flag_fuse::{detect_flag_fuse, nofuse_enabled};

#[cfg(test)]
mod tests;
