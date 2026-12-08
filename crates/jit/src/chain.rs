// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ホストを介さないブロック間の機械連結および遅延パッチフックである。

use polyisa_engine::interp::InterpBackend;

#[cfg(all(unix, target_arch = "x86_64"))]
use crate::ctx::chain_site;
#[cfg(all(unix, target_arch = "x86_64"))]
use crate::prof::{
    CHAIN_ALT, CHAIN_COLD, CHAIN_STALE, CHAIN_UNRES, PROF_HOOK, chain_measure_enabled,
    prof_enabled, prof_tick,
};
use crate::{BlockCell, BlockExit, FastMap, RtCtx, Translate, backend, read_exc};

/// POLYISA_JIT_CHAIN_INSNS: 連鎖の guest 命令数予算（既定 512）。
/// exec_block ごとに env を読むのはホットパスで無駄なので起動時に解決する。
pub(crate) fn chain_budget() -> u64 {
    static ONCE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| {
        std::env::var("POLYISA_JIT_CHAIN_INSNS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(512)
    })
}

/// POLYISA_JIT_NOCHAIN: 連結を止める診断フラグ（起動時解決）。
pub(crate) fn nochain_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_JIT_NOCHAIN").is_some())
}

/// `chain_hook` が触るもの。生成コードの実行中は読み出しだけを
/// 行う（`blocks` への挿入・invalidate は呼び出しの合間にホスト側で
/// 起こるので、実行中に参照するマップは不変）。
pub(crate) struct ChainScope<T: Translate> {
    // `lib.rs` が全ターゲットで構築するが、参照するのは x86_64 Unix の `chain_lookup_body` のみ。
    #[cfg_attr(not(all(unix, target_arch = "x86_64")), expect(dead_code))]
    pub(crate) blocks: *const FastMap<u64, BlockCell>,
    #[cfg_attr(not(all(unix, target_arch = "x86_64")), expect(dead_code))]
    pub(crate) t: *const T,
}

/// `exec_block` から生成コードへ渡す機械連結の状態。
/// `insns` はこの呼び出しまでの累計 guest 命令数のシードで、
/// `call_block` が ctx へ移し、連結した分を足して戻す。
pub(crate) struct ChainIo {
    /// `chain_lookup::<T>` の番地。0 なら生成コードは連結を試みない。
    pub(crate) hook: usize,
    /// `ChainScope<T>` へのポインタ。
    pub(crate) data: usize,
    /// 連鎖の命令数上限。
    pub(crate) budget: u64,
    /// シード → 戻りの累計 guest 命令数。
    pub(crate) insns: u64,
    /// hook/直跳び経由で実行したブロックの累計。
    pub(crate) ran: u64,
    /// 連鎖エポック（`Jit::chain_epoch` の値）。invalidate や世代・
    /// 空間の変化で張り替え済みサイトを無効化する。call_block 直前の
    /// シード点で都度再計算する（exec_block 途中の invalidate に追従）。
    pub(crate) epoch: u64,
    /// `chain_lookup` の呼び出し累計。
    pub(crate) calls: u64,
    /// 遅延パッチの張り替え累計。
    pub(crate) patches: u64,
}

/// Next 出口から生成コードが呼ぶ連結先探索。`pc` のブロックの
/// chain entry を返し、連結できなければ 0 を返す。
/// 完全鍵を毎回引くので世代・空間・fs/gs・モードの違いは lookup の
/// 不命中として正しく処理される（遷移ごとの鍵検証を兼ねる）。
///
/// 解決した遷移は `site` が指すパッチサイトを (ctrl,epoch) 検査つきの
/// 直跳びへ張り替え、以後の遷移は hook を通らない。張り替えるのは
/// サイトの EPO が現在の `chain_epoch` と違うときだけで、同一エポック
/// 内の多形態ターゲットは先着の束縛を維持したまま hook 経由で処理する。
/// `site` は生成コードが `lea` で渡す自身のサイト先頭、`src` はその
/// ブロックの entry（ソースを現在鍵で引いて site の所属を検査する）。
///
/// # 安全性
/// `ctx` は生成コードの実行中だけ有効な `RtCtx` で、`ctx.chain_data`
/// は呼び出し側が生かしている `ChainScope<T>` を指す。`site` は
/// 呼び出し元ブロックのコード内を指す（`patch_at` が範囲を検査する）。
#[cfg(all(unix, target_arch = "x86_64"))]
pub(crate) unsafe extern "sysv64" fn chain_lookup<T: Translate>(
    ctx: *mut RtCtx,
    pc: u64,
    site: *mut u8,
    src: u64,
) -> u64 {
    // 計装時だけ区間を計る（guest 実行時間の内訳として数える）。
    prof_tick(prof_enabled(), &PROF_HOOK, || {
        // SAFETY: chain_lookup の呼び出し規約が chain_lookup_body と同一の前提を保証する。
        unsafe { chain_lookup_body::<T>(ctx, pc, site, src) }
    })
}

/// `chain_lookup` の本体（計装の外側）。安全性は `chain_lookup` と同じ。
#[cfg(all(unix, target_arch = "x86_64"))]
unsafe fn chain_lookup_body<T: Translate>(
    ctx: *mut RtCtx,
    pc: u64,
    site: *mut u8,
    src: u64,
) -> u64 {
    // SAFETY: 上記。hook は `call` でしか呼ばれず、ctx/backend は
    // 生きたものを指す。
    let ctx = unsafe { &mut *ctx };
    ctx.pc = pc;
    ctx.chain_calls += 1;
    if ctx.invalidate != 0 {
        return 0;
    }
    // SAFETY: ctx.chain_data は呼び出し元が生かしている共有可能な ChainScope<T> を指す。
    let sc = unsafe { &*(ctx.chain_data as *const ChainScope<T>) };
    // SAFETY: ctx.backend は呼び出しの間だけ排他に借用できる生きた InterpBackend を指す。
    let b = unsafe { &mut *(ctx.backend as *mut InterpBackend) };
    // SAFETY: sc.t は ChainScope の生存期間中不変に保たれる Translate 実装を指す。
    let t = unsafe { &*sc.t };
    // SAFETY: sc.blocks はブロック実行中変更されないブロック表を指す。
    let blocks = unsafe { &*sc.blocks };
    let key = t.key(b, pc);
    let meas = chain_measure_enabled();
    let Some((c, _, insns, _)) = blocks.get(&key).filter(|cell| cell.3 == pc) else {
        if meas {
            CHAIN_UNRES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        return 0;
    };
    let Some(addr) = c.chain_addr() else { return 0 };
    // 遅延パッチ: 解決した遷移を直跳びに張り替える。frame/budget の
    // 条件はサイトが都度検査するので、今回が連結不能でも張ってよい。
    if !site.is_null() && ctx.chain_epoch != 0 {
        let skey = t.key(b, src);
        if let Some((sc_, _, _, _)) = blocks.get(&skey).filter(|cell| cell.3 == src) {
            if meas {
                use core::sync::atomic::Ordering::Relaxed;
                let epo = sc_.site_read(site as usize, chain_site::EPO).unwrap_or(0);
                if epo == ctx.chain_epoch {
                    CHAIN_ALT.fetch_add(1, Relaxed);
                } else if sc_.site_read(site as usize, chain_site::CNT).unwrap_or(0) == 0 {
                    CHAIN_COLD.fetch_add(1, Relaxed);
                } else {
                    CHAIN_STALE.fetch_add(1, Relaxed);
                }
            }
            let epoch = ctx.chain_epoch;
            // EPO は RX のまま読めるので、現行束縛なら書き込み窓を
            // 開けない。多形態の別ターゲットはここで抜ける。
            if sc_.site_read(site as usize, chain_site::EPO) != Some(epoch) {
                // エポックが交互するサイト（fs/gs が頻繁に変わる文脈）
                // は張り替えても発火しないので回数を打ち切る。打ち止め
                // 後は束縛済み側だけ直跳びし、残りは hook のまま処理する。
                // Gap: GAP-0103
                const PATCH_MAX: u64 = 16;
                let cnt = sc_
                    .site_read(site as usize, chain_site::CNT)
                    .unwrap_or(u64::MAX);
                if cnt < PATCH_MAX {
                    let req = u64::from(c.req_frame());
                    let n = (*insns).max(1);
                    let mut applied = false;
                    let _ = sc_.patch_at(site as usize, |w| unsafe {
                        // SAFETY: w は patch_at が検査したサイト内の番地。
                        (w.add(chain_site::EXP) as *mut u64).write_unaligned(pc);
                        (w.add(chain_site::REQ) as *mut u64).write_unaligned(req);
                        (w.add(chain_site::INSNS) as *mut u32).write_unaligned(n);
                        (w.add(chain_site::TGT) as *mut u64).write_unaligned(addr as u64);
                        (w.add(chain_site::CNT) as *mut u64).write_unaligned(cnt + 1);
                        // 最後に EPO を書いて「このエポックで張り済み」にする。
                        (w.add(chain_site::EPO) as *mut u64).write_unaligned(epoch);
                        applied = true;
                    });
                    if applied {
                        ctx.chain_patches += 1;
                    }
                }
            }
        }
    }
    // フレームは連結元のまま使い回すので、収まらないターゲットと
    // 量子超過はホスト側のソフトウェア連結へ任せる。
    if u64::from(c.req_frame()) > ctx.chain_frame || ctx.chain_insns >= ctx.chain_budget {
        return 0;
    }
    ctx.chain_insns += u64::from((*insns).max(1));
    ctx.chain_ran += 1;
    addr as u64
}

/// 機械連結は既定で有効（Next 出口でホストへ戻らず直接 jmp）。
/// POLYISA_JIT_NOMC で無効化できる。compute で 1.75x・compile で
/// -18% の実測があり、chain_tests のオラクル照合を通っている。
pub(crate) fn mc_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_JIT_NOMC").is_none())
}

/// コンパイル済みブロックを実行し、`RtCtx` の出口を `BlockExit` にする。
/// 2 番目の返り値はブロックの破棄要求（コードのページへの書き込み）。
pub(crate) fn call_block(
    b: &mut InterpBackend,
    c: &backend::Compiled,
    chain: &mut Option<ChainIo>,
) -> (BlockExit, bool) {
    let ch = chain.as_mut();
    let mut ctx = RtCtx {
        backend: core::ptr::from_mut(b) as usize,
        state: b.state.as_mut_ptr() as usize,
        pc: 0,
        next: 0,
        code: 0,
        exc_kind: 0,
        exc_code: 0,
        exc_flags: 0,
        exc_addr: 0,
        invalidate: 0,
        tlb_base: b.mem.jit_tlb_ptr() as u64,
        chain_hook: ch.as_ref().map_or(0, |x| x.hook),
        chain_data: ch.as_ref().map_or(0, |x| x.data),
        chain_sp: 0,
        chain_frame: 0,
        chain_insns: ch.as_ref().map_or(0, |x| x.insns),
        chain_budget: ch.as_ref().map_or(0, |x| x.budget),
        chain_ran: 0,
        chain_epoch: ch.as_ref().map_or(0, |x| x.epoch),
        chain_calls: 0,
        chain_patches: 0,
        mem_ld_page: u64::MAX,
        mem_ld_delta: 0,
        mem_st_page: u64::MAX,
        mem_st_delta: 0,
    };
    // SAFETY: ctx はこの呼び出しの間だけ有効で、backend/state は
    // 生きた InterpBackend を指す。生成コードは ctx 経由だけが触る。
    unsafe { c.call(&mut ctx) };
    if let Some(ch) = ch {
        ch.insns = ctx.chain_insns;
        ch.ran += ctx.chain_ran;
        ch.calls += ctx.chain_calls;
        ch.patches += ctx.chain_patches;
    }
    let x = match ctx.code {
        0 => BlockExit::Next(ctx.pc),
        1 => BlockExit::Raise {
            e: read_exc(&ctx),
            pc: ctx.pc,
            next: ctx.next,
        },
        // 2 および未知のコードは Unimpl にする。未知のコードを Next
        // に折り畳むと生成コードのバグが無言の誤実行になる。
        _ => BlockExit::Unimpl { pc: ctx.pc },
    };
    (x, ctx.invalidate != 0)
}
