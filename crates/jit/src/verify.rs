// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! コンパイル済みブロック実行と IR 解釈結果の照合（VERIFY モード）である。

use polyisa_engine::interp::InterpBackend;

use crate::chain::{ChainIo, call_block};
use crate::{BlockExit, backend};

/// POLYISA_JIT_VERIFY: コンパイル済みブロックの実行を IR 解釈と照合する
/// 診断。state を snapshot し、compiled のあとに復元して IR 解釈を走らせ、
/// ctrl outcome と state を比較する。ずれたら entry と差分を報告する。
/// verify がプロセス内で一度でも有効化されたか。compile 時の
/// fast memory path 抑制に使う（x64 側から参照）。
pub static VERIFY_GLOBAL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn verify_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| {
        let on = std::env::var_os("POLYISA_JIT_VERIFY").is_some();
        if on {
            VERIFY_GLOBAL.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        on
    })
}

/// POLYISA_JIT_VERIFY=fail のとき divergence を即座に死にする。
/// 報告だけして進むとノイズに埋れて見落とすため。panic にすると
/// ユニットテストではテスト失敗として捕捉できる。
fn verify_fail(entry: u64) -> ! {
    panic!("JIT VERIFY FAIL at {entry:#x}")
}

fn verify_fail_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_JIT_VERIFY").is_some_and(|v| v == "fail"))
}

pub(crate) fn run_verified(
    b: &mut InterpBackend,
    c: &backend::Compiled,
    ir: Option<&polyisa_ir::Recorded>,
    fail: bool,
    chain: &mut Option<ChainIo>,
) -> (BlockExit, bool) {
    let Some(rec) = ir else {
        return call_block(b, c, chain);
    };
    // Store を含むブロックは照合できない: compiled の store がメモリを
    // 変えたあと IR 解釈が同じ番地を読むと入力がずれる。load-only の
    // ブロックだけを照合する。
    fn has_store(ops: &[polyisa_ir::Inst]) -> bool {
        ops.iter().any(|o| match o {
            polyisa_ir::Inst::Store { .. } => true,
            polyisa_ir::Inst::If { t, f, .. } => has_store(t) || has_store(f),
            _ => false,
        })
    }
    let stores = has_store(&rec.ir.ops);
    let pre = b.state.clone();
    let pre_ctrl = b.ctrl;
    let pre_resv = b.reservation;
    let pre_fp = b.fp_flags;
    polyisa_ir::exec::MEMLOG_ON.with(|c| c.set(true));
    polyisa_ir::exec::MEMLOG.with(|l| l.borrow_mut().clear());
    // 常に IR を先に走らせ、memlog_pre でメモリを逆順復元してから
    // compiled を pristine な入力で走らせる。これで store を含む
    // ブロックも偽陽性なしに照合できる（二重実行問題の根本解決）。
    let _ = stores;
    polyisa_ir::exec::MEMLOG_PRE.with(|l| l.borrow_mut().clear());
    let ir_out0 = polyisa_ir::exec(&rec.ir, b, rec.fall);
    let ir_post = b.state.clone();
    let ir_post_resv = b.reservation;
    let ir_post_fp = b.fp_flags;
    let ir_log0 = polyisa_ir::exec::MEMLOG.with(|l| l.borrow().clone());
    polyisa_ir::exec::MEMLOG.with(|l| l.borrow_mut().clear());
    // 最終メモリ状態の照合に使うページ集合を集める。op==1 は store。
    // fast memory path は memlog を通らないため、照合はアクセス列で
    // なく最終状態に対して行う（production 経路の検証を可能にする）。
    let mut write_pages = std::collections::BTreeSet::new();
    let mut read_pages = std::collections::BTreeSet::new();
    for (op, addr, bits, _) in &ir_log0 {
        let end = addr + u64::from(*bits / 8).max(1) - 1;
        for page in (addr >> 12)..=(end >> 12) {
            if *op == 1 {
                write_pages.insert(page);
            } else {
                read_pages.insert(page);
            }
        }
    }
    // 書かれたページの post-IR 最終状態を読み取る。読めないページ
    // （write-only 等）は None で、照合から外す。
    let read_page = |mem: &polyisa_mem::AddressSpace, page: u64| -> Option<Box<[u8; 4096]>> {
        let mut buf = Box::new([0u8; 4096]);
        mem.read(
            polyisa_mem::VirtAddr(page << 12),
            &mut buf[..],
            polyisa_mem::Access::DATA_LE,
        )
        .ok()
        .map(|()| buf)
    };
    let write_snap: Vec<(u64, Option<Box<[u8; 4096]>>)> = write_pages
        .iter()
        .map(|&pg| (pg, read_page(&b.mem, pg)))
        .collect();
    // メモリを逆順で復元する（後の store から先に戻す）。
    let pres = polyisa_ir::exec::MEMLOG_PRE.with(|l| l.borrow().clone());
    polyisa_ir::exec::MEMLOG_PRE.with(|l| l.borrow_mut().clear());
    for (addr, bits, prior) in pres.iter().rev() {
        let nbytes = usize::try_from(*bits / 8).unwrap_or(0).max(1);
        let bytes = prior.to_le_bytes();
        let _ = b
            .mem
            .write(polyisa_mem::VirtAddr(*addr), &bytes[..nbytes.min(16)]);
    }
    b.state.clone_from(&pre);
    b.ctrl = pre_ctrl;
    b.reservation = pre_resv;
    b.fp_flags = pre_fp;
    // IR 実行が load_reserved/store_conditional を通じて mem 側の
    // resv_active を変えているかもしれない。復元した予約と整合させる。
    b.mem.set_resv_active(pre_resv.valid);
    // load だけされて書かれなかったページは sentinel: compiled が
    // 誤った番地へ書けばここで変化する。rollback 後の事前値を取る。
    let sentinel_snap: Vec<(u64, Option<Box<[u8; 4096]>>)> = read_pages
        .difference(&write_pages)
        .map(|&pg| (pg, read_page(&b.mem, pg)))
        .collect();
    // 最終メモリ状態の照合。write ページは IR の最終状態と、
    // sentinel ページは事前値と一致しなければならない。
    let memdiff = |mem: &polyisa_mem::AddressSpace,
                   label: &str,
                   snap: &[(u64, Option<Box<[u8; 4096]>>)],
                   diff: &mut Vec<String>| {
        for (pg, prior) in snap {
            let Some(prior) = prior else { continue };
            let now = read_page(mem, *pg);
            let Some(now) = now else {
                diff.push(format!("mem[{pg:#x}]: unreadable after mc ({label})"));
                continue;
            };
            if prior[..] != now[..] {
                let off = prior
                    .iter()
                    .zip(now.iter())
                    .position(|(a, b)| a != b)
                    .unwrap_or(0);
                diff.push(format!(
                    "mem[{pg:#x}]: first diff at +{off:#x}: want={:#x} got={:#x} ({label})",
                    prior[off], now[off]
                ));
            }
        }
    };
    let (x, inv) = call_block(b, c, &mut None);
    polyisa_ir::exec::MEMLOG.with(|l| l.borrow_mut().clear());
    polyisa_ir::exec::MEMLOG_PRE.with(|l| l.borrow_mut().clear());
    let BlockExit::Next(mc_pc) = x else {
        polyisa_ir::exec::MEMLOG_ON.with(|c| c.set(false));
        // mc が non-Next で抜けた。exit の種別・pc・next・例外を IR と
        // 構造的に比較する。IR が Next なら compiled だけが fault した
        // ことになり、両者 non-Next でも内容が違えば divergence。
        // faulting block の誤ったアドレス計算は state 比較に出ない
        // ためここでしか検出できない。
        let matched = match (&x, &ir_out0) {
            (
                BlockExit::Raise {
                    e: e1,
                    pc: p1,
                    next: n1,
                },
                polyisa_ir::IrOutcome::Raise {
                    e: e2,
                    pc: p2,
                    next: n2,
                },
            ) => p1 == p2 && n1 == n2 && e1 == e2,
            (BlockExit::Unimpl { pc: p1 }, polyisa_ir::IrOutcome::Unimpl { pc: p2 }) => p1 == p2,
            _ => false,
        };
        if !matched {
            eprintln!(
                "JIT VERIFY divergence at {:#x}: exit mismatch mc={x:?} ir={ir_out0:?}",
                rec.entry
            );
            // offline 再現用に入力 state を吐く。
            let mut hex = String::new();
            for (i, v) in pre.iter().enumerate() {
                if *v != 0 {
                    hex.push_str(&format!("{i:#x}:{v:#x} "));
                }
            }
            eprintln!("  pre: {hex}");
            if fail || verify_fail_enabled() {
                verify_fail(rec.entry);
            }
        } else {
            // outcome は一致した。fault までの prefix で済んだ
            // memory/state/reservation も IR と一致しなければならない。
            // IR は fault 地点で止まるため ir_post/write_snap は
            // まさにその地点の状態を映している。
            let mut diff = Vec::new();
            memdiff(&b.mem, "write", &write_snap, &mut diff);
            memdiff(&b.mem, "sentinel", &sentinel_snap, &mut diff);
            if b.reservation != ir_post_resv {
                diff.push(format!(
                    "reservation: ir={ir_post_resv:?} mc={:?}",
                    b.reservation
                ));
            }
            if b.fp_flags != ir_post_fp {
                diff.push(format!("fp_flags: ir={ir_post_fp:#x} mc={:#x}", b.fp_flags));
            }
            for (off, (iv, mv)) in ir_post.iter().zip(b.state.iter()).enumerate() {
                if iv != mv {
                    diff.push(format!("state[{off:#x}]: ir={iv:#x} mc={mv:#x}"));
                    if diff.len() > 8 {
                        break;
                    }
                }
            }
            if !diff.is_empty() {
                eprintln!(
                    "JIT VERIFY divergence at {:#x} (non-Next prefix):",
                    rec.entry
                );
                for d in &diff {
                    eprintln!("  {d}");
                }
                if fail || verify_fail_enabled() {
                    verify_fail(rec.entry);
                }
            }
        }
        return (x, inv);
    };
    let mc_state = b.state.clone();
    let mc_ctrl = b.ctrl;
    let (ir_out, ir_state, _ir_log) = (ir_out0, ir_post, ir_log0);
    polyisa_ir::exec::MEMLOG_ON.with(|c| c.set(false));
    let ir_pc = match ir_out {
        polyisa_ir::IrOutcome::Next(pc) => pc,
        _ => {
            // IR は例外や未実装で抜けたのに compiled は通常終了した。
            // これは divergence であり、mc の結果を信用してはいけない。
            eprintln!(
                "JIT VERIFY divergence at {:#x}: IR exits non-Next ({ir_out:?}) but mc continues to {mc_pc:#x}",
                rec.entry
            );
            if fail || verify_fail_enabled() {
                verify_fail(rec.entry);
            }
            b.state.clone_from(&mc_state);
            b.ctrl = mc_ctrl;
            return (x, inv);
        }
    };
    // 比較では IR の post-state を使う（store 有りでは事前に取ってある）。
    b.state.clone_from(&ir_state);
    let mut diff = Vec::new();
    if ir_pc != mc_pc {
        diff.push(format!("ctrl: ir={ir_pc:#x} mc={mc_pc:#x}"));
    }
    if b.reservation != ir_post_resv {
        diff.push(format!(
            "reservation: ir={:?} mc={:?}",
            ir_post_resv, b.reservation
        ));
    }
    if b.fp_flags != ir_post_fp {
        diff.push(format!("fp_flags: ir={ir_post_fp:#x} mc={:#x}", b.fp_flags));
    }
    memdiff(&b.mem, "write", &write_snap, &mut diff);
    memdiff(&b.mem, "sentinel", &sentinel_snap, &mut diff);
    for (off, (iv, mv)) in b.state.iter().zip(mc_state.iter()).enumerate() {
        if iv != mv {
            diff.push(format!("state[{off:#x}]: ir={iv:#x} mc={mv:#x}"));
            if diff.len() > 8 {
                break;
            }
        }
    }
    if !diff.is_empty() {
        eprintln!(
            "JIT VERIFY divergence at {:#x} (fall {:#x}):",
            rec.entry, rec.fall
        );
        for d in &diff {
            eprintln!("  {d}");
        }
        // 入力 state のダンプ（offline 再現用）。
        let mut hex = String::new();
        for (i, v) in pre.iter().enumerate() {
            if *v != 0 {
                hex.push_str(&format!("{i:#x}:{v:#x} "));
            }
        }
        eprintln!("  pre: {hex}");
        if fail || verify_fail_enabled() {
            verify_fail(rec.entry);
        }
    }
    // mc の結果を復元して続行する（IR の store は同じ値なので無害）
    if std::env::var_os("POLYISA_JIT_IRCONT").is_some() {
        // 診断: IR の結果で続行する。store は IR が先に済ませている
        // ため、compiled の store が二度効くことはない（同じ値）。
        b.state.clone_from(&ir_state);
        return (BlockExit::Next(ir_pc), inv);
    }
    b.state.clone_from(&mc_state);
    b.ctrl = mc_ctrl;
    (x, inv)
}
