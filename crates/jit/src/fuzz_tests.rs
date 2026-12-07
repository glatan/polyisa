// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 乱択 IR 命令列とインタプリタの差分ファズテストである。

use super::*;
use crate::chain::call_block;
use polyisa_ir::{Inst, Ir, Wid};
use polyisa_sem::{Backend, Cmp, StateRef, W64};

/// 乱択した命令列で IR 解釈と生成コードを比較する。
/// state field は少数に絞り（cache が働くように）、width を混ぜる。
#[test]
fn fuzz_ops_match_ir() {
    let mut seed = std::env::var("FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1);
    let niter = std::env::var("FUZZ_ITER")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(200);
    let mut memops_seen = 0u64;
    for it in 0..niter {
        // xorshift
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut ops: Vec<Inst> = Vec::new();
        let mut next_id: u32 = 0;
        let mut ids: Vec<(u32, Wid)> = Vec::new();
        let offs = [0u32, 8, 16];
        let ws = [Wid::W8, Wid::W16, Wid::W32, Wid::W64];
        // 初期値を state から読む
        for &o in &offs {
            for &w in &ws {
                let d = next_id;
                next_id += 1;
                ops.push(Inst::Get { d, off: o, w });
                ids.push((d, w));
            }
        }
        // メモリ操作のアドレス定数。3 ページの写像内で、
        // ページ端を跨ぐアクセスを厚めにする。
        let membase = 0x1_0000u64;
        let mut addr_ids: Vec<u32> = Vec::new();
        for _ in 0..3 {
            let off = match rnd() % 4 {
                0 => 0xff4 + rnd() % 0x18,
                1 => 0x1ff4 + rnd() % 0x18,
                2 => rnd() % 0x2f00,
                _ => (rnd() % 0x2f00) & !7,
            };
            let d = next_id;
            next_id += 1;
            ops.push(Inst::Const {
                d,
                w: Wid::W64,
                v: u128::from(membase + off),
            });
            ids.push((d, Wid::W64));
            addr_ids.push(d);
        }
        let nops = 20 + rnd() % 30;
        for _ in 0..nops {
            let kind = rnd() % 8;
            match kind {
                6 => {
                    // load: 結果を後続の演算の入力に使える
                    let addr = addr_ids[(rnd() as usize) % addr_ids.len()];
                    let w = ws[(rnd() as usize) % ws.len()];
                    let d = next_id;
                    next_id += 1;
                    ops.push(Inst::Load {
                        d,
                        addr,
                        w,
                        acc: polyisa_mem::Access {
                            endian: polyisa_mem::Endian::Le,
                            align: polyisa_mem::Align::Unaligned,
                            kind: polyisa_mem::AccessKind::DataRead,
                        },
                        pc: 0x100,
                        next: 0x104,
                    });
                    ids.push((d, w));
                }
                7 => {
                    // store: 値は同じ幅の既存の id から
                    let addr = addr_ids[(rnd() as usize) % addr_ids.len()];
                    let mut pick = None;
                    for _ in 0..8 {
                        let (v, w) = ids[(rnd() as usize) % ids.len()];
                        if w != Wid::W1 && w != Wid::W128 {
                            pick = Some((v, w));
                            break;
                        }
                    }
                    if let Some((v, w)) = pick {
                        ops.push(Inst::Store {
                            addr,
                            v,
                            w,
                            acc: polyisa_mem::Access {
                                endian: polyisa_mem::Endian::Le,
                                align: polyisa_mem::Align::Unaligned,
                                kind: polyisa_mem::AccessKind::DataWrite,
                            },
                            pc: 0x100,
                            next: 0x104,
                        });
                    }
                }
                0..=2 => {
                    // bin op
                    let (a, wa) = ids[(rnd() as usize) % ids.len()];
                    let (b, wb) = ids[(rnd() as usize) % ids.len()];
                    if wa != wb || wa == Wid::W1 {
                        continue;
                    }
                    let op = match rnd() % 16 {
                        0 => polyisa_ir::BinOp::Add,
                        1 => polyisa_ir::BinOp::Sub,
                        2 => polyisa_ir::BinOp::And,
                        3 => polyisa_ir::BinOp::Or,
                        4 => polyisa_ir::BinOp::Xor,
                        5 => polyisa_ir::BinOp::Shl,
                        6 => polyisa_ir::BinOp::ShrL,
                        7 => polyisa_ir::BinOp::ShrA,
                        8 => polyisa_ir::BinOp::Udiv,
                        9 => polyisa_ir::BinOp::Urem,
                        10 => polyisa_ir::BinOp::Sdiv,
                        11 => polyisa_ir::BinOp::Srem,
                        12 => polyisa_ir::BinOp::Mulh,
                        13 => polyisa_ir::BinOp::Mulhu,
                        14 => polyisa_ir::BinOp::Mulhsu,
                        _ => polyisa_ir::BinOp::Mul,
                    };
                    let d = next_id;
                    next_id += 1;
                    ops.push(Inst::Bin { d, op, a, b, w: wa });
                    ids.push((d, wa));
                }
                3 => {
                    // select
                    let cands: Vec<_> =
                        ids.iter().filter(|(_, w)| *w != Wid::W1).copied().collect();
                    if cands.is_empty() {
                        continue;
                    }
                    let (t, wt) = cands[(rnd() as usize) % cands.len()];
                    let matching: Vec<_> =
                        cands.iter().filter(|(_, w)| *w == wt).copied().collect();
                    let (f, _) = matching[(rnd() as usize) % matching.len()];
                    // 条件は cmp から作る
                    let (ca, wa) = ids[(rnd() as usize) % ids.len()];
                    let (cb, wb) = ids[(rnd() as usize) % ids.len()];
                    if wa != wb || wa == Wid::W1 {
                        continue;
                    }
                    let cd = next_id;
                    next_id += 1;
                    let cop = match rnd() % 10 {
                        0 => Cmp::Eq,
                        1 => Cmp::Ne,
                        2 => Cmp::LtU,
                        3 => Cmp::LtS,
                        4 => Cmp::GtU,
                        5 => Cmp::GtS,
                        6 => Cmp::LeU,
                        7 => Cmp::LeS,
                        8 => Cmp::GeU,
                        _ => Cmp::GeS,
                    };
                    ops.push(Inst::Cmp {
                        d: cd,
                        op: cop,
                        a: ca,
                        b: cb,
                        w: wa,
                    });
                    ids.push((cd, Wid::W1));
                    let d = next_id;
                    next_id += 1;
                    ops.push(Inst::Sel {
                        d,
                        c: cd,
                        t,
                        f,
                        w: wt,
                    });
                    ids.push((d, wt));
                }
                4 => {
                    // state への Set
                    let matching: Vec<_> = ids.clone();
                    let (v, wv) = matching[(rnd() as usize) % matching.len()];
                    if wv == Wid::W1 {
                        continue;
                    }
                    let off = offs[(rnd() as usize) % offs.len()];
                    let w = if wv == Wid::W64 { Wid::W64 } else { Wid::W32 };
                    // width を合わせるため同幅の値だけ使う
                    let vv = if wv == w {
                        v
                    } else if w == Wid::W64 {
                        // zext
                        let d = next_id;
                        next_id += 1;
                        ops.push(Inst::Ext {
                            d,
                            op: polyisa_ir::Ext::Zext,
                            a: v,
                            from: wv,
                            to: w,
                        });
                        d
                    } else {
                        let d = next_id;
                        next_id += 1;
                        ops.push(Inst::Ext {
                            d,
                            op: polyisa_ir::Ext::Trunc,
                            a: v,
                            from: wv,
                            to: w,
                        });
                        d
                    };
                    ops.push(Inst::Set { off, w, v: vv });
                }
                _ => {
                    // ext
                    let (a, wa) = ids[(rnd() as usize) % ids.len()];
                    if wa == Wid::W1 {
                        continue;
                    }
                    let to = if wa == Wid::W64 {
                        Wid::W32
                    } else {
                        // 狭い幅から W64 への拡大を優先（movsx8/16 + REX.W
                        // の経路を直接打つ）。たまに W32 止まりも混ぜる。
                        if wa != Wid::W32 && rnd() % 2 == 0 {
                            Wid::W32
                        } else {
                            Wid::W64
                        }
                    };
                    let op = if to == Wid::W64 {
                        match rnd() % 3 {
                            0 => polyisa_ir::Ext::Zext,
                            1 => polyisa_ir::Ext::Sext,
                            // 拡大方向の Trunc: IR では意味を持ちうる
                            // 形で、codegen が from 幅で読むべき箇所。
                            _ => polyisa_ir::Ext::Trunc,
                        }
                    } else {
                        polyisa_ir::Ext::Trunc
                    };
                    let d = next_id;
                    next_id += 1;
                    ops.push(Inst::Ext {
                        d,
                        op,
                        a,
                        from: wa,
                        to,
                    });
                    ids.push((d, to));
                }
            }
        }
        // 末尾に Branch を 1〜2 本入れる（flags を読む制御フロー）。
        // target は fall とは別の値。W1 の id があるときだけ。
        let w1s: Vec<u32> = ids
            .iter()
            .filter(|(_, w)| *w == Wid::W1)
            .map(|(i, _)| *i)
            .collect();
        let nbranches = if w1s.is_empty() { 0 } else { 1 + (rnd() % 2) };
        for bi in 0..nbranches {
            let c = w1s[(rnd() as usize) % w1s.len()];
            ops.push(Inst::Branch {
                c,
                target: 0x200 + bi * 0x10,
            });
        }
        memops_seen += ops
            .iter()
            .filter(|o| matches!(o, Inst::Load { .. } | Inst::Store { .. }))
            .count() as u64;
        let nw = next_id as usize;
        #[allow(clippy::needless_update)]
        let mut ir = Ir {
            opt: false,
            ops,
            wids: {
                // wids は id ごとの幅。id 順に並べる
                let mut v = vec![Wid::W64; nw];
                for &(id, w) in &ids {
                    v[id as usize] = w;
                }
                v
            },
            ..Default::default()
        };
        polyisa_ir::optimize(&mut ir);
        let rec = polyisa_ir::Recorded {
            entry: 0x100,
            fall: 0x104,
            ir,
            insns: 1,
        };
        // 端例を厚めに: 0/1/-1/各幅の境界ビットを高確率で混ぜる。
        // 除算の 0 除算や INT_MIN/-1、シフト幅の境界を踏むため。
        let edge = |r: u64| -> u64 {
            match r % 8 {
                0 => 0,
                1 => 1,
                2 => u64::MAX,
                3 => 0x8000_0000_0000_0000,
                4 => 0xffff_ffff,
                5 => 0x8000_0000,
                6 => 0xffff,
                _ => r,
            }
        };
        let data = [edge(rnd()), edge(rnd()), edge(rnd())];
        let mut want = InterpBackend::new(64);
        let mut got = InterpBackend::new(64);
        for (i, &x) in data.iter().enumerate() {
            want.set(StateRef::<W64>::from_offset(i * 8), x);
            got.set(StateRef::<W64>::from_offset(i * 8), x);
        }
        // メモリを両 backend に同じ内容で写像する。
        for b in [&mut want, &mut got] {
            b.mem
                .map(polyisa_mem::VirtAddr(membase), 3, polyisa_mem::Perms::RW)
                .unwrap();
            let mut init = [0u8; 0x3000];
            for (i, x) in init.iter_mut().enumerate() {
                *x = (i as u8).wrapping_mul(37).wrapping_add(11);
            }
            b.mem.write(polyisa_mem::VirtAddr(membase), &init).unwrap();
        }
        let want_out = polyisa_ir::exec(&rec.ir, &mut want, rec.fall);
        if std::env::var("FUZZ_DUMP").is_ok() && it == 7 {
            for (i, op) in rec.ir.ops.iter().enumerate() {
                eprintln!("{i}: {op:?}");
            }
            eprintln!("fall={:#x}", rec.fall);
        }
        let Some(c) = backend::compile_opts(&rec, false) else {
            continue;
        };
        let (got_out, _) = call_block(&mut got, &c, &mut None);
        // ctrl outcome の比較 — Branch の判定が一致するか
        let want_pc = match want_out {
            polyisa_ir::IrOutcome::Next(pc) => pc,
            _ => continue,
        };
        let got_pc = match got_out {
            BlockExit::Next(pc) => pc,
            _ => u64::MAX,
        };
        assert_eq!(
            want_pc, got_pc,
            "iter={it} ctrl: ir={want_pc:#x} mc={got_pc:#x}"
        );
        for (i, _) in data.iter().enumerate() {
            for bits in [32u32, 64] {
                let mask = if bits == 32 { 0xffff_ffffu64 } else { u64::MAX };
                let wv = want.get(StateRef::<W64>::from_offset(i * 8)) & mask;
                let gv = got.get(StateRef::<W64>::from_offset(i * 8)) & mask;
                assert_eq!(
                    wv,
                    gv,
                    "iter={it} off={} bits={bits}: ir={wv:#x} mc={gv:#x}",
                    i * 8
                );
            }
        }
        // 最終メモリの比較。store を含むブロックの検証になる。
        for pg in 0..3u64 {
            let mut wbuf = [0u8; 4096];
            let mut gbuf = [0u8; 4096];
            let pa = polyisa_mem::VirtAddr(membase + pg * 0x1000);
            want.mem
                .read(pa, &mut wbuf, polyisa_mem::Access::DATA_LE)
                .unwrap();
            got.mem
                .read(pa, &mut gbuf, polyisa_mem::Access::DATA_LE)
                .unwrap();
            if wbuf != gbuf {
                let off = wbuf
                    .iter()
                    .zip(gbuf.iter())
                    .position(|(a, b)| a != b)
                    .unwrap();
                panic!(
                    "iter={it} mem page {pg} diff at +{off:#x}: ir={:#x} mc={:#x}",
                    wbuf[off], gbuf[off]
                );
            }
        }
    }
    // witness: memory op が生成されなければ検証になっていない。
    assert!(
        memops_seen > 0,
        "no memory ops generated in {niter} iterations — fuzz is vacuous"
    );
}
