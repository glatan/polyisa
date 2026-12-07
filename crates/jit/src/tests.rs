// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! JIT 基本実行・検証・二次キャッシュの単体テストである。

use super::*;
use crate::chain::call_block;
use polyisa_ir::IrBackend;
use polyisa_sem::{Backend, StateRef, W64};

/// 意味論: `state[8] = state[0]*2 + 5`。インタプリタと
/// 生成コードで同じ結果になるはず。
fn prog<B: Backend>(b: &mut B) -> Result<(), B::Exit> {
    let a = b.get(StateRef::<W64>::from_offset(0));
    let two = b.konst::<W64>(2);
    let five = b.konst::<W64>(5);
    let m = b.mul(a, two);
    let s = b.add(m, five);
    b.set(StateRef::<W64>::from_offset(8), s);
    Ok(())
}

fn record() -> polyisa_ir::Recorded {
    let mut irb = IrBackend::new();
    irb.cur_pc = 0x100;
    irb.cur_next = 0x104;
    if let Err(e) = prog(&mut irb) {
        irb.abort(e);
    }
    polyisa_ir::optimize(&mut irb.ir);
    polyisa_ir::Recorded {
        entry: 0x100,
        fall: 0x104,
        ir: irb.ir,
        insns: 1,
    }
}

#[test]
fn compiled_block_matches_ir_exec() {
    let rec = record();
    // IR 解釈側。
    let mut want = InterpBackend::new(64);
    want.set(StateRef::<W64>::from_offset(0), 3);
    let out = polyisa_ir::exec(&rec.ir, &mut want, rec.fall);
    // 生成コード側。
    let c = backend::compile_opts(&rec, false).expect("コンパイルできる");
    let mut got = InterpBackend::new(64);
    got.set(StateRef::<W64>::from_offset(0), 3);
    let (x, _inv) = call_block(&mut got, &c, &mut None);
    assert_eq!(
        got.get(StateRef::<W64>::from_offset(8)),
        want.get(StateRef::<W64>::from_offset(8)),
    );
    assert_eq!(got.get(StateRef::<W64>::from_offset(8)), 11);
    assert!(matches!(x, BlockExit::Next(0x104)), "{x:?}");
    assert!(matches!(out, polyisa_ir::IrOutcome::Next(0x104)), "{out:?}");
}

#[test]
fn compiled_block_raise() {
    // 例外で抜けるブロック: code=raise で BlockExit::Raise。
    let mut irb = IrBackend::new();
    irb.cur_pc = 0x100;
    irb.cur_next = 0x104;
    let e: Result<(), _> = Err(irb.raise(polyisa_sem::GuestException {
        kind: polyisa_sem::ExceptionKind::Undefined,
        code: 7,
        addr: None,
        in_delay_slot: false,
    }));
    if let Err(x) = e {
        irb.abort(x);
    }
    let rec = polyisa_ir::Recorded {
        entry: 0x100,
        fall: 0x104,
        ir: irb.ir,
        insns: 1,
    };
    let c = backend::compile_opts(&rec, false).expect("コンパイルできる");
    let mut b = InterpBackend::new(64);
    let (x, _inv) = call_block(&mut b, &c, &mut None);
    match x {
        BlockExit::Raise { e, pc, next } => {
            assert_eq!(e.kind, polyisa_sem::ExceptionKind::Undefined);
            assert_eq!(e.code, 7);
            assert_eq!(pc, 0x100);
            assert_eq!(next, 0x104);
        }
        _ => panic!("Raise で抜けるはず: {x:?}"),
    }
}

/// M4: FlagsX86→抽出→If/Branch の融合経路の照合。
/// kind(add/sub/logic)×抽出条件の形×被演算子の直積で、IR 解釈と
/// 生成コードの結果（If 腕が書く state と Branch の出口）を比較する。
#[test]
fn fused_flags_branch_matches_ir_exec() {
    use polyisa_ir::{BinOp, Inst, Ir, Wid};
    use polyisa_sem::{Cmp, W32};

    // 抽出条件の形。フラグワード f (W32) から W1 条件を作る
    // op 列を push してその Id を返す。guest の cc() の IR 展開をなぞる。
    fn cone_ops(ops: &mut Vec<Inst>, wids: &mut Vec<Wid>, f: u32, shape: u8) -> u32 {
        fn def(wids: &mut Vec<Wid>, w: Wid) -> u32 {
            let d = wids.len() as u32;
            wids.push(w);
            d
        }
        fn konst(ops: &mut Vec<Inst>, wids: &mut Vec<Wid>, v: u128) -> u32 {
            let d = def(wids, Wid::W32);
            ops.push(Inst::Const { d, w: Wid::W32, v });
            d
        }
        fn and(ops: &mut Vec<Inst>, wids: &mut Vec<Wid>, a: u32, k: u128) -> u32 {
            let k = konst(ops, wids, k);
            let d = def(wids, Wid::W32);
            ops.push(Inst::Bin {
                d,
                op: BinOp::And,
                a,
                b: k,
                w: Wid::W32,
            });
            d
        }
        fn cmp(ops: &mut Vec<Inst>, wids: &mut Vec<Wid>, op: Cmp, a: u32, b: u32) -> u32 {
            let d = def(wids, Wid::W1);
            ops.push(Inst::Cmp {
                d,
                op,
                a,
                b,
                w: Wid::W32,
            });
            d
        }
        fn num(ops: &mut Vec<Inst>, wids: &mut Vec<Wid>, c: u32) -> u32 {
            let one = konst(ops, wids, 1);
            let z = konst(ops, wids, 0);
            let d = def(wids, Wid::W32);
            ops.push(Inst::Sel {
                d,
                c,
                t: one,
                f: z,
                w: Wid::W32,
            });
            d
        }
        fn or(ops: &mut Vec<Inst>, wids: &mut Vec<Wid>, a: u32, b: u32) -> u32 {
            let d = def(wids, Wid::W32);
            ops.push(Inst::Bin {
                d,
                op: BinOp::Or,
                a,
                b,
                w: Wid::W32,
            });
            d
        }
        let zero = konst(ops, wids, 0);
        match shape {
            0 => {
                let m = and(ops, wids, f, 0x40);
                cmp(ops, wids, Cmp::Ne, m, zero) // ZF
            }
            1 => {
                let m = and(ops, wids, f, 0x40);
                cmp(ops, wids, Cmp::Eq, m, zero) // !ZF
            }
            2 => {
                let m = and(ops, wids, f, 0x01);
                cmp(ops, wids, Cmp::Ne, m, zero) // CF
            }
            3 => {
                let m = and(ops, wids, f, 0x01);
                cmp(ops, wids, Cmp::Eq, m, zero) // !CF
            }
            4 => {
                let m = and(ops, wids, f, 0x80);
                cmp(ops, wids, Cmp::Ne, m, zero) // SF
            }
            5 => {
                let m = and(ops, wids, f, 0x800);
                cmp(ops, wids, Cmp::Ne, m, zero) // OF
            }
            6 => {
                let m = and(ops, wids, f, 0x04);
                cmp(ops, wids, Cmp::Ne, m, zero) // PF
            }
            7 => {
                // CF|ZF (jbe)
                let cf = and(ops, wids, f, 0x01);
                let zf = and(ops, wids, f, 0x40);
                let o = or(ops, wids, cf, zf);
                cmp(ops, wids, Cmp::Ne, o, zero)
            }
            8 | 9 => {
                // sf==of (jge) / sf!=of (jl)
                let m1 = and(ops, wids, f, 0x80);
                let c1 = cmp(ops, wids, Cmp::Ne, m1, zero);
                let sn = num(ops, wids, c1);
                let m2 = and(ops, wids, f, 0x800);
                let c2 = cmp(ops, wids, Cmp::Ne, m2, zero);
                let on = num(ops, wids, c2);
                let op = if shape == 8 { Cmp::Eq } else { Cmp::Ne };
                cmp(ops, wids, op, sn, on)
            }
            _ => {
                // !CF & !ZF (ja): !(cf|zf)
                let cf = and(ops, wids, f, 0x01);
                let zf = and(ops, wids, f, 0x40);
                let o = or(ops, wids, cf, zf);
                cmp(ops, wids, Cmp::Eq, o, zero)
            }
        }
    }

    // (x, y, old_flags) の入力セット。非旗ビットにゴミを入れて
    // 併合側の経路も実際に通す。
    let cases32: [(u64, u64, u64); 10] = [
        (0, 0, 0x202),
        (1, 1, 0xffff0b57),
        (0, 1, 0x202),
        (0x7fff_ffff, 1, 0xffff0b57),
        (0x8000_0000, 0x7fff_ffff, 0x202),
        (0xffff_ffff, 1, 0xffff0b57),
        (0x1234_5678, 0x9abc_def0, 0x202),
        (5, 5, 0xffff0b57),
        (0xffff_ffff, 0xffff_ffff, 0x202),
        (0x4000_0000, 0x4000_0000, 0xffff0b57),
    ];
    let cases64: [(u64, u64, u64); 4] = [
        (0, 0, 0x202),
        (0x8000_0000_0000_0000, 1, 0xffff0b57),
        (u64::MAX, 1, 0x202),
        (0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000, 0xffff0b57),
    ];

    let hit0 = PROF_FUSE_HIT.load(core::sync::atomic::Ordering::Relaxed);
    for wide in [false, true] {
        let w = if wide { Wid::W64 } else { Wid::W32 };
        let cases: &[(u64, u64, u64)] = if wide { &cases64 } else { &cases32 };
        for kind in 0u8..3 {
            for shape in 0u8..11 {
                for &(xi, yi, oldi) in cases.iter() {
                    let mut wids: Vec<Wid> = Vec::new();
                    let mut ops: Vec<Inst> = Vec::new();
                    macro_rules! def {
                        ($w:expr) => {{
                            let d = wids.len() as u32;
                            wids.push($w);
                            d
                        }};
                    }
                    let x = def!(w);
                    ops.push(Inst::Get { d: x, off: 0, w });
                    let y = def!(w);
                    ops.push(Inst::Get { d: y, off: 8, w });
                    let v = def!(w);
                    let bop = match kind {
                        0 => BinOp::Add,
                        1 => BinOp::Sub,
                        _ => BinOp::And,
                    };
                    ops.push(Inst::Bin {
                        d: v,
                        op: bop,
                        a: x,
                        b: y,
                        w,
                    });
                    let old = def!(Wid::W32);
                    ops.push(Inst::Get {
                        d: old,
                        off: 68,
                        w: Wid::W32,
                    });
                    let bits = def!(Wid::W32);
                    ops.push(Inst::FlagsX86 {
                        d: bits,
                        kind,
                        x,
                        y,
                        v,
                        w,
                    });
                    let km = def!(Wid::W32);
                    ops.push(Inst::Const {
                        d: km,
                        w: Wid::W32,
                        v: !0x8D5u64 as u128,
                    });
                    let cleared = def!(Wid::W32);
                    ops.push(Inst::Bin {
                        d: cleared,
                        op: BinOp::And,
                        a: old,
                        b: km,
                        w: Wid::W32,
                    });
                    let f = def!(Wid::W32);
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
                    let c = cone_ops(&mut ops, &mut wids, f, shape);
                    // If: 条件で off 16 に 0xAA/0xBB を書き分ける。
                    // Branch: 条件で 0x300 に飛ぶ（両方を同一 IR に混ぜると
                    // Branch 先の制御が絡むので If と Branch は別 rec）。
                    for use_branch in [false, true] {
                        let mut ops2 = ops.clone();
                        let mut wids2 = wids.clone();
                        if use_branch {
                            ops2.push(Inst::Branch { c, target: 0x300 });
                        } else {
                            let ka = wids2.len() as u32;
                            wids2.push(Wid::W64);
                            ops2.push(Inst::Const {
                                d: ka,
                                w: Wid::W64,
                                v: 0xAA,
                            });
                            let kb = wids2.len() as u32;
                            wids2.push(Wid::W64);
                            ops2.push(Inst::Const {
                                d: kb,
                                w: Wid::W64,
                                v: 0xBB,
                            });
                            ops2.push(Inst::If {
                                c,
                                t: vec![Inst::Set {
                                    off: 16,
                                    w: Wid::W64,
                                    v: ka,
                                }],
                                f: vec![Inst::Set {
                                    off: 16,
                                    w: Wid::W64,
                                    v: kb,
                                }],
                            });
                        }
                        let mut ir = Ir {
                            wids: wids2,
                            ops: ops2,
                            opt: false,
                        };
                        polyisa_ir::optimize(&mut ir);
                        let rec = polyisa_ir::Recorded {
                            entry: 0x100,
                            fall: 0x104,
                            ir,
                            insns: 1,
                        };
                        // IR 解釈
                        let mut want = InterpBackend::new(128);
                        want.set(StateRef::<W64>::from_offset(0), xi);
                        want.set(StateRef::<W64>::from_offset(8), yi);
                        want.set(StateRef::<W32>::from_offset(68), oldi as u32);
                        let out = polyisa_ir::exec(&rec.ir, &mut want, rec.fall);
                        // 生成コード
                        let cc = backend::compile_opts(&rec, false).expect("コンパイル");
                        let mut got = InterpBackend::new(128);
                        got.set(StateRef::<W64>::from_offset(0), xi);
                        got.set(StateRef::<W64>::from_offset(8), yi);
                        got.set(StateRef::<W32>::from_offset(68), oldi as u32);
                        let (x_out, _inv) = call_block(&mut got, &cc, &mut None);
                        assert_eq!(
                            got.get(StateRef::<W32>::from_offset(68)),
                            want.get(StateRef::<W32>::from_offset(68)),
                            "eflags wide={wide} kind={kind} shape={shape} x={xi:#x} y={yi:#x} old={oldi:#x} br={use_branch}"
                        );
                        if use_branch {
                            let want_next = match out {
                                polyisa_ir::IrOutcome::Next(t) => t,
                                o => panic!("IR exec {o:?}"),
                            };
                            let got_next = match x_out {
                                BlockExit::Next(t) => t,
                                o => panic!("compiled {o:?}"),
                            };
                            assert_eq!(
                                got_next, want_next,
                                "branch wide={wide} kind={kind} shape={shape} x={xi:#x} y={yi:#x} br"
                            );
                        } else {
                            assert_eq!(
                                got.get(StateRef::<W64>::from_offset(16)),
                                want.get(StateRef::<W64>::from_offset(16)),
                                "if-arm wide={wide} kind={kind} shape={shape} x={xi:#x} y={yi:#x} old={oldi:#x}"
                            );
                        }
                    }
                }
            }
        }
    }
    // 全 shape×kind×幅で融合が立ったこと（立たなければこのテストは
    // 融合経路を何も検証していないことになる）。
    let hits = PROF_FUSE_HIT.load(core::sync::atomic::Ordering::Relaxed) - hit0;
    // 並列テストの分も足り得るので下限だけ見る。
    assert!(
        hits >= (2 * 3 * 11 * 10 + 2 * 3 * 11 * 4) as u64,
        "hits={hits}"
    );
}
