// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ブロック機械連結および遅延パッチの単体テストである。

use super::*;
use polyisa_ir::{Inst, Ir, Wid};
use polyisa_mem::{Access, AccessKind, Align, Endian, Perms, VirtAddr};
use polyisa_sem::{ExceptionKind, GuestException};

/// pc だけで引く翻訳器。ブロックは `map` に置いた `Recorded`。
struct Tx {
    map: HashMap<u64, Recorded>,
}

impl Translate for Tx {
    fn key(&self, _b: &InterpBackend, pc: u64) -> u64 {
        pc
    }
    fn record(&self, _b: &mut InterpBackend, entry: u64) -> Option<Recorded> {
        self.map.get(&entry).cloned()
    }
}

/// 何もしないで `fall` へ抜けるブロック。
fn blk_fall(entry: u64, fall: u64, insns: u32) -> Recorded {
    Recorded {
        entry,
        fall,
        ir: Ir::default(),
        insns,
    }
}

/// `state[off] = v` して `target` へ Jump するブロック。
fn blk_jmp(entry: u64, target: u64, off: u32, v: u64, insns: u32) -> Recorded {
    Recorded {
        entry,
        fall: entry + 4,
        ir: Ir {
            opt: false,
            wids: vec![Wid::W64, Wid::W64],
            ops: vec![
                Inst::Const {
                    d: 0,
                    w: Wid::W64,
                    v: u128::from(v),
                },
                Inst::Set {
                    off,
                    w: Wid::W64,
                    v: 0,
                },
                Inst::Const {
                    d: 1,
                    w: Wid::W64,
                    v: u128::from(target),
                },
                Inst::Jump { v: 1 },
            ],
        },
        insns,
    }
}

/// Jit の連鎖と同じ規則で IR 解釈を回すオラクル: `pc` から map 上の
/// ブロックを順に実行し、最終の出口と消費した guest 命令数を返す。
/// `jit_run` と同じく、連鎖の予算は exec_block の区切りに過ぎず
/// 呼び出し側が次の exec_block で続けるため、予算では止めない。
fn oracle(b: &mut InterpBackend, tx: &Tx, mut pc: u64) -> (BlockExit, u64) {
    let mut total = 0u64;
    loop {
        let Some(r) = tx.map.get(&pc) else {
            return (BlockExit::Next(pc), total);
        };
        total += u64::from(r.insns.max(1));
        match polyisa_ir::exec(&r.ir, b, r.fall) {
            IrOutcome::Next(t) if tx.map.contains_key(&t) => pc = t,
            o => return (o.into(), total),
        }
    }
}

/// exec_block を連鎖が切れるまで回す。map に無い番地・例外・
/// Unimpl で止まり、最終の出口と消費した命令数の合計を返す。
/// `map` は停止判定用の pc 一覧（通常は翻訳器の持つ map）。
fn jit_run<T: Translate>(
    jit: &mut Jit,
    tx: &T,
    map: &HashMap<u64, Recorded>,
    b: &mut InterpBackend,
    mut pc: u64,
) -> (BlockExit, u64) {
    let mut total = 0u64;
    for _ in 0..64 {
        let (x, n) = jit.exec_block(b, tx, pc).expect("記録できるブロック");
        total += n;
        match x {
            BlockExit::Next(t) if map.contains_key(&t) => pc = t,
            x => return (x, total),
        }
    }
    panic!("連鎖が止まらない");
}

/// 出口の一致（`BlockExit` には PartialEq がない）。
fn same_exit(a: &BlockExit, b: &BlockExit) -> bool {
    match (a, b) {
        (BlockExit::Next(x), BlockExit::Next(y)) => x == y,
        (
            BlockExit::Raise {
                e: e1,
                pc: p1,
                next: n1,
            },
            BlockExit::Raise {
                e: e2,
                pc: p2,
                next: n2,
            },
        ) => e1 == e2 && p1 == p2 && n1 == n2,
        (BlockExit::Unimpl { pc: p1 }, BlockExit::Unimpl { pc: p2 }) => p1 == p2,
        _ => false,
    }
}

/// state・予約・fp フラグ・指定ページの中身が一致するか見る。
fn assert_same(want: &InterpBackend, got: &InterpBackend, pages: &[u64]) {
    assert_eq!(got.state, want.state, "state");
    assert_eq!(got.reservation, want.reservation, "reservation");
    assert_eq!(got.fp_flags, want.fp_flags, "fp_flags");
    for &p in pages {
        let mut w = [0u8; 4096];
        let mut g = [0u8; 4096];
        want.mem
            .read(VirtAddr(p), &mut w, Access::DATA_LE)
            .expect("want page");
        got.mem
            .read(VirtAddr(p), &mut g, Access::DATA_LE)
            .expect("got page");
        assert_eq!(g, w, "page {p:#x}");
    }
}

/// mc 有効の Jit（ブロックは初回からコンパイル）。
fn mc_jit() -> Jit {
    let mut jit = Jit::new();
    jit.set_threshold(1);
    jit.set_mc(true);
    jit
}

/// POLYISA_JIT_VERIFY が立つ環境では機械連結は設計上無効になる
/// （hook が立たずブロックも連結非対応で作られる）。「連結した」
/// ことの主張はその環境では落とす。オラクル照合自体は有効なまま。
fn chaining_possible() -> bool {
    !verify_enabled()
}

/// 方向別サイトが有効な場合だけ検査できる項目用。
fn two_site_possible() -> bool {
    chaining_possible() && x64::chain2_enabled()
}

/// 直線連結: A→B→C と機械連結で進み、未翻訳の番地で止まる。
/// 全体を IR オラクルと照合する。
#[test]
fn chain_basic_matches_oracle() {
    let tx = Tx {
        map: HashMap::from([
            (0x100, blk_jmp(0x100, 0x200, 0, 7, 1)),
            (0x200, blk_fall(0x200, 0x300, 2)),
            (0x300, blk_jmp(0x300, 0x400, 8, 9, 1)),
        ]),
    };
    let mut jit = mc_jit();
    let mut got = InterpBackend::new(64);
    // 連結先を全てコンパイル済みにするため1周回す。
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    got.state.fill(0);
    let mc0 = jit.mc_ran();
    let (gx, gn) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    let mut want = InterpBackend::new(64);
    let (wx, wn) = oracle(&mut want, &tx, 0x100);
    assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
    assert_eq!(gn, wn, "消費命令数");
    assert_same(&want, &got, &[]);
    // 少なくとも2ブロックは機械連結で実行されていること。
    if chaining_possible() {
        assert!(jit.mc_ran() >= mc0 + 2, "機械連結が発火していない");
    }
}

/// 多形態: Jump のターゲットが state 依存。両方の行き先で
/// 連鎖全体を IR オラクルと照合する。
#[test]
fn chain_polymorphic_matches_oracle() {
    // 0x100: v0 = Get(off0); Jump v0.
    let head = Recorded {
        entry: 0x100,
        fall: 0x104,
        ir: Ir {
            opt: false,
            wids: vec![Wid::W64],
            ops: vec![
                Inst::Get {
                    d: 0,
                    off: 0,
                    w: Wid::W64,
                },
                Inst::Jump { v: 0 },
            ],
        },
        insns: 1,
    };
    let tx = Tx {
        map: HashMap::from([
            (0x100, head),
            (0x300, blk_jmp(0x300, 0x500, 8, 0x300, 1)),
            (0x400, blk_jmp(0x400, 0x500, 8, 0x400, 1)),
            (0x500, blk_fall(0x500, 0x600, 1)),
        ]),
    };
    let mut jit = mc_jit();
    // 両方の経路をコンパイル済みにする。
    for &dst in &[0x300u64, 0x400] {
        let mut warm = InterpBackend::new(64);
        warm.state[..8].copy_from_slice(&dst.to_le_bytes());
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut warm, 0x100);
    }
    for &dst in &[0x300u64, 0x400] {
        let mut got = InterpBackend::new(64);
        got.state[..8].copy_from_slice(&dst.to_le_bytes());
        let mc0 = jit.mc_ran();
        let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let mut want = InterpBackend::new(64);
        want.state[..8].copy_from_slice(&dst.to_le_bytes());
        let (wx, _) = oracle(&mut want, &tx, 0x100);
        assert!(same_exit(&gx, &wx), "dst {dst:#x}: {gx:?} vs {wx:?}");
        assert_same(&want, &got, &[]);
        if chaining_possible() {
            assert!(jit.mc_ran() > mc0, "dst {dst:#x}: 機械連結が発火していない");
        }
    }
}

/// 連鎖の途中で例外: 先頭ブロックは継続し、2 番目で Raise。
/// 例外の情報と残った state が IR オラクルと一致すること。
#[test]
fn chain_raise_mid_matches_oracle() {
    let e = GuestException {
        kind: ExceptionKind::Protection,
        code: 0xdead,
        addr: None,
        in_delay_slot: false,
    };
    let boom = Recorded {
        entry: 0x200,
        fall: 0x204,
        ir: Ir {
            opt: false,
            wids: vec![],
            ops: vec![Inst::Exit {
                e,
                pc: 0x200,
                next: 0x204,
            }],
        },
        insns: 1,
    };
    let tx = Tx {
        map: HashMap::from([
            (0x100, blk_jmp(0x100, 0x200, 0, 7, 1)),
            (0x200, boom),
            (0x300, blk_fall(0x300, 0x400, 1)),
        ]),
    };
    let mut jit = mc_jit();
    let mut got = InterpBackend::new(64);
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    got.state.fill(0);
    let mc0 = jit.mc_ran();
    let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    let mut want = InterpBackend::new(64);
    let (wx, _) = oracle(&mut want, &tx, 0x100);
    assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
    assert_same(&want, &got, &[]);
    if chaining_possible() {
        assert!(jit.mc_ran() > mc0);
    }
}

/// 連鎖の途中で Unimpl: 先頭は継続し、2 番目で Unimpl。
#[test]
fn chain_unimpl_mid_matches_oracle() {
    let boom = Recorded {
        entry: 0x200,
        fall: 0x204,
        ir: Ir {
            opt: false,
            wids: vec![],
            ops: vec![Inst::Unimpl { pc: 0x200 }],
        },
        insns: 1,
    };
    let tx = Tx {
        map: HashMap::from([(0x100, blk_jmp(0x100, 0x200, 0, 7, 1)), (0x200, boom)]),
    };
    let mut jit = mc_jit();
    let mut got = InterpBackend::new(64);
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    got.state.fill(0);
    let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    let mut want = InterpBackend::new(64);
    let (wx, _) = oracle(&mut want, &tx, 0x100);
    assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
    assert_same(&want, &got, &[]);
}

/// 連鎖の途中のメモリフォールト: 2 番目ブロックが未写像番地へ
/// store して PageFault で抜ける。例外アドレスも照合する。
#[test]
fn chain_fault_mid_matches_oracle() {
    // 0x200: [0x9_0000] = 0x11 （未写像 → フォールト）。
    let acc = Access {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::DataWrite,
    };
    let boom = Recorded {
        entry: 0x200,
        fall: 0x204,
        ir: Ir {
            opt: false,
            wids: vec![Wid::W64, Wid::W64],
            ops: vec![
                Inst::Const {
                    d: 0,
                    w: Wid::W64,
                    v: 0x9_0000,
                },
                Inst::Const {
                    d: 1,
                    w: Wid::W64,
                    v: 0x11,
                },
                Inst::Store {
                    addr: 0,
                    v: 1,
                    w: Wid::W64,
                    acc,
                    pc: 0x200,
                    next: 0x204,
                },
            ],
        },
        insns: 1,
    };
    let tx = Tx {
        map: HashMap::from([(0x100, blk_jmp(0x100, 0x200, 0, 7, 1)), (0x200, boom)]),
    };
    let mut jit = mc_jit();
    let mut got = InterpBackend::new(64);
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    got.state.fill(0);
    let mc0 = jit.mc_ran();
    let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    let mut want = InterpBackend::new(64);
    let (wx, _) = oracle(&mut want, &tx, 0x100);
    assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
    assert_same(&want, &got, &[]);
    if chaining_possible() {
        assert!(jit.mc_ran() > mc0, "フォールトまで機械連結が発火していない");
    }
}

/// 連鎖の途中でコードページへの書き込み: invalidate で連鎖を切り、
/// ホスト側が全キャッシュを破棄して再翻訳しても最終状態が合う。
#[test]
fn chain_invalidate_mid() {
    // 0x100: [0x1_0000] = 1; Next 0x200。0x1_0000 は code 印付き。
    let acc = Access {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::DataWrite,
    };
    let writer = Recorded {
        entry: 0x100,
        fall: 0x200,
        ir: Ir {
            opt: false,
            wids: vec![Wid::W64, Wid::W64],
            ops: vec![
                Inst::Const {
                    d: 0,
                    w: Wid::W64,
                    v: 0x1_0000,
                },
                Inst::Const {
                    d: 1,
                    w: Wid::W64,
                    v: 1,
                },
                Inst::Store {
                    addr: 0,
                    v: 1,
                    w: Wid::W64,
                    acc,
                    pc: 0x100,
                    next: 0x104,
                },
            ],
        },
        insns: 1,
    };
    let tx = Tx {
        map: HashMap::from([
            (0x100, writer),
            (0x200, blk_jmp(0x200, 0x300, 0, 7, 1)),
            (0x300, blk_fall(0x300, 0x400, 1)),
        ]),
    };
    let mut jit = mc_jit();
    let mut got = InterpBackend::new(64);
    got.mem.map(VirtAddr(0x1_0000), 1, Perms::RW).unwrap();
    // code 印を付けてから1周（コンパイル）してから本番。
    got.mem.mark_code(VirtAddr(0x1_0000));
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    got.state.fill(0);
    got.mem
        .write(VirtAddr(0x1_0000), &[0u8; 8])
        .expect("reset page");
    let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);

    let mut want = InterpBackend::new(64);
    want.mem.map(VirtAddr(0x1_0000), 1, Perms::RW).unwrap();
    let (wx, _) = oracle(&mut want, &tx, 0x100);
    assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
    assert_same(&want, &got, &[0x1_0000]);
}

/// 連鎖内の LdRes → StCond: 予約がブロックを跨いで正しく残る。
#[test]
fn chain_reservation_matches_oracle() {
    let acc_lr = Access {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::LoadReserved,
    };
    let acc_sc = Access {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::StoreConditional,
    };
    // 0x100: d0 = LdRes([0x1_0000]); state[0] = d0; Next 0x200。
    let ldr = Recorded {
        entry: 0x100,
        fall: 0x200,
        ir: Ir {
            opt: false,
            wids: vec![Wid::W64, Wid::W64],
            ops: vec![
                Inst::Const {
                    d: 0,
                    w: Wid::W64,
                    v: 0x1_0000,
                },
                Inst::LdRes {
                    d: 1,
                    addr: 0,
                    w: Wid::W64,
                    acc: acc_lr,
                    pc: 0x100,
                    next: 0x104,
                },
                Inst::Set {
                    off: 0,
                    w: Wid::W64,
                    v: 1,
                },
            ],
        },
        insns: 1,
    };
    // 0x200: d2 = StCond([0x1_0000], 0x55)（W1）;
    // state[8] = d2 ? 1 : 0; Next 0x300。
    let stc = Recorded {
        entry: 0x200,
        fall: 0x300,
        ir: Ir {
            opt: false,
            wids: vec![Wid::W64, Wid::W64, Wid::W1, Wid::W64, Wid::W64, Wid::W64],
            ops: vec![
                Inst::Const {
                    d: 0,
                    w: Wid::W64,
                    v: 0x1_0000,
                },
                Inst::Const {
                    d: 1,
                    w: Wid::W64,
                    v: 0x55,
                },
                Inst::StCond {
                    d: 2,
                    addr: 0,
                    v: 1,
                    w: Wid::W64,
                    acc: acc_sc,
                    pc: 0x200,
                    next: 0x204,
                },
                Inst::Const {
                    d: 3,
                    w: Wid::W64,
                    v: 1,
                },
                Inst::Const {
                    d: 4,
                    w: Wid::W64,
                    v: 0,
                },
                Inst::Sel {
                    d: 5,
                    c: 2,
                    t: 3,
                    f: 4,
                    w: Wid::W64,
                },
                Inst::Set {
                    off: 8,
                    w: Wid::W64,
                    v: 5,
                },
            ],
        },
        insns: 1,
    };
    let tx = Tx {
        map: HashMap::from([
            (0x100, ldr),
            (0x200, stc),
            (0x300, blk_fall(0x300, 0x400, 1)),
        ]),
    };
    let mut jit = mc_jit();
    let mut got = InterpBackend::new(64);
    got.mem.map(VirtAddr(0x1_0000), 1, Perms::RW).unwrap();
    got.mem.write(VirtAddr(0x1_0000), &[7u8; 8]).unwrap();
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    // 本番: 予約を初期状態へ戻してから機械連結で回す。
    got.state.fill(0);
    got.reservation = polyisa_mem::Reservation::empty();
    got.mem.write(VirtAddr(0x1_0000), &[7u8; 8]).unwrap();
    let mc0 = jit.mc_ran();
    let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);

    let mut want = InterpBackend::new(64);
    want.mem.map(VirtAddr(0x1_0000), 1, Perms::RW).unwrap();
    want.mem.write(VirtAddr(0x1_0000), &[7u8; 8]).unwrap();
    let (wx, _) = oracle(&mut want, &tx, 0x100);
    assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
    assert_same(&want, &got, &[0x1_0000]);
    if chaining_possible() {
        assert!(jit.mc_ran() > mc0);
    }
}

/// 命令数予算: 100 命令のブロック 8 個は 512 で 6 個目までしか
/// 連鎖しない。途中で切れたところから host 側が再開して全体は
/// オラクルと一致する。パッチ済みでも同じ境界で切れることを
/// 2 回目の exec_block で見る（hook を呼ばずに予算が効く）。
#[test]
fn chain_budget_matches_oracle() {
    let mut map = HashMap::new();
    for i in 0..8u64 {
        let pc = 0x100 + i * 0x100;
        map.insert(pc, blk_fall(pc, pc + 0x100, 100));
    }
    let tx = Tx { map };
    let mut jit = mc_jit();
    let mut got = InterpBackend::new(64);
    // 全ブロックをコンパイル済みにする。
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);

    // 本番: 1 回の exec_block で 0x100 から 0x600 まで進み、
    // 予算で Next(0x700) を返すはず（600 >= 512 で hook が切る）。
    let mc0 = jit.mc_ran();
    let (x, n) = jit.exec_block(&mut got, &tx, 0x100).unwrap();
    assert!(matches!(x, BlockExit::Next(0x700)), "{x:?}");
    assert_eq!(n, 600);
    if chaining_possible() {
        assert!(jit.mc_ran() >= mc0 + 5, "機械連結が発火していない");
    }

    // 2 回目: 全サイトが張り済みなら hook を一度も呼ばず、
    // それでも予算境界は変わらない。
    let c0 = jit.mc_calls();
    let (x, n) = jit.exec_block(&mut got, &tx, 0x100).unwrap();
    assert!(matches!(x, BlockExit::Next(0x700)), "{x:?}");
    assert_eq!(n, 600);
    if chaining_possible() {
        assert_eq!(jit.mc_calls(), c0, "張り済みサイトが hook を呼んだ");
    }

    // 残りも回して全体をオラクルと照合する。
    let mut got2 = InterpBackend::new(64);
    let (gx, gn) = jit_run(&mut jit, &tx, &tx.map, &mut got2, 0x100);
    let mut want = InterpBackend::new(64);
    let (wx, wn) = oracle(&mut want, &tx, 0x100);
    assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
    assert_eq!(gn, wn, "消費命令数");
    assert_same(&want, &got2, &[]);
}

/// フレーム不適合の退路: 大きなフレームを要するターゲットは
/// 機械連結を断って host 側で実行し、全体はオラクルと一致する。
#[test]
fn chain_frame_fallback_matches_oracle() {
    // 0x200 は 64 個の W128 値を持つ大きなフレームのブロック。
    let mut big_wids = Vec::new();
    let mut big_ops = Vec::new();
    for i in 0..64u32 {
        big_wids.push(Wid::W128);
        big_ops.push(Inst::Const {
            d: i,
            w: Wid::W128,
            v: u128::from(i) << 64 | u128::from(i),
        });
    }
    // 最後の値を state へ書いて確認できるようにする。
    big_wids.push(Wid::W64);
    big_ops.push(Inst::Const {
        d: 64,
        w: Wid::W64,
        v: 0xbeef,
    });
    big_ops.push(Inst::Set {
        off: 0,
        w: Wid::W64,
        v: 64,
    });
    let big = Recorded {
        entry: 0x200,
        fall: 0x300,
        ir: Ir {
            opt: false,
            wids: big_wids,
            ops: big_ops,
        },
        insns: 1,
    };
    let tx = Tx {
        map: HashMap::from([
            (0x100, blk_jmp(0x100, 0x200, 8, 7, 1)),
            (0x200, big),
            (0x300, blk_fall(0x300, 0x400, 1)),
        ]),
    };
    let mut jit = mc_jit();
    let mut got = InterpBackend::new(64);
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    got.state.fill(0);
    let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    let mut want = InterpBackend::new(64);
    let (wx, _) = oracle(&mut want, &tx, 0x100);
    assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
    assert_same(&want, &got, &[]);
}

/// 例外の in_delay_slot とアドレスが連鎖を跨いでも失われない。
#[test]
fn chain_exception_fields_match_oracle() {
    let e = GuestException {
        kind: ExceptionKind::PageFault,
        code: 0x1234,
        addr: Some(0x7777_0000),
        in_delay_slot: true,
    };
    let boom = Recorded {
        entry: 0x200,
        fall: 0x204,
        ir: Ir {
            opt: false,
            wids: vec![],
            ops: vec![Inst::Exit {
                e,
                pc: 0x1ff,
                next: 0x203,
            }],
        },
        insns: 1,
    };
    let tx = Tx {
        map: HashMap::from([(0x100, blk_jmp(0x100, 0x200, 0, 3, 1)), (0x200, boom)]),
    };
    let mut jit = mc_jit();
    let mut got = InterpBackend::new(64);
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    got.state.fill(0);
    let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    let mut want = InterpBackend::new(64);
    let (wx, _) = oracle(&mut want, &tx, 0x100);
    assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
    match gx {
        BlockExit::Raise { e: ge, .. } => assert_eq!(ge, e, "例外フィールド"),
        x => panic!("Raise を期待したが {x:?}"),
    }
}

/// verify 有効時は機械連結しない（X4: verify ⇒ chain 無効の約束）。
/// `set_verify` で有効化した Jit では hook が立たず、ブロックも
/// 連結非対応の ABI でコンパイルされる。
#[test]
fn chain_disabled_when_verify() {
    let tx = Tx {
        map: HashMap::from([
            (0x100, blk_jmp(0x100, 0x200, 0, 7, 1)),
            (0x200, blk_fall(0x200, 0x300, 2)),
        ]),
    };
    let mut jit = Jit::new();
    jit.set_threshold(1);
    jit.set_mc(true);
    jit.set_verify(true);
    let mut got = InterpBackend::new(64);
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    assert_eq!(jit.mc_ran(), 0, "verify 中に機械連結した");
    let mut want = InterpBackend::new(64);
    let (wx, _) = oracle(&mut want, &tx, 0x100);
    let mut got2 = InterpBackend::new(64);
    let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got2, 0x100);
    assert!(same_exit(&gx, &wx));
    assert_same(&want, &got2, &[]);
    assert_eq!(jit.mc_ran(), 0, "verify 中に機械連結した");
}

/// 遅延パッチ: 解決済みの遷移は直跳びに張り替わり、hook を通らない。
/// 2 周目で全サイトを張らせ、3 周目は末端の未解決遷移だけが
/// hook を呼ぶことを確かめる。
#[test]
fn chain_patch_bypasses_hook() {
    let tx = Tx {
        map: HashMap::from([
            (0x100, blk_jmp(0x100, 0x200, 0, 7, 1)),
            (0x200, blk_fall(0x200, 0x300, 2)),
            (0x300, blk_jmp(0x300, 0x400, 8, 9, 1)),
        ]),
    };
    let mut jit = mc_jit();
    let mut got = InterpBackend::new(64);
    // 1 周目: コンパイル（ターゲットが後追いで張られない）。
    // 2 周目: hook が全遷移を解決してサイトを張る。
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    if chaining_possible() {
        assert!(jit.mc_patched() >= 2, "サイトが張られていない");
    }
    // 3 周目: 張り済み遷移は hook なし。末端の 0x300→0x400
    // （未翻訳）だけが hook を呼ぶ。
    got.state.fill(0);
    let c0 = jit.mc_calls();
    let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    let mut want = InterpBackend::new(64);
    let (wx, _) = oracle(&mut want, &tx, 0x100);
    assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
    assert_same(&want, &got, &[]);
    if chaining_possible() {
        assert_eq!(
            jit.mc_calls() - c0,
            1,
            "張り済みサイトが hook を呼んだ（末端 miss のみ許容）"
        );
    }
}

/// 遅延パッチの多形態: サイトは先着 1 ターゲットに束縛される。
/// 束縛先は直跳びで hook を呼ばず、別ターゲットは毎回 hook 経由で
/// 正しく解決されること。
#[test]
fn chain_patch_polymorphic_binds_first() {
    // 0x100: v0 = Get(off0); Jump v0。
    // ターゲットと同じフレームになるよう幅を揃える
    // （frame 不足の退路があると hook 回数の差が見えなくなる）。
    let head = Recorded {
        entry: 0x100,
        fall: 0x104,
        ir: Ir {
            opt: false,
            wids: vec![Wid::W64, Wid::W64],
            ops: vec![
                Inst::Get {
                    d: 0,
                    off: 0,
                    w: Wid::W64,
                },
                Inst::Jump { v: 0 },
            ],
        },
        insns: 1,
    };
    let tx = Tx {
        map: HashMap::from([
            (0x100, head),
            (0x300, blk_jmp(0x300, 0x500, 8, 0x300, 1)),
            (0x400, blk_jmp(0x400, 0x500, 8, 0x400, 1)),
            (0x500, blk_fall(0x500, 0x600, 1)),
        ]),
    };
    let mut jit = mc_jit();
    // バックエンドを使い回してエポックを安定させる
    // （AddressSpace ごとに space_id が違い、毎回張り替えになる）。
    let mut got = InterpBackend::new(64);
    // 全ブロックをコンパイル + 両 dst の経路を通しておく。
    for &dst in &[0x300u64, 0x400] {
        got.state.fill(0);
        got.state[..8].copy_from_slice(&dst.to_le_bytes());
        let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    }
    // 本番: 各 dst を 2 回連続で回し、2 回目の hook 呼び出し数を
    // 比べる。先着で束縛された dst は末端 miss のみ、非束縛は
    // 多形態サイトが毎回 hook へ落ちるので多い。
    let mut costs = HashMap::new();
    for &dst in &[0x300u64, 0x400] {
        for run in 0..2 {
            got.state.fill(0);
            got.state[..8].copy_from_slice(&dst.to_le_bytes());
            let c0 = jit.mc_calls();
            let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
            let mut want = InterpBackend::new(64);
            want.state[..8].copy_from_slice(&dst.to_le_bytes());
            let (wx, _) = oracle(&mut want, &tx, 0x100);
            assert!(same_exit(&gx, &wx), "dst {dst:#x}: {gx:?} vs {wx:?}");
            assert_same(&want, &got, &[]);
            if run == 1 {
                costs.insert(dst, jit.mc_calls() - c0);
            }
        }
    }
    if chaining_possible() {
        let (bound, unbound) = if costs[&0x300] < costs[&0x400] {
            (0x300u64, 0x400u64)
        } else {
            (0x400u64, 0x300u64)
        };
        assert_eq!(costs[&bound], 1, "束縛先 {bound:#x} が hook を呼んだ");
        assert!(
            costs[&unbound] > costs[&bound],
            "非束縛先が hook 経由でない: {costs:?}"
        );
    }
}

/// 遅延パッチの無効化: invalidate は全張り替えを古いエポックにする。
/// 解放済み番地へ跳ばないよう、張り済みサイトは hook 退路へ落ち、
/// 新しいエポックで張り直される。ckey 対応の翻訳器で
/// secondary キャッシュ経由の「同じ Compiled の再利用」を通す。
#[test]
fn chain_patch_epoch_kills_stale_jumps() {
    /// 内容鍵を持つ翻訳器（secondary キャッシュの再利用を通す）。
    struct TxCk {
        map: HashMap<u64, Recorded>,
    }
    impl Translate for TxCk {
        fn key(&self, _b: &InterpBackend, pc: u64) -> u64 {
            pc
        }
        fn record(&self, _b: &mut InterpBackend, entry: u64) -> Option<Recorded> {
            self.map.get(&entry).cloned()
        }
        fn ckey(&self, _b: &InterpBackend, pc: u64) -> Option<u64> {
            Some(pc)
        }
    }
    let tx = TxCk {
        map: HashMap::from([
            (0x100, blk_jmp(0x100, 0x200, 0, 7, 1)),
            (0x200, blk_fall(0x200, 0x300, 2)),
            (0x300, blk_jmp(0x300, 0x400, 8, 9, 1)),
        ]),
    };
    let txo = Tx {
        map: tx.map.clone(),
    };
    let mut jit = mc_jit();
    let mut got = InterpBackend::new(64);
    // sec_find の内容ハッシュが読めるようブロック範囲を写像する。
    got.mem.map(VirtAddr(0x0), 1, Perms::RX).unwrap();
    // コンパイル + 全サイト張り替え。
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    let p0 = jit.mc_patched();
    // ブロックを全捨て → エポックが進む。secondary が同じ
    // Compiled（= 同じ張り済みサイト）を再利用する経路を通す。
    jit.invalidate();
    got.state.fill(0);
    // 1 回目: 古いエポックの張り替えは発火せず、全遷移が hook 経由。
    // （ターゲットが blocks に戻るのは段階的なので張り直しも後追い。）
    let c0 = jit.mc_calls();
    let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    let mut want = InterpBackend::new(64);
    want.mem.map(VirtAddr(0x0), 1, Perms::RX).unwrap();
    let (wx, _) = oracle(&mut want, &txo, 0x100);
    assert!(same_exit(&gx, &wx), "exit {gx:?} vs {wx:?}");
    assert_same(&want, &got, &[0x0]);
    if chaining_possible() {
        assert_eq!(
            jit.mc_calls() - c0,
            3,
            "無効化後に古いエポックの張り替えが発火した"
        );
    }
    // 2 回目: blocks が埋まり、古いサイトが新しいエポックで張り直される。
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    if chaining_possible() {
        assert!(jit.mc_patched() > p0, "無効化後に張り直されていない");
    }
    // 3 回目: 張り直し後は再び hook を呼ばない（末端 miss のみ）。
    got.state.fill(0);
    let c1 = jit.mc_calls();
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    if chaining_possible() {
        assert_eq!(jit.mc_calls() - c1, 1, "張り直し後も hook を呼んでいる");
    }
}

/// エポックが交互するサイトは張り替えを打ち切る。generation を
/// 往復させると chain_epoch が毎回変わるので、放任では遷移ごとに
/// 張り替え（書き込み窓）が走る。打ち止め後は束縛側のエポックだけ
/// 直跳びし、もう片側は hook で正しく解決され続けること。
#[test]
fn chain_patch_throttles_epoch_thrash() {
    let tx = Tx {
        map: HashMap::from([
            (0x100, blk_jmp(0x100, 0x200, 0, 7, 1)),
            (0x200, blk_fall(0x200, 0x300, 2)),
            (0x300, blk_jmp(0x300, 0x400, 8, 9, 1)),
        ]),
    };
    let mut jit = mc_jit();
    let mut got = InterpBackend::new(64);
    // コンパイル + 張り替え。
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    // generation を 2 値で往復: chain_epoch が毎回変わり、放任
    // ではサイトが run ごとに張り替わる。
    for i in 0..40u64 {
        got.mem.set_generation(1 + (i & 1));
        got.state.fill(0);
        let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let mut want = InterpBackend::new(64);
        want.mem.set_generation(1 + (i & 1));
        let (wx, _) = oracle(&mut want, &tx, 0x100);
        assert!(same_exit(&gx, &wx), "iter {i}: {gx:?} vs {wx:?}");
        assert_same(&want, &got, &[]);
    }
    if chaining_possible() {
        // 3 サイト × 上限 16 が張り替えの天井。放任なら交互する
        // 40 run で 100 回を超える。
        assert!(
            jit.mc_patched() <= 3 * 16,
            "張り替えが打ち切られていない: {}",
            jit.mc_patched()
        );
    }
    // 打ち止め後も実行は正しい: 束縛側エポックの run は直跳び
    // （末端 miss のみ）、もう片側は全遷移が hook 経由（3 回）。
    for g in [1u64, 2] {
        got.mem.set_generation(g);
        got.state.fill(0);
        let c0 = jit.mc_calls();
        let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let mut want = InterpBackend::new(64);
        want.mem.set_generation(g);
        let (wx, _) = oracle(&mut want, &tx, 0x100);
        assert!(same_exit(&gx, &wx));
        if chaining_possible() {
            let calls = jit.mc_calls() - c0;
            assert!(
                (1..=3).contains(&calls),
                "gen={g}: 末端 miss 以外の hook: {calls}"
            );
        }
    }
}

/// 末端 If の方向別サイト: `If { c, t:[Set, Jump{konst}], f:[] }` は
/// taken/fall に別々のサイトを立て、両方向とも遅延パッチで直跳びに
/// なる。単一サイトでは第2方向が永遠に hook を呼ぶので、張り替え
/// 後の hook 呼出数が分岐の検査になる。全体は IR オラクルと照合。
#[test]
fn chain_jcc_two_sites_matches_oracle() {
    // 0x100: if state[0] != 0 { state[16] = 7; goto 0x200 } else { 0x300 }。
    // 実際の x86 Jcc と同じく、定数は上位 op、腕は [Set, Jump]。
    let head = Recorded {
        entry: 0x100,
        fall: 0x300,
        ir: Ir {
            opt: false,
            wids: vec![Wid::W64, Wid::W64, Wid::W1, Wid::W64, Wid::W64],
            ops: vec![
                Inst::Get {
                    d: 0,
                    off: 0,
                    w: Wid::W64,
                },
                Inst::Const {
                    d: 1,
                    w: Wid::W64,
                    v: 0,
                },
                Inst::Cmp {
                    d: 2,
                    op: polyisa_sem::Cmp::Ne,
                    a: 0,
                    b: 1,
                    w: Wid::W64,
                },
                Inst::Const {
                    d: 3,
                    w: Wid::W64,
                    v: 7,
                },
                Inst::Const {
                    d: 4,
                    w: Wid::W64,
                    v: 0x200,
                },
                Inst::If {
                    c: 2,
                    t: vec![
                        Inst::Set {
                            off: 16,
                            w: Wid::W64,
                            v: 3,
                        },
                        Inst::Jump { v: 4 },
                    ],
                    f: vec![],
                },
            ],
        },
        insns: 1,
    };
    let tx = Tx {
        map: HashMap::from([
            (0x100, head),
            (0x200, blk_jmp(0x200, 0x400, 8, 0xAA, 1)),
            (0x300, blk_jmp(0x300, 0x400, 8, 0xBB, 1)),
            (0x400, blk_fall(0x400, 0x500, 1)),
        ]),
    };
    let mut jit = mc_jit();
    let mut got = InterpBackend::new(64);
    // 2 周ずつ: 1 周目でコンパイル、2 周目で両サイトを張る。
    for _ in 0..2 {
        for d in [1u64, 0] {
            got.state.fill(0);
            got.state[..8].copy_from_slice(&d.to_le_bytes());
            let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        }
    }
    // 本番: 両方向ともサイト hit。hook を呼ぶのは末端の未翻訳
    // 遷移（0x400→0x500）だけなので各 run の増分は 1。
    // 単一サイトでは第2方向が毎回 hook を呼び 2 になる。
    for d in [1u64, 0] {
        got.state.fill(0);
        got.state[..8].copy_from_slice(&d.to_le_bytes());
        let mc0 = jit.mc_ran();
        let c0 = jit.mc_calls();
        let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
        let mut want = InterpBackend::new(64);
        want.state[..8].copy_from_slice(&d.to_le_bytes());
        let (wx, _) = oracle(&mut want, &tx, 0x100);
        assert!(same_exit(&gx, &wx), "d={d}: {gx:?} vs {wx:?}");
        assert_same(&want, &got, &[]);
        // POLYISA_JIT_NORAN はサイトの RMW を止めるので
        // mc_ran は増えない（hit 自体は起きている）。
        if chaining_possible() && x64::ran_stats_enabled() {
            assert!(jit.mc_ran() > mc0, "d={d}: 機械連結が発火していない");
        }
        if two_site_possible() {
            assert_eq!(
                jit.mc_calls() - c0,
                1,
                "d={d}: 方向別サイトの hit なら hook は末端 miss のみ"
            );
        }
    }
}

/// M3 レビュー項1の回帰: t 腕内でキャッシュ対象フィールドを
/// 汚したあと Exit(epi 出口)で抜ける形。dirty を dirty0 に
/// 復元するだけだとエピローグの write-back 集合から t 側が
/// 抜け、state[16] の更新が静かに失われる。
#[test]
fn chain_two_site_taken_arm_exit_writes_back_dirty() {
    let e = GuestException {
        kind: ExceptionKind::Protection,
        code: 0xbeef,
        addr: None,
        in_delay_slot: false,
    };
    // 0x100: if state[0] != 0 { state[16] = 7; raise; goto 0x200 }
    //        else { 0x300 }
    // 腕末尾が Jump{konst} なので二サイト化の対象。実行は Exit
    // で抜けるので Jump には到達しない。
    let head = Recorded {
        entry: 0x100,
        fall: 0x300,
        ir: Ir {
            opt: false,
            wids: vec![Wid::W64, Wid::W64, Wid::W1, Wid::W64, Wid::W64],
            ops: vec![
                Inst::Get {
                    d: 0,
                    off: 0,
                    w: Wid::W64,
                },
                Inst::Const {
                    d: 1,
                    w: Wid::W64,
                    v: 0,
                },
                Inst::Cmp {
                    d: 2,
                    op: polyisa_sem::Cmp::Ne,
                    a: 0,
                    b: 1,
                    w: Wid::W64,
                },
                Inst::Const {
                    d: 3,
                    w: Wid::W64,
                    v: 7,
                },
                Inst::Const {
                    d: 4,
                    w: Wid::W64,
                    v: 0x200,
                },
                Inst::If {
                    c: 2,
                    t: vec![
                        Inst::Set {
                            off: 16,
                            w: Wid::W64,
                            v: 3,
                        },
                        Inst::Exit {
                            e,
                            pc: 0x108,
                            next: 0x110,
                        },
                        Inst::Jump { v: 4 },
                    ],
                    f: vec![],
                },
            ],
        },
        insns: 1,
    };
    let tx = Tx {
        map: HashMap::from([
            (0x100, head),
            (0x200, blk_fall(0x200, 0x208, 1)),
            (0x300, blk_fall(0x300, 0x308, 1)),
        ]),
    };
    let mut jit = mc_jit();
    let mut got = InterpBackend::new(64);
    // コンパイルを通す 1 周目(条件真で t 腕の経路を compile)。
    got.state[..8].copy_from_slice(&1u64.to_le_bytes());
    let _ = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    // 本番: 条件真で t 腕に入り Exit で抜ける。state[16]=7 が
    // 書き戻されていなければオラクルとずれる。
    got.state.fill(0);
    got.state[..8].copy_from_slice(&1u64.to_le_bytes());
    let (gx, _) = jit_run(&mut jit, &tx, &tx.map, &mut got, 0x100);
    let mut want = InterpBackend::new(64);
    want.state[..8].copy_from_slice(&1u64.to_le_bytes());
    let (wx, _) = oracle(&mut want, &tx, 0x100);
    assert!(same_exit(&gx, &wx), "{gx:?} vs {wx:?}");
    assert_same(&want, &got, &[]);
}

/// 鍵が衝突する別 pc のブロックをヒット扱いしない（e20761a2 の回帰）。
/// pc を低位 8bit に畳む翻訳器で 0x100 と 0x1100 の鍵を衝突させ、
/// 0x1100 の実行が 0x100 のブロックではなく正しいブロックを実行することを見る。
#[test]
fn cache_hit_rejects_colliding_entry_pc() {
    struct TxFold {
        map: HashMap<u64, Recorded>,
    }
    impl Translate for TxFold {
        fn key(&self, _b: &InterpBackend, pc: u64) -> u64 {
            pc & 0xff
        }
        fn record(&self, _b: &mut InterpBackend, entry: u64) -> Option<Recorded> {
            self.map.get(&entry).cloned()
        }
    }
    // 0x100 は 0x9000 へ、0x1100 は 0xa000 へ跳ぶ。鍵はどちらも 0x00。
    let tx = TxFold {
        map: HashMap::from([
            (0x100, blk_jmp(0x100, 0x9000, 0, 1, 1)),
            (0x1100, blk_jmp(0x1100, 0xa000, 0, 1, 1)),
        ]),
    };
    let mut jit = mc_jit();
    let mut b = InterpBackend::new(64);
    b.mem.map(VirtAddr(0x0), 1, Perms::RX).unwrap();
    // 0x100 を実行し、鍵 0x00 に 0x100 のコンパイル済みブロックを載せる。
    let (x1, _) = jit.exec_block(&mut b, &tx, 0x100).expect("record 0x100");
    assert!(matches!(x1, BlockExit::Next(0x9000)), "{x1:?}");
    // 0x1100 の実行は鍵 0x00 にヒットするが entry が違うのでミス扱いになり、
    // 0x1100 のブロックを記録・実行して 0xa000 へ抜けなければならない。
    // entry 検証がないと 0x100 のブロックを再実行して 0x9000 へ跳ぶ。
    let (x2, _) = jit.exec_block(&mut b, &tx, 0x1100).expect("record 0x1100");
    assert!(
        matches!(x2, BlockExit::Next(0xa000)),
        "衝突した別 pc のブロックを実行した: {x2:?}"
    );
}

#[test]
fn secondary_cache_reuse_remarks_code_pages() {
    // fdf5e4c3（入れ子実行時の異常終了対策）の回帰: mmap アリーナの VA 再利用で
    // 同じバイト列のページに二次キャッシュがヒットし record を飛ばして
    // 再利用するとき、ブロックのページにコードの印が付き直されなければ
    // ならない。印が欠けると RW 相（パッチ中）の書き込みで世代が進まず、
    // fast cache の古い翻訳が残存する。
    //
    // 実際の翻訳器は record の中でフェッチしたページに印を付け、鍵には
    // 世代を畳む。mock でもその 2 点を再現する。
    struct TxMark {
        map: HashMap<u64, Recorded>,
    }
    impl Translate for TxMark {
        fn key(&self, b: &InterpBackend, pc: u64) -> u64 {
            pc ^ (b.mem.generation() << 32)
        }
        fn record(&self, b: &mut InterpBackend, entry: u64) -> Option<Recorded> {
            let r = self.map.get(&entry).cloned()?;
            b.mem.mark_code(VirtAddr(entry));
            Some(r)
        }
        fn ckey(&self, _b: &InterpBackend, _pc: u64) -> Option<u64> {
            Some(1)
        }
    }
    let tx = TxMark {
        map: HashMap::from([(0x1000, blk_jmp(0x1000, 0x9000, 0, 1, 1))]),
    };
    let mut jit = mc_jit();
    let mut b = InterpBackend::new(64);
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    b.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    // 1 度目の実行 — 記録され、ページに印が付き、二次キャッシュに登録される。
    let (x1, _) = jit.exec_block(&mut b, &tx, 0x1000).expect("record 0x1000");
    assert!(matches!(x1, BlockExit::Next(0x9000)), "{x1:?}");
    // VA 再利用の再現: いったん外して写像し直す。新しいフレームは無印で、
    // 内容はゼロのまま（記録時と同じバイト列）。X を持つページの差し替え
    // なので世代は進む。
    b.mem.unmap(VirtAddr(0x1000), 1);
    b.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    // 2 度目の実行 — 世代が進んだので fast cache は外れ、内容ハッシュの
    // 一致で二次キャッシュにヒットし record を飛ばして再利用する。
    let (h0, _) = jit.sec_stats();
    let (x2, _) = jit.exec_block(&mut b, &tx, 0x1000).expect("exec 0x1000");
    assert!(matches!(x2, BlockExit::Next(0x9000)), "{x2:?}");
    let (h1, _) = jit.sec_stats();
    assert!(h1 > h0, "二次キャッシュのヒット経路であること");
    // 印の有無は世代進行で検査する。内側 JIT のパッチ相の再現:
    // RW に落とすと X が消えるので、書き込みで世代が進むかは印だけに
    // かかる。
    b.mem.protect(VirtAddr(0x1000), 1, Perms::RW).unwrap();
    let g0 = b.mem.generation();
    b.mem.write(VirtAddr(0x1000), &[0x90]).unwrap();
    assert!(
        b.mem.generation() > g0,
        "再利用で印が付き直されていれば書き込みで世代が進む（fdf5e4c3）"
    );
}
