// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86-64 JIT バックエンドの単体テストである。

use polyisa_ir::{BinOp, Ext, Id, Inst, Recorded, UnOp, Wid};
use polyisa_sem::Cmp;

use super::analysis::{count_uses, dead_scan, deadstore_by_emission, scan_tables};
use super::emit::Em;
use super::flag_fuse::detect_flag_fuse;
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
    fn op(&mut self, rnd: &mut impl FnMut() -> u64, ws: &[Wid; 5], offs: &[u32; 6], depth: u32) {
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
