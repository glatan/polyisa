// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ホスト EFLAGS の生成から条件分岐への融合検出パスである。

use polyisa_ir::{BinOp, Id, Inst, UnOp, Wid};

use super::analysis::collect_uses;

// ---- host EFLAGS の producer→consumer 融合 ----

/// `FlagsX86 → 併合 → Set → 抽出連鎖 → If/Branch` の典型形で、
/// 抽出連鎖の emission を全部省いて分岐直前にホスト算術を再実行し、
/// host jcc に置き換える。フラグワードの物質化・併合・Set は
/// そのまま発行する（eflags の状態更新は観測され得るので省けない;
/// 省けるのは抽出側だけ）。融合の枝情報。
#[derive(Clone, Copy)]
pub(super) struct FusedBr {
    /// FlagsX86 の kind（0=add 1=sub 2=logic）。
    pub(super) kind: u8,
    /// ホスト算術の左被演算子。kind 0/1 は x、2 は v。
    pub(super) xv: Id,
    /// kind 0/1 の右被演算子 y。kind 2 では未使用。
    pub(super) y: Id,
    /// 幅は W32/W64 だけ（FlagsX86 の約束）。
    pub(super) wide: bool,
    /// guest 条件が真 ⇔ この cc の host jcc が取られる（0-F）。
    pub(super) cc: u8,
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
pub(super) fn detect_flag_fuse(
    ir: &polyisa_ir::Ir,
    uses: &[u32],
) -> (Vec<bool>, Vec<Option<FusedBr>>) {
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

pub(super) fn nofuse_enabled() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_JIT_NOFUSE").is_some())
}

/// POLYISA_JIT_FUSETRACE: 融合できなかった旗由来の分岐を IR ごと出す。
pub(super) fn fusetrace_enabled() -> bool {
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
