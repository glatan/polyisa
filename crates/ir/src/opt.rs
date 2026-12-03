// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ブロック内の局所最適化。定数畳み込み・コピー伝播・CSE・
//! 書き込み潰し・死んだ純粋操作の削除。
//!
//! 副作用の順序は動かさない（docs/architecture/execution.md「ブロック内の
//! 最適化」）。メモリ操作・`If`・終端操作の前後をまたいだ
//! 読み書きの先送りはしない（フォルト時の中間状態が変わるため）。

use std::collections::HashMap;

use polyisa_sem::Cmp;

use crate::inst::{BinOp, Cvt, Ext, FpCmp, Id, Inst, Ir, TriOp, UnOp, Wid};

/// 小さな鍵用の乗算ハッシュ。std の SipHash は op ごとの検索/挿入で
/// 固定費が大きいので、ここでは乗算 1 回で済ませる（jit の
/// FastHasher と同じ形。キーは IR 内部の値で adversarial ではない）。
#[derive(Clone, Default)]
struct OpHasher(u64);

impl core::hash::Hasher for OpHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    fn write_u32(&mut self, v: u32) {
        self.0 = (self.0 ^ u64::from(v)).wrapping_mul(0x0100_0000_01b3);
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0 ^ v).wrapping_mul(0x0100_0000_01b3);
    }
    fn write_u128(&mut self, v: u128) {
        self.write_u64(v as u64);
        self.write_u64((v >> 64) as u64);
    }
    fn write_usize(&mut self, v: usize) {
        self.write_u64(v as u64);
    }
}

impl core::hash::BuildHasher for OpHasher {
    type Hasher = OpHasher;
    fn build_hasher(&self) -> OpHasher {
        OpHasher(0)
    }
}

type OpMap<K, V> = HashMap<K, V, OpHasher>;

/// POLYISA_JIT_PROF 計測: pass ごとの累計時間（Instant ベース）。
/// [flags_chain, simplify, cse, dse, dce]。`optimize` の内訳で、
/// jit 側の `PROF_R_OPT` と対になる。ir クレートは unsafe 禁止の
/// ため rdtsc ではなく Instant を使う。
pub static OPT_PASS_NANOS: [core::sync::atomic::AtomicU64; 5] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 5];

/// POLYISA_JIT_PROF が立っているときだけ pass 別計測を行う。
fn opt_prof() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_JIT_PROF").is_some())
}

/// POLYISA_OPT_MASK: pass の選択（既定は全部）。record ごとに env を
/// 読むのは無駄なので起動時に解決する。
fn opt_mask() -> u32 {
    static ONCE: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| {
        std::env::var("POLYISA_OPT_MASK")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0x1f)
    })
}

/// POLYISA_OPT_NOFWD: Set→Get の書き込み転送を止める診断フラグ。
/// Get ごとに env を読むと record 経路の支配コストになるため起動時解決。
fn opt_nofwd() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_OPT_NOFWD").is_some())
}

/// POLYISA_OPT_NOFOLD: 定数畳み込みを止める診断フラグ。Bin ごとの
/// env 読みを避けるため起動時解決。
fn opt_nofold() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_OPT_NOFOLD").is_some())
}

/// pass `i` の区間を閉じて `OPT_PASS_NANOS[i]` に足す。
#[inline]
fn lap(on: bool, t0: &mut std::time::Instant, i: usize) {
    if !on {
        return;
    }
    let t1 = std::time::Instant::now();
    OPT_PASS_NANOS[i].fetch_add(
        t1.duration_since(*t0).as_nanos() as u64,
        core::sync::atomic::Ordering::Relaxed,
    );
    *t0 = t1;
}

/// ブロック内の最適化を全部行う。
pub fn optimize(ir: &mut Ir) {
    // 遅延最適化では同じ IR に暖機時と翻訳時の両方から来得るので
    // 冪等にする。pass は意味を保つので一度適用した IR はそのまま使える。
    if ir.opt {
        return;
    }
    ir.opt = true;
    // POLYISA_OPT_MASK で pass を選べる（診断用）。bit0=simplify bit1=cse
    // bit2=dse bit3=dce bit4=flags_chain。未指定は全部。
    let mask = opt_mask();
    let on = opt_prof();
    let mut t0 = std::time::Instant::now();
    let nvals = ir.wids.len();
    if mask & 16 != 0 {
        flags_chain(&mut ir.ops, nvals);
    }
    lap(on, &mut t0, 0);
    if mask & 1 != 0 {
        simplify(&mut ir.ops, &mut FoldCx::new(nvals));
    }
    lap(on, &mut t0, 1);
    if mask & 2 != 0 {
        let mut table = OpMap::default();
        let mut added = Vec::new();
        cse(&mut ir.ops, &mut table, &mut added, nvals);
    }
    lap(on, &mut t0, 2);
    if mask & 4 != 0 {
        dse(&mut ir.ops, &mut OpMap::default());
    }
    lap(on, &mut t0, 3);
    if mask & 8 != 0 {
        let mut used = vec![false; nvals];
        dce(&mut ir.ops, &mut used);
    }
    lap(on, &mut t0, 4);
}

// ---- flags 連鎖の切断 ----
//
// x86 の旗更新は `f = (old & !MASK) | bits` の形で eflags を読み直し
// する。MASK が変わらない更新が連鎖すると、MASK 内のビット（非算術
// ビット）は連鎖のどのリンクでも不変なので、途中リンクの読みを
// 連鎖先頭の読みに付け替えても結果は変わらない。付け替えると途中の
// 書き込みが読まれなくなり、dse/dce が旗の計算ごと消せる。
// 旗に限らず任意のフィールドで成り立つビット列の推論である。

/// 値 Id → 定義位置の密な表（`u32::MAX` は未定義）。
/// `Id` は `wids` の添字なので HashMap より Vec の方が速い。
fn def_at(defs: &[u32], id: Id) -> Option<usize> {
    let p = *defs.get(id as usize)?;
    (p != u32::MAX).then_some(p as usize)
}

/// `id` の値のセットビットがすべて `mask` 内に収まることの証明。
/// 証明できないものは false（最適化を諦めるだけで正しさは保つ）。
fn confined(ops: &[Inst], defs: &[u32], id: Id, mask: u128, depth: u32) -> bool {
    if depth > 64 {
        return false;
    }
    let Some(pos) = def_at(defs, id) else {
        return false;
    };
    match ops[pos] {
        Inst::Const { v, .. } => v & !mask == 0,
        Inst::Sel { t, f, .. } => {
            confined(ops, defs, t, mask, depth + 1) && confined(ops, defs, f, mask, depth + 1)
        }
        // And は片側が収まっていれば結果も収まる（ビットは消えるだけ）。
        // Or/Xor は両側が必要。
        Inst::Bin {
            op: BinOp::And,
            a,
            b,
            ..
        } => confined(ops, defs, a, mask, depth + 1) || confined(ops, defs, b, mask, depth + 1),
        Inst::Bin {
            op: BinOp::Or | BinOp::Xor,
            a,
            b,
            ..
        } => confined(ops, defs, a, mask, depth + 1) && confined(ops, defs, b, mask, depth + 1),
        Inst::Ext {
            op: Ext::Zext | Ext::Trunc,
            a,
            ..
        } => confined(ops, defs, a, mask, depth + 1),
        // 融合旗 op の出力は CF/OF/AF/SF/ZF/PF（0x8D5）だけを立てる。
        Inst::FlagsX86 { .. } => mask & 0x8D5 == 0x8D5,
        _ => false,
    }
}

/// Or の木から `And(Get{off}, Const)` の葉を 1 つだけ探す。
/// 帰りは (Get の Id, And の位置, マスク)。葉が 1 つでなければ None。
fn find_merge_leaf(
    ops: &[Inst],
    defs: &[u32],
    id: Id,
    off: u32,
    depth: u32,
) -> Option<(Id, usize, u128)> {
    if depth > 64 {
        return None;
    }
    let pos = def_at(defs, id)?;
    match ops[pos] {
        Inst::Bin {
            op: BinOp::Or,
            a,
            b,
            ..
        } => {
            let la = find_merge_leaf(ops, defs, a, off, depth + 1);
            let lb = find_merge_leaf(ops, defs, b, off, depth + 1);
            match (la, lb) {
                (Some(x), None) => Some(x),
                (None, Some(x)) => Some(x),
                _ => None,
            }
        }
        Inst::Bin {
            op: BinOp::And,
            a,
            b,
            ..
        } => {
            let (g, c) = if let (Some(ga), Some(cb)) = (def_at(defs, a), def_at(defs, b)) {
                (ga, cb)
            } else {
                return None;
            };
            // 片側が Get{off}、もう片側が Const の葉。
            let (get_pos, kon) = match (&ops[g], &ops[c]) {
                (Inst::Get { off: o2, .. }, Inst::Const { v, .. }) if *o2 == off => (g, *v),
                _ => match (&ops[c], &ops[g]) {
                    (Inst::Get { off: o2, .. }, Inst::Const { v, .. }) if *o2 == off => (c, *v),
                    _ => return None,
                },
            };
            let gid = match ops[get_pos] {
                Inst::Get { d, .. } => d,
                _ => return None,
            };
            Some((gid, pos, kon))
        }
        _ => None,
    }
}

/// `id` の木のうち `except`（の位置）以外が `mask` に収まるか。
fn confined_except(
    ops: &[Inst],
    defs: &[u32],
    id: Id,
    mask: u128,
    except: usize,
    depth: u32,
) -> bool {
    if depth > 64 {
        return false;
    }
    let Some(pos) = def_at(defs, id) else {
        return false;
    };
    if pos == except {
        return true;
    }
    match ops[pos] {
        Inst::Bin {
            op: BinOp::Or,
            a,
            b,
            ..
        } => {
            // Or の枝は「葉に至る側」と「収まっている側」に分かれる。
            let ca = confined_except(ops, defs, a, mask, except, depth + 1);
            let cb = confined_except(ops, defs, b, mask, except, depth + 1);
            (ca && cb)
                || (contains_pos(ops, defs, a, except) && cb)
                || (contains_pos(ops, defs, b, except) && ca)
        }
        _ => confined(ops, defs, id, mask, depth),
    }
}

/// `id` の木に位置 `pos` のノードが含まれるか。
fn contains_pos(ops: &[Inst], defs: &[u32], id: Id, pos: usize) -> bool {
    let mut stack = vec![id];
    let mut steps = 0;
    while let Some(x) = stack.pop() {
        steps += 1;
        if steps > 4096 {
            return false;
        }
        let Some(p) = def_at(defs, x) else { continue };
        if p == pos {
            return true;
        }
        match ops[p] {
            Inst::Bin { a, b, .. } => {
                stack.push(a);
                stack.push(b);
            }
            Inst::Un { a, .. } | Inst::Ext { a, .. } => stack.push(a),
            Inst::Sel { c, t, f, .. } => {
                stack.push(c);
                stack.push(t);
                stack.push(f);
            }
            _ => {}
        }
    }
    false
}

/// 連鎖するマージ書き込みの読みを連鎖先頭に付け替える。
fn flags_chain(ops: &mut [Inst], nvals: usize) {
    // 値 Id → 定義位置。
    let mut defs = vec![u32::MAX; nvals];
    for (i, op) in ops.iter().enumerate() {
        each_out(op, |d| defs[d as usize] = i as u32);
    }
    // フィールド → (マスク, 連鎖先頭の Get の Id)。
    let mut chain: OpMap<u32, (u128, Id)> = OpMap::default();
    let mut rewrite: Vec<(usize, Id, Id)> = Vec::new();
    for i in 0..ops.len() {
        match ops[i] {
            Inst::Set {
                off,
                w: Wid::W32,
                v,
            } => {
                let leaf = find_merge_leaf(ops, &defs, v, off, 0);
                let mut ok = false;
                if let Some((gid, and_pos, k)) = leaf
                    && confined_except(ops, &defs, v, !k, and_pos, 0)
                {
                    match chain.get(&off) {
                        Some(&(k2, head)) if k2 == k => {
                            rewrite.push((and_pos, gid, head));
                        }
                        _ => {
                            chain.insert(off, (k, gid));
                        }
                    }
                    ok = true;
                }
                if !ok {
                    chain.remove(&off);
                }
            }
            Inst::Set { off, .. } => {
                chain.remove(&off);
            }
            Inst::If { .. } | Inst::GetIx { .. } | Inst::SetIx { .. } => chain.clear(),
            _ => {}
        }
    }
    // And(Get, K) の Get を連鎖先頭に付け替える。
    for (pos, oldg, head) in rewrite {
        if let Inst::Bin {
            op: BinOp::And,
            a,
            b,
            ..
        } = &mut ops[pos]
        {
            if *a == oldg {
                *a = head;
            } else if *b == oldg {
                *b = head;
            }
        }
    }
}

// ---- 定数畳み込み + コピー伝播 + store-load forwarding ----

/// 値の置き換え先。`K` は定数、`A` は別の値へのコピー。
#[derive(Clone, Copy)]
enum Val {
    K(u128),
    A(Id),
}

struct FoldCx {
    /// `Id` ごとの定数/コピー先。SSA なので枝を出ても有効。
    /// `Id` は `wids` の添字（密）なので Vec で引く。
    vals: Vec<Option<Val>>,
    /// POLYISA_OPT_NOFWD（起動時解決を `optimize` から受け取る）。
    nofwd: bool,
    /// POLYISA_OPT_NOFOLD（同上）。
    nofold: bool,
}

/// フィールド → 直近の無条件 `Set` の値。`If` などをまたいだ
/// 転送はしないので枝を出るときに消す。
type LastSet = OpMap<(u32, Wid), Id>;

impl FoldCx {
    fn new(nvals: usize) -> Self {
        Self {
            vals: vec![None; nvals],
            nofwd: opt_nofwd(),
            nofold: opt_nofold(),
        }
    }

    /// `d` の置き換え先を記録する。
    fn set_val(&mut self, d: Id, v: Val) {
        if let Some(s) = self.vals.get_mut(d as usize) {
            *s = Some(v);
        }
    }

    /// `id` の置き換えをたどって最終の `Id` を返す。
    fn resolve(&self, mut id: Id) -> Id {
        for _ in 0..64 {
            match self.vals.get(id as usize).copied().flatten() {
                Some(Val::A(n)) => id = n,
                _ => return id,
            }
        }
        id
    }

    /// `id` の定数値。
    fn konst(&self, id: Id) -> Option<u128> {
        let id = self.resolve(id);
        match self.vals.get(id as usize).copied().flatten() {
            Some(Val::K(v)) => Some(v),
            _ => None,
        }
    }
}

/// 現在の列を走り、畳めるものを畳む。枝の中は再起し、
/// `last_set` の転送は枝内に閉じる。
fn simplify(ops: &mut Vec<Inst>, cx: &mut FoldCx) {
    let mut last: LastSet = OpMap::default();
    let mut out = Vec::with_capacity(ops.len());
    // 値 id から定義操作への写像。合成イディオム（2 つの 32 ビット半分を
    // zext+shl+or で 64 ビットに継ぐ形）の検出に使う。再帰する If の
    // 枝内では呼び出しごとに作り直す。
    let orig = ops.clone();
    // 値 Id → `orig` 内の定義位置（合成イディオム検出用）。
    let mut defs = vec![u32::MAX; cx.vals.len()];
    for (p, i) in orig.iter().enumerate() {
        each_out(i, |d| defs[d as usize] = p as u32);
    }
    for i in ops.drain(..) {
        // オペランドの Id を置き換える。
        let mut i = i;
        remap_inst(&mut i, &mut |id| cx.resolve(id));
        match i {
            Inst::Const { d, w, v } => {
                cx.set_val(d, Val::K(v & w.mask()));
                out.push(Inst::Const {
                    d,
                    w,
                    v: v & w.mask(),
                });
            }
            Inst::Get { d, off, w } => {
                if !cx.nofwd
                    && let Some(&v) = last.get(&(off, w))
                {
                    cx.set_val(d, Val::A(v));
                } else {
                    out.push(Inst::Get { d, off, w });
                }
            }
            Inst::Set { off, w, v } => {
                // 範囲の交差する既存エントリを全部消す。完全一致だけを
                // 見ると、W32 で書いて W64 で読むような部分幅の交差で
                // stale な値が転送される。
                let end = off as u64 + u64::from(w.bytes());
                last.retain(|(o2, w2), _| {
                    let e2 = *o2 as u64 + u64::from(w2.bytes());
                    e2 <= off as u64 || end <= *o2 as u64
                });
                last.insert((off, w), v);
                out.push(Inst::Set { off, w, v });
            }
            Inst::Un { d, op, a, w } => match (op, cx.konst(a)) {
                (UnOp::Not, Some(x)) => {
                    let v = !x & w.mask();
                    cx.set_val(d, Val::K(v));
                    out.push(Inst::Const { d, w, v });
                }
                _ => out.push(Inst::Un { d, op, a, w }),
            },
            Inst::Bin { d, op, a, b, w } => match fold_bin(cx, op, w, a, b, d) {
                Some(i) => out.push(i),
                None => out.push(Inst::Bin { d, op, a, b, w }),
            },
            Inst::Tri { .. } => out.push(i),
            Inst::Adc {
                d,
                dc,
                dv,
                a,
                b,
                c,
                w,
            } => {
                if let (Some(x), Some(y), Some(z)) =
                    (cx.konst(a), cx.konst(b), cx.konst(c).map(|v| v != 0))
                {
                    let m = w.mask();
                    let (x, y) = (x & m, y & m);
                    let sum = x + y + u128::from(z);
                    let r = sum & m;
                    let sign = 1u128 << (w.bits() - 1);
                    let ca = (sum >> w.bits()) & 1 == 1;
                    let ov = ((x ^ r) & (y ^ r) & sign) != 0;
                    cx.set_val(d, Val::K(r));
                    cx.set_val(dc, Val::K(u128::from(ca)));
                    cx.set_val(dv, Val::K(u128::from(ov)));
                    out.push(Inst::Const { d, w, v: r });
                    out.push(Inst::Const {
                        d: dc,
                        w: Wid::W1,
                        v: u128::from(ca),
                    });
                    out.push(Inst::Const {
                        d: dv,
                        w: Wid::W1,
                        v: u128::from(ov),
                    });
                } else {
                    out.push(Inst::Adc {
                        d,
                        dc,
                        dv,
                        a,
                        b,
                        c,
                        w,
                    });
                }
            }
            Inst::Cmp { d, op, a, b, w } => {
                let (x, y) = (cx.konst(a), cx.konst(b));
                let v = match (x, y) {
                    (Some(x), Some(y)) => Some(u128::from(eval_cmp(op, w, x, y))),
                    _ if a == b => match op {
                        Cmp::Eq | Cmp::LeU | Cmp::LeS | Cmp::GeU | Cmp::GeS => Some(1),
                        Cmp::Ne | Cmp::LtU | Cmp::LtS | Cmp::GtU | Cmp::GtS => Some(0),
                    },
                    _ => None,
                };
                match v {
                    Some(v) => {
                        cx.set_val(d, Val::K(v));
                        out.push(Inst::Const { d, w: Wid::W1, v });
                    }
                    None => out.push(Inst::Cmp { d, op, a, b, w }),
                }
            }
            Inst::FpCmp { .. } => out.push(i),
            Inst::Sel { d, c, t, f, w } => {
                if let Some(c) = cx.konst(c) {
                    let pick = if c != 0 { t } else { f };
                    cx.set_val(d, Val::A(pick));
                } else if t == f {
                    cx.set_val(d, Val::A(t));
                } else {
                    out.push(Inst::Sel { d, c, t, f, w });
                }
            }
            Inst::Ext { d, op, a, from, to } => match cx.konst(a) {
                Some(x) => {
                    let v = eval_ext(op, from, to, x);
                    cx.set_val(d, Val::K(v));
                    out.push(Inst::Const { d, w: to, v });
                }
                None if from == to => {
                    cx.set_val(d, Val::A(a));
                }
                None => {
                    // 合成の打ち消し: `trunc(or(shl(zext(hi),32), zext(lo)))`
                    // は元の lo に、`trunc(shr(同,32))` は元の hi に戻る。
                    // x86-64 の半分レジスタ合成を読み直す形がこれに当たり、
                    // 消えた合成は dce が掃く。
                    let mut aliased = false;
                    if op == Ext::Trunc && from == Wid::W64 && to == Wid::W32 {
                        if let Some((lo, hi)) = synth_halves(&defs, &orig, cx, a) {
                            cx.set_val(d, Val::A(lo));
                            aliased = true;
                            let _ = hi;
                        } else if let Some((lo, hi)) = shr32_synth_halves(&defs, &orig, cx, a) {
                            let _ = lo;
                            cx.set_val(d, Val::A(hi));
                            aliased = true;
                        }
                    }
                    if !aliased {
                        out.push(Inst::Ext { d, op, a, from, to });
                    }
                }
            },
            Inst::Cvt { .. } => out.push(i),
            Inst::GetIx { .. } | Inst::SetIx { .. } => {
                // 動的添字はどのフィールドにも当たり得るので転送を捨てる。
                last.clear();
                out.push(i);
            }
            Inst::If { c, t, f } => {
                if let Some(c) = cx.konst(c) {
                    // 条件が定数なら選ばれる側を展開する。
                    // （If の消去は dce でも起こるが、展開すると
                    // もう片側の副作用が消えるのでここでやる。）
                    let mut take = if c != 0 { t } else { f };
                    simplify(&mut take, cx);
                    // 展開した列の書き込みは無条件なので転送表に写す。
                    // 枝の中や抜け得る点では打ち切る。
                    for i in &take {
                        match i {
                            Inst::Set { off, w, v } => {
                                let end = *off as u64 + u64::from(w.bytes());
                                last.retain(|(o2, w2), _| {
                                    let e2 = *o2 as u64 + u64::from(w2.bytes());
                                    e2 <= *off as u64 || end <= *o2 as u64
                                });
                                last.insert((*off, *w), *v);
                            }
                            Inst::If { .. } | Inst::GetIx { .. } | Inst::SetIx { .. } => {
                                last.clear()
                            }
                            x if x.can_leave() => last.clear(),
                            _ => {}
                        }
                    }
                    out.extend(take);
                } else {
                    let mut t = t;
                    let mut f = f;
                    simplify(&mut t, cx);
                    simplify(&mut f, cx);
                    // 枝内での書き込みは条件付きなので転送しない。
                    last.clear();
                    out.push(Inst::If { c, t, f });
                }
            }
            // ブロックを抜け得る操作は「その時点の状態」が見えるので、
            // 直前の書き込み転送を打ち切る（forwarding は Get だけに
            // 効くので、ここでは last を消すだけでよい）。
            ref i if i.can_leave() => {
                last.clear();
                out.push(i.clone());
            }
            _ => out.push(i),
        }
    }
    *ops = out;
}

/// `id` が 2 つの 32 ビット半分の合成 `or(shl(zext(hi),32), zext(lo))`
/// なら半分の元の値 id（lo, hi）を返す。オペランドの順は問わない。
/// `defs` は値 Id → `orig` 内の位置、`orig` は走査中の列の複製。
fn synth_halves(defs: &[u32], orig: &[Inst], cx: &FoldCx, id: Id) -> Option<(Id, Id)> {
    let def_of = |x: Id| -> Option<&Inst> { orig.get(def_at(defs, x)?) };
    let zext32 = |x: Id| -> Option<Id> {
        match def_of(x)? {
            Inst::Ext {
                op: Ext::Zext,
                a,
                from: Wid::W32,
                to: Wid::W64,
                ..
            } => Some(*a),
            _ => None,
        }
    };
    if let Inst::Bin {
        op: BinOp::Or,
        a,
        b,
        w: Wid::W64,
        ..
    } = def_of(id)?
    {
        // 片側が shl(zext(hi), 32)、もう片側が zext(lo) の形を両順で試す。
        for (sh, other) in [(*a, *b), (*b, *a)] {
            if let Inst::Bin {
                op: BinOp::Shl,
                a: sa,
                b: sb,
                w: Wid::W64,
                ..
            } = def_of(sh)?
                && cx.konst(*sb) == Some(32)
                && let (Some(hi), Some(lo)) = (zext32(*sa), zext32(other))
            {
                return Some((lo, hi));
            }
        }
    }
    None
}

/// `id` が `shr(合成, 32)`（合成の上位取り出し）なら半分の元の値 id を返す。
fn shr32_synth_halves(defs: &[u32], orig: &[Inst], cx: &FoldCx, id: Id) -> Option<(Id, Id)> {
    if let Inst::Bin {
        op: BinOp::ShrL,
        a,
        b,
        w: Wid::W64,
        ..
    } = orig.get(def_at(defs, id)?)?
        && cx.konst(*b) == Some(32)
    {
        return synth_halves(defs, orig, cx, *a);
    }
    None
}

/// 2 入力の畳み込み。畳めたら操作を返す（`Const` 化 or 畳めず素通しは None）。
fn fold_bin(cx: &mut FoldCx, op: BinOp, w: Wid, a: Id, b: Id, d: Id) -> Option<Inst> {
    if cx.nofold {
        return None;
    }
    let (x, y) = (cx.konst(a), cx.konst(b));
    let m = w.mask();
    // FP は丸め環と fp_flags を持つので畳まない。mulh 系の
    // W128 は eval_bin の >>128 がオーバーフローするので除く。
    let int_op = !matches!(
        op,
        BinOp::Fadd
            | BinOp::Fsub
            | BinOp::Fmul
            | BinOp::Fdiv
            | BinOp::Fmin
            | BinOp::Fmax
            | BinOp::Fsgnj
            | BinOp::Fsgnjn
            | BinOp::Fsgnjx
    ) && !(matches!(op, BinOp::Mulh | BinOp::Mulhsu | BinOp::Mulhu)
        && w.bits() == 128);
    let folded = match (op, x, y) {
        (_, Some(x), Some(y)) if int_op => Some(eval_bin(op, w, x, y)),
        (BinOp::Add | BinOp::Or | BinOp::Xor, _, Some(0)) => return alias(cx, d, a),
        (BinOp::Add | BinOp::Or | BinOp::Xor, Some(0), _) => return alias(cx, d, b),
        (BinOp::Sub, _, Some(0)) => return alias(cx, d, a),
        (BinOp::Sub | BinOp::Xor, _, _) if a == b => Some(0),
        (BinOp::And | BinOp::Or, _, _) if a == b => return alias(cx, d, a),
        (BinOp::And, _, Some(0)) | (BinOp::And, Some(0), _) => Some(0),
        (BinOp::Mul, _, Some(0)) | (BinOp::Mul, Some(0), _) => Some(0),
        (BinOp::Mul, _, Some(1)) => return alias(cx, d, a),
        (BinOp::Mul, Some(1), _) => return alias(cx, d, b),
        (BinOp::And, _, Some(y)) if y == m => return alias(cx, d, a),
        (BinOp::And, Some(x), _) if x == m => return alias(cx, d, b),
        (BinOp::Or, _, Some(y)) if y == m => Some(m),
        (BinOp::Or, Some(x), _) if x == m => Some(m),
        (BinOp::Shl | BinOp::ShrL | BinOp::ShrA, _, Some(0)) => return alias(cx, d, a),
        (BinOp::Shl | BinOp::ShrL, _, Some(n)) if n >= u128::from(w.bits()) => Some(0),
        (BinOp::Udiv, _, Some(1)) | (BinOp::Sdiv, _, Some(1)) => return alias(cx, d, a),
        (BinOp::Urem | BinOp::Srem, _, Some(1)) => Some(0),
        _ => None,
    };
    folded.map(|v| {
        cx.set_val(d, Val::K(v & m));
        Inst::Const { d, w, v: v & m }
    })
}

fn alias(cx: &mut FoldCx, d: Id, to: Id) -> Option<Inst> {
    cx.set_val(d, Val::A(to));
    None
}

/// `id` 参照を全部 `f` で置き換える。
fn remap_inst(i: &mut Inst, f: &mut impl FnMut(Id) -> Id) {
    match i {
        Inst::Const { .. } | Inst::Get { .. } => {}
        Inst::Set { v, .. } => *v = f(*v),
        Inst::GetIx { ix, .. } => *ix = f(*ix),
        Inst::SetIx { ix, v, .. } => {
            *ix = f(*ix);
            *v = f(*v);
        }
        Inst::Un { a, .. } => *a = f(*a),
        Inst::Bin { a, b, .. } | Inst::Cmp { a, b, .. } | Inst::FpCmp { a, b, .. } => {
            *a = f(*a);
            *b = f(*b);
        }
        Inst::Tri { a, b, c, .. } => {
            *a = f(*a);
            *b = f(*b);
            *c = f(*c);
        }
        Inst::Adc { a, b, c, .. } => {
            *a = f(*a);
            *b = f(*b);
            *c = f(*c);
        }
        Inst::Sel { c, t, f: fe, .. } => {
            *c = f(*c);
            *t = f(*t);
            *fe = f(*fe);
        }
        Inst::FlagsX86 { x, y, v, .. } => {
            *x = f(*x);
            *y = f(*y);
            *v = f(*v);
        }
        Inst::Ext { a, .. } | Inst::Cvt { a, .. } => *a = f(*a),
        Inst::Load { addr, .. } | Inst::Probe { addr, .. } => *addr = f(*addr),
        Inst::Store { addr, v, .. } => {
            *addr = f(*addr);
            *v = f(*v);
        }
        Inst::Cmpx { addr, old, new, .. } => {
            *addr = f(*addr);
            *old = f(*old);
            *new = f(*new);
        }
        Inst::LdRes { addr, .. } => *addr = f(*addr),
        Inst::StCond { addr, v, .. } => {
            *addr = f(*addr);
            *v = f(*v);
        }
        Inst::If { c, t, f: fe } => {
            *c = f(*c);
            for x in t.iter_mut().chain(fe.iter_mut()) {
                remap_inst(x, f);
            }
        }
        Inst::Jump { v } => *v = f(*v),
        Inst::Branch { c, .. } => *c = f(*c),
        Inst::Exit { .. } | Inst::Unimpl { .. } => {}
        Inst::Hint { v, .. } => *v = f(*v),
    }
}

// ---- 値の評価（インタプリタと同じ全域性）----

pub fn eval_bin(op: BinOp, w: Wid, x: u128, y: u128) -> u128 {
    let m = w.mask();
    let bits = w.bits();
    let (x, y) = (x & m, y & m);
    let sext = |v: u128| -> i128 { ((v << (128 - bits)) as i128) >> (128 - bits) };
    match op {
        BinOp::Add => x.wrapping_add(y) & m,
        BinOp::Sub => x.wrapping_sub(y) & m,
        BinOp::And => x & y,
        BinOp::Or => x | y,
        BinOp::Xor => x ^ y,
        BinOp::Shl => {
            if y >= u128::from(bits) {
                0
            } else {
                (x << y) & m
            }
        }
        BinOp::ShrL => {
            if y >= u128::from(bits) {
                0
            } else {
                x >> y
            }
        }
        BinOp::ShrA => {
            if y >= 128 {
                if sext(x) < 0 { m } else { 0 }
            } else {
                ((sext(x) >> y) as u128) & m
            }
        }
        BinOp::Udiv => x.checked_div(y).unwrap_or(m),
        BinOp::Urem => x.checked_rem(y).unwrap_or(x),
        BinOp::Mul => x.wrapping_mul(y) & m,
        BinOp::Mulh => ((sext(x).wrapping_mul(sext(y)) >> bits) as u128) & m,
        BinOp::Mulhsu => ((sext(x).wrapping_mul(y as i128) >> bits) as u128) & m,
        BinOp::Mulhu => ((x.wrapping_mul(y) >> bits) & m) & m,
        BinOp::Sdiv => {
            if y == 0 {
                m
            } else {
                (sext(x).wrapping_div(sext(y)) as u128) & m
            }
        }
        BinOp::Srem => {
            if y == 0 {
                x
            } else {
                (sext(x).wrapping_rem(sext(y)) as u128) & m
            }
        }
        _ => unreachable!("整数演算の畳み込み"),
    }
}

pub fn eval_cmp(op: Cmp, w: Wid, x: u128, y: u128) -> bool {
    let m = w.mask();
    let (x, y) = (x & m, y & m);
    let bits = w.bits();
    let (sx, sy) = (
        ((x << (128 - bits)) as i128) >> (128 - bits),
        ((y << (128 - bits)) as i128) >> (128 - bits),
    );
    match op {
        Cmp::Eq => x == y,
        Cmp::Ne => x != y,
        Cmp::LtU => x < y,
        Cmp::LtS => sx < sy,
        Cmp::GtU => x > y,
        Cmp::GtS => sx > sy,
        Cmp::LeU => x <= y,
        Cmp::LeS => sx <= sy,
        Cmp::GeU => x >= y,
        Cmp::GeS => sx >= sy,
    }
}

pub fn eval_ext(op: Ext, from: Wid, to: Wid, x: u128) -> u128 {
    let x = x & from.mask();
    match op {
        Ext::Zext | Ext::Trunc => x & to.mask(),
        Ext::Sext => {
            let b = from.bits();
            (((x << (128 - b)) as i128 >> (128 - b)) as u128) & to.mask()
        }
    }
}

// ---- CSE（同一式の再利用）----

/// `Cmp` は `Hash` を持たないので番号でキーにする。
fn cmp_code(op: Cmp) -> u8 {
    match op {
        Cmp::Eq => 0,
        Cmp::Ne => 1,
        Cmp::LtU => 2,
        Cmp::LtS => 3,
        Cmp::GtU => 4,
        Cmp::GtS => 5,
        Cmp::LeU => 6,
        Cmp::LeS => 7,
        Cmp::GeU => 8,
        Cmp::GeS => 9,
    }
}

#[derive(Clone, Hash, PartialEq, Eq)]
enum Key {
    K(Wid, u128),
    Un(UnOp, Wid, Id),
    Bin(BinOp, Wid, Id, Id),
    Tri(TriOp, Wid, Id, Id, Id),
    Adc(Wid, Id, Id, Id),
    Cmp(u8, Wid, Id, Id),
    FpCmp(FpCmp, Wid, Id, Id),
    Sel(Wid, Id, Id, Id),
    Ext(Ext, Wid, Wid, Id),
    Cvt(Cvt, Wid, Wid, Id, u8),
}

/// 式の出力 Id（1 か 3 個）。`Vec` 確保を避けるため固定長。
#[derive(Clone, Copy)]
struct Outs {
    a: [Id; 3],
    n: u8,
}

impl Outs {
    fn one(d: Id) -> Self {
        Self { a: [d, 0, 0], n: 1 }
    }

    fn three(a: Id, b: Id, c: Id) -> Self {
        Self { a: [a, b, c], n: 3 }
    }

    fn slice(&self) -> &[Id] {
        &self.a[..usize::from(self.n)]
    }
}

/// 同一式を 1 度だけ計算する。枝には外側の表をそのまま見せ、
/// 枝でできた式は `added` に積んだ鍵を外すことで外へ出さない
/// （従来の `table.clone()` と同じ効果で複製を避ける）。
/// `rename` は呼び出し枠ごとの置き換え表（Id は密なので Vec）。
fn cse(ops: &mut Vec<Inst>, table: &mut OpMap<Key, Outs>, added: &mut Vec<Key>, nvals: usize) {
    let mut rename = vec![u32::MAX; nvals];
    let mut out = Vec::with_capacity(ops.len());
    for i in ops.drain(..) {
        let mut i = i;
        remap_inst(&mut i, &mut |id| {
            let r = rename.get(id as usize).copied().unwrap_or(u32::MAX);
            if r == u32::MAX { id } else { r }
        });
        let (key, outs): (Option<Key>, Outs) = match i {
            Inst::Const { d, w, v } => (Some(Key::K(w, v)), Outs::one(d)),
            Inst::Un { d, op, a, w } => (Some(Key::Un(op, w, a)), Outs::one(d)),
            Inst::Bin { d, op, a, b, w } => (Some(Key::Bin(op, w, a, b)), Outs::one(d)),
            Inst::Tri { d, op, a, b, c, w } => (Some(Key::Tri(op, w, a, b, c)), Outs::one(d)),
            Inst::Adc {
                d,
                dc,
                dv,
                a,
                b,
                c,
                w,
            } => (Some(Key::Adc(w, a, b, c)), Outs::three(d, dc, dv)),
            Inst::Cmp { d, op, a, b, w } => (Some(Key::Cmp(cmp_code(op), w, a, b)), Outs::one(d)),
            Inst::FpCmp { d, op, a, b, w } => (Some(Key::FpCmp(op, w, a, b)), Outs::one(d)),
            Inst::Sel { d, c, t, f, w } => (Some(Key::Sel(w, c, t, f)), Outs::one(d)),
            Inst::Ext { d, op, a, from, to } => (Some(Key::Ext(op, from, to, a)), Outs::one(d)),
            Inst::Cvt {
                d,
                op,
                a,
                from,
                to,
                rm,
            } => (Some(Key::Cvt(op, from, to, a, rm)), Outs::one(d)),
            Inst::If { c, t, f } => {
                let mut t = t;
                let mut f = f;
                let mark = added.len();
                cse(&mut t, table, added, nvals);
                cse(&mut f, table, added, nvals);
                for k in added.drain(mark..) {
                    table.remove(&k);
                }
                out.push(Inst::If { c, t, f });
                continue;
            }
            _ => {
                out.push(i);
                continue;
            }
        };
        let key = key.expect("key");
        if let Some(prev) = table.get(&key) {
            for (d, p) in outs.slice().iter().zip(prev.slice().iter()) {
                if let Some(r) = rename.get_mut(*d as usize) {
                    *r = *p;
                }
            }
            // 2 つ目の同じ式は落とす（operand の置き換えは rename が担う）。
            continue;
        }
        table.insert(key.clone(), outs);
        added.push(key);
        out.push(i);
    }
    *ops = out;
}

// ---- 直前の書き込み潰し（DSE）----

/// 同じ列のあとで同じ (off, w) に書く `Set` の前の `Set` は消す。
/// 状態が見える点（`Get`/終端操作/メモリ操作/`If`/動的添字）で区切る。
fn dse(ops: &mut Vec<Inst>, pending: &mut OpMap<(u32, Wid), usize>) {
    let mut kill = vec![false; ops.len()];
    let mut i = 0;
    while i < ops.len() {
        match &mut ops[i] {
            Inst::Set { off, w, .. } => {
                if let Some(&j) = pending.get(&(*off, *w)) {
                    kill[j] = true;
                }
                pending.insert((*off, *w), i);
            }
            Inst::Get { off, w, .. } => {
                let (a, b) = (*off as u64, *off as u64 + u64::from(w.bytes()));
                pending.retain(|(o, w2), _| {
                    let (x, y) = (*o as u64, *o as u64 + u64::from(w2.bytes()));
                    y <= a || b <= x
                });
            }
            Inst::If { t, f, .. } => {
                // 枝の中の書き込みは条件付き。表は使い回さず、枝を出たら捨てる。
                pending.clear();
                dse(t, &mut OpMap::default());
                dse(f, &mut OpMap::default());
            }
            // 動的添字はどのフィールドにも当たり得る。ブロックを
            // 抜け得る操作では、そこまでの書き込みが見える。
            Inst::GetIx { .. } | Inst::SetIx { .. } => pending.clear(),
            x if x.can_leave() => pending.clear(),
            _ => {}
        }
        i += 1;
    }
    if kill.iter().any(|&k| k) {
        let mut n = 0;
        ops.retain(|_| {
            let keep = !kill[n];
            n += 1;
            keep
        });
    }
}

// ---- 死んだ純粋操作の削除（DCE）----

/// 操作が値を返すだけで副作用を持たないか。
fn is_pure(i: &Inst) -> bool {
    matches!(
        i,
        Inst::Const { .. }
            | Inst::Get { .. }
            | Inst::GetIx { .. }
            | Inst::Un { .. }
            | Inst::Bin { .. }
            | Inst::Tri { .. }
            | Inst::Adc { .. }
            | Inst::Cmp { .. }
            | Inst::FpCmp { .. }
            | Inst::Sel { .. }
            | Inst::FlagsX86 { .. }
            | Inst::Ext { .. }
            | Inst::Cvt { .. }
    )
}

/// `i` の出力 `Id` を `f` に渡す（`outs` の非確保版）。
pub fn each_out(i: &Inst, mut f: impl FnMut(Id)) {
    match *i {
        Inst::Adc { d, dc, dv, .. } => {
            f(d);
            f(dc);
            f(dv);
        }
        _ => {
            let d = match i {
                Inst::Const { d, .. }
                | Inst::Get { d, .. }
                | Inst::GetIx { d, .. }
                | Inst::Un { d, .. }
                | Inst::Bin { d, .. }
                | Inst::Tri { d, .. }
                | Inst::Cmp { d, .. }
                | Inst::FpCmp { d, .. }
                | Inst::Sel { d, .. }
                | Inst::FlagsX86 { d, .. }
                | Inst::Ext { d, .. }
                | Inst::Cvt { d, .. }
                | Inst::Load { d, .. }
                | Inst::Cmpx { d, .. }
                | Inst::LdRes { d, .. }
                | Inst::StCond { d, .. } => *d,
                _ => return,
            };
            f(d);
        }
    }
}

/// `i` の出力のうち使われているものが 1 つでもあるか。
fn any_out_used(i: &Inst, used: &[bool]) -> bool {
    let mut hit = false;
    each_out(i, |d| hit |= used.get(d as usize).copied().unwrap_or(false));
    hit
}

/// `used` に `i` のオペランドを足す。
fn operand_ids(i: &Inst, used: &mut [bool]) {
    remap_ref(i, &mut |id| {
        if let Some(u) = used.get_mut(id as usize) {
            *u = true;
        }
    });
}

fn remap_ref(i: &Inst, f: &mut impl FnMut(Id)) {
    match i {
        Inst::Const { .. } | Inst::Get { .. } => {}
        Inst::Set { v, .. } => f(*v),
        Inst::GetIx { ix, .. } => f(*ix),
        Inst::SetIx { ix, v, .. } => {
            f(*ix);
            f(*v);
        }
        Inst::Un { a, .. } => f(*a),
        Inst::Bin { a, b, .. } | Inst::Cmp { a, b, .. } | Inst::FpCmp { a, b, .. } => {
            f(*a);
            f(*b);
        }
        Inst::Tri { a, b, c, .. } | Inst::Adc { a, b, c, .. } => {
            f(*a);
            f(*b);
            f(*c);
        }
        Inst::Sel { c, t, f: fe, .. } => {
            f(*c);
            f(*t);
            f(*fe);
        }
        Inst::FlagsX86 { x, y, v, .. } => {
            f(*x);
            f(*y);
            f(*v);
        }
        Inst::Ext { a, .. } | Inst::Cvt { a, .. } => f(*a),
        Inst::Load { addr, .. } | Inst::Probe { addr, .. } | Inst::LdRes { addr, .. } => f(*addr),
        Inst::Store { addr, v, .. } | Inst::StCond { addr, v, .. } => {
            f(*addr);
            f(*v);
        }
        Inst::Cmpx { addr, old, new, .. } => {
            f(*addr);
            f(*old);
            f(*new);
        }
        Inst::If { c, t, f: fe } => {
            f(*c);
            for x in t.iter().chain(fe.iter()) {
                remap_ref(x, f);
            }
        }
        Inst::Jump { v } | Inst::Branch { c: v, .. } => f(*v),
        Inst::Exit { .. } | Inst::Unimpl { .. } => {}
        Inst::Hint { v, .. } => f(*v),
    }
}

/// 使われない純粋な操作を消す。`If` の中は再起する。
/// 定義は必ず使用より前にあるので、後ろから 1 走査の生存伝播で
/// 不動点反復と同じ結果が得られる。`used` は値 Id 索引の共有表
/// （枝内の値は枝内に閉じ、参照は単調に増えるだけなので共有してよい）。
fn dce(ops: &mut Vec<Inst>, used: &mut [bool]) {
    for i in ops.iter_mut() {
        if let Inst::If { t, f, .. } = i {
            dce(t, used);
            dce(f, used);
        }
    }
    // 両側が空になった `If` は消せる。
    ops.retain(|i| !matches!(i, Inst::If { t, f, .. } if t.is_empty() && f.is_empty()));
    // 後ろから: 生存する値を伝播しながら死んだ純粋操作を消す。
    let mut keep = vec![false; ops.len()];
    for (k, i) in ops.iter().enumerate().rev() {
        let live = !is_pure(i) || any_out_used(i, used);
        keep[k] = live;
        if live {
            operand_ids(i, used);
        }
    }
    let mut k = 0;
    ops.retain(|_| {
        let r = keep[k];
        k += 1;
        r
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use polyisa_mem::{Access, AccessKind, Align, Endian};

    /// `Ir` へ値と操作を足す小さな組み立て器。
    #[derive(Default)]
    struct Bld {
        ir: Ir,
    }

    impl Bld {
        fn new() -> Self {
            Self::default()
        }
        fn konst(&mut self, w: Wid, v: u128) -> Id {
            let d = self.ir.def(w);
            self.ir.ops.push(Inst::Const { d, w, v });
            d
        }
        fn bin(&mut self, op: BinOp, w: Wid, a: Id, b: Id) -> Id {
            let d = self.ir.def(w);
            self.ir.ops.push(Inst::Bin { d, op, a, b, w });
            d
        }
        fn get(&mut self, off: u32, w: Wid) -> Id {
            let d = self.ir.def(w);
            self.ir.ops.push(Inst::Get { d, off, w });
            d
        }
        fn ext(&mut self, op: Ext, a: Id, from: Wid, to: Wid) -> Id {
            let d = self.ir.def(to);
            self.ir.ops.push(Inst::Ext { d, op, a, from, to });
            d
        }
        fn set(&mut self, off: u32, w: Wid, v: Id) {
            self.ir.ops.push(Inst::Set { off, w, v });
        }
        fn push(&mut self, i: Inst) {
            self.ir.ops.push(i);
        }
    }

    #[test]
    fn synth_idiom_cancel() {
        let mut b = Bld::new();
        let lo = b.get(8, Wid::W32);
        let zlo = b.ext(Ext::Zext, lo, Wid::W32, Wid::W64);
        let hi = b.get(48, Wid::W32);
        let zhi = b.ext(Ext::Zext, hi, Wid::W32, Wid::W64);
        let c32 = b.konst(Wid::W64, 32);
        let sh = b.bin(BinOp::Shl, Wid::W64, zhi, c32);
        let syn = b.bin(BinOp::Or, Wid::W64, sh, zlo);
        let tlo = b.ext(Ext::Trunc, syn, Wid::W64, Wid::W32);
        let shr = b.bin(BinOp::ShrL, Wid::W64, syn, c32);
        let thi = b.ext(Ext::Trunc, shr, Wid::W64, Wid::W32);
        b.set(24, Wid::W32, tlo);
        b.set(64, Wid::W32, thi);
        let mut ir = b.ir;
        optimize(&mut ir);
        eprintln!("ops: {:?}", ir.ops);
        // 合成が打ち消されれば shl は残らない
        let shl = ir
            .ops
            .iter()
            .filter(|i| matches!(i, Inst::Bin { op: BinOp::Shl, .. }))
            .count();
        assert_eq!(shl, 0, "synthesis should be cancelled: {:?}", ir.ops);
    }

    #[test]
    fn fold_const_arith() {
        let mut b = Bld::new();
        let a = b.konst(Wid::W64, 3);
        let c = b.konst(Wid::W64, 4);
        let s = b.bin(BinOp::Add, Wid::W64, a, c);
        b.set(0, Wid::W64, s);
        optimize(&mut b.ir);
        // 7 = 3+4 の定数に畳まれ、Set だけが残る。
        assert!(
            b.ir.ops
                .iter()
                .all(|i| matches!(i, Inst::Const { v: 7, .. } | Inst::Set { .. })),
            "{:?}",
            b.ir.ops
        );
        let n_sets =
            b.ir.ops
                .iter()
                .filter(|i| matches!(i, Inst::Set { .. }))
                .count();
        assert_eq!(n_sets, 1);
    }

    #[test]
    fn fold_copy_prop() {
        // x + 0 は x のコピーになる。Set は a そのものを見る。
        let mut b = Bld::new();
        let a = b.get(8, Wid::W64);
        let z = b.konst(Wid::W64, 0);
        let s = b.bin(BinOp::Add, Wid::W64, a, z);
        b.set(0, Wid::W64, s);
        optimize(&mut b.ir);
        // Get と Set だけ残り、Set は Get の値をそのまま書く。
        let get_id =
            b.ir.ops
                .iter()
                .find_map(|i| match i {
                    Inst::Get { d, .. } => Some(*d),
                    _ => None,
                })
                .expect("Get が残る");
        assert!(
            b.ir.ops
                .iter()
                .any(|i| matches!(i, Inst::Set { v, .. } if *v == get_id)),
            "{:?}",
            b.ir.ops
        );
    }

    #[test]
    fn cse_dedups_same_expr() {
        let mut b = Bld::new();
        let a = b.get(8, Wid::W64);
        let c = b.get(16, Wid::W64);
        let s1 = b.bin(BinOp::Add, Wid::W64, a, c);
        let s2 = b.bin(BinOp::Add, Wid::W64, a, c);
        b.set(0, Wid::W64, s1);
        // s2 も使うので、dce ではなく cse が重複を消す。
        b.set(8, Wid::W64, s2);
        let n_bin =
            b.ir.ops
                .iter()
                .filter(|i| matches!(i, Inst::Bin { op: BinOp::Add, .. }))
                .count();
        assert_eq!(n_bin, 2, "最適化前");
        optimize(&mut b.ir);
        let n_bin =
            b.ir.ops
                .iter()
                .filter(|i| matches!(i, Inst::Bin { op: BinOp::Add, .. }))
                .count();
        assert_eq!(n_bin, 1, "{:?}", b.ir.ops);
        // 両方の Set が同じ Bin の値を書く。
        let bin_id =
            b.ir.ops
                .iter()
                .find_map(|i| match i {
                    Inst::Bin { d, .. } => Some(*d),
                    _ => None,
                })
                .expect("Bin が残る");
        assert!(
            b.ir.ops
                .iter()
                .filter(|i| matches!(i, Inst::Set { v, .. } if *v == bin_id))
                .count()
                == 2,
            "{:?}",
            b.ir.ops
        );
    }

    #[test]
    fn dse_kills_shadowed_set() {
        let mut b = Bld::new();
        let v1 = b.konst(Wid::W64, 1);
        b.set(0, Wid::W64, v1);
        let v2 = b.konst(Wid::W64, 2);
        b.set(0, Wid::W64, v2);
        optimize(&mut b.ir);
        let sets: Vec<&Inst> =
            b.ir.ops
                .iter()
                .filter(|i| matches!(i, Inst::Set { .. }))
                .collect();
        assert_eq!(sets.len(), 1, "{:?}", b.ir.ops);
    }

    #[test]
    fn dse_keeps_visible_set() {
        // Set → Get（読み出し）→ Set: 前の書き込みは読み出しに見える。
        // 部分重なりの Get は転送されずに残るので dse が保護する。
        let mut b = Bld::new();
        let v1 = b.konst(Wid::W64, 1);
        b.set(0, Wid::W64, v1);
        let g = b.get(4, Wid::W32);
        b.set(8, Wid::W32, g);
        let v2 = b.konst(Wid::W64, 2);
        b.set(0, Wid::W64, v2);
        optimize(&mut b.ir);
        let n =
            b.ir.ops
                .iter()
                .filter(|i| matches!(i, Inst::Set { off: 0, .. }))
                .count();
        assert_eq!(n, 2, "{:?}", b.ir.ops);
    }

    #[test]
    fn get_forwarded_then_dse_kills() {
        // 同じ (off, w) の Get は直前の Set の値に転送されるので、
        // 読み出しが消えた後の Set(0) は死に、dse が消す。
        let mut b = Bld::new();
        let v1 = b.konst(Wid::W64, 1);
        b.set(0, Wid::W64, v1);
        let g = b.get(0, Wid::W64);
        b.set(8, Wid::W64, g);
        let v2 = b.konst(Wid::W64, 2);
        b.set(0, Wid::W64, v2);
        optimize(&mut b.ir);
        let n =
            b.ir.ops
                .iter()
                .filter(|i| matches!(i, Inst::Set { off: 0, .. }))
                .count();
        assert_eq!(n, 1, "{:?}", b.ir.ops);
    }

    #[test]
    fn dse_keeps_set_across_exit_points() {
        // Set → Store（抜け得る）→ Set: メモリ操作の前の状態が
        // フォルト時に見えるので、前の書き込みは消せない。
        let mut b = Bld::new();
        let v1 = b.konst(Wid::W64, 1);
        b.set(0, Wid::W64, v1);
        let a = b.konst(Wid::W64, 0x2000);
        b.push(Inst::Store {
            addr: a,
            v: v1,
            w: Wid::W64,
            acc: Access {
                endian: Endian::Le,
                align: Align::Natural,
                kind: AccessKind::DataWrite,
            },
            pc: 0x100,
            next: 0x104,
        });
        let v2 = b.konst(Wid::W64, 2);
        b.set(0, Wid::W64, v2);
        optimize(&mut b.ir);
        let n =
            b.ir.ops
                .iter()
                .filter(|i| matches!(i, Inst::Set { off: 0, .. }))
                .count();
        assert_eq!(n, 2, "{:?}", b.ir.ops);
    }

    #[test]
    fn dce_removes_dead_pure() {
        let mut b = Bld::new();
        let a = b.konst(Wid::W64, 1);
        let c = b.konst(Wid::W64, 2);
        let _dead = b.bin(BinOp::Add, Wid::W64, a, c);
        let v = b.konst(Wid::W64, 9);
        b.set(0, Wid::W64, v);
        optimize(&mut b.ir);
        assert!(
            !b.ir.ops.iter().any(|i| matches!(i, Inst::Bin { .. })),
            "{:?}",
            b.ir.ops
        );
        assert_eq!(
            b.ir.ops
                .iter()
                .filter(|i| matches!(i, Inst::Set { .. }))
                .count(),
            1
        );
    }

    #[test]
    fn dce_keeps_side_effects() {
        // 使わない値だけが消え、Set/Unimpl は残る。
        let mut b = Bld::new();
        let a = b.konst(Wid::W64, 1);
        let c = b.konst(Wid::W64, 2);
        let _dead = b.bin(BinOp::Add, Wid::W64, a, c);
        b.set(0, Wid::W64, a);
        b.push(Inst::Unimpl { pc: 0x100 });
        optimize(&mut b.ir);
        assert!(
            !b.ir.ops.iter().any(|i| matches!(i, Inst::Bin { .. })),
            "{:?}",
            b.ir.ops
        );
        assert!(b.ir.ops.iter().any(|i| matches!(i, Inst::Unimpl { .. })));
        assert!(b.ir.ops.iter().any(|i| matches!(i, Inst::Set { .. })));
    }

    #[test]
    fn if_const_cond_inlines_taken_side() {
        // 条件が定数 1 の If は then 側に展開される。
        let mut b = Bld::new();
        let one = b.konst(Wid::W1, 1);
        let v = b.konst(Wid::W64, 42);
        b.push(Inst::If {
            c: one,
            t: vec![Inst::Set {
                off: 0,
                w: Wid::W64,
                v,
            }],
            f: vec![Inst::Set {
                off: 8,
                w: Wid::W64,
                v,
            }],
        });
        optimize(&mut b.ir);
        assert!(
            !b.ir.ops.iter().any(|i| matches!(i, Inst::If { .. })),
            "{:?}",
            b.ir.ops
        );
        assert!(
            b.ir.ops
                .iter()
                .any(|i| matches!(i, Inst::Set { off: 0, .. })),
            "{:?}",
            b.ir.ops
        );
        assert!(
            !b.ir
                .ops
                .iter()
                .any(|i| matches!(i, Inst::Set { off: 8, .. })),
            "{:?}",
            b.ir.ops
        );
    }
}
