// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 命令エンコーダ・オペランド抽出・往復テスト表のコード生成である。

use crate::decoder::{extra_flags, where_decls_conds};
use crate::{GenError, Model, map_insns, to_ident, to_snake};

/// `Parts` フィールドの論理値を命令語に散らすコードと、読み戻して
/// 論理値を組み立てる式を生成する。`parts` は上位側から並ぶ。
fn parts_scatter(parts: &[(u32, u32)], v: &str, word: &str, len: u32) -> String {
    let total: u32 = parts.iter().map(|(hi, lo)| hi - lo + 1).sum();
    let mut shift = total;
    let mut out = String::new();
    for (hi, lo) in parts {
        let w = hi - lo + 1;
        shift -= w;
        // 語の中に収まる分だけを書く。語外の論理ビットは読み戻しの
        // 一致検査が 0 を要求する。
        let inw = len.saturating_sub(*lo).min(w);
        if inw == 0 {
            continue;
        }
        let mask: u64 = if inw >= 64 {
            u64::MAX
        } else {
            (1u64 << inw) - 1
        };
        let take = if shift == 0 {
            format!("({v} & {mask:#x})")
        } else {
            format!("(({v} >> {shift}) & {mask:#x})")
        };
        if *lo == 0 {
            out.push_str(&format!("    {word} |= {take} as u128;\n"));
        } else {
            out.push_str(&format!("    {word} |= ({take} as u128) << {lo};\n"));
        }
    }
    out
}

pub(crate) fn parts_gather(parts: &[(u32, u32)], word: &str, dst_ty: &str, len: u32) -> String {
    // 部 i の論理値上のシフト量は、後続の部の幅の和。語長を越える
    // 分は取れず、その位置は 0 になる（呼び出し側の一致検査で
    // 論理値の語外ビットに 0 を要求する形になる）。
    let mut expr = String::new();
    let mut first = true;
    for (i, (hi, lo)) in parts.iter().enumerate() {
        let w = hi - lo + 1;
        let inw = len.saturating_sub(*lo).min(w);
        if inw == 0 {
            continue;
        }
        let mask: u128 = if inw >= 128 {
            u128::MAX
        } else {
            (1u128 << inw) - 1
        };
        let get = if *lo == 0 {
            format!("({word} & {mask:#x})")
        } else {
            format!("(({word} >> {lo}) & {mask:#x})")
        };
        let shift: u32 = parts[i + 1..].iter().map(|(h, l)| h - l + 1).sum();
        if !first {
            expr.push_str(" | ");
        }
        first = false;
        let typed = if dst_ty == "u128" {
            get.clone()
        } else {
            format!("({get} as {dst_ty})")
        };
        if shift == 0 {
            expr.push_str(&typed);
        } else {
            expr.push_str(&format!("({typed} << {shift})"));
        }
    }
    if expr.is_empty() {
        expr.push('0');
    }
    expr
}

/// `when` 述語を満たす `(is_rv64, feats)` を一つ見つける。見つからなければ
/// `None`（`Pred::False` など）。実空間は `is_rv64` 一変数と `feats` の
/// 集合で、`flag("rv64") = is_rv64`、`flag("rv32") = !is_rv64` と評価する。
fn satisfy_when(
    pred: &polyisa_isadl::pred::Pred,
    extra: &[String],
    features: &[polyisa_isadl::model::Feature],
) -> Option<(bool, u128)> {
    use polyisa_isadl::pred::{Pred, PredCtx};
    struct Ctx<'a> {
        is_rv64: bool,
        feats: u128,
        extra: &'a [String],
    }
    impl PredCtx for Ctx<'_> {
        fn flag(&self, name: &str) -> bool {
            if name == "rv64" {
                self.is_rv64
            } else if name == "rv32" {
                !self.is_rv64
            } else {
                self.extra
                    .iter()
                    .position(|f| f == name)
                    .is_some_and(|i| self.feats & (1u128 << i) != 0)
            }
        }
    }
    // 述語に現れる旗を集める（rv32/rv64 を除く）。
    fn flags(p: &Pred, out: &mut Vec<String>) {
        match p {
            Pred::True | Pred::False => {}
            Pred::Flag(n) => {
                if n != "rv32" && n != "rv64" && !out.contains(n) {
                    out.push(n.clone());
                }
            }
            Pred::Not(i) => flags(i, out),
            Pred::All(ps) | Pred::Any(ps) => {
                for q in ps {
                    flags(q, out);
                }
            }
        }
    }
    let mut fs = Vec::new();
    flags(pred, &mut fs);
    if fs.len() > 16 {
        return None;
    }
    // 排他宣言された機能を両方立てる組み合わせ（実在しない構成）を除く。
    let conflicts: Vec<(String, String)> = features
        .iter()
        .flat_map(|f| f.conflicts.iter().map(|c| (f.name.clone(), c.clone())))
        .collect();
    for is_rv64 in [true, false] {
        for combo in 0..(1u32 << fs.len()) {
            let mut feats = 0u128;
            for (b, f) in fs.iter().enumerate() {
                if combo & (1 << b) != 0 {
                    feats |= 1u128 << extra.iter().position(|e| e == f)?;
                }
            }
            let ctx = Ctx {
                is_rv64,
                feats,
                extra,
            };
            if conflicts.iter().any(|(a, b)| ctx.flag(a) && ctx.flag(b)) {
                continue;
            }
            if pred.eval(&ctx) {
                return Some((is_rv64, feats));
            }
        }
    }
    None
}

/// エンコードの往復テスト用のオペランド列を採取する。検査を通った
/// モデルの命令について、候補の直積から条件を満たすものを最大 `want`
/// 個返す。見つからなければ空。
pub(crate) fn sample_ops(
    insn: &polyisa_isadl::model::Insn,
    fmt: &polyisa_isadl::model::Format,
    fields: &std::collections::BTreeMap<&str, &polyisa_isadl::model::Field>,
    want: usize,
) -> Vec<Vec<u64>> {
    use polyisa_isadl::model::FieldKind;
    let fixed_bits = insn.pattern.bits() & insn.pattern.mask();
    // オペランドごとの候補値。
    let mut cands: Vec<Vec<u64>> = Vec::new();
    for op in &fmt.operands {
        let Some(f) = fields.get(op.field.as_deref().unwrap_or(op.name.as_str())) else {
            return Vec::new();
        };
        let cs: Vec<u64> = match &f.kind {
            FieldKind::Bits { hi, lo } => {
                let w = hi - lo + 1;
                // 語の中に収まるビット数。語外の論理ビットは 0 でなければ
                // ならず、候補の変形は語内の自由ビットだけで作る。
                let inw = insn.pattern.len().saturating_sub(*lo).min(w);
                let fmask: u128 = if inw >= 128 {
                    u128::MAX
                } else {
                    (1u128 << inw) - 1
                };
                // パターンの固定ビットと重なる位置は値が強制される。
                // 残りの自由ビットで変形を作る。
                let span: u128 = if w >= 128 {
                    u128::MAX
                } else {
                    ((1u128 << w) - 1) << lo
                };
                let fixmask = (insn.pattern.mask() & span) >> lo;
                let must = ((fixed_bits & span) >> lo) & fmask;
                let free = fmask & !fixmask;
                let mut v = vec![
                    must,
                    must | free.isolate_lowest_one(), // 最小の自由ビット
                    must | (free >> 1),               // 中間
                    must | free,                      // 全自由ビット
                ];
                v.retain(|x| *x <= fmask.min(u64::MAX as u128));
                v.dedup();
                v.iter().map(|x| *x as u64).collect()
            }
            FieldKind::Parts { parts, zfill } => {
                // 部ごとに強制ビットを求め、論理値の領域で変形する。
                let total: u32 = parts.iter().map(|(h, l)| h - l + 1).sum();
                let mut must = 0u64;
                let mut free = 0u64;
                let mut shift = total;
                for (hi, lo) in parts {
                    let w = hi - lo + 1;
                    shift -= w;
                    // 語の中に収まる分だけが値になる（語外の論理
                    // ビットは 0 を要求される）。
                    let inw = insn.pattern.len().saturating_sub(*lo).min(w);
                    if inw == 0 {
                        continue;
                    }
                    let pm: u64 = if inw >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << inw) - 1
                    };
                    let span = ((1u128 << w) - 1) << lo;
                    let fix = ((insn.pattern.mask() & span) >> lo) as u64;
                    let have = ((fixed_bits & span) >> lo) as u64;
                    must |= (have & fix) << shift;
                    free |= (pm & !fix) << shift;
                }
                let xmax: u64 = if total >= 64 {
                    u64::MAX
                } else {
                    (1u64 << total) - 1
                };
                let zf = if *zfill >= 64 {
                    u64::MAX
                } else {
                    (1u64 << zfill) - 1
                };
                let mut v = vec![
                    must,
                    must | free.isolate_lowest_one(),
                    must | (free >> 1),
                    must | free,
                ];
                v.retain(|x| *x <= xmax);
                v.dedup();
                v.iter()
                    .map(|x| x << zfill)
                    .filter(|x| x & zf == 0)
                    .collect()
            }
            FieldKind::Hook { .. } => return Vec::new(),
        };
        // 強制ビットが u64 に収まらないなどで候補が空なら採取不能。
        if cs.is_empty() {
            return Vec::new();
        }
        cands.push(cs);
    }
    // 直積を試す（上限つき）。
    let mut out = Vec::new();
    let n = cands.len();
    let mut idx = vec![0usize; n];
    'outer: for _ in 0..4096 {
        let ops: Vec<u64> = (0..n).map(|i| cands[i][idx[i]]).collect();
        if encode_sim(insn, fmt, fields, &ops) {
            out.push(ops);
            if out.len() >= want {
                break;
            }
        }
        // odometer
        let mut i = n;
        loop {
            if i == 0 {
                break 'outer;
            }
            i -= 1;
            idx[i] += 1;
            if idx[i] < cands[i].len() {
                break;
            }
            idx[i] = 0;
        }
    }
    out
}

/// 生成コードと同じ規則でエンコード可否を判定する。往復入力の採取に使う。
pub(crate) fn encode_sim(
    insn: &polyisa_isadl::model::Insn,
    fmt: &polyisa_isadl::model::Format,
    fields: &std::collections::BTreeMap<&str, &polyisa_isadl::model::Field>,
    ops: &[u64],
) -> bool {
    use polyisa_isadl::model::{FieldKind, WhereOp, WhereRhs};
    if ops.len() != fmt.operands.len() {
        return false;
    }
    let mut word = insn.pattern.bits();
    for (i, op) in fmt.operands.iter().enumerate() {
        let Some(f) = fields.get(op.field.as_deref().unwrap_or(op.name.as_str())) else {
            return false;
        };
        let v = ops[i];
        match &f.kind {
            FieldKind::Bits { hi, lo } => {
                let w = hi - lo + 1;
                // 語の中に収まる分だけを比較し、語外のビットは 0 を要求する。
                let inw = insn.pattern.len().saturating_sub(*lo).min(w);
                if inw == 0 {
                    if v != 0 {
                        return false;
                    }
                    continue;
                }
                if inw < 64 && v >> inw != 0 {
                    return false;
                }
                let mask: u128 = if inw >= 128 {
                    u128::MAX
                } else {
                    (1u128 << inw) - 1
                };
                word |= (v as u128 & mask) << lo;
                if (word >> lo) & mask != v as u128 & mask {
                    return false;
                }
            }
            FieldKind::Parts { parts, zfill } => {
                let zf = if *zfill >= 64 {
                    u64::MAX
                } else {
                    (1u64 << zfill) - 1
                };
                if v & zf != 0 {
                    return false;
                }
                let x = v >> zfill;
                let total: u32 = parts.iter().map(|(h, l)| h - l + 1).sum();
                if total < 64 && x >= (1u64 << total) {
                    return false;
                }
                let mut shift = total;
                let mut back = 0u64;
                for (hi, lo) in parts {
                    let w = hi - lo + 1;
                    shift -= w;
                    // 語の中に収まる分だけを書き・読む。語外の論理
                    // ビットは back に入らず `back != x` が 0 を要求する。
                    let inw = insn.pattern.len().saturating_sub(*lo).min(w);
                    if inw == 0 {
                        continue;
                    }
                    let pm: u64 = if inw >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << inw) - 1
                    };
                    word |= (((x >> shift) & pm) as u128) << lo;
                    back |= (((word >> lo) & pm as u128) as u64) << shift;
                }
                if back != x {
                    return false;
                }
            }
            FieldKind::Hook { .. } => return false,
        }
    }
    if !insn.pattern.matches(word) {
        return false;
    }
    let get = |name: &str| -> u128 {
        match fields.get(name) {
            Some(f) => match &f.kind {
                FieldKind::Bits { hi, lo } => {
                    let w = hi - lo + 1;
                    let mask: u128 = if w >= 128 {
                        u128::MAX
                    } else {
                        (1u128 << w) - 1
                    };
                    (word >> lo) & mask
                }
                FieldKind::Parts { parts, zfill } => {
                    let mut x = 0u128;
                    let mut shift: u32 = parts.iter().map(|(h, l)| h - l + 1).sum();
                    for (hi, lo) in parts {
                        let w = hi - lo + 1;
                        shift -= w;
                        let inw = insn.pattern.len().saturating_sub(*lo).min(w);
                        if inw == 0 {
                            continue;
                        }
                        let mask: u128 = if inw >= 128 {
                            u128::MAX
                        } else {
                            (1u128 << inw) - 1
                        };
                        x |= ((word >> lo) & mask) << shift;
                    }
                    x << zfill
                }
                FieldKind::Hook { .. } => 0,
            },
            None => 0,
        }
    };
    for w in &insn.wheres {
        let lhs = get(&w.field);
        let rhs = match &w.rhs {
            WhereRhs::Lit(v) => *v,
            WhereRhs::Field(n) => get(n),
        };
        let ok = match w.op {
            WhereOp::Eq => lhs == rhs,
            WhereOp::Ne => lhs != rhs,
            WhereOp::Lt => lhs < rhs,
            WhereOp::Le => lhs <= rhs,
            WhereOp::Gt => lhs > rhs,
            WhereOp::Ge => lhs >= rhs,
        };
        if !ok {
            return false;
        }
    }
    true
}

// Gap: GAP-0023 — 列挙経路（`model.insns`）のエンコーダ。`map` 経路
// （OpKind の逆変換）は 68k の EA 解釈と合わせて別段階で扱う。
pub(crate) fn gen_encoder(model: &Model) -> Result<String, GenError> {
    use polyisa_isadl::model::FieldKind;
    let mut s = String::from("// generated by isagen: encoder.\n");
    let fields: std::collections::BTreeMap<&str, &polyisa_isadl::model::Field> =
        model.fields.iter().map(|f| (f.name.as_str(), f)).collect();
    let formats: std::collections::BTreeMap<&str, &polyisa_isadl::model::Format> =
        model.formats.iter().map(|f| (f.name.as_str(), f)).collect();
    let extra = extra_flags(model)?;
    // `encode_*` の名前の一意性を先に確かめる（`to_snake` の衝突検査）。
    {
        let mut seen = std::collections::BTreeSet::new();
        for n in model
            .insns
            .iter()
            .map(|i| i.name.clone())
            .chain(map_insns(model).iter().map(|m| m.name.clone()))
        {
            if !seen.insert(to_snake(&n)) {
                return Err(GenError::Custom(format!("encode_* の名前が衝突する: {n}")));
            }
        }
    }
    for insn in &model.insns {
        let fmt = formats[insn.format.as_str()];
        s.push_str(&format!(
            "pub fn encode_{}(ops: &[u64]) -> Option<u128> {{\n",
            to_snake(&insn.name)
        ));
        if fmt.operands.is_empty() {
            s.push_str("    if !ops.is_empty() { return None; }\n");
        } else {
            s.push_str(&format!(
                "    if ops.len() != {} {{ return None; }}\n",
                fmt.operands.len()
            ));
        }
        // 書き込みが一つもない命令（オペランドなし、または全フィールドが
        // 語外）は `mut` を付けない。
        let writes = fmt.operands.iter().any(|op| {
            match &fields[op.field.as_deref().unwrap_or(op.name.as_str())].kind {
                FieldKind::Bits { hi, lo } => {
                    insn.pattern.len().saturating_sub(*lo).min(hi - lo + 1) > 0
                }
                FieldKind::Parts { parts, .. } => parts
                    .iter()
                    .any(|(h, l)| insn.pattern.len().saturating_sub(*l).min(h - l + 1) > 0),
                FieldKind::Hook { has_encoder } => *has_encoder,
            }
        });
        s.push_str(&format!(
            "    let {}word: u128 = {:#x};\n",
            if writes { "mut " } else { "" },
            insn.pattern.bits()
        ));
        for (i, op) in fmt.operands.iter().enumerate() {
            let f = fields[op.field.as_deref().unwrap_or(op.name.as_str())];
            match &f.kind {
                FieldKind::Bits { hi, lo } => {
                    let w = hi - lo + 1;
                    // 語の中に収まるビット数。語長を越える部分（圧縮命令が
                    // 幅広の形式を共有する場合）は書けず、0 を要求する。
                    let inw = insn.pattern.len().saturating_sub(*lo).min(w);
                    if inw == 0 {
                        s.push_str(&format!("    if ops[{i}] != 0 {{ return None; }}\n"));
                        continue;
                    }
                    let mask: u128 = if inw >= 128 {
                        u128::MAX
                    } else {
                        (1u128 << inw) - 1
                    };
                    s.push_str(&format!("    let v_{i} = ops[{i}];\n"));
                    if inw < 64 {
                        s.push_str(&format!("    if v_{i} >> {inw} != 0 {{ return None; }}\n"));
                    }
                    if *lo == 0 {
                        s.push_str(&format!("    word |= v_{i} as u128;\n"));
                        s.push_str(&format!(
                            "    if word & {mask:#x} != v_{i} as u128 {{ return None; }}\n"
                        ));
                    } else {
                        s.push_str(&format!("    word |= (v_{i} as u128) << {lo};\n"));
                        // 固定ビットが 1 の位置に 0 を置いた場合は読み戻しで
                        // ずれを検出する（0 を置いた位置はパターン検査が拾う）。
                        s.push_str(&format!(
                            "    if (word >> {lo}) & {mask:#x} != v_{i} as u128 {{ return None; }}\n"
                        ));
                    }
                }
                FieldKind::Parts { parts, zfill } => {
                    s.push_str(&format!("    let v_{i} = ops[{i}];\n"));
                    if *zfill > 0 {
                        let zf: u64 = if *zfill >= 64 {
                            u64::MAX
                        } else {
                            (1u64 << zfill) - 1
                        };
                        s.push_str(&format!("    if v_{i} & {zf:#x} != 0 {{ return None; }}\n"));
                        s.push_str(&format!("    let x_{i} = v_{i} >> {zfill};\n"));
                    } else {
                        s.push_str(&format!("    let x_{i} = v_{i};\n"));
                    }
                    let total: u32 = parts.iter().map(|(h, l)| h - l + 1).sum();
                    if total < 64 {
                        s.push_str(&format!(
                            "    if x_{i} >= {:#x} {{ return None; }}\n",
                            1u64 << total
                        ));
                    }
                    s.push_str(&parts_scatter(
                        parts,
                        &format!("x_{i}"),
                        "word",
                        insn.pattern.len(),
                    ));
                    // 読み戻しの一致検査。`|` の結合が要る多部分
                    // だけ括り、単一部の二重括弧は避ける。
                    let gather = parts_gather(parts, "word", "u64", insn.pattern.len());
                    if gather.contains(" | ") {
                        s.push_str(&format!("    if ({gather}) != x_{i} {{ return None; }}\n"));
                    } else {
                        s.push_str(&format!("    if {gather} != x_{i} {{ return None; }}\n"));
                    }
                }
                FieldKind::Hook { has_encoder } => {
                    if *has_encoder {
                        // フックの逆変換。`encode_field_<名>(word, v)` を
                        // ゲスト側が書く。
                        s.push_str(&format!(
                            "    word = encode_field_{}(word, ops[{i}])?;\n",
                            to_snake(&op.name)
                        ));
                    }
                }
            }
        }
        // `where` をエンコード時にも評価する。
        if !insn.wheres.is_empty() {
            let tag = format!("e_{}", to_snake(&insn.name));
            let (decls, conds) = where_decls_conds(model, insn, &tag);
            for d in decls {
                s.push_str(&format!("    {d}\n"));
            }
            s.push_str(&format!(
                "    if !({}) {{ return None; }}\n",
                conds.join(" && ")
            ));
        }
        // 最後に固定ビットとの一致を見る。
        s.push_str(&format!(
            "    if word & {:#x} != {:#x} {{ return None; }}\n",
            insn.pattern.mask(),
            insn.pattern.bits()
        ));
        s.push_str("    Some(word)\n}\n");
    }
    for mi in map_insns(model) {
        s.push_str(&format!(
            "pub fn encode_{}(ops: &[u64]) -> Option<u128> {{ let _ = ops; None }}\n",
            to_snake(&mi.name)
        ));
    }
    // 命令型からの振り分け。命令がないモデルでは `ops` を使うアームが
    // 出ないので明示的に破棄する。
    s.push_str("pub fn encode(insn: Insn, ops: &[u64]) -> Option<u128> {\n");
    if model.insns.is_empty() {
        s.push_str("    let _ = ops;\n");
    }
    s.push_str("    match insn {\n");
    for insn in &model.insns {
        s.push_str(&format!(
            "        Insn::{} => encode_{}(ops),\n",
            to_ident(&insn.name),
            to_snake(&insn.name)
        ));
    }
    for mi in map_insns(model) {
        s.push_str(&format!(
            "        Insn::{} => encode_{}(ops),\n",
            to_ident(&mi.name),
            to_snake(&mi.name)
        ));
    }
    // 命令がないモデルでは `Bad` だけが残る（gen_insn_type 参照）。
    if model.insns.is_empty() {
        s.push_str("        Insn::Bad => None,\n");
    }
    s.push_str("    }\n}\n");
    // 語から命令のオペランド値を取り出す。`encode` が受ける `ops` と同じ
    // 並び・同じ値域（語外のビットは 0）で返す。`Hook` を含む形式は
    // 取り出せないので空を返す。
    s.push_str("pub fn extract_ops(insn: Insn, word: u128) -> Vec<u64> {\n");
    let mut missing = !map_insns(model).is_empty();
    let mut arms = Vec::new();
    for insn in &model.insns {
        let fmt = formats[insn.format.as_str()];
        let mut pieces = Vec::new();
        let mut hook = false;
        for op in &fmt.operands {
            let f = fields[op.field.as_deref().unwrap_or(op.name.as_str())];
            match &f.kind {
                FieldKind::Bits { hi, lo } => {
                    let w = hi - lo + 1;
                    let mask: u128 = if w >= 128 {
                        u128::MAX
                    } else {
                        (1u128 << w) - 1
                    };
                    if *lo == 0 {
                        pieces.push(format!("(word & {mask:#x}) as u64"));
                    } else {
                        pieces.push(format!("((word >> {lo}) & {mask:#x}) as u64"));
                    }
                }
                FieldKind::Parts { parts, zfill } => {
                    let gather = parts_gather(parts, "word", "u64", u32::MAX);
                    if *zfill > 0 {
                        // 複数部の `|` を結合してからシフトする必要が
                        // ある。単一部（すでに括弧つき）を余分に括ると
                        // clippy::double_parens に触れる。
                        if gather.contains(" | ") {
                            pieces.push(format!("({gather}) << {zfill}"));
                        } else {
                            pieces.push(format!("{gather} << {zfill}"));
                        }
                    } else {
                        pieces.push(gather);
                    }
                }
                FieldKind::Hook { .. } => {
                    hook = true;
                    break;
                }
            }
        }
        if hook {
            missing = true;
            continue;
        }
        arms.push(format!(
            "        Insn::{} => vec![{}],\n",
            to_ident(&insn.name),
            pieces.join(", ")
        ));
    }
    // `word` をどのアームも使わなければ未使用を避ける。
    if arms.is_empty() || arms.iter().all(|a| !a.contains("word")) {
        s.push_str("    let _ = word;\n");
    }
    if arms.is_empty() {
        // アームが一つもない（空モデルの `Bad` のみ、または全命令が
        // `Hook` を持つ）とき `_` だけの match は
        // clippy::match_single_binding に触れるので、フォールバック式を
        // そのまま返す。
        s.push_str("    let _ = insn;\n    vec![]\n}\n");
    } else {
        s.push_str("    match insn {\n");
        for a in arms {
            s.push_str(&a);
        }
        if missing {
            s.push_str("        _ => vec![],\n");
        }
        s.push_str("    }\n}\n");
    }
    // 往復テストの入力表。(命令, ops, 語長, is_rv64, feats)。採取できなかった
    // 命令は ENCODE_SKIPPED に名前を残す。
    s.push_str("pub const ENCODE_ROUNDTRIP: &[(Insn, &[u64], u32, bool, u128)] = &[\n");
    let mut skipped = Vec::new();
    for insn in &model.insns {
        let fmt = formats[insn.format.as_str()];
        let Some((is_rv64, feats)) = satisfy_when(&insn.when, &extra, &model.features) else {
            skipped.push(insn.name.clone());
            continue;
        };
        let cases = sample_ops(insn, fmt, &fields, 2);
        if cases.is_empty() {
            skipped.push(insn.name.clone());
            continue;
        }
        for ops in cases {
            s.push_str(&format!(
                "    (Insn::{}, &{:?}, {}, {}, {:#x}),\n",
                to_ident(&insn.name),
                ops,
                insn.pattern.len(),
                is_rv64,
                feats
            ));
        }
    }
    s.push_str("];\n");
    s.push_str("pub const ENCODE_SKIPPED: &[&str] = &[\n");
    for n in skipped {
        s.push_str(&format!("    {n:?},\n"));
    }
    s.push_str("];\n");
    Ok(s)
}
