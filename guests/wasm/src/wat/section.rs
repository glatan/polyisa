// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! WebAssembly モジュール全体のパス走査とバイナリセクションの組み立てである。

use std::collections::HashMap;

use crate::sexpr::Sx;
use crate::types::{Limits, RefType, TableType};

use super::decl::{
    Mb, decl_head, emit_data, emit_elem, emit_func_def, global_decl_at, import_desc, inline_export,
    inline_import, insert_name, mem_decl_at, name_of, scan_type, str_utf8, table_decl_plain,
};
use super::encoding::{
    emit_bytes, emit_limits, emit_name, emit_section, emit_valtype, idx_of, reftype_of, reftype_sx,
    ulebs,
};
use super::instr::{FnCx, const_expr_bytes, const_seq};
use super::{R, err};

/// モジュールのフィールド列からバイナリを組み立てる。
#[allow(clippy::too_many_lines)]
pub(super) fn build_module(fields: &[Sx]) -> R<Vec<u8>> {
    let mut mb = Mb::default();
    // --- Pass A: 型宣言 ---
    for f in fields {
        if let Some(l) = f.list()
            && l.first().and_then(Sx::atom) == Some("type")
        {
            scan_type(&mut mb, l)?;
        }
    }
    // --- Pass B: 名と指標空間の下見 ---
    // kind: 0=func 1=table 2=mem 3=global
    let mut imp_count = [0u32; 4];
    // 定義指標は無名定義も消費するので、(名前, 定義順位) を記録する。
    let mut def_names: [Vec<(String, u32)>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    let mut def_count = [0u32; 4];
    let mut elem_count = 0u32;
    let mut data_count = 0u32;
    // 最初に現れた定義フィールドの種類。インポートは定義より
    // 先になければならない（"import after {kind}"）。
    let mut first_def: Option<&'static str> = None;
    for f in fields {
        let Some(l) = f.list() else {
            // 裸アトムは `$name` だけが合法（モジュール名）。
            if let Sx::Atom(a) = f
                && !a.starts_with('$')
            {
                return Err(err(&format!("unknown operator {a}")));
            }
            continue;
        };
        let Some(head) = l.first().and_then(Sx::atom) else {
            continue;
        };
        match head {
            "import" => {
                if let Some(k) = first_def {
                    return Err(err(&format!("import after {k}")));
                }
                if let Some(Sx::List(d)) = l.get(3) {
                    let kind = match d.first().and_then(Sx::atom) {
                        Some("func") => 0,
                        Some("table") => 1,
                        Some("memory") => 2,
                        Some("global") => 3,
                        _ => continue,
                    };
                    if let Some(n) = name_of(d, 1) {
                        let (names, kw) = match kind {
                            0 => (&mut mb.func_names, "func"),
                            1 => (&mut mb.table_names, "table"),
                            2 => (&mut mb.mem_names, "memory"),
                            _ => (&mut mb.global_names, "global"),
                        };
                        insert_name(names, n, imp_count[kind], kw)?;
                    }
                    imp_count[kind] += 1;
                }
            }
            "func" | "table" | "memory" | "global" => {
                let kind = match head {
                    "func" => 0,
                    "table" => 1,
                    "memory" => 2,
                    _ => 3,
                };
                let (_, _, imp, _) = decl_head(l, 1)?;
                if imp.is_some() {
                    if let Some(k) = first_def {
                        return Err(err(&format!("import after {k}")));
                    }
                    if let Some(n) = name_of(l, 1) {
                        let (names, kw) = match kind {
                            0 => (&mut mb.func_names, "func"),
                            1 => (&mut mb.table_names, "table"),
                            2 => (&mut mb.mem_names, "memory"),
                            _ => (&mut mb.global_names, "global"),
                        };
                        insert_name(names, n, imp_count[kind], kw)?;
                    }
                    imp_count[kind] += 1;
                } else {
                    if first_def.is_none() {
                        first_def = Some(match head {
                            "func" => "function",
                            "table" => "table",
                            "memory" => "memory",
                            _ => "global",
                        });
                    }
                    if let Some(n) = name_of(l, 1) {
                        def_names[kind].push((n, def_count[kind]));
                    }
                    def_count[kind] += 1;
                    // 糖衣: (table .. (elem ..)) / (memory .. (data ..)) は
                    // 暗黙のセグメントを1個生やすので指標を進める。
                    let sugar_head = if kind == 1 { "elem" } else { "data" };
                    if kind != 0
                        && l.iter().any(|it| {
                            it.list().and_then(|x| x.first()).and_then(Sx::atom) == Some(sugar_head)
                        })
                    {
                        if kind == 1 {
                            elem_count += 1;
                        } else if kind == 2 {
                            data_count += 1;
                        }
                    }
                }
            }
            "elem" => {
                if let Some(n) = name_of(l, 1) {
                    insert_name(&mut mb.elem_names, n, elem_count, "elem segment")?;
                }
                elem_count += 1;
            }
            "data" => {
                if let Some(n) = name_of(l, 1) {
                    insert_name(&mut mb.data_names, n, data_count, "data segment")?;
                }
                data_count += 1;
            }
            _ => {}
        }
    }
    // 定義側の名を確定する（import 数 + 定義順）。
    for (n, j) in &def_names[0] {
        insert_name(&mut mb.func_names, n.clone(), imp_count[0] + j, "func")?;
    }
    for (n, j) in &def_names[1] {
        insert_name(&mut mb.table_names, n.clone(), imp_count[1] + j, "table")?;
    }
    for (n, j) in &def_names[2] {
        insert_name(&mut mb.mem_names, n.clone(), imp_count[2] + j, "memory")?;
    }
    for (n, j) in &def_names[3] {
        insert_name(&mut mb.global_names, n.clone(), imp_count[3] + j, "global")?;
    }
    // --- Pass C: フィールド出力 ---
    for f in fields {
        let Some(l) = f.list() else { continue };
        let Some(head) = l.first().and_then(Sx::atom) else {
            continue;
        };
        match head {
            "type" => {}
            "import" => {
                let m = str_utf8(l.get(1))?;
                let n = str_utf8(l.get(2))?;
                let Some(Sx::List(d)) = l.get(3) else {
                    return Err(err("malformed import"));
                };
                // 記述子の後の余分な項は文法エラー。
                if l.len() > 4 {
                    return Err(err("unexpected token"));
                }
                let Some((kind, bytes, _name)) = import_desc(&mut mb, d, 0)? else {
                    // 範囲外の種別（tag 等）はインポート自体を落とす。
                    continue;
                };
                mb.imports.push((m, n, kind, bytes));
            }
            "func" => {
                let (_, exports, imp, i) = decl_head(l, 1)?;
                if let Some(pos) = imp {
                    let il = l[pos].list().unwrap();
                    let (m, n) = inline_import(il)?.unwrap();
                    let mut k = i;
                    let t = mb.type_use(l, &mut k)?;
                    let mut b = Vec::new();
                    ulebs(&mut b, u64::from(t));
                    let fidx = mb.imports.iter().filter(|x| x.2 == 0).count() as u32;
                    for pos2 in exports {
                        let en = inline_export(l[pos2].list().unwrap())?.unwrap();
                        mb.exports.push((en, 0, fidx));
                    }
                    mb.imports.push((m, n, 0x00, b));
                } else {
                    let fidx = imp_count[0] + mb.funcs.len() as u32;
                    for pos in exports {
                        let en = inline_export(l[pos].list().unwrap())?.unwrap();
                        mb.exports.push((en, 0, fidx));
                    }
                    emit_func_def(&mut mb, l, i)?;
                }
            }
            "table" => {
                let (_, exports, imp, i) = decl_head(l, 1)?;
                if let Some(pos) = imp {
                    let il = l[pos].list().unwrap();
                    let (m, n) = inline_import(il)?.unwrap();
                    let (tt, nn, _, _) = table_decl_plain(l, i)?;
                    let mut b = Vec::new();
                    if nn {
                        b.push(0x64);
                    }
                    b.push(tt.et.code());
                    emit_limits(&mut b, &tt.lim);
                    let tidx = mb.imports.iter().filter(|x| x.2 == 1).count() as u32;
                    for pos2 in exports {
                        let en = inline_export(l[pos2].list().unwrap())?.unwrap();
                        mb.exports.push((en, 1, tidx));
                    }
                    mb.imports.push((m, n, 0x01, b));
                    continue;
                }
                // (table $n? rt (elem ...)) の糖衣判定。
                let mut j = i;
                let mut et = RefType::Func;
                if let Some(Sx::Atom(a)) = l.get(j)
                    && reftype_of(a).is_some()
                {
                    et = reftype_of(a).unwrap();
                    j += 1;
                }
                let tidx = imp_count[1] + mb.tables.len() as u32;
                for pos in exports {
                    let en = inline_export(l[pos].list().unwrap())?.unwrap();
                    mb.exports.push((en, 1, tidx));
                }
                if let Some(Sx::List(el)) = l.get(j)
                    && el.first().and_then(Sx::atom) == Some("elem")
                {
                    // 初期化糖衣：limits = n..n、active elem seg 添付。
                    // 要素を数えて limits を作る。
                    let mut items = Vec::new();
                    for it in &el[1..] {
                        items.push(it.clone());
                    }
                    // active table 0 offset 0 として作り、table を差し替える。
                    // 先頭が elemkind/参照型でなければテーブルの要素型を補う。
                    let mut wrapped = vec![
                        Sx::Atom("elem".into()),
                        Sx::List(vec![
                            Sx::Atom("offset".into()),
                            Sx::List(vec![Sx::Atom("i32.const".into()), Sx::Atom("0".into())]),
                        ]),
                    ];
                    let has_kind = items
                        .first()
                        .is_some_and(|it| it.atom() == Some("func") || reftype_sx(it).is_some());
                    if !has_kind {
                        wrapped.push(match et {
                            RefType::Func => Sx::Atom("funcref".into()),
                            RefType::Extern => Sx::Atom("externref".into()),
                            RefType::Idx(_) => {
                                return Err(err("unsupported heap type index"));
                            }
                        });
                    }
                    wrapped.extend(items);
                    emit_elem(&mut mb, &wrapped, 1)?;
                    let last = mb.elems.last_mut().unwrap();
                    // table 指標をこのテーブルに差し替える（offset=0 の flag 4/0 を flag 6/2 へ）。
                    last.table = tidx;
                    last.flag = match last.flag {
                        0 => 2,
                        4 => 6,
                        x => x,
                    };
                    let n = last.funcs.len().max(last.exprs.len()) as u32;
                    mb.tables.push(TableType {
                        et,
                        lim: Limits {
                            min: n,
                            max: Some(n),
                        },
                    });
                    mb.table_inits.push(None);
                    mb.table_nonnull.push(false);
                    continue;
                }
                let (tt, nn, _, i2) = table_decl_plain(l, i)?;
                // `(table limits rt (expr))`: 2.0 の初期化式つき形。
                if l.len() == i2 + 1
                    && l[i2].list().is_some()
                    && l[i2].list().unwrap().first().and_then(Sx::atom) != Some("elem")
                {
                    let mut cx = FnCx {
                        mb: &mut mb,
                        locals: HashMap::new(),
                        labels: Vec::new(),
                    };
                    let e = const_expr_bytes(&mut cx, &l[i2])?;
                    mb.tables.push(tt);
                    mb.table_inits.push(Some(e));
                    mb.table_nonnull.push(nn);
                    continue;
                }
                // 末尾に要素を書く形: (table n rt e*) → n 個の active elem。
                if i2 < l.len() {
                    let tidx2 = imp_count[1] + mb.tables.len() as u32;
                    let mut wrapped = vec![
                        Sx::Atom("elem".into()),
                        Sx::List(vec![
                            Sx::Atom("offset".into()),
                            Sx::List(vec![Sx::Atom("i32.const".into()), Sx::Atom("0".into())]),
                        ]),
                    ];
                    let has_kind = l[i2..]
                        .first()
                        .is_some_and(|it| it.atom() == Some("func") || reftype_sx(it).is_some());
                    if !has_kind {
                        wrapped.push(match tt.et {
                            RefType::Func => Sx::Atom("funcref".into()),
                            RefType::Extern => Sx::Atom("externref".into()),
                            RefType::Idx(_) => {
                                return Err(err("unsupported heap type index"));
                            }
                        });
                    }
                    wrapped.extend(l[i2..].iter().cloned());
                    emit_elem(&mut mb, &wrapped, 1)?;
                    let last = mb.elems.last_mut().unwrap();
                    last.table = tidx2;
                    last.flag = match last.flag {
                        0 => 2,
                        4 => 6,
                        x => x,
                    };
                    let n = last.funcs.len().max(last.exprs.len()) as u32;
                    mb.tables.push(TableType {
                        et: tt.et,
                        lim: Limits {
                            min: n,
                            max: Some(n),
                        },
                    });
                    mb.table_inits.push(None);
                    mb.table_nonnull.push(nn);
                    continue;
                }
                mb.tables.push(tt);
                mb.table_inits.push(None);
                mb.table_nonnull.push(nn);
            }
            "memory" => {
                let (_, exports, imp, i) = decl_head(l, 1)?;
                if let Some(pos) = imp {
                    let il = l[pos].list().unwrap();
                    let (m, n) = inline_import(il)?.unwrap();
                    let (lim, _, _) = mem_decl_at(l, i)?;
                    let mut b = Vec::new();
                    emit_limits(&mut b, &lim);
                    let midx = mb.imports.iter().filter(|x| x.2 == 2).count() as u32;
                    for pos2 in exports {
                        let en = inline_export(l[pos2].list().unwrap())?.unwrap();
                        mb.exports.push((en, 2, midx));
                    }
                    mb.imports.push((m, n, 0x02, b));
                    continue;
                }
                let midx = imp_count[2] + mb.mems.len() as u32;
                for pos in exports {
                    let en = inline_export(l[pos].list().unwrap())?.unwrap();
                    mb.exports.push((en, 2, midx));
                }
                // (memory (data "...")) 糖衣。
                if let Some(Sx::List(d)) = l.get(i)
                    && d.first().and_then(Sx::atom) == Some("data")
                {
                    let mut bytes = Vec::new();
                    for it in &d[1..] {
                        if let Sx::Str(s) = it {
                            bytes.extend_from_slice(s);
                        }
                    }
                    let pages = bytes.len().div_ceil(65536) as u32;
                    mb.mems.push(Limits {
                        min: pages,
                        max: Some(pages),
                    });
                    // active data seg at offset 0, mem = midx
                    let mut seg = Vec::new();
                    ulebs(&mut seg, 2);
                    ulebs(&mut seg, u64::from(midx));
                    seg.extend_from_slice(&[0x41, 0x00, 0x0b]); // i32.const 0
                    emit_bytes(&mut seg, &bytes);
                    mb.datas.push(seg);
                    continue;
                }
                let (lim, _, _) = mem_decl_at(l, i)?;
                mb.mems.push(lim);
            }
            "global" => {
                let (_, exports, imp, i) = decl_head(l, 1)?;
                if let Some(pos) = imp {
                    let il = l[pos].list().unwrap();
                    let (m, n) = inline_import(il)?.unwrap();
                    let (gt, _, j) = global_decl_at(l, i)?;
                    let _ = j;
                    let mut b = Vec::new();
                    emit_valtype(&mut b, gt.vt);
                    b.push(u8::from(gt.mutable));
                    let gidx = mb.imports.iter().filter(|x| x.2 == 3).count() as u32;
                    for pos2 in exports {
                        let en = inline_export(l[pos2].list().unwrap())?.unwrap();
                        mb.exports.push((en, 3, gidx));
                    }
                    mb.imports.push((m, n, 0x03, b));
                    continue;
                }
                let (gt, _, j) = global_decl_at(l, i)?;
                let gidx = imp_count[3] + mb.globals.len() as u32;
                for pos in exports {
                    let en = inline_export(l[pos].list().unwrap())?.unwrap();
                    mb.exports.push((en, 3, gidx));
                }
                // 初期化式：`expr ::= instr*` なので畳み形とフラット形を
                // 混在して受け付ける（複数式は検証で type mismatch になる）。
                let mut init = Vec::new();
                {
                    let mut cx = FnCx {
                        mb: &mut mb,
                        locals: HashMap::new(),
                        labels: Vec::new(),
                    };
                    const_seq(&mut cx, &l[j..], &mut init)?;
                }
                init.push(0x0b);
                mb.globals.push((gt, init));
            }
            "export" => {
                let Some(Sx::List(d)) = l.get(2) else {
                    return Err(err("malformed export"));
                };
                let (kind, space) = match d.first().and_then(Sx::atom) {
                    Some("func") => (0u8, &mb.func_names),
                    Some("table") => (1, &mb.table_names),
                    Some("memory") => (2, &mb.mem_names),
                    Some("global") => (3, &mb.global_names),
                    // 範囲外の種別（tag 等）のエクスポートは落とす。
                    _ => continue,
                };
                let idx = idx_of(
                    d.get(1).ok_or_else(|| err("malformed export"))?,
                    space,
                    match kind {
                        0 => "function",
                        1 => "table",
                        2 => "memory",
                        _ => "global",
                    },
                )?;
                mb.exports.push((str_utf8(l.get(1))?, kind, idx));
            }
            "start" => {
                if mb.start.is_some() {
                    return Err(err("multiple start sections"));
                }
                let f = idx_of(
                    l.get(1).ok_or_else(|| err("malformed start"))?,
                    &mb.func_names,
                    "function",
                )?;
                mb.start = Some(f);
            }
            "elem" => {
                let i = if name_of(l, 1).is_some() { 2 } else { 1 };
                emit_elem(&mut mb, l, i)?;
            }
            "data" => {
                let i = if name_of(l, 1).is_some() { 2 } else { 1 };
                emit_data(&mut mb, l, i, None)?;
            }
            other => {
                return Err(err(&format!("unknown operator {other}")));
            }
        }
    }
    // --- セクション組み立て ---
    let mut out = Vec::new();
    out.extend_from_slice(b"\0asm");
    out.extend_from_slice(&[1, 0, 0, 0]);
    if !mb.types.is_empty() {
        let mut p = Vec::new();
        ulebs(&mut p, mb.types.len() as u64);
        for ft in &mb.types {
            p.push(0x60);
            ulebs(&mut p, ft.params.len() as u64);
            for t in &ft.params {
                emit_valtype(&mut p, *t);
            }
            ulebs(&mut p, ft.results.len() as u64);
            for t in &ft.results {
                emit_valtype(&mut p, *t);
            }
        }
        emit_section(&mut out, 1, &p);
    }
    if !mb.imports.is_empty() {
        let mut p = Vec::new();
        ulebs(&mut p, mb.imports.len() as u64);
        for (m, n, kind, desc) in &mb.imports {
            emit_name(&mut p, m);
            emit_name(&mut p, n);
            p.push(*kind);
            p.extend_from_slice(desc);
        }
        emit_section(&mut out, 2, &p);
    }
    if !mb.funcs.is_empty() {
        let mut p = Vec::new();
        ulebs(&mut p, mb.funcs.len() as u64);
        for t in &mb.funcs {
            ulebs(&mut p, u64::from(*t));
        }
        emit_section(&mut out, 3, &p);
    }
    if !mb.tables.is_empty() {
        let mut p = Vec::new();
        ulebs(&mut p, mb.tables.len() as u64);
        for ((t, init), nn) in mb.tables.iter().zip(&mb.table_inits).zip(&mb.table_nonnull) {
            if init.is_some() {
                p.push(0x40);
                p.push(0x00);
            }
            // `(ref ht)` は `0x64` + ヒープ型、`(ref null ht)` は `0x63`。
            if *nn {
                p.push(0x64);
            }
            p.push(t.et.code());
            emit_limits(&mut p, &t.lim);
            if let Some(e) = init {
                p.extend_from_slice(e);
            }
        }
        emit_section(&mut out, 4, &p);
    }
    if !mb.mems.is_empty() {
        let mut p = Vec::new();
        ulebs(&mut p, mb.mems.len() as u64);
        for lim in &mb.mems {
            emit_limits(&mut p, lim);
        }
        emit_section(&mut out, 5, &p);
    }
    if !mb.globals.is_empty() {
        let mut p = Vec::new();
        ulebs(&mut p, mb.globals.len() as u64);
        for (gt, init) in &mb.globals {
            emit_valtype(&mut p, gt.vt);
            p.push(u8::from(gt.mutable));
            p.extend_from_slice(init);
        }
        emit_section(&mut out, 6, &p);
    }
    if !mb.exports.is_empty() {
        let mut p = Vec::new();
        ulebs(&mut p, mb.exports.len() as u64);
        for (n, kind, idx) in &mb.exports {
            emit_name(&mut p, n);
            p.push(*kind);
            ulebs(&mut p, u64::from(*idx));
        }
        emit_section(&mut out, 7, &p);
    }
    if let Some(s) = mb.start {
        let mut p = Vec::new();
        ulebs(&mut p, u64::from(s));
        emit_section(&mut out, 8, &p);
    }
    if !mb.elems.is_empty() {
        let mut p = Vec::new();
        ulebs(&mut p, mb.elems.len() as u64);
        for e in &mb.elems {
            ulebs(&mut p, u64::from(e.flag));
            match e.flag {
                0 => {
                    p.extend_from_slice(e.offset.as_ref().unwrap());
                    ulebs(&mut p, e.funcs.len() as u64);
                    for f in &e.funcs {
                        ulebs(&mut p, u64::from(*f));
                    }
                }
                1 | 3 => {
                    p.push(0x00);
                    ulebs(&mut p, e.funcs.len() as u64);
                    for f in &e.funcs {
                        ulebs(&mut p, u64::from(*f));
                    }
                }
                2 => {
                    ulebs(&mut p, u64::from(e.table));
                    p.extend_from_slice(e.offset.as_ref().unwrap());
                    p.push(0x00);
                    ulebs(&mut p, e.funcs.len() as u64);
                    for f in &e.funcs {
                        ulebs(&mut p, u64::from(*f));
                    }
                }
                4 => {
                    p.extend_from_slice(e.offset.as_ref().unwrap());
                    ulebs(&mut p, e.exprs.len() as u64);
                    for x in &e.exprs {
                        p.extend_from_slice(x);
                    }
                }
                5 => {
                    if e.nonnull {
                        p.push(0x64);
                    }
                    p.push(e.kind.code());
                    ulebs(&mut p, e.exprs.len() as u64);
                    for x in &e.exprs {
                        p.extend_from_slice(x);
                    }
                }
                6 => {
                    ulebs(&mut p, u64::from(e.table));
                    p.extend_from_slice(e.offset.as_ref().unwrap());
                    if e.nonnull {
                        p.push(0x64);
                    }
                    p.push(e.kind.code());
                    ulebs(&mut p, e.exprs.len() as u64);
                    for x in &e.exprs {
                        p.extend_from_slice(x);
                    }
                }
                7 => {
                    if e.nonnull {
                        p.push(0x64);
                    }
                    p.push(e.kind.code());
                    ulebs(&mut p, e.exprs.len() as u64);
                    for x in &e.exprs {
                        p.extend_from_slice(x);
                    }
                }
                _ => unreachable!(),
            }
        }
        emit_section(&mut out, 9, &p);
    }
    // data count：data があれば必須。memory.init/data.drop 用にも出す。
    let has_bulk = mb
        .codes
        .iter()
        .any(|c| c.windows(2).any(|w| w == [0xfc, 0x08] || w == [0xfc, 0x09]));
    if !mb.datas.is_empty() || has_bulk {
        let mut p = Vec::new();
        ulebs(&mut p, mb.datas.len() as u64);
        emit_section(&mut out, 12, &p);
    }
    if !mb.codes.is_empty() {
        let mut p = Vec::new();
        ulebs(&mut p, mb.codes.len() as u64);
        for c in &mb.codes {
            p.extend_from_slice(c);
        }
        emit_section(&mut out, 10, &p);
    }
    if !mb.datas.is_empty() {
        let mut p = Vec::new();
        ulebs(&mut p, mb.datas.len() as u64);
        for d in &mb.datas {
            p.extend_from_slice(d);
        }
        emit_section(&mut out, 11, &p);
    }
    Ok(out)
}
