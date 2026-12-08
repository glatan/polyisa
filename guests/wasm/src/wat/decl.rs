// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! WebAssembly モジュール宣言（関数・テーブル・メモリ・大域変数・要素・データ）の解釈である。

use std::collections::HashMap;

use crate::sexpr::Sx;
use crate::types::{FuncType, GlobalType, Limits, RefType, TableType, ValType};

use super::encoding::{
    emit_bytes, emit_limits, emit_valtype, idx_of, parse_int_signed, reftype_of, reftype_sx_nn,
    ulebs, valtype_sx,
};
use super::instr::{Cur, FnCx, const_expr_bytes, emit_seq, offset_expr_bytes};
use super::{R, err};

/// エレメント1件（flags の値と残りの組み立て方）。
pub(super) struct ElemParts {
    pub(super) flag: u32,
    /// offset 式のバイト列（active のとき）。
    pub(super) offset: Option<Vec<u8>>,
    pub(super) table: u32,
    /// `elemkind` バイトまたは reftype バイト。
    pub(super) kind: RefType,
    /// 要素型が non-null（`(ref ht)`）か。flags 5–7 の reftype を `0x64` 形で出す。
    pub(super) nonnull: bool,
    /// funcidx 列（flags 0–3）か式列（flags 4–7）。
    pub(super) funcs: Vec<u32>,
    pub(super) exprs: Vec<Vec<u8>>,
}

#[derive(Default)]
pub(super) struct Mb {
    pub(super) types: Vec<FuncType>,
    pub(super) type_names: HashMap<String, u32>,
    pub(super) func_names: HashMap<String, u32>,
    pub(super) table_names: HashMap<String, u32>,
    pub(super) mem_names: HashMap<String, u32>,
    pub(super) global_names: HashMap<String, u32>,
    pub(super) elem_names: HashMap<String, u32>,
    pub(super) data_names: HashMap<String, u32>,
    pub(super) imports: Vec<(String, String, u8, Vec<u8>)>,
    pub(super) funcs: Vec<u32>,
    pub(super) codes: Vec<Vec<u8>>,
    pub(super) tables: Vec<TableType>,
    /// `tables` と同じ長さ。2.0 の初期化式（`0x40 0x00` 形）の生バイト。
    pub(super) table_inits: Vec<Option<Vec<u8>>>,
    /// `tables` と同じ長さ。要素型が non-null（`(ref ht)`）か。
    pub(super) table_nonnull: Vec<bool>,
    pub(super) mems: Vec<Limits>,
    pub(super) globals: Vec<(GlobalType, Vec<u8>)>,
    pub(super) elems: Vec<ElemParts>,
    pub(super) datas: Vec<Vec<u8>>,
    pub(super) exports: Vec<(String, u8, u32)>,
    pub(super) start: Option<u32>,
}

impl Mb {
    /// `typeuse` を解決して型指標を返す。`items[*i..]` から
    /// `(type)`/`(param)`/`(result)` の並びを消費する。
    /// 戻り値は解決した typeidx。
    pub(super) fn type_use(&mut self, items: &[Sx], i: &mut usize) -> R<u32> {
        let mut named: Option<u32> = None;
        let mut params: Vec<ValType> = Vec::new();
        let mut results: Vec<ValType> = Vec::new();
        while *i < items.len() {
            let Some(l) = items[*i].list() else { break };
            match l.first().and_then(Sx::atom) {
                Some("type") => {
                    // `(type)` は typeuse の先頭に1つだけ。
                    if named.is_some() || !params.is_empty() || !results.is_empty() {
                        return Err(err("unexpected token"));
                    }
                    named = Some(idx_of(&l[1], &self.type_names, "type")?);
                    *i += 1;
                }
                Some("param") => {
                    if !results.is_empty() {
                        return Err(err("unexpected token"));
                    }
                    for p in &l[1..] {
                        if p.atom().is_some_and(|a| a.starts_with('$')) {
                            continue;
                        }
                        params.push(valtype_sx(p).ok_or_else(|| err("malformed value type"))?);
                    }
                    *i += 1;
                }
                Some("result") => {
                    for p in &l[1..] {
                        results.push(valtype_sx(p).ok_or_else(|| err("malformed value type"))?);
                    }
                    *i += 1;
                }
                _ => break,
            }
        }
        if let Some(t) = named {
            if params.is_empty() && results.is_empty() {
                return Ok(t);
            }
            let ft = self
                .types
                .get(t as usize)
                .ok_or_else(|| err("unknown type"))?;
            if ft.params == params && ft.results == results {
                return Ok(t);
            }
            return Err(err("inline function type"));
        }
        let ft = FuncType { params, results };
        if let Some(pos) = self.types.iter().position(|t| *t == ft) {
            return Ok(pos as u32);
        }
        self.types.push(ft);
        Ok(self.types.len() as u32 - 1)
    }
}

/// 名フィールドは UTF-8 でなければならない（assert_malformed 対象）。
pub(super) fn str_utf8(sx: Option<&Sx>) -> R<String> {
    let b = sx
        .and_then(Sx::string)
        .ok_or_else(|| err("malformed name"))?;
    String::from_utf8(b.to_vec()).map_err(|_| err("malformed UTF-8 encoding"))
}

/// `l` が `(import "m" "n")` なら (m,n) を返す。
pub(super) fn inline_import(l: &[Sx]) -> R<Option<(String, String)>> {
    if l.first().and_then(Sx::atom) != Some("import") {
        return Ok(None);
    }
    // `(import "m" "n" extra ...)` の余分な項は文法エラー。
    if l.len() != 3 {
        return Err(err("malformed import"));
    }
    let m = str_utf8(l.get(1))?;
    let n = str_utf8(l.get(2))?;
    Ok(Some((m, n)))
}

/// `l` が `(export "n")` なら名前を返す。
pub(super) fn inline_export(l: &[Sx]) -> R<Option<String>> {
    if l.first().and_then(Sx::atom) != Some("export") {
        return Ok(None);
    }
    Ok(Some(str_utf8(l.get(1))?))
}

/// `import_desc` の戻りの部品（kind バイト、descriptor バイト列、$名）。
pub(super) type ImportDescParts = (u8, Vec<u8>, Option<String>);

/// インポート記述 `(func|table|memory|global ...)` を解釈し登録する。
/// 未知の種別（`tag` など段階 12 範囲外の提案）は `None` を返し、
/// 呼び出し側はそのインポートを落とす。
pub(super) fn import_desc(mb: &mut Mb, l: &[Sx], i: usize) -> R<Option<ImportDescParts>> {
    let kind = l.first().and_then(Sx::atom).unwrap_or("");
    match kind {
        "func" => {
            let mut name = None;
            let mut j = 1;
            if let Some(Sx::Atom(a)) = l.get(1)
                && a.starts_with('$')
            {
                name = Some(a.clone());
                j = 2;
            }
            let mut k = j;
            let t = mb.type_use(l, &mut k)?;
            let mut b = Vec::new();
            ulebs(&mut b, u64::from(t));
            let _ = i;
            Ok(Some((0x00, b, name)))
        }
        "table" => {
            let (tt, nn, name, j) = table_decl(mb, l)?;
            let _ = j;
            let mut b = Vec::new();
            if nn {
                b.push(0x64);
            }
            b.push(tt.et.code());
            emit_limits(&mut b, &tt.lim);
            Ok(Some((0x01, b, name)))
        }
        "memory" => {
            let (lim, name, _j) = mem_decl(l)?;
            let mut b = Vec::new();
            emit_limits(&mut b, &lim);
            Ok(Some((0x02, b, name)))
        }
        "global" => {
            let (gt, name, _j) = global_decl(l)?;
            let mut b = Vec::new();
            emit_valtype(&mut b, gt.vt);
            b.push(u8::from(gt.mutable));
            Ok(Some((0x03, b, name)))
        }
        _ => Ok(None),
    }
}

/// `(table $n? limits et)` の宣言部分（plain 形）。
/// 戻りは (型, non-null か, $名, 消費位置)。
pub(super) fn table_decl_plain(l: &[Sx], i0: usize) -> R<(TableType, bool, Option<String>, usize)> {
    let mut i = i0;
    let mut name = None;
    if let Some(Sx::Atom(a)) = l.get(i)
        && a.starts_with('$')
    {
        name = Some(a.clone());
        i += 1;
    }
    let Some(Sx::Atom(min_a)) = l.get(i) else {
        return Err(err("malformed table"));
    };
    let min =
        u32::try_from(parse_int_signed(min_a)?).map_err(|_| err("table size exceeds limit"))?;
    i += 1;
    let mut max = None;
    if let Some(Sx::Atom(a)) = l.get(i)
        && !a.starts_with('$')
        && reftype_of(a).is_none()
    {
        max =
            Some(u32::try_from(parse_int_signed(a)?).map_err(|_| err("table size exceeds limit"))?);
        i += 1;
    }
    let (et, nn) = match l.get(i) {
        Some(sx) => reftype_sx_nn(sx).ok_or_else(|| err("malformed reference type"))?,
        None => (RefType::Func, false),
    };
    Ok((
        TableType {
            et,
            lim: Limits { min, max },
        },
        nn,
        name,
        i + 1,
    ))
}

/// `(table $n? ...)` の互換名（`import_desc` から呼ばれる）。
fn table_decl(mb: &mut Mb, l: &[Sx]) -> R<(TableType, bool, Option<String>, usize)> {
    let _ = mb;
    table_decl_plain(l, 1)
}

/// `(memory $n? ...)` の宣言部分。戻りは (limits, $名, 消費位置)。
fn mem_decl(l: &[Sx]) -> R<(Limits, Option<String>, usize)> {
    let mut i = 1;
    let mut name = None;
    if let Some(Sx::Atom(a)) = l.get(1)
        && a.starts_with('$')
    {
        name = Some(a.clone());
        i = 2;
    }
    let Some(Sx::Atom(min_a)) = l.get(i) else {
        return Err(err("malformed memory"));
    };
    let min =
        u32::try_from(parse_int_signed(min_a)?).map_err(|_| err("memory size exceeds limit"))?;
    i += 1;
    let mut max = None;
    if let Some(Sx::Atom(a)) = l.get(i) {
        max = Some(
            u32::try_from(parse_int_signed(a)?).map_err(|_| err("memory size exceeds limit"))?,
        );
        i += 1;
    }
    Ok((Limits { min, max }, name, i))
}

/// `(global $n? ...)` の型部分。戻りは (GlobalType, $名, 消費位置)。
fn global_decl(l: &[Sx]) -> R<(GlobalType, Option<String>, usize)> {
    let mut i = 1;
    let mut name = None;
    if let Some(Sx::Atom(a)) = l.get(1)
        && a.starts_with('$')
    {
        name = Some(a.clone());
        i = 2;
    }
    match l.get(i) {
        Some(Sx::List(inner)) if inner.first().and_then(Sx::atom) == Some("mut") => {
            let vt = inner
                .get(1)
                .and_then(valtype_sx)
                .ok_or_else(|| err("malformed value type"))?;
            Ok((GlobalType { vt, mutable: true }, name, i + 1))
        }
        Some(sx) if valtype_sx(sx).is_some() => Ok((
            GlobalType {
                vt: valtype_sx(sx).unwrap(),
                mutable: false,
            },
            name,
            i + 1,
        )),
        // 型位置の不明なアトム（例: 旧式の `anyfunc`）は
        // `unknown operator` を期待される。
        Some(Sx::Atom(a)) => Err(err(&format!("unknown operator {a}"))),
        _ => Err(err("malformed global")),
    }
}

/// func 型宣言 `(func (param ..)* (result ..)*)` → FuncType。
fn functype_from_decl(l: &[Sx]) -> R<FuncType> {
    let mut params = Vec::new();
    let mut results = Vec::new();
    let mut saw_result = false;
    for it in l {
        let Some(inner) = it.list() else {
            return Err(err("unexpected token"));
        };
        match inner.first().and_then(Sx::atom) {
            Some("param") => {
                // param は result より先に来なければならない。
                if saw_result {
                    return Err(err("unexpected token"));
                }
                for p in &inner[1..] {
                    if p.atom().is_some_and(|a| a.starts_with('$')) {
                        continue;
                    }
                    params.push(valtype_sx(p).ok_or_else(|| err("malformed value type"))?);
                }
            }
            Some("result") => {
                saw_result = true;
                for p in &inner[1..] {
                    // result は名前を取れない。
                    if p.atom().is_some_and(|a| a.starts_with('$')) {
                        return Err(err("unexpected token"));
                    }
                    results.push(valtype_sx(p).ok_or_else(|| err("malformed value type"))?);
                }
            }
            _ => return Err(err("unexpected token")),
        }
    }
    Ok(FuncType { params, results })
}

/// `decl_head` の戻り（$名、export 位置列、import 位置、次位置）。
pub(super) type DeclHead = (Option<String>, Vec<usize>, Option<usize>, usize);

/// decl の中から `$名`・inline export・inline import を拾う。
/// 戻りは (name, export位置列, import位置, 次位置)。
pub(super) fn decl_head(items: &[Sx], i0: usize) -> R<DeclHead> {
    let mut i = i0;
    let mut name = None;
    if let Some(Sx::Atom(a)) = items.get(i)
        && a.starts_with('$')
    {
        name = Some(a.clone());
        i += 1;
    }
    let mut exports = Vec::new();
    while let Some(l) = items.get(i).and_then(Sx::list) {
        if l.first().and_then(Sx::atom) == Some("export") {
            str_utf8(l.get(1))?;
            exports.push(i);
            i += 1;
        } else {
            break;
        }
    }
    let mut import = None;
    if let Some(l) = items.get(i).and_then(Sx::list)
        && l.first().and_then(Sx::atom) == Some("import")
    {
        str_utf8(l.get(1))?;
        str_utf8(l.get(2))?;
        import = Some(i);
        i += 1;
    }
    Ok((name, exports, import, i))
}

/// 定義関数の本体を出力し、`mb.funcs`/`mb.codes` に追加する。
/// `items` は `(func ...)` の中身（head を含む）、`i0` は typeuse の開始位置。
pub(super) fn emit_func_def(mb: &mut Mb, items: &[Sx], i0: usize) -> R<()> {
    let tu_start = i0;
    let mut i = i0;
    let ty = mb.type_use(items, &mut i)?;
    let fty = mb
        .types
        .get(ty as usize)
        .ok_or_else(|| err("unknown type"))?
        .clone();
    mb.funcs.push(ty);
    // パラメータ名：type_use が消費した範囲の (param $n t) をなめる。
    let mut locals_map: HashMap<String, u32> = HashMap::new();
    {
        let mut pidx = 0u32;
        for it in &items[tu_start..i] {
            let Some(l) = it.list() else { continue };
            if l.first().and_then(Sx::atom) != Some("param") {
                continue;
            }
            // 1 つの `(param …)` につき `$名` は先頭の1個までで、
            // そのとき型はちょうど1つ（`(param $x $y t)`・`(param $x)`
            // のような形は文法エラー）。
            let mut name_seen = false;
            let mut types_in = 0usize;
            for p in &l[1..] {
                if let Some(a) = p.atom()
                    && a.starts_with('$')
                {
                    if name_seen || types_in > 0 {
                        return Err(err("unexpected token"));
                    }
                    name_seen = true;
                    if locals_map.insert(a.to_string(), pidx).is_some() {
                        return Err(err("duplicate local"));
                    }
                } else {
                    types_in += 1;
                    pidx += 1;
                }
            }
            if name_seen && types_in != 1 {
                return Err(err("unexpected token"));
            }
        }
        let _ = fty;
    }
    // 宣言ローカル。
    let mut local_types: Vec<ValType> = Vec::new();
    let mut j = i;
    while j < items.len() {
        let Some(l) = items[j].list() else { break };
        if l.first().and_then(Sx::atom) != Some("local") {
            break;
        }
        // `$名` は先頭の1個までで、そのとき型はちょうど1つ
        // （`(local i32 $l i64)` のような形は文法エラー）。
        let mut name: Option<String> = None;
        let base = local_types.len() as u32;
        for p in &l[1..] {
            if let Some(a) = p.atom()
                && a.starts_with('$')
            {
                if name.is_some() || local_types.len() as u32 != base {
                    return Err(err("unexpected token"));
                }
                name = Some(a.to_string());
                continue;
            }
            local_types.push(valtype_sx(p).ok_or_else(|| err("malformed value type"))?);
        }
        if let Some(n) = name {
            if local_types.len() as u32 - base != 1 {
                return Err(err("unexpected token"));
            }
            let idx = fty.params.len() as u32 + base;
            if locals_map.insert(n, idx).is_some() {
                return Err(err("duplicate local"));
            }
        }
        j += 1;
    }
    // 本体の命令列を出力する。
    let mut body = Vec::new();
    {
        let mut cx = FnCx {
            mb,
            locals: locals_map,
            labels: Vec::new(),
        };
        let mut cur = Cur { items, i: j };
        // 本体末尾の裸の `end`/`else` は文法エラー（残りは捨てない）。
        if emit_seq(&mut cx, &mut cur, &mut body)?.is_some() {
            return Err(err("unexpected end/else"));
        }
        body.push(0x0b);
        // locals 宣言の圧縮表現。
        let mut hdr = Vec::new();
        let mut groups: Vec<(u32, ValType)> = Vec::new();
        for t in &local_types {
            match groups.last_mut() {
                Some((n, t2)) if *t2 == *t => *n += 1,
                _ => groups.push((1, *t)),
            }
        }
        ulebs(&mut hdr, groups.len() as u64);
        for (n, t) in groups {
            ulebs(&mut hdr, u64::from(n));
            emit_valtype(&mut hdr, t);
        }
        let mut fcode = Vec::new();
        fcode.extend_from_slice(&hdr);
        fcode.extend_from_slice(&body);
        let mut entry = Vec::new();
        ulebs(&mut entry, fcode.len() as u64);
        entry.extend_from_slice(&fcode);
        cx.mb.codes.push(entry);
    }
    Ok(())
}

/// `(elem ...)` の中身を ElemParts に解釈する。`i0` は $名の次の位置。
pub(super) fn emit_elem(mb: &mut Mb, items: &[Sx], i0: usize) -> R<()> {
    let mut i = i0;
    let mut mode: u32 = 1; // 1=passive, 2=active, 3=declared の内部表現
    let mut table = 0u32;
    let mut offset_list: Option<&Sx> = None;
    // declare
    if let Some(Sx::Atom(a)) = items.get(i)
        && a == "declare"
    {
        mode = 3;
        i += 1;
    } else if let Some(Sx::List(l)) = items.get(i) {
        match l.first().and_then(Sx::atom) {
            Some("table") => {
                table = idx_of(&l[1], &mb.table_names, "table")?;
                i += 1;
                // 次の List が offset 式。
                if let Some(Sx::List(off)) = items.get(i) {
                    offset_list = Some(&items[i]);
                    let _ = off;
                    i += 1;
                }
                mode = 2;
            }
            Some("offset") => {
                offset_list = Some(&items[i]);
                i += 1;
                mode = 2;
            }
            _ => {
                // 畳み込み式 = offset（table 0 の active）。
                // ただし `(ref ht)` は参照型（elemlist の種別）であり offset ではない。
                if l.first().and_then(Sx::atom) != Some("ref") {
                    offset_list = Some(&items[i]);
                    i += 1;
                    mode = 2;
                }
            }
        }
    }
    // elemlist
    let mut kind = RefType::Func;
    let mut nonnull = false;
    let mut exprs_form = false;
    if let Some(sx) = items.get(i) {
        if sx.atom() == Some("func") {
            i += 1;
        } else if let Some((rt, nn)) = reftype_sx_nn(sx) {
            kind = rt;
            nonnull = nn;
            exprs_form = true;
            i += 1;
        }
    }
    let mut funcs = Vec::new();
    let mut exprs: Vec<Vec<u8>> = Vec::new();
    for it in &items[i..] {
        if exprs_form {
            // `(item ...)` は const_expr_bytes の item 枝が連結するので
            // 剥がさずそのまま渡す（複数式は検証で type mismatch になる）。
            match it {
                // 裸の関数名は (ref.func n) の短縮。
                Sx::Atom(_) => {
                    let f = idx_of(it, &mb.func_names, "function")?;
                    let mut b = vec![0xd2];
                    ulebs(&mut b, u64::from(f));
                    b.push(0x0b);
                    exprs.push(b);
                }
                Sx::List(_) => {
                    let mut cx = FnCx {
                        mb: &mut *mb,
                        locals: HashMap::new(),
                        labels: Vec::new(),
                    };
                    exprs.push(const_expr_bytes(&mut cx, it)?);
                }
                _ => return Err(err("malformed elem item")),
            }
        } else {
            // funcs 形では `(item X)` の糖衣を剥がす。
            let inner: &Sx = match it {
                Sx::List(l) if l.first().and_then(Sx::atom) == Some("item") => {
                    if l.len() != 2 {
                        return Err(err("malformed elem item"));
                    }
                    l.get(1).ok_or_else(|| err("malformed elem item"))?
                }
                _ => it,
            };
            funcs.push(idx_of(inner, &mb.func_names, "function")?);
        }
    }
    // flags を決める。
    let flag = match (mode, exprs_form, kind) {
        (1, false, _) => 1,
        (3, false, _) => 3,
        (2, false, _) => {
            if table == 0 {
                0
            } else {
                2
            }
        }
        (1, true, _) => 5,
        (3, true, _) => 7,
        (2, true, RefType::Func) => {
            // flag 4 は暗黙の funcref（nullable）形なので、non-null や
            // table != 0 のときは reftype つきの flag 6 を使う。
            if table == 0 && !nonnull { 4 } else { 6 }
        }
        (2, true, _) => 6,
        _ => return Err(err("malformed elem segment")),
    };
    let offset = match offset_list {
        Some(l) => {
            let mut cx = FnCx {
                mb: &mut *mb,
                locals: HashMap::new(),
                labels: Vec::new(),
            };
            Some(offset_expr_bytes(&mut cx, l)?)
        }
        None => None,
    };
    mb.elems.push(ElemParts {
        flag,
        offset,
        table,
        kind,
        nonnull,
        funcs,
        exprs,
    });
    Ok(())
}

/// `(data ...)` の中身をバイト列にする。`i0` は $名の次の位置。
/// `mem_idx` は inline data（memory の elem 糖衣）で使う強制メモリ指標。
pub(super) fn emit_data(mb: &mut Mb, items: &[Sx], i0: usize, mem_idx: Option<u32>) -> R<()> {
    let mut i = i0;
    let mut mem = mem_idx;
    let mut offset_list: Option<&Sx> = None;
    // (memory x) 修飾。
    if let Some(Sx::List(l)) = items.get(i)
        && l.first().and_then(Sx::atom) == Some("memory")
    {
        mem = Some(idx_of(&l[1], &mb.mem_names, "memory")?);
        i += 1;
    }
    // offset 式。
    if let Some(Sx::List(_l)) = items.get(i) {
        offset_list = Some(&items[i]);
        i += 1;
    }
    let mut bytes = Vec::new();
    for it in &items[i..] {
        match it {
            Sx::Str(s) => bytes.extend_from_slice(s),
            _ => return Err(err("malformed data segment")),
        }
    }
    let mut out = Vec::new();
    match (mem, offset_list) {
        (None, None) => {
            ulebs(&mut out, 1);
            emit_bytes(&mut out, &bytes);
        }
        (m, Some(l)) => {
            let mm = m.unwrap_or(0);
            ulebs(&mut out, if mm == 0 { 0 } else { 2 });
            if mm != 0 {
                ulebs(&mut out, u64::from(mm));
            }
            let mut cx = FnCx {
                mb: &mut *mb,
                locals: HashMap::new(),
                labels: Vec::new(),
            };
            out.extend_from_slice(&offset_expr_bytes(&mut cx, l)?);
            emit_bytes(&mut out, &bytes);
        }
        (Some(_), None) => return Err(err("malformed data segment")),
    }
    mb.datas.push(out);
    Ok(())
}

/// `(type $n? (func decl))` を Pass A で登録する。
pub(super) fn scan_type(mb: &mut Mb, l: &[Sx]) -> R<()> {
    let mut i = 1;
    if let Some(Sx::Atom(a)) = l.get(1)
        && a.starts_with('$')
    {
        insert_name(&mut mb.type_names, a.clone(), mb.types.len() as u32, "type")?;
        i = 2;
    }
    let Some(Sx::List(fdecl)) = l.get(i) else {
        return Err(err("malformed type"));
    };
    if fdecl.first().and_then(Sx::atom) != Some("func") {
        return Err(err("malformed type"));
    }
    mb.types.push(functype_from_decl(&fdecl[1..])?);
    Ok(())
}

/// `$名` を拾う（あれば）。
pub(super) fn name_of(items: &[Sx], i0: usize) -> Option<String> {
    match items.get(i0) {
        Some(Sx::Atom(a)) if a.starts_with('$') => Some(a.clone()),
        _ => None,
    }
}

/// 名を指標表に登録する。重複は文法エラー。
pub(super) fn insert_name(
    names: &mut HashMap<String, u32>,
    n: String,
    idx: u32,
    kind: &str,
) -> R<()> {
    if names.insert(n, idx).is_some() {
        return Err(err(&format!("duplicate {kind}")));
    }
    Ok(())
}

/// `(memory $n? min max?)` を指定位置から読む。
pub(super) fn mem_decl_at(l: &[Sx], i0: usize) -> R<(Limits, Option<String>, usize)> {
    let mut i = i0;
    let Some(Sx::Atom(min_a)) = l.get(i) else {
        return Err(err("malformed memory"));
    };
    let min =
        u32::try_from(parse_int_signed(min_a)?).map_err(|_| err("memory size exceeds limit"))?;
    i += 1;
    let mut max = None;
    if let Some(Sx::Atom(a)) = l.get(i) {
        max = Some(
            u32::try_from(parse_int_signed(a)?).map_err(|_| err("memory size exceeds limit"))?,
        );
        i += 1;
    }
    Ok((Limits { min, max }, None, i))
}

/// `(global $n? (mut t)|t)` を指定位置から読む。
pub(super) fn global_decl_at(l: &[Sx], i0: usize) -> R<(GlobalType, Option<String>, usize)> {
    let i = i0;
    match l.get(i) {
        Some(Sx::List(inner)) if inner.first().and_then(Sx::atom) == Some("mut") => {
            let vt = inner
                .get(1)
                .and_then(valtype_sx)
                .ok_or_else(|| err("malformed value type"))?;
            Ok((GlobalType { vt, mutable: true }, None, i + 1))
        }
        Some(sx) if valtype_sx(sx).is_some() => Ok((
            GlobalType {
                vt: valtype_sx(sx).unwrap(),
                mutable: false,
            },
            None,
            i + 1,
        )),
        // 型位置の不明なアトム（例: 旧式の `anyfunc`）は
        // `unknown operator` を期待される。
        Some(Sx::Atom(a)) => Err(err(&format!("unknown operator {a}"))),
        _ => Err(err("malformed global")),
    }
}
