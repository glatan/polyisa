// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! WebAssembly テキスト形式の命令列・畳み込み式・定数式の出力である。

use std::collections::HashMap;

use crate::sexpr::Sx;
use crate::types::{FuncType, RefType, ValType};

use super::decl::Mb;
use super::encoding::{
    emit_valtype, idx_atom, idx_of, parse_float_bits, parse_int_signed, slebs, ulebs, valtype_sx,
};
use super::{R, err};

/// 命令出力中の文脈。`mb` を `&mut` で持ち、blocktype の型追加を許す。
pub(super) struct FnCx<'m> {
    pub(super) mb: &'m mut Mb,
    pub(super) locals: HashMap<String, u32>,
    pub(super) labels: Vec<Option<String>>,
}

/// 命令列のカーソル。
pub(super) struct Cur<'a> {
    pub(super) items: &'a [Sx],
    pub(super) i: usize,
}

// ---------------------------------------------------------------------------
// 無即値・接頭辞・メモリ命令の表
// ---------------------------------------------------------------------------

fn simple_opcode(name: &str) -> Option<&'static [u8]> {
    Some(match name {
        "unreachable" => &[0x00],
        "nop" => &[0x01],
        "return" => &[0x0f],
        "drop" => &[0x1a],
        "select" => &[0x1b],
        "memory.size" => &[0x3f, 0x00],
        "memory.grow" => &[0x40, 0x00],
        "i32.eqz" => &[0x45],
        "i32.eq" => &[0x46],
        "i32.ne" => &[0x47],
        "i32.lt_s" => &[0x48],
        "i32.lt_u" => &[0x49],
        "i32.gt_s" => &[0x4a],
        "i32.gt_u" => &[0x4b],
        "i32.le_s" => &[0x4c],
        "i32.le_u" => &[0x4d],
        "i32.ge_s" => &[0x4e],
        "i32.ge_u" => &[0x4f],
        "i64.eqz" => &[0x50],
        "i64.eq" => &[0x51],
        "i64.ne" => &[0x52],
        "i64.lt_s" => &[0x53],
        "i64.lt_u" => &[0x54],
        "i64.gt_s" => &[0x55],
        "i64.gt_u" => &[0x56],
        "i64.le_s" => &[0x57],
        "i64.le_u" => &[0x58],
        "i64.ge_s" => &[0x59],
        "i64.ge_u" => &[0x5a],
        "f32.eq" => &[0x5b],
        "f32.ne" => &[0x5c],
        "f32.lt" => &[0x5d],
        "f32.gt" => &[0x5e],
        "f32.le" => &[0x5f],
        "f32.ge" => &[0x60],
        "f64.eq" => &[0x61],
        "f64.ne" => &[0x62],
        "f64.lt" => &[0x63],
        "f64.gt" => &[0x64],
        "f64.le" => &[0x65],
        "f64.ge" => &[0x66],
        "i32.clz" => &[0x67],
        "i32.ctz" => &[0x68],
        "i32.popcnt" => &[0x69],
        "i32.add" => &[0x6a],
        "i32.sub" => &[0x6b],
        "i32.mul" => &[0x6c],
        "i32.div_s" => &[0x6d],
        "i32.div_u" => &[0x6e],
        "i32.rem_s" => &[0x6f],
        "i32.rem_u" => &[0x70],
        "i32.and" => &[0x71],
        "i32.or" => &[0x72],
        "i32.xor" => &[0x73],
        "i32.shl" => &[0x74],
        "i32.shr_s" => &[0x75],
        "i32.shr_u" => &[0x76],
        "i32.rotl" => &[0x77],
        "i32.rotr" => &[0x78],
        "i64.clz" => &[0x79],
        "i64.ctz" => &[0x7a],
        "i64.popcnt" => &[0x7b],
        "i64.add" => &[0x7c],
        "i64.sub" => &[0x7d],
        "i64.mul" => &[0x7e],
        "i64.div_s" => &[0x7f],
        "i64.div_u" => &[0x80],
        "i64.rem_s" => &[0x81],
        "i64.rem_u" => &[0x82],
        "i64.and" => &[0x83],
        "i64.or" => &[0x84],
        "i64.xor" => &[0x85],
        "i64.shl" => &[0x86],
        "i64.shr_s" => &[0x87],
        "i64.shr_u" => &[0x88],
        "i64.rotl" => &[0x89],
        "i64.rotr" => &[0x8a],
        "f32.abs" => &[0x8b],
        "f32.neg" => &[0x8c],
        "f32.ceil" => &[0x8d],
        "f32.floor" => &[0x8e],
        "f32.trunc" => &[0x8f],
        "f32.nearest" => &[0x90],
        "f32.sqrt" => &[0x91],
        "f32.add" => &[0x92],
        "f32.sub" => &[0x93],
        "f32.mul" => &[0x94],
        "f32.div" => &[0x95],
        "f32.min" => &[0x96],
        "f32.max" => &[0x97],
        "f32.copysign" => &[0x98],
        "f64.abs" => &[0x99],
        "f64.neg" => &[0x9a],
        "f64.ceil" => &[0x9b],
        "f64.floor" => &[0x9c],
        "f64.trunc" => &[0x9d],
        "f64.nearest" => &[0x9e],
        "f64.sqrt" => &[0x9f],
        "f64.add" => &[0xa0],
        "f64.sub" => &[0xa1],
        "f64.mul" => &[0xa2],
        "f64.div" => &[0xa3],
        "f64.min" => &[0xa4],
        "f64.max" => &[0xa5],
        "f64.copysign" => &[0xa6],
        "i32.wrap_i64" => &[0xa7],
        "i32.trunc_f32_s" => &[0xa8],
        "i32.trunc_f32_u" => &[0xa9],
        "i32.trunc_f64_s" => &[0xaa],
        "i32.trunc_f64_u" => &[0xab],
        "i64.extend_i32_s" => &[0xac],
        "i64.extend_i32_u" => &[0xad],
        "i64.trunc_f32_s" => &[0xae],
        "i64.trunc_f32_u" => &[0xaf],
        "i64.trunc_f64_s" => &[0xb0],
        "i64.trunc_f64_u" => &[0xb1],
        "f32.convert_i32_s" => &[0xb2],
        "f32.convert_i32_u" => &[0xb3],
        "f32.convert_i64_s" => &[0xb4],
        "f32.convert_i64_u" => &[0xb5],
        "f32.demote_f64" => &[0xb6],
        "f64.convert_i32_s" => &[0xb7],
        "f64.convert_i32_u" => &[0xb8],
        "f64.convert_i64_s" => &[0xb9],
        "f64.convert_i64_u" => &[0xba],
        "f64.promote_f32" => &[0xbb],
        "i32.reinterpret_f32" => &[0xbc],
        "i64.reinterpret_f64" => &[0xbd],
        "f32.reinterpret_i32" => &[0xbe],
        "f64.reinterpret_i64" => &[0xbf],
        "i32.extend8_s" => &[0xc0],
        "i32.extend16_s" => &[0xc1],
        "i64.extend8_s" => &[0xc2],
        "i64.extend16_s" => &[0xc3],
        "i64.extend32_s" => &[0xc4],
        "ref.is_null" => &[0xd1],
        "memory.copy" => &[0xfc, 0x0a, 0x00, 0x00],
        "memory.fill" => &[0xfc, 0x0b, 0x00],
        _ => return None,
    })
}

/// 0xfc 接頭辞の無即値命令（名前 → 接尾コード）。
fn fc_imm_opcode(name: &str) -> Option<u32> {
    Some(match name {
        "i32.trunc_sat_f32_s" => 0x00,
        "i32.trunc_sat_f32_u" => 0x01,
        "i32.trunc_sat_f64_s" => 0x02,
        "i32.trunc_sat_f64_u" => 0x03,
        "i64.trunc_sat_f32_s" => 0x04,
        "i64.trunc_sat_f32_u" => 0x05,
        "i64.trunc_sat_f64_s" => 0x06,
        "i64.trunc_sat_f64_u" => 0x07,
        _ => return None,
    })
}

/// メモリアクセス命令（名前 → (オペコード, 既定アライン指数)）。
fn mem_opcode(name: &str) -> Option<(u8, u32)> {
    Some(match name {
        "i32.load" => (0x28, 2),
        "i64.load" => (0x29, 3),
        "f32.load" => (0x2a, 2),
        "f64.load" => (0x2b, 3),
        "i32.load8_s" => (0x2c, 0),
        "i32.load8_u" => (0x2d, 0),
        "i32.load16_s" => (0x2e, 1),
        "i32.load16_u" => (0x2f, 1),
        "i64.load8_s" => (0x30, 0),
        "i64.load8_u" => (0x31, 0),
        "i64.load16_s" => (0x32, 1),
        "i64.load16_u" => (0x33, 1),
        "i64.load32_s" => (0x34, 2),
        "i64.load32_u" => (0x35, 2),
        "i32.store" => (0x36, 2),
        "i64.store" => (0x37, 3),
        "f32.store" => (0x38, 2),
        "f64.store" => (0x39, 3),
        "i32.store8" => (0x3a, 0),
        "i32.store16" => (0x3b, 1),
        "i64.store8" => (0x3c, 0),
        "i64.store16" => (0x3d, 1),
        "i64.store32" => (0x3e, 2),
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// 関数本体の出力
// ---------------------------------------------------------------------------

fn local_idx(cx: &FnCx, sx: &Sx) -> R<u32> {
    match sx {
        Sx::Atom(a) if a.starts_with('$') => cx
            .locals
            .get(a.as_str())
            .copied()
            .ok_or_else(|| err("unknown local")),
        _ => idx_of(sx, &HashMap::new(), "local"),
    }
}

fn label_idx(cx: &FnCx, sx: &Sx) -> R<u32> {
    match sx {
        Sx::Atom(a) if a.starts_with('$') => {
            for (d, n) in cx.labels.iter().rev().enumerate() {
                if n.as_deref() == Some(a.as_str()) {
                    return Ok(d as u32);
                }
            }
            Err(err("unknown label"))
        }
        _ => {
            let v = parse_int_signed(sx.atom().unwrap_or(""))?;
            if v < 0 || v > i128::from(u32::MAX) {
                return Err(err("unknown label"));
            }
            Ok(v as u32)
        }
    }
}

/// blocktype 修飾列を読み取り即値バイトに変換する。
fn blocktype_imm(cx: &mut FnCx, items: &[Sx], i: &mut usize) -> R<Vec<u8>> {
    let mut named: Option<u32> = None;
    let mut params: Vec<ValType> = Vec::new();
    let mut results: Vec<ValType> = Vec::new();
    while *i < items.len() {
        let Some(l) = items[*i].list() else { break };
        match l.first().and_then(Sx::atom) {
            Some("type") => {
                if named.is_some() || !params.is_empty() || !results.is_empty() {
                    return Err(err("unexpected token"));
                }
                named = Some(idx_of(&l[1], &cx.mb.type_names, "type")?);
                *i += 1;
            }
            Some("param") => {
                if !results.is_empty() {
                    return Err(err("unexpected token"));
                }
                for p in &l[1..] {
                    // blocktype の param に名は許されない。
                    if p.atom().is_some_and(|a| a.starts_with('$')) {
                        return Err(err("unexpected token"));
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
    let mut out = Vec::new();
    if let Some(t) = named {
        if params.is_empty() && results.is_empty() {
            slebs(&mut out, i64::from(t));
            return Ok(out);
        }
        let ft = cx
            .mb
            .types
            .get(t as usize)
            .ok_or_else(|| err("unknown type"))?;
        if ft.params == params && ft.results == results {
            slebs(&mut out, i64::from(t));
            return Ok(out);
        }
        return Err(err("inline function type"));
    }
    match (params.len(), results.len()) {
        (0, 0) => out.push(0x40),
        (0, 1) => emit_valtype(&mut out, results[0]),
        _ => {
            let ft = FuncType { params, results };
            let t = match cx.mb.types.iter().position(|x| *x == ft) {
                Some(p) => p as u32,
                None => {
                    cx.mb.types.push(ft);
                    cx.mb.types.len() as u32 - 1
                }
            };
            slebs(&mut out, i64::from(t));
        }
    }
    Ok(out)
}

/// フラットな命令列を `end`/`else` まで出力する。
/// 戻り値は見つけた終端語。
pub(super) fn emit_seq(cx: &mut FnCx, cur: &mut Cur, out: &mut Vec<u8>) -> R<Option<String>> {
    while cur.i < cur.items.len() {
        match &cur.items[cur.i] {
            Sx::Atom(a) => match a.as_str() {
                "end" | "else" => {
                    // 終端語と、あれば再掲ラベル名 (`end $l`) を消費する。
                    cur.i += 1;
                    let mut restated = None;
                    if let Some(Sx::Atom(n)) = cur.items.get(cur.i)
                        && n.starts_with('$')
                    {
                        restated = Some(n.clone());
                        cur.i += 1;
                    }
                    // 再掲ラベルは内側ブロックのラベルと一致しなければならない。
                    if let Some(n) = &restated {
                        let want = cx.labels.last().and_then(|o| o.as_deref());
                        if want != Some(n.as_str()) {
                            return Err(err("mismatching label"));
                        }
                    }
                    return Ok(Some(a.clone()));
                }
                "block" | "loop" | "if" => {
                    cur.i += 1;
                    let mut lname = None;
                    if let Some(Sx::Atom(n)) = cur.items.get(cur.i)
                        && n.starts_with('$')
                    {
                        lname = Some(n.clone());
                        cur.i += 1;
                    }
                    let bt = blocktype_imm(cx, cur.items, &mut cur.i)?;
                    cx.labels.push(lname);
                    out.push(match a.as_str() {
                        "block" => 0x02,
                        "loop" => 0x03,
                        _ => 0x04,
                    });
                    out.extend_from_slice(&bt);
                    let is_if = a == "if";
                    let term = emit_seq(cx, cur, out)?;
                    match (is_if, term.as_deref()) {
                        (true, Some("else")) => {
                            out.push(0x05);
                            let t2 = emit_seq(cx, cur, out)?;
                            cx.labels.pop();
                            if t2.as_deref() != Some("end") {
                                return Err(err("expected end"));
                            }
                        }
                        (_, Some("end")) => {
                            cx.labels.pop();
                        }
                        _ => {
                            cx.labels.pop();
                            return Err(err("expected end"));
                        }
                    }
                    out.push(0x0b);
                }
                _ => {
                    cur.i += 1;
                    emit_plain_after(cx, cur, a, out)?;
                }
            },
            Sx::List(items) => {
                cur.i += 1;
                emit_folded(cx, items, out)?;
            }
            Sx::Str(_) => return Err(err("unknown operator")),
        }
    }
    Ok(None)
}

/// 次のカーソル位置のアトムを即値として取る。
fn next_atom(cur: &mut Cur) -> R<String> {
    match cur.items.get(cur.i) {
        Some(Sx::Atom(s)) => {
            cur.i += 1;
            Ok(s.clone())
        }
        _ => Err(err("unexpected token")),
    }
}

/// 次の S 式を指標として取る。
fn next_idx(cur: &mut Cur, names: &HashMap<String, u32>, kind: &str) -> R<u32> {
    match cur.items.get(cur.i) {
        Some(sx) => {
            let v = idx_of(sx, names, kind)?;
            cur.i += 1;
            Ok(v)
        }
        None => Err(err(&format!("missing {kind} index"))),
    }
}

/// typeuse 修飾列 `(type|param|result)` が後に続くか見て、あれば解決する。
fn try_type_use(cx: &mut FnCx, cur: &mut Cur) -> R<Option<u32>> {
    let mut k = cur.i;
    let mut found = false;
    while k < cur.items.len() {
        let Some(l) = cur.items[k].list() else { break };
        match l.first().and_then(Sx::atom) {
            Some("type") | Some("param") | Some("result") => {
                k += 1;
                found = true;
            }
            _ => break,
        }
    }
    if !found {
        return Ok(None);
    }
    // 修飾列を type_use で解決する（items は同じ配列）。
    let mut i = cur.i;
    let t = {
        let mb = &mut *cx.mb;
        let mut named: Option<u32> = None;
        let mut params: Vec<ValType> = Vec::new();
        let mut results: Vec<ValType> = Vec::new();
        while i < k {
            let l = cur.items[i].list().unwrap();
            match l.first().and_then(Sx::atom) {
                Some("type") => {
                    if named.is_some() || !params.is_empty() || !results.is_empty() {
                        return Err(err("unexpected token"));
                    }
                    named = Some(idx_of(&l[1], &mb.type_names, "type")?);
                }
                Some("param") => {
                    if !results.is_empty() {
                        return Err(err("unexpected token"));
                    }
                    for p in &l[1..] {
                        // call_indirect 等の文脈では param に名は許されない。
                        if p.atom().is_some_and(|a| a.starts_with('$')) {
                            return Err(err("unexpected token"));
                        }
                        params.push(valtype_sx(p).ok_or_else(|| err("malformed value type"))?);
                    }
                }
                Some("result") => {
                    for p in &l[1..] {
                        results.push(valtype_sx(p).ok_or_else(|| err("malformed value type"))?);
                    }
                }
                _ => {}
            }
            i += 1;
        }
        resolve_type(mb, named, params, results)?
    };
    cur.i = k;
    Ok(Some(t))
}

/// typeuse の解決結果を typeidx にする。
fn resolve_type(
    mb: &mut Mb,
    named: Option<u32>,
    params: Vec<ValType>,
    results: Vec<ValType>,
) -> R<u32> {
    if let Some(t) = named {
        if params.is_empty() && results.is_empty() {
            return Ok(t);
        }
        let ft = mb
            .types
            .get(t as usize)
            .ok_or_else(|| err("unknown type"))?;
        if ft.params == params && ft.results == results {
            return Ok(t);
        }
        return Err(err("inline function type"));
    }
    let ft = FuncType { params, results };
    if let Some(pos) = mb.types.iter().position(|x| *x == ft) {
        return Ok(pos as u32);
    }
    mb.types.push(ft);
    Ok(mb.types.len() as u32 - 1)
}

/// memarg の `offset=`/`align=` をカーソルから読む。
/// offset は u64（memory64 の構文を受け、範囲検査は検証側）。
/// align は 2 の冪（指数として返す）。
fn read_memarg(cur: &mut Cur, default_align: u32) -> R<(u32, u64)> {
    let mut off = 0u64;
    let mut align = default_align;
    while let Some(Sx::Atom(s)) = cur.items.get(cur.i) {
        if let Some(v) = s.strip_prefix("offset=") {
            let n = parse_int_signed(v)?;
            if !(0..=i128::from(u64::MAX)).contains(&n) {
                return Err(err("offset out of range"));
            }
            off = n as u64;
            cur.i += 1;
        } else if let Some(v) = s.strip_prefix("align=") {
            let n = parse_int_signed(v)?;
            if n <= 0 || (n & (n - 1)) != 0 {
                return Err(err("alignment must be power of 2"));
            }
            align = (n as u64).trailing_zeros();
            cur.i += 1;
        } else {
            break;
        }
    }
    Ok((align, off))
}

/// フラット命令の即値を読み、命令バイトを `imm` に出力する。
/// 副式オペランドを持つ命令では `cur` は副式の直前で止まる。
fn plain_imm(cx: &mut FnCx, cur: &mut Cur, head: &str, imm: &mut Vec<u8>) -> R<()> {
    match head {
        "br" | "br_if" => {
            let l = label_idx(
                cx,
                cur.items
                    .get(cur.i)
                    .ok_or_else(|| err("br: missing label"))?,
            )?;
            cur.i += 1;
            imm.push(if head == "br" { 0x0c } else { 0x0d });
            ulebs(imm, u64::from(l));
        }
        "br_table" => {
            let mut ls = Vec::new();
            while let Some(sx) = cur.items.get(cur.i) {
                // labelidx は `$名` か非負整数だけ。それ以外のアトム
                // （次の命令キーワード・`end`/`else`）でラベル列は終わる。
                if !idx_atom(sx) {
                    break;
                }
                ls.push(label_idx(cx, sx)?);
                cur.i += 1;
            }
            if ls.is_empty() {
                return Err(err("br_table: missing labels"));
            }
            let ln = ls.pop().unwrap();
            imm.push(0x0e);
            ulebs(imm, ls.len() as u64);
            for l in ls {
                ulebs(imm, u64::from(l));
            }
            ulebs(imm, u64::from(ln));
        }
        "call" => {
            let f = next_idx(cur, &cx.mb.func_names, "function")?;
            imm.push(0x10);
            ulebs(imm, u64::from(f));
        }
        "call_indirect" => {
            let mut table = 0u32;
            if let Some(sx) = cur.items.get(cur.i)
                && idx_atom(sx)
            {
                table = idx_of(sx, &cx.mb.table_names, "table")?;
                cur.i += 1;
            }
            // typeuse 省略時は型指標 0（仕様テキストの既定）。
            let t = match try_type_use(cx, cur)? {
                Some(t) => t,
                None if !cx.mb.types.is_empty() => 0,
                None => return Err(err("call_indirect: missing type")),
            };
            imm.push(0x11);
            ulebs(imm, u64::from(t));
            ulebs(imm, u64::from(table));
        }
        "local.get" | "local.set" | "local.tee" => {
            let x = local_idx(
                cx,
                cur.items
                    .get(cur.i)
                    .ok_or_else(|| err("local: missing index"))?,
            )?;
            cur.i += 1;
            imm.push(match head {
                "local.get" => 0x20,
                "local.set" => 0x21,
                _ => 0x22,
            });
            ulebs(imm, u64::from(x));
        }
        "global.get" | "global.set" => {
            let g = next_idx(cur, &cx.mb.global_names, "global")?;
            imm.push(if head == "global.get" { 0x23 } else { 0x24 });
            ulebs(imm, u64::from(g));
        }
        "table.get" | "table.set" => {
            let mut t = 0u32;
            if let Some(sx) = cur.items.get(cur.i)
                && idx_atom(sx)
            {
                t = idx_of(sx, &cx.mb.table_names, "table")?;
                cur.i += 1;
            }
            imm.push(if head == "table.get" { 0x25 } else { 0x26 });
            ulebs(imm, u64::from(t));
        }
        "table.grow" | "table.size" | "table.fill" => {
            let mut t = 0u32;
            if let Some(sx) = cur.items.get(cur.i)
                && idx_atom(sx)
            {
                t = idx_of(sx, &cx.mb.table_names, "table")?;
                cur.i += 1;
            }
            imm.push(0xfc);
            ulebs(
                imm,
                match head {
                    "table.grow" => 0x0f,
                    "table.size" => 0x10,
                    _ => 0x11,
                },
            );
            ulebs(imm, u64::from(t));
        }
        "table.init" => {
            // テキストは tableidx elemidx の順（tableidx は省略時 0）。
            // バイナリは elemidx tableidx の順で書き出す。
            let first = cur
                .items
                .get(cur.i)
                .ok_or_else(|| err("missing elem index"))?;
            let (t, e);
            if matches!(cur.items.get(cur.i + 1), Some(sx) if idx_atom(sx)) {
                t = idx_of(first, &cx.mb.table_names, "table")?;
                cur.i += 1;
                e = next_idx(cur, &cx.mb.elem_names, "elem")?;
            } else {
                t = 0;
                e = idx_of(first, &cx.mb.elem_names, "elem")?;
                cur.i += 1;
            }
            imm.extend_from_slice(&[0xfc, 0x0c]);
            ulebs(imm, u64::from(e));
            ulebs(imm, u64::from(t));
        }
        "elem.drop" => {
            let e = next_idx(cur, &cx.mb.elem_names, "elem")?;
            imm.extend_from_slice(&[0xfc, 0x0d]);
            ulebs(imm, u64::from(e));
        }
        "table.copy" => {
            let mut a2 = 0u32;
            let mut b2 = 0u32;
            for k in 0..2 {
                if let Some(sx) = cur.items.get(cur.i)
                    && idx_atom(sx)
                {
                    let v = idx_of(sx, &cx.mb.table_names, "table")?;
                    if k == 0 {
                        a2 = v;
                    } else {
                        b2 = v;
                    }
                    cur.i += 1;
                }
            }
            imm.extend_from_slice(&[0xfc, 0x0e]);
            ulebs(imm, u64::from(a2));
            ulebs(imm, u64::from(b2));
        }
        "memory.init" => {
            let d = next_idx(cur, &cx.mb.data_names, "data")?;
            imm.extend_from_slice(&[0xfc, 0x08]);
            ulebs(imm, u64::from(d));
            imm.push(0x00);
        }
        "data.drop" => {
            let d = next_idx(cur, &cx.mb.data_names, "data")?;
            imm.extend_from_slice(&[0xfc, 0x09]);
            ulebs(imm, u64::from(d));
        }
        "i32.const" | "i64.const" => {
            let s = next_atom(cur)?;
            // nan 系の字句は整数即値の位置では unexpected token。
            let bare = s.strip_prefix(['-', '+']).unwrap_or(&s);
            if bare.starts_with("nan") {
                return Err(err("unexpected token"));
            }
            let v = parse_int_signed(&s)?;
            // 範囲: i32 は [-2^31, 2^32-1]、i64 は [-2^63, 2^64-1]。
            let ok = if head == "i32.const" {
                (-0x8000_0000i128..=0xffff_ffffi128).contains(&v)
            } else {
                (-0x8000_0000_0000_0000i128..=0xffff_ffff_ffff_ffffi128).contains(&v)
            };
            if !ok {
                return Err(err("constant out of range"));
            }
            imm.push(if head == "i32.const" { 0x41 } else { 0x42 });
            // i32.const は s32 即値: u32 範囲のリテラルは負に折り返す。
            slebs(
                imm,
                if head == "i32.const" {
                    i64::from(v as i32)
                } else {
                    v as i64
                },
            );
        }
        "f32.const" => {
            let s = next_atom(cur)?;
            // nan:canonical/nan:arithmetic はモジュール中の字句として不正
            // （assert の期待値だけに許される）。
            if s == "nan:canonical" || s == "nan:arithmetic" {
                return Err(err("unexpected token"));
            }
            let b = parse_float_bits(&s, true)?;
            imm.push(0x43);
            imm.extend_from_slice(&(b as u32).to_le_bytes());
        }
        "f64.const" => {
            let s = next_atom(cur)?;
            if s == "nan:canonical" || s == "nan:arithmetic" {
                return Err(err("unexpected token"));
            }
            let b = parse_float_bits(&s, false)?;
            imm.push(0x44);
            imm.extend_from_slice(&b.to_le_bytes());
        }
        "ref.null" => {
            let s = next_atom(cur)?;
            // ヒープ型は func/extern（短縮形 funcref/externref も許す）。
            let t = match s.as_str() {
                "func" | "funcref" => RefType::Func,
                "extern" | "externref" => RefType::Extern,
                _ => return Err(err("malformed reference type")),
            };
            imm.push(0xd0);
            imm.push(t.code());
        }
        "ref.func" => {
            let f = next_idx(cur, &cx.mb.func_names, "function")?;
            imm.push(0xd2);
            ulebs(imm, u64::from(f));
        }
        "select" => {
            // `(result t)` 修飾の select_t。注釈は複数並び得て、
            // 集めた型の総数が 1 なら typed select（`(result)` は
            // 型 0 件で unannotated と同じ扱い）。
            let mut ts = Vec::new();
            let mut annotated = false;
            while let Some(l) = cur.items.get(cur.i).and_then(Sx::list)
                && l.first().and_then(Sx::atom) == Some("result")
            {
                annotated = true;
                for p in &l[1..] {
                    ts.push(valtype_sx(p).ok_or_else(|| err("malformed value type"))?);
                }
                cur.i += 1;
            }
            // 注釈があれば型はちょうど 1 個（0・2 個は arity 違反）。
            if annotated && ts.len() != 1 {
                return Err(err("invalid result arity"));
            }
            match ts.len() {
                0 => imm.push(0x1b),
                1 => {
                    imm.push(0x1c);
                    ulebs(imm, 1);
                    emit_valtype(imm, ts[0]);
                }
                _ => unreachable!(),
            }
        }
        _ => {
            if let Some((op, default_align)) = mem_opcode(head) {
                let (align, off) = read_memarg(cur, default_align)?;
                imm.push(op);
                ulebs(imm, u64::from(align));
                ulebs(imm, off);
                return Ok(());
            }
            if let Some(code) = fc_imm_opcode(head) {
                imm.push(0xfc);
                ulebs(imm, u64::from(code));
                return Ok(());
            }
            if let Some(bytes) = simple_opcode(head) {
                imm.extend_from_slice(bytes);
                return Ok(());
            }
            return Err(err(&format!("unknown operator {head}")));
        }
    }
    Ok(())
}

/// フラット命令の即値と本体を出力する（`a` は命令名）。
fn emit_plain_after(cx: &mut FnCx, cur: &mut Cur, a: &str, out: &mut Vec<u8>) -> R<()> {
    let mut imm = Vec::new();
    plain_imm(cx, cur, a, &mut imm)?;
    out.extend_from_slice(&imm);
    Ok(())
}

/// 畳み込み式 `(op ...)` の出力。
fn emit_folded(cx: &mut FnCx, items: &[Sx], out: &mut Vec<u8>) -> R<()> {
    let Some(head) = items.first().and_then(Sx::atom) else {
        return Err(err("expected instruction"));
    };
    match head {
        "block" | "loop" => {
            let mut i = 1;
            let mut lname = None;
            if let Some(Sx::Atom(n)) = items.get(i)
                && n.starts_with('$')
            {
                lname = Some(n.clone());
                i += 1;
            }
            let bt = blocktype_imm(cx, items, &mut i)?;
            out.push(if head == "block" { 0x02 } else { 0x03 });
            out.extend_from_slice(&bt);
            cx.labels.push(lname);
            let mut cur = Cur { items, i };
            let term = emit_seq(cx, &mut cur, out)?;
            cx.labels.pop();
            if term.is_some() {
                return Err(err("unexpected end/else"));
            }
            out.push(0x0b);
        }
        "if" => {
            let mut i = 1;
            let mut lname = None;
            if let Some(Sx::Atom(n)) = items.get(i)
                && n.starts_with('$')
            {
                lname = Some(n.clone());
                i += 1;
            }
            let bt = blocktype_imm(cx, items, &mut i)?;
            // 条件部・then・else を仕分ける。文法は
            // `foldedinstr* (then instr*) (else instr*)?` の順固定なので、
            // (then) の後は (else) 1 つだけを認め、他の項・重複はエラー。
            let mut cond_end = items.len();
            let mut then_part: Option<&[Sx]> = None;
            let mut else_part: Option<&[Sx]> = None;
            for (k, it) in items.iter().enumerate().skip(i) {
                let h = it.list().and_then(|l| l.first()).and_then(Sx::atom);
                match h {
                    Some("then") => {
                        if then_part.is_some() || else_part.is_some() {
                            return Err(err("unexpected token"));
                        }
                        then_part = Some(&it.list().unwrap()[1..]);
                        cond_end = k;
                    }
                    Some("else") => {
                        if then_part.is_none() || else_part.is_some() {
                            return Err(err("unexpected token"));
                        }
                        else_part = Some(&it.list().unwrap()[1..]);
                    }
                    _ => {
                        if then_part.is_some() {
                            return Err(err("unexpected token"));
                        }
                    }
                }
            }
            let Some(then_part) = then_part else {
                return Err(err("if without then"));
            };
            // 条件部の命令を先に出す。
            // 畳み if の条件部は foldedinstr (リスト) のみ許される。
            for it in &items[i..cond_end] {
                if it.list().is_none() {
                    return Err(err("unexpected token"));
                }
            }
            {
                let mut cur = Cur {
                    items: &items[i..cond_end],
                    i: 0,
                };
                if emit_seq(cx, &mut cur, out)?.is_some() {
                    return Err(err("unexpected end/else"));
                }
            }
            out.push(0x04);
            out.extend_from_slice(&bt);
            cx.labels.push(lname);
            {
                let mut cur = Cur {
                    items: then_part,
                    i: 0,
                };
                if emit_seq(cx, &mut cur, out)?.is_some() {
                    return Err(err("unexpected end/else"));
                }
            }
            if let Some(else_part) = else_part {
                out.push(0x05);
                let mut cur = Cur {
                    items: else_part,
                    i: 0,
                };
                if emit_seq(cx, &mut cur, out)?.is_some() {
                    return Err(err("unexpected end/else"));
                }
            }
            cx.labels.pop();
            out.push(0x0b);
        }
        // func 宣言の構文項が命令位置に来るのは malformed。
        "param" | "result" | "local" => return Err(err("unexpected token")),
        _ => {
            // 即値を読み、残り（副式）を先に出してから命令を出す。
            let mut cur = Cur { items, i: 1 };
            let mut imm = Vec::new();
            plain_imm(cx, &mut cur, head, &mut imm)?;
            let mut sub = Cur { items, i: cur.i };
            if emit_seq(cx, &mut sub, out)?.is_some() {
                return Err(err("unexpected end/else"));
            }
            out.extend_from_slice(&imm);
        }
    }
    Ok(())
}

/// 定数式を構成しうる命令の先頭語（2.0 の extended const を含む）。
fn const_head(a: &str) -> bool {
    matches!(
        a,
        "i32.const"
            | "i64.const"
            | "f32.const"
            | "f64.const"
            | "ref.null"
            | "ref.func"
            | "global.get"
            | "i32.add"
            | "i32.sub"
            | "i32.mul"
            | "i64.add"
            | "i64.sub"
            | "i64.mul"
    )
}

/// 定数式（畳み込み式）をバイト列にする。
pub(super) fn const_expr_bytes(cx: &mut FnCx, sx: &Sx) -> R<Vec<u8>> {
    let mut out = Vec::new();
    match sx {
        Sx::List(items) => {
            let head = items.first().and_then(Sx::atom).unwrap_or("");
            if const_head(head) {
                emit_folded(cx, items, &mut out)?;
            } else if head == "item" {
                // `(item instr*)` の中身はフラット/畳み混在の命令列。
                let mut cur = Cur {
                    items: &items[1..],
                    i: 0,
                };
                if emit_seq(cx, &mut cur, &mut out)?.is_some() {
                    return Err(err("unexpected end/else"));
                }
            } else {
                return Err(err("constant expression required"));
            }
            out.push(0x0b);
        }
        _ => return Err(err("constant expression required")),
    }
    Ok(out)
}

/// 定数式の項列を出力する。`expr ::= instr*` なので `(i32.const 0)`
/// の畳み形と `i32.const 0` のフラット形を混在して受け付ける。
/// 複数式は区切りの `end` を除いて連結する（検証側が type mismatch
/// を出す）。終端の `end` は呼び出し側が足す。
pub(super) fn const_seq(cx: &mut FnCx, items: &[Sx], out: &mut Vec<u8>) -> R<()> {
    let mut cur = Cur { items, i: 0 };
    while cur.i < items.len() {
        match &items[cur.i] {
            Sx::Atom(a) => {
                if !const_head(a) {
                    return Err(err("constant expression required"));
                }
                let a = a.clone();
                cur.i += 1;
                emit_plain_after(cx, &mut cur, &a, out)?;
            }
            Sx::List(_) => {
                let b = const_expr_bytes(cx, &items[cur.i])?;
                out.extend_from_slice(&b[..b.len() - 1]);
                cur.i += 1;
            }
            _ => return Err(err("constant expression required")),
        }
    }
    Ok(())
}

/// `(offset e* ...)` または裸式リストから定数式バイトを作る。
/// `(offset)` 空形は `end` のみの式になる。
pub(super) fn offset_expr_bytes(cx: &mut FnCx, l: &Sx) -> R<Vec<u8>> {
    let inner = l.list().unwrap();
    if inner.first().and_then(Sx::atom) != Some("offset") {
        return const_expr_bytes(cx, l);
    }
    let mut out = Vec::new();
    const_seq(cx, &inner[1..], &mut out)?;
    out.push(0x0b);
    Ok(out)
}
