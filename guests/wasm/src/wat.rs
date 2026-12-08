// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! WebAssembly テキスト形式（`.wat`）からバイナリへの変換。
//!
//! `.wast` の `module` ディレクティブと `assert_malformed (module quote ..)`
//! が必要とする全構文をカバーする：typeuse、`$` 名の各指標空間、
//! 畳み込み式とフラットな命令列、block/if/else/end、`br_table`、
//! `offset=`/`align=` の memarg、数値・16進浮動小数・文字列、
//! エレメント7形態・データ3形態、inline import/export、`elem`/`data` の
//! インライン初期化、`(module binary|quote)`。
//!
//! 変換はテキスト AST → バイナリの一直線で、結果は `decode`/`validate`
//! に通して使う（テキスト側の解読ミスが実行へ漏れないようにする）。
//! Ref: SPEC-WASM-CORE 6（テキスト形式）.

mod decl;
mod encoding;
mod instr;
mod section;

use crate::sexpr::Sx;

pub(crate) use encoding::{parse_float_bits, parse_int_signed};

/// テキスト形式のエラー。`assert_malformed` の期待文言に寄せる。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WatErr(pub String);

impl std::fmt::Display for WatErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

pub(super) type R<T> = Result<T, WatErr>;

pub(super) fn err(msg: &str) -> WatErr {
    WatErr(msg.to_string())
}

/// `(module ...)` の S 式からバイナリを組み立てる。
/// `(module binary "...")` はバイト連結、`(module quote "...")` は再解析。
pub fn module_bytes(sx: &Sx) -> R<Vec<u8>> {
    let Some(items) = sx.list() else {
        return Err(err("expected (module ...)"));
    };
    if items.first().and_then(Sx::atom) != Some("module") {
        return Err(err("expected module"));
    }
    let mut i = 1;
    if let Some(Sx::Atom(a)) = items.get(i)
        && a.starts_with('$')
    {
        i += 1;
    }
    if let Some(Sx::Atom(k)) = items.get(i) {
        match k.as_str() {
            "binary" => {
                let mut out = Vec::new();
                for it in &items[i + 1..] {
                    match it {
                        Sx::Str(s) => out.extend_from_slice(s),
                        _ => return Err(err("malformed binary module")),
                    }
                }
                return Ok(out);
            }
            "quote" => {
                let mut text = Vec::new();
                for it in &items[i + 1..] {
                    match it {
                        Sx::Str(s) => text.extend_from_slice(s),
                        _ => return Err(err("malformed quoted module")),
                    }
                }
                let src = String::from_utf8(text).map_err(|_| err("malformed UTF-8 encoding"))?;
                let sxs = crate::sexpr::parse_all(&src).map_err(|e| err(&e.msg))?;
                // 引用の中身はモジュールの中身の列。ただし完全な
                // (module ...) が1つだけ入っている形も受け付ける。
                if sxs.len() == 1
                    && sxs[0]
                        .list()
                        .is_some_and(|l| l.first().and_then(Sx::atom) == Some("module"))
                {
                    return module_bytes(&sxs[0]);
                }
                return section::build_module(&sxs);
            }
            _ => {}
        }
    }
    section::build_module(&items[i..])
}

/// テキストのモジュールをバイナリにする。
pub fn module_from_str(src: &str) -> R<Vec<u8>> {
    let sx = crate::sexpr::parse_one(src).map_err(|e| err(&e.msg))?;
    module_bytes(&sx)
}
