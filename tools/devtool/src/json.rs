// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 最小の JSON パーサ。cargo の compiler-artifact / metadata 出力のように
//! 機械生成された整形式の入力を読むためのもので、外部クレートを使わない。
//! 数値は f64 で保持する（精度が要る用途には使わない）。

/// JSON の値。
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    /// オブジェクトのキーを引く。オブジェクトでなければ None。
    pub(crate) fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(kv) => kv.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// 文字列として取り出す。文字列でなければ None。
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    /// 配列として取り出す。配列でなければ None。
    pub(crate) fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }

    /// 数値として取り出す。数値でなければ None。
    pub(crate) fn as_num(&self) -> Option<f64> {
        match self {
            Json::Num(n) => Some(*n),
            _ => None,
        }
    }

    /// オブジェクトのキー一覧を返す。オブジェクトでなければ None。
    pub(crate) fn keys(&self) -> Option<Vec<&str>> {
        match self {
            Json::Obj(kv) => Some(kv.iter().map(|(k, _)| k.as_str()).collect()),
            _ => None,
        }
    }
}

/// JSON を 1 行の整形式に書く。オブジェクトのキー順は保持する。
pub(crate) fn write_line(v: &Json) -> String {
    let mut out = String::new();
    write_value(v, &mut out);
    out
}

fn write_value(v: &Json, out: &mut String) {
    match v {
        Json::Null => out.push_str("null"),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Num(n) => {
            if n.fract() == 0.0 && n.abs() < 9.0e15 {
                out.push_str(&format!("{}", *n as i64));
            } else {
                out.push_str(&format!("{n}"));
            }
        }
        Json::Str(s) => write_string(s, out),
        Json::Arr(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Json::Obj(kv) => {
            out.push('{');
            for (i, (k, value)) in kv.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_value(value, out);
            }
            out.push('}');
        }
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// テキストを JSON として読む。エラーは位置付きの簡易メッセージ。
pub(crate) fn parse(text: &str) -> Result<Json, String> {
    let mut p = Parser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    let v = p.value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("{}: 末尾に余分な文字がある", p.pos));
    }
    Ok(v)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, b: u8) -> Result<(), String> {
        if self.peek() == Some(b) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("{}: '{}' がない", self.pos, b as char))
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            other => Err(format!("{}: 不正な値の先頭 {other:?}", self.pos)),
        }
    }

    fn literal(&mut self, word: &str, v: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(v)
        } else {
            Err(format!("{}: {word} ではない", self.pos))
        }
    }

    fn object(&mut self) -> Result<Json, String> {
        self.expect(b'{')?;
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Obj(out));
        }
        loop {
            self.skip_ws();
            let key = self.string()?;
            self.skip_ws();
            self.expect(b':')?;
            self.skip_ws();
            let v = self.value()?;
            out.push((key, v));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(out));
                }
                other => {
                    return Err(format!(
                        "{}: オブジェクトの区切りがない {other:?}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn array(&mut self) -> Result<Json, String> {
        self.expect(b'[')?;
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(out));
        }
        loop {
            self.skip_ws();
            out.push(self.value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(out));
                }
                other => return Err(format!("{}: 配列の区切りがない {other:?}", self.pos)),
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let Some(b) = self.peek() else {
                return Err(format!("{}: 文字列が閉じていない", self.pos));
            };
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(e) = self.peek() else {
                        return Err(format!("{}: エスケープの途中で終端", self.pos));
                    };
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let cp = self.hex4()?;
                            if (0xd800..0xdc00).contains(&cp) {
                                // 上位サロゲート。下位が続かなければ不正。
                                if self.peek() == Some(b'\\') {
                                    self.pos += 1;
                                    self.expect(b'u')?;
                                    let lo = self.hex4()?;
                                    if !(0xdc00..0xe000).contains(&lo) {
                                        return Err(format!(
                                            "{}: 下位サロゲートではない {lo:#x}",
                                            self.pos
                                        ));
                                    }
                                    let c = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                                    out.push(char::from_u32(c).ok_or("不正な符号点")?);
                                } else {
                                    return Err(format!("{}: 孤立した上位サロゲート", self.pos));
                                }
                            } else if (0xdc00..0xe000).contains(&cp) {
                                return Err(format!("{}: 孤立した下位サロゲート", self.pos));
                            } else {
                                out.push(char::from_u32(cp).ok_or("不正な符号点")?);
                            }
                        }
                        other => {
                            return Err(format!(
                                "{}: 不正なエスケープ \\{}",
                                self.pos, other as char
                            ));
                        }
                    }
                }
                _ => {
                    // UTF-8 のマルチバイトをそのまま集める。入力は &str で
                    // 来ているので整合性は取れている。
                    let start = self.pos - 1;
                    let width = utf8_width(b);
                    if width == 0 || start + width > self.bytes.len() {
                        return Err(format!("{}: 不正な UTF-8", self.pos));
                    }
                    self.pos = start + width;
                    let s = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| format!("{}: 不正な UTF-8", self.pos))?;
                    out.push_str(s);
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err(format!("{}: \\u の桁が足りない", self.pos));
        }
        let mut v = 0u32;
        for _ in 0..4 {
            let c = self.bytes[self.pos];
            self.pos += 1;
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(format!("{}: 16 進桁ではない", self.pos)),
            };
            v = v * 16 + u32::from(d);
        }
        Ok(v)
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(
            self.peek(),
            Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
        ) {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| format!("{start}: 不正な UTF-8"))?;
        let n: f64 = s
            .parse()
            .map_err(|_| format!("{start}: 数値の読み取り失敗"))?;
        if !n.is_finite() {
            return Err(format!("{start}: 有限の数値ではない"));
        }
        Ok(Json::Num(n))
    }
}

fn utf8_width(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if (0xc2..0xe0).contains(&b) {
        2
    } else if (0xe0..0xf0).contains(&b) {
        3
    } else if (0xf0..0xf5).contains(&b) {
        4
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalars() {
        assert_eq!(parse("null").unwrap(), Json::Null);
        assert_eq!(parse("true").unwrap(), Json::Bool(true));
        assert_eq!(parse("false").unwrap(), Json::Bool(false));
        assert_eq!(parse("  42  ").unwrap(), Json::Num(42.0));
        assert_eq!(parse("-1.5e2").unwrap(), Json::Num(-150.0));
        assert_eq!(parse("\"abc\"").unwrap(), Json::Str("abc".into()));
    }

    #[test]
    fn escapes() {
        assert_eq!(
            parse(r#""a\nb\"c\\d""#).unwrap(),
            Json::Str("a\nb\"c\\d".into())
        );
        assert_eq!(parse(r#""\u0041""#).unwrap(), Json::Str("A".into()));
        // サロゲートペア（𐀀 = U+10000）。
        assert_eq!(
            parse(r#""\ud800\udc00""#).unwrap(),
            Json::Str("\u{10000}".into())
        );
        assert!(parse(r#""\ud800x""#).is_err());
    }

    #[test]
    fn nesting() {
        let v = parse(r#"{"a": [1, {"b": null}], "c": {"d": []}}"#).unwrap();
        assert_eq!(
            v.get("a").unwrap().as_arr().unwrap()[1].get("b"),
            Some(&Json::Null)
        );
        assert_eq!(
            v.get("c")
                .unwrap()
                .get("d")
                .unwrap()
                .as_arr()
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn utf8_multibyte() {
        assert_eq!(parse("\"日本語🦀\"").unwrap(), Json::Str("日本語🦀".into()));
    }

    #[test]
    fn errors() {
        assert!(parse("").is_err());
        assert!(parse("{").is_err());
        assert!(parse("[1,").is_err());
        assert!(parse("tru").is_err());
        assert!(parse("{}x").is_err());
        assert!(parse("\"unclosed").is_err());
    }

    #[test]
    fn writer_roundtrip() {
        let v = Json::Obj(vec![
            ("s".into(), Json::Str("a\n\"b\"🦀".into())),
            ("n".into(), Json::Num(64.0)),
            ("a".into(), Json::Arr(vec![Json::Bool(true), Json::Null])),
        ]);
        let line = write_line(&v);
        assert_eq!(parse(&line).unwrap(), v);
        assert!(!line.contains('\n'));
    }

    #[test]
    fn cargo_artifact_shape() {
        // 実際の compiler-artifact 行の形。
        let line = r#"{"reason":"compiler-artifact","package_id":"path+file:///x#p@0.0.0","manifest_path":"/x/Cargo.toml","target":{"kind":["test"],"crate_types":["bin"],"name":"heavy_diff_sde","src_path":"/x/t.rs","edition":"2024","doc":false,"doctest":false,"test":true},"executable":"/x/target/debug/deps/heavy_diff_sde-0123456789abcdef","features":[],"filenames":[]}"#;
        let v = parse(line).unwrap();
        assert_eq!(
            v.get("executable").unwrap().as_str(),
            Some("/x/target/debug/deps/heavy_diff_sde-0123456789abcdef")
        );
        assert_eq!(
            v.get("manifest_path").unwrap().as_str(),
            Some("/x/Cargo.toml")
        );
    }
}
