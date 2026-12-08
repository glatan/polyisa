// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! nextest の JUnit XML を読む最小の XML 走査器。

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct JunitCase {
    pub(crate) suite: String,
    pub(crate) name: String,
    pub(crate) canonical_id: String,
    pub(crate) status: String,
    pub(crate) time: Option<String>,
}

struct Tag {
    name: String,
    attrs: Vec<(String, String)>,
    closing: bool,
    self_closing: bool,
}

impl Tag {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

pub(crate) fn scan_junit(text: &str) -> Result<Vec<JunitCase>, String> {
    let mut suite_stack: Vec<String> = Vec::new();
    let mut current: Option<JunitCase> = None;
    let mut cases = Vec::new();
    let mut pos = 0usize;
    while let Some(tag) = next_tag(text, &mut pos)? {
        match (tag.closing, tag.name.as_str()) {
            (false, "testsuite") => {
                suite_stack.push(tag.attr("name").unwrap_or("").to_string());
                if tag.self_closing {
                    suite_stack.pop();
                }
            }
            (true, "testsuite") => {
                suite_stack.pop();
            }
            (false, "testcase") => {
                let suite = suite_stack.last().cloned().unwrap_or_default();
                let name = tag.attr("name").unwrap_or("").to_string();
                let case = JunitCase {
                    canonical_id: canonical_id(&suite, &name),
                    suite,
                    name,
                    status: "passed".to_string(),
                    time: tag.attr("time").map(str::to_string),
                };
                if tag.self_closing {
                    cases.push(case);
                } else if current.replace(case).is_some() {
                    return Err("testcase が入れ子になっている".into());
                }
            }
            (true, "testcase") => {
                if let Some(case) = current.take() {
                    cases.push(case);
                }
            }
            (false, "failure" | "error") => {
                if let Some(case) = &mut current {
                    case.status = tag.name.clone();
                }
            }
            (false, "skipped") => {
                if let Some(case) = &mut current {
                    case.status = "skipped".into();
                }
            }
            _ => {}
        }
    }
    if current.is_some() {
        return Err("testcase が閉じていない".into());
    }
    Ok(cases)
}

fn canonical_id(suite: &str, name: &str) -> String {
    if suite.contains("::") {
        format!("{suite}::{name}")
    } else {
        let target = suite.replace('-', "_");
        format!("{suite}::{target}::{name}")
    }
}

fn next_tag(text: &str, pos: &mut usize) -> Result<Option<Tag>, String> {
    let bytes = text.as_bytes();
    while *pos < bytes.len() {
        let Some(rel) = text[*pos..].find('<') else {
            *pos = bytes.len();
            return Ok(None);
        };
        let start = *pos + rel;
        if text[start..].starts_with("<!--") {
            let Some(end) = text[start + 4..].find("-->") else {
                return Err("コメントが閉じていない".into());
            };
            *pos = start + 4 + end + 3;
            continue;
        }
        if text[start..].starts_with("<![CDATA[") {
            let Some(end) = text[start + 9..].find("]]>") else {
                return Err("CDATA が閉じていない".into());
            };
            *pos = start + 9 + end + 3;
            continue;
        }
        if text[start..].starts_with("<?") {
            let Some(end) = text[start + 2..].find("?>") else {
                return Err("XML 宣言が閉じていない".into());
            };
            *pos = start + 2 + end + 2;
            continue;
        }
        if text[start..].starts_with("<!") {
            let Some(end) = text[start + 2..].find('>') else {
                return Err("DOCTYPE が閉じていない".into());
            };
            *pos = start + 2 + end + 1;
            continue;
        }
        let mut end = start + 1;
        let mut quote = None;
        while end < bytes.len() {
            let b = bytes[end];
            match (quote, b) {
                (Some(q), c) if c == q => quote = None,
                (None, b'"' | b'\'') => quote = Some(b),
                (None, b'>') => break,
                _ => {}
            }
            end += 1;
        }
        if end >= bytes.len() {
            return Err("タグが閉じていない".into());
        }
        let body = &text[start + 1..end];
        *pos = end + 1;
        return parse_tag(body).map(Some);
    }
    Ok(None)
}

fn parse_tag(body: &str) -> Result<Tag, String> {
    let mut body = body.trim();
    let closing = body.starts_with('/');
    if closing {
        body = body[1..].trim_start();
    }
    let self_closing = body.ends_with('/');
    if self_closing {
        body = body[..body.len() - 1].trim_end();
    }
    let mut parts = body.split_whitespace().peekable();
    let Some(name) = parts.next() else {
        return Err("空のタグ".into());
    };
    let mut attrs = Vec::new();
    let rest = body[name.len()..].trim_start();
    let bytes = rest.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let key_start = pos;
        while pos < bytes.len() && bytes[pos] != b'=' && !bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let key_end = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if key_start == key_end || pos >= bytes.len() || bytes[pos] != b'=' {
            return Err(format!(
                "属性の形が不正: {:?}",
                &rest[pos.min(rest.len())..]
            ));
        }
        let key = &rest[key_start..key_end];
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let Some(&quote) = bytes.get(pos).filter(|b| **b == b'"' || **b == b'\'') else {
            return Err(format!("属性 {key:?} の値が引用されていない"));
        };
        pos += 1;
        let value_start = pos;
        while pos < bytes.len() && bytes[pos] != quote {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(format!("属性 {key:?} が閉じていない"));
        }
        attrs.push((key.to_string(), decode_entities(&rest[value_start..pos])?));
        pos += 1;
    }
    Ok(Tag {
        name: name.trim_start_matches('/').to_string(),
        attrs,
        closing,
        self_closing,
    })
}

fn decode_entities(text: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        let Some(end) = after.find(';') else {
            return Err("実体参照が閉じていない".into());
        };
        let ent = &after[..end];
        let decoded = match ent {
            "lt" => "<".into(),
            "gt" => ">".into(),
            "amp" => "&".into(),
            "quot" => "\"".into(),
            "apos" => "'".into(),
            _ if ent.starts_with("#x") => {
                let cp = u32::from_str_radix(&ent[2..], 16).map_err(|_| "数値実体参照が不正")?;
                char::from_u32(cp).ok_or("数値実体参照が不正")?.to_string()
            }
            _ if ent.starts_with('#') => {
                let cp = ent[1..].parse::<u32>().map_err(|_| "数値実体参照が不正")?;
                char::from_u32(cp).ok_or("数値実体参照が不正")?.to_string()
            }
            _ => return Err(format!("未知の実体参照 &{ent};")),
        };
        out.push_str(&decoded);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_nextest_shape() {
        let xml = r#"<?xml version="1.0"?><testsuites><testsuite name="polyisa-guest-x86::bare_x86run" tests="2"><testcase name="integer_add_sub::add64" classname="polyisa-guest-x86::bare_x86run" time="0.001"/><testcase name="integer_cmp::cmp8" time="0.002"><failure message="bad"/></testcase></testsuite></testsuites>"#;
        let cases = scan_junit(xml).unwrap();
        assert_eq!(cases.len(), 2);
        assert_eq!(
            cases[0].canonical_id,
            "polyisa-guest-x86::bare_x86run::integer_add_sub::add64"
        );
        assert_eq!(cases[0].status, "passed");
        assert_eq!(cases[1].status, "failure");
    }

    #[test]
    fn decodes_attribute_entities() {
        let xml = r#"<testsuite name="a&amp;b"><testcase name="x&lt;y"/></testsuite>"#;
        let cases = scan_junit(xml).unwrap();
        assert_eq!(cases[0].suite, "a&b");
        assert_eq!(cases[0].name, "x<y");
    }
}
