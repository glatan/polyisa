// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 証拠出力の部品。JSONL の書き出しと外部ツールの版の取得。
//!
//! 重いテストのハーネスは実行の内訳（総数・実行数・除外数・差分数）を
//! 機械可読な JSONL で残す。出力先はハーネスごとの環境変数で指定し、
//! 未設定なら出力しない（通常のテスト実行を遅くしない）。外部クレートを
//! 使わないので、行は `format!` で組み立て、文字列は `json_str` で逃がす。

use std::io::Write as _;

/// 文字列を JSON の文字列（引用符付き）に逃がす。
#[must_use]
pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// JSONL の書き出し先。環境変数が未設定なら何もしない。
pub struct Jsonl {
    out: Option<std::io::BufWriter<std::fs::File>>,
}

impl Jsonl {
    /// `var` の環境変数が指すパスを追記モードで開く。未設定か開けない
    /// ときは出力なしの器を返す。複数のテストプロセスが同じファイルに
    /// 追記する想定（行ごとの atomicity はプロセス内の逐次書き込みに依存）。
    #[must_use]
    pub fn from_env(var: &str) -> Self {
        std::env::var_os(var).map_or_else(|| Self { out: None }, |p| Self::open(p.as_ref()))
    }

    /// パスを追記モードで開く。開けないときは出力なしの器を返す。
    #[must_use]
    pub fn open(path: &std::path::Path) -> Self {
        let out = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .ok();
        Self {
            out: out.map(std::io::BufWriter::new),
        }
    }

    /// 完成済みの JSON オブジェクトを 1 行書き出す。
    pub fn line(&mut self, line: &str) {
        if let Some(w) = &mut self.out {
            let _ = writeln!(w, "{line}");
        }
    }
}

/// オラクルツールの版レコード（`{"kind":"tools",...}`）の行を組み立てる。
/// 版が取れなかったツールは `version` を null にする。差分証拠は
/// オラクルの版で意味が変わり得るので、実行した工具と版をレポートに残す。
#[must_use]
pub fn tools_line(suite: &str, tools: &[(&str, Option<String>)]) -> String {
    let mut out = format!(
        "{{\"kind\":\"tools\",\"suite\":{},\"tools\":[",
        json_str(suite)
    );
    for (i, (name, ver)) in tools.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let v = ver.as_deref().map_or("null".to_string(), json_str);
        out.push_str(&format!("{{\"name\":{},\"version\":{v}}}", json_str(name)));
    }
    out.push_str("]}");
    out
}

/// `var` の環境変数が指す JSONL に tools レコードを 1 行書く。
/// 環境変数が未設定なら何もしない。
pub fn report_tools(var: &str, suite: &str, tools: &[(&str, Option<String>)]) {
    Jsonl::from_env(var).line(&tools_line(suite, tools));
}

/// 外部ツールの版を `--version` 出力の最初の空でない行で返す。
/// 空なら `-version`（単ハイフン）も試す。ツールがない・版を出さない
/// ときは `None`。証拠出力にオラクルの版を残すためのもので、版の
/// 文字列は解釈せずそのまま記録する。
#[must_use]
pub fn tool_version(program: &str) -> Option<String> {
    for flag in ["--version", "-version"] {
        let Ok(out) = std::process::Command::new(program).arg(flag).output() else {
            continue;
        };
        let text = if out.stdout.is_empty() {
            out.stderr
        } else {
            out.stdout
        };
        let line = String::from_utf8_lossy(&text)
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(str::to_owned);
        if line.is_some() {
            return line;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_str_escapes() {
        assert_eq!(json_str("abc"), "\"abc\"");
        assert_eq!(json_str("a\"b\\c\nd\te"), "\"a\\\"b\\\\c\\nd\\te\"");
        assert_eq!(json_str("\u{1}"), "\"\\u0001\"");
    }

    #[test]
    fn jsonl_no_env_is_noop() {
        let mut j = Jsonl::from_env("POLYISA_TESTKIT_TEST_NO_SUCH_VAR");
        j.line("{\"k\":1}");
    }

    #[test]
    fn jsonl_appends_lines() {
        let dir = std::env::temp_dir().join(format!("testkit-jsonl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out.jsonl");
        let _ = std::fs::remove_file(&path);
        {
            let mut j = Jsonl::open(&path);
            j.line("{\"a\":1}");
            j.line("{\"b\":2}");
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, "{\"a\":1}\n{\"b\":2}\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tool_version_works_for_true_or_missing() {
        assert!(tool_version("polyisa-no-such-tool-xyz").is_none());
    }

    #[test]
    fn tools_line_format() {
        let line = tools_line(
            "diff_sde_sse",
            &[("sde64", Some("10.13.1".to_string())), ("clang", None)],
        );
        assert_eq!(
            line,
            "{\"kind\":\"tools\",\"suite\":\"diff_sde_sse\",\"tools\":[{\"name\":\"sde64\",\"version\":\"10.13.1\"},{\"name\":\"clang\",\"version\":null}]}"
        );
    }
}
