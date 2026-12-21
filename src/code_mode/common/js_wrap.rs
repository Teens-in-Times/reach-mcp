//! JavaScript cell source wrapping and comment/semicolon stripping helpers.
#[cfg(any(test, feature = "js-quickjs", feature = "js-v8"))]
fn is_js_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

#[cfg(any(test, feature = "js-quickjs", feature = "js-v8"))]
fn skip_leading_ws_and_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if s.starts_with("//") {
            let rest = &s[2..];
            match rest.find(is_js_line_terminator) {
                Some(pos) => {
                    let Some(ch) = rest[pos..].chars().next() else {
                        return "";
                    };
                    s = &rest[pos + ch.len_utf8()..];
                }
                None => return "",
            }
        } else if s.starts_with("/*") {
            let rest = &s[2..];
            match rest.find("*/") {
                Some(pos) => {
                    s = &rest[pos + 2..];
                }
                None => return "",
            }
        } else {
            return s;
        }
    }
}

#[cfg(any(test, feature = "js-quickjs", feature = "js-v8"))]
fn leading_ident(s: &str) -> (&str, &str) {
    let end = s
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '$')
        .unwrap_or(s.len());
    (&s[..end], &s[end..])
}

/// Strip trailing whitespace, trailing `//` / `/* */` comments, and at most one
/// trailing `;`, while respecting strings and template literals.
#[cfg(any(test, feature = "js-quickjs", feature = "js-v8"))]
fn strip_trailing_comments_and_semi(source: &str) -> Option<&str> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut last_code_end = 0usize;
    let mut last_semi_pos: Option<usize> = None;

    let mut template_brace_depths: Vec<usize> = Vec::new();
    let mut in_template = false;

    while i < len {
        if in_template {
            let b = bytes[i];
            if b == b'\\' {
                i += 1;
                if let Some(ch) = source[i..].chars().next() {
                    i += ch.len_utf8();
                }
            } else if b == b'`' {
                i += 1;
                in_template = false;
                last_code_end = i;
                last_semi_pos = None;
            } else if b == b'$' && i + 1 < len && bytes[i + 1] == b'{' {
                i += 2;
                in_template = false;
                template_brace_depths.push(1);
                last_code_end = i;
                last_semi_pos = None;
            } else {
                let Some(ch) = source[i..].chars().next() else {
                    break;
                };
                i += ch.len_utf8();
            }
            continue;
        }

        let b = bytes[i];
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while let Some(ch) = source[i..].chars().next() {
                i += ch.len_utf8();
                if is_js_line_terminator(ch) {
                    break;
                }
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let rest = &source[i + 2..];
            let end = rest.find("*/")?;
            i = i + 2 + end + 2;
            continue;
        }
        let Some(ch) = source[i..].chars().next() else {
            break;
        };
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }
        if b == b'\'' || b == b'"' {
            let quote = b;
            i += 1;
            while i < len {
                let sb = bytes[i];
                if sb == b'\\' {
                    i += 1;
                    if let Some(esc) = source[i..].chars().next() {
                        i += esc.len_utf8();
                    }
                } else if sb == quote {
                    i += 1;
                    break;
                } else {
                    let Some(sc) = source[i..].chars().next() else {
                        break;
                    };
                    i += sc.len_utf8();
                }
            }
            last_code_end = i;
            last_semi_pos = None;
            continue;
        }
        if b == b'`' {
            i += 1;
            in_template = true;
            last_code_end = i;
            last_semi_pos = None;
            continue;
        }
        if let Some(depth) = template_brace_depths.last_mut() {
            if b == b'{' {
                *depth += 1;
                i += 1;
                last_code_end = i;
                last_semi_pos = None;
                continue;
            } else if b == b'}' {
                *depth -= 1;
                i += 1;
                last_code_end = i;
                last_semi_pos = None;
                if *depth == 0 {
                    template_brace_depths.pop();
                    in_template = true;
                }
                continue;
            }
        }
        if b == b';' {
            last_semi_pos = Some(i);
            i += 1;
            last_code_end = i;
            continue;
        }
        i += ch.len_utf8();
        last_code_end = i;
        last_semi_pos = None;
    }

    if in_template || !template_brace_depths.is_empty() {
        return None;
    }

    let end = match last_semi_pos {
        Some(semi_pos) => semi_pos,
        None => last_code_end,
    };
    let sliced = source[..end].trim();
    if skip_leading_ws_and_comments(sliced).is_empty() {
        None
    } else {
        Some(sliced)
    }
}

#[cfg(any(test, feature = "js-quickjs", feature = "js-v8"))]
pub(crate) fn wrap_cell_expression_fn(source: &str) -> Option<String> {
    let head = skip_leading_ws_and_comments(source);
    if head.is_empty() {
        return None;
    }
    let (first_word, after_first) = leading_ident(head);
    if matches!(
        first_word,
        "function"
            | "class"
            | "import"
            | "export"
            | "const"
            | "let"
            | "var"
            | "if"
            | "for"
            | "while"
            | "do"
            | "switch"
            | "try"
            | "throw"
            | "return"
            | "break"
            | "continue"
            | "debugger"
            | "with"
    ) {
        return None;
    }
    if first_word == "async" {
        let rest = skip_leading_ws_and_comments(after_first);
        let (next_word, _) = leading_ident(rest);
        if next_word == "function" {
            return None;
        }
    }
    let expr = strip_trailing_comments_and_semi(source)?;
    Some(format!(
        "(async () => {{\n\"use strict\";\nreturn (\n{expr}\n);\n}})"
    ))
}

#[cfg(any(test, feature = "js-quickjs", feature = "js-v8"))]
pub(crate) fn wrap_cell_statement_fn(source: &str) -> String {
    format!("(async () => {{\n\"use strict\";\n{source}\n}})")
}

#[cfg(any(test, feature = "js-quickjs", feature = "js-v8"))]
pub(crate) const CELL_WRAPPER_HEADER_LINES: usize = 2;

#[cfg(any(test, feature = "js-quickjs", feature = "js-v8"))]
pub(crate) fn format_syntax_error_with_location(
    base_error: &str,
    source: &str,
    wrapped_line: usize,
    col: Option<usize>,
) -> String {
    let user_line = wrapped_line.saturating_sub(CELL_WRAPPER_HEADER_LINES);
    if user_line == 0 {
        return base_error.to_string();
    }
    let lines: Vec<&str> = source.split('\n').collect();
    let loc = match col {
        Some(c) if c > 0 => format!("{user_line}:{c}"),
        _ => format!("{user_line}"),
    };
    let Some(raw_line) = lines.get(user_line - 1) else {
        return format!("{base_error}\n  at line {loc}");
    };
    let raw_line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
    let (snippet, _) = crate::code_mode::common::validate::truncate_utf8(raw_line, 200);
    let mut out = format!("{base_error}\n  at line {loc}\n  {snippet}");
    if let Some(c) = col
        && c > 0
    {
        let char_count = snippet.chars().count();
        let caret_pos = c.saturating_sub(1).min(char_count);
        out.push_str("\n  ");
        for _ in 0..caret_pos {
            out.push(' ');
        }
        out.push('^');
    }
    out
}

#[cfg(any(test, feature = "js-quickjs", feature = "js-v8"))]
pub(crate) fn parse_quickjs_syntax_location(stack: &str) -> Option<(usize, Option<usize>)> {
    // QuickJS stack frames look like `    at <input> (eval_script:3:12)` or `    at eval_script:3`
    for line in stack.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("at ") else {
            continue;
        };
        let target = if let Some(start) = rest.rfind('(') {
            rest[start + 1..].trim_end_matches(')')
        } else {
            rest
        };
        let mut parts = target.rsplit(':');
        let last = parts.next()?.trim();
        let Ok(first_num) = last.parse::<usize>() else {
            continue;
        };
        if let Some(prev) = parts.next()
            && let Ok(line_num) = prev.trim().parse::<usize>()
        {
            return Some((line_num, Some(first_num)));
        }
        return Some((first_num, None));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::wrap_cell_expression_fn;

    #[test]
    fn wrap_cell_expression_handles_trailing_comments_and_semicolon() {
        let wrapped = wrap_cell_expression_fn(r#"await tools.read("a.rs"); // check"#)
            .expect("should wrap expression with trailing line comment");
        assert!(
            wrapped.contains("return (\nawait tools.read(\"a.rs\")\n);"),
            "{wrapped}"
        );

        let wrapped_block = wrap_cell_expression_fn(r#"await tools.read("a.rs"); /* check */"#)
            .expect("should wrap expression with trailing block comment");
        assert!(
            wrapped_block.contains("return (\nawait tools.read(\"a.rs\")\n);"),
            "{wrapped_block}"
        );

        let wrapped_url = wrap_cell_expression_fn(r#""http://example.com"; // url"#)
            .expect("should not confuse // inside string literal with comment");
        assert!(
            wrapped_url.contains("return (\n\"http://example.com\"\n);"),
            "{wrapped_url}"
        );

        let wrapped_tpl = wrap_cell_expression_fn(r#"`a // ${1 + 2};`; // trailing"#)
            .expect("should preserve template literal with // and ;");
        assert!(
            wrapped_tpl.contains("return (\n`a // ${1 + 2};`\n);"),
            "{wrapped_tpl}"
        );

        let wrapped_double_semi =
            wrap_cell_expression_fn("1 + 2;;").expect("strips at most one trailing semicolon");
        assert!(
            wrapped_double_semi.contains("return (\n1 + 2;\n);"),
            "{wrapped_double_semi}"
        );
    }

    #[test]
    fn wrap_cell_expression_rejects_declarations_after_leading_comments() {
        for src in [
            "// comment\nfunction f() { return 1; }",
            "/* block */\nasync function f() { return 1; }",
            "async /* note */ function f() {}",
            "// note\nclass Foo {}",
            "/* c */ const x = 1;",
            "let y = 2;",
            "var z = 3;",
            "if (true) { 1 }",
            "for (let i = 0; i < 1; i++) {}",
            "try { 1 } catch {}",
            "return 42;",
            "// only a comment",
            "/* unclosed comment",
            "   ; // empty statement",
        ] {
            assert!(
                wrap_cell_expression_fn(src).is_none(),
                "expected None for `{src}`"
            );
        }
    }

    #[test]
    fn syntax_error_formatter_deducts_wrapper_header_and_truncates_utf8() {
        let src = "const x = 1;\nconst s = `a${{ a.b }}`;";
        let formatted = super::format_syntax_error_with_location(
            "SyntaxError: Unexpected token '{'",
            src,
            4,
            Some(16),
        );
        assert!(formatted.contains("at line 2:16"), "{formatted}");
        assert!(
            formatted.contains("const s = `a${{ a.b }}`;"),
            "{formatted}"
        );
        assert!(formatted.contains("^"), "{formatted}");

        let long_line = "あ".repeat(120);
        let long_fmt =
            super::format_syntax_error_with_location("SyntaxError: bad", &long_line, 3, Some(200));
        let snippet_line = long_fmt.lines().nth(2).expect("snippet line").trim_start();
        assert!(snippet_line.len() <= 200, "len={}", snippet_line.len());
    }

    #[test]
    fn parse_quickjs_syntax_location_handles_line_and_col() {
        let stack = "SyntaxError: bad\n    at <input> (eval_script:4:12)";
        assert_eq!(
            super::parse_quickjs_syntax_location(stack),
            Some((4, Some(12)))
        );
        let stack_no_col = "SyntaxError: bad\n    at eval_script:3";
        assert_eq!(
            super::parse_quickjs_syntax_location(stack_no_col),
            Some((3, None))
        );
    }
}
