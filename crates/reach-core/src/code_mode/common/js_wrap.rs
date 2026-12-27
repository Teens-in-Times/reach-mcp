//! JavaScript cell source wrapping and comment/semicolon stripping helpers.
pub(super) fn is_js_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

pub(super) fn skip_leading_ws_and_comments(mut s: &str) -> &str {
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

pub(super) fn leading_ident(s: &str) -> (&str, &str) {
    let end = s
        .find(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
        .unwrap_or(s.len());
    (&s[..end], &s[end..])
}

/// Strip trailing whitespace, trailing `//` / `/* */` comments, and all
/// trailing `;`, while respecting strings and template literals.
pub(super) fn strip_trailing_comments_and_semi(source: &str) -> Option<&str> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut last_code_end = 0usize;
    let mut last_semi_pos: Option<usize> = None;

    let mut template_brace_depths: Vec<usize> = Vec::new();
    let mut in_template = false;
    let mut can_start_regex = true;
    let mut prev_was_dot = false;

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
                can_start_regex = false;
                prev_was_dot = false;
            } else if b == b'$' && i + 1 < len && bytes[i + 1] == b'{' {
                i += 2;
                in_template = false;
                template_brace_depths.push(1);
                last_code_end = i;
                last_semi_pos = None;
                can_start_regex = true;
                prev_was_dot = false;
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
        if b == b'/' && can_start_regex {
            i += 1;
            let mut in_class = false;
            let mut closed = false;
            while i < len {
                let rb = bytes[i];
                if rb == b'\\' {
                    i += 1;
                    if let Some(esc) = source[i..].chars().next() {
                        i += esc.len_utf8();
                    }
                } else if rb == b'[' {
                    in_class = true;
                    i += 1;
                } else if rb == b']' {
                    in_class = false;
                    i += 1;
                } else if rb == b'/' && !in_class {
                    i += 1;
                    closed = true;
                    break;
                } else {
                    let Some(rc) = source[i..].chars().next() else {
                        break;
                    };
                    if is_js_line_terminator(rc) {
                        return None;
                    }
                    i += rc.len_utf8();
                }
            }
            if !closed {
                return None;
            }
            while i < len && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            last_code_end = i;
            last_semi_pos = None;
            can_start_regex = false;
            prev_was_dot = false;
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
            can_start_regex = false;
            prev_was_dot = false;
            continue;
        }
        if b == b'`' {
            i += 1;
            in_template = true;
            last_code_end = i;
            last_semi_pos = None;
            prev_was_dot = false;
            continue;
        }
        if let Some(depth) = template_brace_depths.last_mut() {
            if b == b'{' {
                *depth += 1;
                i += 1;
                last_code_end = i;
                last_semi_pos = None;
                can_start_regex = true;
                prev_was_dot = false;
                continue;
            } else if b == b'}' {
                *depth -= 1;
                i += 1;
                last_code_end = i;
                last_semi_pos = None;
                if *depth == 0 {
                    template_brace_depths.pop();
                    in_template = true;
                } else {
                    can_start_regex = false;
                }
                prev_was_dot = false;
                continue;
            }
        }
        if b == b';' {
            if last_semi_pos.is_none() {
                last_semi_pos = Some(i);
            }
            i += 1;
            last_code_end = i;
            can_start_regex = true;
            prev_was_dot = false;
            continue;
        }
        if ch.is_alphabetic() || ch == '_' || ch == '$' {
            let start = i;
            i += ch.len_utf8();
            while let Some(ic) = source[i..].chars().next() {
                if ic.is_alphanumeric() || ic == '_' || ic == '$' {
                    i += ic.len_utf8();
                } else {
                    break;
                }
            }
            let word = &source[start..i];
            can_start_regex = !prev_was_dot
                && matches!(
                    word,
                    "return"
                        | "throw"
                        | "case"
                        | "default"
                        | "delete"
                        | "void"
                        | "typeof"
                        | "yield"
                        | "await"
                        | "in"
                        | "instanceof"
                        | "of"
                        | "new"
                        | "do"
                        | "else"
                        | "export"
                );
            prev_was_dot = false;
            last_code_end = i;
            last_semi_pos = None;
            continue;
        }
        if b == b'.' && i + 2 < len && bytes[i + 1] == b'.' && bytes[i + 2] == b'.' {
            i += 3;
            can_start_regex = true;
            prev_was_dot = false;
            last_code_end = i;
            last_semi_pos = None;
            continue;
        }
        if matches!(b, b'+' | b'-') && i + 1 < len && bytes[i + 1] == b {
            // Postfix `++`/`--` ends an expression (`a++ / b` is division), whereas prefix
            // `++`/`--` expects an operand (`return ++a`).
            i += 2;
            prev_was_dot = false;
            last_code_end = i;
            last_semi_pos = None;
            continue;
        }
        can_start_regex = matches!(
            b,
            b'(' | b'['
                | b'{'
                | b','
                | b':'
                | b'?'
                | b'='
                | b'!'
                | b'&'
                | b'|'
                | b'^'
                | b'~'
                | b'+'
                | b'-'
                | b'*'
                | b'%'
                | b'<'
                | b'>'
                | b'/'
        );
        prev_was_dot = b == b'.';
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

pub(crate) fn wrap_cell_statement_fn(source: &str) -> String {
    format!("(async () => {{\n\"use strict\";\n{source}\n}})")
}

pub(crate) const CELL_WRAPPER_HEADER_LINES: usize = 2;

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
    if user_line > lines.len() {
        return format!("{base_error}\n  at line {loc}");
    }
    let start_line = user_line.saturating_sub(2).max(1);
    let end_line = (user_line + 2).min(lines.len());
    let width = end_line.to_string().len();
    let mut out = format!("{base_error}\n  at line {loc}");
    for ln in start_line..=end_line {
        let raw_line = lines[ln - 1].strip_suffix('\r').unwrap_or(lines[ln - 1]);
        let (snippet, _) = crate::code_mode::common::validate::truncate_utf8(raw_line, 200);
        let marker = if ln == user_line { ">" } else { " " };
        out.push_str(&format!("\n  {marker} {ln:>width$} | {snippet}"));
        if ln == user_line
            && let Some(c) = col
            && c > 0
        {
            let char_count = snippet.chars().count();
            let caret_pos = c.saturating_sub(1).min(char_count);
            out.push_str(&format!("\n    {:>width$} | ", ""));
            for _ in 0..caret_pos {
                out.push(' ');
            }
            out.push('^');
        }
    }
    out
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
            wrap_cell_expression_fn("1 + 2;;").expect("strips all trailing semicolons");
        assert!(
            wrapped_double_semi.contains("return (\n1 + 2\n);"),
            "{wrapped_double_semi}"
        );

        let wrapped_spaced_semi = wrap_cell_expression_fn("a + b; ; /* c */")
            .expect("strips trailing semicolons separated by whitespace/comments");
        assert!(
            wrapped_spaced_semi.contains("return (\na + b\n);"),
            "{wrapped_spaced_semi}"
        );

        let wrapped_unicode = wrap_cell_expression_fn("café + π; ; // unicode")
            .expect("handles Unicode identifiers without UTF-8 slicing panic");
        assert!(
            wrapped_unicode.contains("return (\ncafé + π\n);"),
            "{wrapped_unicode}"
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
        assert!(snippet_line.len() <= 216, "len={}", snippet_line.len());
    }

    #[test]
    fn wrap_cell_expression_handles_regex_literals_and_division() {
        let wrapped_quote = wrap_cell_expression_fn(r#"s.replace(/"/g, "");"#)
            .expect("should wrap expression containing quote inside regex literal");
        assert!(
            wrapped_quote.contains("return (\ns.replace(/\"/g, \"\")\n);"),
            "{wrapped_quote}"
        );

        let wrapped_comment_like = wrap_cell_expression_fn(r#"s.match(/\/\*foo/)"#)
            .expect("should wrap expression containing escaped /* inside regex literal");
        assert!(
            wrapped_comment_like.contains("return (\ns.match(/\\/\\*foo/)\n);"),
            "{wrapped_comment_like}"
        );

        let wrapped_div = wrap_cell_expression_fn("a / b / c;")
            .expect("should not misparse division chain as regex literal");
        assert!(
            wrapped_div.contains("return (\na / b / c\n);"),
            "{wrapped_div}"
        );
    }

    #[test]
    fn wrap_cell_expression_handles_postfix_inc_dec_and_template_object_division() {
        for expr in [
            "a++ / b;",
            "a-- / b + c / d;",
            "++a / b;",
            "`${{ a: 1 } / 2}`;",
        ] {
            let wrapped = wrap_cell_expression_fn(expr)
                .unwrap_or_else(|| panic!("expected expression wrap for {expr}"));
            let stripped = expr.trim_end_matches(';');
            assert!(
                wrapped.contains(&format!("return (\n{stripped}\n);")),
                "expr={expr} wrapped={wrapped}"
            );
        }
    }

    #[test]
    fn wrap_cell_expression_allows_division_after_keyword_member_property() {
        for (expr, expected) in [
            ("({default: 10}).default / 2", "({default: 10}).default / 2"),
            (
                "({return: 10}).return / 2; // comment",
                "({return: 10}).return / 2",
            ),
            ("({of: 10})?.of / 2; /* trailing */", "({of: 10})?.of / 2"),
            ("({await: 10}) . await / 2;", "({await: 10}) . await / 2"),
        ] {
            let wrapped = wrap_cell_expression_fn(expr)
                .unwrap_or_else(|| panic!("expected expression wrap for {expr}"));
            assert!(
                wrapped.contains(&format!("return (\n{expected}\n);")),
                "expr={expr} wrapped={wrapped}"
            );
        }
    }
}
