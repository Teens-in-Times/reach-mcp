//! Multi-statement REPL top-level tail expression implicit `return` wrapper.
use super::js_wrap::{
    is_js_line_terminator, leading_ident, skip_leading_ws_and_comments,
    strip_trailing_comments_and_semi,
};

fn is_non_expr_head(head: &str) -> bool {
    if head.is_empty() || head.starts_with('{') {
        return true;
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
        return true;
    }
    if first_word == "async" {
        let rest = skip_leading_ws_and_comments(after_first);
        let (next_word, _) = leading_ident(rest);
        if next_word == "function" {
            return true;
        }
    }
    !first_word.is_empty() && skip_leading_ws_and_comments(after_first).starts_with(':')
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParenKind {
    Normal,
    StmtHeader,
    DoWhileHeader,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BraceKind {
    Expr,
    Block,
    DoBlock,
    ArrowBody,
}

/// Find the byte start of the final top-level statement in a multi-statement script,
/// tracking strings, template `${}`, regex literals, comments, and `()`/`[]`/`{}` depths.
fn find_last_top_level_stmt_start(source: &str) -> Option<usize> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut paren_kinds: Vec<ParenKind> = Vec::new();
    let mut brace_kinds: Vec<BraceKind> = Vec::new();
    let mut template_brace_depths: Vec<usize> = Vec::new();
    let mut in_template = false;
    let mut can_start_regex = true;
    let mut prev_was_dot = false;
    let mut prev_ends_stmt_safe = false;
    let mut prev_expects_block = false;
    let mut prev_was_block_end = false;
    let mut do_while_pending = false;
    let mut stmt_decl_expects_block = false;
    let mut stmt_start_ident = false;
    let mut prev_word: Option<&str> = None;
    let mut prev_was_arrow = false;
    let mut saw_newline = false;
    let mut expect_new_stmt = true;
    let mut last_stmt_start: Option<usize> = None;

    let is_top = |p: usize, b: usize, c: usize, tpl: bool, tbd: &[usize]| -> bool {
        p == 0 && b == 0 && c == 0 && !tpl && tbd.is_empty()
    };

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
                can_start_regex = false;
                prev_was_dot = false;
                prev_ends_stmt_safe = true;
                saw_newline = false;
            } else if b == b'$' && i + 1 < len && bytes[i + 1] == b'{' {
                i += 2;
                in_template = false;
                template_brace_depths.push(1);
                can_start_regex = true;
                prev_was_dot = false;
                prev_ends_stmt_safe = false;
                saw_newline = false;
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
                    saw_newline = true;
                    break;
                }
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let rest = &source[i + 2..];
            let end = rest.find("*/")?;
            if rest[..end].chars().any(is_js_line_terminator) {
                saw_newline = true;
            }
            i = i + 2 + end + 2;
            continue;
        }
        let Some(ch) = source[i..].chars().next() else {
            break;
        };
        if ch.is_whitespace() {
            if is_js_line_terminator(ch) {
                saw_newline = true;
            }
            i += ch.len_utf8();
            continue;
        }

        // Handle semicolons before statement start detection
        if b == b';' {
            i += 1;
            can_start_regex = true;
            prev_was_dot = false;
            prev_ends_stmt_safe = false;
            prev_expects_block = false;
            prev_was_block_end = false;
            prev_word = None;
            prev_was_arrow = false;
            saw_newline = false;
            if is_top(
                paren_depth,
                bracket_depth,
                brace_depth,
                in_template,
                &template_brace_depths,
            ) {
                expect_new_stmt = true;
                do_while_pending = false;
                stmt_decl_expects_block = false;
                stmt_start_ident = false;
            }
            continue;
        }

        let was_expecting_new_stmt = expect_new_stmt;
        let was_block_end = prev_was_block_end;
        let cur_prev_word = prev_word;
        let cur_prev_was_arrow = prev_was_arrow;
        let cur_prev_expects_block = prev_expects_block;
        let cur_do_while_pending = do_while_pending;
        let cur_stmt_start_ident = stmt_start_ident;
        prev_was_block_end = false;
        prev_word = None;
        prev_was_arrow = false;
        prev_expects_block = false;
        do_while_pending = false;
        stmt_start_ident = false;

        // Check if this token starts a new top-level statement
        if is_top(
            paren_depth,
            bracket_depth,
            brace_depth,
            in_template,
            &template_brace_depths,
        ) {
            let is_inc_dec = matches!(b, b'+' | b'-') && i + 1 < len && bytes[i + 1] == b;
            let starts_continuation = (!is_inc_dec
                && matches!(
                    b,
                    b'.' | b','
                        | b':'
                        | b'?'
                        | b'='
                        | b'*'
                        | b'%'
                        | b'&'
                        | b'|'
                        | b'^'
                        | b'<'
                        | b'>'
                        | b')'
                        | b']'
                        | b'}'
                ))
                || (!was_block_end
                    && (matches!(b, b'(' | b'[' | b'`' | b'/')
                        || (!is_inc_dec && matches!(b, b'+' | b'-'))))
                || (b.is_ascii_alphabetic() && {
                    let (w, _) = leading_ident(&source[i..]);
                    matches!(w, "else" | "catch" | "finally" | "in" | "of" | "instanceof")
                });
            if expect_new_stmt || (saw_newline && prev_ends_stmt_safe && !starts_continuation) {
                last_stmt_start = Some(i);
                expect_new_stmt = false;
                let (w, rest) = leading_ident(&source[i..]);
                stmt_decl_expects_block = matches!(w, "function" | "class")
                    || (w == "async"
                        && leading_ident(skip_leading_ws_and_comments(rest)).0 == "function");
                stmt_start_ident = !w.is_empty();
            }
        }
        saw_newline = false;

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
            can_start_regex = false;
            prev_was_dot = false;
            prev_ends_stmt_safe = true;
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
            can_start_regex = false;
            prev_was_dot = false;
            prev_ends_stmt_safe = true;
            continue;
        }
        if b == b'`' {
            i += 1;
            in_template = true;
            prev_was_dot = false;
            prev_ends_stmt_safe = false;
            continue;
        }
        if let Some(depth) = template_brace_depths.last_mut() {
            if b == b'{' {
                *depth += 1;
                i += 1;
                can_start_regex = true;
                prev_was_dot = false;
                prev_ends_stmt_safe = false;
                continue;
            } else if b == b'}' {
                *depth -= 1;
                i += 1;
                if *depth == 0 {
                    template_brace_depths.pop();
                    in_template = true;
                } else {
                    can_start_regex = false;
                }
                prev_was_dot = false;
                prev_ends_stmt_safe = false;
                continue;
            }
        }
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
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
            prev_ends_stmt_safe = prev_was_dot
                || !matches!(
                    word,
                    "return"
                        | "throw"
                        | "await"
                        | "typeof"
                        | "void"
                        | "delete"
                        | "new"
                        | "in"
                        | "instanceof"
                        | "of"
                        | "case"
                        | "else"
                        | "do"
                        | "try"
                        | "catch"
                        | "finally"
                        | "const"
                        | "let"
                        | "var"
                        | "function"
                        | "class"
                        | "async"
                        | "export"
                        | "import"
                );
            if word == "while" && cur_do_while_pending {
                do_while_pending = true;
            }
            prev_word = if !prev_was_dot && cur_prev_word == Some("for") && word == "await" {
                Some("for")
            } else {
                (!prev_was_dot).then_some(word)
            };
            prev_was_dot = false;
            continue;
        }
        if b.is_ascii_digit() {
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            can_start_regex = false;
            prev_was_dot = false;
            prev_ends_stmt_safe = true;
            continue;
        }
        if b == b'.' && i + 2 < len && bytes[i + 1] == b'.' && bytes[i + 2] == b'.' {
            i += 3;
            can_start_regex = true;
            prev_was_dot = false;
            prev_ends_stmt_safe = false;
            continue;
        }
        if matches!(b, b'+' | b'-') && i + 1 < len && bytes[i + 1] == b {
            i += 2;
            prev_was_dot = false;
            prev_ends_stmt_safe = true;
            continue;
        }
        if b == b'=' && i + 1 < len && bytes[i + 1] == b'>' {
            i += 2;
            can_start_regex = true;
            prev_was_dot = false;
            prev_ends_stmt_safe = false;
            prev_was_arrow = true;
            continue;
        }
        match b {
            b':' => {
                if cur_stmt_start_ident
                    && is_top(
                        paren_depth,
                        bracket_depth,
                        brace_depth,
                        in_template,
                        &template_brace_depths,
                    )
                {
                    prev_expects_block = true;
                }
                prev_ends_stmt_safe = false;
            }
            b'(' => {
                let kind = if cur_prev_word == Some("while") && cur_do_while_pending {
                    ParenKind::DoWhileHeader
                } else if matches!(
                    cur_prev_word,
                    Some("if" | "while" | "for" | "with" | "switch" | "catch")
                ) {
                    ParenKind::StmtHeader
                } else {
                    ParenKind::Normal
                };
                paren_kinds.push(kind);
                paren_depth += 1;
                prev_ends_stmt_safe = false;
            }
            b')' => {
                let kind = paren_kinds.pop().unwrap_or(ParenKind::Normal);
                paren_depth = paren_depth.saturating_sub(1);
                match kind {
                    ParenKind::DoWhileHeader => {
                        prev_ends_stmt_safe = true;
                        prev_was_block_end = true;
                        prev_expects_block = false;
                        can_start_regex = true;
                        prev_was_dot = false;
                        i += ch.len_utf8();
                        continue;
                    }
                    ParenKind::StmtHeader => {
                        can_start_regex = true;
                        prev_ends_stmt_safe = false;
                        prev_expects_block = true;
                        prev_was_dot = false;
                        i += ch.len_utf8();
                        continue;
                    }
                    ParenKind::Normal => {
                        prev_ends_stmt_safe = true;
                    }
                }
            }
            b'[' => {
                bracket_depth += 1;
                prev_ends_stmt_safe = false;
            }
            b']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                prev_ends_stmt_safe = true;
            }
            b'{' => {
                let at_top = is_top(
                    paren_depth,
                    bracket_depth,
                    brace_depth,
                    in_template,
                    &template_brace_depths,
                );
                let kind = if cur_prev_word == Some("do") {
                    BraceKind::DoBlock
                } else if cur_prev_was_arrow {
                    BraceKind::ArrowBody
                } else if was_expecting_new_stmt
                    || cur_prev_expects_block
                    || matches!(cur_prev_word, Some("else" | "try" | "catch" | "finally"))
                    || (stmt_decl_expects_block && at_top)
                {
                    if at_top {
                        stmt_decl_expects_block = false;
                    }
                    BraceKind::Block
                } else {
                    BraceKind::Expr
                };
                brace_kinds.push(kind);
                brace_depth += 1;
                prev_ends_stmt_safe = false;
            }
            b'}' => {
                let kind = brace_kinds.pop().unwrap_or(BraceKind::Expr);
                brace_depth = brace_depth.saturating_sub(1);
                prev_ends_stmt_safe = true;
                if is_top(
                    paren_depth,
                    bracket_depth,
                    brace_depth,
                    in_template,
                    &template_brace_depths,
                ) {
                    if matches!(kind, BraceKind::Block | BraceKind::DoBlock) {
                        if kind == BraceKind::DoBlock {
                            do_while_pending = true;
                        }
                        prev_was_block_end = true;
                        can_start_regex = true;
                        prev_was_dot = false;
                        i += ch.len_utf8();
                        continue;
                    }
                    if kind == BraceKind::ArrowBody {
                        can_start_regex = true;
                        prev_was_dot = false;
                        i += ch.len_utf8();
                        continue;
                    }
                }
            }
            _ => {
                prev_ends_stmt_safe = false;
            }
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
    }

    if !is_top(
        paren_depth,
        bracket_depth,
        brace_depth,
        in_template,
        &template_brace_depths,
    ) {
        return None;
    }
    last_stmt_start
}

/// For multi-statement REPL scripts, implicitly `return` the final top-level expression
/// statement while preserving preceding statements untouched.
pub(crate) fn wrap_cell_tail_return_fn(source: &str) -> Option<String> {
    let start = find_last_top_level_stmt_start(source)?;
    if start == 0 || skip_leading_ws_and_comments(&source[..start]).is_empty() {
        return None;
    }
    let tail_raw = &source[start..];
    let tail_head = skip_leading_ws_and_comments(tail_raw);
    if is_non_expr_head(tail_head) {
        return None;
    }
    let tail_expr = strip_trailing_comments_and_semi(tail_raw)?;
    let prefix = &source[..start];
    Some(format!(
        "(async () => {{\n\"use strict\";\n{prefix}return ({tail_expr}\n);\n}})"
    ))
}

#[cfg(test)]
mod tests {
    use super::wrap_cell_tail_return_fn;

    #[test]
    fn tail_return_after_block_statements() {
        let src = "try {} catch (e) {}\n({ a: 1 })";
        let wrapped = wrap_cell_tail_return_fn(src).expect("should wrap tail after catch block");
        assert_eq!(
            wrapped,
            "(async () => {\n\"use strict\";\ntry {} catch (e) {}\nreturn (({ a: 1 })\n);\n})"
        );

        let src_if = "if (x) { a() }\n({ b: 2 })";
        let wrapped_if = wrap_cell_tail_return_fn(src_if).expect("should wrap tail after if block");
        assert_eq!(
            wrapped_if,
            "(async () => {\n\"use strict\";\nif (x) { a() }\nreturn (({ b: 2 })\n);\n})"
        );

        let src_arr = "if (x) { f() }\n[1, 2]";
        let wrapped_arr =
            wrap_cell_tail_return_fn(src_arr).expect("should wrap array after if block");
        assert_eq!(
            wrapped_arr,
            "(async () => {\n\"use strict\";\nif (x) { f() }\nreturn ([1, 2]\n);\n})"
        );
    }

    #[test]
    fn object_literal_and_arrow_return_preserved() {
        // Object literal followed by newline + `(` is still a continuation, not a block end.
        assert_eq!(wrap_cell_tail_return_fn("const o = { a: 1 }\n(f)()"), None);
        assert!(wrap_cell_tail_return_fn("const x = 1;\nasync () => ({ x })").is_some());
    }

    #[test]
    fn regex_literal_after_stmt_header_paren() {
        let src = "if (true) /';/.test(\"a\")\n42";
        let wrapped = wrap_cell_tail_return_fn(src).expect("should wrap 42 after regex in if");
        assert_eq!(
            wrapped,
            "(async () => {\n\"use strict\";\nif (true) /';/.test(\"a\")\nreturn (42\n);\n})"
        );
    }

    #[test]
    fn prefix_inc_dec_after_newline_starts_statement() {
        let src = "let a = 1\n++a";
        let wrapped = wrap_cell_tail_return_fn(src).expect("should wrap ++a after newline");
        assert_eq!(
            wrapped,
            "(async () => {\n\"use strict\";\nlet a = 1\nreturn (++a\n);\n})"
        );

        let src_dec = "let b = 2\n--b";
        let wrapped_dec = wrap_cell_tail_return_fn(src_dec).expect("should wrap --b after newline");
        assert_eq!(
            wrapped_dec,
            "(async () => {\n\"use strict\";\nlet b = 2\nreturn (--b\n);\n})"
        );
    }

    #[test]
    fn tail_return_preserves_line_numbers() {
        let src = "const a = 1;\nconst b = null;\nb.prop";
        let wrapped = wrap_cell_tail_return_fn(src).expect("should wrap b.prop");
        assert_eq!(
            wrapped,
            "(async () => {\n\"use strict\";\nconst a = 1;\nconst b = null;\nreturn (b.prop\n);\n})"
        );
        let tail_line = wrapped.lines().position(|l| l.contains("b.prop")).unwrap() + 1;
        let prev_line = wrapped.lines().position(|l| l.contains("const b")).unwrap() + 1;
        assert_eq!(tail_line, prev_line + 1);
    }

    #[test]
    fn tail_return_after_do_while() {
        let src_obj = "do { x++ } while (false)\n({ a: 1 })";
        let wrapped_obj =
            wrap_cell_tail_return_fn(src_obj).expect("should wrap ({ a: 1 }) after do-while");
        assert_eq!(
            wrapped_obj,
            "(async () => {\n\"use strict\";\ndo { x++ } while (false)\nreturn (({ a: 1 })\n);\n})"
        );

        let src_num = "do { x++ } while (false)\n42";
        let wrapped_num = wrap_cell_tail_return_fn(src_num).expect("should wrap 42 after do-while");
        assert_eq!(
            wrapped_num,
            "(async () => {\n\"use strict\";\ndo { x++ } while (false)\nreturn (42\n);\n})"
        );
    }

    #[test]
    fn tail_return_after_labeled_block() {
        let src = "label: { break label; }\n({ a: 1 })";
        let wrapped =
            wrap_cell_tail_return_fn(src).expect("should wrap ({ a: 1 }) after labeled block");
        assert_eq!(
            wrapped,
            "(async () => {\n\"use strict\";\nlabel: { break label; }\nreturn (({ a: 1 })\n);\n})"
        );
    }

    #[test]
    fn tail_return_after_function_and_class_decls() {
        for (decl, label) in [
            ("function f() {}", "function"),
            ("async function f() {}", "async function"),
            ("class C {}", "class"),
        ] {
            let src = format!("{decl}\n({{ a: 1 }})");
            let wrapped =
                wrap_cell_tail_return_fn(&src).expect("should wrap tail after declaration");
            assert_eq!(
                wrapped,
                format!("(async () => {{\n\"use strict\";\n{decl}\nreturn (({{ a: 1 }})\n);\n}})"),
                "failed for {label}"
            );
        }
    }

    #[test]
    fn regex_literal_after_block_closing_brace() {
        let src = "if (x) { a() } /';/.test(\"a\")\n42";
        let wrapped =
            wrap_cell_tail_return_fn(src).expect("should wrap 42 after regex following block");
        assert_eq!(
            wrapped,
            "(async () => {\n\"use strict\";\nif (x) { a() } /';/.test(\"a\")\nreturn (42\n);\n})"
        );
    }

    #[test]
    fn tail_return_after_for_await_block() {
        let src_obj = "for await (const x of stream) { a(x); }\n({ b: 2 })";
        let wrapped_obj =
            wrap_cell_tail_return_fn(src_obj).expect("should wrap ({ b: 2 }) after for-await");
        assert_eq!(
            wrapped_obj,
            "(async () => {\n\"use strict\";\nfor await (const x of stream) { a(x); }\nreturn (({ b: 2 })\n);\n})"
        );

        let src_re = "for await (const x of stream) { a(x); } /';/.test(\"a\")\n42";
        let wrapped_re = wrap_cell_tail_return_fn(src_re)
            .expect("should wrap 42 after regex following for-await");
        assert_eq!(
            wrapped_re,
            "(async () => {\n\"use strict\";\nfor await (const x of stream) { a(x); } /';/.test(\"a\")\nreturn (42\n);\n})"
        );
    }

    #[test]
    fn arrow_body_allows_regex_and_keeps_call_continuation() {
        let src_re = "const f = () => {}\n/';/.test(\"a\")\n42";
        let wrapped_re = wrap_cell_tail_return_fn(src_re)
            .expect("should wrap 42 after regex following arrow body");
        assert_eq!(
            wrapped_re,
            "(async () => {\n\"use strict\";\nconst f = () => {}\n/';/.test(\"a\")\nreturn (42\n);\n})"
        );

        // `const f = () => {}\n(1)` stays a call continuation, not a block-end statement break.
        assert_eq!(wrap_cell_tail_return_fn("const f = () => {}\n(1)"), None);
    }

    #[test]
    fn unary_and_regex_after_block_end_wrap_as_tail_return() {
        let src_plus = "if (true) { f() }\n+1";
        assert_eq!(
            wrap_cell_tail_return_fn(src_plus).as_deref(),
            Some("(async () => {\n\"use strict\";\nif (true) { f() }\nreturn (+1\n);\n})")
        );

        let src_minus = "if (true) { f() }\n-1";
        assert_eq!(
            wrap_cell_tail_return_fn(src_minus).as_deref(),
            Some("(async () => {\n\"use strict\";\nif (true) { f() }\nreturn (-1\n);\n})")
        );

        let src_re = "if (true) { f() }\n/foo/.test(\"foo\")";
        assert_eq!(
            wrap_cell_tail_return_fn(src_re).as_deref(),
            Some(
                "(async () => {\n\"use strict\";\nif (true) { f() }\nreturn (/foo/.test(\"foo\")\n);\n})"
            )
        );

        let src_do = "do { x++ } while (false)\n+1";
        assert_eq!(
            wrap_cell_tail_return_fn(src_do).as_deref(),
            Some("(async () => {\n\"use strict\";\ndo { x++ } while (false)\nreturn (+1\n);\n})")
        );

        // Normal binary continuation after an expression must remain unsplit.
        assert_eq!(wrap_cell_tail_return_fn("const x = 1\n+x"), None);
        assert_eq!(wrap_cell_tail_return_fn("const x = 1\n-x"), None);
        assert_eq!(wrap_cell_tail_return_fn("const x = 10\n/2"), None);
    }
}
