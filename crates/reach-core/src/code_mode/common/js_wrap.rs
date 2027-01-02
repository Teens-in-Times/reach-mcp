//! JavaScript top-level expression/statement/tail-return auto-wrapping and V8 syntax diagnostics.

#[cfg(test)]
#[path = "js_wrap_tests.rs"]
mod tests;

fn is_js_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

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

fn leading_ident(s: &str) -> (&str, &str) {
    let end = s
        .find(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
        .unwrap_or(s.len());
    (&s[..end], &s[end..])
}

/// Strip trailing whitespace, trailing `//` / `/* */` comments, and all
/// trailing `;`, while respecting strings and template literals.
fn strip_trailing_comments_and_semi(source: &str) -> Option<&str> {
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

struct Scanner<'a> {
    source: &'a str,
    bytes: &'a [u8],
    len: usize,
    i: usize,
    paren_depth: usize,
    bracket_depth: usize,
    brace_depth: usize,
    paren_kinds: Vec<ParenKind>,
    brace_kinds: Vec<BraceKind>,
    template_brace_depths: Vec<usize>,
    in_template: bool,
    can_start_regex: bool,
    prev_was_dot: bool,
    prev_ends_stmt_safe: bool,
    prev_expects_block: bool,
    prev_was_block_end: bool,
    do_while_pending: bool,
    stmt_decl_expects_block: bool,
    stmt_start_ident: bool,
    prev_word: Option<&'a str>,
    prev_was_arrow: bool,
    saw_newline: bool,
    expect_new_stmt: bool,
    last_stmt_start: Option<usize>,
}

impl<'a> Scanner<'a> {
    fn new(source: &'a str) -> Self {
        let bytes = source.as_bytes();
        Self {
            source,
            bytes,
            len: bytes.len(),
            i: 0,
            paren_depth: 0,
            bracket_depth: 0,
            brace_depth: 0,
            paren_kinds: Vec::new(),
            brace_kinds: Vec::new(),
            template_brace_depths: Vec::new(),
            in_template: false,
            can_start_regex: true,
            prev_was_dot: false,
            prev_ends_stmt_safe: false,
            prev_expects_block: false,
            prev_was_block_end: false,
            do_while_pending: false,
            stmt_decl_expects_block: false,
            stmt_start_ident: false,
            prev_word: None,
            prev_was_arrow: false,
            saw_newline: false,
            expect_new_stmt: true,
            last_stmt_start: None,
        }
    }

    #[inline]
    fn is_top(&self) -> bool {
        self.paren_depth == 0
            && self.bracket_depth == 0
            && self.brace_depth == 0
            && !self.in_template
            && self.template_brace_depths.is_empty()
    }

    fn scan_template(&mut self) -> bool {
        let b = self.bytes[self.i];
        if b == b'\\' {
            self.i += 1;
            if let Some(ch) = self.source[self.i..].chars().next() {
                self.i += ch.len_utf8();
            }
        } else if b == b'`' {
            self.i += 1;
            self.in_template = false;
            self.can_start_regex = false;
            self.prev_was_dot = false;
            self.prev_ends_stmt_safe = true;
            self.saw_newline = false;
        } else if b == b'$' && self.i + 1 < self.len && self.bytes[self.i + 1] == b'{' {
            self.i += 2;
            self.in_template = false;
            self.template_brace_depths.push(1);
            self.can_start_regex = true;
            self.prev_was_dot = false;
            self.prev_ends_stmt_safe = false;
            self.saw_newline = false;
        } else {
            let Some(ch) = self.source[self.i..].chars().next() else {
                return false;
            };
            self.i += ch.len_utf8();
        }
        true
    }

    fn scan_regex(&mut self) -> bool {
        self.i += 1;
        let mut in_class = false;
        let mut closed = false;
        while self.i < self.len {
            let rb = self.bytes[self.i];
            if rb == b'\\' {
                self.i += 1;
                if let Some(esc) = self.source[self.i..].chars().next() {
                    self.i += esc.len_utf8();
                }
            } else if rb == b'[' {
                in_class = true;
                self.i += 1;
            } else if rb == b']' {
                in_class = false;
                self.i += 1;
            } else if rb == b'/' && !in_class {
                self.i += 1;
                closed = true;
                break;
            } else {
                let Some(rc) = self.source[self.i..].chars().next() else {
                    break;
                };
                if is_js_line_terminator(rc) {
                    return false;
                }
                self.i += rc.len_utf8();
            }
        }
        if !closed {
            return false;
        }
        while self.i < self.len && self.bytes[self.i].is_ascii_alphabetic() {
            self.i += 1;
        }
        self.can_start_regex = false;
        self.prev_was_dot = false;
        self.prev_ends_stmt_safe = true;
        true
    }

    fn scan_string(&mut self, quote: u8) {
        self.i += 1;
        while self.i < self.len {
            let sb = self.bytes[self.i];
            if sb == b'\\' {
                self.i += 1;
                if let Some(esc) = self.source[self.i..].chars().next() {
                    self.i += esc.len_utf8();
                }
            } else if sb == quote {
                self.i += 1;
                break;
            } else {
                let Some(sc) = self.source[self.i..].chars().next() else {
                    break;
                };
                self.i += sc.len_utf8();
            }
        }
        self.can_start_regex = false;
        self.prev_was_dot = false;
        self.prev_ends_stmt_safe = true;
    }

    fn scan_ident(&mut self, cur_prev_word: Option<&'a str>, cur_do_while_pending: bool) {
        let start = self.i;
        let Some(first) = self.source[self.i..].chars().next() else {
            return;
        };
        self.i += first.len_utf8();
        while let Some(ch) = self.source[self.i..].chars().next() {
            if ch.is_alphanumeric() || ch == '_' || ch == '$' {
                self.i += ch.len_utf8();
            } else {
                break;
            }
        }
        let word = &self.source[start..self.i];
        self.can_start_regex = !self.prev_was_dot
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
        self.prev_ends_stmt_safe = self.prev_was_dot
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
            self.do_while_pending = true;
        }
        self.prev_word = if !self.prev_was_dot && cur_prev_word == Some("for") && word == "await" {
            Some("for")
        } else {
            (!self.prev_was_dot).then_some(word)
        };
        self.prev_was_dot = false;
    }

    fn scan_number(&mut self) {
        while self.i < self.len
            && (self.bytes[self.i].is_ascii_alphanumeric()
                || self.bytes[self.i] == b'_'
                || self.bytes[self.i] == b'.')
        {
            self.i += 1;
        }
        self.can_start_regex = false;
        self.prev_was_dot = false;
        self.prev_ends_stmt_safe = true;
    }

    fn run(mut self) -> Option<usize> {
        while self.i < self.len {
            if self.in_template {
                if !self.scan_template() {
                    break;
                }
                continue;
            }
            let b = self.bytes[self.i];
            if b == b'/' && self.i + 1 < self.len && self.bytes[self.i + 1] == b'/' {
                self.i += 2;
                while let Some(ch) = self.source[self.i..].chars().next() {
                    self.i += ch.len_utf8();
                    if is_js_line_terminator(ch) {
                        self.saw_newline = true;
                        break;
                    }
                }
                continue;
            }
            if b == b'/' && self.i + 1 < self.len && self.bytes[self.i + 1] == b'*' {
                let rest = &self.source[self.i + 2..];
                let end = rest.find("*/")?;
                if rest[..end].chars().any(is_js_line_terminator) {
                    self.saw_newline = true;
                }
                self.i = self.i + 2 + end + 2;
                continue;
            }
            let Some(ch) = self.source[self.i..].chars().next() else {
                break;
            };
            if ch.is_whitespace() {
                if is_js_line_terminator(ch) {
                    self.saw_newline = true;
                }
                self.i += ch.len_utf8();
                continue;
            }
            if b == b';' {
                self.handle_semicolon();
                continue;
            }
            let snapshot = self.take_token_snapshot();
            self.maybe_mark_stmt_start(b, snapshot.was_block_end);
            self.saw_newline = false;
            if b == b'/' && self.can_start_regex {
                if !self.scan_regex() {
                    return None;
                }
                continue;
            }
            if b == b'\'' || b == b'"' {
                self.scan_string(b);
                continue;
            }
            if b == b'`' {
                self.i += 1;
                self.in_template = true;
                self.prev_was_dot = false;
                self.prev_ends_stmt_safe = false;
                continue;
            }
            if self.handle_template_brace(b) {
                continue;
            }
            if ch.is_alphabetic() || ch == '_' || ch == '$' {
                self.scan_ident(snapshot.prev_word, snapshot.do_while_pending);
                continue;
            }
            if b.is_ascii_digit() {
                self.scan_number();
                continue;
            }
            if self.handle_operator_or_delimiter(b, ch, &snapshot) {
                continue;
            }
            self.can_start_regex = is_regex_after_delimiter(b);
            self.prev_was_dot = b == b'.';
            self.i += ch.len_utf8();
        }
        self.is_top().then_some(self.last_stmt_start).flatten()
    }
}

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

/// Find the byte start of the final top-level statement in a multi-statement script,
/// tracking strings, template `${}`, regex literals, comments, and `()`/`[]`/`{}` depths.
fn find_last_top_level_stmt_start(source: &str) -> Option<usize> {
    Scanner::new(source).run()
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

struct TokenSnapshot<'a> {
    was_expecting_new_stmt: bool,
    was_block_end: bool,
    prev_word: Option<&'a str>,
    prev_was_arrow: bool,
    prev_expects_block: bool,
    do_while_pending: bool,
    stmt_start_ident: bool,
}

impl<'a> Scanner<'a> {
    fn take_token_snapshot(&mut self) -> TokenSnapshot<'a> {
        let snapshot = TokenSnapshot {
            was_expecting_new_stmt: self.expect_new_stmt,
            was_block_end: self.prev_was_block_end,
            prev_word: self.prev_word,
            prev_was_arrow: self.prev_was_arrow,
            prev_expects_block: self.prev_expects_block,
            do_while_pending: self.do_while_pending,
            stmt_start_ident: self.stmt_start_ident,
        };
        self.prev_was_block_end = false;
        self.prev_word = None;
        self.prev_was_arrow = false;
        self.prev_expects_block = false;
        self.do_while_pending = false;
        self.stmt_start_ident = false;
        snapshot
    }

    fn handle_semicolon(&mut self) {
        self.i += 1;
        self.can_start_regex = true;
        self.prev_was_dot = false;
        self.prev_ends_stmt_safe = false;
        self.prev_expects_block = false;
        self.prev_was_block_end = false;
        self.prev_word = None;
        self.prev_was_arrow = false;
        self.saw_newline = false;
        if self.is_top() {
            self.expect_new_stmt = true;
            self.do_while_pending = false;
            self.stmt_decl_expects_block = false;
            self.stmt_start_ident = false;
        }
    }

    fn maybe_mark_stmt_start(&mut self, b: u8, was_block_end: bool) {
        if !self.is_top() {
            return;
        }
        let is_inc_dec =
            matches!(b, b'+' | b'-') && self.i + 1 < self.len && self.bytes[self.i + 1] == b;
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
                let (w, _) = leading_ident(&self.source[self.i..]);
                matches!(w, "else" | "catch" | "finally" | "in" | "of" | "instanceof")
            });
        if self.expect_new_stmt
            || (self.saw_newline && self.prev_ends_stmt_safe && !starts_continuation)
        {
            self.last_stmt_start = Some(self.i);
            self.expect_new_stmt = false;
            let (w, rest) = leading_ident(&self.source[self.i..]);
            self.stmt_decl_expects_block = matches!(w, "function" | "class")
                || (w == "async"
                    && leading_ident(skip_leading_ws_and_comments(rest)).0 == "function");
            self.stmt_start_ident = !w.is_empty();
        }
    }

    fn handle_template_brace(&mut self, b: u8) -> bool {
        let Some(depth) = self.template_brace_depths.last_mut() else {
            return false;
        };
        if b == b'{' {
            *depth += 1;
            self.i += 1;
            self.can_start_regex = true;
            self.prev_was_dot = false;
            self.prev_ends_stmt_safe = false;
            return true;
        }
        if b == b'}' {
            *depth -= 1;
            self.i += 1;
            if *depth == 0 {
                self.template_brace_depths.pop();
                self.in_template = true;
            } else {
                self.can_start_regex = false;
            }
            self.prev_was_dot = false;
            self.prev_ends_stmt_safe = false;
            return true;
        }
        false
    }

    /// Returns `true` when the caller should `continue` immediately without running
    /// the trailing `can_start_regex`/`prev_was_dot` update.
    fn handle_operator_or_delimiter(
        &mut self,
        b: u8,
        ch: char,
        snapshot: &TokenSnapshot<'a>,
    ) -> bool {
        if b == b'.'
            && self.i + 2 < self.len
            && self.bytes[self.i + 1] == b'.'
            && self.bytes[self.i + 2] == b'.'
        {
            self.i += 3;
            self.can_start_regex = true;
            self.prev_was_dot = false;
            self.prev_ends_stmt_safe = false;
            return true;
        }
        if matches!(b, b'+' | b'-') && self.i + 1 < self.len && self.bytes[self.i + 1] == b {
            self.i += 2;
            self.prev_was_dot = false;
            self.prev_ends_stmt_safe = true;
            return true;
        }
        if b == b'=' && self.i + 1 < self.len && self.bytes[self.i + 1] == b'>' {
            self.i += 2;
            self.can_start_regex = true;
            self.prev_was_dot = false;
            self.prev_ends_stmt_safe = false;
            self.prev_was_arrow = true;
            return true;
        }
        match b {
            b':' => {
                if snapshot.stmt_start_ident && self.is_top() {
                    self.prev_expects_block = true;
                }
                self.prev_ends_stmt_safe = false;
            }
            b'(' => {
                let kind = if snapshot.prev_word == Some("while") && snapshot.do_while_pending {
                    ParenKind::DoWhileHeader
                } else if matches!(
                    snapshot.prev_word,
                    Some("if" | "while" | "for" | "with" | "switch" | "catch")
                ) {
                    ParenKind::StmtHeader
                } else {
                    ParenKind::Normal
                };
                self.paren_kinds.push(kind);
                self.paren_depth += 1;
                self.prev_ends_stmt_safe = false;
            }
            b')' => {
                let kind = self.paren_kinds.pop().unwrap_or(ParenKind::Normal);
                self.paren_depth = self.paren_depth.saturating_sub(1);
                match kind {
                    ParenKind::DoWhileHeader => {
                        self.prev_ends_stmt_safe = true;
                        self.prev_was_block_end = true;
                        self.prev_expects_block = false;
                        self.can_start_regex = true;
                        self.prev_was_dot = false;
                        self.i += ch.len_utf8();
                        return true;
                    }
                    ParenKind::StmtHeader => {
                        self.can_start_regex = true;
                        self.prev_ends_stmt_safe = false;
                        self.prev_expects_block = true;
                        self.prev_was_dot = false;
                        self.i += ch.len_utf8();
                        return true;
                    }
                    ParenKind::Normal => {
                        self.prev_ends_stmt_safe = true;
                    }
                }
            }
            b'[' => {
                self.bracket_depth += 1;
                self.prev_ends_stmt_safe = false;
            }
            b']' => {
                self.bracket_depth = self.bracket_depth.saturating_sub(1);
                self.prev_ends_stmt_safe = true;
            }
            b'{' => {
                let at_top = self.is_top();
                let kind = if snapshot.prev_word == Some("do") {
                    BraceKind::DoBlock
                } else if snapshot.prev_was_arrow {
                    BraceKind::ArrowBody
                } else if snapshot.was_expecting_new_stmt
                    || snapshot.prev_expects_block
                    || matches!(
                        snapshot.prev_word,
                        Some("else" | "try" | "catch" | "finally")
                    )
                    || (self.stmt_decl_expects_block && at_top)
                {
                    if at_top {
                        self.stmt_decl_expects_block = false;
                    }
                    BraceKind::Block
                } else {
                    BraceKind::Expr
                };
                self.brace_kinds.push(kind);
                self.brace_depth += 1;
                self.prev_ends_stmt_safe = false;
            }
            b'}' => {
                let kind = self.brace_kinds.pop().unwrap_or(BraceKind::Expr);
                self.brace_depth = self.brace_depth.saturating_sub(1);
                self.prev_ends_stmt_safe = true;
                if self.is_top() {
                    if matches!(kind, BraceKind::Block | BraceKind::DoBlock) {
                        if kind == BraceKind::DoBlock {
                            self.do_while_pending = true;
                        }
                        self.prev_was_block_end = true;
                        self.can_start_regex = true;
                        self.prev_was_dot = false;
                        self.i += ch.len_utf8();
                        return true;
                    }
                    if kind == BraceKind::ArrowBody {
                        self.can_start_regex = true;
                        self.prev_was_dot = false;
                        self.i += ch.len_utf8();
                        return true;
                    }
                }
            }
            _ => {
                self.prev_ends_stmt_safe = false;
            }
        }
        false
    }
}

fn is_regex_after_delimiter(b: u8) -> bool {
    matches!(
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
    )
}
