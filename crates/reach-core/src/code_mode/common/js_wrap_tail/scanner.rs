use super::{
    is_js_line_terminator, leading_ident, skip_leading_ws_and_comments,
    strip_trailing_comments_and_semi,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ParenKind {
    Normal,
    StmtHeader,
    DoWhileHeader,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BraceKind {
    Expr,
    Block,
    DoBlock,
    ArrowBody,
}

pub(super) struct Scanner<'a> {
    pub(super) source: &'a str,
    pub(super) bytes: &'a [u8],
    pub(super) len: usize,
    pub(super) i: usize,
    pub(super) paren_depth: usize,
    pub(super) bracket_depth: usize,
    pub(super) brace_depth: usize,
    pub(super) paren_kinds: Vec<ParenKind>,
    pub(super) brace_kinds: Vec<BraceKind>,
    pub(super) template_brace_depths: Vec<usize>,
    pub(super) in_template: bool,
    pub(super) can_start_regex: bool,
    pub(super) prev_was_dot: bool,
    pub(super) prev_ends_stmt_safe: bool,
    pub(super) prev_expects_block: bool,
    pub(super) prev_was_block_end: bool,
    pub(super) do_while_pending: bool,
    pub(super) stmt_decl_expects_block: bool,
    pub(super) stmt_start_ident: bool,
    pub(super) prev_word: Option<&'a str>,
    pub(super) prev_was_arrow: bool,
    pub(super) saw_newline: bool,
    pub(super) expect_new_stmt: bool,
    pub(super) last_stmt_start: Option<usize>,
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
    pub(super) fn is_top(&self) -> bool {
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
            self.can_start_regex = super::delimiters::is_regex_after_delimiter(b);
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
