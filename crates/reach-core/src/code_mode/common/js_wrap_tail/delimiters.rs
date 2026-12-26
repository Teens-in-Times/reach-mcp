use super::scanner::{BraceKind, ParenKind, Scanner};
use super::{leading_ident, skip_leading_ws_and_comments};

pub(super) struct TokenSnapshot<'a> {
    pub(super) was_expecting_new_stmt: bool,
    pub(super) was_block_end: bool,
    pub(super) prev_word: Option<&'a str>,
    pub(super) prev_was_arrow: bool,
    pub(super) prev_expects_block: bool,
    pub(super) do_while_pending: bool,
    pub(super) stmt_start_ident: bool,
}

impl<'a> Scanner<'a> {
    pub(super) fn take_token_snapshot(&mut self) -> TokenSnapshot<'a> {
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

    pub(super) fn handle_semicolon(&mut self) {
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

    pub(super) fn maybe_mark_stmt_start(&mut self, b: u8, was_block_end: bool) {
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

    pub(super) fn handle_template_brace(&mut self, b: u8) -> bool {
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
    pub(super) fn handle_operator_or_delimiter(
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

pub(super) fn is_regex_after_delimiter(b: u8) -> bool {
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
