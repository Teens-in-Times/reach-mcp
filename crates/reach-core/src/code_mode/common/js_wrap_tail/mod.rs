//! Multi-statement REPL top-level tail expression implicit `return` wrapper.
//!
//! - `scanner`: `Scanner` token cursor, literal/comment scanning, and `wrap_cell_tail_return_fn`.
//! - `delimiters`: semicolon, template-brace, delimiter, and statement-start transitions on `Scanner`.
//! - `tests`: unit tests verifying tail-return wrapping rules.

use super::js_wrap::{
    is_js_line_terminator, leading_ident, skip_leading_ws_and_comments,
    strip_trailing_comments_and_semi,
};

mod delimiters;
mod scanner;
#[cfg(test)]
mod tests;

pub(crate) use scanner::wrap_cell_tail_return_fn;
