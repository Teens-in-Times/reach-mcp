//! Grep search pipeline facade.
//!
//! # Module Responsibilities
//! - [`spec`]: Pattern safety analysis (`is_jump_safe`), regex/literal compilation, and
//!   [`GrepSpec`] / [`compile_grep_spec`] construction.
//! - [`engine`]: Traversal job state (`GrepJob`), worker lifecycle (`GrepThread`, `GrepBuilder`),
//!   match primitives, byte-budget accounting, and [`search_grep`].
//! - [`visit`]: Per-file two-stage binary-aware reading, BOM/UTF-8 handling, AST kind filtering,
//!   inline symbol attachment, and `visit_entry` dispatch.
//! - [`scan`]: Line-level and context-window scanning strategies (`match_files_only`,
//!   `scan_with_context`, `scan_jump_safe`, `scan_line_by_line`).
//! - [`post`]: Deterministic match finalization, byte-budget capping, single-pass
//!   `MatchedFileLoader` (sharing loaded bytes between SHA-256 / `SnapshotCache` OCC recording and
//!   AST outline extraction), and passive enclosing-symbol hoisting.

mod engine;
mod post;
mod scan;
mod spec;
#[cfg(test)]
mod tests;
mod visit;

pub(super) use engine::search_grep;
pub(super) use spec::compile_grep_spec;
