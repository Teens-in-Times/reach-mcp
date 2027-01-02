//! Fast structural / AST outline and symbol extraction for `Read(outline: true)` and
//! `Read(symbol: "...")` / `path#Symbol`. Uses `tree-sitter` for Rust, Python, TypeScript,
//! TSX, JavaScript, and JSX (when the `ast` feature is enabled), plus zero-dependency
//! heading/section outlines for Markdown and TOML.
//!
//! ## Module Responsibility Map
//! - [`ast`] (`#[cfg(feature = "ast")]`): `tree-sitter` parser lifecycle, timeout guard,
//!   `WalkCtx`, and allocation-lean signature/identifier helpers.
//! - [`ast_walk`] (`#[cfg(feature = "ast")]`): Language-specific AST visitors for Rust,
//!   Python, and TypeScript/JavaScript.
//! - [`ast_kind`]: AST-aware line-kind classification for `grep({ kind })`.
//! - [`heuristic`]: Zero-dependency structural outlines for Markdown and TOML.
//! - [`resolve`]: Symbol query resolution, enclosing/upcoming symbol queries, and leading
//!   doc-comment/attribute expansion.

#[cfg(feature = "ast")]
mod ast;
pub(crate) mod ast_kind;
#[cfg(feature = "ast")]
mod ast_walk;
mod heuristic;
mod resolve;
pub mod sig_diff;

use crate::{
    error::{Failure, Result},
    types::OutlineSymbol,
};
#[cfg(feature = "ast")]
use ast::{Lang, outline_ts};
use heuristic::{outline_markdown, outline_toml};
use std::path::Path;

pub use resolve::{enclosing_symbol_at_line, resolve_symbol_in};
#[cfg(feature = "ast")]
pub use resolve::{enclosing_symbol_with_span, upcoming_symbols_after_bounded};
#[cfg(test)]
use resolve::{expand_leading_docs, resolve_symbol};
pub use sig_diff::{ChangedSymbol, detect_changed_signatures_until};

pub(crate) const MAX_EXTRACTED_SYMBOLS: usize = 4096;

#[derive(Clone)]
pub struct ParsedOutline {
    pub language: &'static str,
    pub symbols: Vec<OutlineSymbol>,
    /// Qualified names parallel to `symbols` (e.g. `Hand::open`, `MyClass.render`).
    pub qualified: Vec<String>,
    /// Actual `def`/`class` header line parallel to `symbols` (defaults to `sym.start_line` when absent/0).
    pub def_lines: Vec<usize>,
    pub truncated: bool,
}

impl ParsedOutline {
    pub fn mem_bytes(&self) -> usize {
        let sym_bytes: usize = self
            .symbols
            .iter()
            .map(|s| {
                std::mem::size_of::<OutlineSymbol>()
                    + s.kind.len()
                    + s.name.len()
                    + s.signature.len()
            })
            .sum();
        let qual_bytes: usize = self
            .qualified
            .iter()
            .map(|q| std::mem::size_of::<String>() + q.len())
            .sum();
        let def_bytes = self.def_lines.len() * std::mem::size_of::<usize>();
        std::mem::size_of::<Self>() + sym_bytes + qual_bytes + def_bytes
    }
}

pub fn is_supported_path(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let builtin = matches!(ext.as_str(), "md" | "markdown" | "toml");
    #[cfg(feature = "ast")]
    {
        builtin
            || matches!(
                ext.as_str(),
                "rs" | "py" | "pyi" | "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs"
            )
    }
    #[cfg(not(feature = "ast"))]
    {
        builtin
    }
}

pub fn extract(path: &Path, source: &str) -> Result<ParsedOutline> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "md" | "markdown" => return Ok(outline_markdown(source)),
        "toml" => return Ok(outline_toml(source)),
        _ => {}
    }
    #[cfg(feature = "ast")]
    {
        let ts_spec: Option<(&'static str, tree_sitter::Language, Lang)> = match ext.as_str() {
            "rs" => Some(("rust", tree_sitter_rust::LANGUAGE.into(), Lang::Rust)),
            "py" | "pyi" => Some(("python", tree_sitter_python::LANGUAGE.into(), Lang::Python)),
            "ts" | "mts" | "cts" => Some((
                "typescript",
                tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
                Lang::TsJs,
            )),
            "tsx" => Some((
                "tsx",
                tree_sitter_typescript::LANGUAGE_TSX.into(),
                Lang::TsJs,
            )),
            "js" | "mjs" | "cjs" | "jsx" => Some((
                "javascript",
                tree_sitter_javascript::LANGUAGE.into(),
                Lang::TsJs,
            )),
            _ => None,
        };
        if let Some((name, ts_lang, lang)) = ts_spec {
            return outline_ts(name, ts_lang, source, lang);
        }
    }
    #[cfg(feature = "ast")]
    const SUPPORTED_EXTS: &str = "rs, py, ts, tsx, js, jsx, md, toml";
    #[cfg(not(feature = "ast"))]
    const SUPPORTED_EXTS: &str = "md, toml";
    Err(Failure::invalid(format!(
        "Outline/symbol extraction is not supported for `.{ext}` files (supported: {SUPPORTED_EXTS})"
    )))
}

#[cfg(test)]
mod tests;
