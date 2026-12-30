//! AST-aware line-kind classification for `grep({ kind })` (uses `tree-sitter` when `ast` is on).
//!
//! Supported kinds: `definition`, `call`, `import`, `comment`, `string`.
use super::ParsedOutline;
use crate::error::{Failure, Result};
use std::collections::HashSet;
use std::path::Path;

pub const KIND_DEFINITION: u8 = 1 << 0;
pub const KIND_CALL: u8 = 1 << 1;
pub const KIND_IMPORT: u8 = 1 << 2;
pub const KIND_COMMENT: u8 = 1 << 3;
pub const KIND_STRING: u8 = 1 << 4;

/// Parses a `kind` filter string (single kind or comma-separated list) into a bitmask.
pub fn parse_kind_mask(raw: &str) -> Result<u8> {
    let mut mask = 0u8;
    for part in raw.split(',') {
        let token = part.trim().to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        let bit = match token.as_str() {
            "definition" | "def" => KIND_DEFINITION,
            "call" => KIND_CALL,
            "import" => KIND_IMPORT,
            "comment" => KIND_COMMENT,
            "string" => KIND_STRING,
            other => {
                return Err(Failure::invalid(format!(
                    "unknown grep kind '{other}'; expected one of: definition, call, import, comment, string"
                )));
            }
        };
        mask |= bit;
    }
    if mask == 0 {
        return Err(Failure::invalid(
            "grep `kind` must name at least one of: definition, call, import, comment, string",
        ));
    }
    Ok(mask)
}

#[cfg(feature = "ast")]
fn resolve_ast_spec(
    path: &Path,
) -> Option<(
    AstLang,
    &'static str,
    super::ast::Lang,
    tree_sitter::Language,
)> {
    use super::ast::Lang;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)?;
    match ext.as_str() {
        "rs" => Some((
            AstLang::Rust,
            "rust",
            Lang::Rust,
            tree_sitter_rust::LANGUAGE.into(),
        )),
        "py" | "pyi" => Some((
            AstLang::Python,
            "python",
            Lang::Python,
            tree_sitter_python::LANGUAGE.into(),
        )),
        "ts" | "mts" | "cts" => Some((
            AstLang::TsJs,
            "typescript",
            Lang::TsJs,
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        )),
        "tsx" => Some((
            AstLang::TsJs,
            "tsx",
            Lang::TsJs,
            tree_sitter_typescript::LANGUAGE_TSX.into(),
        )),
        "js" | "jsx" | "mjs" | "cjs" => Some((
            AstLang::TsJs,
            "javascript",
            Lang::TsJs,
            tree_sitter_javascript::LANGUAGE.into(),
        )),
        _ => None,
    }
}

#[cfg(feature = "ast")]
fn collect_matching_lines(
    tree: &tree_sitter::Tree,
    lang: AstLang,
    target_lines: &[usize],
    kind_mask: u8,
) -> HashSet<usize> {
    let mut sorted_targets: Vec<usize> = target_lines.to_vec();
    sorted_targets.sort_unstable();
    sorted_targets.dedup();

    let mut matched = HashSet::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;

        // O(log M) subtree pruning: skip subtrees that do not overlap any target line.
        let idx = sorted_targets.partition_point(|&t| t < start_line);
        if idx >= sorted_targets.len() || sorted_targets[idx] > end_line {
            continue;
        }

        let node_mask = classify_node(lang, node.kind());
        if (node_mask & kind_mask) != 0 {
            if (node_mask & KIND_DEFINITION) != 0
                && (kind_mask & KIND_DEFINITION) != 0
                && sorted_targets.binary_search(&start_line).is_ok()
            {
                matched.insert(start_line);
            }
            if (node_mask & !KIND_DEFINITION & kind_mask) != 0 {
                for &t in &sorted_targets[idx..] {
                    if t > end_line {
                        break;
                    }
                    matched.insert(t);
                }
            }
        }

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            let cs = child.start_position().row + 1;
            let ce = child.end_position().row + 1;
            let ci = sorted_targets.partition_point(|&t| t < cs);
            if ci < sorted_targets.len() && sorted_targets[ci] <= ce {
                stack.push(child);
            }
        }
    }
    matched
}

/// Returns the subset of 1-based `target_lines` in `source` whose AST nodes match `kind_mask`.
/// Returns `None` if the file extension is not a supported AST language or parsing fails.
#[cfg(feature = "ast")]
pub fn filter_lines_by_kind(
    path: &Path,
    source: &str,
    target_lines: &[usize],
    kind_mask: u8,
) -> Option<HashSet<usize>> {
    if target_lines.is_empty() || kind_mask == 0 {
        return Some(HashSet::new());
    }
    let (lang, _, _, ts_lang) = resolve_ast_spec(path)?;
    let clean_source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let tree = super::ast::parse_tree_with_timeout(&ts_lang, clean_source).ok()?;
    Some(collect_matching_lines(&tree, lang, target_lines, kind_mask))
}

/// Single-parse combined AST kind filter + optional `ParsedOutline` extraction (`PERF-07`).
/// When `want_outline` is `true` and at least one line survives `kind_mask`, reuses the exact
/// `tree_sitter::Tree` already built for kind filtering — eliminating the second full AST parse!
#[cfg(feature = "ast")]
pub fn filter_lines_and_extract_outline(
    path: &Path,
    source: &str,
    target_lines: &[usize],
    kind_mask: u8,
    want_outline: bool,
) -> (Option<HashSet<usize>>, Option<ParsedOutline>) {
    if target_lines.is_empty() || kind_mask == 0 {
        return (Some(HashSet::new()), None);
    }
    let Some((ast_lang, lang_name, walk_lang, ts_lang)) = resolve_ast_spec(path) else {
        return (None, None);
    };
    let clean_source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let Ok(tree) = super::ast::parse_tree_with_timeout(&ts_lang, clean_source) else {
        return (None, None);
    };
    let matched = collect_matching_lines(&tree, ast_lang, target_lines, kind_mask);
    let outline = if want_outline && !matched.is_empty() {
        Some(super::ast::extract_outline_from_tree(
            lang_name,
            &tree,
            clean_source,
            walk_lang,
        ))
    } else {
        None
    };
    (Some(matched), outline)
}

#[cfg(not(feature = "ast"))]
pub fn filter_lines_by_kind(
    _path: &Path,
    _source: &str,
    _target_lines: &[usize],
    _kind_mask: u8,
) -> Option<HashSet<usize>> {
    None
}

#[cfg(not(feature = "ast"))]
pub fn filter_lines_and_extract_outline(
    _path: &Path,
    _source: &str,
    _target_lines: &[usize],
    _kind_mask: u8,
    _want_outline: bool,
) -> (Option<HashSet<usize>>, Option<ParsedOutline>) {
    (None, None)
}

#[cfg(feature = "ast")]
#[derive(Clone, Copy)]
enum AstLang {
    Rust,
    Python,
    TsJs,
}

#[cfg(feature = "ast")]
fn classify_node(lang: AstLang, kind: &str) -> u8 {
    match kind {
        "line_comment" | "block_comment" | "comment" => return KIND_COMMENT,
        "string_literal" | "raw_string_literal" | "char_literal" | "string" | "template_string"
        | "string_content" => return KIND_STRING,
        _ => {}
    }
    match lang {
        AstLang::Rust => match kind {
            "function_item"
            | "function_signature_item"
            | "struct_item"
            | "enum_item"
            | "trait_item"
            | "impl_item"
            | "type_item"
            | "const_item"
            | "static_item"
            | "mod_item"
            | "macro_definition" => KIND_DEFINITION,
            "call_expression" | "macro_invocation" => KIND_CALL,
            "use_declaration" | "extern_crate_declaration" => KIND_IMPORT,
            _ => 0,
        },
        AstLang::Python => match kind {
            "function_definition" | "class_definition" => KIND_DEFINITION,
            "call" => KIND_CALL,
            "import_statement" | "import_from_statement" => KIND_IMPORT,
            _ => 0,
        },
        AstLang::TsJs => match kind {
            "function_declaration"
            | "generator_function_declaration"
            | "class_declaration"
            | "abstract_class_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "enum_declaration"
            | "method_definition" => KIND_DEFINITION,
            "call_expression" | "new_expression" => KIND_CALL,
            "import_statement" | "import_require_clause" => KIND_IMPORT,
            _ => 0,
        },
    }
}

#[cfg(all(test, feature = "ast"))]
mod tests {
    use super::*;

    #[test]
    fn filters_rust_definitions_calls_imports_and_comments() {
        let src = "\
use std::io;
// call foo() in comment
fn foo() {
    bar(\"foo\");
}
";
        let path = Path::new("sample.rs");
        assert_eq!(
            filter_lines_by_kind(path, src, &[1, 2, 3, 4], KIND_IMPORT),
            Some(HashSet::from([1]))
        );
        assert_eq!(
            filter_lines_by_kind(path, src, &[1, 2, 3, 4], KIND_COMMENT),
            Some(HashSet::from([2]))
        );
        assert_eq!(
            filter_lines_by_kind(path, src, &[1, 2, 3, 4], KIND_DEFINITION),
            Some(HashSet::from([3]))
        );
        assert_eq!(
            filter_lines_by_kind(path, src, &[1, 2, 3, 4], KIND_CALL),
            Some(HashSet::from([4]))
        );
        assert_eq!(
            filter_lines_by_kind(path, src, &[1, 2, 3, 4], KIND_STRING),
            Some(HashSet::from([4]))
        );
    }
}
