//! AST-aware line-kind classification for `grep({ kind })` (uses `tree-sitter` when `ast` is on).
//!
//! Supported kinds: `definition`, `call`, `import`, `comment`, `string`.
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

/// Returns the subset of 1-based `target_lines` in `source` whose AST nodes match `kind_mask`.
/// Returns `None` if the file extension is not a supported AST language or parsing fails.
#[cfg(feature = "ast")]
pub fn filter_lines_by_kind(
    path: &Path,
    source: &str,
    target_lines: &[usize],
    kind_mask: u8,
) -> Option<HashSet<usize>> {
    use std::cell::RefCell;

    if target_lines.is_empty() || kind_mask == 0 {
        return Some(HashSet::new());
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)?;

    let (lang, ts_lang): (AstLang, tree_sitter::Language) = match ext.as_str() {
        "rs" => (AstLang::Rust, tree_sitter_rust::LANGUAGE.into()),
        "py" | "pyi" => (AstLang::Python, tree_sitter_python::LANGUAGE.into()),
        "ts" | "mts" | "cts" => (
            AstLang::TsJs,
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        ),
        "tsx" => (AstLang::TsJs, tree_sitter_typescript::LANGUAGE_TSX.into()),
        "js" | "jsx" | "mjs" | "cjs" => (AstLang::TsJs, tree_sitter_javascript::LANGUAGE.into()),
        _ => return None,
    };

    thread_local! {
        static KIND_PARSER: RefCell<tree_sitter::Parser> = RefCell::new(tree_sitter::Parser::new());
    }

    let tree = KIND_PARSER.with(|cell| {
        let mut parser = cell.borrow_mut();
        parser.set_language(&ts_lang).ok()?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1500);
        let mut cb = |_: &tree_sitter::ParseState| std::time::Instant::now() >= deadline;
        let opts = tree_sitter::ParseOptions::new().progress_callback(&mut cb);
        let src_bytes = source.as_bytes();
        parser.parse_with_options(
            &mut |byte, _| src_bytes.get(byte..).unwrap_or(&[]),
            None,
            Some(opts),
        )
    })?;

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
            if (node_mask & KIND_DEFINITION) != 0 && (kind_mask & KIND_DEFINITION) != 0 {
                // For definitions, match the header/start line rather than the entire body.
                if sorted_targets.binary_search(&start_line).is_ok() {
                    matched.insert(start_line);
                }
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

    Some(matched)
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
        let lines = vec![1, 2, 3, 4];
        let defs = filter_lines_by_kind(path, src, &lines, KIND_DEFINITION).expect("ast");
        assert_eq!(defs, HashSet::from([3]));
        let calls = filter_lines_by_kind(path, src, &lines, KIND_CALL).expect("ast");
        assert_eq!(calls, HashSet::from([4]));
        let imports = filter_lines_by_kind(path, src, &lines, KIND_IMPORT).expect("ast");
        assert_eq!(imports, HashSet::from([1]));
        let comments = filter_lines_by_kind(path, src, &lines, KIND_COMMENT).expect("ast");
        assert_eq!(comments, HashSet::from([2]));
        let strings = filter_lines_by_kind(path, src, &lines, KIND_STRING).expect("ast");
        assert_eq!(strings, HashSet::from([4]));
    }
}
