//! `tree-sitter` parser lifecycle, timeout guard, walk context, and allocation-lean helpers.

use super::{MAX_EXTRACTED_SYMBOLS, ParsedOutline, ast_walk::walk_node};
use crate::{
    error::{Code, Failure, Result},
    types::OutlineSymbol,
};
use std::cell::RefCell;

pub(super) const MAX_AST_DEPTH: usize = 64;
const PARSE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(1500);
const MAX_SIGNATURE_CHARS: usize = 140;

thread_local! {
    static TS_PARSER: RefCell<tree_sitter::Parser> = RefCell::new(tree_sitter::Parser::new());
}

#[derive(Clone, Copy)]
pub(super) enum Lang {
    Rust,
    Python,
    TsJs,
}

impl Lang {
    pub(super) fn sep(self) -> &'static str {
        match self {
            Self::Rust => "::",
            Self::Python | Self::TsJs => ".",
        }
    }
}

pub(super) struct WalkCtx<'a> {
    pub(super) src: &'a [u8],
    pub(super) lang: Lang,
    symbols: Vec<OutlineSymbol>,
    qualified: Vec<String>,
    def_lines: Vec<usize>,
    pub(super) truncated: bool,
}

impl<'a> WalkCtx<'a> {
    fn new(src: &'a [u8], lang: Lang) -> Self {
        Self {
            src,
            lang,
            symbols: Vec::with_capacity((src.len() / 256).clamp(8, 256)),
            qualified: Vec::with_capacity(8),
            def_lines: Vec::with_capacity(8),
            truncated: false,
        }
    }

    pub(super) fn has_capacity(&self) -> bool {
        self.symbols.len() < MAX_EXTRACTED_SYMBOLS
    }

    pub(super) fn text(&self, node: tree_sitter::Node<'_>) -> &'a str {
        node_text(node, self.src)
    }

    pub(super) fn child_name(&self, node: tree_sitter::Node<'_>) -> &'a str {
        child_name(node, self.src)
    }

    pub(super) fn field_unqualified_type(
        &self,
        node: tree_sitter::Node<'_>,
        field: &str,
    ) -> Option<&'a str> {
        field_unqualified_type(node, field, self.src)
    }

    pub(super) fn push_symbol(
        &mut self,
        parent: Option<&str>,
        depth: usize,
        kind: &str,
        name: &str,
        lines: (usize, usize),
        signature: String,
    ) -> bool {
        self.push_symbol_with_def_line(parent, depth, kind, name, lines, lines.0, signature)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_symbol_with_def_line(
        &mut self,
        parent: Option<&str>,
        depth: usize,
        kind: &str,
        name: &str,
        (start_line, end_line): (usize, usize),
        def_line: usize,
        signature: String,
    ) -> bool {
        if self.symbols.len() >= MAX_EXTRACTED_SYMBOLS {
            self.truncated = true;
            return false;
        }
        let sep = self.lang.sep();
        let qname = format_qualified(parent, sep, name);
        self.symbols.push(OutlineSymbol {
            kind: kind.to_owned(),
            name: name.to_owned(),
            start_line,
            end_line,
            signature,
            depth,
        });
        self.qualified.push(qname);
        self.def_lines.push(def_line);
        true
    }
}

pub(super) fn format_qualified(parent: Option<&str>, sep: &str, name: &str) -> String {
    match parent {
        Some(p) if !p.is_empty() && !name.is_empty() => {
            let mut out = String::with_capacity(p.len() + sep.len() + name.len());
            out.push_str(p);
            out.push_str(sep);
            out.push_str(name);
            out
        }
        _ => name.to_owned(),
    }
}

/// Build a compact single-line symbol signature directly into one `String` buffer
/// without intermediate `Vec<&str>`, `join`, or `truncate_chars` allocations.
pub(super) fn clean_sig(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SIGNATURE_CHARS + 3));
    let mut char_count = 0usize;
    let mut truncated = false;

    for (line_idx, line) in raw.lines().take(3).enumerate() {
        let trimmed = line.trim();
        if line_idx > 0 && !out.is_empty() && !trimmed.is_empty() {
            if char_count >= MAX_SIGNATURE_CHARS {
                truncated = true;
                break;
            }
            out.push(' ');
            char_count += 1;
        }
        let segment = match trimmed.find('{') {
            Some(brace) => &trimmed[..brace],
            None => trimmed,
        };
        for ch in segment.chars() {
            if char_count >= MAX_SIGNATURE_CHARS {
                truncated = true;
                break;
            }
            out.push(ch);
            char_count += 1;
        }
        if trimmed.contains('{') || truncated {
            break;
        }
    }

    let trimmed_len = out
        .trim_end_matches(|c: char| c.is_whitespace() || c == ':')
        .len();
    out.truncate(trimmed_len);
    if truncated {
        out.push_str("...");
    }
    out
}

pub(super) fn parse_tree_with_timeout(
    ts_lang: &tree_sitter::Language,
    source: &str,
) -> Result<tree_sitter::Tree> {
    parse_tree_with_deadline(ts_lang, source, std::time::Instant::now() + PARSE_TIMEOUT)
}

pub(super) fn parse_tree_with_deadline(
    ts_lang: &tree_sitter::Language,
    source: &str,
    deadline: std::time::Instant,
) -> Result<tree_sitter::Tree> {
    if std::time::Instant::now() >= deadline {
        return Err(Failure::new(
            Code::Internal,
            "AST parse timed out",
            "Read the file directly instead.",
        ));
    }
    TS_PARSER.with(|cell| {
        let mut parser = cell.borrow_mut();
        parser.set_language(ts_lang).map_err(|e| {
            Failure::new(
                Code::Internal,
                format!("AST parser init failed: {e}"),
                "Read the file directly instead.",
            )
        })?;
        let mut timed_out = false;
        let src_bytes = source.as_bytes();
        let mut input = |byte_offset: usize, _position: tree_sitter::Point| -> &[u8] {
            src_bytes.get(byte_offset..).unwrap_or(&[])
        };
        let parsed = {
            let mut progress = |_state: &tree_sitter::ParseState| -> bool {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    true
                } else {
                    false
                }
            };
            let opts = tree_sitter::ParseOptions::new().progress_callback(&mut progress);
            parser.parse_with_options(&mut input, None, Some(opts))
        };
        match parsed {
            Some(tree) => Ok(tree),
            None => {
                parser.reset();
                Err(Failure::new(
                    Code::Internal,
                    if timed_out {
                        "AST parse timed out"
                    } else {
                        "AST parse failed"
                    },
                    "Read the file directly instead.",
                ))
            }
        }
    })
}

pub(super) fn extract_outline_from_tree(
    language_name: &'static str,
    tree: &tree_sitter::Tree,
    source: &str,
    lang: Lang,
) -> ParsedOutline {
    let mut ctx = WalkCtx::new(source.as_bytes(), lang);
    walk_node(tree.root_node(), None, 0, &mut ctx);
    ParsedOutline {
        language: language_name,
        symbols: ctx.symbols,
        qualified: ctx.qualified,
        def_lines: ctx.def_lines,
        truncated: ctx.truncated,
    }
}

pub(super) fn outline_ts(
    language_name: &'static str,
    ts_lang: tree_sitter::Language,
    source: &str,
    lang: Lang,
) -> Result<ParsedOutline> {
    let tree = parse_tree_with_timeout(&ts_lang, source)?;
    Ok(extract_outline_from_tree(
        language_name,
        &tree,
        source,
        lang,
    ))
}

pub(super) fn node_text<'a>(node: tree_sitter::Node<'_>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

pub(super) fn child_name<'a>(node: tree_sitter::Node<'_>, src: &'a [u8]) -> &'a str {
    if let Some(n) = node.child_by_field_name("name") {
        return node_text(n, src).trim();
    }
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        if matches!(
            ch.kind(),
            "identifier" | "type_identifier" | "property_identifier"
        ) {
            return node_text(ch, src).trim();
        }
    }
    ""
}

pub(super) fn field_unqualified_type<'a>(
    node: tree_sitter::Node<'_>,
    field: &str,
    src: &'a [u8],
) -> Option<&'a str> {
    node.child_by_field_name(field)
        .map(|n| {
            let text = node_text(n, src).trim();
            text.split('<').next().unwrap_or(text).trim()
        })
        .filter(|t| !t.is_empty())
}
