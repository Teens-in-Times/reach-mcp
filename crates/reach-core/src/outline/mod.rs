//! Fast structural / AST outline and symbol extraction for `Read(outline: true)` and
//! `Read(symbol: "...")` / `path#Symbol`. Uses `tree-sitter` for Rust, Python, TypeScript,
//! TSX, JavaScript, and JSX (when the `ast` feature is enabled), plus zero-dependency
//! heading/section outlines for Markdown and TOML.
#[cfg(feature = "ast")]
mod ast;
pub(crate) mod ast_kind;

#[cfg(feature = "ast")]
use ast::{Lang, outline_ts};

use crate::{
    error::{Code, Failure, Result},
    types::OutlineSymbol,
};
use std::path::Path;

const MAX_EXTRACTED_SYMBOLS: usize = 4096;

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

/// Resolve a symbol query (e.g. `open`, `Hand::open`, `MyClass.run`) to a 1-based inclusive
/// `(start_line, end_line)` range, automatically including contiguous leading doc comments.
#[cfg(test)]
pub fn resolve_symbol(path: &Path, source: &str, query: &str) -> Result<(usize, usize)> {
    let q = query.trim();
    if q.is_empty() {
        return Err(Failure::invalid("symbol must not be empty"));
    }
    let parsed = extract(path, source)?;
    resolve_symbol_in(path, source, &parsed, q)
}

/// Return the qualified name of the innermost symbol covering 1-based `line`,
/// preferring the smallest line span and breaking ties by greatest nesting `depth`.
pub fn enclosing_symbol_at_line(parsed: &ParsedOutline, line: usize) -> Option<String> {
    if line == 0 {
        return None;
    }
    parsed
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, sym)| sym.start_line <= line && line <= sym.end_line)
        .min_by_key(|(_, sym)| (sym.end_line - sym.start_line, std::cmp::Reverse(sym.depth)))
        .and_then(|(i, _)| parsed.qualified.get(i).cloned())
}

/// Return the innermost symbol covering 1-based `line` formatted with its line span,
/// e.g. `Hand::open (L42-98)`.
#[cfg(feature = "ast")]
pub fn enclosing_symbol_with_span(parsed: &ParsedOutline, line: usize) -> Option<String> {
    if line == 0 {
        return None;
    }
    parsed
        .symbols
        .iter()
        .enumerate()
        .filter_map(|(i, sym)| {
            let def_line = parsed
                .def_lines
                .get(i)
                .copied()
                .filter(|&l| l > 0)
                .unwrap_or(sym.start_line);
            (def_line <= line && line <= sym.end_line).then_some((i, sym, def_line))
        })
        .min_by_key(|(_, sym, def_line)| {
            (
                sym.end_line.saturating_sub(*def_line),
                std::cmp::Reverse(sym.depth),
            )
        })
        .and_then(|(i, sym, def_line)| {
            let qual = parsed.qualified.get(i)?;
            let display_kind = if sym.kind == "def" {
                "fn"
            } else {
                sym.kind.as_str()
            };
            if def_line == line {
                Some(format!(
                    "def {display_kind} {qual} (L{def_line}-{})",
                    sym.end_line
                ))
            } else {
                Some(format!(
                    "{display_kind} {qual} (L{def_line}-{})",
                    sym.end_line
                ))
            }
        })
}

/// Return up to `limit` compact upcoming symbol entries starting at or after `next_line`,
/// bounded by `max_bytes` total wire byte cost.
#[cfg(feature = "ast")]
pub fn upcoming_symbols_after_bounded(
    parsed: &ParsedOutline,
    next_line: usize,
    limit: usize,
    max_bytes: usize,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut used = 0usize;
    for (i, sym) in parsed.symbols.iter().enumerate() {
        if sym.start_line < next_line {
            continue;
        }
        if out.len() >= limit {
            break;
        }
        let Some(qual) = parsed.qualified.get(i) else {
            continue;
        };
        let entry = format!(
            "{} {} (L{}-{})",
            sym.kind, qual, sym.start_line, sym.end_line
        );
        let cost = entry.len() + 4;
        if used + cost > max_bytes {
            break;
        }
        used += cost;
        out.push(entry);
    }
    out
}

pub fn resolve_symbol_in(
    path: &Path,
    source: &str,
    parsed: &ParsedOutline,
    query: &str,
) -> Result<(usize, usize)> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let raw_q = query.trim();
    if raw_q.is_empty() {
        return Err(Failure::invalid("symbol must not be empty"));
    }
    // Optional kind filter syntax: e.g. `struct:Hand`, `impl:Hand`, `fn:open`.
    // Never confuse Rust `::` qualified paths with a single-colon kind prefix.
    let (kind_filter, q) = match raw_q.split_once(':') {
        Some((k, rest))
            if !k.is_empty()
                && !rest.starts_with(':')
                && !rest.trim().is_empty()
                && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') =>
        {
            (Some(k.to_ascii_lowercase()), rest.trim())
        }
        _ => (None, raw_q),
    };
    let q_norm = q.replace('.', "::");
    let q_lower = q_norm.to_ascii_lowercase();

    let kind_ok = |i: usize| -> bool {
        kind_filter
            .as_deref()
            .is_none_or(|k| parsed.symbols[i].kind.eq_ignore_ascii_case(k))
    };
    let match_indices = |pred: &dyn Fn(usize) -> bool| -> Vec<usize> {
        (0..parsed.symbols.len())
            .filter(|&i| kind_ok(i) && pred(i))
            .collect()
    };

    // Priority: exact qualified -> exact bare -> case-insensitive exact -> case-insensitive substring.
    // When no explicit kind filter is given and both a definition and `impl` block(s) match,
    // prefer the non-`impl` definition so `#Hand` resolves `struct Hand` cleanly instead of
    // colliding with `impl Hand`.
    let prefer_def = |list: Vec<usize>| -> Vec<usize> {
        if kind_filter.is_some() || list.len() <= 1 {
            return list;
        }
        let defs: Vec<usize> = list
            .iter()
            .copied()
            .filter(|&i| parsed.symbols[i].kind != "impl")
            .collect();
        if defs.len() == 1 { defs } else { list }
    };
    let tiers: [&dyn Fn(usize) -> bool; 4] = [
        &|i| parsed.qualified[i].replace('.', "::") == q_norm,
        &|i| parsed.symbols[i].name == q,
        &|i| {
            parsed.qualified[i].replace('.', "::").to_ascii_lowercase() == q_lower
                || parsed.symbols[i].name.to_ascii_lowercase() == q_lower
        },
        &|i| {
            parsed.qualified[i]
                .replace('.', "::")
                .to_ascii_lowercase()
                .contains(&q_lower)
        },
    ];
    let candidates = prefer_def(
        tiers
            .into_iter()
            .map(match_indices)
            .find(|m| !m.is_empty())
            .unwrap_or_default(),
    );

    match candidates.as_slice() {
        [] => Err(Failure::new(
            Code::NotFound,
            format!(
                "Symbol `{q}` not found in {} ({} symbols indexed)",
                crate::util::clean_path(path).display(),
                parsed.symbols.len()
            ),
            "Use Read with `outline: true` to list available symbols and line ranges.",
        )),
        [idx] => {
            let sym = &parsed.symbols[*idx];
            let start = expand_leading_docs(source, sym.start_line, parsed.language);
            Ok((start, sym.end_line))
        }
        many => {
            let listed: Vec<String> = many
                .iter()
                .take(10)
                .map(|&i| {
                    let s = &parsed.symbols[i];
                    format!("{} (L{}-{})", parsed.qualified[i], s.start_line, s.end_line)
                })
                .collect();
            Err(Failure::new(
                Code::AmbiguousMatch,
                format!("Multiple symbols matched `{q}`: {}", listed.join(", ")),
                "Pass a qualified symbol name (e.g. `Type::method`) or explicit `:start-end` range.",
            ))
        }
    }
}

fn expand_leading_docs(source: &str, start_line: usize, language: &str) -> usize {
    if start_line <= 1 || language == "markdown" {
        return start_line;
    }
    let bytes = source.as_bytes();
    let Some(mut pos) = memchr::memchr_iter(b'\n', bytes).nth(start_line - 2) else {
        return start_line;
    };
    let mut cur = start_line;
    let mut in_block_comment = false;
    let mut block_entry_cur = start_line;
    while cur > 1 {
        let line_start = memchr::memrchr(b'\n', &bytes[..pos]).map_or(0, |nl| nl + 1);
        let raw = &source[line_start..pos];
        let prev = raw.strip_suffix('\n').unwrap_or(raw).trim();
        let is_doc = match language {
            "rust" => {
                if in_block_comment {
                    if prev.contains("/*") {
                        if !prev.starts_with("/*") {
                            cur = block_entry_cur;
                            in_block_comment = false;
                            break;
                        }
                        in_block_comment = false;
                    }
                    true
                } else if prev.ends_with("*/") {
                    if prev.starts_with("/*") {
                        prev.find("*/") == Some(prev.len() - 2)
                    } else if !prev.contains("/*") {
                        in_block_comment = true;
                        block_entry_cur = cur;
                        true
                    } else {
                        false
                    }
                } else {
                    prev.starts_with("///")
                        || prev.starts_with("//!")
                        || prev.starts_with("//")
                        || prev.starts_with("#[")
                }
            }
            "python" => prev.starts_with('#') || prev.starts_with('@'),
            "typescript" | "tsx" | "javascript" => {
                if in_block_comment {
                    if prev.contains("/*") {
                        if !prev.starts_with("/*") {
                            cur = block_entry_cur;
                            in_block_comment = false;
                            break;
                        }
                        in_block_comment = false;
                    }
                    true
                } else if prev.ends_with("*/") {
                    if prev.starts_with("/*") {
                        prev.find("*/") == Some(prev.len() - 2)
                    } else if !prev.contains("/*") {
                        in_block_comment = true;
                        block_entry_cur = cur;
                        true
                    } else {
                        false
                    }
                } else {
                    prev.starts_with("///") || prev.starts_with("//") || prev.starts_with('@')
                }
            }
            "toml" => prev.starts_with('#'),
            _ => false,
        };
        if is_doc {
            cur -= 1;
            if line_start == 0 {
                break;
            }
            pos = line_start - 1;
        } else {
            break;
        }
    }
    if in_block_comment {
        cur = block_entry_cur;
    }
    cur
}

fn outline_markdown(source: &str) -> ParsedOutline {
    let lines: Vec<&str> = source.lines().collect();
    let total = lines.len().max(1);
    let mut raw: Vec<(usize, usize, String)> = Vec::new();
    let mut fence: Option<(u8, usize)> = None;
    let mut truncated = false;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let bytes = trimmed.as_bytes();
        if let Some(&fc) = bytes.first()
            && (fc == b'`' || fc == b'~')
        {
            let flen = bytes.iter().take_while(|&&b| b == fc).count();
            if flen >= 3 {
                if let Some((open_ch, open_len)) = fence {
                    if fc == open_ch && flen >= open_len && trimmed[flen..].trim().is_empty() {
                        fence = None;
                    }
                    continue;
                } else if fc != b'`' || !trimmed[flen..].contains('`') {
                    fence = Some((fc, flen));
                    continue;
                }
            }
        }
        if fence.is_some() {
            continue;
        }
        let hashes = bytes.iter().take_while(|&&b| b == b'#').count();
        if (1..=6).contains(&hashes) && bytes.get(hashes) == Some(&b' ') {
            let title = trimmed[hashes..].trim().to_owned();
            if !title.is_empty() {
                if raw.len() >= MAX_EXTRACTED_SYMBOLS {
                    truncated = true;
                    break;
                }
                raw.push((idx + 1, hashes, title));
            }
        }
    }
    let mut symbols = Vec::with_capacity(raw.len());
    let mut qualified = Vec::with_capacity(raw.len());
    for i in 0..raw.len() {
        let (start, level, ref title) = raw[i];
        let end = raw[i + 1..]
            .iter()
            .find(|(_, l, _)| *l <= level)
            .map(|(next_start, _, _)| next_start.saturating_sub(1))
            .unwrap_or(total);
        symbols.push(OutlineSymbol {
            kind: format!("h{level}"),
            name: title.clone(),
            start_line: start,
            end_line: end.max(start),
            signature: format!("{} {}", "#".repeat(level), title),
            depth: level.saturating_sub(1),
        });
        qualified.push(title.clone());
    }
    ParsedOutline {
        language: "markdown",
        symbols,
        qualified,
        def_lines: vec![],
        truncated,
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' => return &line[..i],
                _ => {}
            }
        }
        i += 1;
    }
    line
}

fn update_toml_state(line: &str, in_multiline: &mut Option<u8>, bracket_depth: &mut usize) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        if let Some(delim) = *in_multiline {
            if delim == b'"' && bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if i + 2 < bytes.len()
                && bytes[i] == delim
                && bytes[i + 1] == delim
                && bytes[i + 2] == delim
            {
                *in_multiline = None;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            break;
        }
        if (b == b'"' || b == b'\'')
            && i + 2 < bytes.len()
            && bytes[i + 1] == b
            && bytes[i + 2] == b
        {
            *in_multiline = Some(b);
            i += 3;
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'[' => *bracket_depth = bracket_depth.saturating_add(1),
            b']' => *bracket_depth = bracket_depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
}

fn outline_toml(source: &str) -> ParsedOutline {
    let lines: Vec<&str> = source.lines().collect();
    let total = lines.len().max(1);
    let mut raw: Vec<(usize, String)> = Vec::new();
    let mut in_multiline: Option<u8> = None;
    let mut bracket_depth = 0usize;
    let mut truncated = false;
    for (idx, line) in lines.iter().enumerate() {
        if in_multiline.is_none() && bracket_depth == 0 {
            let t = strip_toml_comment(line).trim();
            if t.starts_with('[') && t.ends_with(']') {
                let name = t.trim_matches(['[', ']']).trim().to_owned();
                if !name.is_empty() {
                    if raw.len() >= MAX_EXTRACTED_SYMBOLS {
                        truncated = true;
                        break;
                    }
                    raw.push((idx + 1, name));
                }
                continue;
            }
        }
        update_toml_state(line, &mut in_multiline, &mut bracket_depth);
    }
    let mut symbols = Vec::with_capacity(raw.len());
    let mut qualified = Vec::with_capacity(raw.len());
    for i in 0..raw.len() {
        let (start, ref name) = raw[i];
        let end = raw
            .get(i + 1)
            .map(|(ns, _)| ns.saturating_sub(1))
            .unwrap_or(total);
        symbols.push(OutlineSymbol {
            kind: "section".into(),
            name: name.clone(),
            start_line: start,
            end_line: end.max(start),
            signature: format!("[{name}]"),
            depth: usize::from(name.contains('.')),
        });
        qualified.push(name.clone());
    }
    ParsedOutline {
        language: "toml",
        symbols,
        qualified,
        def_lines: vec![],
        truncated,
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, feature = "ast"))]
mod r3_fix_e_tests {
    use super::*;

    #[test]
    fn decorated_python_function_tags_def_line_not_decorator() {
        let src = "@app.route(\"/health\")\ndef health():\n    return True\n";
        let parsed = extract(Path::new("app.py"), src).expect("parse py");
        assert_eq!(enclosing_symbol_with_span(&parsed, 1), None);
        assert_eq!(
            enclosing_symbol_with_span(&parsed, 2).as_deref(),
            Some("def fn health (L2-3)")
        );
        assert_eq!(
            enclosing_symbol_with_span(&parsed, 3).as_deref(),
            Some("fn health (L2-3)")
        );
    }

    #[test]
    fn multiline_decorated_python_function_preserves_outer_span_and_tags_def_line() {
        let src = "@app.route(\n    \"/health\",\n    methods=[\"GET\"],\n)\ndef health():\n    return True\n";
        let parsed = extract(Path::new("app.py"), src).expect("parse py");
        assert_eq!(parsed.symbols[0].start_line, 1);
        assert_eq!(parsed.symbols[0].end_line, 6);
        assert_eq!(parsed.def_lines[0], 5);
        assert_eq!(
            resolve_symbol_in(Path::new("app.py"), src, &parsed, "health").expect("resolve"),
            (1, 6)
        );
        assert_eq!(enclosing_symbol_with_span(&parsed, 1), None);
        assert_eq!(enclosing_symbol_with_span(&parsed, 4), None);
        assert_eq!(
            enclosing_symbol_with_span(&parsed, 5).as_deref(),
            Some("def fn health (L5-6)")
        );
        assert_eq!(
            enclosing_symbol_with_span(&parsed, 6).as_deref(),
            Some("fn health (L5-6)")
        );
    }

    #[test]
    fn decorated_python_method_inside_class_falls_back_to_class_on_decorator() {
        let src = "class Foo:\n    @staticmethod\n    def bar():\n        return 1\n";
        let parsed = extract(Path::new("foo.py"), src).expect("parse py");
        assert_eq!(
            enclosing_symbol_with_span(&parsed, 2).as_deref(),
            Some("class Foo (L1-4)")
        );
        assert_eq!(
            enclosing_symbol_with_span(&parsed, 3).as_deref(),
            Some("def method Foo.bar (L3-4)")
        );
        assert_eq!(
            enclosing_symbol_with_span(&parsed, 4).as_deref(),
            Some("method Foo.bar (L3-4)")
        );
    }
}
