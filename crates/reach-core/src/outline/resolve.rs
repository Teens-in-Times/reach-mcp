//! Symbol query resolution, enclosing/upcoming symbol queries, and leading doc expansion.

use super::ParsedOutline;
use crate::error::{Code, Failure, Result};
use std::path::Path;

/// Resolve a symbol query (e.g. `open`, `Hand::open`, `MyClass.run`) to a 1-based inclusive
/// `(start_line, end_line)` range, automatically including contiguous leading doc comments.
#[cfg(test)]
pub fn resolve_symbol(path: &Path, source: &str, query: &str) -> Result<(usize, usize)> {
    let q = query.trim();
    if q.is_empty() {
        return Err(Failure::invalid("symbol must not be empty"));
    }
    let parsed = super::extract(path, source)?;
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

pub(super) fn expand_leading_docs(source: &str, start_line: usize, language: &str) -> usize {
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
            "rust" | "typescript" | "tsx" | "javascript" => {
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
                } else if language == "rust" {
                    prev.starts_with("///")
                        || prev.starts_with("//!")
                        || prev.starts_with("//")
                        || prev.starts_with("#[")
                } else {
                    prev.starts_with("///") || prev.starts_with("//") || prev.starts_with('@')
                }
            }
            "python" => prev.starts_with('#') || prev.starts_with('@'),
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
