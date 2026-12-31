// Adapted in part from QwinkleTee/fastsh (MIT License)
//! AST and zero-dependency declaration-line file outlines plus `#Symbol` slice resolution.

use super::super::{CachedSnapshot, OutlineFile, OutlineSymbol, ReadEntry, SnapshotCache};
use super::dispatch::{
    lookup_fresh_snapshot, meta_stamp, open_file_for_read, verified_non_racy_stamp,
};
use super::path_spec::{CacheCtx, FileSliceOpts, ReadOpts, validate_since_sha256};
use super::snapshot_read::read_file_from_snapshot;
use crate::{
    changes,
    error::{Failure, Result},
};
use std::{io::Read, path::Path, sync::Arc, time::SystemTime};

pub(super) fn code_language_for_ext(ext: &str) -> Option<&'static str> {
    match ext {
        "rs" => Some("rust"),
        "py" | "pyi" => Some("python"),
        "ts" | "mts" | "cts" => Some("typescript"),
        "tsx" => Some("tsx"),
        "js" | "mjs" | "cjs" | "jsx" => Some("javascript"),
        "go" => Some("go"),
        "java" => Some("java"),
        "cs" => Some("csharp"),
        "kt" | "kts" => Some("kotlin"),
        "c" | "h" => Some("c"),
        "cc" | "cpp" | "cxx" | "hpp" => Some("cpp"),
        "rb" => Some("ruby"),
        _ => None,
    }
}

fn parse_c_top_level_fn(tr: &str) -> Option<String> {
    if tr.ends_with(';') || !tr.contains('(') || !tr.contains(')') {
        return None;
    }
    let before_paren = tr.split_once('(')?.0.trim_end();
    if before_paren.is_empty() || before_paren.contains('=') {
        return None;
    }
    let name_start = before_paren
        .char_indices()
        .rev()
        .find(|&(_, c)| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |(p, c)| p + c.len_utf8());
    let name = &before_paren[name_start..];
    let prefix = before_paren[..name_start].trim();
    if name.is_empty()
        || prefix.is_empty()
        || name.as_bytes()[0].is_ascii_digit()
        || matches!(
            name,
            "if" | "for" | "while" | "switch" | "return" | "sizeof" | "alignof" | "defined"
        )
    {
        return None;
    }
    let after_close = tr.rsplit_once(')')?.1.trim();
    if after_close.is_empty()
        || after_close.starts_with('{')
        || after_close.starts_with("const")
        || after_close.starts_with("noexcept")
    {
        Some(name.to_owned())
    } else {
        None
    }
}

fn parse_fallback_decl(line: &str, language: &str) -> Option<(&'static str, String, usize)> {
    let indent_bytes = line
        .as_bytes()
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count();
    if indent_bytes > 8 {
        return None;
    }
    let tr = line[indent_bytes..].trim();
    if tr.is_empty()
        || tr.starts_with("//")
        || tr.starts_with("/*")
        || tr.starts_with('*')
        || tr.starts_with('#')
    {
        return None;
    }
    let stripped = tr
        .strip_prefix("pub(crate) ")
        .or_else(|| tr.strip_prefix("pub(super) "))
        .or_else(|| tr.strip_prefix("pub "))
        .or_else(|| tr.strip_prefix("export default "))
        .or_else(|| tr.strip_prefix("export "))
        .or_else(|| tr.strip_prefix("public "))
        .or_else(|| tr.strip_prefix("private "))
        .or_else(|| tr.strip_prefix("protected "))
        .unwrap_or(tr);
    let stripped = stripped.strip_prefix("static ").unwrap_or(stripped);
    let stripped = stripped
        .strip_prefix("async ")
        .or_else(|| stripped.strip_prefix("unsafe "))
        .unwrap_or(stripped);
    let stripped = stripped.strip_prefix("const fn ").map_or(stripped, |r| {
        let _ = r;
        &stripped[6..]
    });

    for &(kw, kind) in &[
        ("fn ", "fn"),
        ("func ", "fn"),
        ("def ", "def"),
        ("function ", "fn"),
        ("struct ", "struct"),
        ("enum ", "enum"),
        ("trait ", "trait"),
        ("interface ", "interface"),
        ("class ", "class"),
        ("impl<", "impl"),
        ("impl ", "impl"),
        ("mod ", "mod"),
        ("type ", "type"),
        ("module ", "mod"),
    ] {
        if let Some(rest) = stripped.strip_prefix(kw) {
            let token_src = if kw == "impl<" {
                // Skip `<...>` generic parameter list on `impl<T> Foo`.
                rest.split_once('>').map_or(rest, |(_, after)| after)
            } else {
                rest
            };
            let t = token_src.trim_start();
            // For `func (r *Recv) Method(...)` in Go, skip receiver `( ... )`.
            let t = if kw == "func " && t.starts_with('(') {
                t.split_once(')').map_or(t, |(_, after)| after.trim_start())
            } else {
                t
            };
            let name_len = t
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'$' | b':'))
                .count();
            if name_len > 0 {
                let name = t[..name_len].to_owned();
                let depth = usize::from(indent_bytes >= 2);
                return Some((kind, name, depth));
            }
        }
    }
    if ((indent_bytes == 0 && matches!(language, "c" | "cpp"))
        || (indent_bytes <= 8 && matches!(language, "java" | "csharp")))
        && let Some(c_fn) = parse_c_top_level_fn(stripped)
    {
        return Some(("fn", c_fn, usize::from(indent_bytes >= 2)));
    }
    None
}

/// Zero-dependency declaration-line outline fallback used for non-Tree-sitter code languages
/// in directory mode and for all code files when compiled with `--no-default-features`.
pub(super) fn fallback_extract_code_outline(
    path: &Path,
    source: &str,
) -> Option<crate::outline::ParsedOutline> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let language = code_language_for_ext(&ext)?;
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let lines: Vec<&str> = source.lines().collect();
    let total = lines.len().max(1);

    let mut raw_syms: Vec<(usize, &'static str, String, usize, String)> = Vec::new();
    let mut truncated = false;
    for (idx, line) in lines.iter().enumerate() {
        if let Some((kind, name, depth)) = parse_fallback_decl(line, language) {
            if raw_syms.len() >= crate::outline::MAX_EXTRACTED_SYMBOLS {
                truncated = true;
                break;
            }
            let sig_raw = line
                .trim()
                .split_once('{')
                .map_or(line.trim(), |(h, _)| h)
                .trim_end_matches(|c: char| c.is_whitespace() || c == ':' || c == ';');
            let (sig_cow, _) = crate::util::truncate_chars_cow(sig_raw, 140);
            raw_syms.push((idx + 1, kind, name, depth, sig_cow.into_owned()));
        }
    }

    let mut symbols = Vec::with_capacity(raw_syms.len());
    let mut qualified = Vec::with_capacity(raw_syms.len());
    for i in 0..raw_syms.len() {
        let (start_line, kind, ref name, depth, ref signature) = raw_syms[i];
        let end_line = raw_syms[i + 1..]
            .iter()
            .find(|(_, _, _, d, _)| *d <= depth)
            .map_or(total, |(next_s, _, _, _, _)| next_s.saturating_sub(1))
            .max(start_line);
        symbols.push(OutlineSymbol {
            kind: kind.to_owned(),
            name: name.clone(),
            start_line,
            end_line,
            signature: signature.clone(),
            depth,
        });
        qualified.push(name.clone());
    }

    Some(crate::outline::ParsedOutline {
        language,
        symbols,
        qualified,
        def_lines: Vec::new(),
        truncated,
    })
}

pub(super) fn outline_symbol_matches(
    re: &regex::Regex,
    sym: &OutlineSymbol,
    qualified: Option<&str>,
) -> bool {
    if re.is_match(&sym.signature) || re.is_match(&sym.name) {
        return true;
    }
    if let Some(q) = qualified
        && (re.is_match(q) || re.is_match(&format!("{} {q}", sym.kind)))
    {
        return true;
    }
    re.is_match(&format!("{} {}", sym.kind, sym.name))
}

pub(super) fn get_or_extract_outline(
    path: &Path,
    canon_path: &Path,
    sha256: &str,
    text: &str,
    cache: Option<&SnapshotCache>,
) -> Result<Arc<crate::outline::ParsedOutline>> {
    let lang_key = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if let Some(c) = cache
        && let Some(hit) = c.get_outline(canon_path, sha256, &lang_key)
    {
        return Ok(hit);
    }
    let extracted = match crate::outline::extract(path, text) {
        Ok(p) => p,
        Err(e) => {
            #[cfg(not(feature = "ast"))]
            if let Some(fallback) = fallback_extract_code_outline(path, text) {
                fallback
            } else {
                return Err(e);
            }
            #[cfg(feature = "ast")]
            {
                return Err(e);
            }
        }
    };
    let parsed = Arc::new(extracted);
    if let Some(c) = cache {
        c.insert_outline(canon_path, sha256, &lang_key, Arc::clone(&parsed));
    }
    Ok(parsed)
}

fn load_cached_or_read_text(
    canon_path: &Path,
    cache_ctx: CacheCtx<'_>,
) -> Result<(Arc<CachedSnapshot>, bool)> {
    if let Some(hit) = lookup_fresh_snapshot(canon_path, cache_ctx) {
        return Ok((hit, true));
    }
    let mut file = open_file_for_read(canon_path)?;
    let read_start = SystemTime::now();
    let before_meta = file.metadata().ok();
    let before_stamp = before_meta.as_ref().and_then(meta_stamp);
    let cap = before_meta.as_ref().map_or(0, |m| {
        usize::try_from(m.len())
            .unwrap_or(usize::MAX)
            .min(changes::MAX_FILE + 1)
    });
    let mut bytes = Vec::with_capacity(cap);
    Read::by_ref(&mut file)
        .take(changes::MAX_FILE as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > changes::MAX_FILE {
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }
    let after_stamp = file.metadata().ok().and_then(|m| meta_stamp(&m));
    let stamp = verified_non_racy_stamp(read_start, before_stamp, after_stamp);
    let snap = Arc::new(CachedSnapshot::from_utf8_bytes(bytes, None, stamp)?);
    Ok((snap, false))
}

pub(super) fn read_file_outline(
    path: &Path,
    canon_path: &Path,
    limit: usize,
    matcher: Option<&regex::Regex>,
    cache_ctx: CacheCtx<'_>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    let (snap, from_cache) = load_cached_or_read_text(canon_path, cache_ctx)?;
    let text = match snap.bytes.as_str() {
        Some(s) => s,
        None => changes::text(&snap.bytes)?,
    };
    let parsed = get_or_extract_outline(path, canon_path, &snap.sha256, text, cache_ctx.cache)?;
    if !from_cache && let Some(c) = cache_ctx.cache {
        c.insert_snapshot_canonical(cache_ctx.owner, canon_path, Arc::clone(&snap));
    }
    let mut kept = Vec::new();
    let mut truncated = parsed.truncated;
    for (idx, sym) in parsed.symbols.iter().enumerate() {
        if let Some(re) = matcher
            && !outline_symbol_matches(re, sym, parsed.qualified.get(idx).map(String::as_str))
        {
            continue;
        }
        let cost = sym.signature.len() + sym.name.len() + 32;
        if kept.len() >= limit || (cost > *budget && !kept.is_empty()) {
            truncated = true;
            break;
        }
        *budget = budget.saturating_sub(cost);
        kept.push(sym.clone());
    }
    Ok(ReadEntry::Outline(OutlineFile {
        path: crate::util::clean_path(path),
        sha256: snap.sha256.clone(),
        language: parsed.language.to_owned(),
        total_lines: snap.total_lines,
        symbols: kept,
        truncated,
    }))
}

pub(super) fn read_file_symbol(
    path: &Path,
    canon_path: &Path,
    sym: &str,
    opts: &ReadOpts<'_>,
    auto_diff: bool,
    cache_ctx: CacheCtx<'_>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    validate_since_sha256(opts.since_sha256)?;
    let (snap, from_cache) = load_cached_or_read_text(canon_path, cache_ctx)?;
    let text = match snap.bytes.as_str() {
        Some(s) => s,
        None => changes::text(&snap.bytes)?,
    };
    let parsed = get_or_extract_outline(path, canon_path, &snap.sha256, text, cache_ctx.cache)?;
    let (s, e) = crate::outline::resolve_symbol_in(path, text, &parsed, sym)?;
    let slice = FileSliceOpts {
        offset: s,
        limit: e.saturating_sub(s).saturating_add(1).min(2000),
        tail: false,
        metadata_only: false,
        raw: opts.raw,
        since_sha256: opts.since_sha256,
        auto_diff,
        auto_full_medium: false,
    };
    read_file_from_snapshot(path, canon_path, snap, from_cache, slice, cache_ctx, budget)
}
