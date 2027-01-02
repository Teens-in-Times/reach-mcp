//! Specialized file read views: cached `since_sha256` diffs, AST/fallback symbol outlines,
//! `#Symbol` scoped slicing, image budget checks, and multi-range line reads.

use super::super::{
    CachedSnapshot, DiffFile, Encoding, LineEndings, OutlineFile, OutlineSymbol, ReadEntry,
    SnapshotCache, TextFile,
};
use super::{
    CacheCtx, FileSliceOpts, ReadBudgets, ReadOpts, batch_image_budget_reached,
    formatter::{LineBufferFormatter, strip_line_ending},
    lookup_fresh_snapshot, meta_stamp, open_file_for_read, read_non_text_media_from_bytes,
    read_non_text_media_from_reader,
    stream::{
        compute_line_offsets_and_endings, has_non_utf16_bom_media_magic, read_file_from_snapshot,
    },
    validate_since_sha256, verified_non_racy_stamp,
};
use crate::{
    changes,
    error::{Code, Failure, Result},
    util::encoding,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

pub(super) fn is_likely_image(bytes: &[u8], complete: bool) -> bool {
    let Some(mime) = crate::image::detect_mime(&bytes[..bytes.len().min(16)]) else {
        return false;
    };
    if matches!(mime, "image/gif" | "image/webp") && memchr::memchr(0, bytes).is_none() {
        let check = if complete {
            bytes
        } else {
            crate::util::trim_incomplete_utf8_tail(bytes)
        };
        if std::str::from_utf8(check).is_ok() {
            return false;
        }
    }
    true
}

pub(super) fn is_valid_utf8_no_nul(bytes: &[u8], complete: bool) -> bool {
    if memchr::memchr(0, bytes).is_some() {
        return false;
    }
    let check = if complete {
        bytes
    } else {
        crate::util::trim_incomplete_utf8_tail(bytes)
    };
    std::str::from_utf8(check).is_ok()
}

pub(super) fn load_image_with_budget(
    path: PathBuf,
    raw: Vec<u8>,
    image_opts: crate::image::Options,
    image_budget: &mut usize,
) -> Result<ReadEntry> {
    if *image_budget == 0 {
        return Err(batch_image_budget_reached());
    }
    let img = crate::image::load_bytes_with_options(path, raw, image_opts)?;
    if img.bytes > *image_budget {
        return Err(Failure::new(
            Code::CapacityExceeded,
            "Batch image byte budget (8 MiB) exceeded",
            "Read remaining images in a separate call or lower max_image_dim.",
        ));
    }
    *image_budget -= img.bytes;
    Ok(ReadEntry::Image(img))
}

pub(super) fn try_build_cached_diff(
    path: &Path,
    canon_path: &Path,
    snap: &CachedSnapshot,
    full_text: &str,
    prefix: &str,
    cache_ctx: CacheCtx<'_>,
    diff_cap: usize,
) -> Option<DiffFile> {
    let lower = prefix.trim().to_ascii_lowercase();
    let cache = cache_ctx.cache?;
    let (from_sha256, old_buf) = cache.get_prefix_canonical(cache_ctx.owner, canon_path, &lower)?;
    let old_str = match old_buf.as_str() {
        Some(s) => s,
        None => std::str::from_utf8(&old_buf).ok()?,
    };

    let diff_obj = similar::TextDiff::configure()
        .timeout(std::time::Duration::from_millis(100))
        .diff_lines(old_str, full_text);

    struct BoundedFmt {
        buf: String,
        cap: usize,
        exceeded: bool,
    }
    impl std::fmt::Write for BoundedFmt {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            if self.buf.len().saturating_add(s.len()) > self.cap {
                self.exceeded = true;
                return Err(std::fmt::Error);
            }
            self.buf.push_str(s);
            Ok(())
        }
    }
    let mut bounded = BoundedFmt {
        buf: String::new(),
        cap: diff_cap,
        exceeded: false,
    };
    use std::fmt::Write as _;
    let _ = write!(bounded, "{}", diff_obj.unified_diff().context_radius(3));
    if bounded.exceeded || bounded.buf.is_empty() {
        return None;
    }

    let mut added_lines = 0usize;
    let mut removed_lines = 0usize;
    for change in diff_obj.iter_all_changes() {
        match change.tag() {
            similar::ChangeTag::Insert => added_lines += 1,
            similar::ChangeTag::Delete => removed_lines += 1,
            similar::ChangeTag::Equal => {}
        }
    }
    Some(DiffFile {
        path: crate::util::clean_path(path),
        from_sha256,
        sha256: snap.sha256.clone(),
        total_lines: snap.total_lines,
        added_lines,
        removed_lines,
        diff: bounded.buf,
    })
}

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

#[allow(clippy::too_many_arguments)]
fn slice_multi_ranges_from_snapshot(
    path: &Path,
    canon_path: &Path,
    snap: Arc<CachedSnapshot>,
    already_cached: bool,
    ranges: &[(usize, usize)],
    raw: bool,
    line_limit: usize,
    cache_ctx: CacheCtx<'_>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    let full_text = match snap.bytes.as_str() {
        Some(s) => s,
        None => changes::text(&snap.bytes)?,
    };
    let body_text = full_text.strip_prefix('\u{feff}').unwrap_or(full_text);
    let total_lines = snap.total_lines;

    if !already_cached && let Some(c) = cache_ctx.cache {
        c.insert_snapshot_canonical(cache_ctx.owner, canon_path, Arc::clone(&snap));
    }

    if ranges.is_empty() || total_lines == 0 || ranges[0].0 > total_lines {
        return Ok(ReadEntry::Text(TextFile {
            path: crate::util::clean_path(path),
            sha256: snap.sha256.clone(),
            encoding: snap.encoding,
            line_endings: snap.line_endings.compact(),
            total_lines,
            text: String::new(),
            next_offset: None,
            long_lines_truncated: false,
            truncated: false,
            eof: true,
            next_symbols: None,
        }));
    }

    let cap_hint = body_text.len().min(*budget).min(64 * 1024);
    let mut fmt = LineBufferFormatter::with_capacity(cap_hint, *budget, raw);
    let mut last_emitted_line = 0usize;
    let mut hit_cap = false;

    let mut emitted_segments = 0usize;
    for &(seg_start, seg_end) in ranges {
        if seg_start > total_lines {
            break;
        }
        if fmt.line_count() >= line_limit {
            hit_cap = true;
            break;
        }
        let clamped_end = seg_end.min(total_lines);
        let mut pending_sep = (emitted_segments > 0).then_some((seg_start, clamped_end));
        let mut seg_pushed = false;
        if total_lines == 1 && body_text.is_empty() {
            if !fmt.push_line_with_optional_sep(pending_sep.take(), 1, "") {
                hit_cap = true;
                break;
            }
            seg_pushed = true;
            last_emitted_line = 1;
        } else {
            let start_byte = snap
                .line_offsets
                .get(seg_start - 1)
                .copied()
                .map(|v| v as usize)
                .unwrap_or(body_text.len());
            if start_byte < body_text.len() {
                for (lineno, raw_line) in
                    (seg_start..=clamped_end).zip(body_text[start_byte..].split_inclusive('\n'))
                {
                    if fmt.line_count() >= line_limit {
                        hit_cap = true;
                        break;
                    }
                    if !fmt.push_line_with_optional_sep(
                        pending_sep.take(),
                        lineno,
                        strip_line_ending(raw_line),
                    ) {
                        hit_cap = true;
                        break;
                    }
                    seg_pushed = true;
                    last_emitted_line = lineno;
                }
            }
        }
        if seg_pushed {
            emitted_segments += 1;
        }
        if hit_cap {
            break;
        }
    }

    let formatted = fmt.finish();
    *budget = budget.saturating_sub(formatted.budget_used);
    let next = last_emitted_line.saturating_add(1);
    let has_more_after = last_emitted_line > 0 && next <= total_lines;

    Ok(ReadEntry::Text(TextFile {
        path: crate::util::clean_path(path),
        sha256: snap.sha256.clone(),
        encoding: snap.encoding,
        line_endings: snap.line_endings.compact(),
        total_lines,
        text: formatted.text,
        next_offset: has_more_after.then_some(next),
        long_lines_truncated: formatted.long_lines_truncated,
        truncated: formatted.budget_truncated || hit_cap || has_more_after,
        eof: false,
        next_symbols: None,
    }))
}

#[allow(clippy::too_many_arguments)]
fn stream_large_multi_ranges(
    path: &Path,
    canon_path: &Path,
    file: fs::File,
    meta_len: u64,
    ranges: &[(usize, usize)],
    raw: bool,
    line_limit: usize,
    image_opts: crate::image::Options,
    cache_ctx: CacheCtx<'_>,
    budgets: &mut ReadBudgets,
) -> Result<ReadEntry> {
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let peek_head: Vec<u8> = {
        let peek = reader.fill_buf()?;
        if is_likely_image(peek, false) {
            if budgets.image == 0 {
                return Err(batch_image_budget_reached());
            }
            let read_cap = image_opts.read_cap();
            let cap = usize::try_from(meta_len)
                .unwrap_or(usize::MAX)
                .min(read_cap.saturating_add(1));
            let mut raw_img = Vec::with_capacity(cap);
            (&mut reader)
                .take(read_cap as u64 + 1)
                .read_to_end(&mut raw_img)?;
            return load_image_with_budget(
                path.to_path_buf(),
                raw_img,
                image_opts,
                &mut budgets.image,
            );
        }
        peek[..peek.len().min(4096)].to_vec()
    };

    if meta_len > changes::MAX_FILE as u64 {
        let head_512 = &peek_head[..peek_head.len().min(512)];
        if !is_valid_utf8_no_nul(head_512, false)
            && (has_non_utf16_bom_media_magic(&peek_head)
                || !encoding::is_non_utf8_search_candidate(head_512))
        {
            let mut inner = reader.into_inner();
            return read_non_text_media_from_reader(path, &mut inner, meta_len, &peek_head);
        }
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }
    if !is_valid_utf8_no_nul(&peek_head, false) {
        let mut inner = reader.into_inner();
        if !has_non_utf16_bom_media_magic(&peek_head)
            && encoding::is_non_utf8_search_candidate(&peek_head)
        {
            return try_read_large_multi_ranges_non_utf8(
                path, canon_path, &mut inner, meta_len, &peek_head, ranges, raw, line_limit,
                cache_ctx, budgets,
            );
        }
        return read_non_text_media_from_reader(path, &mut inner, meta_len, &peek_head);
    }

    let mut bounded = Read::by_ref(&mut reader).take(changes::MAX_FILE as u64 + 1);
    let mut hasher = Sha256::new();
    let mut raw_line = Vec::with_capacity(256);
    let mut total_bytes = 0usize;
    let mut total_lines = 0usize;
    let mut encoding = Encoding::Utf8;
    let mut endings = LineEndings {
        lf: 0,
        crlf: 0,
        lone_cr: 0,
    };
    let mut fmt =
        LineBufferFormatter::with_capacity(budgets.output.min(64 * 1024), budgets.output, raw);
    let mut range_idx = 0usize;
    let mut active_seg_announced = false;
    let mut emitted_segments = 0usize;
    let mut last_emitted_line = 0usize;
    let mut hit_cap = false;

    loop {
        raw_line.clear();
        let n = bounded.read_until(b'\n', &mut raw_line)?;
        if n == 0 {
            break;
        }
        total_bytes += n;
        if total_bytes > changes::MAX_FILE {
            return Err(Failure::invalid("File exceeds 16 MiB"));
        }
        hasher.update(&raw_line);
        let s = match changes::text(&raw_line) {
            Ok(s) => s,
            Err(e) if e.code == Code::UnsupportedEncoding => {
                let mut inner = reader.into_inner();
                return try_read_large_multi_ranges_non_utf8(
                    path, canon_path, &mut inner, meta_len, &peek_head, ranges, raw, line_limit,
                    cache_ctx, budgets,
                );
            }
            Err(e) => return Err(e),
        };
        total_lines += 1;
        let s = if total_lines == 1
            && let Some(stripped) = s.strip_prefix('\u{feff}')
        {
            encoding = Encoding::Utf8Bom;
            stripped
        } else {
            s
        };
        let body = if let Some(b) = s.strip_suffix("\r\n") {
            endings.crlf += 1;
            b
        } else if let Some(b) = s.strip_suffix('\n') {
            endings.lf += 1;
            b
        } else {
            s
        };
        if memchr::memchr(b'\r', body.as_bytes()).is_some() {
            endings.lone_cr += body.bytes().filter(|&b| b == b'\r').count();
        }

        while range_idx < ranges.len() && total_lines > ranges[range_idx].1 {
            if active_seg_announced {
                emitted_segments += 1;
                active_seg_announced = false;
            }
            range_idx += 1;
        }
        if !hit_cap
            && let Some(&(seg_start, seg_end)) = ranges.get(range_idx)
            && total_lines >= seg_start
            && total_lines <= seg_end
        {
            if fmt.line_count() >= line_limit {
                hit_cap = true;
            } else {
                let pending_sep =
                    (!active_seg_announced && emitted_segments > 0).then_some((seg_start, seg_end));
                if !fmt.push_line_with_optional_sep(pending_sep, total_lines, body) {
                    hit_cap = true;
                } else {
                    active_seg_announced = true;
                    last_emitted_line = total_lines;
                }
            }
        }
    }

    let sha256 = format!("{:x}", hasher.finalize());
    if let Some(c) = cache_ctx.cache {
        c.record_observed_sha256_canonical(cache_ctx.owner, canon_path, &sha256);
    }

    if ranges.is_empty() || total_lines == 0 || ranges[0].0 > total_lines {
        return Ok(ReadEntry::Text(TextFile {
            path: crate::util::clean_path(path),
            sha256,
            encoding,
            line_endings: endings.compact(),
            total_lines,
            text: String::new(),
            next_offset: None,
            long_lines_truncated: false,
            truncated: false,
            eof: true,
            next_symbols: None,
        }));
    }

    fmt.finalize_separators(total_lines);
    let formatted = fmt.finish();
    budgets.output = budgets.output.saturating_sub(formatted.budget_used);
    let next = last_emitted_line.saturating_add(1);
    let has_more_after = last_emitted_line > 0 && next <= total_lines;

    Ok(ReadEntry::Text(TextFile {
        path: crate::util::clean_path(path),
        sha256,
        encoding,
        line_endings: endings.compact(),
        total_lines,
        text: formatted.text,
        next_offset: has_more_after.then_some(next),
        long_lines_truncated: formatted.long_lines_truncated,
        truncated: formatted.budget_truncated || hit_cap || has_more_after,
        eof: false,
        next_symbols: None,
    }))
}

#[allow(clippy::too_many_arguments)]
fn try_read_large_multi_ranges_non_utf8(
    path: &Path,
    canon_path: &Path,
    inner: &mut fs::File,
    meta_len: u64,
    peek_head: &[u8],
    ranges: &[(usize, usize)],
    raw: bool,
    line_limit: usize,
    cache_ctx: CacheCtx<'_>,
    budgets: &mut ReadBudgets,
) -> Result<ReadEntry> {
    if has_non_utf16_bom_media_magic(peek_head) {
        return read_non_text_media_from_reader(path, inner, meta_len, peek_head);
    }
    inner.seek(SeekFrom::Start(0))?;
    let cap = usize::try_from(meta_len)
        .unwrap_or(usize::MAX)
        .min(changes::MAX_FILE + 1);
    let mut buf = Vec::with_capacity(cap);
    Read::by_ref(inner)
        .take(changes::MAX_FILE as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > changes::MAX_FILE {
        inner.seek(SeekFrom::Start(0))?;
        return read_non_text_media_from_reader(path, inner, meta_len, peek_head);
    }
    match encoding::decode_text_bytes(&buf) {
        Ok(decoded) => slice_multi_ranges_from_decoded(
            path,
            canon_path,
            &buf,
            decoded,
            ranges,
            raw,
            line_limit,
            cache_ctx,
            &mut budgets.output,
        ),
        Err(_) => {
            inner.seek(SeekFrom::Start(0))?;
            read_non_text_media_from_reader(path, inner, meta_len, peek_head)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn slice_multi_ranges_from_decoded(
    path: &Path,
    canon_path: &Path,
    raw_bytes: &[u8],
    decoded: crate::util::encoding::DecodedText<'_>,
    ranges: &[(usize, usize)],
    raw: bool,
    line_limit: usize,
    cache_ctx: CacheCtx<'_>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    let sha256 = crate::util::hash(raw_bytes);
    if let Some(c) = cache_ctx.cache {
        c.record_observed_sha256_canonical(cache_ctx.owner, canon_path, &sha256);
    }
    let wire_encoding = Encoding::from_detected(decoded.encoding);
    let body_text = decoded.text.as_ref();
    let (line_endings, total_lines, line_offsets) =
        compute_line_offsets_and_endings(body_text, !raw_bytes.is_empty());

    if ranges.is_empty() || total_lines == 0 || ranges[0].0 > total_lines {
        return Ok(ReadEntry::Text(TextFile {
            path: crate::util::clean_path(path),
            sha256,
            encoding: wire_encoding,
            line_endings: line_endings.compact(),
            total_lines,
            text: String::new(),
            next_offset: None,
            long_lines_truncated: false,
            truncated: false,
            eof: true,
            next_symbols: None,
        }));
    }

    let cap_hint = body_text.len().min(*budget).min(64 * 1024);
    let mut fmt = LineBufferFormatter::with_capacity(cap_hint, *budget, raw);
    let mut last_emitted_line = 0usize;
    let mut hit_cap = false;
    let mut emitted_segments = 0usize;

    for &(seg_start, seg_end) in ranges {
        if seg_start > total_lines {
            break;
        }
        if fmt.line_count() >= line_limit {
            hit_cap = true;
            break;
        }
        let clamped_end = seg_end.min(total_lines);
        let mut pending_sep = (emitted_segments > 0).then_some((seg_start, clamped_end));
        let mut seg_pushed = false;
        if total_lines == 1 && body_text.is_empty() {
            if !fmt.push_line_with_optional_sep(pending_sep.take(), 1, "") {
                hit_cap = true;
                break;
            }
            seg_pushed = true;
            last_emitted_line = 1;
        } else {
            let start_byte = line_offsets
                .get(seg_start - 1)
                .copied()
                .map(|v| v as usize)
                .unwrap_or(body_text.len());
            if start_byte < body_text.len() {
                for (lineno, raw_line) in
                    (seg_start..=clamped_end).zip(body_text[start_byte..].split_inclusive('\n'))
                {
                    if fmt.line_count() >= line_limit {
                        hit_cap = true;
                        break;
                    }
                    if !fmt.push_line_with_optional_sep(
                        pending_sep.take(),
                        lineno,
                        strip_line_ending(raw_line),
                    ) {
                        hit_cap = true;
                        break;
                    }
                    seg_pushed = true;
                    last_emitted_line = lineno;
                }
            }
        }
        if seg_pushed {
            emitted_segments += 1;
        }
        if hit_cap {
            break;
        }
    }

    let formatted = fmt.finish();
    *budget = budget.saturating_sub(formatted.budget_used);
    let next = last_emitted_line.saturating_add(1);
    let has_more_after = last_emitted_line > 0 && next <= total_lines;

    Ok(ReadEntry::Text(TextFile {
        path: crate::util::clean_path(path),
        sha256,
        encoding: wire_encoding,
        line_endings: line_endings.compact(),
        total_lines,
        text: formatted.text,
        next_offset: has_more_after.then_some(next),
        long_lines_truncated: formatted.long_lines_truncated,
        truncated: formatted.budget_truncated || hit_cap || has_more_after,
        eof: false,
        next_symbols: None,
    }))
}

/// Single-read multi-range file reader (`file.rs:1-20,80-120,200-220`) with full
/// `SnapshotCache` OCC seeding (both `<= 1 MiB` cached snapshots and `> 1 MiB` streamed hashes).
#[allow(clippy::too_many_arguments)]
pub(super) fn read_file_multi_range(
    path: &Path,
    canon_path: &Path,
    ranges: &[(usize, usize)],
    opts: &ReadOpts<'_>,
    image_opts: crate::image::Options,
    cache_ctx: CacheCtx<'_>,
    budgets: &mut ReadBudgets,
) -> Result<ReadEntry> {
    let line_limit = opts
        .limit
        .unwrap_or(if opts.raw { usize::MAX } else { 2000 });

    if let Some(snap) = lookup_fresh_snapshot(canon_path, cache_ctx) {
        return slice_multi_ranges_from_snapshot(
            path,
            canon_path,
            snap,
            true,
            ranges,
            opts.raw,
            line_limit,
            cache_ctx,
            &mut budgets.output,
        );
    }

    let mut file = open_file_for_read(canon_path)?;
    let read_start = SystemTime::now();
    let file_meta = file.metadata()?;
    let mut meta_len = file_meta.len();
    let before_stamp = meta_stamp(&file_meta);

    if meta_len <= SnapshotCache::MAX_SINGLE_FILE as u64 {
        let mut buf = Vec::with_capacity(meta_len as usize);
        Read::by_ref(&mut file)
            .take(SnapshotCache::MAX_SINGLE_FILE as u64 + 1)
            .read_to_end(&mut buf)?;
        if buf.len() <= SnapshotCache::MAX_SINGLE_FILE {
            if is_likely_image(&buf, true) {
                return load_image_with_budget(
                    path.to_path_buf(),
                    buf,
                    image_opts,
                    &mut budgets.image,
                );
            }
            if changes::text(&buf).is_err() {
                let has_non_utf16_media = !buf.starts_with(b"\xFF\xFE")
                    && !buf.starts_with(b"\xFE\xFF")
                    && crate::media::sniff_magic(&buf).is_some();
                if has_non_utf16_media
                    && let Some(entry) = read_non_text_media_from_bytes(path, &buf)
                {
                    return Ok(entry);
                }
                if let Ok(decoded) = crate::util::encoding::decode_text_bytes(&buf) {
                    return slice_multi_ranges_from_decoded(
                        path,
                        canon_path,
                        &buf,
                        decoded,
                        ranges,
                        opts.raw,
                        line_limit,
                        cache_ctx,
                        &mut budgets.output,
                    );
                }
                if let Some(entry) = read_non_text_media_from_bytes(path, &buf) {
                    return Ok(entry);
                }
            }
            let after_stamp = file.metadata().ok().and_then(|m| meta_stamp(&m));
            let stamp = verified_non_racy_stamp(read_start, before_stamp, after_stamp);
            let snap = Arc::new(CachedSnapshot::from_utf8_bytes(buf, None, stamp)?);
            return slice_multi_ranges_from_snapshot(
                path,
                canon_path,
                snap,
                false,
                ranges,
                opts.raw,
                line_limit,
                cache_ctx,
                &mut budgets.output,
            );
        }
        file = open_file_for_read(canon_path)?;
        meta_len = file.metadata()?.len();
    }

    stream_large_multi_ranges(
        path, canon_path, file, meta_len, ranges, opts.raw, line_limit, image_opts, cache_ctx,
        budgets,
    )
}
