// Adapted in part from QwinkleTee/fastsh (MIT License)
use super::super::{
    CachedSnapshot, Encoding, FileStamp, LineEndings, MetadataFile, ReadEntry, TextFile,
    UnchangedFile,
};
use super::{
    formatter::{
        FormattedLines, LineBufferFormatter, MAX_LINE_CHARS, format_borrowed_tail,
        strip_line_ending,
    },
    path_spec::{CacheCtx, FileSliceOpts, should_auto_full_read},
    views::try_build_cached_diff,
};
use crate::{
    changes,
    error::{Code, Failure, Result},
    util::{encoding, hash, truncate_chars_cow},
};
use std::{borrow::Cow, path::Path, sync::Arc};

struct SlicedLines {
    formatted: FormattedLines,
    next: usize,
    eof: bool,
}

pub(super) fn compute_line_offsets_and_endings(
    body_text: &str,
    raw_non_empty: bool,
) -> (LineEndings, usize, Vec<u32>) {
    let body_bytes = body_text.as_bytes();
    let mut lf = 0usize;
    let mut crlf = 0usize;
    let mut lone_cr = 0usize;
    let mut line_offsets = Vec::new();
    if raw_non_empty || !body_bytes.is_empty() {
        line_offsets.push(0u32);
    }
    let mut i = 0usize;
    while let Some(rel) = memchr::memchr2(b'\r', b'\n', &body_bytes[i..]) {
        let pos = i + rel;
        if body_bytes[pos] == b'\r' {
            if body_bytes.get(pos + 1) == Some(&b'\n') {
                crlf += 1;
                i = pos + 2;
                if i < body_bytes.len() {
                    line_offsets.push(i as u32);
                }
            } else {
                lone_cr += 1;
                i = pos + 1;
            }
        } else {
            lf += 1;
            i = pos + 1;
            if i < body_bytes.len() {
                line_offsets.push(i as u32);
            }
        }
    }
    let total_lines = line_offsets.len();
    (LineEndings { lf, crlf, lone_cr }, total_lines, line_offsets)
}

fn slice_indexed_lines(
    total_lines: usize,
    line_offsets: &[u32],
    body_text: &str,
    slice: FileSliceOpts<'_>,
    budget: usize,
) -> SlicedLines {
    let mut next = slice.offset;
    let mut eof = false;

    let formatted = if slice.tail {
        next = total_lines + 1;
        if total_lines > 0 && slice.limit > 0 {
            if total_lines == 1 && body_text.is_empty() {
                // BOM-only file: 1 empty line (matches non-tail behavior)
                let mut fmt = LineBufferFormatter::with_capacity(16, budget, slice.raw);
                fmt.push_line(1, "");
                fmt.finish()
            } else {
                let start_line = total_lines.saturating_sub(slice.limit) + 1;
                let start_byte = line_offsets
                    .get(start_line - 1)
                    .copied()
                    .map(|v| v as usize)
                    .unwrap_or(0);
                let mut ring: Vec<(usize, Cow<'_, str>, bool)> =
                    Vec::with_capacity(slice.limit.min(total_lines));
                for (lineno, raw_line) in
                    (start_line..).zip(body_text[start_byte..].split_inclusive('\n'))
                {
                    let (shown, was_trunc) =
                        truncate_chars_cow(strip_line_ending(raw_line), MAX_LINE_CHARS);
                    ring.push((lineno, shown, was_trunc));
                }
                format_borrowed_tail(&ring, slice.raw, budget)
            }
        } else {
            FormattedLines::empty()
        }
    } else if slice.offset > total_lines.max(1) {
        next = total_lines + 1;
        eof = true;
        FormattedLines::empty()
    } else if total_lines > 0 && slice.limit > 0 {
        let start_byte = line_offsets
            .get(slice.offset - 1)
            .copied()
            .map(|v| v as usize)
            .unwrap_or(body_text.len());
        let mut cur_line = slice.offset;
        if start_byte < body_text.len() || (total_lines == 1 && body_text.is_empty()) {
            let text_slice = &body_text[start_byte..];
            if text_slice.is_empty() {
                // BOM-only file: 1 empty line
                let mut fmt = LineBufferFormatter::with_capacity(16, budget, slice.raw);
                fmt.push_line(cur_line, "");
                next = cur_line + 1;
                fmt.finish()
            } else {
                let cap_hint = text_slice.len().min(budget);
                let mut fmt = LineBufferFormatter::with_capacity(cap_hint, budget, slice.raw);
                for raw_line in text_slice.split_inclusive('\n') {
                    if fmt.line_count() >= slice.limit {
                        break;
                    }
                    if !fmt.push_line(cur_line, strip_line_ending(raw_line)) {
                        break;
                    }
                    next = cur_line + 1;
                    cur_line += 1;
                }
                fmt.finish()
            }
        } else {
            FormattedLines::empty()
        }
    } else {
        FormattedLines::empty()
    };

    SlicedLines {
        formatted,
        next,
        eof,
    }
}

fn slice_snapshot_lines(
    snap: &CachedSnapshot,
    body_text: &str,
    slice: FileSliceOpts<'_>,
    budget: usize,
) -> SlicedLines {
    slice_indexed_lines(
        snap.total_lines,
        &snap.line_offsets,
        body_text,
        slice,
        budget,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn read_non_utf8_decoded(
    path: &Path,
    canon_path: &Path,
    raw_bytes: &[u8],
    precomputed_sha: Option<String>,
    decoded: encoding::DecodedText<'_>,
    slice: FileSliceOpts<'_>,
    cache_ctx: CacheCtx<'_>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    let total_bytes = raw_bytes.len();
    let sha256 = precomputed_sha.unwrap_or_else(|| hash(raw_bytes));
    let wire_encoding = Encoding::from_detected(decoded.encoding);
    let body_text = decoded.text.as_ref();
    let (line_endings, total_lines, line_offsets) =
        compute_line_offsets_and_endings(body_text, !raw_bytes.is_empty());

    if slice.metadata_only {
        *budget = budget.saturating_sub(96);
        return Ok(ReadEntry::Metadata(MetadataFile {
            path: crate::util::clean_path(path),
            sha256,
            bytes: total_bytes,
            encoding: wire_encoding,
            line_endings: line_endings.compact(),
            total_lines,
            metadata_only: true,
        }));
    }

    if let Some(c) = cache_ctx.cache {
        c.record_observed_sha256_canonical(cache_ctx.owner, canon_path, &sha256);
    }

    if let Some(prefix) = slice.since_sha256 {
        let lower = prefix.trim().to_ascii_lowercase();
        if sha256.starts_with(&lower) {
            *budget = budget.saturating_sub(96);
            return Ok(ReadEntry::Unchanged(UnchangedFile {
                path: crate::util::clean_path(path),
                sha256,
                total_lines,
                unchanged: true,
            }));
        }
    }

    let mut effective_slice = slice;
    if effective_slice.auto_full_medium && should_auto_full_read(path, total_lines, total_bytes) {
        effective_slice.limit = effective_slice.limit.max(total_lines);
    }
    let sliced = slice_indexed_lines(
        total_lines,
        &line_offsets,
        body_text,
        effective_slice,
        *budget,
    );
    *budget = budget.saturating_sub(sliced.formatted.budget_used);

    let next_symbols = compute_passive_next_symbols(
        path,
        canon_path,
        &sha256,
        body_text,
        total_bytes,
        sliced.eof,
        slice.raw,
        slice.tail,
        slice.offset,
        sliced.next,
        total_lines,
        cache_ctx.cache,
    );

    Ok(ReadEntry::Text(TextFile {
        path: crate::util::clean_path(path),
        sha256,
        encoding: wire_encoding,
        line_endings: line_endings.compact(),
        total_lines,
        text: sliced.formatted.text,
        next_offset: (!slice.tail && sliced.next <= total_lines).then_some(sliced.next),
        long_lines_truncated: sliced.formatted.long_lines_truncated,
        truncated: sliced.formatted.budget_truncated || (!slice.tail && sliced.next <= total_lines),
        eof: sliced.eof,
        next_symbols,
    }))
}

/// Render a `ReadEntry` from a pre-analyzed `CachedSnapshot` in O(returned lines) time
/// using `line_offsets` (zero re-hashing, zero full-file rescan).
pub(super) fn read_file_from_snapshot(
    path: &Path,
    canon_path: &Path,
    snap: Arc<CachedSnapshot>,
    already_cached: bool,
    slice: FileSliceOpts<'_>,
    cache_ctx: CacheCtx<'_>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    let total_bytes = snap.bytes.len();
    let Some(full_text) = snap.bytes.as_str() else {
        let decoded = encoding::decode_text_bytes(&snap.bytes).map_err(|e| {
            Failure::new(
                Code::UnsupportedEncoding,
                e.message(),
                "Convert the file deliberately with an appropriate encoding tool.",
            )
        })?;
        return read_non_utf8_decoded(
            path,
            canon_path,
            &snap.bytes,
            Some(snap.sha256.clone()),
            decoded,
            slice,
            cache_ctx,
            budget,
        );
    };
    let body_text = full_text.strip_prefix('\u{feff}').unwrap_or(full_text);
    let total_lines = snap.total_lines;
    let sha256 = &snap.sha256;

    if slice.metadata_only {
        *budget = budget.saturating_sub(96);
        return Ok(ReadEntry::Metadata(MetadataFile {
            path: crate::util::clean_path(path),
            sha256: sha256.clone(),
            bytes: total_bytes,
            encoding: snap.encoding,
            line_endings: snap.line_endings.compact(),
            total_lines,
            metadata_only: true,
        }));
    }

    if let Some(prefix) = slice.since_sha256 {
        let lower = prefix.trim().to_ascii_lowercase();
        if sha256.starts_with(&lower) {
            if slice.auto_diff
                && let Some(prev) = cache_ctx
                    .cache
                    .and_then(|c| c.prev_sha256_canonical(cache_ctx.owner, canon_path))
                && prev != *sha256
                && let Some(diff_file) = try_build_cached_diff(
                    path, canon_path, &snap, full_text, &prev, cache_ctx, *budget,
                )
            {
                *budget = budget.saturating_sub(diff_file.diff.len() + 64);
                if let Some(c) = cache_ctx.cache {
                    if !already_cached {
                        c.insert_snapshot_canonical(cache_ctx.owner, canon_path, Arc::clone(&snap));
                    } else {
                        c.clear_prev_sha256_canonical(cache_ctx.owner, canon_path);
                    }
                }
                return Ok(ReadEntry::Diff(diff_file));
            }
            if !already_cached && let Some(c) = cache_ctx.cache {
                c.insert_snapshot_canonical(cache_ctx.owner, canon_path, Arc::clone(&snap));
            }
            *budget = budget.saturating_sub(96);
            return Ok(ReadEntry::Unchanged(UnchangedFile {
                path: crate::util::clean_path(path),
                sha256: sha256.clone(),
                total_lines,
                unchanged: true,
            }));
        }
    }

    let mut effective_slice = slice;
    if effective_slice.auto_full_medium && should_auto_full_read(path, total_lines, total_bytes) {
        effective_slice.limit = effective_slice.limit.max(total_lines);
    }
    let sliced = slice_snapshot_lines(&snap, body_text, effective_slice, *budget);

    if let Some(prefix) = slice.since_sha256 {
        let full_len = sliced.formatted.budget_used;
        let diff_cap = if full_len > 0 {
            (*budget).min(full_len.saturating_sub(1))
        } else {
            *budget
        };
        if let Some(diff_file) = try_build_cached_diff(
            path, canon_path, &snap, full_text, prefix, cache_ctx, diff_cap,
        ) {
            *budget = budget.saturating_sub(diff_file.diff.len() + 64);
            if !already_cached && let Some(c) = cache_ctx.cache {
                c.insert_snapshot_canonical(cache_ctx.owner, canon_path, Arc::clone(&snap));
            }
            return Ok(ReadEntry::Diff(diff_file));
        }
    }

    *budget = budget.saturating_sub(sliced.formatted.budget_used);
    if !already_cached && let Some(c) = cache_ctx.cache {
        c.insert_snapshot_canonical(cache_ctx.owner, canon_path, Arc::clone(&snap));
    }

    let next_symbols = compute_passive_next_symbols(
        path,
        canon_path,
        sha256,
        full_text,
        total_bytes,
        sliced.eof,
        slice.raw,
        slice.tail,
        slice.offset,
        sliced.next,
        total_lines,
        cache_ctx.cache,
    );

    Ok(ReadEntry::Text(TextFile {
        path: crate::util::clean_path(path),
        sha256: sha256.clone(),
        encoding: snap.encoding,
        line_endings: snap.line_endings.compact(),
        total_lines,
        text: sliced.formatted.text,
        next_offset: (!slice.tail && sliced.next <= total_lines).then_some(sliced.next),
        long_lines_truncated: sliced.formatted.long_lines_truncated,
        truncated: sliced.formatted.budget_truncated || (!slice.tail && sliced.next <= total_lines),
        eof: sliced.eof,
        next_symbols,
    }))
}

/// Fast single-pass in-memory reader for files <= 1 MiB (UTF-8 single-validation zero-copy fast path
/// with lossless non-UTF-8 fallback decoding).
pub(super) fn read_file_from_bytes(
    path: &Path,
    canon_path: &Path,
    bytes: Vec<u8>,
    stamp: Option<FileStamp>,
    slice: FileSliceOpts<'_>,
    cache_ctx: CacheCtx<'_>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    if bytes.len() > changes::MAX_FILE {
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }
    let bytes = match CachedSnapshot::try_from_utf8_vec(bytes, None, stamp) {
        Ok(snap) => {
            return read_file_from_snapshot(
                path,
                canon_path,
                Arc::new(snap),
                false,
                slice,
                cache_ctx,
                budget,
            );
        }
        Err((raw, _)) => raw,
    };
    let decoded = encoding::decode_text_bytes(&bytes).map_err(|e| {
        Failure::new(
            Code::UnsupportedEncoding,
            e.message(),
            "Convert the file deliberately with an appropriate encoding tool.",
        )
    })?;
    read_non_utf8_decoded(
        path, canon_path, &bytes, None, decoded, slice, cache_ctx, budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn compute_passive_next_symbols(
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] path: &Path,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] canon_path: &Path,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] sha256: &str,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] full_text: &str,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] total_bytes: usize,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] eof: bool,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] raw: bool,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] tail: bool,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] offset: usize,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] next_line: usize,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] total_lines: usize,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] cache: Option<
        &super::super::SnapshotCache,
    >,
) -> Option<Vec<String>> {
    #[cfg(feature = "ast")]
    {
        if eof
            || raw
            || tail
            || next_line > total_lines
            || total_bytes > 512 * 1024
            || !crate::outline::is_supported_path(path)
        {
            return None;
        }
        let parsed = super::views_outline::get_or_extract_outline(
            path, canon_path, sha256, full_text, cache,
        )
        .ok()?;
        let max_syms = if offset == 1 && total_lines > 400 {
            24
        } else {
            8
        };
        let syms =
            crate::outline::upcoming_symbols_after_bounded(&parsed, next_line, max_syms, 800);
        (!syms.is_empty()).then_some(syms)
    }
    #[cfg(not(feature = "ast"))]
    {
        None
    }
}
