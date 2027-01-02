//! In-memory `CachedSnapshot` slice formatting and streaming bounded reader for large files.

use super::super::{
    CachedSnapshot, Encoding, FileStamp, LineEndings, MetadataFile, ReadEntry, SnapshotCache,
    TextFile, UnchangedFile,
};
use super::{
    CacheCtx, FileSliceOpts, ReadBudgets, batch_image_budget_reached,
    formatter::{
        FormattedLines, LineBufferFormatter, MAX_LINE_CHARS, TailLineRing, format_borrowed_tail,
        strip_line_ending,
    },
    lookup_fresh_snapshot, meta_stamp, open_file_for_read, read_non_text_media_from_bytes,
    read_non_text_media_from_reader, should_auto_full_read, validate_since_sha256,
    verified_non_racy_stamp,
    views::{is_likely_image, is_valid_utf8_no_nul, load_image_with_budget, try_build_cached_diff},
};
use crate::{
    changes,
    error::{Code, Failure, Result},
    util::{encoding, hash, truncate_chars_cow},
};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    fs,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    path::Path,
    sync::Arc,
    time::SystemTime,
};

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
        let parsed =
            super::views::get_or_extract_outline(path, canon_path, sha256, full_text, cache)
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

pub(super) fn has_non_utf16_bom_media_magic(bytes: &[u8]) -> bool {
    !bytes.starts_with(b"\xFF\xFE")
        && !bytes.starts_with(b"\xFE\xFF")
        && crate::media::sniff_magic(bytes).is_some()
}

fn try_read_large_image(
    path: &Path,
    reader: &mut BufReader<fs::File>,
    meta_len: u64,
    image_opts: crate::image::Options,
    budgets: &mut ReadBudgets,
) -> Result<Option<ReadEntry>> {
    let peek = reader.fill_buf()?;
    if !is_likely_image(peek, false) {
        return Ok(None);
    }
    if budgets.image == 0 {
        return Err(batch_image_budget_reached());
    }
    let read_cap = image_opts.read_cap();
    let cap = (meta_len as usize).min(read_cap + 1);
    let mut raw_img = Vec::with_capacity(cap);
    reader.take(read_cap as u64 + 1).read_to_end(&mut raw_img)?;
    load_image_with_budget(path.to_path_buf(), raw_img, image_opts, &mut budgets.image).map(Some)
}

struct StreamStats {
    total_bytes: usize,
    total_lines: usize,
    encoding: Encoding,
    endings: LineEndings,
    sha256: String,
    formatter: LineBufferFormatter,
    tail_ring: TailLineRing,
    next: usize,
    slice_budget_hit: bool,
}

fn scan_large_stream(
    reader: &mut BufReader<fs::File>,
    slice: FileSliceOpts<'_>,
    output_budget: usize,
) -> Result<StreamStats> {
    let mut reader = Read::by_ref(reader).take(changes::MAX_FILE as u64 + 1);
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
    let forward_cap = if slice.metadata_only || slice.tail {
        0
    } else {
        output_budget.min(64 * 1024)
    };
    let mut formatter = LineBufferFormatter::with_capacity(forward_cap, output_budget, slice.raw);
    let mut tail_ring = TailLineRing::new(if slice.tail && !slice.metadata_only {
        slice.limit
    } else {
        0
    });
    let mut next = slice.offset;
    let mut slice_budget_hit = false;

    loop {
        raw_line.clear();
        let n = reader.read_until(b'\n', &mut raw_line)?;
        if n == 0 {
            break;
        }
        total_bytes += n;
        if total_bytes > changes::MAX_FILE {
            return Err(Failure::invalid("File exceeds 16 MiB"));
        }
        hasher.update(&raw_line);
        let s = changes::text(&raw_line)?;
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

        if slice.metadata_only {
            // Only collect byte count, SHA-256, encoding, line count, and line endings.
        } else if slice.tail {
            tail_ring.push(total_lines, body);
        } else if !slice_budget_hit
            && total_lines >= slice.offset
            && formatter.line_count() < slice.limit
        {
            if formatter.push_line(total_lines, body) {
                next = total_lines + 1;
            } else {
                slice_budget_hit = true;
            }
        }
    }

    Ok(StreamStats {
        total_bytes,
        total_lines,
        encoding,
        endings,
        sha256: format!("{:x}", hasher.finalize()),
        formatter,
        tail_ring,
        next,
        slice_budget_hit,
    })
}

#[allow(clippy::too_many_arguments)]
fn try_read_large_non_utf8(
    path: &Path,
    canon_path: &Path,
    inner: &mut fs::File,
    meta_len: u64,
    peek_head: &[u8],
    slice: FileSliceOpts<'_>,
    cache_ctx: CacheCtx<'_>,
    budgets: &mut ReadBudgets,
) -> Result<ReadEntry> {
    if !slice.metadata_only && has_non_utf16_bom_media_magic(peek_head) {
        return read_non_text_media_from_reader(path, inner, meta_len, peek_head);
    }
    inner.seek(SeekFrom::Start(0))?;
    let cap = (meta_len as usize).min(changes::MAX_FILE + 1);
    let mut buf = Vec::with_capacity(cap);
    Read::by_ref(inner)
        .take(changes::MAX_FILE as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > changes::MAX_FILE {
        if !slice.metadata_only {
            inner.seek(SeekFrom::Start(0))?;
            return read_non_text_media_from_reader(path, inner, meta_len, peek_head);
        }
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }
    match encoding::decode_text_bytes(&buf) {
        Ok(decoded) => {
            let store_ctx = if slice.metadata_only {
                cache_ctx.without_store()
            } else {
                cache_ctx
            };
            read_non_utf8_decoded(
                path,
                canon_path,
                &buf,
                None,
                decoded,
                slice,
                store_ctx,
                &mut budgets.output,
            )
        }
        Err(enc_err) => {
            if !slice.metadata_only {
                inner.seek(SeekFrom::Start(0))?;
                return read_non_text_media_from_reader(path, inner, meta_len, peek_head);
            }
            Err(Failure::new(
                Code::UnsupportedEncoding,
                enc_err.message(),
                "Convert the file deliberately with an appropriate encoding tool.",
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn read_large_file_streaming(
    path: &Path,
    canon_path: &Path,
    file: fs::File,
    meta_len: u64,
    slice: FileSliceOpts<'_>,
    image_opts: crate::image::Options,
    cache_ctx: CacheCtx<'_>,
    budgets: &mut ReadBudgets,
) -> Result<ReadEntry> {
    // Large-file (> 1 MiB) streaming path: peek magic bytes via BufReader::fill_buf() with zero seek.
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    if !slice.metadata_only
        && let Some(img) = try_read_large_image(path, &mut reader, meta_len, image_opts, budgets)?
    {
        return Ok(img);
    }
    let peek_head: Vec<u8> = {
        let peek = reader.fill_buf()?;
        let take = peek.len().min(4096);
        peek[..take].to_vec()
    };
    if meta_len > changes::MAX_FILE as u64 {
        let head_512 = &peek_head[..peek_head.len().min(512)];
        if !slice.metadata_only
            && !is_valid_utf8_no_nul(head_512, head_512.len() as u64 >= meta_len)
            && (has_non_utf16_bom_media_magic(&peek_head)
                || !encoding::is_non_utf8_search_candidate(head_512))
        {
            let mut inner = reader.into_inner();
            return read_non_text_media_from_reader(path, &mut inner, meta_len, &peek_head);
        }
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }
    if !is_valid_utf8_no_nul(&peek_head, peek_head.len() as u64 >= meta_len) {
        let mut inner = reader.into_inner();
        if !has_non_utf16_bom_media_magic(&peek_head)
            && encoding::is_non_utf8_search_candidate(&peek_head)
        {
            return try_read_large_non_utf8(
                path, canon_path, &mut inner, meta_len, &peek_head, slice, cache_ctx, budgets,
            );
        }
        if !slice.metadata_only {
            return read_non_text_media_from_reader(path, &mut inner, meta_len, &peek_head);
        }
        return Err(Failure::new(
            Code::UnsupportedEncoding,
            "Binary or NUL-containing data cannot be decoded as text",
            "Use an explicit binary/encoding tool.",
        ));
    }

    let stats = match scan_large_stream(&mut reader, slice, budgets.output) {
        Ok(s) => s,
        Err(e) if e.code == Code::UnsupportedEncoding => {
            let mut inner = reader.into_inner();
            return try_read_large_non_utf8(
                path, canon_path, &mut inner, meta_len, &peek_head, slice, cache_ctx, budgets,
            );
        }
        Err(e) => return Err(e),
    };

    if slice.metadata_only {
        budgets.output = budgets.output.saturating_sub(96);
        return Ok(ReadEntry::Metadata(MetadataFile {
            path: crate::util::clean_path(path),
            sha256: stats.sha256,
            bytes: stats.total_bytes,
            encoding: stats.encoding,
            line_endings: stats.endings.compact(),
            total_lines: stats.total_lines,
            metadata_only: true,
        }));
    }

    if let Some(c) = cache_ctx.cache {
        c.record_observed_sha256_canonical(cache_ctx.owner, canon_path, &stats.sha256);
    }

    if let Some(prefix) = slice.since_sha256 {
        let lower = prefix.trim().to_ascii_lowercase();
        if stats.sha256.starts_with(&lower) {
            budgets.output = budgets.output.saturating_sub(96);
            return Ok(ReadEntry::Unchanged(UnchangedFile {
                path: crate::util::clean_path(path),
                sha256: stats.sha256,
                total_lines: stats.total_lines,
                unchanged: true,
            }));
        }
    }

    let (text, next, long_lines_truncated, budget_truncated, eof) = if slice.tail {
        let formatted = stats.tail_ring.format(slice.raw, budgets.output);
        budgets.output = budgets.output.saturating_sub(formatted.budget_used);
        (
            formatted.text,
            stats.total_lines + 1,
            formatted.long_lines_truncated,
            formatted.budget_truncated,
            false,
        )
    } else if slice.offset > stats.total_lines.max(1) {
        (
            String::new(),
            stats.total_lines + 1,
            false,
            stats.slice_budget_hit,
            true,
        )
    } else {
        let formatted = stats.formatter.finish();
        budgets.output = budgets.output.saturating_sub(formatted.budget_used);
        (
            formatted.text,
            stats.next,
            formatted.long_lines_truncated,
            formatted.budget_truncated || stats.slice_budget_hit,
            false,
        )
    };

    Ok(ReadEntry::Text(TextFile {
        path: crate::util::clean_path(path),
        sha256: stats.sha256,
        encoding: stats.encoding,
        line_endings: stats.endings.compact(),
        total_lines: stats.total_lines,
        text,
        next_offset: (!slice.tail && next <= stats.total_lines).then_some(next),
        long_lines_truncated,
        truncated: budget_truncated || (!slice.tail && next <= stats.total_lines),
        eof,
        next_symbols: None,
    }))
}

pub(super) fn read_file_streaming(
    path: &Path,
    canon_path: &Path,
    slice: FileSliceOpts<'_>,
    image_opts: crate::image::Options,
    cache_ctx: CacheCtx<'_>,
    budgets: &mut ReadBudgets,
) -> Result<ReadEntry> {
    validate_since_sha256(slice.since_sha256)?;

    // Warm snapshot cache hit: avoid opening, reading, UTF-8 scanning, and SHA-256 hashing.
    if let Some(snap) = lookup_fresh_snapshot(canon_path, cache_ctx) {
        return read_file_from_snapshot(
            path,
            canon_path,
            snap,
            true,
            slice,
            cache_ctx,
            &mut budgets.output,
        );
    }

    let mut file = open_file_for_read(canon_path)?;
    let read_start = SystemTime::now();
    let file_meta = file.metadata()?;
    let mut meta_len = file_meta.len();
    let before_stamp = meta_stamp(&file_meta);

    // Fast path for files <= 1 MiB (99.9% of source files): single read + single SIMD/SHA-NI pass.
    if meta_len <= SnapshotCache::MAX_SINGLE_FILE as u64 {
        let mut buf = Vec::with_capacity(meta_len as usize);
        Read::by_ref(&mut file)
            .take(SnapshotCache::MAX_SINGLE_FILE as u64 + 1)
            .read_to_end(&mut buf)?;
        if buf.len() <= SnapshotCache::MAX_SINGLE_FILE {
            if !slice.metadata_only && is_likely_image(&buf, true) {
                return load_image_with_budget(
                    path.to_path_buf(),
                    buf,
                    image_opts,
                    &mut budgets.image,
                );
            }
            let after_stamp = file.metadata().ok().and_then(|m| meta_stamp(&m));
            let stamp = verified_non_racy_stamp(read_start, before_stamp, after_stamp);
            let store_ctx = if slice.metadata_only {
                cache_ctx.without_store()
            } else {
                cache_ctx
            };
            // Always prioritize valid UTF-8 text before magic-byte media sniffing (e.g. text starting with "ID3").
            if changes::text(&buf).is_ok() {
                return read_file_from_bytes(
                    path,
                    canon_path,
                    buf,
                    stamp,
                    slice,
                    store_ctx,
                    &mut budgets.output,
                );
            }
            if !slice.metadata_only
                && has_non_utf16_bom_media_magic(&buf)
                && let Some(entry) = read_non_text_media_from_bytes(path, &buf)
            {
                return Ok(entry);
            }
            if let Ok(decoded) = encoding::decode_text_bytes(&buf) {
                return read_non_utf8_decoded(
                    path,
                    canon_path,
                    &buf,
                    None,
                    decoded,
                    slice,
                    store_ctx,
                    &mut budgets.output,
                );
            }
            if !slice.metadata_only
                && let Some(entry) = read_non_text_media_from_bytes(path, &buf)
            {
                return Ok(entry);
            }
            return read_file_from_bytes(
                path,
                canon_path,
                buf,
                stamp,
                slice,
                store_ctx,
                &mut budgets.output,
            );
        }
        // File grew concurrently past 1 MiB: reopen for streaming pass and refresh metadata.
        file = open_file_for_read(canon_path)?;
        meta_len = file.metadata()?.len();
    }

    read_large_file_streaming(
        path, canon_path, file, meta_len, slice, image_opts, cache_ctx, budgets,
    )
}
