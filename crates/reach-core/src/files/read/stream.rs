use super::super::{
    CachedSnapshot, Encoding, FileStamp, LineEndings, MetadataFile, ReadEntry, SnapshotCache,
    TextFile, UnchangedFile,
};
use super::media::{read_non_text_media_from_bytes, read_non_text_media_from_reader};
use super::views::{
    is_likely_image, is_valid_utf8_no_nul, load_image_with_budget, try_build_cached_diff,
};
use super::{
    CacheCtx, FileSliceOpts, ReadBudgets, batch_image_budget_reached, lookup_fresh_snapshot,
    meta_stamp, validate_since_sha256, verified_non_racy_stamp,
};
use crate::{
    changes,
    error::{Code, Failure, Result},
    util::truncate_chars,
};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    fs,
    io::{BufRead, BufReader, Read},
    path::Path,
    sync::Arc,
    time::SystemTime,
};

fn strip_line_ending(raw: &str) -> &str {
    raw.strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw)
}

fn format_line(line_no: usize, shown: String, raw: bool) -> String {
    if raw {
        shown
    } else {
        format!("{line_no}: {shown}")
    }
}

fn select_tail_lines<I>(ring: I, raw: bool, budget: usize) -> (Vec<String>, usize, bool, bool)
where
    I: DoubleEndedIterator<Item = (usize, String, bool)> + ExactSizeIterator,
{
    let mut selected = Vec::with_capacity(ring.len());
    let mut used = 0usize;
    let mut long_lines_truncated = false;
    let mut budget_truncated = false;
    for (line_no, shown, was_trunc) in ring.rev() {
        let row = format_line(line_no, shown, raw);
        if used + row.len() + 1 > budget && !selected.is_empty() {
            budget_truncated = true;
            break;
        }
        used += row.len() + 1;
        long_lines_truncated |= was_trunc;
        selected.push(row);
    }
    selected.reverse();
    (selected, used, long_lines_truncated, budget_truncated)
}

struct SlicedLines {
    lines: Vec<String>,
    next: usize,
    long_lines_truncated: bool,
    budget_truncated: bool,
    formatted_budget_used: usize,
    eof: bool,
}

fn slice_snapshot_lines(
    _path: &Path,
    snap: &CachedSnapshot,
    body_text: &str,
    slice: FileSliceOpts<'_>,
    budget: usize,
) -> Result<SlicedLines> {
    let total_lines = snap.total_lines;
    let mut lines: Vec<String> = Vec::new();
    let mut next = slice.offset;
    let mut long_lines_truncated = false;
    let mut budget_truncated = false;
    let mut formatted_budget_used = 0usize;
    let mut eof = false;

    if slice.tail {
        if total_lines > 0 && slice.limit > 0 {
            if total_lines == 1 && body_text.is_empty() {
                // BOM-only file: 1 empty line (matches non-tail behavior)
                let row = format_line(1, String::new(), slice.raw);
                formatted_budget_used += row.len() + 1;
                lines.push(row);
            } else {
                let start_line = total_lines.saturating_sub(slice.limit) + 1;
                let start_byte = snap
                    .line_offsets
                    .get(start_line - 1)
                    .copied()
                    .map(|v| v as usize)
                    .unwrap_or(0);
                let mut ring: Vec<(usize, String, bool)> =
                    Vec::with_capacity(slice.limit.min(total_lines));
                for (lineno, raw_line) in
                    (start_line..).zip(body_text[start_byte..].split_inclusive('\n'))
                {
                    let (shown, was_trunc) = truncate_chars(strip_line_ending(raw_line), 2000);
                    ring.push((lineno, shown, was_trunc));
                }
                (
                    lines,
                    formatted_budget_used,
                    long_lines_truncated,
                    budget_truncated,
                ) = select_tail_lines(ring.into_iter(), slice.raw, budget);
            }
        }
        next = total_lines + 1;
    } else if slice.offset > total_lines.max(1) {
        next = total_lines + 1;
        eof = true;
    } else if total_lines > 0 && slice.limit > 0 {
        let start_byte = snap
            .line_offsets
            .get(slice.offset - 1)
            .copied()
            .map(|v| v as usize)
            .unwrap_or(body_text.len());
        let mut cur_line = slice.offset;
        if start_byte < body_text.len() || (total_lines == 1 && body_text.is_empty()) {
            let text_slice = &body_text[start_byte..];
            if text_slice.is_empty() {
                // BOM-only file: 1 empty line
                let row = format_line(cur_line, String::new(), slice.raw);
                formatted_budget_used += row.len() + 1;
                lines.push(row);
                next = cur_line + 1;
            } else {
                for raw_line in text_slice.split_inclusive('\n') {
                    if lines.len() >= slice.limit {
                        break;
                    }
                    let (shown, was_trunc) = truncate_chars(strip_line_ending(raw_line), 2000);
                    let row = format_line(cur_line, shown, slice.raw);
                    if formatted_budget_used + row.len() + 1 > budget && !lines.is_empty() {
                        budget_truncated = true;
                        break;
                    }
                    long_lines_truncated |= was_trunc;
                    formatted_budget_used += row.len() + 1;
                    lines.push(row);
                    next = cur_line + 1;
                    cur_line += 1;
                }
            }
        }
    }

    Ok(SlicedLines {
        lines,
        next,
        long_lines_truncated,
        budget_truncated,
        formatted_budget_used,
        eof,
    })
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
    let full_text = changes::text(&snap.bytes)?;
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
            {
                // Caller explicitly requested `diff: true` against the prior version;
                // allow the full remaining budget so small files still return their diff
                // instead of silently falling back to `unchanged: true`.
                if let Some(diff_file) = try_build_cached_diff(
                    path, canon_path, &snap, full_text, &prev, cache_ctx, *budget,
                ) {
                    *budget = budget.saturating_sub(diff_file.diff.len() + 64);
                    if let Some(c) = cache_ctx.cache {
                        if !already_cached {
                            c.insert_snapshot_canonical(
                                cache_ctx.owner,
                                canon_path,
                                Arc::clone(&snap),
                            );
                        } else {
                            c.clear_prev_sha256_canonical(cache_ctx.owner, canon_path);
                        }
                    }
                    return Ok(ReadEntry::Diff(diff_file));
                }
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
    if effective_slice.auto_full_medium
        && total_lines <= super::AUTO_FULL_MAX_LINES
        && total_bytes <= super::AUTO_FULL_MAX_BYTES
    {
        effective_slice.limit = effective_slice.limit.max(total_lines);
    }
    let sliced = slice_snapshot_lines(path, &snap, body_text, effective_slice, *budget)?;

    if let Some(prefix) = slice.since_sha256 {
        let full_len: usize = sliced.lines.iter().map(|l| l.len() + 1).sum();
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

    *budget = budget.saturating_sub(sliced.formatted_budget_used);
    if !already_cached && let Some(c) = cache_ctx.cache {
        c.insert_snapshot_canonical(cache_ctx.owner, canon_path, Arc::clone(&snap));
    }

    let next_symbols = compute_passive_next_symbols(
        path,
        full_text,
        total_bytes,
        sliced.eof,
        slice.raw,
        slice.tail,
        slice.offset,
        sliced.next,
        total_lines,
    );

    Ok(ReadEntry::Text(TextFile {
        path: crate::util::clean_path(path),
        sha256: sha256.clone(),
        encoding: snap.encoding,
        line_endings: snap.line_endings.compact(),
        total_lines,
        text: sliced.lines.join("\n"),
        next_offset: (!slice.tail && sliced.next <= total_lines).then_some(sliced.next),
        long_lines_truncated: sliced.long_lines_truncated,
        truncated: sliced.budget_truncated || (!slice.tail && sliced.next <= total_lines),
        eof: sliced.eof,
        next_symbols,
    }))
}

/// Fast single-pass in-memory reader for files <= 1 MiB.
fn read_file_from_bytes(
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
    let snap = Arc::new(CachedSnapshot::from_utf8_bytes(bytes, None, stamp)?);
    read_file_from_snapshot(path, canon_path, snap, false, slice, cache_ctx, budget)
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
    lines: Vec<String>,
    tail_ring: VecDeque<(usize, String, bool)>,
    next: usize,
    long_lines_truncated: bool,
    budget_truncated: bool,
    formatted_budget_used: usize,
}

fn scan_large_stream(
    reader: &mut BufReader<fs::File>,
    slice: FileSliceOpts<'_>,
    output_budget: usize,
) -> Result<StreamStats> {
    let mut reader = std::io::Read::by_ref(reader).take(changes::MAX_FILE as u64 + 1);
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
    let mut lines: Vec<String> = Vec::new();
    let mut tail_ring: VecDeque<(usize, String, bool)> = VecDeque::new();
    let mut next = slice.offset;
    let mut long_lines_truncated = false;
    let mut slice_budget_hit = false;
    let mut formatted_budget_used = 0usize;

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
            let (shown, was_trunc) = truncate_chars(body, 2000);
            if tail_ring.len() == slice.limit {
                tail_ring.pop_front();
            }
            tail_ring.push_back((total_lines, shown, was_trunc));
        } else if !slice_budget_hit && total_lines >= slice.offset && lines.len() < slice.limit {
            let (shown, was_trunc) = truncate_chars(body, 2000);
            let row = format_line(total_lines, shown, slice.raw);
            if formatted_budget_used + row.len() + 1 > output_budget && !lines.is_empty() {
                slice_budget_hit = true;
            } else {
                long_lines_truncated |= was_trunc;
                formatted_budget_used += row.len() + 1;
                lines.push(row);
                next = total_lines + 1;
            }
        }
    }

    Ok(StreamStats {
        total_bytes,
        total_lines,
        encoding,
        endings,
        sha256: format!("{:x}", hasher.finalize()),
        lines,
        tail_ring,
        next,
        long_lines_truncated,
        budget_truncated: slice_budget_hit,
        formatted_budget_used,
    })
}

fn read_large_file_streaming(
    path: &Path,
    file: fs::File,
    meta_len: u64,
    slice: FileSliceOpts<'_>,
    image_opts: crate::image::Options,
    budgets: &mut ReadBudgets,
) -> Result<ReadEntry> {
    // Large-file (> 1 MiB) streaming path: peek magic bytes via BufReader::fill_buf() with zero seek.
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    if !slice.metadata_only
        && let Some(img) = try_read_large_image(path, &mut reader, meta_len, image_opts, budgets)?
    {
        return Ok(img);
    }
    let peek_head: Vec<u8> = if !slice.metadata_only {
        let peek = reader.fill_buf()?;
        let take = peek.len().min(4096);
        peek[..take].to_vec()
    } else {
        Vec::new()
    };
    if meta_len > changes::MAX_FILE as u64 {
        let head_512 = &peek_head[..peek_head.len().min(512)];
        if !slice.metadata_only && !is_valid_utf8_no_nul(head_512, false) {
            let mut inner = reader.into_inner();
            return read_non_text_media_from_reader(path, &mut inner, meta_len, &peek_head);
        }
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }
    if !slice.metadata_only && !is_valid_utf8_no_nul(&peek_head, false) {
        let mut inner = reader.into_inner();
        return read_non_text_media_from_reader(path, &mut inner, meta_len, &peek_head);
    }

    let mut stats = match scan_large_stream(&mut reader, slice, budgets.output) {
        Ok(s) => s,
        Err(e) if e.code == Code::UnsupportedEncoding && !slice.metadata_only => {
            let mut inner = reader.into_inner();
            return read_non_text_media_from_reader(path, &mut inner, meta_len, &peek_head);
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

    let eof = if slice.tail {
        let (selected, used, tail_trunc, tail_budget_trunc) =
            select_tail_lines(stats.tail_ring.into_iter(), slice.raw, budgets.output);
        stats.long_lines_truncated |= tail_trunc;
        stats.budget_truncated |= tail_budget_trunc;
        budgets.output = budgets.output.saturating_sub(used);
        stats.lines = selected;
        stats.next = stats.total_lines + 1;
        false
    } else if slice.offset > stats.total_lines.max(1) {
        stats.lines.clear();
        stats.next = stats.total_lines + 1;
        stats.long_lines_truncated = false;
        true
    } else {
        budgets.output = budgets.output.saturating_sub(stats.formatted_budget_used);
        false
    };

    Ok(ReadEntry::Text(TextFile {
        path: crate::util::clean_path(path),
        sha256: stats.sha256,
        encoding: stats.encoding,
        line_endings: stats.endings.compact(),
        total_lines: stats.total_lines,
        text: stats.lines.join("\n"),
        next_offset: (!slice.tail && stats.next <= stats.total_lines).then_some(stats.next),
        long_lines_truncated: stats.long_lines_truncated,
        truncated: stats.budget_truncated || (!slice.tail && stats.next <= stats.total_lines),
        eof,
        next_symbols: None,
    }))
}

fn open_regular_file_for_read(canon_path: &Path) -> Result<fs::File> {
    match changes::open_regular_read(canon_path, true) {
        Ok(f) => Ok(f),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Failure::new(
            Code::NotFound,
            "File not found",
            "Check the path or list its parent directory.",
        )),
        Err(e) if changes::exclusive(&e) => Err(changes::exclusively_held()),
        Err(e) => Err(e.into()),
    }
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

    let mut file = open_regular_file_for_read(canon_path)?;
    let read_start = SystemTime::now();
    let file_meta = file.metadata()?;
    let mut meta_len = file_meta.len();
    let before_stamp = meta_stamp(&file_meta);

    // Fast path for files <= 1 MiB (99.9% of source files): single read + single SIMD/SHA-NI pass.
    if meta_len <= SnapshotCache::MAX_SINGLE_FILE as u64 {
        let mut buf = Vec::with_capacity(meta_len as usize);
        std::io::Read::by_ref(&mut file)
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
            if !slice.metadata_only
                && changes::text(&buf).is_err()
                && let Some(entry) = read_non_text_media_from_bytes(path, &buf)
            {
                return Ok(entry);
            }
            let after_stamp = file.metadata().ok().and_then(|m| meta_stamp(&m));
            let stamp = verified_non_racy_stamp(read_start, before_stamp, after_stamp);
            let store_ctx = if slice.metadata_only {
                cache_ctx.without_store()
            } else {
                cache_ctx
            };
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
        file = open_regular_file_for_read(canon_path)?;
        meta_len = file.metadata()?.len();
    }

    read_large_file_streaming(path, file, meta_len, slice, image_opts, budgets)
}

#[allow(clippy::too_many_arguments)]
fn compute_passive_next_symbols(
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] path: &Path,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] full_text: &str,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] total_bytes: usize,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] eof: bool,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] raw: bool,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] tail: bool,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] offset: usize,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] next_line: usize,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] total_lines: usize,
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
        let parsed = crate::outline::extract(path, full_text).ok()?;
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
