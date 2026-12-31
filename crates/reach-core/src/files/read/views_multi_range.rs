// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Single-read UTF-8 and lossless non-UTF-8 multi-range file slicing and streaming.

use super::super::{CachedSnapshot, Encoding, LineEndings, ReadEntry, SnapshotCache, TextFile};
use super::dispatch::{
    batch_image_budget_reached, lookup_fresh_snapshot, meta_stamp, open_file_for_read,
    verified_non_racy_stamp,
};
use super::formatter::{LineBufferFormatter, strip_line_ending};
use super::large_stream::has_non_utf16_bom_media_magic;
use super::media::{read_non_text_media_from_bytes, read_non_text_media_from_reader};
use super::path_spec::{CacheCtx, ReadBudgets, ReadOpts};
use super::snapshot_read::compute_line_offsets_and_endings;
use super::views::{is_likely_image, is_valid_utf8_no_nul, load_image_with_budget};
use crate::{
    changes,
    error::{Code, Failure, Result},
    util::encoding,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    path::Path,
    sync::Arc,
    time::SystemTime,
};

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
