// Adapted in part from QwinkleTee/fastsh (MIT License)
use super::super::{
    Encoding, LineEndings, MetadataFile, ReadEntry, SnapshotCache, TextFile, UnchangedFile,
};
use super::{
    dispatch::{
        batch_image_budget_reached, lookup_fresh_snapshot, meta_stamp, open_file_for_read,
        verified_non_racy_stamp,
    },
    formatter::{LineBufferFormatter, TailLineRing},
    media::{read_non_text_media_from_bytes, read_non_text_media_from_reader},
    path_spec::{CacheCtx, FileSliceOpts, ReadBudgets, validate_since_sha256},
    snapshot_read::{read_file_from_bytes, read_file_from_snapshot, read_non_utf8_decoded},
    views::{is_likely_image, is_valid_utf8_no_nul, load_image_with_budget},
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
    path::Path,
    time::SystemTime,
};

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
