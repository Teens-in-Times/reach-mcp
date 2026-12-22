use super::super::{CachedSnapshot, DiffFile, OutlineFile, ReadEntry, SnapshotCache};
use super::stream::read_file_from_snapshot;
use super::{
    CacheCtx, FileSliceOpts, ReadOpts, batch_image_budget_reached, lookup_fresh_snapshot,
    meta_stamp, open_file_for_read, validate_since_sha256, verified_non_racy_stamp,
};
use crate::{
    changes,
    error::{Code, Failure, Result},
};
use std::{
    io::Read,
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

pub(super) fn detect_unsupported_media_or_binary(bytes: &[u8]) -> Option<&'static str> {
    if bytes.is_empty() || crate::image::detect_mime(&bytes[..bytes.len().min(16)]).is_some() {
        return None;
    }
    let head = &bytes[..bytes.len().min(512)];
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        return Some(match &head[8..12] {
            b"qt  " => "MOV/QuickTime video",
            b"M4A " | b"M4B " => "M4A/ISOBMFF audio",
            b"heic" | b"heix" | b"avif" | b"mif1" => "HEIC/AVIF image",
            _ => "MP4/ISOBMFF media",
        });
    }
    if head.starts_with(b"\x1a\x45\xdf\xa3") {
        return Some("WebM/MKV video");
    }
    if head.len() >= 12 && head.starts_with(b"RIFF") {
        match &head[8..12] {
            b"AVI " => return Some("AVI video"),
            b"WAVE" => return Some("WAV audio"),
            _ => {}
        }
    }
    let is_id3v2 = head.len() >= 10
        && head.starts_with(b"ID3")
        && head[3] < 0xff
        && head[4] < 0xff
        && head[6..10].iter().all(|&b| b & 0x80 == 0);
    if is_id3v2 || (head.len() >= 2 && head[0] == 0xff && (head[1] & 0xe0) == 0xe0) {
        return Some("MP3/MPEG audio");
    }
    if head.starts_with(b"OggS") {
        return Some("Ogg media");
    }
    if head.starts_with(b"fLaC") {
        return Some("FLAC audio");
    }
    if head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
    {
        return Some("ZIP archive");
    }
    if head.starts_with(b"%PDF-") {
        return Some("PDF document");
    }
    if head.starts_with(b"\x1f\x8b") {
        return Some("GZIP archive");
    }
    if memchr::memchr(0, head).is_some() {
        return Some(if head.starts_with(b"BM") {
            "BMP image"
        } else {
            "binary data"
        });
    }
    None
}

pub(super) fn unsupported_media_error(detected: &str) -> Failure {
    Failure::new(
        Code::UnsupportedEncoding,
        format!(
            "Unsupported binary/media file ({detected}); read supports UTF-8 text (<=16 MiB) and PNG/JPEG/GIF/WebP images (<=32 MiB)"
        ),
        "Use a dedicated media or archive tool, or inspect metadata via shell.",
    )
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

fn get_or_extract_outline(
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
    let parsed = Arc::new(crate::outline::extract(path, text)?);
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
    let cap = before_meta
        .as_ref()
        .map_or(0, |m| (m.len() as usize).min(changes::MAX_FILE + 1));
    let mut bytes = Vec::with_capacity(cap);
    std::io::Read::by_ref(&mut file)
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
    cache_ctx: CacheCtx<'_>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    let (snap, from_cache) = load_cached_or_read_text(canon_path, cache_ctx)?;
    let text = changes::text(&snap.bytes)?;
    let parsed = get_or_extract_outline(path, canon_path, &snap.sha256, text, cache_ctx.cache)?;
    if !from_cache && let Some(c) = cache_ctx.cache {
        c.insert_snapshot_canonical(cache_ctx.owner, canon_path, Arc::clone(&snap));
    }
    let mut kept = Vec::new();
    let mut truncated = parsed.truncated;
    for sym in &parsed.symbols {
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
    let old_str = std::str::from_utf8(&old_buf).ok()?;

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
    let text = changes::text(&snap.bytes)?;
    let parsed = get_or_extract_outline(path, canon_path, &snap.sha256, text, cache_ctx.cache)?;
    let (s, e) = crate::outline::resolve_symbol_in(path, text, &parsed, sym)?;
    let slice = FileSliceOpts {
        offset: s,
        limit: (e - s + 1).min(2000),
        tail: false,
        metadata_only: false,
        raw: opts.raw,
        since_sha256: opts.since_sha256,
        auto_diff,
    };
    read_file_from_snapshot(path, canon_path, snap, from_cache, slice, cache_ctx, budget)
}
