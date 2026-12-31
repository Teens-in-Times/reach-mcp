// Adapted in part from QwinkleTee/fastsh (MIT License)
use super::super::{CachedSnapshot, DiffFile, ReadEntry};
use super::dispatch::batch_image_budget_reached;
use super::path_spec::CacheCtx;
use crate::error::{Code, Failure, Result};
use std::path::{Path, PathBuf};

pub(super) use super::views_multi_range::read_file_multi_range;
pub(super) use super::views_outline::{
    code_language_for_ext, fallback_extract_code_outline, outline_symbol_matches,
    read_file_outline, read_file_symbol,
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
