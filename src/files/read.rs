use super::{
    CachedSnapshot, DiffFile, Directory, DirectoryEntry, Encoding, FileStamp, LineEndings,
    MetadataFile, OutlineFile, PathFailure, ReadBatch, ReadEntry, SnapshotCache, TextFile,
    UnchangedFile, WireCwd, is_pruned_dir, resolve, wire_path_pre,
};
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::{ReadArgs, ReadManyArgs},
    policy::Policy,
    util::truncate_chars,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::SystemTime,
};

enum PathSpec {
    Plain,
    Range(usize, Option<usize>),
    Symbol(String),
}

const MAX_BATCH_IMAGE_BYTES: usize = 8 * 1024 * 1024;

fn is_likely_image(bytes: &[u8], complete: bool) -> bool {
    let Some(mime) = crate::image::detect_mime(&bytes[..bytes.len().min(16)]) else {
        return false;
    };
    if matches!(mime, "image/gif" | "image/webp") && memchr::memchr(0, bytes).is_none() {
        let check = if complete {
            bytes
        } else {
            crate::jobs::trim_incomplete_utf8_tail(bytes)
        };
        if std::str::from_utf8(check).is_ok() {
            return false;
        }
    }
    true
}

fn load_image_with_budget(
    path: PathBuf,
    raw: Vec<u8>,
    image_opts: crate::image::Options,
    image_budget: &mut usize,
) -> Result<ReadEntry> {
    if *image_budget == 0 {
        return Err(Failure::new(
            Code::CapacityExceeded,
            "Batch image byte budget (8 MiB) reached",
            "Read remaining images in a separate call or lower max_image_dim.",
        ));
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

fn split_path_spec(cwd: &Path, raw: &str, policy: &Policy) -> (PathBuf, PathSpec) {
    let direct = resolve(cwd, raw);
    let bytes = raw.as_bytes();
    let has_hash = memchr::memchr(b'#', bytes).is_some();
    let has_range_colon = bytes
        .get(2..)
        .is_some_and(|rest| memchr::memchr(b':', rest).is_some())
        || (bytes.len() > 2 && bytes[0] == b':');
    if !has_hash && !has_range_colon {
        return (direct, PathSpec::Plain);
    }
    if policy.check(&direct).is_ok() && direct.exists() {
        return (direct, PathSpec::Plain);
    }
    if has_range_colon
        && let Some((prefix, suffix)) = raw.rsplit_once(':')
        && !prefix.is_empty()
        && !(prefix.len() == 1 && prefix.as_bytes()[0].is_ascii_alphabetic())
    {
        if let Some((a, b)) = suffix.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.parse::<usize>(), b.parse::<usize>())
                && start >= 1
                && end >= start
            {
                return (
                    resolve(cwd, prefix),
                    PathSpec::Range(start, Some((end - start + 1).min(2000))),
                );
            }
        } else if let Ok(start) = suffix.parse::<usize>()
            && start >= 1
        {
            return (resolve(cwd, prefix), PathSpec::Range(start, None));
        }
    }
    if has_hash
        && let Some((prefix, sym)) = raw.rsplit_once('#')
        && !prefix.is_empty()
        && !sym.trim().is_empty()
        && !sym.contains(['/', '\\'])
    {
        return (
            resolve(cwd, prefix),
            PathSpec::Symbol(sym.trim().to_owned()),
        );
    }
    (direct, PathSpec::Plain)
}

fn meta_stamp(meta: &fs::Metadata) -> Option<FileStamp> {
    FileStamp::from_metadata(meta)
}

fn verified_non_racy_stamp(
    read_start: SystemTime,
    before: Option<FileStamp>,
    after: Option<FileStamp>,
) -> Option<FileStamp> {
    let st = before?;
    if after == Some(st) && SnapshotCache::is_non_racy_at(read_start, st.modified) {
        Some(st)
    } else {
        None
    }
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
    owner: &str,
    cache: Option<&SnapshotCache>,
) -> Result<(Arc<CachedSnapshot>, bool)> {
    if let Some(c) = cache
        && let Ok(meta) = fs::metadata(canon_path)
        && let Some(st) = meta_stamp(&meta)
        && let Some(hit) = c.get_fresh_canonical(owner, canon_path, st)
    {
        return Ok((hit, true));
    }
    let mut file = match fs::File::open(canon_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Failure::new(
                Code::NotFound,
                "File not found",
                "Check the path or list its parent directory.",
            ));
        }
        Err(e) if changes::exclusive(&e) => return Err(changes::exclusively_held()),
        Err(e) => return Err(e.into()),
    };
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

fn read_file_outline(
    path: &Path,
    canon_path: &Path,
    limit: usize,
    owner: &str,
    cache: Option<&SnapshotCache>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    let (snap, from_cache) = load_cached_or_read_text(canon_path, owner, cache)?;
    let text = changes::text(&snap.bytes)?;
    let parsed = get_or_extract_outline(path, canon_path, &snap.sha256, text, cache)?;
    if !from_cache && let Some(c) = cache {
        c.insert_snapshot_canonical(owner, canon_path, Arc::clone(&snap));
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
        path: crate::policy::clean_path(path),
        sha256: snap.sha256.clone(),
        language: parsed.language.to_owned(),
        total_lines: snap.total_lines,
        symbols: kept,
        truncated,
    }))
}

fn strip_line_ending(raw: &str) -> &str {
    raw.strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw)
}

/// Render a `ReadEntry` from a pre-analyzed `CachedSnapshot` in O(returned lines) time
/// using `line_offsets` (zero re-hashing, zero full-file rescan).
#[allow(clippy::too_many_arguments)]
fn read_file_from_snapshot(
    path: &Path,
    canon_path: &Path,
    snap: Arc<CachedSnapshot>,
    already_cached: bool,
    offset: usize,
    limit: usize,
    tail: bool,
    metadata_only: bool,
    raw: bool,
    since_sha256: Option<&str>,
    owner: &str,
    cache: Option<&SnapshotCache>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    let total_bytes = snap.bytes.len();
    let full_text = changes::text(&snap.bytes)?;
    let body_text = full_text.strip_prefix('\u{feff}').unwrap_or(full_text);
    let total_lines = snap.total_lines;
    let sha256 = &snap.sha256;

    if metadata_only {
        *budget = budget.saturating_sub(96);
        return Ok(ReadEntry::Metadata(MetadataFile {
            path: crate::policy::clean_path(path),
            sha256: sha256.clone(),
            bytes: total_bytes,
            encoding: snap.encoding,
            line_endings: snap.line_endings.compact(),
            total_lines,
            metadata_only: true,
        }));
    }

    if let Some(prefix) = since_sha256 {
        let lower = prefix.trim().to_ascii_lowercase();
        if sha256.starts_with(&lower) {
            if !already_cached && let Some(c) = cache {
                c.insert_snapshot_canonical(owner, canon_path, Arc::clone(&snap));
            }
            *budget = budget.saturating_sub(96);
            return Ok(ReadEntry::Unchanged(UnchangedFile {
                path: crate::policy::clean_path(path),
                sha256: sha256.clone(),
                total_lines,
                unchanged: true,
            }));
        }
    }

    let mut lines: Vec<String> = Vec::new();
    let mut next = offset;
    let mut long_lines_truncated = false;
    let mut formatted_budget_used = 0usize;

    if tail {
        if total_lines > 0 && limit > 0 {
            if total_lines == 1 && body_text.is_empty() {
                // BOM-only file: 1 empty line (matches non-tail behavior)
                let row = if raw { String::new() } else { "1: ".to_owned() };
                formatted_budget_used += row.len() + 32;
                lines.push(row);
            } else {
                let start_line = total_lines.saturating_sub(limit) + 1;
                let start_byte = snap
                    .line_offsets
                    .get(start_line - 1)
                    .copied()
                    .map(|v| v as usize)
                    .unwrap_or(0);
                let mut ring: Vec<(usize, String, bool)> =
                    Vec::with_capacity(limit.min(total_lines));
                for (lineno, raw_line) in
                    (start_line..).zip(body_text[start_byte..].split_inclusive('\n'))
                {
                    let (shown, was_trunc) = truncate_chars(strip_line_ending(raw_line), 2000);
                    ring.push((lineno, shown, was_trunc));
                }
                let mut selected = Vec::with_capacity(ring.len());
                for (line_no, shown, was_trunc) in ring.into_iter().rev() {
                    let row = if raw {
                        shown
                    } else {
                        format!("{line_no}: {shown}")
                    };
                    if formatted_budget_used + row.len() + 32 > *budget && !selected.is_empty() {
                        break;
                    }
                    formatted_budget_used += row.len() + 32;
                    long_lines_truncated |= was_trunc;
                    selected.push(row);
                }
                selected.reverse();
                lines = selected;
            }
        }
        next = total_lines + 1;
    } else {
        if offset > total_lines.max(1) {
            return Err(Failure::invalid(format!(
                "offset exceeds {total_lines} lines"
            )));
        }
        if total_lines > 0 && limit > 0 {
            let start_byte = snap
                .line_offsets
                .get(offset - 1)
                .copied()
                .map(|v| v as usize)
                .unwrap_or(body_text.len());
            let mut cur_line = offset;
            if start_byte < body_text.len() || (total_lines == 1 && body_text.is_empty()) {
                let slice = &body_text[start_byte..];
                if slice.is_empty() {
                    // BOM-only file: 1 empty line
                    let row = if raw {
                        String::new()
                    } else {
                        format!("{cur_line}: ")
                    };
                    formatted_budget_used += row.len() + 32;
                    lines.push(row);
                    next = cur_line + 1;
                } else {
                    for raw_line in slice.split_inclusive('\n') {
                        if lines.len() >= limit {
                            break;
                        }
                        let (shown, was_trunc) = truncate_chars(strip_line_ending(raw_line), 2000);
                        let row = if raw {
                            shown
                        } else {
                            format!("{cur_line}: {shown}")
                        };
                        if formatted_budget_used + row.len() + 32 > *budget && !lines.is_empty() {
                            break;
                        }
                        long_lines_truncated |= was_trunc;
                        formatted_budget_used += row.len() + 32;
                        lines.push(row);
                        next = cur_line + 1;
                        cur_line += 1;
                    }
                }
            }
        }
    }

    if let Some(prefix) = since_sha256 {
        let lower = prefix.trim().to_ascii_lowercase();
        if let Some(c) = cache
            && let Some((from_sha256, old_buf)) = c.get_prefix_canonical(owner, canon_path, &lower)
            && let Ok(old_str) = std::str::from_utf8(&old_buf)
        {
            let diff_obj = similar::TextDiff::configure()
                .timeout(std::time::Duration::from_millis(100))
                .diff_lines(old_str, full_text);
            let full_len: usize = lines.iter().map(|l| l.len() + 1).sum();
            let diff_cap = if full_len > 0 {
                (*budget).min(full_len.saturating_sub(1))
            } else {
                *budget
            };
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
            if !bounded.exceeded && !bounded.buf.is_empty() {
                let mut added_lines = 0usize;
                let mut removed_lines = 0usize;
                for change in diff_obj.iter_all_changes() {
                    match change.tag() {
                        similar::ChangeTag::Insert => added_lines += 1,
                        similar::ChangeTag::Delete => removed_lines += 1,
                        similar::ChangeTag::Equal => {}
                    }
                }
                *budget = budget.saturating_sub(bounded.buf.len() + 64);
                if !already_cached {
                    c.insert_snapshot_canonical(owner, canon_path, Arc::clone(&snap));
                }
                return Ok(ReadEntry::Diff(DiffFile {
                    path: crate::policy::clean_path(path),
                    from_sha256,
                    sha256: sha256.clone(),
                    total_lines,
                    added_lines,
                    removed_lines,
                    diff: bounded.buf,
                }));
            }
        }
    }

    *budget = budget.saturating_sub(formatted_budget_used);
    if !already_cached && let Some(c) = cache {
        c.insert_snapshot_canonical(owner, canon_path, Arc::clone(&snap));
    }

    Ok(ReadEntry::Text(TextFile {
        path: crate::policy::clean_path(path),
        sha256: sha256.clone(),
        encoding: snap.encoding,
        line_endings: snap.line_endings.compact(),
        total_lines,
        text: lines.join("\n"),
        next_offset: (!tail && next <= total_lines).then_some(next),
        long_lines_truncated,
    }))
}

/// Fast single-pass in-memory reader for files <= 1 MiB.
#[allow(clippy::too_many_arguments)]
fn read_file_from_bytes(
    path: &Path,
    canon_path: &Path,
    bytes: Vec<u8>,
    stamp: Option<FileStamp>,
    offset: usize,
    limit: usize,
    tail: bool,
    metadata_only: bool,
    raw: bool,
    since_sha256: Option<&str>,
    image_opts: crate::image::Options,
    owner: &str,
    cache: Option<&SnapshotCache>,
    budget: &mut usize,
    image_budget: &mut usize,
) -> Result<ReadEntry> {
    if !metadata_only && is_likely_image(&bytes, true) {
        return load_image_with_budget(path.to_path_buf(), bytes, image_opts, image_budget);
    }
    if bytes.len() > changes::MAX_FILE {
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }
    let snap = Arc::new(CachedSnapshot::from_utf8_bytes(bytes, None, stamp)?);
    read_file_from_snapshot(
        path,
        canon_path,
        snap,
        false,
        offset,
        limit,
        tail,
        metadata_only,
        raw,
        since_sha256,
        owner,
        cache,
        budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn read_file_streaming(
    path: &Path,
    canon_path: &Path,
    offset: usize,
    limit: usize,
    tail: bool,
    metadata_only: bool,
    raw: bool,
    since_sha256: Option<&str>,
    image_opts: crate::image::Options,
    owner: &str,
    cache: Option<&SnapshotCache>,
    budget: &mut usize,
    image_budget: &mut usize,
) -> Result<ReadEntry> {
    use std::collections::VecDeque;

    if let Some(prefix) = since_sha256
        && !SnapshotCache::is_valid_prefix(prefix)
    {
        return Err(Failure::invalid(
            "since_sha256 must be 8-64 hexadecimal characters",
        ));
    }

    // Warm snapshot cache hit: avoid opening, reading, UTF-8 scanning, and SHA-256 hashing.
    if let Some(c) = cache
        && let Ok(meta) = fs::metadata(canon_path)
        && let Some(st) = meta_stamp(&meta)
        && let Some(snap) = c.get_fresh_canonical(owner, canon_path, st)
    {
        return read_file_from_snapshot(
            path,
            canon_path,
            snap,
            true,
            offset,
            limit,
            tail,
            metadata_only,
            raw,
            since_sha256,
            owner,
            cache,
            budget,
        );
    }

    let mut file = match fs::File::open(canon_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Failure::new(
                Code::NotFound,
                "File not found",
                "Check the path or list its parent directory.",
            ));
        }
        Err(e) if changes::exclusive(&e) => return Err(changes::exclusively_held()),
        Err(e) => return Err(e.into()),
    };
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
            let after_stamp = file.metadata().ok().and_then(|m| meta_stamp(&m));
            let stamp = verified_non_racy_stamp(read_start, before_stamp, after_stamp);
            let store_cache = if metadata_only { None } else { cache };
            return read_file_from_bytes(
                path,
                canon_path,
                buf,
                stamp,
                offset,
                limit,
                tail,
                metadata_only,
                raw,
                since_sha256,
                image_opts,
                owner,
                store_cache,
                budget,
                image_budget,
            );
        }
        // File grew concurrently past 1 MiB: reopen for streaming pass and refresh metadata.
        file = fs::File::open(canon_path)?;
        meta_len = file.metadata()?.len();
    }

    // Large-file (> 1 MiB) streaming path: peek magic bytes via BufReader::fill_buf() with zero seek.
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    if !metadata_only {
        let peek = reader.fill_buf()?;
        if is_likely_image(peek, false) {
            if *image_budget == 0 {
                return Err(Failure::new(
                    Code::CapacityExceeded,
                    "Batch image byte budget (8 MiB) reached",
                    "Read remaining images in a separate call or lower max_image_dim.",
                ));
            }
            let read_cap = if image_opts.original {
                8 * 1024 * 1024
            } else {
                32 * 1024 * 1024
            };
            let cap = (meta_len as usize).min(read_cap + 1);
            let mut raw_img = Vec::with_capacity(cap);
            reader.take(read_cap as u64 + 1).read_to_end(&mut raw_img)?;
            return load_image_with_budget(path.to_path_buf(), raw_img, image_opts, image_budget);
        }
    }
    if meta_len > changes::MAX_FILE as u64 {
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }

    let mut reader = reader.take(changes::MAX_FILE as u64 + 1);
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
    let mut next = offset;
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

        if metadata_only {
            // Only collect byte count, SHA-256, encoding, line count, and line endings.
        } else if tail {
            let (shown, was_trunc) = truncate_chars(body, 2000);
            if tail_ring.len() == limit {
                tail_ring.pop_front();
            }
            tail_ring.push_back((total_lines, shown, was_trunc));
        } else if !slice_budget_hit && total_lines >= offset && lines.len() < limit {
            let (shown, was_trunc) = truncate_chars(body, 2000);
            let row = if raw {
                shown
            } else {
                format!("{total_lines}: {shown}")
            };
            if formatted_budget_used + row.len() + 32 > *budget && !lines.is_empty() {
                slice_budget_hit = true;
            } else {
                long_lines_truncated |= was_trunc;
                formatted_budget_used += row.len() + 32;
                lines.push(row);
                next = total_lines + 1;
            }
        }
    }

    let sha256 = format!("{:x}", hasher.finalize());

    if metadata_only {
        *budget = budget.saturating_sub(96);
        return Ok(ReadEntry::Metadata(MetadataFile {
            path: crate::policy::clean_path(path),
            sha256,
            bytes: total_bytes,
            encoding,
            line_endings: endings.compact(),
            total_lines,
            metadata_only: true,
        }));
    }

    if let Some(prefix) = since_sha256 {
        let lower = prefix.trim().to_ascii_lowercase();
        if sha256.starts_with(&lower) {
            *budget = budget.saturating_sub(96);
            return Ok(ReadEntry::Unchanged(UnchangedFile {
                path: crate::policy::clean_path(path),
                sha256,
                total_lines,
                unchanged: true,
            }));
        }
    }

    if tail {
        let mut selected = Vec::new();
        let mut used = 0usize;
        for (line_no, shown, was_trunc) in tail_ring.into_iter().rev() {
            let row = if raw {
                shown
            } else {
                format!("{line_no}: {shown}")
            };
            if used + row.len() + 32 > *budget && !selected.is_empty() {
                break;
            }
            used += row.len() + 32;
            long_lines_truncated |= was_trunc;
            selected.push(row);
        }
        selected.reverse();
        *budget = budget.saturating_sub(used);
        lines = selected;
        next = total_lines + 1;
    } else if offset > total_lines.max(1) {
        return Err(Failure::invalid(format!(
            "offset exceeds {total_lines} lines"
        )));
    } else {
        *budget = budget.saturating_sub(formatted_budget_used);
    }

    Ok(ReadEntry::Text(TextFile {
        path: crate::policy::clean_path(path),
        sha256,
        encoding,
        line_endings: endings.compact(),
        total_lines,
        text: lines.join("\n"),
        next_offset: (!tail && next <= total_lines).then_some(next),
        long_lines_truncated,
    }))
}

#[allow(clippy::too_many_arguments)]
fn list_dir_recursive(
    base: &Path,
    dir: &Path,
    depth_left: usize,
    policy: &Policy,
    no_denied: bool,
    out: &mut Vec<(String, bool, Option<u64>)>,
    cap: usize,
    hit_cap: &mut bool,
) -> std::io::Result<()> {
    if out.len() >= cap {
        *hit_cap = true;
        return Ok(());
    }
    let mut children: Vec<(std::ffi::OsString, fs::DirEntry)> = fs::read_dir(dir)?
        .take(4001)
        .map(|res| res.map(|e| (e.file_name(), e)))
        .collect::<std::io::Result<_>>()?;
    if children.len() > 4000 {
        *hit_cap = true;
    }
    children.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    for (fname, e) in children {
        if out.len() >= cap {
            *hit_cap = true;
            break;
        }
        let Ok(ft) = e.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let child_path = e.path();
        if !no_denied && policy.check(&child_path).is_err() {
            continue;
        }
        let is_dir = ft.is_dir();
        if is_dir && is_pruned_dir(fname.to_str().unwrap_or("")) {
            continue;
        }
        let rel = child_path
            .strip_prefix(base)
            .unwrap_or(&child_path)
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = (!is_dir)
            .then(|| e.metadata().ok().map(|m| m.len()))
            .flatten();
        out.push((rel, is_dir, bytes));
        if is_dir && depth_left > 1 {
            if out.len() >= cap {
                *hit_cap = true;
                break;
            }
            let _ = list_dir_recursive(
                base,
                &child_path,
                depth_left - 1,
                policy,
                no_denied,
                out,
                cap,
                hit_cap,
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn read_directory(
    path: &Path,
    canon_path: &Path,
    depth: usize,
    offset: usize,
    limit: usize,
    policy: &Policy,
    budget: &mut usize,
) -> Result<ReadEntry> {
    let no_denied = !policy.has_denied_descendant(canon_path);
    let skip = offset.saturating_sub(1);
    let mut entries = Vec::new();
    let truncated = if depth <= 1 {
        let mut all: Vec<(std::ffi::OsString, fs::DirEntry)> = fs::read_dir(canon_path)?
            .take(4001)
            .map(|res| res.map(|e| (e.file_name(), e)))
            .collect::<std::io::Result<_>>()?;
        let raw_capped = all.len() > 4000;
        all.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let mut visible_index = 0usize;
        let mut has_more = false;
        for (fname, e) in &all {
            let ft = e.file_type()?;
            if (!no_denied || ft.is_symlink()) && policy.check(&e.path()).is_err() {
                continue;
            }
            if visible_index < skip {
                visible_index += 1;
                continue;
            }
            if entries.len() >= limit {
                has_more = true;
                break;
            }
            let name = fname.to_string_lossy().into_owned();
            if name.len() + 64 > *budget {
                has_more = true;
                break;
            }
            *budget -= name.len() + 64;
            let is_dir = ft.is_dir();
            let bytes = (!is_dir)
                .then(|| e.metadata().ok().map(|m| m.len()))
                .flatten();
            entries.push(DirectoryEntry {
                name,
                directory: is_dir,
                bytes,
            });
            visible_index += 1;
        }
        has_more || raw_capped
    } else {
        let mut all = Vec::new();
        let mut hit_cap = false;
        list_dir_recursive(
            canon_path,
            canon_path,
            depth,
            policy,
            no_denied,
            &mut all,
            4001,
            &mut hit_cap,
        )?;
        for (name, is_dir, bytes) in all.iter().skip(skip).take(limit) {
            if name.len() + 64 > *budget {
                break;
            }
            *budget -= name.len() + 64;
            entries.push(DirectoryEntry {
                name: name.clone(),
                directory: *is_dir,
                bytes: *bytes,
            });
        }
        hit_cap || skip + entries.len() < all.len()
    };
    Ok(ReadEntry::Directory(Directory {
        path: crate::policy::clean_path(path),
        entries,
        truncated,
    }))
}

struct ReadOpts<'a> {
    offset: Option<usize>,
    limit: Option<usize>,
    tail: bool,
    depth: Option<usize>,
    since_sha256: Option<&'a str>,
    outline: bool,
    symbol: Option<&'a str>,
    max_image_dim: Option<u32>,
    original_image: bool,
    metadata_only: bool,
    raw: bool,
}

impl<'a> ReadOpts<'a> {
    fn from_read(a: &'a ReadArgs) -> Self {
        Self {
            offset: a.offset.map(|n| n.get() as usize),
            limit: a.limit.map(|n| n.get() as usize),
            tail: a.tail,
            depth: a.depth.map(|n| n.get() as usize),
            since_sha256: a.since_sha256.as_deref(),
            outline: a.outline,
            symbol: a.symbol.as_deref(),
            max_image_dim: a.max_image_dim.map(|n| n.get() as u32),
            original_image: a.original_image,
            metadata_only: a.metadata_only,
            raw: a.raw,
        }
    }
    fn from_read_many(a: &'a ReadManyArgs) -> Self {
        Self {
            offset: a.offset.map(|n| n.get() as usize),
            limit: a.limit.map(|n| n.get() as usize),
            tail: a.tail,
            depth: a.depth.map(|n| n.get() as usize),
            since_sha256: a.since_sha256.as_deref(),
            outline: a.outline,
            symbol: a.symbol.as_deref(),
            max_image_dim: a.max_image_dim.map(|n| n.get() as u32),
            original_image: a.original_image,
            metadata_only: a.metadata_only,
            raw: a.raw,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn read_single(
    cwd: &Path,
    name: &str,
    a: &ReadOpts<'_>,
    default_offset: usize,
    default_limit: usize,
    depth: usize,
    image_opts: crate::image::Options,
    policy: &Policy,
    owner: &str,
    cache: Option<&SnapshotCache>,
    budget: &mut usize,
    image_budget: &mut usize,
    prefetched: Option<(PathBuf, Arc<CachedSnapshot>, bool)>,
) -> (PathBuf, Result<ReadEntry>) {
    let (path, spec) = split_path_spec(cwd, name, policy);
    let (inline_range, inline_symbol) = match spec {
        PathSpec::Plain => (None, None),
        PathSpec::Range(s, l) => (Some((s, l)), None),
        PathSpec::Symbol(sym) => (None, Some(sym)),
    };
    let requested_symbol = inline_symbol.as_deref().or(a.symbol);
    let entry = (|| -> Result<ReadEntry> {
        let min_budget = if a.metadata_only { 96 } else { 512 };
        if let Some((canon_path, snap, already_cached)) = prefetched {
            if *budget < min_budget {
                return Err(Failure::new(
                    Code::CapacityExceeded,
                    "Batch output budget reached",
                    "Pass metadata_only: true for hashes/stats, or read this path separately.",
                ));
            }
            let (offset, limit, use_tail) = (
                inline_range.map(|(s, _)| s).unwrap_or(default_offset),
                inline_range.and_then(|(_, l)| l).unwrap_or(default_limit),
                a.tail && a.offset.is_none() && inline_range.is_none(),
            );
            return read_file_from_snapshot(
                &path,
                &canon_path,
                snap,
                already_cached,
                offset,
                limit,
                use_tail,
                false,
                a.raw,
                a.since_sha256,
                owner,
                cache,
                budget,
            );
        }
        let canon_path = policy.check_canonical(&path)?;
        if *budget < min_budget {
            return Err(Failure::new(
                Code::CapacityExceeded,
                "Batch output budget reached",
                "Pass metadata_only: true for hashes/stats, or read this path separately.",
            ));
        }
        if canon_path.is_dir() {
            let offset = inline_range.map(|(s, _)| s).unwrap_or(default_offset);
            let limit = inline_range.and_then(|(_, l)| l).unwrap_or(default_limit);
            return read_directory(&path, &canon_path, depth, offset, limit, policy, budget);
        }
        if a.metadata_only {
            return read_file_streaming(
                &path,
                &canon_path,
                1,
                1,
                false,
                true,
                false,
                None,
                image_opts,
                owner,
                cache,
                budget,
                image_budget,
            );
        }
        if a.outline && requested_symbol.is_none() {
            return read_file_outline(&path, &canon_path, default_limit, owner, cache, budget);
        }
        if let Some(sym) = requested_symbol {
            if let Some(prefix) = a.since_sha256
                && !SnapshotCache::is_valid_prefix(prefix)
            {
                return Err(Failure::invalid(
                    "since_sha256 must be 8-64 hexadecimal characters",
                ));
            }
            let (snap, from_cache) = load_cached_or_read_text(&canon_path, owner, cache)?;
            let text = changes::text(&snap.bytes)?;
            let parsed = get_or_extract_outline(&path, &canon_path, &snap.sha256, text, cache)?;
            let (s, e) = crate::outline::resolve_symbol_in(&path, text, &parsed, sym)?;
            return read_file_from_snapshot(
                &path,
                &canon_path,
                snap,
                from_cache,
                s,
                (e - s + 1).min(2000),
                false,
                false,
                a.raw,
                a.since_sha256,
                owner,
                cache,
                budget,
            );
        }
        let (offset, limit, use_tail) = (
            inline_range.map(|(s, _)| s).unwrap_or(default_offset),
            inline_range.and_then(|(_, l)| l).unwrap_or(default_limit),
            a.tail && a.offset.is_none() && inline_range.is_none(),
        );
        read_file_streaming(
            &path,
            &canon_path,
            offset,
            limit,
            use_tail,
            false,
            a.raw,
            a.since_sha256,
            image_opts,
            owner,
            cache,
            budget,
            image_budget,
        )
    })();
    (path, entry)
}

/// Best-effort parallel prefetch for a small regular text file (`<= MAX_SINGLE_FILE`).
/// Returns `None` for directories, images, large files, or errors so the sequential path handles them identically.
fn prefetch_small_text(
    cwd: &Path,
    name: &str,
    a: &ReadOpts<'_>,
    policy: &Policy,
    owner: &str,
    cache: Option<&SnapshotCache>,
) -> Option<(PathBuf, Arc<CachedSnapshot>, bool)> {
    if a.outline || a.symbol.is_some() {
        return None;
    }
    let (path, spec) = split_path_spec(cwd, name, policy);
    if matches!(spec, PathSpec::Symbol(_)) {
        return None;
    }
    let canon_path = policy.check_canonical(&path).ok()?;
    if canon_path.is_dir() {
        return None;
    }
    let meta = fs::metadata(&canon_path).ok()?;
    let stamp = meta_stamp(&meta);
    if let (Some(c), Some(st)) = (cache, stamp)
        && let Some(hit) = c.get_fresh_canonical(owner, &canon_path, st)
    {
        return Some((canon_path, hit, true));
    }
    if meta.len() > SnapshotCache::MAX_SINGLE_FILE as u64 {
        return None;
    }
    let mut file = fs::File::open(&canon_path).ok()?;
    let read_start = SystemTime::now();
    let file_meta = file.metadata().ok()?;
    if file_meta.len() > SnapshotCache::MAX_SINGLE_FILE as u64 {
        return None;
    }
    let before_stamp = meta_stamp(&file_meta);
    let mut buf = Vec::with_capacity(file_meta.len() as usize);
    std::io::Read::by_ref(&mut file)
        .take(SnapshotCache::MAX_SINGLE_FILE as u64 + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > SnapshotCache::MAX_SINGLE_FILE || is_likely_image(&buf, true) {
        return None;
    }
    let after_stamp = file.metadata().ok().and_then(|m| meta_stamp(&m));
    let stamp = verified_non_racy_stamp(read_start, before_stamp, after_stamp);
    let snap = Arc::new(CachedSnapshot::from_utf8_bytes(buf, None, stamp).ok()?);
    Some((canon_path, snap, false))
}

fn validate_opts(cwd: &Path, requested: &[&str], a: &ReadOpts<'_>, policy: &Policy) -> Result<()> {
    if a.metadata_only
        && (a.since_sha256.is_some()
            || a.outline
            || a.symbol.is_some()
            || requested
                .iter()
                .any(|raw| matches!(split_path_spec(cwd, raw, policy).1, PathSpec::Symbol(_))))
    {
        return Err(Failure::invalid(
            "`metadata_only: true` cannot be combined with `since_sha256`, `outline`, or `symbol`/`#Symbol`",
        ));
    }
    if let Some(prefix) = a.since_sha256
        && !SnapshotCache::is_valid_prefix(prefix)
    {
        return Err(Failure::invalid(
            "since_sha256 must be 8-64 hexadecimal characters",
        ));
    }
    Ok(())
}

/// Project a `ReadEntry` for wire output: relativize `path` to `cwd` (POSIX `/` separators
/// when inside `cwd`, clean absolute path outside) and format `sha256` / `from_sha256` as 16-hex.
fn project_wire_entry(entry: &mut ReadEntry, wire_cwd: &WireCwd, orig_path: &Path) {
    let wire_p = wire_path_pre(wire_cwd, orig_path);
    match entry {
        ReadEntry::Metadata(m) => {
            m.path = wire_p;
            m.sha256 = changes::wire_hash(&m.sha256).to_owned();
        }
        ReadEntry::Unchanged(u) => {
            u.path = wire_p;
            u.sha256 = changes::wire_hash(&u.sha256).to_owned();
        }
        ReadEntry::Diff(d) => {
            d.path = wire_p;
            d.from_sha256 = changes::wire_hash(&d.from_sha256).to_owned();
            d.sha256 = changes::wire_hash(&d.sha256).to_owned();
        }
        ReadEntry::Outline(o) => {
            o.path = wire_p;
            o.sha256 = changes::wire_hash(&o.sha256).to_owned();
        }
        ReadEntry::Text(t) => {
            t.path = wire_p;
            t.sha256 = changes::wire_hash(&t.sha256).to_owned();
        }
        ReadEntry::Directory(d) => {
            d.path = wire_p;
        }
        ReadEntry::Image(i) => {
            i.path = wire_p;
            i.sha256 = changes::wire_hash(&i.sha256).to_owned();
        }
        ReadEntry::Error(e) => {
            e.path = wire_p;
        }
    }
}

pub fn read_one(cwd: &Path, a: &ReadArgs, policy: &Policy) -> Result<ReadEntry> {
    read_one_with_cache(cwd, a, policy, "", None)
}

pub fn read_one_with_cache(
    cwd: &Path,
    a: &ReadArgs,
    policy: &Policy,
    owner: &str,
    cache: Option<&SnapshotCache>,
) -> Result<ReadEntry> {
    let opts = ReadOpts::from_read(a);
    let requested = [a.path.as_str()];
    validate_opts(cwd, &requested, &opts, policy)?;
    let default_offset = opts.offset.unwrap_or(1);
    let default_limit = opts.limit.unwrap_or(200);
    let depth = opts.depth.unwrap_or(1);
    let image_opts = crate::image::Options {
        max_dim: opts.max_image_dim.unwrap_or(crate::image::DEFAULT_MAX_DIM),
        original: opts.original_image,
    };
    let wire_cwd = WireCwd::new(cwd);
    let mut budget = 48000usize;
    let mut image_budget = MAX_BATCH_IMAGE_BYTES;
    let (path, res) = read_single(
        cwd,
        &a.path,
        &opts,
        default_offset,
        default_limit,
        depth,
        image_opts,
        policy,
        owner,
        cache,
        &mut budget,
        &mut image_budget,
        None,
    );
    let mut entry = res?;
    project_wire_entry(&mut entry, &wire_cwd, &path);
    Ok(entry)
}

pub fn read_many(cwd: &Path, a: &ReadManyArgs, policy: &Policy) -> Result<ReadBatch> {
    read_many_with_cache(cwd, a, policy, "", None)
}

pub fn read_many_with_cache(
    cwd: &Path,
    a: &ReadManyArgs,
    policy: &Policy,
    owner: &str,
    cache: Option<&SnapshotCache>,
) -> Result<ReadBatch> {
    let opts = ReadOpts::from_read_many(a);
    let requested: Vec<&str> = a.paths.iter().map(String::as_str).collect();
    if requested.is_empty() {
        return Err(Failure::invalid("Provide at least one path in `paths`"));
    }
    let max_paths = if opts.metadata_only { 100 } else { 20 };
    if requested.len() > max_paths {
        return Err(Failure::invalid(format!(
            "At most {max_paths} paths may be read per call{}",
            if opts.metadata_only {
                ""
            } else {
                " (up to 100 with metadata_only: true)"
            }
        )));
    }
    validate_opts(cwd, &requested, &opts, policy)?;
    let default_offset = opts.offset.unwrap_or(1);
    let default_limit = opts.limit.unwrap_or(200);
    let depth = opts.depth.unwrap_or(1);
    let image_opts = crate::image::Options {
        max_dim: opts.max_image_dim.unwrap_or(crate::image::DEFAULT_MAX_DIM),
        original: opts.original_image,
    };
    let wire_cwd = WireCwd::new(cwd);
    let mut budget = 48000usize;
    let mut image_budget = MAX_BATCH_IMAGE_BYTES;
    let mut files = Vec::with_capacity(requested.len());

    let push_resolved = |files: &mut Vec<ReadEntry>, path: PathBuf, entry: Result<ReadEntry>| {
        let mut resolved_entry = entry.unwrap_or_else(|error| {
            ReadEntry::Error(PathFailure {
                path: crate::policy::clean_path(&path),
                error,
            })
        });
        project_wire_entry(&mut resolved_entry, &wire_cwd, &path);
        files.push(resolved_entry);
    };

    if opts.metadata_only && requested.len() >= 4 {
        enum MetaWork {
            Done(PathBuf, Result<ReadEntry>),
            Dir(PathBuf, PathBuf, Option<(usize, Option<usize>)>),
        }
        let workers = requested.len().min(4);
        let next_idx = AtomicUsize::new(0);
        let slots: Vec<std::sync::Mutex<Option<MetaWork>>> = (0..requested.len())
            .map(|_| std::sync::Mutex::new(None))
            .collect();
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    loop {
                        let i = next_idx.fetch_add(1, Ordering::Relaxed);
                        if i >= requested.len() {
                            break;
                        }
                        let (path, spec) = split_path_spec(cwd, requested[i], policy);
                        let inline_range = match spec {
                            PathSpec::Range(s, l) => Some((s, l)),
                            _ => None,
                        };
                        let item = match policy.check_canonical(&path) {
                            Ok(canon_path) if canon_path.is_dir() => {
                                MetaWork::Dir(path, canon_path, inline_range)
                            }
                            Ok(canon_path) => {
                                let mut local_budget = usize::MAX;
                                let mut local_img_budget = MAX_BATCH_IMAGE_BYTES;
                                let res = read_file_streaming(
                                    &path,
                                    &canon_path,
                                    1,
                                    1,
                                    false,
                                    true,
                                    false,
                                    None,
                                    image_opts,
                                    owner,
                                    cache,
                                    &mut local_budget,
                                    &mut local_img_budget,
                                );
                                MetaWork::Done(path, res)
                            }
                            Err(e) => MetaWork::Done(path, Err(e)),
                        };
                        *slots[i].lock().expect("slot") = Some(item);
                    }
                });
            }
        });
        for slot in slots {
            match slot.into_inner().expect("slot").expect("filled") {
                MetaWork::Done(path, res) => {
                    if budget < 96 {
                        push_resolved(
                            &mut files,
                            path,
                            Err(Failure::new(
                                Code::CapacityExceeded,
                                "Batch output budget reached",
                                "Pass metadata_only: true for hashes/stats, or read this path separately.",
                            )),
                        );
                    } else {
                        if res.is_ok() {
                            budget = budget.saturating_sub(96);
                        }
                        push_resolved(&mut files, path, res);
                    }
                }
                MetaWork::Dir(path, canon_path, inline_range) => {
                    let res = if budget < 96 {
                        Err(Failure::new(
                            Code::CapacityExceeded,
                            "Batch output budget reached",
                            "Pass metadata_only: true for hashes/stats, or read this path separately.",
                        ))
                    } else {
                        let offset = inline_range.map(|(s, _)| s).unwrap_or(default_offset);
                        let limit = inline_range.and_then(|(_, l)| l).unwrap_or(default_limit);
                        read_directory(
                            &path,
                            &canon_path,
                            depth,
                            offset,
                            limit,
                            policy,
                            &mut budget,
                        )
                    };
                    push_resolved(&mut files, path, res);
                }
            }
        }
        return Ok(ReadBatch { files });
    }

    if !opts.metadata_only && requested.len() >= 4 {
        for chunk in requested.chunks(4) {
            let prefetched: Vec<Option<(PathBuf, Arc<CachedSnapshot>, bool)>> =
                if budget >= 512 && chunk.len() >= 2 && !opts.outline && opts.symbol.is_none() {
                    std::thread::scope(|s| {
                        let handles: Vec<_> = chunk
                            .iter()
                            .map(|&name| {
                                let opts_ref = &opts;
                                s.spawn(move || {
                                    prefetch_small_text(cwd, name, opts_ref, policy, owner, cache)
                                })
                            })
                            .collect();
                        handles
                            .into_iter()
                            .map(|h| h.join().ok().flatten())
                            .collect()
                    })
                } else {
                    vec![None; chunk.len()]
                };
            for (&name, pre) in chunk.iter().zip(prefetched) {
                let (path, entry) = read_single(
                    cwd,
                    name,
                    &opts,
                    default_offset,
                    default_limit,
                    depth,
                    image_opts,
                    policy,
                    owner,
                    cache,
                    &mut budget,
                    &mut image_budget,
                    pre,
                );
                push_resolved(&mut files, path, entry);
            }
        }
        return Ok(ReadBatch { files });
    }

    for name in requested {
        let (path, entry) = read_single(
            cwd,
            name,
            &opts,
            default_offset,
            default_limit,
            depth,
            image_opts,
            policy,
            owner,
            cache,
            &mut budget,
            &mut image_budget,
            None,
        );
        push_resolved(&mut files, path, entry);
    }
    Ok(ReadBatch { files })
}

#[cfg(all(test, windows))]
mod rel_posix_tests {
    use super::super::{WireCwd, rel_posix_pre};
    use std::path::Path;

    fn rel_posix(cwd: &Path, path: &Path) -> Option<String> {
        let wire_cwd = WireCwd::new(cwd);
        rel_posix_pre(&wire_cwd, path)
    }

    #[test]
    fn handles_windows_verbatim_long_and_unc_prefixes() {
        let deep = format!(r"\\?\C:\ws\{}\leaf.txt", "a".repeat(260));
        assert_eq!(
            rel_posix(Path::new(r"\\?\C:\ws"), Path::new(&deep)).as_deref(),
            Some(format!("{}/leaf.txt", "a".repeat(260)).as_str())
        );
        assert_eq!(
            rel_posix(
                Path::new(r"C:\ws"),
                Path::new(r"\\?\C:\ws\sub\trail. \f.txt")
            )
            .as_deref(),
            Some("sub/trail. /f.txt")
        );
        assert_eq!(
            rel_posix(
                Path::new(r"\\?\UNC\server\share\dir"),
                Path::new("//server/share/dir/a/b.txt")
            )
            .as_deref(),
            Some("a/b.txt")
        );
    }
}
