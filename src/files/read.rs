use super::{
    DiffFile, Directory, DirectoryEntry, Encoding, LineEndings, MetadataFile, OutlineFile,
    PRUNED_DIRECTORIES, PathFailure, ReadBatch, ReadEntry, SnapshotCache, TextFile, UnchangedFile,
    hash, resolve,
};
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::ReadArgs,
    policy::Policy,
    util::truncate_chars,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    sync::Arc,
};

enum PathSpec {
    Plain,
    Range(usize, Option<usize>),
    Symbol(String),
}

fn split_path_spec(cwd: &Path, raw: &str) -> (PathBuf, PathSpec) {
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
    if direct.exists() {
        return (direct, PathSpec::Plain);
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
    (direct, PathSpec::Plain)
}

fn get_or_extract_outline(
    path: &Path,
    canon_path: &Path,
    sha256: &str,
    text: &str,
    cache: Option<&SnapshotCache>,
) -> Result<Arc<crate::outline::ParsedOutline>> {
    if let Some(c) = cache
        && let Some(hit) = c.get_outline(canon_path, sha256)
    {
        return Ok(hit);
    }
    let parsed = Arc::new(crate::outline::extract(path, text)?);
    if let Some(c) = cache {
        c.insert_outline(canon_path, sha256, Arc::clone(&parsed));
    }
    Ok(parsed)
}

fn read_file_outline(
    path: &Path,
    canon_path: &Path,
    limit: usize,
    owner: &str,
    cache: Option<&SnapshotCache>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    let bytes = match changes::bytes(canon_path)? {
        Some(b) => b,
        None => {
            return Err(Failure::new(
                Code::NotFound,
                "File not found",
                "Check the path or list its parent directory.",
            ));
        }
    };
    if bytes.len() > changes::MAX_FILE {
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }
    let text = changes::text(&bytes)?;
    let sha256 = hash(&bytes);
    let total_lines = text.lines().count();
    let parsed = get_or_extract_outline(path, canon_path, &sha256, text, cache)?;
    if let Some(c) = cache {
        c.insert_canonical(owner, canon_path, &sha256, bytes);
    }
    let mut kept = Vec::new();
    let mut truncated = false;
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
        rel_path: None,
        sha256,
        language: parsed.language.to_owned(),
        total_lines,
        symbols: kept,
        truncated,
    }))
}

fn strip_line_ending(raw: &str) -> &str {
    raw.strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw)
}

/// Fast single-pass in-memory reader for files <= 2 MiB (and pre-loaded `#Symbol` buffers).
#[allow(clippy::too_many_arguments)]
fn read_file_from_bytes(
    path: &Path,
    canon_path: &Path,
    bytes: Vec<u8>,
    precomputed_sha: Option<String>,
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
) -> Result<ReadEntry> {
    if !metadata_only && crate::image::detect_mime(&bytes[..bytes.len().min(16)]).is_some() {
        return Ok(ReadEntry::Image(crate::image::load_bytes_with_options(
            path.to_path_buf(),
            bytes,
            image_opts,
        )?));
    }
    if bytes.len() > changes::MAX_FILE {
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }
    let total_bytes = bytes.len();
    let full_text = changes::text(&bytes)?;
    let (encoding, body_text) = if let Some(stripped) = full_text.strip_prefix('\u{feff}') {
        (Encoding::Utf8Bom, stripped)
    } else {
        (Encoding::Utf8, full_text)
    };
    let endings = LineEndings::of(body_text);
    let newlines = endings.lf + endings.crlf;
    let total_lines = if total_bytes == 0 {
        0
    } else if body_text.ends_with('\n') {
        newlines
    } else {
        newlines + 1
    };
    let sha256 = precomputed_sha.unwrap_or_else(|| hash(&bytes));

    if metadata_only {
        *budget = budget.saturating_sub(96);
        return Ok(ReadEntry::Metadata(MetadataFile {
            path: crate::policy::clean_path(path),
            rel_path: None,
            sha256,
            bytes: total_bytes,
            encoding,
            line_endings: endings,
            total_lines,
            metadata_only: true,
        }));
    }

    if let Some(prefix) = since_sha256 {
        let lower = prefix.trim().to_ascii_lowercase();
        if sha256.starts_with(&lower) {
            if let Some(c) = cache {
                c.insert_canonical(owner, canon_path, &sha256, bytes);
            }
            *budget = budget.saturating_sub(96);
            return Ok(ReadEntry::Unchanged(UnchangedFile {
                path: crate::policy::clean_path(path),
                rel_path: None,
                sha256,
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
            let start_line = total_lines.saturating_sub(limit) + 1;
            let body_bytes = body_text.as_bytes();
            let start_byte = if start_line <= 1 {
                0
            } else {
                // Find the (start_line - 1)-th newline from the start, scanning from the back.
                let search_end = if body_bytes.ends_with(b"\n") {
                    body_bytes.len() - 1
                } else {
                    body_bytes.len()
                };
                let needed = total_lines - start_line + 1;
                memchr::memrchr_iter(b'\n', &body_bytes[..search_end])
                    .nth(needed - 1)
                    .map_or(0, |pos| pos + 1)
            };
            let mut ring: Vec<(usize, String, bool)> = Vec::with_capacity(limit.min(total_lines));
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
        next = total_lines + 1;
    } else {
        if offset > total_lines.max(1) {
            return Err(Failure::invalid(format!(
                "offset exceeds {total_lines} lines"
            )));
        }
        if total_lines > 0 && limit > 0 {
            let body_bytes = body_text.as_bytes();
            let start_byte = if offset <= 1 {
                0
            } else {
                memchr::memchr_iter(b'\n', body_bytes)
                    .nth(offset - 2)
                    .map_or(body_bytes.len(), |pos| pos + 1)
            };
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
            let diff_obj = similar::TextDiff::from_lines(old_str, full_text);
            let mut added_lines = 0usize;
            let mut removed_lines = 0usize;
            for change in diff_obj.iter_all_changes() {
                match change.tag() {
                    similar::ChangeTag::Insert => added_lines += 1,
                    similar::ChangeTag::Delete => removed_lines += 1,
                    similar::ChangeTag::Equal => {}
                }
            }
            let unified = diff_obj.unified_diff().context_radius(3).to_string();
            let full_len: usize = lines.iter().map(|l| l.len() + 1).sum();
            if !unified.is_empty()
                && unified.len() <= *budget
                && (full_len == 0 || unified.len() < full_len)
            {
                *budget = budget.saturating_sub(unified.len() + 64);
                c.insert_canonical(owner, canon_path, &sha256, bytes);
                return Ok(ReadEntry::Diff(DiffFile {
                    path: crate::policy::clean_path(path),
                    rel_path: None,
                    from_sha256,
                    sha256,
                    total_lines,
                    added_lines,
                    removed_lines,
                    diff: unified,
                }));
            }
        }
    }

    *budget = budget.saturating_sub(formatted_budget_used);
    if let Some(c) = cache {
        c.insert_canonical(owner, canon_path, &sha256, bytes);
    }

    Ok(ReadEntry::Text(TextFile {
        path: crate::policy::clean_path(path),
        rel_path: None,
        sha256,
        encoding,
        line_endings: endings,
        total_lines,
        text: lines.join("\n"),
        next_offset: (!tail && next <= total_lines).then_some(next),
        long_lines_truncated,
    }))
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
) -> Result<ReadEntry> {
    use std::collections::VecDeque;

    if let Some(prefix) = since_sha256 {
        let trimmed = prefix.trim();
        if !(12..=64).contains(&trimmed.len()) || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Failure::invalid(
                "since_sha256 must be 12-64 hexadecimal characters",
            ));
        }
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
    let meta_len = file.metadata()?.len();

    // Fast path for files <= 2 MiB (99.9% of source files): single read + single SIMD/SHA-NI pass.
    if meta_len <= SnapshotCache::MAX_SINGLE_FILE as u64 {
        let mut buf = Vec::with_capacity(meta_len as usize);
        std::io::Read::by_ref(&mut file)
            .take(SnapshotCache::MAX_SINGLE_FILE as u64 + 1)
            .read_to_end(&mut buf)?;
        if buf.len() <= SnapshotCache::MAX_SINGLE_FILE {
            return read_file_from_bytes(
                path,
                canon_path,
                buf,
                None,
                offset,
                limit,
                tail,
                metadata_only,
                raw,
                since_sha256,
                image_opts,
                owner,
                cache,
                budget,
            );
        }
        // File grew concurrently past 2 MiB: reopen for streaming pass.
        file = fs::File::open(canon_path)?;
    }

    // Large-file (> 2 MiB) streaming path: peek magic bytes via BufReader::fill_buf() with zero seek.
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    if !metadata_only {
        let peek = reader.fill_buf()?;
        let magic_len = peek.len().min(16);
        if crate::image::detect_mime(&peek[..magic_len]).is_some() {
            let cap = (meta_len as usize).min(32 * 1024 * 1024 + 1);
            let mut raw_img = Vec::with_capacity(cap);
            let read_cap = if image_opts.original {
                8 * 1024 * 1024
            } else {
                32 * 1024 * 1024
            };
            reader.take(read_cap as u64 + 1).read_to_end(&mut raw_img)?;
            return Ok(ReadEntry::Image(crate::image::load_bytes_with_options(
                path.to_path_buf(),
                raw_img,
                image_opts,
            )?));
        }
    }
    if meta_len > changes::MAX_FILE as u64 {
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }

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
            if row.len() + 32 > *budget && !lines.is_empty() {
                slice_budget_hit = true;
            } else {
                long_lines_truncated |= was_trunc;
                *budget = budget.saturating_sub(row.len() + 32);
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
            rel_path: None,
            sha256,
            bytes: total_bytes,
            encoding,
            line_endings: endings,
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
                rel_path: None,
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
    }

    Ok(ReadEntry::Text(TextFile {
        path: crate::policy::clean_path(path),
        rel_path: None,
        sha256,
        encoding,
        line_endings: endings,
        total_lines,
        text: lines.join("\n"),
        next_offset: (!tail && next <= total_lines).then_some(next),
        long_lines_truncated,
    }))
}

fn list_dir_recursive(
    base: &Path,
    dir: &Path,
    depth_left: usize,
    policy: &Policy,
    no_denied: bool,
    out: &mut Vec<(String, bool, Option<u64>)>,
    cap: usize,
) -> std::io::Result<()> {
    if out.len() >= cap {
        return Ok(());
    }
    let mut children: Vec<(std::ffi::OsString, fs::DirEntry)> = fs::read_dir(dir)?
        .take(4001)
        .map(|res| res.map(|e| (e.file_name(), e)))
        .collect::<std::io::Result<_>>()?;
    children.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    for (fname, e) in children {
        if out.len() >= cap {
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
        if is_dir && PRUNED_DIRECTORIES.contains(&fname.to_str().unwrap_or("")) {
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
        if is_dir && depth_left > 1 && out.len() < cap {
            let _ = list_dir_recursive(
                base,
                &child_path,
                depth_left - 1,
                policy,
                no_denied,
                out,
                cap,
            );
        }
    }
    Ok(())
}

pub fn read(cwd: &Path, a: &ReadArgs, policy: &Policy) -> Result<ReadBatch> {
    read_with_cache(cwd, a, policy, "", None)
}

pub fn read_with_cache(
    cwd: &Path,
    a: &ReadArgs,
    policy: &Policy,
    owner: &str,
    cache: Option<&SnapshotCache>,
) -> Result<ReadBatch> {
    let mut requested: Vec<&str> = Vec::new();
    if let Some(paths) = &a.paths {
        requested.extend(paths.iter().map(String::as_str));
    }
    if let Some(single) = &a.path {
        requested.push(single.as_str());
    }
    if requested.is_empty() {
        return Err(Failure::invalid(
            "Provide `paths` (array) or `path` (string)",
        ));
    }
    if requested.len() > 20 {
        return Err(Failure::invalid("At most 20 paths may be read per call"));
    }
    let default_offset = a.offset.map(|n| n.get() as usize).unwrap_or(1);
    let default_limit = a.limit.map(|n| n.get() as usize).unwrap_or(200);
    let depth = a.depth.map(|n| n.get() as usize).unwrap_or(1);
    let image_opts = crate::image::Options {
        max_dim: a
            .max_image_dim
            .map(|n| n.get() as u32)
            .unwrap_or(crate::image::DEFAULT_MAX_DIM),
        original: a.original_image,
    };
    let cwd_lex = split_lexical(&crate::policy::clean_path(cwd));
    let mut budget = 48000usize;
    let mut files = Vec::with_capacity(requested.len());
    for name in requested {
        let (path, spec) = split_path_spec(cwd, name);
        let (inline_range, inline_symbol) = match spec {
            PathSpec::Plain => (None, None),
            PathSpec::Range(s, l) => (Some((s, l)), None),
            PathSpec::Symbol(sym) => (None, Some(sym)),
        };
        let requested_symbol = inline_symbol.as_deref().or(a.symbol.as_deref());
        let entry = (|| -> Result<ReadEntry> {
            let canon_path = policy.check_canonical(&path)?;
            let min_budget = if a.metadata_only { 96 } else { 512 };
            if budget < min_budget {
                return Err(Failure::new(
                    Code::CapacityExceeded,
                    "Batch output budget reached",
                    "Pass metadata_only: true for hashes/stats, or read this path separately.",
                ));
            }
            if canon_path.is_dir() {
                let no_denied = !policy.has_denied_descendant(&canon_path);
                let offset = inline_range.map(|(s, _)| s).unwrap_or(default_offset);
                let limit = inline_range.and_then(|(_, l)| l).unwrap_or(default_limit);
                let skip = offset.saturating_sub(1);
                let mut entries = Vec::new();
                let truncated = if depth <= 1 {
                    let mut all: Vec<(std::ffi::OsString, fs::DirEntry)> =
                        fs::read_dir(&canon_path)?
                            .take(4001)
                            .map(|res| res.map(|e| (e.file_name(), e)))
                            .collect::<std::io::Result<_>>()?;
                    all.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                    for (fname, e) in all.iter().skip(skip).take(limit) {
                        let ft = e.file_type()?;
                        if (!no_denied || ft.is_symlink()) && policy.check(&e.path()).is_err() {
                            continue;
                        }
                        let name = fname.to_string_lossy().into_owned();
                        if name.len() + 64 > budget {
                            break;
                        }
                        budget -= name.len() + 64;
                        let is_dir = ft.is_dir();
                        let bytes = (!is_dir)
                            .then(|| e.metadata().ok().map(|m| m.len()))
                            .flatten();
                        entries.push(DirectoryEntry {
                            name,
                            directory: is_dir,
                            bytes,
                        });
                    }
                    skip + entries.len() < all.len()
                } else {
                    let mut all = Vec::new();
                    list_dir_recursive(
                        &canon_path,
                        &canon_path,
                        depth,
                        policy,
                        no_denied,
                        &mut all,
                        4001,
                    )?;
                    for (name, is_dir, bytes) in all.iter().skip(skip).take(limit) {
                        if name.len() + 64 > budget {
                            break;
                        }
                        budget -= name.len() + 64;
                        entries.push(DirectoryEntry {
                            name: name.clone(),
                            directory: *is_dir,
                            bytes: *bytes,
                        });
                    }
                    skip + entries.len() < all.len()
                };
                return Ok(ReadEntry::Directory(Directory {
                    path: crate::policy::clean_path(&path),
                    rel_path: None,
                    entries,
                    truncated,
                }));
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
                    None,
                    &mut budget,
                );
            }
            if a.outline && requested_symbol.is_none() {
                return read_file_outline(
                    &path,
                    &canon_path,
                    default_limit,
                    owner,
                    cache,
                    &mut budget,
                );
            }
            if let Some(sym) = requested_symbol {
                if let Some(prefix) = a.since_sha256.as_deref() {
                    let trimmed = prefix.trim();
                    if !(12..=64).contains(&trimmed.len())
                        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        return Err(Failure::invalid(
                            "since_sha256 must be 12-64 hexadecimal characters",
                        ));
                    }
                }
                let bytes = match changes::bytes(&canon_path)? {
                    Some(b) => b,
                    None => {
                        return Err(Failure::new(
                            Code::NotFound,
                            "File not found",
                            "Check the path or list its parent directory.",
                        ));
                    }
                };
                let text = changes::text(&bytes)?;
                let sha256 = hash(&bytes);
                let parsed = get_or_extract_outline(&path, &canon_path, &sha256, text, cache)?;
                let (s, e) = crate::outline::resolve_symbol_in(&path, text, &parsed, sym)?;
                return read_file_from_bytes(
                    &path,
                    &canon_path,
                    bytes,
                    Some(sha256),
                    s,
                    (e - s + 1).min(2000),
                    false,
                    false,
                    a.raw,
                    a.since_sha256.as_deref(),
                    image_opts,
                    owner,
                    cache,
                    &mut budget,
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
                a.since_sha256.as_deref(),
                image_opts,
                owner,
                cache,
                &mut budget,
            )
        })();
        let mut resolved_entry = entry.unwrap_or_else(|error| {
            ReadEntry::Error(PathFailure {
                path: crate::policy::clean_path(&path),
                rel_path: None,
                error,
            })
        });
        attach_rel_path(&mut resolved_entry, &cwd_lex, &path);
        files.push(resolved_entry);
    }
    Ok(ReadBatch { files })
}

fn split_lexical(path: &Path) -> (Option<String>, Vec<String>) {
    use std::path::Component;
    let mut prefix = None;
    let mut segs = Vec::new();
    for c in path.components() {
        match c {
            Component::Prefix(p) => {
                let mut s = p.as_os_str().to_string_lossy().into_owned();
                #[cfg(windows)]
                {
                    if s.contains('/') {
                        s = s.replace('/', "\\");
                    }
                    if let Some(rest) = s.strip_prefix("\\\\?\\") {
                        s = if rest
                            .get(..4)
                            .is_some_and(|h| h.eq_ignore_ascii_case("unc\\"))
                        {
                            format!("\\\\{}", &rest[4..])
                        } else {
                            rest.to_owned()
                        };
                    }
                }
                prefix = Some(s);
            }
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                segs.pop();
            }
            Component::Normal(s) => {
                segs.push(s.to_string_lossy().into_owned());
            }
        }
    }
    (prefix, segs)
}

fn rel_posix_pre(cwd_lex: &(Option<String>, Vec<String>), path: &Path) -> Option<String> {
    let (bp, bsegs) = cwd_lex;
    let (tp, tsegs) = split_lexical(&crate::policy::clean_path(path));
    let same_seg = |a: &str, b: &str| {
        if cfg!(windows) {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };
    let same_prefix = match (bp.as_deref(), tp.as_deref()) {
        (Some(a), Some(b)) => same_seg(a, b),
        (None, None) => true,
        _ => false,
    };
    if !same_prefix || tsegs.len() < bsegs.len() {
        return None;
    }
    if !bsegs.iter().zip(tsegs.iter()).all(|(a, b)| same_seg(a, b)) {
        return None;
    }
    let rest = &tsegs[bsegs.len()..];
    if rest.is_empty() {
        Some(".".to_string())
    } else {
        Some(rest.join("/"))
    }
}

#[cfg(all(test, windows))]
fn rel_posix(cwd: &Path, path: &Path) -> Option<String> {
    let cwd_lex = split_lexical(&crate::policy::clean_path(cwd));
    rel_posix_pre(&cwd_lex, path)
}

fn attach_rel_path(entry: &mut ReadEntry, cwd_lex: &(Option<String>, Vec<String>), path: &Path) {
    let rel = rel_posix_pre(cwd_lex, path);
    match entry {
        ReadEntry::Metadata(m) => m.rel_path = rel,
        ReadEntry::Unchanged(u) => u.rel_path = rel,
        ReadEntry::Diff(d) => d.rel_path = rel,
        ReadEntry::Outline(o) => o.rel_path = rel,
        ReadEntry::Text(t) => t.rel_path = rel,
        ReadEntry::Directory(d) => d.rel_path = rel,
        ReadEntry::Image(i) => i.rel_path = rel,
        ReadEntry::Error(e) => e.rel_path = rel,
    }
}

#[cfg(all(test, windows))]
mod rel_posix_tests {
    use super::rel_posix;
    use std::path::Path;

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
