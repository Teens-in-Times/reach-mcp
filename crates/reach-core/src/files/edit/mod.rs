//! Atomic file `edit`, `write`, and `delete` planning, multi-hunk batch symbol resolution,
//! BOM/non-UTF-8 lossless encoding preservation, and draft prechecks.

pub mod drafts;
mod matching;
mod recovery;
#[cfg(test)]
mod tests;

use super::resolve;
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::{EditOp, FileEditSpec},
    policy::Policy,
    util::encoding::{DetectedEncoding, EncodingError, SourceEncoding},
};
use matching::{adapt_crlf, apply_scoped_single_edit, apply_single_edit, collect_raw_line_spans};
use std::{
    borrow::Cow,
    collections::HashMap,
    path::{Path, PathBuf},
};

pub fn plan_write(
    cwd: &Path,
    args: &crate::operation::WriteArgs,
    policy: &Policy,
) -> Result<Vec<changes::Change>> {
    let path = resolve(cwd, &args.path);
    let path = policy.check_canonical_mutation(&path)?;
    let content = &args.content;
    if content.len() > changes::MAX_FILE {
        return Err(Failure::invalid("Content exceeds 16 MiB"));
    }
    changes::text(content.as_bytes())?;
    let before = changes::bytes_no_follow_leaf(&path)?;
    if let Some(expected) = args.expected_sha256.as_deref() {
        let old = before
            .as_ref()
            .ok_or_else(|| Failure::conflict("expected_sha256 requires an existing file"))?;
        // Refuse to overwrite a non-UTF-8 file with UTF-8 via `write`; in-place edits use `edit`.
        changes::text(old)?;
        changes::verify(expected, old)?;
    } else if let Some(old) = before.as_deref() {
        let total_lines = old.iter().filter(|&&b| b == b'\n').count()
            + usize::from(!old.is_empty() && !old.ends_with(b"\n"));
        let full_sha = crate::util::hash(old);
        let short_sha = changes::short_hash(&full_sha);
        return Err(Failure::conflict(format!(
            "File already exists ({total_lines} lines, current v={short_sha}); pass expected_sha256: \"{short_sha}\" to overwrite/append, or read it first (writes/edits auto-cache SHA-256)."
        )));
    }
    let after = if args.append {
        let old_slice = before.as_deref().unwrap_or(&[]);
        let new_len = old_slice.len().saturating_add(content.len());
        if new_len > changes::MAX_FILE {
            return Err(Failure::invalid("Result exceeds 16 MiB"));
        }
        let mut buf = Vec::with_capacity(new_len);
        buf.extend_from_slice(old_slice);
        buf.extend_from_slice(content.as_bytes());
        buf
    } else {
        content.as_bytes().to_vec()
    };
    if after.len() > changes::MAX_FILE {
        return Err(Failure::invalid("Result exceeds 16 MiB"));
    }
    Ok(vec![changes::Change {
        path,
        before,
        after: Some(after),
        matched_by: None,
    }])
}

fn check_regular_source(
    op: &str,
    path: &Path,
    expected_sha256: Option<&str>,
    require_lossless_text: bool,
) -> Result<Vec<u8>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if crate::policy::is_symlink_or_reparse(&meta) {
                return Err(Failure::new(
                    Code::PermissionDenied,
                    format!("{op} target is a symbolic link"),
                    "Use its explicit workspace target path; link deletion/replacement requires an explicit filesystem command.",
                ));
            }
            if meta.is_dir() {
                return Err(Failure::invalid(format!(
                    "{op} supports a single regular file, not a directory"
                )));
            }
            if !meta.is_file() {
                return Err(Failure::invalid(format!(
                    "{op} supports a single regular file"
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Failure::new(
                Code::NotFound,
                format!(
                    "File not found: {}",
                    crate::util::clean_path(path).display()
                ),
                "Check the path or list its parent directory.",
            ));
        }
        Err(e) => return Err(e.into()),
    }
    let old = changes::bytes_no_follow_leaf(path)?.ok_or_else(|| {
        Failure::new(
            Code::NotFound,
            format!(
                "File not found: {}",
                crate::util::clean_path(path).display()
            ),
            "Check the path or list its parent directory.",
        )
    })?;
    if require_lossless_text && changes::text(&old).is_err() {
        crate::util::encoding::verify_lossless_source_roundtrip(&old).map_err(encoding_failure)?;
    }
    if let Some(expected) = expected_sha256 {
        changes::verify(expected, &old)?;
    }
    Ok(old)
}

pub fn plan_delete(
    cwd: &Path,
    args: &crate::operation::DeleteArgs,
    policy: &Policy,
) -> Result<Vec<changes::Change>> {
    if args.empty_dir {
        return Err(Failure::invalid(
            "empty_dir deletion must be executed through Hand, not the file journal planner",
        ));
    }
    let path = resolve(cwd, &args.path);
    let path = policy.check_canonical_mutation(&path)?;
    let before = match check_regular_source("Delete", &path, args.expected_sha256.as_deref(), false)
    {
        Ok(b) => b,
        Err(e) if args.if_exists && e.code == Code::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    Ok(vec![changes::Change {
        path,
        before: Some(before),
        after: None,
        matched_by: None,
    }])
}

fn plan_single_file_edit(
    cwd: &Path,
    spec: SingleFileEdit<'_>,
    policy: &Policy,
) -> Result<changes::Change> {
    let path = resolve(cwd, spec.path);
    let path = policy.check_canonical_mutation(&path)?;
    let display_path = crate::policy::clean_path(&path);
    let display_label = display_path.to_string_lossy();
    let before = changes::bytes_no_follow_leaf(&path)?.ok_or_else(|| {
        tag_err(
            &display_label,
            Failure::new(
                Code::NotFound,
                "Edit target not found",
                "Read the target first.",
            ),
            None,
        )
    })?;
    let expected_sha256 = spec.expected_sha256.ok_or_else(|| {
        Failure::invalid(
            "Read the file first in this session (then omit expected_sha256 to use the cached SHA-256; writes/edits auto-cache it too), or pass expected_sha256 explicitly.",
        )
    })?;
    changes::verify(expected_sha256, &before).map_err(|err| tag_err(&display_label, err, None))?;
    let (body_str, detected_encoding) = decode_editable_source(&display_label, &before)?;
    let mut diagnostics = Vec::new();
    let Some((current, matched_by)) = apply_edit_spec_to_body(
        &path,
        &display_label,
        body_str.as_ref(),
        &before,
        &spec,
        &mut diagnostics,
    )?
    else {
        return Err(combine_edit_diagnostics(diagnostics));
    };
    let after = encode_edited_body(&display_label, &current, detected_encoding)?;
    Ok(changes::Change {
        path,
        before: Some(before),
        after: Some(after),
        matched_by: matched_by.map(str::to_owned),
    })
}

struct PlannedFile {
    path: PathBuf,
    before: Vec<u8>,
    encoding: DetectedEncoding,
    current_body: String,
    encoded_after: Vec<u8>,
    matched_by: Option<&'static str>,
}

fn plan_existing_entry(
    entry: &mut PlannedFile,
    entry_label: &str,
    single: &SingleFileEdit<'_>,
    diagnostics: &mut Vec<Failure>,
) -> Result<()> {
    if let Some(expected) = single.expected_sha256
        && let Err(before_err) = changes::verify(expected, &entry.before)
    {
        if before_err.code != Code::Conflict {
            return push_or_fail(diagnostics, tag_err(entry_label, before_err, None));
        }
        if changes::verify(expected, &entry.encoded_after).is_err() {
            return push_or_fail(diagnostics, tag_err(entry_label, before_err, None));
        }
    }
    match apply_edit_spec_to_body(
        &entry.path,
        entry_label,
        &entry.current_body,
        &entry.before,
        single,
        diagnostics,
    ) {
        Ok(Some((next_body, mb))) => {
            let next_encoded = match encode_edited_body(entry_label, &next_body, entry.encoding) {
                Ok(bytes) => bytes,
                Err(err) => return push_or_fail(diagnostics, err),
            };
            entry.current_body = next_body;
            entry.encoded_after = next_encoded;
            entry.matched_by = merge_matched_by(entry.matched_by, mb);
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(err) => push_or_fail(diagnostics, err),
    }
}

fn plan_new_entry(
    path: PathBuf,
    entry_label: &str,
    single: &SingleFileEdit<'_>,
    diagnostics: &mut Vec<Failure>,
) -> Result<Option<PlannedFile>> {
    let Some(before) = changes::bytes_no_follow_leaf(&path)? else {
        push_or_fail(
            diagnostics,
            tag_err(
                entry_label,
                Failure::new(
                    Code::NotFound,
                    "Edit target not found",
                    "Read the target first.",
                ),
                None,
            ),
        )?;
        return Ok(None);
    };
    let Some(expected_sha256) = single.expected_sha256 else {
        push_or_fail(
            diagnostics,
            tag_err(
                entry_label,
                Failure::invalid(
                    "Read the file first in this session (then omit expected_sha256 to use the cached SHA-256; writes/edits auto-cache it too), or pass expected_sha256 explicitly.",
                ),
                None,
            ),
        )?;
        return Ok(None);
    };
    if let Err(err) = changes::verify(expected_sha256, &before) {
        push_or_fail(diagnostics, tag_err(entry_label, err, None))?;
        return Ok(None);
    }
    let (body_str, encoding) = match decode_editable_source(entry_label, &before) {
        Ok(pair) => pair,
        Err(err) => {
            push_or_fail(diagnostics, err)?;
            return Ok(None);
        }
    };
    match apply_edit_spec_to_body(
        &path,
        entry_label,
        body_str.as_ref(),
        &before,
        single,
        diagnostics,
    ) {
        Ok(Some((current_body, matched_by))) => {
            let encoded_after = match encode_edited_body(entry_label, &current_body, encoding) {
                Ok(bytes) => bytes,
                Err(err) => {
                    push_or_fail(diagnostics, err)?;
                    return Ok(None);
                }
            };
            Ok(Some(PlannedFile {
                path,
                before,
                encoding,
                current_body,
                encoded_after,
                matched_by,
            }))
        }
        Ok(None) => Ok(None),
        Err(err) => {
            push_or_fail(diagnostics, err)?;
            Ok(None)
        }
    }
}

pub fn plan_edit(
    cwd: &Path,
    args: &crate::operation::EditArgs,
    policy: &Policy,
) -> Result<Vec<changes::Change>> {
    match (&args.path, &args.files) {
        (Some(_), Some(_)) => Err(Failure::invalid(
            "Specify either `path` or `files`, not both",
        )),
        (None, None) => Err(Failure::invalid("Edit requires either `path` or `files`")),
        (Some(path), None) => Ok(vec![plan_single_file_edit(
            cwd,
            SingleFileEdit {
                path: path.as_str(),
                old_string: args.old_string.as_deref(),
                start_line: args.start_line,
                end_line: args.end_line,
                symbol: args.symbol.as_deref(),
                new_string: args.new_string.as_deref(),
                edits: args.edits.as_deref(),
                expected_sha256: args.expected_sha256.as_deref(),
                replace_all: args.replace_all,
            },
            policy,
        )?]),
        (None, Some(files)) => {
            if args.old_string.is_some()
                || args.new_string.is_some()
                || args.edits.is_some()
                || args.start_line.is_some()
                || args.end_line.is_some()
                || args.symbol.is_some()
                || args.expected_sha256.is_some()
            {
                return Err(Failure::invalid(
                    "Top-level edit fields cannot be combined with `files`",
                ));
            }
            let mut planned: Vec<PlannedFile> = Vec::with_capacity(files.len());
            let mut index_by_key: HashMap<String, usize> = HashMap::with_capacity(files.len());
            let mut diagnostics: Vec<Failure> = Vec::new();
            for (file_idx, f) in files.iter().enumerate() {
                let spec: &FileEditSpec = f;
                let resolved = resolve(cwd, &spec.path);
                let path = policy.check_canonical_mutation(&resolved)?;
                let display_path = crate::policy::clean_path(&path);
                let entry_label = format!("{} files[{file_idx}]", display_path.to_string_lossy());
                let key = changes::normalize_target_key(&path);
                let single = SingleFileEdit {
                    path: spec.path.as_str(),
                    old_string: spec.old_string.as_deref(),
                    start_line: spec.start_line,
                    end_line: spec.end_line,
                    symbol: spec.symbol.as_deref(),
                    new_string: spec.new_string.as_deref(),
                    edits: spec.edits.as_deref(),
                    expected_sha256: spec.expected_sha256.as_deref(),
                    replace_all: spec.replace_all || args.replace_all,
                };
                if let Some(&slot) = index_by_key.get(&key) {
                    plan_existing_entry(
                        &mut planned[slot],
                        &entry_label,
                        &single,
                        &mut diagnostics,
                    )?;
                } else if let Some(entry) =
                    plan_new_entry(path, &entry_label, &single, &mut diagnostics)?
                {
                    let slot = planned.len();
                    planned.push(entry);
                    index_by_key.insert(key, slot);
                }
            }
            if !diagnostics.is_empty() {
                return Err(combine_edit_diagnostics(diagnostics));
            }
            Ok(planned
                .into_iter()
                .map(|entry| changes::Change {
                    path: entry.path,
                    before: Some(entry.before),
                    after: Some(entry.encoded_after),
                    matched_by: entry.matched_by.map(str::to_owned),
                })
                .collect())
        }
    }
}

struct SingleFileEdit<'a> {
    pub(super) path: &'a str,
    pub(super) old_string: Option<&'a str>,
    pub(super) start_line: Option<crate::operation::Number<1, 4294967295>>,
    pub(super) end_line: Option<crate::operation::Number<1, 4294967295>>,
    pub(super) symbol: Option<&'a str>,
    pub(super) new_string: Option<&'a str>,
    pub(super) edits: Option<&'a [EditOp]>,
    pub(super) expected_sha256: Option<&'a str>,
    pub(super) replace_all: bool,
}

pub(super) fn merge_matched_by(
    prev: Option<&'static str>,
    next: Option<&'static str>,
) -> Option<&'static str> {
    match (prev, next) {
        (Some("dedent"), _) | (_, Some("dedent")) => Some("dedent"),
        (_, Some(m)) => Some(m),
        (Some(m), None) => Some(m),
        (None, None) => None,
    }
}

/// Content-free encoding failure (safe even under `!can_read` write-only error scrubbing).
pub(super) fn encoding_failure(err: EncodingError) -> Failure {
    Failure::new(
        Code::UnsupportedEncoding,
        err.message(),
        "Convert the file deliberately with an appropriate encoding tool.",
    )
}

/// Decode `before` bytes for editing:
/// - Fast zero-copy path for valid UTF-8 (with or without UTF-8 BOM, no NUL bytes);
/// - Mandatory `verify_lossless_source_roundtrip` gate for non-UTF-8 files (UTF-16LE/BE,
///   Windows-1252, IBM866, and active Windows CJK/OEM codepages), failing closed on any
///   binary/NUL or non-bijective byte sequence.
pub(in crate::files::edit) fn decode_editable_source<'a>(
    display_label: &str,
    before: &'a [u8],
) -> Result<(Cow<'a, str>, DetectedEncoding)> {
    if let Ok(before_str) = changes::text(before) {
        let (body_str, has_bom) = match before_str.strip_prefix('\u{feff}') {
            Some(stripped) => (stripped, true),
            None => (before_str, false),
        };
        return Ok((
            Cow::Borrowed(body_str),
            DetectedEncoding::new(SourceEncoding::Utf8 { bom: has_bom }, false),
        ));
    }
    let (decoded_body, detected) = crate::util::encoding::verify_lossless_source_roundtrip(before)
        .map_err(|err| tag_err(display_label, encoding_failure(err), None))?;
    Ok((Cow::Owned(decoded_body), detected))
}

/// Re-encode an edited body into the file's exact original encoding and BOM state, failing
/// closed if replacement text contains NUL bytes, unmappable characters, or exceeds 16 MiB.
pub(in crate::files::edit) fn encode_edited_body(
    display_label: &str,
    body: &str,
    encoding: DetectedEncoding,
) -> Result<Vec<u8>> {
    changes::text(body.as_bytes()).map_err(|err| tag_err(display_label, err, None))?;
    let encoded = crate::util::encoding::encode_text_with(body, encoding)
        .map_err(|err| tag_err(display_label, encoding_failure(err), None))?;
    if encoded.len() > changes::MAX_FILE {
        return Err(tag_err(
            display_label,
            Failure::invalid("Result exceeds 16 MiB"),
            None,
        ));
    }
    Ok(encoded)
}

pub(super) fn apply_line_range_edit(
    text: &str,
    start_line: usize,
    end_line: usize,
    new_string: &str,
) -> Result<String> {
    if start_line == 0 || end_line < start_line {
        return Err(Failure::invalid(
            "Invalid line range: require 1 <= start_line <= end_line",
        ));
    }
    let (line_spans, crlf_count, lf_count) = collect_raw_line_spans(text);
    let total = line_spans.len();
    if end_line > total {
        return Err(Failure::invalid(format!(
            "Line range {start_line}..={end_line} exceeds {total} lines"
        )));
    }
    let span_start = line_spans[start_line - 1].start;
    let span_end = line_spans[end_line - 1].end;
    let span_had_nl = line_spans[end_line - 1].has_nl;
    let use_crlf = if span_had_nl {
        line_spans[end_line - 1].is_crlf
    } else if line_spans[start_line - 1].has_nl {
        line_spans[start_line - 1].is_crlf
    } else {
        crlf_count > lf_count
    };
    let eol = if use_crlf { "\r\n" } else { "\n" };
    let mut replacement = adapt_crlf(new_string, use_crlf).into_owned();
    if !replacement.is_empty() && span_had_nl && !replacement.ends_with('\n') {
        replacement.push_str(eol);
    }
    let result_len = text
        .len()
        .saturating_sub(span_end - span_start)
        .saturating_add(replacement.len());
    if result_len > changes::MAX_FILE {
        return Err(Failure::invalid("Result exceeds 16 MiB"));
    }
    let mut out = String::with_capacity(result_len);
    out.push_str(&text[..span_start]);
    out.push_str(&replacement);
    out.push_str(&text[span_end..]);
    Ok(out)
}

pub(super) fn parse_op_line_range(
    op: &EditOp,
    display_label: &str,
    idx: usize,
) -> Result<(usize, usize)> {
    let s = op
        .start_line
        .ok_or_else(|| {
            tag_err(
                display_label,
                Failure::invalid("start_line is required with end_line"),
                Some(idx),
            )
        })?
        .get() as usize;
    let e = op.end_line.map(|n| n.get() as usize).unwrap_or(s);
    Ok((s, e))
}

pub(super) fn validate_symbol_arg(
    symbol: &str,
    has_old: bool,
    has_range: bool,
    replace_all: bool,
) -> Result<&str> {
    if has_old {
        return Err(Failure::invalid(
            "Specify either `symbol` or `old_string`, not both",
        ));
    }
    if has_range {
        return Err(Failure::invalid(
            "Specify either `symbol` or `start_line`/`end_line`, not both",
        ));
    }
    if replace_all {
        return Err(Failure::invalid(
            "`symbol` cannot be combined with `replace_all: true`",
        ));
    }
    let trimmed = symbol.trim();
    if trimmed.is_empty() {
        return Err(Failure::invalid("symbol must not be empty"));
    }
    Ok(trimmed)
}

fn apply_edit_spec_to_body(
    path: &Path,
    display_label: &str,
    body_str: &str,
    before_bytes: &[u8],
    spec: &SingleFileEdit<'_>,
    diagnostics: &mut Vec<Failure>,
) -> Result<Option<(String, Option<&'static str>)>> {
    let has_single_range = spec.start_line.is_some() || spec.end_line.is_some();
    match (
        spec.edits,
        spec.old_string,
        has_single_range,
        spec.symbol,
        spec.new_string,
    ) {
        (Some(edits), None, false, None, None) => {
            let all_ranges = edits.iter().all(|op| {
                op.old_string.is_none()
                    && (op.start_line.is_some() || op.end_line.is_some() || op.symbol.is_some())
            });
            if all_ranges {
                let before_diags = diagnostics.len();
                let resolved_symbols = resolve_batch_symbols(
                    path,
                    body_str,
                    edits,
                    spec.replace_all,
                    display_label,
                    diagnostics,
                )?;
                let applied = apply_batch_line_range_edits(
                    body_str,
                    edits,
                    &resolved_symbols,
                    display_label,
                    diagnostics,
                )?;
                if diagnostics.len() > before_diags {
                    return Ok(None);
                }
                Ok(applied.map(|s| (s, None)))
            } else {
                apply_batch_mixed_edits(
                    path,
                    body_str,
                    edits,
                    spec.replace_all,
                    display_label,
                    before_bytes,
                    diagnostics,
                )
            }
        }
        (None, None, false, Some(symbol), Some(new_string)) => {
            let query = validate_symbol_arg(symbol, false, false, spec.replace_all)
                .map_err(|err| tag_err(display_label, err, None))?;
            let parsed = crate::outline::extract(path, body_str)
                .map_err(|err| tag_err(display_label, err, None))?;
            let (s, e) = crate::outline::resolve_symbol_in(path, body_str, &parsed, query)
                .map_err(|err| tag_err(display_label, err, None))?;
            Ok(Some((
                apply_line_range_edit(body_str, s, e, new_string)
                    .map_err(|err| tag_err(display_label, err, None))?,
                None,
            )))
        }
        (None, Some(old_string), false, None, Some(new_string)) => apply_single_edit(
            path,
            body_str,
            old_string,
            new_string,
            spec.replace_all,
            before_bytes,
        )
        .map(Some)
        .map_err(|err| tag_err(display_label, err, None)),
        (None, None, true, None, Some(new_string)) => {
            let s = spec
                .start_line
                .ok_or_else(|| {
                    tag_err(
                        display_label,
                        Failure::invalid("start_line is required when end_line is set"),
                        None,
                    )
                })?
                .get() as usize;
            let e = spec.end_line.map(|n| n.get() as usize).unwrap_or(s);
            Ok(Some((
                apply_line_range_edit(body_str, s, e, new_string)
                    .map_err(|err| tag_err(display_label, err, None))?,
                None,
            )))
        }
        (Some(_), _, _, _, _) => Err(tag_err(
            display_label,
            Failure::invalid(
                "Specify either `edits` or single-edit fields (`old_string`/`start_line`/`symbol`+`new_string`), not both",
            ),
            None,
        )),
        (None, old_opt, range_set, Some(symbol), new_opt) => {
            validate_symbol_arg(symbol, old_opt.is_some(), range_set, spec.replace_all)
                .map_err(|err| tag_err(display_label, err, None))?;
            if new_opt.is_none() {
                return Err(tag_err(
                    display_label,
                    Failure::invalid("Edit with `symbol` requires `new_string`"),
                    None,
                ));
            }
            unreachable!("covered by symbol edit arm above");
        }
        (None, Some(old_string), true, None, Some(new_string)) => {
            let s = spec
                .start_line
                .ok_or_else(|| {
                    tag_err(
                        display_label,
                        Failure::invalid("start_line is required when end_line is set"),
                        None,
                    )
                })?
                .get() as usize;
            let e = spec.end_line.map(|n| n.get() as usize).unwrap_or(s);
            apply_scoped_single_edit(
                path,
                body_str,
                old_string,
                new_string,
                s,
                e,
                spec.replace_all,
                before_bytes,
            )
            .map(Some)
            .map_err(|err| tag_err(display_label, err, None))
        }
        _ => Err(tag_err(
            display_label,
            Failure::invalid(
                "Edit requires (`old_string`, `start_line`, or `symbol`) + `new_string`, or `edits`",
            ),
            None,
        )),
    }
}

pub(super) const MAX_BATCH_EDIT_DIAGNOSTICS: usize = 16;
const FULL_BATCH_EDIT_DIAGNOSTICS: usize = 8;
const MAX_COMPACT_DIAG_LINE_BYTES: usize = 120;
const MAX_COMBINED_EDIT_ERR_BYTES: usize = 6000;

fn compact_one_line(s: &str, max_bytes: usize) -> String {
    let first = s.lines().next().unwrap_or(s).trim();
    if first.len() <= max_bytes {
        return first.to_owned();
    }
    let cap = max_bytes.saturating_sub(3);
    let mut end = cap.min(first.len());
    while end > 0 && !first.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &first[..end])
}

pub(super) fn tag_err(display_label: &str, mut err: Failure, idx: Option<usize>) -> Failure {
    let prefix = match idx {
        Some(i) => format!("{display_label} edits[{i}]: "),
        None => format!("{display_label}: "),
    };
    if !err.message.starts_with(&prefix) {
        err.message = format!("{prefix}{}", err.message);
    }
    err
}

pub(super) fn is_collectible_edit_error(err: &Failure) -> bool {
    matches!(
        err.code,
        Code::Conflict | Code::AmbiguousMatch | Code::NotFound | Code::InvalidArguments
    )
}

pub(super) fn push_or_fail(diagnostics: &mut Vec<Failure>, err: Failure) -> Result<()> {
    if !is_collectible_edit_error(&err) {
        return Err(err);
    }
    // Keep one sentinel slot beyond MAX_BATCH_EDIT_DIAGNOSTICS so overflow is
    // visible in combine_edit_diagnostics without changing caller signatures.
    if diagnostics.len() <= MAX_BATCH_EDIT_DIAGNOSTICS {
        diagnostics.push(err);
    }
    Ok(())
}

pub(super) fn combine_edit_diagnostics(mut diags: Vec<Failure>) -> Failure {
    if diags.len() == 1 {
        return diags.remove(0);
    }
    let overflowed = diags.len() > MAX_BATCH_EDIT_DIAGNOSTICS;
    let shown = diags.len().min(MAX_BATCH_EDIT_DIAGNOSTICS);
    let primary_code = if diags.iter().take(shown).any(|d| d.code == Code::Conflict) {
        Code::Conflict
    } else if diags
        .iter()
        .take(shown)
        .any(|d| d.code == Code::AmbiguousMatch)
    {
        Code::AmbiguousMatch
    } else if diags.iter().take(shown).any(|d| d.code == Code::NotFound) {
        Code::NotFound
    } else {
        diags[0].code
    };
    let count_label = if overflowed {
        format!("{MAX_BATCH_EDIT_DIAGNOSTICS}+")
    } else {
        shown.to_string()
    };
    let mut msg = format!(
        "{count_label} edit error(s) found during atomic precheck (no files were modified):"
    );
    const TRUNC_SUFFIX: &str = "\n  ... (truncated; fix the errors above first)";
    let mut byte_truncated = false;
    for (i, d) in diags.iter().take(MAX_BATCH_EDIT_DIAGNOSTICS).enumerate() {
        let entry = if i < FULL_BATCH_EDIT_DIAGNOSTICS {
            format!("\n  {}. [{}] {}", i + 1, d.code.as_str(), d.message)
        } else {
            format!(
                "\n  {}. [{}] {}",
                i + 1,
                d.code.as_str(),
                compact_one_line(&d.message, MAX_COMPACT_DIAG_LINE_BYTES)
            )
        };
        if msg.len() + entry.len() + TRUNC_SUFFIX.len() > MAX_COMBINED_EDIT_ERR_BYTES {
            msg.push_str(TRUNC_SUFFIX);
            byte_truncated = true;
            break;
        }
        msg.push_str(&entry);
    }
    if overflowed
        && !byte_truncated
        && msg.len() + TRUNC_SUFFIX.len() <= MAX_COMBINED_EDIT_ERR_BYTES
    {
        msg.push_str(TRUNC_SUFFIX);
    }
    Failure::new(
        primary_code,
        msg,
        "Fix all reported hunks/files and retry the atomic edit in one call.",
    )
}

fn resolve_batch_symbols(
    path: &Path,
    body_str: &str,
    edits: &[EditOp],
    default_replace_all: bool,
    display_label: &str,
    diagnostics: &mut Vec<Failure>,
) -> Result<Vec<Option<(usize, usize)>>> {
    let mut validated: Vec<Option<&str>> = Vec::with_capacity(edits.len());
    let mut has_symbol = false;
    for (idx, op) in edits.iter().enumerate() {
        if let Some(sym) = op.symbol.as_deref() {
            match validate_symbol_arg(
                sym,
                op.old_string.is_some(),
                op.start_line.is_some() || op.end_line.is_some(),
                op.replace_all || default_replace_all,
            ) {
                Ok(trimmed) => {
                    validated.push(Some(trimmed));
                    has_symbol = true;
                }
                Err(err) => {
                    push_or_fail(diagnostics, tag_err(display_label, err, Some(idx)))?;
                    validated.push(None);
                }
            }
        } else {
            validated.push(None);
        }
    }
    if !has_symbol {
        return Ok(vec![None; edits.len()]);
    }
    let parsed = match crate::outline::extract(path, body_str) {
        Ok(p) => p,
        Err(err) => {
            push_or_fail(diagnostics, tag_err(display_label, err, None))?;
            return Ok(vec![None; edits.len()]);
        }
    };
    let mut resolved = Vec::with_capacity(edits.len());
    for (idx, sym) in validated.into_iter().enumerate() {
        if let Some(q) = sym {
            match crate::outline::resolve_symbol_in(path, body_str, &parsed, q) {
                Ok(range) => resolved.push(Some(range)),
                Err(err) => {
                    push_or_fail(diagnostics, tag_err(display_label, err, Some(idx)))?;
                    resolved.push(None);
                }
            }
        } else {
            resolved.push(None);
        }
    }
    Ok(resolved)
}

fn apply_batch_line_range_edits(
    body_str: &str,
    edits: &[EditOp],
    resolved_symbols: &[Option<(usize, usize)>],
    display_label: &str,
    diagnostics: &mut Vec<Failure>,
) -> Result<Option<String>> {
    let before_diags = diagnostics.len();
    let mut ranges: Vec<(usize, usize, usize, &str)> = Vec::with_capacity(edits.len());
    for (idx, op) in edits.iter().enumerate() {
        let (s, e) = match resolved_symbols.get(idx).copied().flatten() {
            Some(range) => range,
            None if op.symbol.is_some() => continue,
            None => match parse_op_line_range(op, display_label, idx) {
                Ok(r) => r,
                Err(err) => {
                    push_or_fail(diagnostics, err)?;
                    continue;
                }
            },
        };
        if e < s {
            push_or_fail(
                diagnostics,
                tag_err(
                    display_label,
                    Failure::invalid(format!("Invalid line range {s}..={e}")),
                    Some(idx),
                ),
            )?;
            continue;
        }
        ranges.push((s, e, idx, op.new_string.as_str()));
    }
    ranges.sort_by_key(|(s, e, _, _)| (*s, *e));
    for pair in ranges.windows(2) {
        if pair[0].1 >= pair[1].0 {
            return Err(tag_err(
                display_label,
                Failure::invalid(format!(
                    "Overlapping line ranges {}..={} and {}..={}",
                    pair[0].0, pair[0].1, pair[1].0, pair[1].1
                )),
                Some(pair[1].2),
            ));
        }
    }
    let (line_spans, crlf_count, lf_count) = collect_raw_line_spans(body_str);
    let total = line_spans.len();
    let default_crlf = crlf_count > lf_count;

    let mut prepared: Vec<(usize, usize, String)> = Vec::with_capacity(ranges.len());
    let mut result_len = 0usize;
    let mut cursor = 0usize;
    for (s, e, idx, new_str) in ranges {
        if s == 0 || e > total {
            push_or_fail(
                diagnostics,
                tag_err(
                    display_label,
                    Failure::invalid(format!("Line range {s}..={e} exceeds {total} lines")),
                    Some(idx),
                ),
            )?;
            continue;
        }
        let span_start = line_spans[s - 1].start;
        let span_end = line_spans[e - 1].end;
        let span_had_nl = line_spans[e - 1].has_nl;
        let use_crlf = if span_had_nl {
            line_spans[e - 1].is_crlf
        } else if line_spans[s - 1].has_nl {
            line_spans[s - 1].is_crlf
        } else {
            default_crlf
        };
        let eol = if use_crlf { "\r\n" } else { "\n" };
        let mut replacement = adapt_crlf(new_str, use_crlf).into_owned();
        if !replacement.is_empty() && span_had_nl && !replacement.ends_with('\n') {
            replacement.push_str(eol);
        }
        result_len = result_len
            .saturating_add(span_start - cursor)
            .saturating_add(replacement.len());
        if result_len > changes::MAX_FILE {
            return Err(tag_err(
                display_label,
                Failure::invalid("Result exceeds 16 MiB"),
                Some(idx),
            ));
        }
        prepared.push((span_start, span_end, replacement));
        cursor = span_end;
    }
    result_len = result_len.saturating_add(body_str.len() - cursor);
    if result_len > changes::MAX_FILE {
        return Err(tag_err(
            display_label,
            Failure::invalid("Result exceeds 16 MiB"),
            None,
        ));
    }

    let mut out = String::with_capacity(result_len);
    let mut pos = 0usize;
    for (span_start, span_end, replacement) in prepared {
        out.push_str(&body_str[pos..span_start]);
        out.push_str(&replacement);
        pos = span_end;
    }
    if diagnostics.len() > before_diags {
        return Ok(None);
    }
    out.push_str(&body_str[pos..]);
    Ok(Some(out))
}

pub(super) fn apply_batch_mixed_edits(
    path: &Path,
    body_str: &str,
    edits: &[EditOp],
    default_replace_all: bool,
    display_label: &str,
    before_bytes: &[u8],
    diagnostics: &mut Vec<Failure>,
) -> Result<Option<(String, Option<&'static str>)>> {
    let before_diags = diagnostics.len();
    let mut current = body_str.to_owned();
    let mut matched_by: Option<&'static str> = None;
    for (idx, op) in edits.iter().enumerate() {
        let op_range = op.start_line.is_some() || op.end_line.is_some();
        let step: Result<(String, Option<&'static str>)> = match (
            &op.old_string,
            op_range,
            op.symbol.as_deref(),
        ) {
            (Some(old), false, None) => apply_single_edit(
                path,
                &current,
                old,
                &op.new_string,
                op.replace_all || default_replace_all,
                before_bytes,
            )
            .map_err(|err| tag_err(display_label, err, Some(idx))),
            (Some(old), true, None) => {
                parse_op_line_range(op, display_label, idx).and_then(|(s, e)| {
                    apply_scoped_single_edit(
                        path,
                        &current,
                        old,
                        &op.new_string,
                        s,
                        e,
                        op.replace_all || default_replace_all,
                        before_bytes,
                    )
                    .map_err(|err| tag_err(display_label, err, Some(idx)))
                })
            }
            (None, true, None) => parse_op_line_range(op, display_label, idx).and_then(|(s, e)| {
                apply_line_range_edit(&current, s, e, &op.new_string)
                    .map(|next| (next, None))
                    .map_err(|err| tag_err(display_label, err, Some(idx)))
            }),
            (None, false, Some(sym)) => (|| {
                let query =
                    validate_symbol_arg(sym, false, false, op.replace_all || default_replace_all)
                        .map_err(|err| tag_err(display_label, err, Some(idx)))?;
                let parsed = crate::outline::extract(path, &current)
                    .map_err(|err| tag_err(display_label, err, Some(idx)))?;
                let (s, e) = crate::outline::resolve_symbol_in(path, &current, &parsed, query)
                    .map_err(|err| tag_err(display_label, err, Some(idx)))?;
                apply_line_range_edit(&current, s, e, &op.new_string)
                    .map(|next| (next, None))
                    .map_err(|err| tag_err(display_label, err, Some(idx)))
            })(),
            _ => Err(tag_err(
                display_label,
                Failure::invalid(
                    "Each edit op requires exactly one of `old_string`, `start_line`, or `symbol`",
                ),
                Some(idx),
            )),
        };
        match step {
            Ok((next, mb)) => {
                if next.len() > changes::MAX_FILE {
                    push_or_fail(
                        diagnostics,
                        tag_err(
                            display_label,
                            Failure::invalid("Result exceeds 16 MiB"),
                            Some(idx),
                        ),
                    )?;
                    continue;
                }
                matched_by = merge_matched_by(matched_by, mb);
                current = next;
            }
            Err(err) => {
                push_or_fail(diagnostics, err)?;
            }
        }
    }
    if diagnostics.len() > before_diags {
        return Ok(None);
    }
    Ok(Some((current, matched_by)))
}

#[cfg(test)]
mod batch_tests {
    use super::*;

    #[test]
    fn combine_edit_diagnostics_keeps_16_with_compact_tail_and_cap() {
        let mut exact = Vec::new();
        for i in 0..16 {
            let _ = push_or_fail(&mut exact, Failure::invalid(format!("file{i}.rs: err")));
        }
        assert_eq!(exact.len(), MAX_BATCH_EDIT_DIAGNOSTICS);
        let exact_combined = combine_edit_diagnostics(exact);
        assert!(exact_combined.message.starts_with("16 edit error(s)"));

        let mut diags = Vec::new();
        for i in 0..20 {
            let msg = format!(
                "file{i}.rs edits[{i}]: mismatch line 1\nsecond detail line {}",
                "z".repeat(160)
            );
            let _ = push_or_fail(&mut diags, Failure::invalid(msg));
        }
        assert_eq!(diags.len(), MAX_BATCH_EDIT_DIAGNOSTICS + 1);
        let combined = combine_edit_diagnostics(diags);
        assert!(combined.message.starts_with("16+ edit error(s)"));
        assert!(combined.message.contains("  8. [invalid_arguments]"));
        assert!(combined.message.contains("  9. [invalid_arguments]"));
        assert!(combined.message.contains(" 16. [invalid_arguments]"));
        assert!(
            combined
                .message
                .contains("truncated; fix the errors above first")
        );
        assert!(combined.message.len() <= MAX_COMBINED_EDIT_ERR_BYTES);
        // Entry 9 must be compact single-line (no second detail line).
        let entry9 = combined
            .message
            .split("  9. [invalid_arguments] ")
            .nth(1)
            .expect("entry 9 present")
            .lines()
            .next()
            .expect("entry 9 line");
        assert!(!entry9.contains("second detail line"));
        assert!(entry9.len() <= MAX_COMPACT_DIAG_LINE_BYTES);
    }
}
