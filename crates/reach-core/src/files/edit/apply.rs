// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Single-file edit application, line-range replacement, lossless encoding/BOM preservation,
//! and argument validation.
//!
//! Operates purely on in-memory decoded UTF-8 file bodies; filesystem checks and cross-file
//! atomic planning live in `plan`.

use super::{
    batch::{
        apply_batch_line_range_edits, apply_batch_mixed_edits, resolve_batch_symbols, tag_err,
    },
    matching::{adapt_crlf, apply_scoped_single_edit, apply_single_edit, collect_raw_line_spans},
};
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::EditOp,
    util::encoding::{DetectedEncoding, EncodingError, SourceEncoding},
};
use std::{borrow::Cow, path::Path};

pub(super) struct SingleFileEdit<'a> {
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

pub(super) fn apply_edit_spec_to_body(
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
