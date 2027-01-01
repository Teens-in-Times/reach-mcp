//! Atomic multi-hunk batch edit execution, symbol resolution, and diagnostic aggregation.

use super::{
    apply::{apply_line_range_edit, merge_matched_by, parse_op_line_range, validate_symbol_arg},
    matching::{adapt_crlf, apply_scoped_single_edit, apply_single_edit, collect_raw_line_spans},
};
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::EditOp,
};
use std::path::Path;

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

pub(super) fn resolve_batch_symbols(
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

pub(super) fn apply_batch_line_range_edits(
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
mod tests {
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
