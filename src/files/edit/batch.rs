use super::matching::{adapt_crlf, apply_single_edit};
use crate::{
    changes,
    error::{Failure, Result},
    operation::EditOp,
};
use std::path::Path;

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
    let mut line_spans: Vec<(usize, usize, bool)> = Vec::new();
    let mut offset = 0usize;
    let mut crlf_count = 0usize;
    let mut lf_count = 0usize;
    for raw in text.split_inclusive('\n') {
        let end = offset + raw.len();
        let has_nl = raw.ends_with('\n');
        if raw.ends_with("\r\n") {
            crlf_count += 1;
        } else if has_nl {
            lf_count += 1;
        }
        line_spans.push((offset, end, has_nl));
        offset = end;
    }
    let total = line_spans.len();
    if end_line > total {
        return Err(Failure::invalid(format!(
            "Line range {start_line}..={end_line} exceeds {total} lines"
        )));
    }
    let span_start = line_spans[start_line - 1].0;
    let (_, span_end, span_had_nl) = line_spans[end_line - 1];
    let eol = if crlf_count > lf_count { "\r\n" } else { "\n" };
    let mut replacement = adapt_crlf(new_string, eol == "\r\n").into_owned();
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

pub(super) fn resolve_batch_symbols(
    path: &Path,
    body_str: &str,
    edits: &[EditOp],
    default_replace_all: bool,
    display_label: &str,
) -> Result<Vec<Option<(usize, usize)>>> {
    let mut validated: Vec<Option<&str>> = Vec::with_capacity(edits.len());
    let mut has_symbol = false;
    for (idx, op) in edits.iter().enumerate() {
        if let Some(sym) = op.symbol.as_deref() {
            let trimmed = validate_symbol_arg(
                sym,
                op.old_string.is_some(),
                op.start_line.is_some() || op.end_line.is_some(),
                op.replace_all || default_replace_all,
            )
            .map_err(|err| tag_err(display_label, err, Some(idx)))?;
            validated.push(Some(trimmed));
            has_symbol = true;
        } else {
            validated.push(None);
        }
    }
    if !has_symbol {
        return Ok(vec![None; edits.len()]);
    }
    let parsed =
        crate::outline::extract(path, body_str).map_err(|err| tag_err(display_label, err, None))?;
    let mut resolved = Vec::with_capacity(edits.len());
    for (idx, sym) in validated.into_iter().enumerate() {
        if let Some(q) = sym {
            let range = crate::outline::resolve_symbol_in(path, body_str, &parsed, q)
                .map_err(|err| tag_err(display_label, err, Some(idx)))?;
            resolved.push(Some(range));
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
) -> Result<String> {
    let mut ranges: Vec<(usize, usize, usize, &str)> = Vec::with_capacity(edits.len());
    for (idx, op) in edits.iter().enumerate() {
        let (s, e) = match resolved_symbols.get(idx).copied().flatten() {
            Some(range) => range,
            None => parse_op_line_range(op, display_label, idx)?,
        };
        if e < s {
            return Err(tag_err(
                display_label,
                Failure::invalid(format!("Invalid line range {s}..={e}")),
                Some(idx),
            ));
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
    let mut line_spans: Vec<(usize, usize, bool)> = Vec::new();
    let mut offset = 0usize;
    let mut crlf_count = 0usize;
    let mut lf_count = 0usize;
    for raw in body_str.split_inclusive('\n') {
        let end = offset + raw.len();
        let has_nl = raw.ends_with('\n');
        if raw.ends_with("\r\n") {
            crlf_count += 1;
        } else if has_nl {
            lf_count += 1;
        }
        line_spans.push((offset, end, has_nl));
        offset = end;
    }
    let total = line_spans.len();
    let eol = if crlf_count > lf_count { "\r\n" } else { "\n" };
    let to_crlf = eol == "\r\n";

    let mut prepared: Vec<(usize, usize, String)> = Vec::with_capacity(ranges.len());
    let mut result_len = 0usize;
    let mut cursor = 0usize;
    for (s, e, idx, new_str) in ranges {
        if s == 0 || e > total {
            return Err(tag_err(
                display_label,
                Failure::invalid(format!("Line range {s}..={e} exceeds {total} lines")),
                Some(idx),
            ));
        }
        let span_start = line_spans[s - 1].0;
        let (_, span_end, span_had_nl) = line_spans[e - 1];
        let mut replacement = adapt_crlf(new_str, to_crlf).into_owned();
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
    out.push_str(&body_str[pos..]);
    Ok(out)
}

pub(super) fn apply_batch_mixed_edits(
    path: &Path,
    body_str: &str,
    edits: &[EditOp],
    default_replace_all: bool,
    display_label: &str,
    before_bytes: &[u8],
) -> Result<(String, Option<&'static str>)> {
    let mut current = body_str.to_owned();
    let mut matched_by: Option<&'static str> = None;
    for (idx, op) in edits.iter().enumerate() {
        let op_range = op.start_line.is_some() || op.end_line.is_some();
        current = match (&op.old_string, op_range, op.symbol.as_deref()) {
            (Some(old), false, None) => {
                let (next, mb) = apply_single_edit(
                    path,
                    &current,
                    old,
                    &op.new_string,
                    op.replace_all || default_replace_all,
                    before_bytes,
                )
                .map_err(|err| tag_err(display_label, err, Some(idx)))?;
                if mb.is_some() {
                    matched_by = mb;
                }
                next
            }
            (None, true, None) => {
                let (s, e) = parse_op_line_range(op, display_label, idx)?;
                apply_line_range_edit(&current, s, e, &op.new_string)
                    .map_err(|err| tag_err(display_label, err, Some(idx)))?
            }
            (None, false, Some(sym)) => {
                let query =
                    validate_symbol_arg(sym, false, false, op.replace_all || default_replace_all)
                        .map_err(|err| tag_err(display_label, err, Some(idx)))?;
                let parsed = crate::outline::extract(path, &current)
                    .map_err(|err| tag_err(display_label, err, Some(idx)))?;
                let (s, e) = crate::outline::resolve_symbol_in(path, &current, &parsed, query)
                    .map_err(|err| tag_err(display_label, err, Some(idx)))?;
                apply_line_range_edit(&current, s, e, &op.new_string)
                    .map_err(|err| tag_err(display_label, err, Some(idx)))?
            }
            _ => {
                return Err(tag_err(
                    display_label,
                    Failure::invalid(
                        "Each edit op requires exactly one of `old_string`, `start_line`, or `symbol`",
                    ),
                    Some(idx),
                ));
            }
        };
        if current.len() > changes::MAX_FILE {
            return Err(tag_err(
                display_label,
                Failure::invalid("Result exceeds 16 MiB"),
                Some(idx),
            ));
        }
    }
    Ok((current, matched_by))
}
