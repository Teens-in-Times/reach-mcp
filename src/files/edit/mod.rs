mod matching;

#[cfg(test)]
use matching::{
    MAX_RECOVERY_SNIPPET_BYTES, has_line_number_prefix, is_dedent_allowed_path,
    try_dedent_unique_edit, try_trimmed_line_edit,
};
use matching::{adapt_crlf, apply_single_edit};

use super::resolve;
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::{EditOp, FileEditSpec},
    policy::Policy,
};
use std::path::Path;

pub fn plan_write(
    cwd: &Path,
    args: &crate::operation::WriteArgs,
    policy: &Policy,
) -> Result<Vec<changes::Change>> {
    let path = resolve(cwd, &args.path);
    let path = policy.check_canonical_no_follow_leaf(&path)?;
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
        changes::text(old)?;
        changes::verify(expected, old)?;
    } else if before.is_some() {
        return Err(Failure::conflict(
            "File already exists; read it first or pass expected_sha256 to overwrite/append",
        ));
    }
    let after = if args.append {
        let mut b = before.clone().unwrap_or_default();
        b.extend_from_slice(content.as_bytes());
        b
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

fn check_regular_source(op: &str, path: &Path, expected_sha256: Option<&str>) -> Result<Vec<u8>> {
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
    changes::text(&old)?;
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
    let path = policy.check_canonical_no_follow_leaf(&path)?;
    let before = check_regular_source("Delete", &path, args.expected_sha256.as_deref())?;
    Ok(vec![changes::Change {
        path,
        before: Some(before),
        after: None,
        matched_by: None,
    }])
}

pub fn plan_rename(
    cwd: &Path,
    args: &crate::operation::RenameArgs,
    policy: &Policy,
) -> Result<Vec<changes::Change>> {
    let from = resolve(cwd, &args.from);
    let to = resolve(cwd, &args.to);
    let from = policy.check_canonical_no_follow_leaf(&from)?;
    let to = policy.check_canonical_no_follow_leaf(&to)?;
    let before = check_regular_source("Rename", &from, args.expected_sha256.as_deref())?;
    match std::fs::symlink_metadata(&to) {
        Ok(meta) => {
            if crate::policy::is_symlink_or_reparse(&meta) {
                return Err(Failure::new(
                    Code::PermissionDenied,
                    "Rename destination is a symbolic link",
                    "Choose a new regular file path or use an explicit filesystem command.",
                ));
            }
            if meta.is_dir() {
                return Err(Failure::conflict(
                    "Rename destination is an existing directory",
                ));
            }
            if let (Ok(cf), Ok(ct)) = (std::fs::canonicalize(&from), std::fs::canonicalize(&to))
                && cf == ct
            {
                return Err(Failure::invalid(
                    "Rename source and destination refer to the same file (case-only renames require two steps or sh)",
                ));
            }
            return Err(Failure::conflict(
                "Rename destination already exists (refusing to overwrite)",
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(vec![
        changes::Change {
            path: to,
            before: None,
            after: Some(before.clone()),
            matched_by: None,
        },
        changes::Change {
            path: from,
            before: Some(before),
            after: None,
            matched_by: None,
        },
    ])
}

fn apply_line_range_edit(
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

fn tag_err(display_label: &str, mut err: Failure, idx: Option<usize>) -> Failure {
    let prefix = match idx {
        Some(i) => format!("{display_label} edits[{i}]: "),
        None => format!("{display_label}: "),
    };
    if !err.message.starts_with(&prefix) {
        err.message = format!("{prefix}{}", err.message);
    }
    err
}

fn parse_op_line_range(op: &EditOp, display_label: &str, idx: usize) -> Result<(usize, usize)> {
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

fn validate_symbol_arg(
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

fn resolve_batch_symbols(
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

fn apply_batch_line_range_edits(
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

fn apply_batch_mixed_edits(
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

struct SingleFileEdit<'a> {
    path: &'a str,
    old_string: Option<&'a str>,
    start_line: Option<crate::operation::Number<1, 4294967295>>,
    end_line: Option<crate::operation::Number<1, 4294967295>>,
    symbol: Option<&'a str>,
    new_string: Option<&'a str>,
    edits: Option<&'a [EditOp]>,
    expected_sha256: Option<&'a str>,
    replace_all: bool,
}

fn plan_single_file_edit(
    cwd: &Path,
    spec: SingleFileEdit<'_>,
    policy: &Policy,
) -> Result<changes::Change> {
    let path = resolve(cwd, spec.path);
    let path = policy.check_canonical_no_follow_leaf(&path)?;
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
            "expected_sha256 is required for Edit (or read the file first in this session)",
        )
    })?;
    changes::verify(expected_sha256, &before).map_err(|err| tag_err(&display_label, err, None))?;
    let before_str = changes::text(&before).map_err(|err| tag_err(&display_label, err, None))?;
    let (body_str, has_bom) = match before_str.strip_prefix('\u{feff}') {
        Some(stripped) => (stripped, true),
        None => (before_str, false),
    };
    let has_single_range = spec.start_line.is_some() || spec.end_line.is_some();
    let (current, matched_by) = match (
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
                let resolved_symbols = resolve_batch_symbols(
                    &path,
                    body_str,
                    edits,
                    spec.replace_all,
                    &display_label,
                )?;
                (
                    apply_batch_line_range_edits(
                        body_str,
                        edits,
                        &resolved_symbols,
                        &display_label,
                    )?,
                    None,
                )
            } else {
                apply_batch_mixed_edits(
                    &path,
                    body_str,
                    edits,
                    spec.replace_all,
                    &display_label,
                    &before,
                )?
            }
        }
        (None, None, false, Some(symbol), Some(new_string)) => {
            let query = validate_symbol_arg(symbol, false, false, spec.replace_all)
                .map_err(|err| tag_err(&display_label, err, None))?;
            let parsed = crate::outline::extract(&path, body_str)
                .map_err(|err| tag_err(&display_label, err, None))?;
            let (s, e) = crate::outline::resolve_symbol_in(&path, body_str, &parsed, query)
                .map_err(|err| tag_err(&display_label, err, None))?;
            (
                apply_line_range_edit(body_str, s, e, new_string)
                    .map_err(|err| tag_err(&display_label, err, None))?,
                None,
            )
        }
        (None, Some(old_string), false, None, Some(new_string)) => apply_single_edit(
            &path,
            body_str,
            old_string,
            new_string,
            spec.replace_all,
            &before,
        )
        .map_err(|err| tag_err(&display_label, err, None))?,
        (None, None, true, None, Some(new_string)) => {
            let s = spec
                .start_line
                .ok_or_else(|| {
                    tag_err(
                        &display_label,
                        Failure::invalid("start_line is required when end_line is set"),
                        None,
                    )
                })?
                .get() as usize;
            let e = spec.end_line.map(|n| n.get() as usize).unwrap_or(s);
            (
                apply_line_range_edit(body_str, s, e, new_string)
                    .map_err(|err| tag_err(&display_label, err, None))?,
                None,
            )
        }
        (Some(_), _, _, _, _) => {
            return Err(Failure::invalid(
                "Specify either `edits` or single-edit fields (`old_string`/`start_line`/`symbol`+`new_string`), not both",
            ));
        }
        (None, old_opt, range_set, Some(symbol), new_opt) => {
            validate_symbol_arg(symbol, old_opt.is_some(), range_set, spec.replace_all)
                .map_err(|err| tag_err(&display_label, err, None))?;
            if new_opt.is_none() {
                return Err(Failure::invalid("Edit with `symbol` requires `new_string`"));
            }
            unreachable!("covered by symbol edit arm above");
        }
        (_, Some(_), true, _, _) => {
            return Err(Failure::invalid(
                "Specify either `old_string` or `start_line`/`end_line`, not both",
            ));
        }
        _ => {
            return Err(Failure::invalid(
                "Edit requires (`old_string`, `start_line`, or `symbol`) + `new_string`, or `edits`",
            ));
        }
    };
    let after = if has_bom {
        let mut with_bom = String::with_capacity(current.len().saturating_add(3));
        with_bom.push('\u{feff}');
        with_bom.push_str(&current);
        with_bom.into_bytes()
    } else {
        current.into_bytes()
    };
    changes::text(&after).map_err(|err| tag_err(&display_label, err, None))?;
    if after.len() > changes::MAX_FILE {
        return Err(tag_err(
            &display_label,
            Failure::invalid("Result exceeds 16 MiB"),
            None,
        ));
    }
    Ok(changes::Change {
        path,
        before: Some(before),
        after: Some(after),
        matched_by: matched_by.map(str::to_owned),
    })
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
            let mut planned = Vec::with_capacity(files.len());
            for f in files.iter() {
                let spec: &FileEditSpec = f;
                planned.push(plan_single_file_edit(
                    cwd,
                    SingleFileEdit {
                        path: spec.path.as_str(),
                        old_string: spec.old_string.as_deref(),
                        start_line: spec.start_line,
                        end_line: spec.end_line,
                        symbol: spec.symbol.as_deref(),
                        new_string: spec.new_string.as_deref(),
                        edits: spec.edits.as_deref(),
                        expected_sha256: spec.expected_sha256.as_deref(),
                        replace_all: spec.replace_all || args.replace_all,
                    },
                    policy,
                )?);
            }
            Ok(planned)
        }
    }
}

#[cfg(test)]
mod line_prefix_tests {
    use super::{
        MAX_RECOVERY_SNIPPET_BYTES, apply_single_edit, has_line_number_prefix,
        is_dedent_allowed_path, try_dedent_unique_edit, try_trimmed_line_edit,
    };
    use crate::error::Code;
    use std::path::Path;

    #[test]
    fn avoids_indented_yaml_false_positives_and_catches_read_prefixes() {
        assert!(!has_line_number_prefix("  80: http"));
        assert!(!has_line_number_prefix("  80: http\n  443: https"));
        assert!(!has_line_number_prefix("80: http\n443: https"));
        assert!(!has_line_number_prefix("let x = 1;"));

        assert!(has_line_number_prefix("1: let x = 1;"));
        assert!(has_line_number_prefix("10: fn foo() {\n11:     bar();"));
        assert!(has_line_number_prefix("  10: fn foo() {\n  11:     bar();"));
        assert!(has_line_number_prefix("10: let x = 1;\n11:"));
    }

    #[test]
    fn dedent_allowlist_forbids_indentation_sensitive_and_unknown_files() {
        for ok in [
            "a.rs", "a.ts", "a.tsx", "a.go", "a.java", "a.cpp", "a.json", "a.toml", "a.css",
        ] {
            assert!(
                is_dedent_allowed_path(Path::new(ok)),
                "expected allowed: {ok}"
            );
        }
        for bad in [
            "a.py", "a.pyi", "a.yaml", "a.yml", "Makefile", "a.mk", "a.haml", "a.pug", "a.sass",
            "a.nim", "a.hs", "README", "a.txt",
        ] {
            assert!(
                !is_dedent_allowed_path(Path::new(bad)),
                "expected forbidden: {bad}"
            );
        }
    }

    #[test]
    fn dedent_unique_match_reindents_brace_language_and_skips_python() {
        let rs = "fn outer() {\n    if ok {\n        let a = 1;\n        let b = 2;\n    }\n}\n";
        let old = "let a = 1;\nlet b = 2;\n";
        let new = "let a = 10;\nlet b = 20;\n";
        let (out, mb) =
            apply_single_edit(Path::new("lib.rs"), rs, old, new, false, rs.as_bytes()).unwrap();
        assert_eq!(mb, Some("dedent"));
        assert!(
            out.contains("        let a = 10;\n        let b = 20;\n"),
            "{out}"
        );

        // Strictly forbidden on .py!
        let py = "def outer():\n    if ok:\n        a = 1\n        b = 2\n";
        assert!(
            try_dedent_unique_edit(
                Path::new("app.py"),
                py,
                "a = 1\nb = 2\n",
                "a = 10\nb = 20\n",
                false
            )
            .is_none()
        );
    }

    #[test]
    fn trimmed_line_edit_rejects_multiple_hits_even_with_replace_all_and_caps_at_five_lines() {
        let body = (1..=7)
            .map(|_| "    let dup = 1;   ")
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        for replace_all in [false, true] {
            let err =
                try_trimmed_line_edit(&body, "    let dup = 1;", "    let dup = 2;", replace_all)
                    .expect("should match via trailing-whitespace normalization")
                    .unwrap_err();
            assert_eq!(err.code, Code::AmbiguousMatch);
            assert!(
                err.message.contains("7 times (lines 1, 2, 3, 4, 5, ...)"),
                "{}",
                err.message
            );
        }
    }

    #[test]
    fn not_found_recovery_includes_bounded_snippet_and_wire_sha256() {
        let long_line = format!("fn target_fn() {{ let msg = \"{}\"; }}", "中".repeat(120));
        let mut content = String::new();
        for i in 1..=25 {
            if i == 15 {
                content.push_str(&long_line);
            } else {
                content.push_str(&format!("fn filler_{i:02}() {{ let v = {i}; }}"));
            }
            content.push('\n');
        }
        let err = apply_single_edit(
            Path::new("target.rs"),
            &content,
            "fn target_fn() { let msg = \"wrong\"; }",
            "fn target_fn() {}",
            false,
            content.as_bytes(),
        )
        .unwrap_err();
        assert_eq!(err.code, Code::Conflict);
        let full_hash = crate::files::hash(content.as_bytes());
        let expected_sha = crate::changes::wire_hash(&full_hash);
        assert!(
            err.recovery.contains(&format!("sha256: {expected_sha}")),
            "{}",
            err.recovery
        );
        assert!(err.recovery.contains("lines 11-"), "{}", err.recovery);
        assert!(
            err.recovery.len() <= MAX_RECOVERY_SNIPPET_BYTES,
            "recovery exceeded 1500 bytes: {}",
            err.recovery.len()
        );
    }

    #[cfg(feature = "ast")]
    #[test]
    fn mixed_batch_edits_re_resolves_symbol_after_line_insertion() {
        let src = "fn alpha() {\n    let x = 1;\n}\n\nfn beta() -> i32 {\n    1\n}\n\nfn gamma() -> i32 {\n    2\n}\n";
        let edits = vec![
            crate::operation::EditOp {
                old_string: Some("    let x = 1;\n".to_owned()),
                start_line: None,
                end_line: None,
                symbol: None,
                new_string:
                    "    let x = 1;\n    let y = 2;\n    let z = 3;\n    let _ = (x, y, z);\n"
                        .to_owned(),
                replace_all: false,
            },
            crate::operation::EditOp {
                old_string: None,
                start_line: None,
                end_line: None,
                symbol: Some("beta".to_owned()),
                new_string: "fn beta() -> i32 {\n    42\n}\n".to_owned(),
                replace_all: false,
            },
        ];
        let (out, _) = super::apply_batch_mixed_edits(
            Path::new("lib.rs"),
            src,
            &edits,
            false,
            "lib.rs",
            src.as_bytes(),
        )
        .expect("mixed batch edit should succeed");
        let expected = "fn alpha() {\n    let x = 1;\n    let y = 2;\n    let z = 3;\n    let _ = (x, y, z);\n}\n\nfn beta() -> i32 {\n    42\n}\n\nfn gamma() -> i32 {\n    2\n}\n";
        assert_eq!(out, expected);
    }
}
