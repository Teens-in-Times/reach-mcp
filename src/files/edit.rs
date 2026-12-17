use super::resolve;
use crate::{
    changes,
    error::{Code, Failure, Result},
    policy::Policy,
    util::truncate_chars,
};
use std::path::Path;
pub fn plan_write(
    cwd: &Path,
    args: &crate::operation::WriteArgs,
    policy: &Policy,
) -> Result<Vec<changes::Change>> {
    use crate::operation::WriteContent;
    let path = resolve(cwd, &args.path);
    policy.check(&path)?;
    let (content, expected, append) = match &args.update {
        WriteContent::Create { content } => (content, None, false),
        WriteContent::Replace {
            content,
            expected_sha256,
        } => (content, Some(expected_sha256.as_str()), false),
        WriteContent::Append {
            content,
            expected_sha256,
        } => (content, Some(expected_sha256.as_str()), true),
    };
    if content.len() > changes::MAX_FILE {
        return Err(Failure::invalid("Content exceeds 16 MiB"));
    }
    changes::text(content.as_bytes())?;
    let before = changes::bytes(&path)?;
    if let Some(expected) = expected {
        let old = before
            .as_ref()
            .ok_or_else(|| Failure::conflict("replace/append requires an existing file"))?;
        changes::text(old)?;
        changes::verify(expected, old)?;
    } else if before.is_some() {
        return Err(Failure::conflict("create refuses an existing file"));
    }
    let after = if append {
        let mut b = before.clone().expect("existing append target");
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
    }])
}

fn check_regular_source(op: &str, path: &Path, expected_sha256: Option<&str>) -> Result<Vec<u8>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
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
                "File not found",
                "Check the path or list its parent directory.",
            ));
        }
        Err(e) => return Err(e.into()),
    }
    let old = changes::bytes(path)?.ok_or_else(|| {
        Failure::new(
            Code::NotFound,
            "File not found",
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
    policy.check(&path)?;
    let before = check_regular_source("Delete", &path, args.expected_sha256.as_deref())?;
    Ok(vec![changes::Change {
        path,
        before: Some(before),
        after: None,
    }])
}

pub fn plan_rename(
    cwd: &Path,
    args: &crate::operation::RenameArgs,
    policy: &Policy,
) -> Result<Vec<changes::Change>> {
    let from = resolve(cwd, &args.from);
    let to = resolve(cwd, &args.to);
    policy.check(&from)?;
    policy.check(&to)?;
    let before = check_regular_source("Rename", &from, args.expected_sha256.as_deref())?;
    match std::fs::symlink_metadata(&to) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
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
                    "Rename source and destination refer to the same file (case-only renames require two steps or Shell)",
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
            path: from,
            before: Some(before.clone()),
            after: None,
        },
        changes::Change {
            path: to,
            before: None,
            after: Some(before),
        },
    ])
}
fn closest_match_diagnostic(text: &str, old_string: &str) -> String {
    let file_lines: Vec<&str> = text.lines().collect();
    if file_lines.is_empty() {
        return "old_string was not found (file is empty)".into();
    }
    let needle_lines: Vec<&str> = old_string
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(16)
        .collect();
    if needle_lines.is_empty() {
        return "old_string was not found".into();
    }
    let first_tokens: Vec<&str> = needle_lines[0]
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|w| w.len() >= 3)
        .take(12)
        .collect();
    let window = needle_lines.len().clamp(1, 12);
    let mut best_line = 0usize;
    let mut best_score = 0usize;
    for i in 0..file_lines.len() {
        let mut score = 0usize;
        let end = (i + window).min(file_lines.len());
        for fl in &file_lines[i..end] {
            let t = fl.trim();
            if t.is_empty() {
                continue;
            }
            if needle_lines.contains(&t) {
                score += 4;
            } else if needle_lines[0].len() >= 8
                && (t.contains(needle_lines[0]) || needle_lines[0].contains(t))
            {
                score += 2;
            }
        }
        let anchor = file_lines[i].trim();
        if anchor == needle_lines[0] {
            score += 6;
        } else if !first_tokens.is_empty() {
            let hits = first_tokens.iter().filter(|w| anchor.contains(**w)).count();
            if hits * 2 >= first_tokens.len() {
                score += hits;
            }
        }
        if score > best_score {
            best_score = score;
            best_line = i;
        }
    }
    if best_score == 0 {
        return "old_string was not found".into();
    }
    let start = best_line.saturating_sub(1);
    let end = (best_line + 4).min(file_lines.len());
    let mut snippet = String::new();
    for (idx, line) in file_lines[start..end].iter().enumerate() {
        let (shown, _) = truncate_chars(line.trim_end_matches('\r'), 160);
        snippet.push_str(&format!("\n{}: {shown}", start + idx + 1));
    }
    format!(
        "old_string was not found. Closest lines near L{}:{snippet}",
        best_line + 1
    )
}

fn try_trimmed_line_edit(
    text: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Option<Result<String>> {
    struct Span<'a> {
        start: usize,
        body_end: usize,
        end: usize,
        body: &'a str,
        crlf: bool,
    }
    let mut lines = Vec::new();
    let mut offset = 0usize;
    for raw in text.split_inclusive('\n') {
        let end = offset + raw.len();
        let (body, crlf) = if let Some(b) = raw.strip_suffix("\r\n") {
            (b, true)
        } else if let Some(b) = raw.strip_suffix('\n') {
            (b, false)
        } else {
            (raw, false)
        };
        lines.push(Span {
            start: offset,
            body_end: offset + body.len(),
            end,
            body,
            crlf,
        });
        offset = end;
    }
    let old_ends_nl = old_string.ends_with('\n');
    let old_body = old_string
        .strip_suffix("\r\n")
        .or_else(|| old_string.strip_suffix('\n'))
        .unwrap_or(old_string);
    let old_lines: Vec<&str> = old_body
        .split('\n')
        .map(|l| l.trim_end_matches(['\r', ' ', '\t']))
        .collect();
    if old_lines.is_empty() || old_lines.len() > lines.len() {
        return None;
    }
    let k = old_lines.len();
    let mut hits: Vec<(usize, usize, bool)> = Vec::new();
    let mut i = 0;
    while i + k <= lines.len() {
        let ok = (0..k).all(|j| lines[i + j].body.trim_end_matches([' ', '\t']) == old_lines[j]);
        if ok {
            let span_start = lines[i].start;
            let last = &lines[i + k - 1];
            let span_end = if old_ends_nl { last.end } else { last.body_end };
            let uses_crlf = lines[i..i + k].iter().any(|l| l.crlf);
            hits.push((span_start, span_end, uses_crlf));
            i += k;
        } else {
            i += 1;
        }
    }
    if hits.is_empty() {
        return None;
    }
    if hits.len() > 1 && !replace_all {
        return Some(Err(Failure::new(
            Code::AmbiguousMatch,
            format!(
                "old_string occurs {} times (ignoring trailing whitespace)",
                hits.len()
            ),
            "Include unique context, or explicitly choose replace_all.",
        )));
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (s, e, uses_crlf) in hits {
        out.push_str(&text[cursor..s]);
        if uses_crlf && !new_string.contains('\r') {
            out.push_str(&new_string.replace('\n', "\r\n"));
        } else {
            out.push_str(new_string);
        }
        cursor = e;
    }
    out.push_str(&text[cursor..]);
    Some(Ok(out))
}

fn apply_single_edit(
    text: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Result<String> {
    if old_string.is_empty() {
        return Err(Failure::invalid("old_string must not be empty"));
    }
    let replace_in = |target: &str, replacement: &str| -> Option<Result<String>> {
        if replace_all {
            let mut iter = text.match_indices(target);
            let (first_pos, _) = iter.next()?;
            let mut out = String::with_capacity(text.len());
            out.push_str(&text[..first_pos]);
            out.push_str(replacement);
            let mut last = first_pos + target.len();
            for (pos, _) in iter {
                out.push_str(&text[last..pos]);
                out.push_str(replacement);
                last = pos + target.len();
            }
            out.push_str(&text[last..]);
            Some(Ok(out))
        } else {
            let mut iter = text.match_indices(target);
            let (first_pos, _) = iter.next()?;
            if iter.next().is_some() {
                let count = 2 + iter.count();
                return Some(Err(Failure::new(
                    Code::AmbiguousMatch,
                    format!("old_string occurs {count} times"),
                    "Include unique context, or explicitly choose replace_all.",
                )));
            }
            let mut out = String::with_capacity(
                text.len()
                    .saturating_sub(target.len())
                    .saturating_add(replacement.len()),
            );
            out.push_str(&text[..first_pos]);
            out.push_str(replacement);
            out.push_str(&text[first_pos + target.len()..]);
            Some(Ok(out))
        }
    };

    // Adapt LF-only multi-line replacements to CRLF when editing a CRLF-dominant file,
    // even when `old_string` itself is single-line and matches verbatim.
    let adapted_new = if !new_string.contains('\r') && new_string.contains('\n') {
        let endings = super::LineEndings::of(text);
        if endings.crlf > endings.lf {
            std::borrow::Cow::Owned(new_string.replace('\n', "\r\n"))
        } else {
            std::borrow::Cow::Borrowed(new_string)
        }
    } else {
        std::borrow::Cow::Borrowed(new_string)
    };
    if let Some(res) = replace_in(old_string, adapted_new.as_ref()) {
        return res;
    }
    if !old_string.contains('\r') && old_string.contains('\n') {
        // Read strips `\r` for display; transparently adapt LF inputs against CRLF files
        // while preserving CRLF in the replacement text.
        let crlf_old = old_string.replace('\n', "\r\n");
        let crlf_new = if new_string.contains('\r') {
            std::borrow::Cow::Borrowed(new_string)
        } else {
            std::borrow::Cow::Owned(new_string.replace('\n', "\r\n"))
        };
        if let Some(res) = replace_in(&crlf_old, crlf_new.as_ref()) {
            return res;
        }
    }
    if let Some(res) = try_trimmed_line_edit(text, old_string, new_string, replace_all) {
        return res;
    }
    Err(Failure::conflict(closest_match_diagnostic(
        text, old_string,
    )))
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
    let mut replacement = if eol == "\r\n" && !new_string.contains('\r') {
        new_string.replace('\n', "\r\n")
    } else {
        new_string.to_owned()
    };
    if !replacement.is_empty() && span_had_nl && !replacement.ends_with('\n') {
        replacement.push_str(eol);
    }
    let mut out = String::with_capacity(text.len() + replacement.len());
    out.push_str(&text[..span_start]);
    out.push_str(&replacement);
    out.push_str(&text[span_end..]);
    Ok(out)
}

pub fn plan_edit(
    cwd: &Path,
    args: &crate::operation::EditArgs,
    policy: &crate::policy::Policy,
) -> crate::error::Result<Vec<crate::changes::Change>> {
    use crate::{
        changes::{self, Change},
        error::{Code, Failure},
    };
    let path = resolve(cwd, &args.path);
    policy.check(&path)?;
    let before = changes::bytes(&path)?.ok_or_else(|| {
        Failure::new(
            Code::NotFound,
            "Edit target not found",
            "Read the target first.",
        )
    })?;
    changes::verify(&args.expected_sha256, &before)?;
    let before_str = changes::text(&before)?;
    let has_single_range = args.start_line.is_some() || args.end_line.is_some();
    let current = match (
        &args.edits,
        &args.old_string,
        has_single_range,
        &args.new_string,
    ) {
        (Some(edits), None, false, None) => {
            let mut current = before_str.to_owned();
            let all_ranges = edits.iter().all(|op| {
                op.old_string.is_none() && (op.start_line.is_some() || op.end_line.is_some())
            });
            if all_ranges {
                let mut ranges: Vec<(usize, usize, &str)> = Vec::with_capacity(edits.len());
                for op in edits.iter() {
                    let s = op
                        .start_line
                        .ok_or_else(|| Failure::invalid("start_line is required with end_line"))?
                        .get() as usize;
                    let e = op.end_line.map(|n| n.get() as usize).unwrap_or(s);
                    if e < s {
                        return Err(Failure::invalid(format!("Invalid line range {s}..={e}")));
                    }
                    ranges.push((s, e, op.new_string.as_str()));
                }
                ranges.sort_by_key(|(s, e, _)| (*s, *e));
                for pair in ranges.windows(2) {
                    if pair[0].1 >= pair[1].0 {
                        return Err(Failure::invalid(format!(
                            "Overlapping line ranges {}..={} and {}..={}",
                            pair[0].0, pair[0].1, pair[1].0, pair[1].1
                        )));
                    }
                }
                for (s, e, new_str) in ranges.into_iter().rev() {
                    current = apply_line_range_edit(&current, s, e, new_str)?;
                    if current.len() > changes::MAX_FILE {
                        return Err(Failure::invalid("Result exceeds 16 MiB"));
                    }
                }
            } else {
                for op in edits.iter() {
                    let op_range = op.start_line.is_some() || op.end_line.is_some();
                    current = match (&op.old_string, op_range) {
                        (Some(old), false) => apply_single_edit(
                            &current,
                            old,
                            &op.new_string,
                            op.replace_all || args.replace_all,
                        )?,
                        (None, true) => {
                            let s = op
                                .start_line
                                .ok_or_else(|| {
                                    Failure::invalid("start_line is required with end_line")
                                })?
                                .get() as usize;
                            let e = op.end_line.map(|n| n.get() as usize).unwrap_or(s);
                            apply_line_range_edit(&current, s, e, &op.new_string)?
                        }
                        _ => {
                            return Err(Failure::invalid(
                                "Each edit op requires either `old_string` or `start_line` (not both)",
                            ));
                        }
                    };
                    if current.len() > changes::MAX_FILE {
                        return Err(Failure::invalid("Result exceeds 16 MiB"));
                    }
                }
            }
            current
        }
        (None, Some(old_string), false, Some(new_string)) => {
            apply_single_edit(before_str, old_string, new_string, args.replace_all)?
        }
        (None, None, true, Some(new_string)) => {
            let s = args
                .start_line
                .ok_or_else(|| Failure::invalid("start_line is required when end_line is set"))?
                .get() as usize;
            let e = args.end_line.map(|n| n.get() as usize).unwrap_or(s);
            apply_line_range_edit(before_str, s, e, new_string)?
        }
        (Some(_), _, _, _) => {
            return Err(Failure::invalid(
                "Specify either `edits` or single-edit fields (`old_string`/`start_line`+`new_string`), not both",
            ));
        }
        (_, Some(_), true, _) => {
            return Err(Failure::invalid(
                "Specify either `old_string` or `start_line`/`end_line`, not both",
            ));
        }
        _ => {
            return Err(Failure::invalid(
                "Edit requires (`old_string` or `start_line`) + `new_string`, or `edits`",
            ));
        }
    };
    let after = current.into_bytes();
    changes::text(&after)?;
    if after.len() > changes::MAX_FILE {
        return Err(Failure::invalid("Result exceeds 16 MiB"));
    }
    Ok(vec![Change {
        path,
        before: Some(before),
        after: Some(after),
    }])
}
