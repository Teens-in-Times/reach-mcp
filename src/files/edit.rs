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
    use crate::operation::WriteMode;
    let path = resolve(cwd, &args.path);
    let path = policy.check_canonical_no_follow_leaf(&path)?;
    let content = &args.content;
    let (expected, append) = match (args.mode, args.expected_sha256.as_deref()) {
        (None, None) | (Some(WriteMode::Create), None) => (None, false),
        (None, Some(hash)) | (Some(WriteMode::Replace), Some(hash)) => (Some(hash), false),
        (Some(WriteMode::Append), Some(hash)) => (Some(hash), true),
        (Some(WriteMode::Create), Some(_)) => {
            return Err(Failure::invalid(
                "mode \"create\" cannot be combined with expected_sha256",
            ));
        }
        (Some(WriteMode::Replace | WriteMode::Append), None) => {
            return Err(Failure::invalid(
                "mode \"replace\" and mode \"append\" require expected_sha256",
            ));
        }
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
    let path = policy.check_canonical_no_follow_leaf(&path)?;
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
    let from = policy.check_canonical_no_follow_leaf(&from)?;
    let to = policy.check_canonical_no_follow_leaf(&to)?;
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
            path: to,
            before: None,
            after: Some(before.clone()),
        },
        changes::Change {
            path: from,
            before: Some(before),
            after: None,
        },
    ])
}
fn parse_line_number_prefix(
    line: &str,
    allow_indent: bool,
    allow_empty_after_colon: bool,
) -> Option<usize> {
    let s = if allow_indent {
        line.trim_start()
    } else {
        line
    };
    let digits = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let rest = s[digits..].strip_prefix(':')?;
    if !(rest.starts_with(' ') || (allow_empty_after_colon && rest.is_empty())) {
        return None;
    }
    s[..digits].parse::<usize>().ok()
}

fn has_line_number_prefix(s: &str) -> bool {
    let mut lines = s.lines();
    let Some(first) = lines.next() else {
        return false;
    };
    if let Some(n1) = parse_line_number_prefix(first, false, false) {
        if let Some(second) = lines.next() {
            return parse_line_number_prefix(second, false, true) == Some(n1.saturating_add(1));
        }
        return true;
    }
    if let Some(n1) = parse_line_number_prefix(first, true, false)
        && let Some(second) = lines.next()
    {
        return parse_line_number_prefix(second, true, true) == Some(n1.saturating_add(1));
    }
    false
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
    let start = best_line.saturating_sub(4);
    let end = (best_line + 7).min(file_lines.len());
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

fn push_bounded(out: &mut String, chunk: &str) -> Result<()> {
    if out.len().saturating_add(chunk.len()) > changes::MAX_FILE {
        return Err(Failure::invalid("Result exceeds 16 MiB"));
    }
    out.push_str(chunk);
    Ok(())
}

fn format_ambiguous_message(lines: &[usize], total: usize, suffix: &str) -> String {
    let shown: Vec<String> = lines.iter().take(8).map(usize::to_string).collect();
    let more = if total > 8 { ", ..." } else { "" };
    format!(
        "old_string occurs {total} times (lines {}{more}){suffix}",
        shown.join(", ")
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
    }
    let mut lines = Vec::new();
    let mut offset = 0usize;
    for raw in text.split_inclusive('\n') {
        let end = offset + raw.len();
        let body = raw
            .strip_suffix("\r\n")
            .or_else(|| raw.strip_suffix('\n'))
            .unwrap_or(raw);
        lines.push(Span {
            start: offset,
            body_end: offset + body.len(),
            end,
            body,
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
    if old_lines.is_empty()
        || old_lines.len() > lines.len()
        || old_lines.iter().all(|l| l.trim().is_empty())
    {
        return None;
    }
    let endings = super::LineEndings::of(text);
    let file_crlf = endings.crlf > endings.lf;
    let k = old_lines.len();
    let mut hits: Vec<(usize, usize)> = Vec::new();
    let mut hit_lines: Vec<usize> = Vec::new();
    let mut i = 0;
    while i + k <= lines.len() {
        let ok = (0..k).all(|j| lines[i + j].body.trim_end_matches([' ', '\t']) == old_lines[j]);
        if ok {
            let span_start = lines[i].start;
            let last = &lines[i + k - 1];
            let span_end = if old_ends_nl { last.end } else { last.body_end };
            hits.push((span_start, span_end));
            if hit_lines.len() < 8 {
                hit_lines.push(i + 1);
            }
            i += if replace_all { k } else { 1 };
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
            format_ambiguous_message(&hit_lines, hits.len(), " (ignoring trailing whitespace)"),
            "Include unique context, or explicitly choose replace_all.",
        )));
    }
    let replacement: std::borrow::Cow<'_, str> = if file_crlf && !new_string.contains('\r') {
        std::borrow::Cow::Owned(new_string.replace('\n', "\r\n"))
    } else {
        std::borrow::Cow::Borrowed(new_string)
    };
    let mut out = String::with_capacity(text.len().min(changes::MAX_FILE));
    let mut cursor = 0usize;
    for (s, e) in hits {
        if let Err(err) = push_bounded(&mut out, &text[cursor..s]) {
            return Some(Err(err));
        }
        if let Err(err) = push_bounded(&mut out, replacement.as_ref()) {
            return Some(Err(err));
        }
        cursor = e;
    }
    if let Err(err) = push_bounded(&mut out, &text[cursor..]) {
        return Some(Err(err));
    }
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
            let mut out = String::with_capacity(text.len().min(changes::MAX_FILE));
            if let Err(err) = push_bounded(&mut out, &text[..first_pos]) {
                return Some(Err(err));
            }
            if let Err(err) = push_bounded(&mut out, replacement) {
                return Some(Err(err));
            }
            let mut last = first_pos + target.len();
            for (pos, _) in iter {
                if let Err(err) = push_bounded(&mut out, &text[last..pos]) {
                    return Some(Err(err));
                }
                if let Err(err) = push_bounded(&mut out, replacement) {
                    return Some(Err(err));
                }
                last = pos + target.len();
            }
            if let Err(err) = push_bounded(&mut out, &text[last..]) {
                return Some(Err(err));
            }
            Some(Ok(out))
        } else {
            let first_pos = text.find(target)?;
            let first_char_len = target.chars().next().map_or(1, char::len_utf8);
            let next_start = first_pos + first_char_len;
            if next_start <= text.len() && text[next_start..].contains(target) {
                let bytes = text.as_bytes();
                let mut line_num = 1usize + memchr::memchr_iter(b'\n', &bytes[..first_pos]).count();
                let mut last_byte = first_pos;
                let mut lines = vec![line_num];
                let mut count = 1usize;
                let mut pos = next_start;
                while let Some(rel) = text[pos..].find(target) {
                    let hit = pos + rel;
                    count += 1;
                    if lines.len() < 8 {
                        line_num += memchr::memchr_iter(b'\n', &bytes[last_byte..hit]).count();
                        last_byte = hit;
                        lines.push(line_num);
                    }
                    pos = hit + first_char_len;
                    if pos > text.len() {
                        break;
                    }
                }
                return Some(Err(Failure::new(
                    Code::AmbiguousMatch,
                    format_ambiguous_message(&lines, count, ""),
                    "Include unique context, or explicitly choose replace_all.",
                )));
            }
            let result_len = text
                .len()
                .saturating_sub(target.len())
                .saturating_add(replacement.len());
            if result_len > changes::MAX_FILE {
                return Some(Err(Failure::invalid("Result exceeds 16 MiB")));
            }
            let mut out = String::with_capacity(result_len);
            out.push_str(&text[..first_pos]);
            out.push_str(replacement);
            out.push_str(&text[first_pos + target.len()..]);
            Some(Ok(out))
        }
    };

    let endings = super::LineEndings::of(text);
    let file_crlf = endings.crlf > endings.lf;

    // On CRLF files when `old_string` has LF without CR, prefer the CRLF-adapted match first
    // so we never split `\r\n` and leave an orphan `\r`.
    if file_crlf && !old_string.contains('\r') && old_string.contains('\n') {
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

    // Adapt LF-only multi-line replacements to CRLF when editing a CRLF-dominant file,
    // even when `old_string` itself is single-line and matches verbatim.
    let adapted_new = if !new_string.contains('\r') && new_string.contains('\n') && file_crlf {
        std::borrow::Cow::Owned(new_string.replace('\n', "\r\n"))
    } else {
        std::borrow::Cow::Borrowed(new_string)
    };
    if let Some(res) = replace_in(old_string, adapted_new.as_ref()) {
        return res;
    }
    if !file_crlf && !old_string.contains('\r') && old_string.contains('\n') && endings.crlf > 0 {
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
    let recovery = if has_line_number_prefix(old_string) {
        "old_string appears to include \"N: \" line-number prefixes from read(); strip them or pass raw: true."
    } else {
        "Compare against the closest lines above (or read path:START-END) and retry; file SHA-256 matched."
    };
    Err(Failure::new(
        Code::Conflict,
        closest_match_diagnostic(text, old_string),
        recovery,
    ))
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
    let path = policy.check_canonical_no_follow_leaf(&path)?;
    let display_path = crate::policy::clean_path(&path);
    let display_label = display_path.to_string_lossy();
    let tag_err = |mut err: Failure, idx: Option<usize>| -> Failure {
        let prefix = match idx {
            Some(i) => format!("{display_label} edits[{i}]: "),
            None => format!("{display_label}: "),
        };
        if !err.message.starts_with(&prefix) {
            err.message = format!("{prefix}{}", err.message);
        }
        err
    };
    let before = changes::bytes(&path)?.ok_or_else(|| {
        tag_err(
            Failure::new(
                Code::NotFound,
                "Edit target not found",
                "Read the target first.",
            ),
            None,
        )
    })?;
    changes::verify(&args.expected_sha256, &before).map_err(|err| tag_err(err, None))?;
    let before_str = changes::text(&before).map_err(|err| tag_err(err, None))?;
    let (body_str, has_bom) = match before_str.strip_prefix('\u{feff}') {
        Some(stripped) => (stripped, true),
        None => (before_str, false),
    };
    let has_single_range = args.start_line.is_some() || args.end_line.is_some();
    let current = match (
        &args.edits,
        &args.old_string,
        has_single_range,
        &args.new_string,
    ) {
        (Some(edits), None, false, None) => {
            let mut current = body_str.to_owned();
            let all_ranges = edits.iter().all(|op| {
                op.old_string.is_none() && (op.start_line.is_some() || op.end_line.is_some())
            });
            if all_ranges {
                let mut ranges: Vec<(usize, usize, usize, &str)> = Vec::with_capacity(edits.len());
                for (idx, op) in edits.iter().enumerate() {
                    let s = op
                        .start_line
                        .ok_or_else(|| {
                            tag_err(
                                Failure::invalid("start_line is required with end_line"),
                                Some(idx),
                            )
                        })?
                        .get() as usize;
                    let e = op.end_line.map(|n| n.get() as usize).unwrap_or(s);
                    if e < s {
                        return Err(tag_err(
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
                            Failure::invalid(format!(
                                "Overlapping line ranges {}..={} and {}..={}",
                                pair[0].0, pair[0].1, pair[1].0, pair[1].1
                            )),
                            Some(pair[1].2),
                        ));
                    }
                }
                for (s, e, idx, new_str) in ranges.into_iter().rev() {
                    current = apply_line_range_edit(&current, s, e, new_str)
                        .map_err(|err| tag_err(err, Some(idx)))?;
                    if current.len() > changes::MAX_FILE {
                        return Err(tag_err(
                            Failure::invalid("Result exceeds 16 MiB"),
                            Some(idx),
                        ));
                    }
                }
            } else {
                for (idx, op) in edits.iter().enumerate() {
                    let op_range = op.start_line.is_some() || op.end_line.is_some();
                    current = match (&op.old_string, op_range) {
                        (Some(old), false) => apply_single_edit(
                            &current,
                            old,
                            &op.new_string,
                            op.replace_all || args.replace_all,
                        )
                        .map_err(|err| tag_err(err, Some(idx)))?,
                        (None, true) => {
                            let s = op
                                .start_line
                                .ok_or_else(|| {
                                    tag_err(
                                        Failure::invalid("start_line is required with end_line"),
                                        Some(idx),
                                    )
                                })?
                                .get() as usize;
                            let e = op.end_line.map(|n| n.get() as usize).unwrap_or(s);
                            apply_line_range_edit(&current, s, e, &op.new_string)
                                .map_err(|err| tag_err(err, Some(idx)))?
                        }
                        _ => {
                            return Err(tag_err(
                                Failure::invalid(
                                    "Each edit op requires either `old_string` or `start_line` (not both)",
                                ),
                                Some(idx),
                            ));
                        }
                    };
                    if current.len() > changes::MAX_FILE {
                        return Err(tag_err(
                            Failure::invalid("Result exceeds 16 MiB"),
                            Some(idx),
                        ));
                    }
                }
            }
            current
        }
        (None, Some(old_string), false, Some(new_string)) => {
            apply_single_edit(body_str, old_string, new_string, args.replace_all)
                .map_err(|err| tag_err(err, None))?
        }
        (None, None, true, Some(new_string)) => {
            let s = args
                .start_line
                .ok_or_else(|| {
                    tag_err(
                        Failure::invalid("start_line is required when end_line is set"),
                        None,
                    )
                })?
                .get() as usize;
            let e = args.end_line.map(|n| n.get() as usize).unwrap_or(s);
            apply_line_range_edit(body_str, s, e, new_string).map_err(|err| tag_err(err, None))?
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
    let after = if has_bom {
        let mut with_bom = String::with_capacity(current.len().saturating_add(3));
        with_bom.push('\u{feff}');
        with_bom.push_str(&current);
        with_bom.into_bytes()
    } else {
        current.into_bytes()
    };
    changes::text(&after).map_err(|err| tag_err(err, None))?;
    if after.len() > changes::MAX_FILE {
        return Err(tag_err(Failure::invalid("Result exceeds 16 MiB"), None));
    }
    Ok(vec![Change {
        path,
        before: Some(before),
        after: Some(after),
    }])
}

#[cfg(test)]
mod line_prefix_tests {
    use super::has_line_number_prefix;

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
}
