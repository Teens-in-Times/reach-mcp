use super::resolve;
use crate::{
    changes,
    error::{Code, Failure, Result},
    policy::Policy,
    util::truncate_chars,
};
use std::{borrow::Cow, path::Path};

const MAX_RECOVERY_SNIPPET_BYTES: usize = 1500;
const EXACT_AMBIGUOUS_LINE_CAP: usize = 8;
const TRIMMED_AMBIGUOUS_LINE_CAP: usize = 5;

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
            return Err(Failure::new(
                Code::InvalidArguments,
                "mode \"replace\" and mode \"append\" require expected_sha256",
                "Omit mode to auto-create/replace files already read or written in this session, or pass expected_sha256 from tools.read.",
            ));
        }
    };
    if content.len() > changes::MAX_FILE {
        return Err(Failure::invalid("Content exceeds 16 MiB"));
    }
    changes::text(content.as_bytes())?;
    let before = changes::bytes_no_follow_leaf(&path)?;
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

struct ClosestSegment {
    best_line: usize,
    start_line: usize,
    end_line: usize,
    snippet: String,
}

fn push_utf8_bounded(buf: &mut String, s: &str, max_bytes: usize) {
    let remaining = max_bytes.saturating_sub(buf.len());
    if s.len() <= remaining {
        buf.push_str(s);
        return;
    }
    let mut cut = remaining;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    buf.push_str(&s[..cut]);
}

fn extract_ascii_tokens<'a>(lines: &[&'a str], min_len: usize, limit: usize) -> Vec<&'a str> {
    let mut out = Vec::new();
    for line in lines {
        for tok in line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if tok.len() >= min_len && !out.contains(&tok) {
                out.push(tok);
                if out.len() >= limit {
                    return out;
                }
            }
        }
    }
    out
}

fn find_closest_segment(
    text: &str,
    old_string: &str,
    max_snippet_bytes: usize,
) -> Option<ClosestSegment> {
    let file_lines: Vec<&str> = text.lines().collect();
    if file_lines.is_empty() {
        return None;
    }
    let needle_lines: Vec<&str> = old_string
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(16)
        .collect();
    if needle_lines.is_empty() {
        return None;
    }
    let first_tokens = extract_ascii_tokens(&needle_lines[..1], 2, 12);
    let all_tokens = extract_ascii_tokens(&needle_lines, 3, 32);
    let window = needle_lines.len().clamp(1, 12);
    let mut best_line = 0usize;
    let mut best_score = 0usize;

    for i in 0..file_lines.len() {
        let mut score = 0usize;
        let end = (i + window).min(file_lines.len());
        let slice = &file_lines[i..end];
        for fl in slice {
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
            if hits > 0 && hits * 2 >= first_tokens.len() {
                score += hits * 2;
            }
        }
        if !all_tokens.is_empty() {
            let tok_hits = all_tokens
                .iter()
                .filter(|tok| slice.iter().any(|fl| fl.contains(**tok)))
                .count();
            if tok_hits >= 2 || (tok_hits == 1 && all_tokens.len() == 1 && all_tokens[0].len() >= 4)
            {
                score += tok_hits;
            }
        }
        if score > best_score {
            best_score = score;
            best_line = i;
        }
    }

    if best_score < 2 {
        return None;
    }

    let start = best_line.saturating_sub(4);
    let end = (best_line + 7).min(file_lines.len());
    let mut snippet = String::new();
    let mut last_line_no = start + 1;
    for (idx, line) in file_lines[start..end].iter().enumerate() {
        let line_no = start + idx + 1;
        let (shown, _) = truncate_chars(line.trim_end_matches('\r'), 160);
        let entry = if snippet.is_empty() {
            format!("{line_no}: {shown}")
        } else {
            format!("\n{line_no}: {shown}")
        };
        if snippet.len().saturating_add(entry.len()) <= max_snippet_bytes {
            snippet.push_str(&entry);
            last_line_no = line_no;
        } else {
            if snippet.is_empty() {
                push_utf8_bounded(&mut snippet, &entry, max_snippet_bytes);
                last_line_no = line_no;
            }
            break;
        }
    }

    Some(ClosestSegment {
        best_line,
        start_line: start + 1,
        end_line: last_line_no,
        snippet,
    })
}

fn push_bounded(out: &mut String, chunk: &str) -> Result<()> {
    if out.len().saturating_add(chunk.len()) > changes::MAX_FILE {
        return Err(Failure::invalid("Result exceeds 16 MiB"));
    }
    out.push_str(chunk);
    Ok(())
}

fn adapt_crlf(s: &str, to_crlf: bool) -> Cow<'_, str> {
    if to_crlf && !s.contains('\r') && s.contains('\n') {
        Cow::Owned(s.replace('\n', "\r\n"))
    } else {
        Cow::Borrowed(s)
    }
}

fn format_ambiguous_message(lines: &[usize], total: usize, cap: usize, suffix: &str) -> String {
    let shown: Vec<String> = lines.iter().take(cap).map(usize::to_string).collect();
    let more = if total > cap { ", ..." } else { "" };
    format!(
        "old_string occurs {total} times (lines {}{more}){suffix}",
        shown.join(", ")
    )
}

/// Trailing-whitespace-normalized fallback matching (ignoring trailing ASCII spaces and tabs only,
/// preserving leading indentation and newline semantics).
///
/// Red-line rule: ONLY applies when there is a single unique match across the entire file
/// (`hits.len() == 1`). Any `hits.len() > 1` is rejected with `Code::AmbiguousMatch` (even when
/// `replace_all` is true), listing up to 5 1-based line numbers.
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
        .map(|l| {
            l.strip_suffix('\r')
                .unwrap_or(l)
                .trim_end_matches([' ', '\t'])
        })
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
    for i in 0..=(lines.len() - k) {
        let last = &lines[i + k - 1];
        if old_ends_nl && last.end == last.body_end {
            continue;
        }
        let ok = (0..k).all(|j| lines[i + j].body.trim_end_matches([' ', '\t']) == old_lines[j]);
        if ok {
            let span_start = lines[i].start;
            let span_end = if old_ends_nl { last.end } else { last.body_end };
            hits.push((span_start, span_end));
            if hit_lines.len() < TRIMMED_AMBIGUOUS_LINE_CAP {
                hit_lines.push(i + 1);
            }
        }
    }
    if hits.is_empty() {
        return None;
    }
    if hits.len() > 1 {
        let recovery = if replace_all {
            "Trailing-whitespace normalization only permits a unique match (count == 1). Provide exact text for replace_all: true, or add surrounding context."
        } else {
            "Include more surrounding context for a unique match, or provide exact text with replace_all: true."
        };
        return Some(Err(Failure::new(
            Code::AmbiguousMatch,
            format_ambiguous_message(
                &hit_lines,
                hits.len(),
                TRIMMED_AMBIGUOUS_LINE_CAP,
                " (ignoring trailing whitespace)",
            ),
            recovery,
        )));
    }
    let (s, e) = hits[0];
    let replacement = adapt_crlf(new_string, file_crlf);
    let result_len = text
        .len()
        .saturating_sub(e - s)
        .saturating_add(replacement.len());
    if result_len > changes::MAX_FILE {
        return Some(Err(Failure::invalid("Result exceeds 16 MiB")));
    }
    let mut out = String::with_capacity(result_len);
    out.push_str(&text[..s]);
    out.push_str(replacement.as_ref());
    out.push_str(&text[e..]);
    Some(Ok(out))
}

fn replace_all_exact(text: &str, target: &str, replacement: &str) -> Option<Result<String>> {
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
}

fn replace_unique_exact(text: &str, target: &str, replacement: &str) -> Option<Result<String>> {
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
            if lines.len() < EXACT_AMBIGUOUS_LINE_CAP {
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
            format_ambiguous_message(&lines, count, EXACT_AMBIGUOUS_LINE_CAP, ""),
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

fn replace_exact(
    text: &str,
    target: &str,
    replacement: &str,
    replace_all: bool,
) -> Option<Result<String>> {
    if replace_all {
        replace_all_exact(text, target, replacement)
    } else {
        replace_unique_exact(text, target, replacement)
    }
}

fn try_crlf_replace(
    text: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Option<Result<String>> {
    if old_string.contains('\r') || !old_string.contains('\n') {
        return None;
    }
    let crlf_old = adapt_crlf(old_string, true);
    let crlf_new = adapt_crlf(new_string, true);
    replace_exact(text, crlf_old.as_ref(), crlf_new.as_ref(), replace_all)
}

fn apply_single_edit(
    text: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
    before_bytes: &[u8],
) -> Result<String> {
    if old_string.is_empty() {
        return Err(Failure::invalid("old_string must not be empty"));
    }

    let endings = super::LineEndings::of(text);
    let file_crlf = endings.crlf > endings.lf;

    // On CRLF files when `old_string` has LF without CR, prefer the CRLF-adapted match first
    // so we never split `\r\n` and leave an orphan `\r`.
    if file_crlf && let Some(res) = try_crlf_replace(text, old_string, new_string, replace_all) {
        return res;
    }

    // Adapt LF-only multi-line replacements to CRLF when editing a CRLF-dominant file,
    // even when `old_string` itself is single-line and matches verbatim.
    let adapted_new = adapt_crlf(new_string, file_crlf);
    if let Some(res) = replace_exact(text, old_string, adapted_new.as_ref(), replace_all) {
        return res;
    }
    if !file_crlf
        && endings.crlf > 0
        && let Some(res) = try_crlf_replace(text, old_string, new_string, replace_all)
    {
        return res;
    }
    if let Some(res) = try_trimmed_line_edit(text, old_string, new_string, replace_all) {
        return res;
    }

    let full_sha = super::hash(before_bytes);
    let wire_sha = changes::wire_hash(&full_sha);
    let snippet_budget = MAX_RECOVERY_SNIPPET_BYTES.saturating_sub(96);
    let closest = find_closest_segment(text, old_string, snippet_budget);
    let message = if text.is_empty() {
        "old_string was not found (file is empty)".to_owned()
    } else if let Some(ref seg) = closest {
        format!(
            "old_string was not found (closest lines near L{}: lines {}-{})",
            seg.best_line + 1,
            seg.start_line,
            seg.end_line
        )
    } else {
        "old_string was not found".to_owned()
    };
    let recovery = if has_line_number_prefix(old_string) {
        "old_string appears to include \"N: \" line-number prefixes from read(); strip them or pass raw: true.".to_owned()
    } else if let Some(seg) = closest {
        let mut rec = format!(
            "SHA-256 matched (sha256: {wire_sha}). Closest context (lines {}-{}):\n",
            seg.start_line, seg.end_line
        );
        push_utf8_bounded(&mut rec, &seg.snippet, MAX_RECOVERY_SNIPPET_BYTES);
        rec
    } else {
        format!(
            "No close match found; SHA-256 matched (sha256: {wire_sha}). Read the target file and retry with exact text."
        )
    };
    Err(Failure::new(Code::Conflict, message, recovery))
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

fn parse_op_line_range(
    op: &crate::operation::EditOp,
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
    edits: &[crate::operation::EditOp],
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
    edits: &[crate::operation::EditOp],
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
    body_str: &str,
    edits: &[crate::operation::EditOp],
    resolved_symbols: &[Option<(usize, usize)>],
    default_replace_all: bool,
    display_label: &str,
    before_bytes: &[u8],
) -> Result<String> {
    let mut current = body_str.to_owned();
    for (idx, op) in edits.iter().enumerate() {
        let op_range = op.start_line.is_some() || op.end_line.is_some();
        let sym_range = resolved_symbols.get(idx).copied().flatten();
        current = match (&op.old_string, op_range, sym_range) {
            (Some(old), false, None) => apply_single_edit(
                &current,
                old,
                &op.new_string,
                op.replace_all || default_replace_all,
                before_bytes,
            )
            .map_err(|err| tag_err(display_label, err, Some(idx)))?,
            (None, true, None) => {
                let (s, e) = parse_op_line_range(op, display_label, idx)?;
                apply_line_range_edit(&current, s, e, &op.new_string)
                    .map_err(|err| tag_err(display_label, err, Some(idx)))?
            }
            (None, false, Some((s, e))) => apply_line_range_edit(&current, s, e, &op.new_string)
                .map_err(|err| tag_err(display_label, err, Some(idx)))?,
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
    Ok(current)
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
    let expected_sha256 = args.expected_sha256.as_deref().ok_or_else(|| {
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
    let has_single_range = args.start_line.is_some() || args.end_line.is_some();
    let current = match (
        &args.edits,
        &args.old_string,
        has_single_range,
        &args.symbol,
        &args.new_string,
    ) {
        (Some(edits), None, false, None, None) => {
            let resolved_symbols =
                resolve_batch_symbols(&path, body_str, edits, args.replace_all, &display_label)?;
            let all_ranges = edits.iter().enumerate().all(|(idx, op)| {
                op.old_string.is_none()
                    && (op.start_line.is_some()
                        || op.end_line.is_some()
                        || resolved_symbols[idx].is_some())
            });
            if all_ranges {
                apply_batch_line_range_edits(body_str, edits, &resolved_symbols, &display_label)?
            } else {
                apply_batch_mixed_edits(
                    body_str,
                    edits,
                    &resolved_symbols,
                    args.replace_all,
                    &display_label,
                    &before,
                )?
            }
        }
        (None, None, false, Some(symbol), Some(new_string)) => {
            let query = validate_symbol_arg(symbol, false, false, args.replace_all)
                .map_err(|err| tag_err(&display_label, err, None))?;
            let parsed = crate::outline::extract(&path, body_str)
                .map_err(|err| tag_err(&display_label, err, None))?;
            let (s, e) = crate::outline::resolve_symbol_in(&path, body_str, &parsed, query)
                .map_err(|err| tag_err(&display_label, err, None))?;
            apply_line_range_edit(body_str, s, e, new_string)
                .map_err(|err| tag_err(&display_label, err, None))?
        }
        (None, Some(old_string), false, None, Some(new_string)) => {
            apply_single_edit(body_str, old_string, new_string, args.replace_all, &before)
                .map_err(|err| tag_err(&display_label, err, None))?
        }
        (None, None, true, None, Some(new_string)) => {
            let s = args
                .start_line
                .ok_or_else(|| {
                    tag_err(
                        &display_label,
                        Failure::invalid("start_line is required when end_line is set"),
                        None,
                    )
                })?
                .get() as usize;
            let e = args.end_line.map(|n| n.get() as usize).unwrap_or(s);
            apply_line_range_edit(body_str, s, e, new_string)
                .map_err(|err| tag_err(&display_label, err, None))?
        }
        (Some(_), _, _, _, _) => {
            return Err(Failure::invalid(
                "Specify either `edits` or single-edit fields (`old_string`/`start_line`/`symbol`+`new_string`), not both",
            ));
        }
        (None, old_opt, range_set, Some(symbol), new_opt) => {
            validate_symbol_arg(symbol, old_opt.is_some(), range_set, args.replace_all)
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
    Ok(vec![Change {
        path,
        before: Some(before),
        after: Some(after),
    }])
}

#[cfg(test)]
mod line_prefix_tests {
    use super::{
        MAX_RECOVERY_SNIPPET_BYTES, apply_single_edit, has_line_number_prefix,
        try_trimmed_line_edit,
    };
    use crate::error::Code;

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
    fn trimmed_line_edit_preserves_indentation_and_newline_semantics() {
        let body = "    let x = 1;  \n";
        assert!(try_trimmed_line_edit(body, "let x = 1;", "let x = 2;", false).is_none());

        let no_nl = "let x = 1;  ";
        assert!(try_trimmed_line_edit(no_nl, "let x = 1;\n", "let x = 2;\n", false).is_none());
        let ok = try_trimmed_line_edit(no_nl, "let x = 1;", "let x = 2;", false)
            .unwrap()
            .unwrap();
        assert_eq!(ok, "let x = 2;");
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
}
