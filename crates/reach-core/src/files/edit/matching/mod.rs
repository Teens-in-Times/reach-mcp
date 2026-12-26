use crate::{
    changes,
    error::{Code, Failure, Result},
};
use std::{borrow::Cow, path::Path};

mod recovery;
#[cfg(test)]
mod tests;

pub(super) use recovery::{MAX_RECOVERY_SNIPPET_BYTES, has_line_number_prefix};
use recovery::{
    find_closest_segment, format_ambiguous_contexts, push_utf8_bounded,
    strip_consecutive_line_numbers,
};
const EXACT_AMBIGUOUS_LINE_CAP: usize = 8;
const TRIMMED_AMBIGUOUS_LINE_CAP: usize = 5;

/// Strict allowlist of non-indentation-sensitive (brace/delimited) file extensions
/// permitted to use Tier-3 dedent unique matching.
/// Indentation-sensitive formats (`.py`, `.pyi`, `.yaml`, `.yml`, `Makefile`, `.mk`,
/// `.haml`, `.pug`, `.sass`, `.nim`, `.hs`, and unknown/no-extension files) are strictly forbidden.
pub(super) fn is_dedent_allowed_path(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "rs" | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "ts"
            | "tsx"
            | "mts"
            | "cts"
            | "go"
            | "java"
            | "kt"
            | "c"
            | "h"
            | "cc"
            | "cpp"
            | "hpp"
            | "cs"
            | "php"
            | "swift"
            | "scala"
            | "css"
            | "scss"
            | "less"
            | "json"
            | "jsonc"
            | "toml"
            | "html"
            | "htm"
            | "xml"
            | "svg"
            | "sql"
            | "ps1"
            | "psm1"
            | "sh"
            | "bash"
            | "proto"
            | "graphql"
    )
}

pub(super) fn push_bounded(out: &mut String, chunk: &str) -> Result<()> {
    if out.len().saturating_add(chunk.len()) > changes::MAX_FILE {
        return Err(Failure::invalid("Result exceeds 16 MiB"));
    }
    out.push_str(chunk);
    Ok(())
}

pub(super) fn adapt_crlf(s: &str, to_crlf: bool) -> Cow<'_, str> {
    if !to_crlf || !s.contains('\n') {
        return Cow::Borrowed(s);
    }
    if !s.contains('\r') {
        return Cow::Owned(s.replace('\n', "\r\n"));
    }
    let bytes = s.as_bytes();
    let has_bare_lf = bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\n' && (i == 0 || bytes[i - 1] != b'\r'));
    if !has_bare_lf {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' && (i == 0 || bytes[i - 1] != b'\r') {
            out.push_str(&s[start..i]);
            out.push_str("\r\n");
            start = i + 1;
        }
    }
    out.push_str(&s[start..]);
    Cow::Owned(out)
}

fn format_ambiguous_message(lines: &[usize], total: usize, cap: usize, suffix: &str) -> String {
    let shown: Vec<String> = lines.iter().take(cap).map(usize::to_string).collect();
    let more = if total > cap { ", ..." } else { "" };
    format!(
        "old_string occurs {total} times (lines {}{more}){suffix}",
        shown.join(", ")
    )
}

struct LineSpan<'a> {
    start: usize,
    body_end: usize,
    end: usize,
    body: &'a str,
}

fn split_line_spans(text: &str) -> Vec<LineSpan<'_>> {
    let mut lines = Vec::new();
    let mut offset = 0usize;
    for raw in text.split_inclusive('\n') {
        let end = offset + raw.len();
        let body = raw
            .strip_suffix("\r\n")
            .or_else(|| raw.strip_suffix('\n'))
            .unwrap_or(raw);
        lines.push(LineSpan {
            start: offset,
            body_end: offset + body.len(),
            end,
            body,
        });
        offset = end;
    }
    lines
}

fn leading_ws(s: &str) -> &str {
    let len = s.bytes().take_while(|&b| b == b' ' || b == b'\t').count();
    &s[..len]
}

fn common_ws_prefix<'a>(lines: impl Iterator<Item = &'a str>) -> &'a str {
    let mut common: Option<&'a str> = None;
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let ws = leading_ws(line);
        common = Some(match common {
            None => ws,
            Some(prev) => {
                let shared = prev
                    .bytes()
                    .zip(ws.bytes())
                    .take_while(|(a, b)| a == b)
                    .count();
                &prev[..shared]
            }
        });
    }
    common.unwrap_or("")
}

fn reindent_replacement(
    new_string: &str,
    target_indent: &str,
    file_crlf: bool,
    old_ends_nl: bool,
) -> String {
    if new_string.is_empty() {
        return String::new();
    }
    let eol = if file_crlf { "\r\n" } else { "\n" };
    let emit_trailing_nl = old_ends_nl;
    let body = new_string
        .strip_suffix("\r\n")
        .or_else(|| new_string.strip_suffix('\n'))
        .unwrap_or(new_string);
    let raw_lines: Vec<&str> = body
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let new_common = common_ws_prefix(raw_lines.iter().copied());
    let mut out = String::with_capacity(new_string.len() + target_indent.len() * raw_lines.len());
    for (idx, line) in raw_lines.iter().enumerate() {
        if idx > 0 {
            out.push_str(eol);
        }
        if !line.trim().is_empty() {
            let stripped = line.strip_prefix(new_common).unwrap_or(line);
            out.push_str(target_indent);
            out.push_str(stripped);
        }
    }
    if emit_trailing_nl {
        out.push_str(eol);
    }
    out
}

/// Trailing-whitespace-normalized fallback matching (ignoring trailing ASCII spaces and tabs only,
/// preserving leading indentation and newline semantics).
#[cfg(test)]
pub(super) fn try_trimmed_line_edit(
    text: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Option<Result<String>> {
    let lines = split_line_spans(text);
    try_trimmed_line_edit_with_spans(text, &lines, old_string, new_string, replace_all)
}

fn try_trimmed_line_edit_with_spans(
    text: &str,
    lines: &[LineSpan<'_>],
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Option<Result<String>> {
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
    let endings = crate::files::LineEndings::of(text);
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
        let mut recovery = if replace_all {
            "Trailing-whitespace normalization only permits a unique match (count == 1). Provide exact text for replace_all: true, or add surrounding context.".to_owned()
        } else {
            "Include more surrounding context for a unique match, or provide exact text with replace_all: true.".to_owned()
        };
        if (2..=5).contains(&hits.len()) {
            let ctx = format_ambiguous_contexts(
                text,
                &hit_lines,
                MAX_RECOVERY_SNIPPET_BYTES.saturating_sub(recovery.len() + 1),
            );
            if !ctx.is_empty() {
                recovery.push('\n');
                recovery.push_str(&ctx);
            }
        }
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

/// Tier-3 Brace-Language-Only Dedent Unique Match.
/// Only runs on allowlisted brace/delimited extensions when Tier-1 and Tier-2 found 0 hits,
/// requires >= 2 non-empty lines in `old_string`, and requires a strictly unique match (`count == 1`).
#[cfg(test)]
pub(super) fn try_dedent_unique_edit(
    path: &Path,
    text: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Option<Result<String>> {
    if !is_dedent_allowed_path(path) {
        return None;
    }
    let lines = split_line_spans(text);
    try_dedent_unique_edit_with_spans(path, text, &lines, old_string, new_string, replace_all)
}

fn try_dedent_unique_edit_with_spans(
    path: &Path,
    text: &str,
    lines: &[LineSpan<'_>],
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Option<Result<String>> {
    if !is_dedent_allowed_path(path) {
        return None;
    }
    let old_ends_nl = old_string.ends_with('\n');
    let old_body = old_string
        .strip_suffix("\r\n")
        .or_else(|| old_string.strip_suffix('\n'))
        .unwrap_or(old_string);
    let old_raw: Vec<&str> = old_body
        .split('\n')
        .map(|l| {
            l.strip_suffix('\r')
                .unwrap_or(l)
                .trim_end_matches([' ', '\t'])
        })
        .collect();
    let non_empty_count = old_raw.iter().filter(|l| !l.trim().is_empty()).count();
    if non_empty_count < 2 || old_raw.len() > lines.len() {
        return None;
    }
    let old_common = common_ws_prefix(old_raw.iter().copied());
    let old_dedented: Vec<&str> = old_raw
        .iter()
        .map(|l| {
            if l.trim().is_empty() {
                ""
            } else {
                l.strip_prefix(old_common).unwrap_or(l)
            }
        })
        .collect();

    let endings = crate::files::LineEndings::of(text);
    let file_crlf = endings.crlf > endings.lf;
    let k = old_dedented.len();
    let mut hits: Vec<(usize, usize, &str)> = Vec::new();
    let mut hit_lines: Vec<usize> = Vec::new();
    for i in 0..=(lines.len() - k) {
        let last = &lines[i + k - 1];
        if old_ends_nl && last.end == last.body_end {
            continue;
        }
        let target_common = common_ws_prefix((0..k).map(|j| lines[i + j].body));
        let ok = (0..k).all(|j| {
            let trimmed_end = lines[i + j].body.trim_end_matches([' ', '\t']);
            if trimmed_end.trim().is_empty() {
                old_dedented[j].is_empty()
            } else {
                trimmed_end
                    .strip_prefix(target_common)
                    .is_some_and(|stripped| stripped == old_dedented[j])
            }
        });
        if ok {
            let span_start = lines[i].start;
            let span_end = if old_ends_nl { last.end } else { last.body_end };
            hits.push((span_start, span_end, target_common));
            if hit_lines.len() < TRIMMED_AMBIGUOUS_LINE_CAP {
                hit_lines.push(i + 1);
            }
        }
    }
    if hits.is_empty() {
        return None;
    }
    if hits.len() > 1 {
        let mut recovery = if replace_all {
            "Dedent matching only permits a unique match (count == 1). Provide exact indentation for replace_all: true, or add surrounding context.".to_owned()
        } else {
            "Include more surrounding context for a unique match, or provide exact indentation."
                .to_owned()
        };
        if (2..=5).contains(&hits.len()) {
            let ctx = format_ambiguous_contexts(
                text,
                &hit_lines,
                MAX_RECOVERY_SNIPPET_BYTES.saturating_sub(recovery.len() + 1),
            );
            if !ctx.is_empty() {
                recovery.push('\n');
                recovery.push_str(&ctx);
            }
        }
        return Some(Err(Failure::new(
            Code::AmbiguousMatch,
            format_ambiguous_message(
                &hit_lines,
                hits.len(),
                TRIMMED_AMBIGUOUS_LINE_CAP,
                " (ignoring common indentation)",
            ),
            recovery,
        )));
    }
    let (s, e, target_indent) = hits[0];
    let replacement = reindent_replacement(new_string, target_indent, file_crlf, old_ends_nl);
    let result_len = text
        .len()
        .saturating_sub(e - s)
        .saturating_add(replacement.len());
    if result_len > changes::MAX_FILE {
        return Some(Err(Failure::invalid("Result exceeds 16 MiB")));
    }
    let mut out = String::with_capacity(result_len);
    out.push_str(&text[..s]);
    out.push_str(&replacement);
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
        let mut recovery = "Include unique context, or explicitly choose replace_all.".to_owned();
        if (2..=5).contains(&count) {
            let ctx = format_ambiguous_contexts(
                text,
                &lines,
                MAX_RECOVERY_SNIPPET_BYTES.saturating_sub(recovery.len() + 1),
            );
            if !ctx.is_empty() {
                recovery.push('\n');
                recovery.push_str(&ctx);
            }
        }
        return Some(Err(Failure::new(
            Code::AmbiguousMatch,
            format_ambiguous_message(&lines, count, EXACT_AMBIGUOUS_LINE_CAP, ""),
            recovery,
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

fn try_line_number_stripped_edit(
    text: &str,
    old_string: &str,
    adapted_new: &str,
    file_crlf: bool,
) -> Option<Result<String>> {
    if has_line_number_prefix(adapted_new) {
        return None;
    }
    let (first_num, stripped_raw) = strip_consecutive_line_numbers(old_string)?;
    if stripped_raw.trim().is_empty() {
        return None;
    }
    let target = adapt_crlf(&stripped_raw, file_crlf);
    let target_str = target.as_ref();
    let mut line_hits = text.match_indices(target_str).filter_map(|(pos, _)| {
        let at_start = pos == 0 || text.as_bytes()[pos - 1] == b'\n';
        let end_pos = pos + target_str.len();
        let at_end = target_str.ends_with('\n')
            || end_pos == text.len()
            || text.as_bytes()[end_pos] == b'\n'
            || text.as_bytes()[end_pos] == b'\r';
        (at_start && at_end).then_some(pos)
    });
    let first_pos = line_hits.next()?;
    if line_hits.next().is_some() {
        return None;
    }
    let matched_line = 1usize + memchr::memchr_iter(b'\n', &text.as_bytes()[..first_pos]).count();
    if matched_line.abs_diff(first_num) > 50 {
        return None;
    }
    let result_len = text
        .len()
        .saturating_sub(target_str.len())
        .saturating_add(adapted_new.len());
    if result_len > changes::MAX_FILE {
        return Some(Err(Failure::invalid("Result exceeds 16 MiB")));
    }
    let mut out = String::with_capacity(result_len);
    out.push_str(&text[..first_pos]);
    out.push_str(adapted_new);
    out.push_str(&text[first_pos + target_str.len()..]);
    Some(Ok(out))
}

pub(super) fn apply_single_edit(
    path: &Path,
    text: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
    before_bytes: &[u8],
) -> Result<(String, Option<&'static str>)> {
    if old_string.is_empty() {
        return Err(Failure::invalid("old_string must not be empty"));
    }

    let endings = crate::files::LineEndings::of(text);
    let file_crlf = endings.crlf > endings.lf;

    if file_crlf && let Some(res) = try_crlf_replace(text, old_string, new_string, replace_all) {
        return res.map(|s| (s, None));
    }

    let adapted_new = adapt_crlf(new_string, file_crlf);
    if let Some(res) = replace_exact(text, old_string, adapted_new.as_ref(), replace_all) {
        return res.map(|s| (s, None));
    }
    if !file_crlf
        && endings.crlf > 0
        && let Some(res) = try_crlf_replace(text, old_string, new_string, replace_all)
    {
        return res.map(|s| (s, None));
    }
    let line_spans = split_line_spans(text);
    if let Some(res) =
        try_trimmed_line_edit_with_spans(text, &line_spans, old_string, new_string, replace_all)
    {
        return res.map(|s| (s, None));
    }
    if let Some(res) = try_dedent_unique_edit_with_spans(
        path,
        text,
        &line_spans,
        old_string,
        new_string,
        replace_all,
    ) {
        return res.map(|s| (s, Some("dedent")));
    }
    if !replace_all
        && let Some(res) =
            try_line_number_stripped_edit(text, old_string, adapted_new.as_ref(), file_crlf)
    {
        return res.map(|s| (s, Some("line_number_stripped")));
    }

    let full_sha = crate::util::hash(before_bytes);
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

#[cfg(test)]
mod r1_fix_e_tests {
    use super::*;

    #[test]
    fn line_number_stripped_requires_line_boundaries() {
        let text = "let helper_foo_bar = 1;\n";
        assert!(try_line_number_stripped_edit(text, "1: foo", "baz", false).is_none());
        let exact_line = "foo\nother\n";
        let res = try_line_number_stripped_edit(exact_line, "1: foo", "baz", false)
            .expect("should match full line")
            .expect("should succeed");
        assert_eq!(res, "baz\nother\n");
        let after_substr = "let helper_foo = 1;\nfoo\n";
        let res2 = try_line_number_stripped_edit(after_substr, "2: foo", "bar", false)
            .expect("should skip line 1 substring hit and match line 2")
            .expect("should succeed");
        assert_eq!(res2, "let helper_foo = 1;\nbar\n");
    }

    #[test]
    fn line_number_stripped_rejects_pipe_and_gt_new_string() {
        let text = "alpha\nbeta\n";
        assert!(
            try_line_number_stripped_edit(
                text,
                "1 | alpha\n2 | beta",
                "1 | ALPHA\n2 | BETA",
                false
            )
            .is_none()
        );
        assert!(
            try_line_number_stripped_edit(
                text,
                "> 1: alpha\n> 2: beta",
                "> 1: ALPHA\n> 2: BETA",
                false
            )
            .is_none()
        );
    }
}
