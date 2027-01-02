//! Single-hunk matching pipeline: Tier-1 SIMD `memchr::memmem` exact matcher, line-span CRLF/LF
//! adaptation, and Tier-2/Tier-3 whitespace/dedent fuzzy matching.

use super::recovery::{
    MAX_RECOVERY_SNIPPET_BYTES, find_closest_segment_with_spans, format_ambiguous_contexts,
    format_ambiguous_contexts_with_spans, has_line_number_prefix, push_utf8_bounded,
    strip_consecutive_line_numbers,
};
use crate::{
    changes,
    error::{Code, Failure, Result},
};
use memchr::{memchr_iter, memmem::Finder};
use std::{borrow::Cow, path::Path};

const SCOPED_EDIT_DRIFT_SLACK_LINES: usize = 25;

#[allow(clippy::too_many_arguments)]
pub(in crate::files::edit) fn apply_scoped_single_edit(
    path: &Path,
    text: &str,
    old_string: &str,
    new_string: &str,
    start_line: usize,
    end_line: usize,
    replace_all: bool,
    before_bytes: &[u8],
) -> Result<(String, Option<&'static str>)> {
    if old_string.is_empty() {
        return Err(Failure::invalid("old_string must not be empty"));
    }
    if start_line == 0 || end_line < start_line {
        return Err(Failure::invalid(
            "Invalid line range: require 1 <= start_line <= end_line",
        ));
    }
    let (line_spans, _, _) = collect_raw_line_spans(text);
    if !line_spans.is_empty() {
        let total = line_spans.len();
        if start_line <= total && end_line <= total {
            let ws_byte = line_spans[start_line - 1].start;
            let we_byte = line_spans[end_line - 1].end;
            if let Ok((replaced, mb)) = apply_single_edit(
                path,
                &text[ws_byte..we_byte],
                old_string,
                new_string,
                replace_all,
                before_bytes,
            ) {
                let mut out = String::with_capacity(
                    text.len()
                        .saturating_sub(we_byte - ws_byte)
                        .saturating_add(replaced.len()),
                );
                out.push_str(&text[..ws_byte]);
                out.push_str(&replaced);
                out.push_str(&text[we_byte..]);
                return Ok((out, mb));
            }
        }
        let slack_s = start_line
            .saturating_sub(SCOPED_EDIT_DRIFT_SLACK_LINES)
            .max(1)
            .min(total);
        let slack_e = end_line
            .saturating_add(SCOPED_EDIT_DRIFT_SLACK_LINES)
            .min(total);
        if slack_s <= slack_e && (slack_s, slack_e) != (start_line, end_line) {
            let ws_byte = line_spans[slack_s - 1].start;
            let we_byte = line_spans[slack_e - 1].end;
            if let Ok((replaced, mb)) = apply_single_edit(
                path,
                &text[ws_byte..we_byte],
                old_string,
                new_string,
                replace_all,
                before_bytes,
            ) {
                let mut out = String::with_capacity(
                    text.len()
                        .saturating_sub(we_byte - ws_byte)
                        .saturating_add(replaced.len()),
                );
                out.push_str(&text[..ws_byte]);
                out.push_str(&replaced);
                out.push_str(&text[we_byte..]);
                return Ok((out, mb));
            }
        }
    }
    match apply_single_edit(
        path,
        text,
        old_string,
        new_string,
        replace_all,
        before_bytes,
    ) {
        Err(err) => Err(err),
        Ok(_) => Err(Failure::new(
            Code::Conflict,
            format!(
                "old_string was not found within or near requested line range {start_line}..={end_line}"
            ),
            "Re-read the target region or omit `start_line`/`end_line` to match across the full file.",
        )),
    }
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
    if let Some(res) = try_trimmed_line_edit_with_spans(
        text,
        &line_spans,
        file_crlf,
        old_string,
        new_string,
        replace_all,
    ) {
        return res.map(|s| (s, None));
    }
    if let Some(res) = try_dedent_unique_edit_with_spans(
        path,
        text,
        &line_spans,
        file_crlf,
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
    let closest = find_closest_segment_with_spans(text, &line_spans, old_string, snippet_budget);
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

pub(super) struct LineSpan<'a> {
    pub(super) start: usize,
    pub(super) body_end: usize,
    pub(super) end: usize,
    pub(super) body: &'a str,
}

/// Raw byte span and newline flags for line-range edits.
pub(super) struct RawLineSpan {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) has_nl: bool,
    pub(super) is_crlf: bool,
}

pub(super) fn collect_raw_line_spans(text: &str) -> (Vec<RawLineSpan>, usize, usize) {
    let mut line_spans = Vec::new();
    let mut offset = 0usize;
    let mut crlf_count = 0usize;
    let mut lf_count = 0usize;
    for raw in text.split_inclusive('\n') {
        let end = offset + raw.len();
        let has_nl = raw.ends_with('\n');
        let is_crlf = raw.ends_with("\r\n");
        if is_crlf {
            crlf_count += 1;
        } else if has_nl {
            lf_count += 1;
        }
        line_spans.push(RawLineSpan {
            start: offset,
            end,
            has_nl,
            is_crlf,
        });
        offset = end;
    }
    (line_spans, crlf_count, lf_count)
}

pub(super) fn split_line_spans(text: &str) -> Vec<LineSpan<'_>> {
    let mut lines = Vec::new();
    let mut offset = 0usize;
    for raw in text.split_inclusive('\n') {
        let end = offset + raw.len();
        let body = strip_trailing_eol(raw);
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

pub(super) fn strip_trailing_eol(s: &str) -> &str {
    s.strip_suffix("\r\n")
        .or_else(|| s.strip_suffix('\n'))
        .unwrap_or(s)
}

fn split_trimmed_lines(s: &str) -> Vec<&str> {
    strip_trailing_eol(s)
        .split('\n')
        .map(|l| {
            l.strip_suffix('\r')
                .unwrap_or(l)
                .trim_end_matches([' ', '\t'])
        })
        .collect()
}

fn push_bounded(out: &mut String, chunk: &str) -> Result<()> {
    if out.len().saturating_add(chunk.len()) > changes::MAX_FILE {
        return Err(Failure::invalid("Result exceeds 16 MiB"));
    }
    out.push_str(chunk);
    Ok(())
}

fn splice_bounded(text: &str, start: usize, end: usize, replacement: &str) -> Result<String> {
    let result_len = text
        .len()
        .saturating_sub(end.saturating_sub(start))
        .saturating_add(replacement.len());
    if result_len > changes::MAX_FILE {
        return Err(Failure::invalid("Result exceeds 16 MiB"));
    }
    let mut out = String::with_capacity(result_len);
    out.push_str(&text[..start]);
    out.push_str(replacement);
    out.push_str(&text[end..]);
    Ok(out)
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

pub(super) fn leading_ws(s: &str) -> &str {
    let len = s.bytes().take_while(|&b| b == b' ' || b == b'\t').count();
    &s[..len]
}

pub(super) fn common_ws_prefix<'a>(lines: impl Iterator<Item = &'a str>) -> &'a str {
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
    let body = strip_trailing_eol(new_string);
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
    if old_ends_nl {
        out.push_str(eol);
    }
    out
}

const EXACT_AMBIGUOUS_LINE_CAP: usize = 8;
const MAX_LINE_NUMBER_DRIFT: usize = 50;

/// Encapsulated SIMD `memmem` exact matcher operating directly on UTF-8 byte slices.
struct ExactMatcher<'a> {
    target: &'a str,
    finder: Finder<'a>,
}

impl<'a> ExactMatcher<'a> {
    fn new(target: &'a str) -> Self {
        Self {
            target,
            finder: Finder::new(target.as_bytes()),
        }
    }

    fn find_first(&self, text: &str) -> Option<usize> {
        self.finder.find(text.as_bytes())
    }

    fn replace_all(&self, text: &str, replacement: &str) -> Option<Result<String>> {
        let mut iter = self.finder.find_iter(text.as_bytes());
        let first_pos = iter.next()?;
        let mut out = String::with_capacity(text.len().min(changes::MAX_FILE));
        if let Err(err) = push_bounded(&mut out, &text[..first_pos]) {
            return Some(Err(err));
        }
        if let Err(err) = push_bounded(&mut out, replacement) {
            return Some(Err(err));
        }
        let mut last = first_pos + self.target.len();
        for pos in iter {
            if let Err(err) = push_bounded(&mut out, &text[last..pos]) {
                return Some(Err(err));
            }
            if let Err(err) = push_bounded(&mut out, replacement) {
                return Some(Err(err));
            }
            last = pos + self.target.len();
        }
        if let Err(err) = push_bounded(&mut out, &text[last..]) {
            return Some(Err(err));
        }
        Some(Ok(out))
    }

    fn replace_unique(&self, text: &str, replacement: &str) -> Option<Result<String>> {
        let first_pos = self.find_first(text)?;
        let bytes = text.as_bytes();
        let first_char_len = self.target.chars().next().map_or(1, char::len_utf8);
        let next_start = first_pos + first_char_len;
        if next_start <= bytes.len()
            && let Some(second_rel) = self.finder.find(&bytes[next_start..])
        {
            let mut line_num = 1usize + memchr_iter(b'\n', &bytes[..first_pos]).count();
            let mut last_byte = first_pos;
            let mut lines = vec![line_num];
            let mut count = 1usize;
            let mut pos = next_start + second_rel;
            loop {
                count += 1;
                if lines.len() < EXACT_AMBIGUOUS_LINE_CAP {
                    line_num += memchr_iter(b'\n', &bytes[last_byte..pos]).count();
                    last_byte = pos;
                    lines.push(line_num);
                }
                let search_from = pos + first_char_len;
                if search_from > bytes.len() {
                    break;
                }
                let Some(rel) = self.finder.find(&bytes[search_from..]) else {
                    break;
                };
                pos = search_from + rel;
            }
            let mut recovery =
                "Include unique context, or explicitly choose replace_all.".to_owned();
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
        Some(splice_bounded(
            text,
            first_pos,
            first_pos + self.target.len(),
            replacement,
        ))
    }

    fn replace_unique_at_line_boundaries(
        &self,
        text: &str,
        replacement: &str,
        expected_first_line: usize,
    ) -> Option<Result<String>> {
        let bytes = text.as_bytes();
        let target_len = self.target.len();
        let target_ends_nl = self.target.ends_with('\n');
        let mut line_hits = self.finder.find_iter(bytes).filter(|&pos| {
            let at_start = pos == 0 || bytes[pos - 1] == b'\n';
            let end_pos = pos + target_len;
            let at_end = target_ends_nl
                || end_pos == bytes.len()
                || bytes[end_pos] == b'\n'
                || bytes[end_pos] == b'\r';
            at_start && at_end
        });
        let first_pos = line_hits.next()?;
        if line_hits.next().is_some() {
            return None;
        }
        let matched_line = 1usize + memchr_iter(b'\n', &bytes[..first_pos]).count();
        if matched_line.abs_diff(expected_first_line) > MAX_LINE_NUMBER_DRIFT {
            return None;
        }
        Some(splice_bounded(
            text,
            first_pos,
            first_pos + target_len,
            replacement,
        ))
    }
}

fn replace_exact(
    text: &str,
    target: &str,
    replacement: &str,
    replace_all: bool,
) -> Option<Result<String>> {
    let matcher = ExactMatcher::new(target);
    if replace_all {
        matcher.replace_all(text, replacement)
    } else {
        matcher.replace_unique(text, replacement)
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
    let matcher = ExactMatcher::new(target.as_ref());
    matcher.replace_unique_at_line_boundaries(text, adapted_new, first_num)
}

const TRIMMED_AMBIGUOUS_LINE_CAP: usize = 5;

/// Derive CRLF preference directly from pre-split `LineSpan` slices without rescanning `text`.
#[cfg(test)]
#[inline]
fn spans_prefer_crlf(lines: &[LineSpan<'_>]) -> bool {
    let mut crlf = 0usize;
    let mut lf = 0usize;
    for sp in lines {
        match sp.end.saturating_sub(sp.body_end) {
            2 => crlf += 1,
            1 => lf += 1,
            _ => {}
        }
    }
    crlf > lf
}

/// Strict allowlist of non-indentation-sensitive (brace/delimited) file extensions
/// permitted to use Tier-3 dedent unique matching.
/// Indentation-sensitive formats (`.py`, `.pyi`, `.yaml`, `.yml`, `Makefile`, `.mk`,
/// `.haml`, `.pug`, `.sass`, `.nim`, `.hs`, and unknown/no-extension files) are strictly forbidden.
pub(in super::super) fn is_dedent_allowed_path(path: &Path) -> bool {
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

fn ambiguous_fuzzy_error(
    lines: &[LineSpan<'_>],
    hit_lines: &[usize],
    hit_count: usize,
    base_recovery: &str,
    suffix: &str,
) -> Failure {
    let mut recovery = base_recovery.to_owned();
    if (2..=TRIMMED_AMBIGUOUS_LINE_CAP).contains(&hit_count) {
        let ctx = format_ambiguous_contexts_with_spans(
            lines,
            hit_lines,
            MAX_RECOVERY_SNIPPET_BYTES.saturating_sub(recovery.len() + 1),
        );
        if !ctx.is_empty() {
            recovery.push('\n');
            recovery.push_str(&ctx);
        }
    }
    Failure::new(
        Code::AmbiguousMatch,
        format_ambiguous_message(hit_lines, hit_count, TRIMMED_AMBIGUOUS_LINE_CAP, suffix),
        recovery,
    )
}

/// Trailing-whitespace-normalized fallback matching (ignoring trailing ASCII spaces and tabs only,
/// preserving leading indentation and newline semantics).
#[cfg(test)]
pub(in super::super) fn try_trimmed_line_edit(
    text: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Option<Result<String>> {
    let lines = split_line_spans(text);
    let file_crlf = spans_prefer_crlf(&lines);
    try_trimmed_line_edit_with_spans(text, &lines, file_crlf, old_string, new_string, replace_all)
}

fn try_trimmed_line_edit_with_spans(
    text: &str,
    lines: &[LineSpan<'_>],
    file_crlf: bool,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Option<Result<String>> {
    let old_ends_nl = old_string.ends_with('\n');
    let old_lines = split_trimmed_lines(old_string);
    if old_lines.is_empty() || old_lines.len() > lines.len() {
        return None;
    }
    let (probe_idx, probe_line) = old_lines
        .iter()
        .enumerate()
        .find(|(_, l)| !l.trim().is_empty())?;
    let k = old_lines.len();
    let mut first_hit: Option<(usize, usize)> = None;
    let mut hit_count = 0usize;
    let mut hit_lines = [0usize; TRIMMED_AMBIGUOUS_LINE_CAP];
    for i in 0..=(lines.len() - k) {
        if lines[i + probe_idx].body.trim_end_matches([' ', '\t']) != *probe_line {
            continue;
        }
        let last = &lines[i + k - 1];
        if old_ends_nl && last.end == last.body_end {
            continue;
        }
        let ok = (0..k).all(|j| {
            j == probe_idx || lines[i + j].body.trim_end_matches([' ', '\t']) == old_lines[j]
        });
        if ok {
            if hit_count == 0 {
                let span_end = if old_ends_nl { last.end } else { last.body_end };
                first_hit = Some((lines[i].start, span_end));
            }
            if hit_count < TRIMMED_AMBIGUOUS_LINE_CAP {
                hit_lines[hit_count] = i + 1;
            }
            hit_count += 1;
        }
    }
    let (s, e) = first_hit?;
    if hit_count > 1 {
        let base = if replace_all {
            "Trailing-whitespace normalization only permits a unique match (count == 1). Provide exact text for replace_all: true, or add surrounding context."
        } else {
            "Include more surrounding context for a unique match, or provide exact text with replace_all: true."
        };
        let shown = hit_count.min(TRIMMED_AMBIGUOUS_LINE_CAP);
        return Some(Err(ambiguous_fuzzy_error(
            lines,
            &hit_lines[..shown],
            hit_count,
            base,
            " (ignoring trailing whitespace)",
        )));
    }
    let replacement = adapt_crlf(new_string, file_crlf);
    Some(splice_bounded(text, s, e, replacement.as_ref()))
}

/// Tier-3 Brace-Language-Only Dedent Unique Match.
/// Only runs on allowlisted brace/delimited extensions when Tier-1 and Tier-2 found 0 hits,
/// requires >= 2 non-empty lines in `old_string`, and requires a strictly unique match (`count == 1`).
#[cfg(test)]
pub(in super::super) fn try_dedent_unique_edit(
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
    let file_crlf = spans_prefer_crlf(&lines);
    try_dedent_unique_edit_with_spans(
        path,
        text,
        &lines,
        file_crlf,
        old_string,
        new_string,
        replace_all,
    )
}

fn try_dedent_unique_edit_with_spans(
    path: &Path,
    text: &str,
    lines: &[LineSpan<'_>],
    file_crlf: bool,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Option<Result<String>> {
    if !is_dedent_allowed_path(path) {
        return None;
    }
    let old_ends_nl = old_string.ends_with('\n');
    let old_raw = split_trimmed_lines(old_string);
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
    let (probe_idx, probe_trimmed) = old_dedented.iter().enumerate().find_map(|(idx, l)| {
        let t = l.trim();
        (!t.is_empty()).then_some((idx, t))
    })?;

    let k = old_dedented.len();
    let mut first_hit: Option<(usize, usize, &str)> = None;
    let mut hit_count = 0usize;
    let mut hit_lines = [0usize; TRIMMED_AMBIGUOUS_LINE_CAP];
    for i in 0..=(lines.len() - k) {
        if lines[i + probe_idx].body.trim() != probe_trimmed {
            continue;
        }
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
            if hit_count == 0 {
                let span_end = if old_ends_nl { last.end } else { last.body_end };
                first_hit = Some((lines[i].start, span_end, target_common));
            }
            if hit_count < TRIMMED_AMBIGUOUS_LINE_CAP {
                hit_lines[hit_count] = i + 1;
            }
            hit_count += 1;
        }
    }
    let (s, e, target_indent) = first_hit?;
    if hit_count > 1 {
        let base = if replace_all {
            "Dedent matching only permits a unique match (count == 1). Provide exact indentation for replace_all: true, or add surrounding context."
        } else {
            "Include more surrounding context for a unique match, or provide exact indentation."
        };
        let shown = hit_count.min(TRIMMED_AMBIGUOUS_LINE_CAP);
        return Some(Err(ambiguous_fuzzy_error(
            lines,
            &hit_lines[..shown],
            hit_count,
            base,
            " (ignoring common indentation)",
        )));
    }
    let replacement = reindent_replacement(new_string, target_indent, file_crlf, old_ends_nl);
    Some(splice_bounded(text, s, e, &replacement))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_matcher_reports_ambiguous_lines_with_overlap() {
        let text = "aa\naa\naa\n";
        let err = replace_exact(text, "aa", "bb", false)
            .expect("should detect exact match")
            .unwrap_err();
        assert_eq!(err.code, Code::AmbiguousMatch);
        assert!(err.message.contains("3 times (lines 1, 2, 3)"));

        let overlap = "aaa\n";
        let overlap_err = replace_exact(overlap, "aa", "bb", false)
            .expect("should detect overlapping match")
            .unwrap_err();
        assert_eq!(overlap_err.code, Code::AmbiguousMatch);
        assert!(overlap_err.message.contains("2 times (lines 1, 1)"));
    }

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
