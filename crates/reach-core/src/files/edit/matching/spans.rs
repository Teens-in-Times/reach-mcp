//! Line-span splitting, newline adaptation, indentation utilities, and bounded string builders.
//!
//! Used by Tier-2/Tier-3 fuzzy matching and line-range edits; the Tier-1 exact fast path in
//! `exact` avoids calling `split_line_spans` altogether.

use crate::{
    changes,
    error::{Failure, Result},
};
use std::borrow::Cow;

pub(super) struct LineSpan<'a> {
    pub(super) start: usize,
    pub(super) body_end: usize,
    pub(super) end: usize,
    pub(super) body: &'a str,
}

/// Raw byte span and newline flags for line-range edits.
pub(in super::super) struct RawLineSpan {
    pub(in super::super) start: usize,
    pub(in super::super) end: usize,
    pub(in super::super) has_nl: bool,
    pub(in super::super) is_crlf: bool,
}

pub(in super::super) fn collect_raw_line_spans(text: &str) -> (Vec<RawLineSpan>, usize, usize) {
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

pub(super) fn split_trimmed_lines(s: &str) -> Vec<&str> {
    strip_trailing_eol(s)
        .split('\n')
        .map(|l| {
            l.strip_suffix('\r')
                .unwrap_or(l)
                .trim_end_matches([' ', '\t'])
        })
        .collect()
}

pub(super) fn push_bounded(out: &mut String, chunk: &str) -> Result<()> {
    if out.len().saturating_add(chunk.len()) > changes::MAX_FILE {
        return Err(Failure::invalid("Result exceeds 16 MiB"));
    }
    out.push_str(chunk);
    Ok(())
}

pub(super) fn splice_bounded(
    text: &str,
    start: usize,
    end: usize,
    replacement: &str,
) -> Result<String> {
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

pub(in super::super) fn adapt_crlf(s: &str, to_crlf: bool) -> Cow<'_, str> {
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

pub(super) fn format_ambiguous_message(
    lines: &[usize],
    total: usize,
    cap: usize,
    suffix: &str,
) -> String {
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

pub(super) fn reindent_replacement(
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
