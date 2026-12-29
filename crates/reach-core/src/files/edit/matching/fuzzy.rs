//! Tier-2 trailing-whitespace-normalized matching and Tier-3 brace-language dedent matching.
//!
//! Both tiers require pre-split [`LineSpan`] slices from `spans` and are only invoked after the
//! Tier-1 SIMD exact-match fast path in `exact` finds no match.

use super::{
    recovery::{MAX_RECOVERY_SNIPPET_BYTES, format_ambiguous_contexts_with_spans},
    spans::{
        LineSpan, adapt_crlf, common_ws_prefix, format_ambiguous_message, reindent_replacement,
        splice_bounded, split_trimmed_lines,
    },
};
use crate::error::{Code, Failure, Result};
use std::path::Path;

#[cfg(test)]
use super::spans::split_line_spans;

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

pub(super) fn try_trimmed_line_edit_with_spans(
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

pub(super) fn try_dedent_unique_edit_with_spans(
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
