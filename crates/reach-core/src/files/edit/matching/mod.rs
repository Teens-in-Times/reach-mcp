//! Single-hunk matching pipeline facade.
//!
//! ## Module Responsibility Map
//! - `exact`: Tier-1 SIMD `memchr::memmem` exact matcher (`ExactMatcher`) and line-number-prefix
//!   self-heal without allocating `Vec<LineSpan>`.
//! - `spans`: Line-span splitting, CRLF/LF adaptation, indentation helpers, and bounded splicing.
//! - `fuzzy`: Tier-2 trailing-whitespace-normalized and Tier-3 brace-language dedent matching.
//! - `recovery`: Anchor-indexed `ClosestSegment` scanner (`AnchorWindowScanner`), line-number
//!   prefix parsing, and bounded UTF-8 recovery context rendering (`<= 2,400 B`).

mod exact;
mod fuzzy;
mod recovery;
mod spans;
#[cfg(test)]
mod tests;

use crate::{
    changes,
    error::{Code, Failure, Result},
};
use std::path::Path;

use exact::{replace_exact, try_crlf_replace, try_line_number_stripped_edit};
use fuzzy::{try_dedent_unique_edit_with_spans, try_trimmed_line_edit_with_spans};
use recovery::{find_closest_segment_with_spans, push_utf8_bounded};
use spans::split_line_spans;

#[cfg(test)]
pub(super) use fuzzy::is_dedent_allowed_path;
#[cfg(test)]
pub(super) use fuzzy::{try_dedent_unique_edit, try_trimmed_line_edit};
pub(super) use recovery::{MAX_RECOVERY_SNIPPET_BYTES, has_line_number_prefix};
pub(super) use spans::{adapt_crlf, collect_raw_line_spans};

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
