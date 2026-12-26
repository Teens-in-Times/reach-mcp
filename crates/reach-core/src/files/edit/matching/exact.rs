//! Tier-1 SIMD exact-match fast path and line-number-prefix self-heal.
//!
//! All `memchr::memmem` and `memchr::memchr_iter` cursor arithmetic is encapsulated inside
//! [`ExactMatcher`], avoiding any `Vec<LineSpan>` allocation on exact matches and ambiguity
//! reporting.

use super::{
    recovery::{
        MAX_RECOVERY_SNIPPET_BYTES, format_ambiguous_contexts, has_line_number_prefix,
        strip_consecutive_line_numbers,
    },
    spans::{adapt_crlf, format_ambiguous_message, push_bounded, splice_bounded},
};
use crate::{
    changes,
    error::{Code, Failure, Result},
};
use memchr::{memchr_iter, memmem::Finder};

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

pub(super) fn replace_exact(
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

pub(super) fn try_crlf_replace(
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

pub(super) fn try_line_number_stripped_edit(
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
