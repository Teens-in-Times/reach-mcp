//! Edit-failure recovery: line-number-prefix detection/stripping, anchor-indexed
//! `ClosestSegment` scanning, and bounded UTF-8 context rendering (`<= 2,400 B`).

use crate::util::truncate_chars_cow;
use memchr::{memchr_iter, memmem::Finder};

pub(in super::super) const MAX_RECOVERY_SNIPPET_BYTES: usize = 2400;
const ANCHOR_SCAN_MIN_BYTES: usize = 64 * 1024;
const MAX_ANCHOR_TOKENS: usize = 4;
const MAX_ANCHOR_HITS_PER_TOKEN: usize = 64;

fn strip_single_line_prefix(line: &str) -> Option<(usize, &str, bool)> {
    let trimmed = line.trim_start();
    // Format A: `>   12 | content` or `    12 | content` (error_context style)
    let after_gt = trimmed.strip_prefix('>').map_or(trimmed, str::trim_start);
    let digits = after_gt.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let num = after_gt[..digits].parse::<usize>().ok()?;
    if num == 0 {
        return None;
    }
    let after_num = &after_gt[digits..];
    let (rest, is_pipe) = if let Some(r) = after_num.strip_prefix(':') {
        (r, false)
    } else {
        let r = after_num.strip_prefix(" |")?;
        (r, true)
    };
    if let Some(body) = rest.strip_prefix(' ') {
        Some((num, body, is_pipe))
    } else if rest.is_empty() {
        Some((num, "", is_pipe))
    } else {
        None
    }
}

/// If every line of `s` carries a strictly consecutive 1-based line-number prefix
/// (`N: ...` or `N | ...`), return `(first_line_number, stripped_text)`.
pub(super) fn strip_consecutive_line_numbers(s: &str) -> Option<(usize, String)> {
    let trailing_eol = if s.ends_with("\r\n") {
        "\r\n"
    } else if s.ends_with('\n') {
        "\n"
    } else {
        ""
    };
    let body = s.strip_suffix(trailing_eol).unwrap_or(s);
    if body.is_empty() {
        return None;
    }
    let mut first_num: Option<usize> = None;
    let mut expected: Option<usize> = None;
    let mut stripped_lines: Vec<&str> = Vec::new();
    for raw in body.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let (num, content, _) = strip_single_line_prefix(line)?;
        match first_num {
            None => {
                first_num = Some(num);
                expected = num.checked_add(1);
            }
            Some(_) => {
                if expected != Some(num) {
                    return None;
                }
                expected = num.checked_add(1);
            }
        }
        stripped_lines.push(content);
    }
    let first = first_num?;
    let mut out = stripped_lines.join("\n");
    if !trailing_eol.is_empty() {
        out.push('\n');
    }
    Some((first, out))
}

pub(in super::super) fn has_line_number_prefix(s: &str) -> bool {
    let mut lines = s.lines();
    let Some(first) = lines.next() else {
        return false;
    };
    let Some((n1, first_body, is_pipe)) = strip_single_line_prefix(first) else {
        return false;
    };
    if let Some(second) = lines.next() {
        let Some(expected) = n1.checked_add(1) else {
            return false;
        };
        return strip_single_line_prefix(second).map(|(n2, _, _)| n2) == Some(expected);
    }
    // Single indented `  80: http` is likely YAML/config, not a Read line prefix (unless `>` or ` |`).
    let trimmed = first.trim_start();
    let indented_colon = trimmed.len() != first.len() && !trimmed.starts_with('>') && !is_pipe;
    !indented_colon && !first_body.is_empty()
}

pub(super) struct ClosestSegment {
    pub(super) best_line: usize,
    pub(super) start_line: usize,
    pub(super) end_line: usize,
    pub(super) snippet: String,
}

pub(super) fn push_utf8_bounded(buf: &mut String, s: &str, max_bytes: usize) {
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

/// Anchor-indexed candidate window scanner for sublinear `ClosestSegment` recovery on large files.
///
/// On files `> 64 KiB`, selects the longest ASCII identifier tokens from `old_string`, scans raw
/// UTF-8 bytes with SIMD `memchr::memmem::Finder`, expands hit lines to `±window * 2`, and scores
/// only merged candidate intervals before falling back to a full scan when zero anchors match.
struct AnchorWindowScanner<'a> {
    text: &'a str,
    needle_lines: Vec<&'a str>,
    first_tokens: Vec<&'a str>,
    all_tokens: Vec<&'a str>,
    anchors: Vec<&'a str>,
    window: usize,
}

impl<'a> AnchorWindowScanner<'a> {
    fn new(text: &'a str, old_string: &'a str) -> Option<Self> {
        let needle_lines: Vec<&'a str> = old_string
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
        let mut anchors: Vec<&'a str> = all_tokens
            .iter()
            .copied()
            .filter(|t| t.len() >= 4)
            .collect();
        anchors.sort_by_key(|t| std::cmp::Reverse(t.len()));
        let window = needle_lines.len().clamp(1, 12);
        Some(Self {
            text,
            needle_lines,
            first_tokens,
            all_tokens,
            anchors,
            window,
        })
    }

    fn candidate_ranges(&self, file_line_count: usize) -> Option<Vec<(usize, usize)>> {
        if self.text.len() <= ANCHOR_SCAN_MIN_BYTES || self.anchors.is_empty() {
            return None;
        }
        let bytes = self.text.as_bytes();
        let mut hit_offsets = Vec::new();
        let mut accepted_anchors = 0usize;
        let mut token_hits = Vec::with_capacity(MAX_ANCHOR_HITS_PER_TOKEN + 1);
        for anchor in &self.anchors {
            token_hits.clear();
            let finder = Finder::new(anchor.as_bytes());
            for pos in finder.find_iter(bytes).take(MAX_ANCHOR_HITS_PER_TOKEN + 1) {
                token_hits.push(pos);
            }
            // Skip non-selective high-frequency tokens (> 64 hits) instead of truncating to their
            // top-of-file occurrences, which would blind `ClosestSegment` to matches near EOF.
            if !token_hits.is_empty() && token_hits.len() <= MAX_ANCHOR_HITS_PER_TOKEN {
                hit_offsets.extend_from_slice(&token_hits);
                accepted_anchors += 1;
                if accepted_anchors >= MAX_ANCHOR_TOKENS {
                    break;
                }
            }
        }
        if hit_offsets.is_empty() {
            return None;
        }
        hit_offsets.sort_unstable();
        hit_offsets.dedup();
        let radius = self.window.saturating_mul(2);
        let mut raw_ranges: Vec<(usize, usize)> = Vec::with_capacity(hit_offsets.len());
        let mut cursor = 0usize;
        let mut line_idx = 0usize;
        for offset in hit_offsets {
            line_idx += memchr_iter(b'\n', &bytes[cursor..offset]).count();
            cursor = offset;
            let start = line_idx.saturating_sub(radius);
            let end = line_idx.saturating_add(radius).min(file_line_count);
            if let Some(last) = raw_ranges.last_mut()
                && start <= last.1
            {
                last.1 = last.1.max(end);
            } else {
                raw_ranges.push((start, end));
            }
        }
        Some(raw_ranges)
    }

    fn score_window(&self, file_lines: &[&str], start_line: usize) -> usize {
        let mut score = 0usize;
        let end = (start_line + self.window).min(file_lines.len());
        let slice = &file_lines[start_line..end];
        let first_needle = self.needle_lines[0];
        for fl in slice {
            let t = fl.trim();
            if t.is_empty() {
                continue;
            }
            if self.needle_lines.contains(&t) {
                score += 4;
            } else if first_needle.len() >= 8
                && (t.contains(first_needle) || first_needle.contains(t))
            {
                score += 2;
            }
        }
        let anchor = file_lines[start_line].trim();
        if anchor == first_needle {
            score += 6;
        } else if !self.first_tokens.is_empty() {
            let hits = self
                .first_tokens
                .iter()
                .filter(|w| anchor.contains(**w))
                .count();
            if hits > 0 && hits * 2 >= self.first_tokens.len() {
                score += hits * 2;
            }
        }
        if !self.all_tokens.is_empty() {
            let tok_hits = self
                .all_tokens
                .iter()
                .filter(|tok| slice.iter().any(|fl| fl.contains(**tok)))
                .count();
            if tok_hits >= 2
                || (tok_hits == 1 && self.all_tokens.len() == 1 && self.all_tokens[0].len() >= 4)
            {
                score += tok_hits;
            }
        }
        score
    }

    fn find_best_line(&self, file_lines: &[&str]) -> Option<usize> {
        let mut best_line = 0usize;
        let mut best_score = 0usize;
        let ranges = self
            .candidate_ranges(file_lines.len())
            .unwrap_or_else(|| vec![(0, file_lines.len())]);
        for (start, end) in ranges {
            for i in start..end {
                let score = self.score_window(file_lines, i);
                if score > best_score {
                    best_score = score;
                    best_line = i;
                }
            }
        }
        (best_score >= 2).then_some(best_line)
    }

    fn build_snippet(
        file_lines: &[&str],
        best_line: usize,
        needle_line_count: usize,
        max_snippet_bytes: usize,
    ) -> ClosestSegment {
        let start = best_line.saturating_sub(3);
        let end = (best_line + needle_line_count + 4).min(file_lines.len());
        let mut snippet = String::new();
        let mut last_line_no = start + 1;
        for (idx, line) in file_lines[start..end].iter().enumerate() {
            let line_no = start + idx + 1;
            let (shown, _) = truncate_chars_cow(line.trim_end_matches('\r'), 160);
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
        ClosestSegment {
            best_line,
            start_line: start + 1,
            end_line: last_line_no,
            snippet,
        }
    }
}

pub(super) fn find_closest_segment(
    text: &str,
    old_string: &str,
    max_snippet_bytes: usize,
) -> Option<ClosestSegment> {
    let file_lines: Vec<&str> = text.lines().collect();
    if file_lines.is_empty() {
        return None;
    }
    let scanner = AnchorWindowScanner::new(text, old_string)?;
    let best_line = scanner.find_best_line(&file_lines)?;
    let needle_line_count = old_string.lines().count().max(1);
    Some(AnchorWindowScanner::build_snippet(
        &file_lines,
        best_line,
        needle_line_count,
        max_snippet_bytes,
    ))
}

/// Render ±2-line context slices around each 1-based hit line for `AmbiguousMatch` (2..=5 hits),
/// strictly bounded to `max_bytes`.
pub(super) fn format_ambiguous_contexts(
    text: &str,
    hit_lines: &[usize],
    max_bytes: usize,
) -> String {
    let file_lines: Vec<&str> = text.lines().collect();
    if file_lines.is_empty() || hit_lines.is_empty() || max_bytes == 0 {
        return String::new();
    }
    let mut out = String::new();
    for &hit in hit_lines {
        if hit == 0 || hit > file_lines.len() {
            continue;
        }
        let center = hit - 1;
        let start = center.saturating_sub(2);
        let end = (center + 3).min(file_lines.len());
        let header = if out.is_empty() {
            format!("Match L{hit}:")
        } else {
            format!("\nMatch L{hit}:")
        };
        if out.len().saturating_add(header.len()) > max_bytes {
            break;
        }
        out.push_str(&header);
        for (offset, line) in file_lines[start..end].iter().enumerate() {
            let line_no = start + offset + 1;
            let (shown, _) = truncate_chars_cow(line.trim_end_matches('\r'), 120);
            let row = format!("\n  {line_no}: {shown}");
            if out.len().saturating_add(row.len()) > max_bytes {
                return out;
            }
            out.push_str(&row);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_line_number_prefix_matches_pipe_and_gt_formats() {
        assert!(has_line_number_prefix("12: foo"));
        assert!(has_line_number_prefix("12 | foo"));
        assert!(has_line_number_prefix("> 12: foo"));
        assert!(has_line_number_prefix(">   12 | foo"));
        assert!(has_line_number_prefix("12 | alpha\n13 | beta"));
        assert!(has_line_number_prefix("> 12: alpha\n13: beta"));
        assert!(has_line_number_prefix("12:\n13: beta"));
        assert!(!has_line_number_prefix("  80: \"a | b\""));
        assert!(!has_line_number_prefix("0: foo"));
        assert!(!has_line_number_prefix("12:"));
        assert!(!has_line_number_prefix("12 | alpha\n14 | beta"));
        assert!(!has_line_number_prefix("plain text"));
    }

    #[test]
    fn strip_consecutive_line_numbers_uses_lf_separator() {
        let res = strip_consecutive_line_numbers("1: alpha\r\n2: beta\r\n");
        assert_eq!(res, Some((1, "alpha\nbeta\n".to_owned())));
        let res2 = strip_consecutive_line_numbers("12 | alpha\n13 | beta");
        assert_eq!(res2, Some((12, "alpha\nbeta".to_owned())));
    }

    #[test]
    fn repeated_usize_max_prefixes_are_not_consecutive() {
        let max = usize::MAX;
        let sample = format!("{max}: alpha\n{max}: beta");
        assert!(strip_consecutive_line_numbers(&sample).is_none());
        assert!(!has_line_number_prefix(&sample));
    }

    #[test]
    fn anchor_window_scanner_finds_match_in_large_file() {
        let mut content = String::new();
        for i in 0..3000 {
            if i == 2500 {
                content.push_str("fn unique_target_symbol_anchor() {\n    let value = 99;\n}\n");
            } else {
                content.push_str(&format!("fn filler_line_{i:04}() {{ let x = {i}; }}\n"));
            }
        }
        assert!(content.len() > ANCHOR_SCAN_MIN_BYTES);
        let seg = find_closest_segment(
            &content,
            "fn unique_target_symbol_anchor() {\n    let value = 100;\n}",
            MAX_RECOVERY_SNIPPET_BYTES,
        )
        .expect("should locate anchor neighborhood");
        assert_eq!(seg.best_line, 2500);
        assert!(seg.snippet.contains("unique_target_symbol_anchor"));
        assert!(seg.snippet.len() <= MAX_RECOVERY_SNIPPET_BYTES);
    }

    #[test]
    fn anchor_window_scanner_skips_high_frequency_long_tokens_to_find_eof_match() {
        let mut content = String::new();
        for i in 0..2500 {
            content.push_str(&format!(
                "fn very_common_long_boilerplate_prefix_{i:04}(very_common_long_parameter_name: usize) {{ let very_common_long_local_result = {i}; }}\n"
            ));
        }
        content.push_str(
            "fn rare_eof_fn(very_common_long_parameter_name: usize) {\n    let very_common_long_local_result = 7777;\n}\n",
        );
        assert!(content.len() > ANCHOR_SCAN_MIN_BYTES);

        let seg = find_closest_segment(
            &content,
            "fn rare_eof_fn(very_common_long_parameter_name: usize) {\n    let very_common_long_local_result = 9999;\n}",
            MAX_RECOVERY_SNIPPET_BYTES,
        )
        .expect("should skip >64-hit boilerplate tokens and locate rare_eof_fn at EOF");
        assert_eq!(seg.best_line, 2500);
        assert!(seg.snippet.contains("rare_eof_fn"));
    }
}
