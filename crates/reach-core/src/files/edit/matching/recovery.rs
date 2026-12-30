//! Edit-failure recovery: line-number-prefix detection/stripping, anchor-indexed O(N) bitmask
//! `ClosestSegment` sliding-window scanning (with Unicode/CJK identifier support), and bounded
//! UTF-8 context rendering (`<= 2,400 B`).

use super::spans::LineSpan;
use crate::util::truncate_chars_cow;
use memchr::{memchr_iter, memmem::Finder};

pub(in super::super) const MAX_RECOVERY_SNIPPET_BYTES: usize = 2400;
const ANCHOR_SCAN_MIN_BYTES: usize = 64 * 1024;
const MAX_ANCHOR_TOKENS: usize = 4;
const MAX_ANCHOR_HITS_PER_TOKEN: usize = 64;
const MAX_ALL_TOKENS: usize = 32;
const MAX_CJK_CHUNK_CHARS: usize = 6;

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

#[inline]
fn is_cjk_like(c: char) -> bool {
    matches!(
        c as u32,
        0x3040..=0x30FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xAC00..=0xD7AF
            | 0xF900..=0xFAFF
            | 0x20000..=0x2FA1F
    )
}

#[inline]
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn push_unique_token<'a>(out: &mut Vec<&'a str>, tok: &'a str, min_bytes: usize, limit: usize) {
    if tok.len() >= min_bytes && !out.contains(&tok) && out.len() < limit {
        out.push(tok);
    }
}

/// Extract deduplicated identifier & CJK sub-phrase tokens from `lines`.
/// - ASCII/Latin/Cyrillic word spans are emitted whole when `len >= min_bytes`.
/// - Unspaced CJK runs (where an entire clause can be 10-30 characters without spaces) are split
///   into bounded chunks of up to `MAX_CJK_CHUNK_CHARS` (6 chars) so partial edits on long
///   Chinese/Japanese/Korean lines retain selective anchors and window tokens.
fn extract_search_tokens<'a>(lines: &[&'a str], min_bytes: usize, limit: usize) -> Vec<&'a str> {
    let mut out = Vec::new();
    for &line in lines {
        let mut span_start: Option<(usize, bool)> = None;
        for (idx, ch) in line.char_indices() {
            if is_word_char(ch) {
                let ch_cjk = is_cjk_like(ch);
                match span_start {
                    None => span_start = Some((idx, ch_cjk)),
                    Some((s, prev_cjk)) if prev_cjk != ch_cjk => {
                        emit_span_tokens(&mut out, &line[s..idx], prev_cjk, min_bytes, limit);
                        if out.len() >= limit {
                            return out;
                        }
                        span_start = Some((idx, ch_cjk));
                    }
                    Some(_) => {}
                }
            } else if let Some((s, prev_cjk)) = span_start.take() {
                emit_span_tokens(&mut out, &line[s..idx], prev_cjk, min_bytes, limit);
                if out.len() >= limit {
                    return out;
                }
            }
        }
        if let Some((s, prev_cjk)) = span_start {
            emit_span_tokens(&mut out, &line[s..], prev_cjk, min_bytes, limit);
            if out.len() >= limit {
                return out;
            }
        }
    }
    out
}

fn emit_span_tokens<'a>(
    out: &mut Vec<&'a str>,
    span: &'a str,
    is_cjk: bool,
    min_bytes: usize,
    limit: usize,
) {
    if !is_cjk {
        push_unique_token(out, span, min_bytes, limit);
        return;
    }
    let offsets: Vec<usize> = span.char_indices().map(|(i, _)| i).collect();
    if offsets.len() <= MAX_CJK_CHUNK_CHARS {
        push_unique_token(out, span, min_bytes, limit);
        return;
    }
    let mut idx = 0usize;
    while idx < offsets.len() && out.len() < limit {
        let end_char = (idx + MAX_CJK_CHUNK_CHARS).min(offsets.len());
        let start_char = if end_char == offsets.len() && end_char.saturating_sub(idx) < 2 {
            offsets.len().saturating_sub(MAX_CJK_CHUNK_CHARS)
        } else {
            idx
        };
        let byte_start = offsets[start_char];
        let byte_end = if end_char < offsets.len() {
            offsets[end_char]
        } else {
            span.len()
        };
        push_unique_token(out, &span[byte_start..byte_end], min_bytes, limit);
        if end_char == offsets.len() {
            break;
        }
        idx += MAX_CJK_CHUNK_CHARS;
    }
}

/// Anchor-indexed O(N) bitmask sliding-window scanner for `ClosestSegment` recovery.
///
/// 1. On files `> 64 KiB`, selects selective UTF-8 identifier / CJK tokens (`>= 4 B`, `<= 64`
///    hits across the file) via SIMD `memchr::memmem::Finder` and merges `±window * 2` intervals.
/// 2. Across each candidate interval `[start, end)` (or `[0, N)` when anchors do not narrow the
///    file), precomputes each line's base line-match score (`+4` exact / `+2` first-line substr),
///    start-anchor bonus, and `u32` token-presence bitmask once across `[start, min(N, end + W - 1))`,
///    then maintains a sliding window of length `W` with per-token counts `[u32; 32]` in strict O(N).
struct AnchorWindowScanner<'a> {
    text: &'a str,
    needle_lines: Vec<&'a str>,
    first_tokens: Vec<&'a str>,
    all_tokens: Vec<&'a str>,
    first_in_all: Vec<u8>,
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
        let first_tokens = extract_search_tokens(&needle_lines[..1], 2, 12);
        let all_tokens = extract_search_tokens(&needle_lines, 3, MAX_ALL_TOKENS);
        let first_in_all: Vec<u8> = first_tokens
            .iter()
            .map(|ft| {
                all_tokens
                    .iter()
                    .position(|at| at == ft)
                    .map_or(u8::MAX, |idx| idx as u8)
            })
            .collect();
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
            first_in_all,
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

    #[inline]
    fn token_bonus(&self, active_mask: u32) -> usize {
        let tok_hits = active_mask.count_ones() as usize;
        if tok_hits >= 2
            || (tok_hits == 1 && self.all_tokens.len() == 1 && self.all_tokens[0].len() >= 4)
        {
            tok_hits
        } else {
            0
        }
    }

    fn scan_range_sliding(
        &self,
        lines: &[LineSpan<'_>],
        start: usize,
        end: usize,
        all_finders: &[Finder<'_>],
        first_finders: &[Finder<'_>],
    ) -> (usize, usize) {
        let n = lines.len();
        if self.window == 0 || start >= end || start >= n {
            return (0, 0);
        }
        let end = end.min(n);
        let ext_end = end.saturating_add(self.window.saturating_sub(1)).min(n);
        let span_len = ext_end - start;

        let first_needle = self.needle_lines[0];
        let first_needle_finder =
            (first_needle.len() >= 8).then(|| Finder::new(first_needle.as_bytes()));

        let mut line_base = vec![0u8; span_len];
        let mut anchor_bonus = vec![0u16; end - start];
        let mut masks = vec![0u32; span_len];

        let all_len = all_finders.len();
        let all_tokens = &self.all_tokens;
        for rel in 0..span_len {
            let raw_body = lines[start + rel].body;
            let t = raw_body.trim();
            if t.is_empty() {
                continue;
            }
            let t_bytes = t.as_bytes();
            // Tokens come from trimmed non-whitespace spans, so matching `t_bytes` is 100%
            // identical to matching `raw_body.as_bytes()` while skipping leading/trailing spaces.
            let mut mask = 0u32;
            for bit in 0..all_len {
                if t_bytes.len() >= all_tokens[bit].len()
                    && all_finders[bit].find(t_bytes).is_some()
                {
                    mask |= 1u32 << bit;
                }
            }
            masks[rel] = mask;

            if self.needle_lines.contains(&t) {
                line_base[rel] = 4;
            } else if let Some(ref fn_finder) = first_needle_finder
                && ((t_bytes.len() >= first_needle.len() && fn_finder.find(t_bytes).is_some())
                    || (t_bytes.len() < first_needle.len() && first_needle.contains(t)))
            {
                line_base[rel] = 2;
            }

            if start + rel < end {
                if t == first_needle {
                    anchor_bonus[rel] = 6;
                } else if !first_finders.is_empty() {
                    let mut hits = 0usize;
                    for (f_idx, finder) in first_finders.iter().enumerate() {
                        let mapped = self.first_in_all[f_idx];
                        let matched = if mapped != u8::MAX {
                            (mask & (1u32 << mapped)) != 0
                        } else {
                            finder.find(t_bytes).is_some()
                        };
                        if matched {
                            hits += 1;
                        }
                    }
                    if hits > 0 && hits * 2 >= first_finders.len() {
                        anchor_bonus[rel] = (hits * 2).min(u16::MAX as usize) as u16;
                    }
                }
            }
        }

        // Initialize sliding window for `i = start` covering `[0 .. init_w)`.
        let init_w = self.window.min(span_len);
        let mut base_sum = 0usize;
        let mut tok_counts = [0u32; MAX_ALL_TOKENS];
        let mut active_mask = 0u32;
        for rel in 0..init_w {
            base_sum += usize::from(line_base[rel]);
            let mut m = masks[rel];
            while m != 0 {
                let bit = m.trailing_zeros() as usize;
                if tok_counts[bit] == 0 {
                    active_mask |= 1u32 << bit;
                }
                tok_counts[bit] += 1;
                m &= m - 1;
            }
        }

        let mut best_line = start;
        let mut best_score = 0usize;
        let count_starts = end - start;
        for rel_i in 0..count_starts {
            let score = base_sum + usize::from(anchor_bonus[rel_i]) + self.token_bonus(active_mask);
            if score > best_score {
                best_score = score;
                best_line = start + rel_i;
            }
            if rel_i + 1 == count_starts {
                break;
            }
            // Slide out `rel_i`
            base_sum -= usize::from(line_base[rel_i]);
            let mut out_m = masks[rel_i];
            while out_m != 0 {
                let bit = out_m.trailing_zeros() as usize;
                tok_counts[bit] -= 1;
                if tok_counts[bit] == 0 {
                    active_mask &= !(1u32 << bit);
                }
                out_m &= out_m - 1;
            }
            // Slide in `rel_i + window` if within `span_len`
            let in_idx = rel_i + self.window;
            if in_idx < span_len {
                base_sum += usize::from(line_base[in_idx]);
                let mut in_m = masks[in_idx];
                while in_m != 0 {
                    let bit = in_m.trailing_zeros() as usize;
                    if tok_counts[bit] == 0 {
                        active_mask |= 1u32 << bit;
                    }
                    tok_counts[bit] += 1;
                    in_m &= in_m - 1;
                }
            }
        }
        (best_line, best_score)
    }

    fn find_best_line(&self, lines: &[LineSpan<'_>]) -> Option<usize> {
        let all_finders: Vec<Finder<'_>> = self
            .all_tokens
            .iter()
            .map(|t| Finder::new(t.as_bytes()))
            .collect();
        let first_finders: Vec<Finder<'_>> = self
            .first_tokens
            .iter()
            .map(|t| Finder::new(t.as_bytes()))
            .collect();
        let ranges = self
            .candidate_ranges(lines.len())
            .unwrap_or_else(|| vec![(0, lines.len())]);

        let mut best_line = 0usize;
        let mut best_score = 0usize;
        for (start, end) in ranges {
            let (cand_line, cand_score) =
                self.scan_range_sliding(lines, start, end, &all_finders, &first_finders);
            if cand_score > best_score {
                best_score = cand_score;
                best_line = cand_line;
            }
        }
        (best_score >= 2).then_some(best_line)
    }

    fn build_snippet(
        lines: &[LineSpan<'_>],
        best_line: usize,
        needle_line_count: usize,
        max_snippet_bytes: usize,
    ) -> ClosestSegment {
        // Format the matched core first so tight byte caps never starve `best_line`, then expand
        // symmetrically up to ±8 surrounding lines within `max_snippet_bytes` (default 2,400 B)
        // so callers see enclosing block anchors without an extra round-trip `read`.
        const CONTEXT_BEFORE: usize = 8;
        const CONTEXT_AFTER: usize = 8;

        let fmt_line = |idx: usize| -> String {
            let line_no = idx + 1;
            let (shown, _) = truncate_chars_cow(lines[idx].body.trim_end_matches('\r'), 160);
            format!("{line_no}: {shown}")
        };

        let core_start = best_line.min(lines.len().saturating_sub(1));
        let core_target_end = (core_start + needle_line_count.max(1)).min(lines.len());

        let mut core_entries: Vec<String> = Vec::with_capacity(core_target_end - core_start);
        let mut used_bytes = 0usize;
        for idx in core_start..core_target_end {
            let entry = fmt_line(idx);
            let add_len = if core_entries.is_empty() {
                entry.len()
            } else {
                1 + entry.len()
            };
            if used_bytes.saturating_add(add_len) <= max_snippet_bytes {
                used_bytes = used_bytes.saturating_add(add_len);
                core_entries.push(entry);
            } else {
                if core_entries.is_empty() {
                    let mut bounded = String::new();
                    push_utf8_bounded(&mut bounded, &entry, max_snippet_bytes);
                    used_bytes = bounded.len();
                    core_entries.push(bounded);
                }
                break;
            }
        }
        let core_end = core_start + core_entries.len();

        let min_start = core_start.saturating_sub(CONTEXT_BEFORE);
        let max_end = (core_target_end + CONTEXT_AFTER).min(lines.len());
        let mut before_entries: Vec<String> = Vec::new();
        let mut after_entries: Vec<String> = Vec::new();

        // Only expand surrounding context if the full core fit cleanly inside `max_snippet_bytes`.
        if core_end == core_target_end {
            let mut cur_before = core_start;
            let mut cur_after = core_end;
            let mut progress = true;
            while progress && (cur_before > min_start || cur_after < max_end) {
                progress = false;
                if cur_before > min_start {
                    let cand_idx = cur_before - 1;
                    let entry = fmt_line(cand_idx);
                    let add_len = 1 + entry.len();
                    if used_bytes.saturating_add(add_len) <= max_snippet_bytes {
                        used_bytes = used_bytes.saturating_add(add_len);
                        before_entries.push(entry);
                        cur_before = cand_idx;
                        progress = true;
                    } else {
                        cur_before = min_start;
                    }
                }
                if cur_after < max_end {
                    let cand_idx = cur_after;
                    let entry = fmt_line(cand_idx);
                    let add_len = 1 + entry.len();
                    if used_bytes.saturating_add(add_len) <= max_snippet_bytes {
                        used_bytes = used_bytes.saturating_add(add_len);
                        after_entries.push(entry);
                        cur_after += 1;
                        progress = true;
                    } else {
                        cur_after = max_end;
                    }
                }
            }
        }

        let start_idx = core_start.saturating_sub(before_entries.len());
        let end_idx = core_end + after_entries.len();
        let mut snippet = String::with_capacity(used_bytes);
        for entry in before_entries
            .iter()
            .rev()
            .chain(core_entries.iter())
            .chain(after_entries.iter())
        {
            if !snippet.is_empty() {
                snippet.push('\n');
            }
            snippet.push_str(entry);
        }

        ClosestSegment {
            best_line,
            start_line: start_idx + 1,
            end_line: end_idx.max(start_idx + 1),
            snippet,
        }
    }
}

pub(super) fn find_closest_segment_with_spans(
    text: &str,
    lines: &[LineSpan<'_>],
    old_string: &str,
    max_snippet_bytes: usize,
) -> Option<ClosestSegment> {
    if text.is_empty() || lines.is_empty() {
        return None;
    }
    let scanner = AnchorWindowScanner::new(text, old_string)?;
    let best_line = scanner.find_best_line(lines)?;
    let needle_line_count = old_string.lines().count().max(1);
    Some(AnchorWindowScanner::build_snippet(
        lines,
        best_line,
        needle_line_count,
        max_snippet_bytes,
    ))
}

#[cfg(test)]
pub(super) fn find_closest_segment(
    text: &str,
    old_string: &str,
    max_snippet_bytes: usize,
) -> Option<ClosestSegment> {
    if text.is_empty() {
        return None;
    }
    let lines = super::spans::split_line_spans(text);
    find_closest_segment_with_spans(text, &lines, old_string, max_snippet_bytes)
}

/// Render ±2-line context slices around each 1-based hit line for `AmbiguousMatch` (2..=5 hits)
/// from pre-split `LineSpan`s, strictly bounded to `max_bytes`.
pub(super) fn format_ambiguous_contexts_with_spans(
    lines: &[LineSpan<'_>],
    hit_lines: &[usize],
    max_bytes: usize,
) -> String {
    if lines.is_empty() || hit_lines.is_empty() || max_bytes == 0 {
        return String::new();
    }
    let mut out = String::new();
    for &hit in hit_lines {
        if hit == 0 || hit > lines.len() {
            continue;
        }
        let center = hit - 1;
        let start = center.saturating_sub(2);
        let end = (center + 3).min(lines.len());
        let header = if out.is_empty() {
            format!("Match L{hit}:")
        } else {
            format!("\nMatch L{hit}:")
        };
        if out.len().saturating_add(header.len()) > max_bytes {
            break;
        }
        out.push_str(&header);
        for (offset, sp) in lines[start..end].iter().enumerate() {
            let line_no = start + offset + 1;
            let (shown, _) = truncate_chars_cow(sp.body.trim_end_matches('\r'), 120);
            let row = format!("\n  {line_no}: {shown}");
            if out.len().saturating_add(row.len()) > max_bytes {
                return out;
            }
            out.push_str(&row);
        }
    }
    out
}

/// Render ±2-line context slices around each 1-based hit line for `AmbiguousMatch` (2..=5 hits)
/// on the Tier-1 exact path (which skips `Vec<LineSpan>` allocation), bounded to `max_bytes`.
pub(super) fn format_ambiguous_contexts(
    text: &str,
    hit_lines: &[usize],
    max_bytes: usize,
) -> String {
    if text.is_empty() || hit_lines.is_empty() || max_bytes == 0 {
        return String::new();
    }
    let lines = super::spans::split_line_spans(text);
    format_ambiguous_contexts_with_spans(&lines, hit_lines, max_bytes)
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

    #[test]
    fn unicode_and_cjk_anchors_locate_closest_segment_in_large_chinese_file() {
        let mut content = String::with_capacity(200_000);
        for i in 0..4000 {
            if i == 3750 {
                content.push_str("    // 核心订单结算状态机幂等性校验器\n    let 状态码 = 200;\n");
            } else {
                content.push_str(&format!("    // 常规业务流水处理分支节点编号 {i}\n"));
            }
        }
        assert!(content.len() > ANCHOR_SCAN_MIN_BYTES);
        let seg = find_closest_segment(
            &content,
            "    // 核心订单结算状态机幂等性校验器\n    let 状态码 = 500;",
            MAX_RECOVERY_SNIPPET_BYTES,
        )
        .expect("CJK anchor should locate line 3750");
        assert_eq!(seg.best_line, 3750);
        assert!(seg.snippet.contains("核心订单结算状态机"));
    }

    #[test]
    fn build_snippet_expands_context_up_to_8_lines_and_centers_core_under_tight_budget() {
        let mut content = String::new();
        for i in 1..=30 {
            if i == 15 {
                content.push_str("fn target_anchor_block() { let answer = 42; }\n");
            } else {
                content.push_str(&format!("fn neighbor_{i:02}() {{ let v = {i}; }}\n"));
            }
        }
        let full = find_closest_segment(
            &content,
            "fn target_anchor_block() { let answer = 99; }",
            MAX_RECOVERY_SNIPPET_BYTES,
        )
        .expect("should match line 15");
        assert_eq!(full.best_line, 14);
        assert_eq!(full.start_line, 7);
        assert_eq!(full.end_line, 23);
        assert!(full.snippet.contains("7: fn neighbor_07"));
        assert!(full.snippet.contains("23: fn neighbor_23"));
        assert!(full.snippet.len() <= MAX_RECOVERY_SNIPPET_BYTES);

        // Under a tight 120-byte budget, `best_line` must STILL be included (never starved by
        // preceding lines) and total bytes must remain strictly <= 120.
        let tight = find_closest_segment(
            &content,
            "fn target_anchor_block() { let answer = 99; }",
            120,
        )
        .expect("tight budget should still match");
        assert!(
            tight.snippet.contains("target_anchor_block"),
            "{}",
            tight.snippet
        );
        assert!(tight.snippet.len() <= 120, "len={}", tight.snippet.len());
    }

    #[test]
    fn sliding_bitmask_score_matches_naive_reference_on_random_inputs() {
        fn naive_score(
            scanner: &AnchorWindowScanner<'_>,
            lines: &[LineSpan<'_>],
            start: usize,
        ) -> usize {
            let mut score = 0usize;
            let end = (start + scanner.window).min(lines.len());
            let slice = &lines[start..end];
            let first_needle = scanner.needle_lines[0];
            for sp in slice {
                let t = sp.body.trim();
                if t.is_empty() {
                    continue;
                }
                if scanner.needle_lines.contains(&t) {
                    score += 4;
                } else if first_needle.len() >= 8
                    && (t.contains(first_needle) || first_needle.contains(t))
                {
                    score += 2;
                }
            }
            let anchor = lines[start].body.trim();
            if anchor == first_needle {
                score += 6;
            } else if !scanner.first_tokens.is_empty() {
                let hits = scanner
                    .first_tokens
                    .iter()
                    .filter(|w| anchor.contains(**w))
                    .count();
                if hits > 0 && hits * 2 >= scanner.first_tokens.len() {
                    score += hits * 2;
                }
            }
            if !scanner.all_tokens.is_empty() {
                let tok_hits = scanner
                    .all_tokens
                    .iter()
                    .filter(|tok| slice.iter().any(|sp| sp.body.contains(**tok)))
                    .count();
                if tok_hits >= 2
                    || (tok_hits == 1
                        && scanner.all_tokens.len() == 1
                        && scanner.all_tokens[0].len() >= 4)
                {
                    score += tok_hits;
                }
            }
            score
        }

        let vocab = [
            "alpha_handler",
            "beta_state",
            "gamma_ctx",
            "状态机校验",
            "订单流水",
            "compute_delta",
            "return_ok",
            "   ",
        ];
        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        let mut next = || -> usize {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as usize
        };

        for _case in 0..40 {
            let line_cnt = 40 + (next() % 80);
            let mut text = String::new();
            for _ in 0..line_cnt {
                let w1 = vocab[next() % vocab.len()];
                let w2 = vocab[next() % vocab.len()];
                let w3 = vocab[next() % vocab.len()];
                text.push_str(&format!("  {w1}({w2}, {w3});\n"));
            }
            let needle_cnt = 1 + (next() % 8);
            let mut needle = String::new();
            for _ in 0..needle_cnt {
                let w1 = vocab[next() % vocab.len()];
                let w2 = vocab[next() % vocab.len()];
                needle.push_str(&format!("{w1}({w2});\n"));
            }
            let Some(scanner) = AnchorWindowScanner::new(&text, &needle) else {
                continue;
            };
            let spans = super::super::spans::split_line_spans(&text);
            let all_finders: Vec<Finder<'_>> = scanner
                .all_tokens
                .iter()
                .map(|t| Finder::new(t.as_bytes()))
                .collect();
            let first_finders: Vec<Finder<'_>> = scanner
                .first_tokens
                .iter()
                .map(|t| Finder::new(t.as_bytes()))
                .collect();

            let (slide_line, slide_score) =
                scanner.scan_range_sliding(&spans, 0, spans.len(), &all_finders, &first_finders);
            let mut ref_best_line = 0usize;
            let mut ref_best_score = 0usize;
            for i in 0..spans.len() {
                let sc = naive_score(&scanner, &spans, i);
                if sc > ref_best_score {
                    ref_best_score = sc;
                    ref_best_line = i;
                }
            }
            assert_eq!(slide_score, ref_best_score);
            assert_eq!(slide_line, ref_best_line);
        }
    }
}
