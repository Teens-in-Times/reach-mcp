//! Pure-Rust identifier-aware (`camelCase` / `snake_case` / `HTTPServer` / `v2`) and
//! CJK 1/2-gram sparse query-only BM25 engine with paragraph centering and CommonMark
//! `settle_fence_bounds` code-fence integrity.
// Adapted in part from QwinkleTee/fastsh (MIT License)

use super::super::{ceil_char_boundary, floor_char_boundary, wire_fence::FenceTracker};
use super::profile::{DocFenceSpan, DocProfile, LineSpan};
use super::renderers::render_structure_map_only;
use super::{Chunk, close_and_trim_fence_bounded};
use std::collections::{HashMap, HashSet};

const BM25_K1: f64 = 1.2;
const BM25_B: f64 = 0.75;
const BREADCRUMB_TF_WEIGHT: f64 = 2.5;
const EXACT_PHRASE_BONUS: f64 = 2.0;
const BOILERPLATE_PENALTY: f64 = 0.65;
const DEFAULT_TOP_K: usize = 8;
const DEFAULT_BM25_TOTAL_BUDGET: usize = 16 * 1024;
pub(in crate::code_mode) const FENCE_CLOSE_SLACK: usize = 1_500;

pub(in crate::code_mode) const STOPWORDS: &[&str] = &[
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were", "how", "what",
    "does", "into", "your", "have", "can", "not", "use", "using", "about", "when", "where",
    "which", "but", "all", "any", "its", "our", "out",
];

#[inline]
pub(in crate::code_mode) fn is_cjk_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x1100..=0x11FF
            | 0x3040..=0x30FF
            | 0x3130..=0x318F
            | 0x31F0..=0x31FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xAC00..=0xD7AF
            | 0xF900..=0xFAFF
            | 0x20000..=0x323AF
    )
}

#[inline]
fn is_stopword(tok: &str) -> bool {
    STOPWORDS.contains(&tok)
}

/// Emit identifier tokens for an ASCII alphanumeric/`_` run:
/// - Fast zero-allocation path for pure ASCII lowercase words (`len >= 2`);
/// - Emits full lowercased compound token (`len >= 2`), `_`-separated segments (`len >= 2`),
///   camelCase / acronym boundaries (`HTTPServer -> http + server`), and `>= 2`-char
///   alpha<->digit sub-parts while keeping 2-char version tokens like `v2` intact.
fn emit_seg_subparts<F: FnMut(&str)>(seg: &str, trimmed: &str, seg_low: &str, emit: &mut F) {
    if seg != trimmed && seg_low.len() >= 2 && seg_low.len() <= 64 {
        emit(seg_low);
    }

    // Split `seg` across camelCase, acronym (`HTTPServer`), and alpha<->digit boundaries,
    // while keeping single-letter + digit tokens like `V2` / `v2` together as `"v2"` too.
    let bytes = seg.as_bytes();
    let mut camel_start = 0usize;
    for i in 1..bytes.len() {
        let prev = bytes[i - 1];
        let cur = bytes[i];
        let next = bytes.get(i + 1).copied();
        let lower_to_upper = prev.is_ascii_lowercase() && cur.is_ascii_uppercase();
        let digit_to_upper = prev.is_ascii_digit() && cur.is_ascii_uppercase();
        let acronym_to_word = prev.is_ascii_uppercase()
            && cur.is_ascii_uppercase()
            && next.is_some_and(|n| n.is_ascii_lowercase());
        if lower_to_upper || digit_to_upper || acronym_to_word {
            let part = &seg_low[camel_start..i];
            if part.len() >= 2 && part != seg_low {
                emit(part);
            }
            camel_start = i;
        }
    }
    if camel_start > 0 {
        let tail = &seg_low[camel_start..];
        if tail.len() >= 2 && tail != seg_low {
            emit(tail);
        }
    }

    // Also split strict alpha <-> digit transitions (emitting sub-parts with len >= 2,
    // e.g. `sha256 -> sha + 256`, `handler12 -> handler + 12`).
    let mut ad_start = 0usize;
    for i in 1..bytes.len() {
        if bytes[i - 1].is_ascii_alphabetic() != bytes[i].is_ascii_alphabetic() {
            let part = &seg_low[ad_start..i];
            if part.len() >= 2 && part != seg_low {
                emit(part);
            }
            ad_start = i;
        }
    }
    if ad_start > 0 {
        let tail = &seg_low[ad_start..];
        if tail.len() >= 2 && tail != seg_low {
            emit(tail);
        }
    }
}

pub(in crate::code_mode) fn for_each_ident_part<F: FnMut(&str)>(raw_ident: &str, mut emit: F) {
    let trimmed = raw_ident.trim_matches('_');
    if trimmed.len() < 2 {
        return;
    }
    if trimmed.bytes().all(|b| b.is_ascii_lowercase()) {
        emit(trimmed);
        return;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        emit(trimmed);
        return;
    }

    // Zero-allocation stack path for <= 64-byte ASCII identifiers (99.99% of code tokens).
    if trimmed.len() <= 64 && trimmed.is_ascii() {
        let mut buf = [0u8; 64];
        for (dst, &src) in buf[..trimmed.len()].iter_mut().zip(trimmed.as_bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        if let Ok(lower_full) = std::str::from_utf8(&buf[..trimmed.len()]) {
            emit(lower_full);
            let base = trimmed.as_ptr() as usize;
            for seg in trimmed.split('_').filter(|s| s.len() >= 2) {
                let off = (seg.as_ptr() as usize).saturating_sub(base);
                let seg_low = &lower_full[off..off + seg.len()];
                emit_seg_subparts(seg, trimmed, seg_low, &mut emit);
            }
            return;
        }
    }

    if !trimmed.is_ascii() {
        let lower_full = trimmed.to_ascii_lowercase();
        if (2..=64).contains(&lower_full.len()) {
            emit(&lower_full);
        }
    }

    for seg in trimmed.split('_').filter(|s| s.len() >= 2) {
        if seg.len() <= 64 && seg.is_ascii() {
            let mut seg_buf = [0u8; 64];
            for (dst, &src) in seg_buf[..seg.len()].iter_mut().zip(seg.as_bytes()) {
                *dst = src.to_ascii_lowercase();
            }
            if let Ok(seg_low) = std::str::from_utf8(&seg_buf[..seg.len()]) {
                emit_seg_subparts(seg, trimmed, seg_low, &mut emit);
                continue;
            }
        }
        let seg_low = seg.to_ascii_lowercase();
        emit_seg_subparts(seg, trimmed, &seg_low, &mut emit);
    }
}

/// Zero-allocation CJK 1-gram, 2-gram, and contiguous run (`3..=16` chars) emitter.
pub(in crate::code_mode) fn for_each_cjk_ngram<'a, F: FnMut(&'a str)>(run: &'a str, mut emit: F) {
    let mut char_cnt = 0usize;
    for (idx, ch) in run.char_indices() {
        char_cnt += 1;
        emit(&run[idx..idx + ch.len_utf8()]);
    }
    if char_cnt < 2 {
        return;
    }
    let mut prev: Option<(usize, usize)> = None;
    for (idx, ch) in run.char_indices() {
        let end = idx + ch.len_utf8();
        if let Some((p_start, _)) = prev {
            emit(&run[p_start..end]);
        }
        prev = Some((idx, end));
    }
    if (3..=16).contains(&char_cnt) {
        emit(run);
    }
}

/// Stream every token in `text` to `emit` without allocating per-document HashMaps.
pub(in crate::code_mode) fn for_each_token<F: FnMut(&str)>(text: &str, mut emit: F) {
    if text.is_ascii() {
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                for_each_ident_part(&text[start..i], &mut emit);
            } else {
                i += 1;
            }
        }
        return;
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        None,
        AsciiIdent,
        Cjk,
        OtherAlpha,
    }

    let mut mode = Mode::None;
    let mut run_start = 0usize;

    let flush = |m: Mode, slice: &str, emit: &mut F| match m {
        Mode::None => {}
        Mode::AsciiIdent => for_each_ident_part(slice, &mut *emit),
        Mode::Cjk => for_each_cjk_ngram(slice, &mut *emit),
        Mode::OtherAlpha => {
            if slice.chars().count() >= 2 {
                let low = slice.to_lowercase();
                emit(&low);
            }
        }
    };

    for (idx, ch) in text.char_indices() {
        let next_mode = if ch.is_ascii_alphanumeric() || ch == '_' {
            Mode::AsciiIdent
        } else if is_cjk_char(ch) {
            Mode::Cjk
        } else if ch.is_alphanumeric() {
            Mode::OtherAlpha
        } else {
            Mode::None
        };
        if next_mode != mode {
            if mode != Mode::None && idx > run_start {
                flush(mode, &text[run_start..idx], &mut emit);
            }
            mode = next_mode;
            run_start = idx;
        }
    }
    if mode != Mode::None && text.len() > run_start {
        flush(mode, &text[run_start..], &mut emit);
    }
}

pub(in crate::code_mode) fn extract_query_terms(query: &str) -> Vec<String> {
    let mut raw_terms: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for_each_token(query, |tok| {
        if !seen.contains(tok) {
            let owned = tok.to_owned();
            seen.insert(owned.clone());
            raw_terms.push(owned);
        }
    });
    let filtered: Vec<String> = raw_terms
        .iter()
        .filter(|t| !is_stopword(t.as_str()))
        .cloned()
        .collect();
    if filtered.is_empty() {
        raw_terms
    } else {
        filtered
    }
}

#[inline]
fn find_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    let nlen = needle_lower.len();
    if nlen == 0 {
        return Some(0);
    }
    if nlen > haystack.len() {
        return None;
    }
    let b0_lo = needle_lower[0].to_ascii_lowercase();
    let b0_hi = needle_lower[0].to_ascii_uppercase();
    let rest = &needle_lower[1..];
    let last_start = haystack.len() - nlen;
    let mut pos = 0usize;
    while pos <= last_start {
        let rel = if b0_lo == b0_hi {
            memchr::memchr(b0_lo, &haystack[pos..=last_start])?
        } else {
            memchr::memchr2(b0_lo, b0_hi, &haystack[pos..=last_start])?
        };
        let idx = pos + rel;
        if haystack[idx + 1..idx + nlen].eq_ignore_ascii_case(rest) {
            return Some(idx);
        }
        pos = idx + 1;
    }
    None
}

#[inline]
fn is_caseless_cjk_needle(s: &str) -> bool {
    s.chars().all(|c| is_cjk_char(c) || c.is_ascii_digit())
}

fn contains_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if needle_lower.len() > haystack.len() {
        return false;
    }
    if needle_lower.is_ascii() {
        find_ascii_ci(haystack.as_bytes(), needle_lower.as_bytes()).is_some()
    } else if is_caseless_cjk_needle(needle_lower) {
        haystack.contains(needle_lower)
    } else {
        haystack.to_lowercase().contains(needle_lower)
    }
}

fn line_span_bytes(lines: &[LineSpan], lo: usize, hi: usize) -> usize {
    if lo > hi || hi >= lines.len() {
        return 0;
    }
    lines[hi].byte_end.saturating_sub(lines[lo].byte_start)
}

/// Settle `[lo..=hi]` (`0`-based inclusive line indices) so CommonMark fenced code blocks are
/// never torn into unclosed ` ``` ` / `~~~` blocks:
/// 1. Scans `0..=hi` with [`FenceTracker`], tracking the line index `open_at` of any open fence.
/// 2. If `lo` lands inside an already-open fence (`open_lo < lo`), pulls `lo` back to `open_lo`
///    when within `hard_cap_bytes`.
/// 3. If a fence remains open after `hi`, scans forward to `close_at`: expands `hi = close_at`
///    whenever `line_span_bytes(lo..=close_at) <= min(target_bytes + 1500, hard_cap_bytes)`;
///    otherwise retracts `hi = open_i - 1` when `open_i > anchor_line` (dropping a trailing
///    unrelated code block), or caller synthesizes balanced opening/closing fence wrappers when
///    `anchor_line` itself lies inside an oversized code block.
#[inline]
fn fence_open_entering(fences: &[DocFenceSpan], line_idx: usize) -> Option<&DocFenceSpan> {
    let k = fences.partition_point(|f| f.open_line < line_idx);
    if k == 0 {
        return None;
    }
    let f = &fences[k - 1];
    f.close_line.is_none_or(|cl| cl >= line_idx).then_some(f)
}

#[inline]
fn fence_open_after(fences: &[DocFenceSpan], line_idx: usize) -> Option<&DocFenceSpan> {
    let k = fences.partition_point(|f| f.open_line <= line_idx);
    if k == 0 {
        return None;
    }
    let f = &fences[k - 1];
    f.close_line.is_none_or(|cl| cl > line_idx).then_some(f)
}

#[cfg(test)]
pub(in crate::code_mode) fn settle_fence_bounds(
    text: &str,
    lines: &[LineSpan],
    lo: usize,
    hi: usize,
    anchor_line: usize,
    target_bytes: usize,
    hard_cap_bytes: usize,
) -> (usize, usize) {
    settle_fence_bounds_indexed(
        text,
        lines,
        None,
        lo,
        hi,
        anchor_line,
        target_bytes,
        hard_cap_bytes,
    )
}

#[allow(clippy::too_many_arguments)]
fn settle_fence_bounds_indexed(
    text: &str,
    lines: &[LineSpan],
    fences: Option<&[DocFenceSpan]>,
    mut lo: usize,
    mut hi: usize,
    anchor_line: usize,
    target_bytes: usize,
    hard_cap_bytes: usize,
) -> (usize, usize) {
    if lines.is_empty() || lo > hi || hi >= lines.len() {
        return (lo, hi);
    }

    let max_close_bytes = target_bytes
        .saturating_add(FENCE_CLOSE_SLACK)
        .min(hard_cap_bytes);

    if let Some(fences) = fences {
        let open_at_before_lo = fence_open_entering(fences, lo).map(|f| f.open_line);
        let open_after_hi = fence_open_after(fences, hi);

        if let Some(open_lo) = open_at_before_lo
            && line_span_bytes(lines, open_lo, hi) <= max_close_bytes
        {
            lo = open_lo;
        }
        if let Some(f) = open_after_hi {
            if let Some(cl) = f.close_line
                && line_span_bytes(lines, lo, cl) <= max_close_bytes
            {
                hi = cl;
            } else if f.open_line > lo && f.open_line > anchor_line {
                hi = f.open_line - 1;
            }
        }
        return (lo, hi);
    }

    let mut tracker = FenceTracker::new();
    let mut open_at: Option<usize> = None;
    let mut open_at_before_lo: Option<usize> = None;

    for (idx, sp) in lines.iter().enumerate().take(hi + 1) {
        if idx == lo {
            open_at_before_lo = open_at;
        }
        let was_open = tracker.is_open();
        tracker.feed_line(sp.as_str(text));
        let now_open = tracker.is_open();
        if !was_open && now_open {
            open_at = Some(idx);
        } else if was_open && !now_open {
            open_at = None;
        }
    }

    if let Some(open_lo) = open_at_before_lo
        && line_span_bytes(lines, open_lo, hi) <= max_close_bytes
    {
        lo = open_lo;
    }

    if let Some(open_i) = open_at {
        // Fence is still open after `hi`: look ahead for the matching close fence line.
        let mut lookahead = tracker.clone();
        let mut close_at: Option<usize> = None;
        for (idx, sp) in lines.iter().enumerate().skip(hi + 1) {
            lookahead.feed_line(sp.as_str(text));
            if !lookahead.is_open() {
                close_at = Some(idx);
                break;
            }
        }
        if let Some(cl) = close_at
            && line_span_bytes(lines, lo, cl) <= max_close_bytes
        {
            hi = cl;
        } else if open_i > lo && open_i > anchor_line {
            // Trailing fence opened after the matched anchor line: retract before opening fence.
            hi = open_i - 1;
        }
    }

    (lo, hi)
}

/// Center a window around the highest-scoring `±3` line cluster inside `chunk`, expand to natural
/// paragraph bounds and `target_bytes`, settle CommonMark fences via [`settle_fence_bounds`],
/// and synthesize fence wrappers if the match itself sits inside an oversized fenced block.
pub(in crate::code_mode) struct SnippetQueryOpts<'a> {
    pub(in crate::code_mode) terms: &'a [String],
    pub(in crate::code_mode) q_low: &'a str,
    pub(in crate::code_mode) target_bytes: usize,
    pub(in crate::code_mode) hard_cap_bytes: usize,
    pub(in crate::code_mode) extra_context: usize,
}

pub(in crate::code_mode) fn centered_snippet_with_bounds(
    text: &str,
    lines: &[LineSpan],
    fences: Option<&[DocFenceSpan]>,
    chunk: &Chunk,
    opts: &SnippetQueryOpts<'_>,
) -> (usize, usize, String) {
    let terms = opts.terms;
    let q_low = opts.q_low;
    let target_bytes = opts.target_bytes;
    let hard_cap_bytes = opts.hard_cap_bytes;
    let extra_context = opts.extra_context;
    if lines.is_empty() || chunk.start_line == 0 {
        return (0, 0, String::new());
    }
    let chunk_lo = (chunk.start_line - 1).min(lines.len() - 1);
    let chunk_hi = (chunk.end_line - 1).min(lines.len() - 1).max(chunk_lo);

    // Special path for sub-line byte chunks (from `split_long_single_line_chunk`) or
    // single/two-line ultra-long chunks (e.g. minified JSON/JS): slice directly inside
    // `chunk.byte_start..chunk.byte_end` while preserving enclosing/internal fence balance.
    let is_subline_slice =
        chunk.byte_start > lines[chunk_lo].byte_start || chunk.byte_end < lines[chunk_hi].byte_end;
    if is_subline_slice
        || (chunk_hi.saturating_sub(chunk_lo) <= 1
            && chunk.byte_end.saturating_sub(chunk.byte_start) > target_bytes)
    {
        let sub = &text[chunk.byte_start..chunk.byte_end];
        let (win_start, win_end) = if sub.len() <= target_bytes {
            (0, sub.len())
        } else {
            let match_rel = find_best_byte_offset(sub, terms, q_low);
            let half = target_bytes / 2;
            let ws = floor_char_boundary(sub, match_rel.saturating_sub(half));
            let we = ceil_char_boundary(sub, (ws + target_bytes).min(sub.len()));
            (ws, we)
        };
        let mut pre_tracker = FenceTracker::new();
        if let Some(fences) = fences {
            if let Some(f) = fence_open_entering(fences, chunk_lo) {
                pre_tracker.feed_line(&f.opening_text);
            }
        } else {
            for sp in &lines[..chunk_lo] {
                pre_tracker.feed_line(sp.as_str(text));
            }
        }
        let synth_open = pre_tracker.opening_line();

        let mut raw_body = String::new();
        if chunk.byte_start + win_start > lines[chunk_lo].byte_start {
            raw_body.push('…');
        }
        raw_body.push_str(&sub[win_start..win_end]);
        if chunk.byte_start + win_end < lines[chunk_hi].byte_end {
            raw_body.push('…');
        }

        let mut span_tracker = pre_tracker;
        span_tracker.feed_str(&raw_body);
        let synth_close = span_tracker.closing_line();

        let mut snippet = String::new();
        if let Some(open_line) = synth_open {
            snippet.push_str(&open_line);
            snippet.push('\n');
        }
        snippet.push_str(&raw_body);
        if let Some(close_line) = synth_close {
            snippet.push('\n');
            snippet.push_str(&close_line);
        }
        if snippet.len() > hard_cap_bytes {
            snippet = safe_trim_fence_bounded(&snippet, hard_cap_bytes);
        }
        return (chunk.start_line, chunk.end_line, snippet);
    }

    // Score each line in `chunk_lo..=chunk_hi`: +3 per query term hit, +5 for full phrase.
    let span_cnt = chunk_hi - chunk_lo + 1;
    let mut line_scores = vec![0u32; span_cnt];
    let mut any_positive = false;
    for (rel, idx) in (chunk_lo..=chunk_hi).enumerate() {
        let l = lines[idx].as_str(text);
        let mut s = 0u32;
        for term in terms {
            if contains_ascii_case_insensitive(l, term) {
                s += 3;
            }
        }
        if (q_low.len() >= 3 || terms.is_empty()) && contains_ascii_case_insensitive(l, q_low) {
            s += 5;
        }
        if s > 0 {
            any_positive = true;
        }
        line_scores[rel] = s;
    }

    // Pick best anchor line by ±3 sliding window sum (skipping 0-score lines when hits exist).
    let mut best_rel = 0usize;
    let mut best_win_score = 0u32;
    for rel in 0..span_cnt {
        if any_positive && line_scores[rel] == 0 {
            continue;
        }
        let w_lo = rel.saturating_sub(3);
        let w_hi = (rel + 3).min(span_cnt - 1);
        let win_sum: u32 = line_scores[w_lo..=w_hi].iter().sum();
        if win_sum > best_win_score
            || (win_sum == best_win_score && line_scores[rel] > line_scores[best_rel])
        {
            best_win_score = win_sum;
            best_rel = rel;
        }
    }
    let best = chunk_lo + best_rel;

    // Expand outward from `best` to enclosing natural paragraph (up to blank lines + extra_context).
    let mut lo = best;
    while lo > chunk_lo && !lines[lo - 1].as_str(text).trim().is_empty() {
        if line_span_bytes(lines, lo - 1, best) > target_bytes {
            break;
        }
        lo -= 1;
    }
    let mut hi = best;
    while hi < chunk_hi && !lines[hi + 1].as_str(text).trim().is_empty() {
        if line_span_bytes(lines, lo, hi + 1) > target_bytes {
            break;
        }
        hi += 1;
    }

    for _ in 0..extra_context {
        if lo > chunk_lo && line_span_bytes(lines, lo - 1, hi) <= target_bytes {
            lo -= 1;
        }
        if hi < chunk_hi && line_span_bytes(lines, lo, hi + 1) <= target_bytes {
            hi += 1;
        }
    }

    // Alternately expand before/after within `chunk_lo..=chunk_hi` up to `target_bytes`.
    loop {
        let mut progressed = false;
        if hi < chunk_hi && line_span_bytes(lines, lo, hi + 1) <= target_bytes {
            hi += 1;
            progressed = true;
        }
        if lo > chunk_lo && line_span_bytes(lines, lo - 1, hi) <= target_bytes {
            lo -= 1;
            progressed = true;
        }
        if !progressed {
            break;
        }
    }

    // If single huge paragraph exceeded `target_bytes`, shrink farther end from `best` first.
    while lo < hi && line_span_bytes(lines, lo, hi) > target_bytes {
        let dist_lo = best.saturating_sub(lo);
        let dist_hi = hi.saturating_sub(best);
        if dist_hi >= dist_lo && hi > best {
            hi -= 1;
        } else if lo < best {
            lo += 1;
        } else {
            break;
        }
    }

    let (settled_lo, settled_hi) = settle_fence_bounds_indexed(
        text,
        lines,
        fences,
        lo,
        hi,
        best,
        target_bytes,
        hard_cap_bytes,
    );

    let body =
        render_fence_balanced_span(text, lines, fences, settled_lo, settled_hi, hard_cap_bytes);
    (settled_lo + 1, settled_hi + 1, body)
}

fn find_unicode_ci_byte_offset(haystack: &str, needle_lower: &str) -> Option<usize> {
    if needle_lower.is_empty() {
        return Some(0);
    }
    if needle_lower.is_ascii() {
        return find_ascii_ci(haystack.as_bytes(), needle_lower.as_bytes());
    }
    if is_caseless_cjk_needle(needle_lower) {
        return haystack.find(needle_lower);
    }
    let needle_chars: Vec<char> = needle_lower.chars().collect();
    if needle_chars.is_empty() {
        return Some(0);
    }
    let mut folded: Vec<(usize, char)> = Vec::with_capacity(haystack.len().min(4096));
    for (byte_idx, ch) in haystack.char_indices() {
        for lc in ch.to_lowercase() {
            folded.push((byte_idx, lc));
        }
    }
    folded
        .windows(needle_chars.len())
        .find(|w| w.iter().zip(&needle_chars).all(|((_, a), b)| a == b))
        .map(|w| w[0].0)
}

fn find_best_byte_offset(sub: &str, terms: &[String], q_low: &str) -> usize {
    if (q_low.len() >= 3 || terms.is_empty())
        && let Some(pos) = find_unicode_ci_byte_offset(sub, q_low)
    {
        return pos.min(sub.len());
    }
    for t in terms {
        if let Some(pos) = find_unicode_ci_byte_offset(sub, t.as_str()) {
            return pos.min(sub.len());
        }
    }
    0
}

fn safe_trim_fence_bounded(s: &str, cap: usize) -> String {
    close_and_trim_fence_bounded(s, cap)
}

/// Renders `lines[lo..=hi]` verbatim and wraps any enclosing oversized open fence with
/// balanced `opening_line` / `closing_line` delimiters so `FenceTracker` is 100% closed.
fn render_fence_balanced_span(
    text: &str,
    lines: &[LineSpan],
    fences: Option<&[DocFenceSpan]>,
    lo: usize,
    hi: usize,
    hard_cap_bytes: usize,
) -> String {
    let (synth_open, synth_close) = if let Some(fences) = fences {
        (
            fence_open_entering(fences, lo).map(|f| f.opening_text.clone()),
            fence_open_after(fences, hi).map(|f| f.closing_text.clone()),
        )
    } else {
        let mut pre_tracker = FenceTracker::new();
        for sp in &lines[..lo] {
            pre_tracker.feed_line(sp.as_str(text));
        }
        let open_line = pre_tracker.opening_line();
        let mut span_tracker = pre_tracker;
        for sp in &lines[lo..=hi] {
            span_tracker.feed_line(sp.as_str(text));
        }
        (open_line, span_tracker.closing_line())
    };

    let mut out = String::new();
    if let Some(open_line) = synth_open {
        out.push_str(&open_line);
        out.push('\n');
    }
    for (i, sp) in lines[lo..=hi].iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(sp.as_str(text));
    }
    if let Some(close_line) = synth_close {
        out.push('\n');
        out.push_str(&close_line);
    }
    if out.len() > hard_cap_bytes {
        safe_trim_fence_bounded(&out, hard_cap_bytes)
    } else {
        out
    }
}

pub(in crate::code_mode) struct Bm25QueryParams<'a> {
    pub(in crate::code_mode) query: &'a str,
    pub(in crate::code_mode) offset: usize,
    pub(in crate::code_mode) limit: Option<usize>,
    pub(in crate::code_mode) context: usize,
    pub(in crate::code_mode) max_bytes: usize,
}

/// Execute sparse query-only BM25 retrieval over `text`, returning fence-balanced centered
/// snippets annotated with `[in: <breadcrumb> (Ls-e)]` headers in natural document order.
pub(in crate::code_mode) fn bm25_query(
    text: &str,
    params: &Bm25QueryParams<'_>,
) -> Result<String, String> {
    let q_trimmed = params.query.trim();
    if q_trimmed.is_empty() {
        return Err("load() option `query` must be a non-empty string".to_owned());
    }
    if params.limit == Some(0) {
        return Ok(String::new());
    }
    let effective_budget = params
        .max_bytes
        .min(super::super::spill_query::MAX_SPILL_QUERY_BYTES);
    if text.trim().is_empty() || effective_budget == 0 {
        return Ok(String::new());
    }
    let profile = DocProfile::analyze(text, None, true);
    bm25_query_with_profile(text, &profile, params)
}

pub(in crate::code_mode) fn bm25_query_with_profile(
    text: &str,
    profile: &DocProfile,
    params: &Bm25QueryParams<'_>,
) -> Result<String, String> {
    let q_trimmed = params.query.trim();
    if q_trimmed.is_empty() {
        return Err("load() option `query` must be a non-empty string".to_owned());
    }
    if params.limit == Some(0) {
        return Ok(String::new());
    }
    let effective_budget = params
        .max_bytes
        .min(super::super::spill_query::MAX_SPILL_QUERY_BYTES);
    if text.trim().is_empty() || effective_budget == 0 || profile.sub_chunks.is_empty() {
        return Ok(String::new());
    }

    let terms = extract_query_terms(q_trimmed);
    let q_low = q_trimmed.to_lowercase();

    // Build query-only term index (zero per-chunk HashMap allocations).
    let mut term_index: HashMap<&str, usize> = HashMap::with_capacity(terms.len());
    for (idx, t) in terms.iter().enumerate() {
        term_index.insert(t.as_str(), idx);
    }
    let num_terms = terms.len();
    let n_chunks = profile.sub_chunks.len();

    let mut term_df = vec![0usize; num_terms];
    let mut scratch_tf = vec![0.0f64; num_terms];
    let mut touched: Vec<usize> = Vec::with_capacity(num_terms);
    struct ChunkTermStats {
        doc_len: usize,
        hits: Vec<(usize, f64)>,
        exact_hit: bool,
    }
    let mut chunk_stats: Vec<ChunkTermStats> = Vec::with_capacity(n_chunks);
    let mut total_doc_len = 0usize;

    for chunk in &profile.sub_chunks {
        let body = &text[chunk.byte_start..chunk.byte_end];
        let mut doc_len = 0usize;

        if num_terms > 0 {
            for_each_token(body, |tok| {
                doc_len += 1;
                if let Some(&tid) = term_index.get(tok) {
                    if scratch_tf[tid] == 0.0 {
                        touched.push(tid);
                    }
                    scratch_tf[tid] += 1.0;
                }
            });
            for_each_token(&chunk.breadcrumb, |tok| {
                if let Some(&tid) = term_index.get(tok) {
                    if scratch_tf[tid] == 0.0 {
                        touched.push(tid);
                    }
                    scratch_tf[tid] += BREADCRUMB_TF_WEIGHT;
                }
            });
        }

        let exact_hit = (q_low.len() >= 3 || num_terms == 0)
            && (contains_ascii_case_insensitive(body, &q_low)
                || contains_ascii_case_insensitive(&chunk.breadcrumb, &q_low));

        let mut hits = Vec::with_capacity(touched.len());
        for &tid in &touched {
            term_df[tid] += 1;
            hits.push((tid, scratch_tf[tid]));
            scratch_tf[tid] = 0.0;
        }
        touched.clear();
        total_doc_len = total_doc_len.saturating_add(doc_len.max(1));
        chunk_stats.push(ChunkTermStats {
            doc_len: doc_len.max(1),
            hits,
            exact_hit,
        });
    }

    let n_docs = (n_chunks as f64).max(1.0);
    let avg_len = (total_doc_len as f64 / n_docs).max(1.0);
    let idfs: Vec<f64> = term_df
        .iter()
        .map(|&df| {
            let df_f = df as f64;
            (((n_docs - df_f + 0.5) / (df_f + 0.5)) + 1.0).ln().max(0.1)
        })
        .collect();

    let mut scored: Vec<(usize, f64)> = Vec::new();
    for (c_idx, stat) in chunk_stats.iter().enumerate() {
        if stat.hits.is_empty() && !stat.exact_hit {
            continue;
        }
        let dl_norm = 1.0 - BM25_B + BM25_B * (stat.doc_len as f64 / avg_len);
        let mut score = 0.0f64;
        for &(tid, tf) in &stat.hits {
            let denom = tf + BM25_K1 * dl_norm;
            if denom > 0.0 {
                score += idfs[tid] * (tf * (BM25_K1 + 1.0)) / denom;
            }
        }
        if stat.exact_hit {
            score += EXACT_PHRASE_BONUS;
        }
        if profile.sub_chunks[c_idx].is_boilerplate {
            score *= BOILERPLATE_PENALTY;
        }
        if score.is_finite() && score > 0.0 {
            scored.push((c_idx, score));
        }
    }

    // Fallback when 0 chunks matched: return compact structural map so caller sees available sections.
    if scored.is_empty() {
        let map_budget = effective_budget.min(4096);
        let prefix = format!(
            "[bm25: 0 matches for {:?}; document structure ({}, {}L)]\n",
            q_trimmed,
            profile.kind.as_str(),
            profile.line_count
        );
        if prefix.len() >= map_budget {
            let cut = floor_char_boundary(&prefix, map_budget);
            return Ok(prefix[..cut].to_owned());
        }
        let map = render_structure_map_only(profile, map_budget - prefix.len());
        return Ok(format!("{prefix}{map}"));
    }

    // Sort descending by BM25 score, breaking ties by earlier start_line.
    scored.sort_by(|&(ia, sa), &(ib, sb)| {
        sb.total_cmp(&sa).then_with(|| {
            profile.sub_chunks[ia]
                .start_line
                .cmp(&profile.sub_chunks[ib].start_line)
        })
    });

    let total_matches = scored.len();
    let start_rank = params.offset.max(1) - 1;
    if start_rank >= total_matches {
        return Ok(String::new());
    }
    let max_k = params.limit.unwrap_or(DEFAULT_TOP_K).min(DEFAULT_TOP_K * 2);
    let page_slice = &scored[start_rank..(start_rank + max_k).min(total_matches)];

    let total_budget = if params.limit.is_some() {
        effective_budget
    } else {
        effective_budget.min(DEFAULT_BM25_TOTAL_BUDGET)
    };
    let footer_reserve = 240usize.min(total_budget / 3);
    let body_pool = total_budget
        .saturating_sub(footer_reserve)
        .max(total_budget.min(64));
    let raw_target = body_pool / page_slice.len().max(1);
    let per_hit_target = raw_target.clamp(64, 2400).min(body_pool);
    let per_hit_hard_cap = (per_hit_target + FENCE_CLOSE_SLACK).min(body_pool);

    struct SelectedHit {
        chunk_idx: usize,
        start_line: usize,
        end_line: usize,
        breadcrumb: String,
        snippet: String,
    }

    let mut selected: Vec<SelectedHit> = Vec::with_capacity(page_slice.len());
    let mut covered_indices: Vec<usize> = Vec::with_capacity(page_slice.len());
    let mut consumed_ranks = 0usize;
    let mut used_bytes = 0usize;
    for &(c_idx, _score) in page_slice {
        let chunk = &profile.sub_chunks[c_idx];
        let (s_ln, e_ln, snippet) = centered_snippet_with_bounds(
            text,
            &profile.lines,
            profile.fences.as_deref(),
            chunk,
            &SnippetQueryOpts {
                terms: &terms,
                q_low: &q_low,
                target_bytes: per_hit_target,
                hard_cap_bytes: per_hit_hard_cap,
                extra_context: params.context.min(5),
            },
        );
        if snippet.is_empty() {
            consumed_ranks += 1;
            continue;
        }
        // Skip duplicate line windows already covered by a higher-ranked hit on multi-line docs.
        let is_multi_line_dup = profile.line_count > 2
            && selected
                .iter()
                .any(|h| s_ln >= h.start_line && e_ln <= h.end_line);
        if is_multi_line_dup {
            covered_indices.push(c_idx);
            consumed_ranks += 1;
            continue;
        }
        let hdr_est = chunk.breadcrumb.len() + 36;
        let cost = hdr_est + snippet.len() + 2;
        if used_bytes + cost > body_pool && !selected.is_empty() {
            break;
        }
        used_bytes += cost;
        covered_indices.push(c_idx);
        consumed_ranks += 1;
        selected.push(SelectedHit {
            chunk_idx: c_idx,
            start_line: s_ln,
            end_line: e_ln,
            breadcrumb: chunk.breadcrumb.clone(),
            snippet,
        });
    }

    // Re-sort selected Top-K hits by natural document line / byte order for coherent reading.
    selected.sort_by(|a, b| {
        a.start_line.cmp(&b.start_line).then_with(|| {
            profile.sub_chunks[a.chunk_idx]
                .byte_start
                .cmp(&profile.sub_chunks[b.chunk_idx].byte_start)
        })
    });

    let mut out = String::with_capacity(used_bytes + 128);
    for (idx, hit) in selected.iter().enumerate() {
        if idx > 0 {
            out.push_str("\n\n");
        }
        let label = if hit.breadcrumb.is_empty() {
            profile.kind.as_str()
        } else {
            hit.breadcrumb.as_str()
        };
        if hit.start_line == hit.end_line {
            out.push_str(&format!("[in: {label} (L{})]\n", hit.start_line));
        } else {
            out.push_str(&format!(
                "[in: {label} (L{}-{})]\n",
                hit.start_line, hit.end_line
            ));
        }
        out.push_str(&hit.snippet);
    }

    // Append `Unshown: L... | ...` hint for remaining matched chunks outside `covered_indices`.
    let mut unshown_parts: Vec<String> = Vec::new();
    for &(c_idx, _) in scored.iter().skip(start_rank + consumed_ranks) {
        if covered_indices.contains(&c_idx) {
            continue;
        }
        let c = &profile.sub_chunks[c_idx];
        let tag = if !c.heading.is_empty() {
            format!("L{}-{} {}", c.start_line, c.end_line, c.heading)
        } else {
            format!("L{}-{}", c.start_line, c.end_line)
        };
        if !unshown_parts.contains(&tag) {
            unshown_parts.push(tag);
        }
        if unshown_parts.len() >= 5 {
            break;
        }
    }
    if !unshown_parts.is_empty() {
        let next_off = start_rank + consumed_ranks + 1;
        let footer = format!(
            "\n\n[Unshown ({} more matches, next_offset={next_off}): {}]",
            total_matches.saturating_sub(start_rank + consumed_ranks),
            unshown_parts.join(" | ")
        );
        if out.len() + footer.len() <= effective_budget {
            out.push_str(&footer);
        }
    }

    if out.len() > effective_budget {
        out = safe_trim_fence_bounded(&out, effective_budget);
    }
    Ok(out)
}
