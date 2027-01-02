//! Structural chunk builders, Markdown boilerplate suppression, balanced inline-link
//! stripping, preview sanitization, and second-level BM25 sub-chunking.
// Adapted in part from QwinkleTee/fastsh (MIT License)

use super::super::floor_char_boundary;
use super::profile::{
    LineSpan, SIG_ATX, SIG_CODE_SYM, SIG_COMMENT, SIG_IN_FENCE, is_horizontal_rule,
    looks_like_code_symbol, parse_atx_heading,
};
use super::{Chunk, DocKind};

const BREADCRUMB_SEG_MAX_BYTES: usize = 72;
const PREVIEW_MAX_BYTES: usize = 110;
const MAX_INLINE_LINK_SCAN_BYTES: usize = 2048;
const MAX_BALANCED_LOOKAHEAD_BYTES: usize = 1024;
const FALLBACK_PARA_MIN_LINES: usize = 12;
const FALLBACK_PARA_MAX_LINES: usize = 32;
const BM25_SUBCHUNK_MIN_LINES: usize = 16;
const BM25_SUBCHUNK_MAX_LINES: usize = 35;
const LONG_SINGLE_LINE_SUBCHUNK_BYTES: usize = 1600;

pub(in crate::code_mode) fn is_boilerplate_heading(raw_heading: &str) -> bool {
    let cleaned = strip_inline_markdown_links(raw_heading);
    let norm: String = cleaned
        .trim_matches(|c: char| !c.is_alphanumeric())
        .to_ascii_lowercase();
    const PREFIXES: &[&str] = &[
        "trait implementations",
        "auto trait implementations",
        "blanket implementations",
        "synthetic implementations",
    ];
    const EXACT: &[&str] = &[
        "references",
        "bibliography",
        "footnotes",
        "see also",
        "external links",
    ];
    PREFIXES.iter().any(|p| norm.starts_with(p)) || EXACT.contains(&norm.as_str())
}

fn find_balanced_closing(s: &str, open_ch: u8, close_ch: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let limit = bytes.len().min(MAX_BALANCED_LOOKAHEAD_BYTES);
    let mut depth = 1usize;
    let mut i = 0usize;
    while i < limit {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if b == open_ch {
            depth += 1;
        } else if b == close_ch {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Strip inline Markdown links `[label](url)` -> `label` (supporting nested brackets in labels
/// and balanced parentheses in URLs such as Wikipedia links) and remove anchor pilcrows.
pub(in crate::code_mode) fn strip_inline_markdown_links(s: &str) -> String {
    let s = if s.len() > MAX_INLINE_LINK_SCAN_BYTES {
        &s[..floor_char_boundary(s, MAX_INLINE_LINK_SCAN_BYTES)]
    } else {
        s
    };
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'['
            && (i == 0 || bytes[i - 1] != b'!')
            && let Some(close_br) = find_balanced_closing(&s[i + 1..], b'[', b']')
        {
            let label = &s[i + 1..i + 1 + close_br];
            let after_br = i + 1 + close_br + 1;
            if bytes.get(after_br) == Some(&b'(')
                && let Some(close_paren) = find_balanced_closing(&s[after_br + 1..], b'(', b')')
            {
                out.push_str(label);
                i = after_br + 1 + close_paren + 1;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap_or('\0');
        let step = ch.len_utf8().max(1);
        if !matches!(ch, '§' | '¶' | '🔗') {
            out.push(ch);
        }
        i += step;
    }
    out.trim_matches(|c: char| c.is_whitespace() || c == '#')
        .to_owned()
}

fn truncate_breadcrumb_seg(s: &str) -> String {
    let clean = strip_inline_markdown_links(s);
    if clean.len() <= BREADCRUMB_SEG_MAX_BYTES {
        return clean;
    }
    let cut = floor_char_boundary(&clean, BREADCRUMB_SEG_MAX_BYTES.saturating_sub(3));
    format!("{}…", clean[..cut].trim_end())
}

fn format_breadcrumb(stack: &[(u8, String)]) -> String {
    let mut out = String::new();
    for (idx, (lvl, title)) in stack.iter().enumerate() {
        if idx > 0 {
            out.push_str(" > ");
        }
        for _ in 0..(*lvl as usize) {
            out.push('#');
        }
        out.push(' ');
        out.push_str(&truncate_breadcrumb_seg(title));
    }
    out
}

fn is_noisy_preview_line(tr: &str) -> bool {
    if tr.is_empty()
        || tr.starts_with("![")
        || is_horizontal_rule(tr)
        || tr.contains("play.rust-lang.org")
        || tr.bytes().filter(|&b| b == b'%').count() >= 4
    {
        return true;
    }
    let lower = tr
        .trim_matches(|c: char| matches!(c, '[' | ']' | '(' | ')' | '`' | '*' | '_' | ' '))
        .to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "run" | "source" | "src" | "copy" | "expand" | "collapse" | "show declaration" | "read"
    )
}

pub(in crate::code_mode) fn extract_preview(
    text: &str,
    lines: &[LineSpan],
    signals: &[u8],
    start_idx: usize,
    end_idx: usize,
    skip_first_heading: bool,
) -> String {
    if lines.is_empty() {
        return String::new();
    }
    let from = if skip_first_heading {
        start_idx.saturating_add(1)
    } else {
        start_idx
    };
    let last_idx = end_idx.min(lines.len() - 1);
    for (idx, span) in lines.iter().enumerate().take(last_idx + 1).skip(from) {
        if signals.get(idx).copied().unwrap_or(0) & SIG_IN_FENCE != 0 {
            continue;
        }
        let raw = span.as_str(text).trim();
        if raw.is_empty() || parse_atx_heading(raw).is_some() || is_noisy_preview_line(raw) {
            continue;
        }
        let cleaned = strip_inline_markdown_links(raw);
        let collapsed: String = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
        if collapsed.is_empty() {
            continue;
        }
        if collapsed.len() <= PREVIEW_MAX_BYTES {
            return collapsed;
        }
        let cut = floor_char_boundary(&collapsed, PREVIEW_MAX_BYTES.saturating_sub(3));
        return format!("{}…", collapsed[..cut].trim_end());
    }
    String::new()
}

pub(in crate::code_mode) fn build_chunks_for_kind(
    text: &str,
    kind: DocKind,
    lines: &[LineSpan],
    signals: &[u8],
) -> (Vec<Chunk>, Vec<Chunk>) {
    if lines.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let chunks = match kind {
        DocKind::Markdown => build_markdown_chunks(text, lines, signals),
        DocKind::Diff => build_diff_chunks(text, lines, signals),
        DocKind::Code => build_code_chunks(text, lines, signals),
        DocKind::Json | DocKind::Table | DocKind::BuildLog | DocKind::Flat => {
            build_paragraph_chunks(text, lines, signals)
        }
    };
    let sub_chunks = split_for_bm25(text, lines, signals, &chunks);
    (chunks, sub_chunks)
}

#[allow(clippy::too_many_arguments)]
fn make_chunk(
    text: &str,
    lines: &[LineSpan],
    signals: &[u8],
    start_idx: usize,
    end_idx: usize,
    level: u8,
    heading: String,
    breadcrumb: String,
    is_boilerplate: bool,
    skip_first_heading: bool,
) -> Chunk {
    let has_code = signals[start_idx..=end_idx]
        .iter()
        .any(|&s| (s & (SIG_IN_FENCE | SIG_CODE_SYM)) != 0);
    let preview = extract_preview(text, lines, signals, start_idx, end_idx, skip_first_heading);
    Chunk {
        start_line: start_idx + 1,
        end_line: end_idx + 1,
        level,
        heading,
        breadcrumb,
        preview,
        is_boilerplate,
        has_code,
        byte_start: lines[start_idx].byte_start,
        byte_end: lines[end_idx].byte_end,
    }
}

fn build_markdown_chunks(text: &str, lines: &[LineSpan], signals: &[u8]) -> Vec<Chunk> {
    let mut heading_positions: Vec<(usize, u8, String)> = Vec::new();
    for (idx, span) in lines.iter().enumerate() {
        if signals[idx] & SIG_ATX != 0
            && let Some((lvl, title)) = parse_atx_heading(span.as_str(text))
        {
            heading_positions.push((idx, lvl, title.to_owned()));
        }
    }
    if heading_positions.is_empty() {
        return build_paragraph_chunks(text, lines, signals);
    }

    let mut chunks = Vec::with_capacity(heading_positions.len() + 1);
    if heading_positions[0].0 > 0 {
        chunks.push(make_chunk(
            text,
            lines,
            signals,
            0,
            heading_positions[0].0 - 1,
            0,
            String::new(),
            "(intro)".to_owned(),
            false,
            false,
        ));
    }

    // Stack of (level, title, is_boilerplate) so child headings inherit boilerplate status
    // and sibling/higher non-boilerplate headings cleanly pop and reset boilerplate state.
    let mut stack: Vec<(u8, String, bool)> = Vec::new();
    for (pos, &(start_idx, lvl, ref title)) in heading_positions.iter().enumerate() {
        let end_idx = heading_positions
            .get(pos + 1)
            .map_or(lines.len() - 1, |next| next.0.saturating_sub(1));
        while stack.last().is_some_and(|&(top_lvl, _, _)| top_lvl >= lvl) {
            stack.pop();
        }
        let parent_boiler = stack.last().is_some_and(|&(_, _, b)| b);
        let self_boiler = parent_boiler || is_boilerplate_heading(title);
        stack.push((lvl, title.clone(), self_boiler));

        let crumb_pairs: Vec<(u8, String)> =
            stack.iter().map(|(l, t, _)| (*l, t.clone())).collect();
        let breadcrumb = format_breadcrumb(&crumb_pairs);
        chunks.push(make_chunk(
            text,
            lines,
            signals,
            start_idx,
            end_idx,
            lvl,
            strip_inline_markdown_links(title),
            breadcrumb,
            self_boiler,
            true,
        ));
    }
    chunks
}

fn build_diff_chunks(text: &str, lines: &[LineSpan], signals: &[u8]) -> Vec<Chunk> {
    let has_diff_git = lines
        .iter()
        .any(|sp| sp.as_str(text).starts_with("diff --git "));
    let mut anchors: Vec<(usize, u8, String)> = Vec::new();
    for (idx, span) in lines.iter().enumerate() {
        let line = span.as_str(text);
        if let Some(rest) = line.strip_prefix("diff --git ") {
            let file_label = rest
                .split_whitespace()
                .last()
                .and_then(|b| b.strip_prefix("b/").or(Some(b)))
                .unwrap_or(rest)
                .to_owned();
            anchors.push((idx, 1, file_label));
        } else if !has_diff_git && let Some(rest) = line.strip_prefix("+++ ") {
            let file_label = rest.strip_prefix("b/").unwrap_or(rest).trim().to_owned();
            let start_idx = if idx > 0
                && lines[idx - 1].as_str(text).starts_with("--- ")
                && anchors.last().is_none_or(|&(prev, _, _)| prev < idx - 1)
            {
                idx - 1
            } else {
                idx
            };
            anchors.push((start_idx, 1, file_label));
        } else if line.starts_with("@@ -")
            && let Some(end_at) = line[3..].find("@@")
        {
            let hunk = line[..3 + end_at + 2].trim().to_owned();
            anchors.push((idx, 2, hunk));
        }
    }
    if anchors.is_empty() {
        return build_paragraph_chunks(text, lines, signals);
    }

    let mut chunks = Vec::with_capacity(anchors.len() + 1);
    if anchors[0].0 > 0 {
        chunks.push(make_chunk(
            text,
            lines,
            signals,
            0,
            anchors[0].0 - 1,
            0,
            String::new(),
            "(diff header)".to_owned(),
            false,
            false,
        ));
    }
    let mut cur_file = String::new();
    for (pos, &(start_idx, lvl, ref label)) in anchors.iter().enumerate() {
        let end_idx = anchors
            .get(pos + 1)
            .map_or(lines.len() - 1, |next| next.0.saturating_sub(1));
        if lvl == 1 {
            cur_file = label.clone();
        }
        let breadcrumb = if lvl == 2 && !cur_file.is_empty() {
            format!("{cur_file} > {label}")
        } else {
            label.clone()
        };
        chunks.push(make_chunk(
            text,
            lines,
            signals,
            start_idx,
            end_idx,
            lvl,
            label.clone(),
            breadcrumb,
            false,
            true,
        ));
    }
    chunks
}

fn compact_code_heading(line: &str) -> String {
    let trimmed = line.trim();
    let before_brace = trimmed
        .split_once('{')
        .map_or(trimmed, |(h, _)| h)
        .trim_end_matches(|c: char| c.is_whitespace() || c == ':');
    if before_brace.len() <= BREADCRUMB_SEG_MAX_BYTES {
        before_brace.to_owned()
    } else {
        let cut = floor_char_boundary(before_brace, BREADCRUMB_SEG_MAX_BYTES.saturating_sub(3));
        format!("{}…", before_brace[..cut].trim_end())
    }
}

fn build_code_chunks(text: &str, lines: &[LineSpan], signals: &[u8]) -> Vec<Chunk> {
    let mut sym_lines: Vec<(usize, String)> = Vec::new();
    for (idx, span) in lines.iter().enumerate() {
        if signals[idx] & (SIG_IN_FENCE | SIG_COMMENT) == 0 {
            let line = span.as_str(text);
            if looks_like_code_symbol(line).is_some() {
                sym_lines.push((idx, compact_code_heading(line)));
            }
        }
    }
    if sym_lines.is_empty() {
        return build_paragraph_chunks(text, lines, signals);
    }
    let mut chunks = Vec::with_capacity(sym_lines.len() + 1);
    if sym_lines[0].0 > 0 {
        chunks.push(make_chunk(
            text,
            lines,
            signals,
            0,
            sym_lines[0].0 - 1,
            0,
            String::new(),
            "(imports/preamble)".to_owned(),
            false,
            false,
        ));
    }
    for (pos, &(start_idx, ref sig_hdr)) in sym_lines.iter().enumerate() {
        let end_idx = sym_lines
            .get(pos + 1)
            .map_or(lines.len() - 1, |next| next.0.saturating_sub(1));
        chunks.push(make_chunk(
            text,
            lines,
            signals,
            start_idx,
            end_idx,
            1,
            sig_hdr.clone(),
            sig_hdr.clone(),
            false,
            true,
        ));
    }
    chunks
}

fn build_paragraph_chunks(text: &str, lines: &[LineSpan], signals: &[u8]) -> Vec<Chunk> {
    let mut chunks = Vec::new();
    let mut start = 0usize;
    for idx in 0..lines.len() {
        let span_len = idx + 1 - start;
        let in_fence = signals[idx] & SIG_IN_FENCE != 0;
        let tr = lines[idx].as_str(text).trim();
        let is_break = !in_fence && (tr.is_empty() || is_horizontal_rule(tr));
        let should_cut = (is_break && span_len >= FALLBACK_PARA_MIN_LINES)
            || (!in_fence && span_len >= FALLBACK_PARA_MAX_LINES)
            || span_len >= FALLBACK_PARA_MAX_LINES * 2;
        if should_cut && idx + 1 < lines.len() {
            let label = format!("L{}-{}", start + 1, idx + 1);
            chunks.push(make_chunk(
                text,
                lines,
                signals,
                start,
                idx,
                0,
                String::new(),
                label,
                false,
                false,
            ));
            start = idx + 1;
        }
    }
    if start < lines.len() {
        let end = lines.len() - 1;
        let label = format!("L{}-{}", start + 1, end + 1);
        chunks.push(make_chunk(
            text,
            lines,
            signals,
            start,
            end,
            0,
            String::new(),
            label,
            false,
            false,
        ));
    }
    chunks
}

fn split_long_single_line_chunk(
    text: &str,
    lines: &[LineSpan],
    chunk: &Chunk,
    out: &mut Vec<Chunk>,
) {
    let slice = &text[chunk.byte_start..chunk.byte_end];
    let start_0 = chunk
        .start_line
        .saturating_sub(1)
        .min(lines.len().saturating_sub(1));
    let end_0 = chunk
        .end_line
        .saturating_sub(1)
        .min(lines.len().saturating_sub(1))
        .max(start_0);
    let mut rel = 0usize;
    while rel < slice.len() {
        let rem = slice.len() - rel;
        let take = if rem <= LONG_SINGLE_LINE_SUBCHUNK_BYTES {
            rem
        } else {
            let raw_end = floor_char_boundary(&slice[rel..], LONG_SINGLE_LINE_SUBCHUNK_BYTES);
            let window = &slice[rel..rel + raw_end];
            window
                .rfind([',', ';', '}', ' ', '\t'])
                .filter(|&p| p >= raw_end / 2)
                .map_or(raw_end.max(1), |p| p + 1)
        };
        let bs = chunk.byte_start + rel;
        let be = bs + take;
        // Resolve exact 1-based line bounds so 2-line chunks (e.g. "```js\n<4KB>") stay
        // monotonic in `CachedStructure::applies_to` and preserve enclosing fence context on L2.
        let (sl, el) = if start_0 == end_0 {
            (chunk.start_line, chunk.end_line)
        } else if be <= lines[start_0].byte_end {
            (start_0 + 1, start_0 + 1)
        } else if bs >= lines[end_0].byte_start {
            (end_0 + 1, end_0 + 1)
        } else {
            (start_0 + 1, end_0 + 1)
        };
        let snippet = slice[rel..rel + take].trim();
        let prev_cut = floor_char_boundary(snippet, PREVIEW_MAX_BYTES.saturating_sub(3));
        let preview = if snippet.len() <= PREVIEW_MAX_BYTES {
            snippet.to_owned()
        } else {
            format!("{}…", &snippet[..prev_cut])
        };
        out.push(Chunk {
            start_line: sl,
            end_line: el,
            level: chunk.level,
            heading: chunk.heading.clone(),
            breadcrumb: format!("{} [bytes {}..{}]", chunk.breadcrumb, bs, be),
            preview,
            is_boilerplate: chunk.is_boilerplate,
            has_code: chunk.has_code,
            byte_start: bs,
            byte_end: be,
        });
        rel += take;
    }
}

/// Second-level chunk splitting for BM25: splits chunks spanning >= 35 lines at non-fenced
/// blank lines (when `sub_len >= 16`) or every 35 lines, and splits giant single-line payloads
/// (e.g. minified JSON/JS) on UTF-8 byte windows so mid-line matches are retrievable.
pub(in crate::code_mode) fn split_for_bm25(
    text: &str,
    lines: &[LineSpan],
    signals: &[u8],
    chunks: &[Chunk],
) -> Vec<Chunk> {
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let line_span = chunk.end_line.saturating_sub(chunk.start_line) + 1;
        let byte_span = chunk.byte_end.saturating_sub(chunk.byte_start);
        if line_span <= 2 && byte_span > LONG_SINGLE_LINE_SUBCHUNK_BYTES * 2 {
            split_long_single_line_chunk(text, lines, chunk, &mut out);
            continue;
        }
        if line_span < BM25_SUBCHUNK_MAX_LINES {
            out.push(chunk.clone());
            continue;
        }
        let start_0 = chunk.start_line - 1;
        let end_0 = (chunk.end_line - 1).min(lines.len() - 1);
        let mut sub_start = start_0;
        for idx in start_0..=end_0 {
            let sub_len = idx + 1 - sub_start;
            let in_fence = signals[idx] & SIG_IN_FENCE != 0;
            let is_blank = !in_fence && lines[idx].as_str(text).trim().is_empty();
            let should_cut = (is_blank && sub_len >= BM25_SUBCHUNK_MIN_LINES)
                || (!in_fence && sub_len >= BM25_SUBCHUNK_MAX_LINES)
                || sub_len >= BM25_SUBCHUNK_MAX_LINES * 2;
            if should_cut && idx < end_0 {
                out.push(make_chunk(
                    text,
                    lines,
                    signals,
                    sub_start,
                    idx,
                    chunk.level,
                    chunk.heading.clone(),
                    chunk.breadcrumb.clone(),
                    chunk.is_boilerplate,
                    sub_start == start_0 && chunk.level > 0,
                ));
                sub_start = idx + 1;
            }
        }
        if sub_start <= end_0 {
            out.push(make_chunk(
                text,
                lines,
                signals,
                sub_start,
                end_0,
                chunk.level,
                chunk.heading.clone(),
                chunk.breadcrumb.clone(),
                chunk.is_boilerplate,
                sub_start == start_0 && chunk.level > 0,
            ));
        }
    }
    out
}
