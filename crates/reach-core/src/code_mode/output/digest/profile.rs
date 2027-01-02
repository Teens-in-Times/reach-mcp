//! Single-pass 7-class `DocKind` classifier (`Json | Table | BuildLog | Markdown | Code | Diff | Flat`).
// Adapted in part from QwinkleTee/fastsh (MIT License)

use super::super::{
    floor_char_boundary, sections::section_has_error_signal, wire_fence::FenceTracker,
};
use super::chunks::build_chunks_for_kind;
use super::{Chunk, DocKind};
use serde_json::Value;

pub(in crate::code_mode) const SIG_IN_FENCE: u8 = 1 << 0;
pub(in crate::code_mode) const SIG_COMMENT: u8 = 1 << 1;
pub(in crate::code_mode) const SIG_HARD_ERR: u8 = 1 << 2;
pub(in crate::code_mode) const SIG_WARN: u8 = 1 << 3;
pub(in crate::code_mode) const SIG_CHATTER: u8 = 1 << 4;
pub(in crate::code_mode) const SIG_CODE_SYM: u8 = 1 << 5;
pub(in crate::code_mode) const SIG_PIPE_ROW: u8 = 1 << 6;
pub(in crate::code_mode) const SIG_ATX: u8 = 1 << 7;

const MAX_JSON_PARSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub(in crate::code_mode) struct LineSpan {
    pub(in crate::code_mode) byte_start: usize,
    pub(in crate::code_mode) byte_end: usize,
    pub(in crate::code_mode) content_end: usize,
}

impl LineSpan {
    #[inline]
    pub(in crate::code_mode) fn as_str<'a>(&self, text: &'a str) -> &'a str {
        &text[self.byte_start..self.content_end]
    }
}

#[derive(Clone, Debug)]
pub(in crate::code_mode) struct DocFenceSpan {
    pub(in crate::code_mode) open_line: usize,
    pub(in crate::code_mode) close_line: Option<usize>,
    pub(in crate::code_mode) opening_text: String,
    pub(in crate::code_mode) closing_text: String,
}

pub(in crate::code_mode) struct DocProfile {
    pub(in crate::code_mode) kind: DocKind,
    pub(in crate::code_mode) byte_len: usize,
    pub(in crate::code_mode) line_count: usize,
    pub(in crate::code_mode) lines: Vec<LineSpan>,
    pub(in crate::code_mode) line_signals: Vec<u8>,
    pub(in crate::code_mode) fences: Option<Vec<DocFenceSpan>>,
    pub(in crate::code_mode) chunks: Vec<Chunk>,
    pub(in crate::code_mode) sub_chunks: Vec<Chunk>,
    pub(in crate::code_mode) parsed_json: Option<Value>,
    pub(in crate::code_mode) ndjson_bookends: Option<(Value, Value, usize)>,
}

pub(in crate::code_mode) fn collect_line_spans(text: &str) -> Vec<LineSpan> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut offset = 0usize;
    for raw in text.split_inclusive('\n') {
        let byte_start = offset;
        let byte_end = offset + raw.len();
        let no_nl = raw.strip_suffix('\n').unwrap_or(raw);
        let no_cr = no_nl.strip_suffix('\r').unwrap_or(no_nl);
        let content_end = byte_start + no_cr.len();
        out.push(LineSpan {
            byte_start,
            byte_end,
            content_end,
        });
        offset = byte_end;
    }
    out
}

#[inline]
pub(in crate::code_mode) fn is_source_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with("* ")
        || trimmed == "*"
        || trimmed.starts_with("*/")
        || trimmed.starts_with("# ")
        || trimmed == "#"
        || trimmed.starts_with("#!")
}

fn update_block_comment_state(trimmed: &str, in_block_comment: &mut bool) -> bool {
    if *in_block_comment {
        if let Some(pos) = trimmed.find("*/") {
            let after = &trimmed[pos + 2..];
            *in_block_comment = after
                .find("/*")
                .is_some_and(|open| !after[open + 2..].contains("*/"));
        }
        return true;
    }
    if trimmed.starts_with("//") || trimmed.starts_with('#') {
        return false;
    }
    if let Some(open) = trimmed.strip_prefix("/*") {
        if !open.contains("*/") {
            *in_block_comment = true;
        }
        return true;
    }
    false
}

pub(in crate::code_mode) fn parse_atx_heading(line: &str) -> Option<(u8, &str)> {
    let bytes = line.as_bytes();
    let mut indent = 0usize;
    while indent < bytes.len() && bytes[indent] == b' ' {
        indent += 1;
    }
    if indent > 3 || indent >= bytes.len() || bytes[indent] != b'#' {
        return None;
    }
    let mut hashes = 0usize;
    while indent + hashes < bytes.len() && bytes[indent + hashes] == b'#' {
        hashes += 1;
    }
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = &line[indent + hashes..];
    if !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let title = rest.trim().trim_end_matches('#').trim();
    (!title.is_empty()).then_some((hashes as u8, title))
}

pub(in crate::code_mode) fn is_horizontal_rule(trimmed: &str) -> bool {
    if trimmed.len() < 3 {
        return false;
    }
    let mut marker: Option<u8> = None;
    let mut count = 0usize;
    for b in trimmed.bytes() {
        if b == b' ' || b == b'\t' {
            continue;
        }
        if matches!(b, b'-' | b'*' | b'_') {
            if let Some(m) = marker {
                if m != b {
                    return false;
                }
            } else {
                marker = Some(b);
            }
            count += 1;
        } else {
            return false;
        }
    }
    count >= 3
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn has_ident_after_kw(rest: &str, require_upper_or_delim: bool) -> bool {
    let t = rest.trim_start();
    let Some(&first) = t.as_bytes().first() else {
        return false;
    };
    if !is_ident_start(first) {
        return false;
    }
    if require_upper_or_delim {
        if first.is_ascii_uppercase() {
            return true;
        }
        let ident_len = t
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'$')
            .count();
        let after = t[ident_len..].trim_start();
        return after.starts_with('=')
            || after.starts_with('<')
            || after.starts_with('{')
            || after.starts_with('(')
            || after.starts_with(':');
    }
    true
}

pub(in crate::code_mode) fn looks_like_code_symbol(line: &str) -> Option<&'static str> {
    let bytes = line.as_bytes();
    let indent = bytes
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count();
    if indent > 12 {
        return None;
    }
    let tr = &line[indent..];
    let stripped = tr
        .strip_prefix("pub(crate) ")
        .or_else(|| tr.strip_prefix("pub(super) "))
        .or_else(|| tr.strip_prefix("pub "))
        .or_else(|| tr.strip_prefix("export default "))
        .or_else(|| tr.strip_prefix("export "))
        .or_else(|| tr.strip_prefix("private "))
        .or_else(|| tr.strip_prefix("protected "))
        .or_else(|| tr.strip_prefix("public "))
        .unwrap_or(tr);
    let stripped = stripped
        .strip_prefix("async ")
        .or_else(|| stripped.strip_prefix("unsafe "))
        .unwrap_or(stripped);

    for &(kw, kind, strict) in &[
        ("fn ", "fn", false),
        ("const fn ", "fn", false),
        ("struct ", "struct", true),
        ("enum ", "enum", true),
        ("trait ", "trait", true),
        ("impl<", "impl", false),
        ("impl ", "impl", true),
        ("mod ", "mod", false),
        ("def ", "def", false),
        ("class ", "class", true),
        ("function ", "function", false),
        ("interface ", "interface", true),
        ("type ", "type", true),
        ("func ", "func", false),
        ("package ", "package", false),
    ] {
        if let Some(rest) = stripped.strip_prefix(kw)
            && (kw == "impl<" || has_ident_after_kw(rest, strict))
        {
            return Some(kind);
        }
    }
    if tr.starts_with("#include <") || tr.starts_with("#include \"") {
        return Some("include");
    }
    None
}

fn count_minified_js_signals(line: &str) -> usize {
    if line.len() < 512 {
        return 0;
    }
    let sample = &line[..floor_char_boundary(line, 16_384)];
    let mut hits = 0usize;
    for pat in [
        "function(",
        "function ",
        "=>",
        ";const ",
        ";let ",
        ";var ",
        ";return ",
    ] {
        hits += sample.matches(pat).take(4).count();
    }
    hits / 2
}

fn is_yaml_kv_line(tr: &str) -> bool {
    if tr.is_empty() || tr.starts_with('#') || tr.starts_with("//") || tr.starts_with('-') {
        return false;
    }
    let Some((key, rest)) = tr.split_once(':') else {
        return false;
    };
    !key.is_empty()
        && key.len() <= 48
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && (rest.is_empty() || rest.starts_with(' '))
}

fn is_shell_construct_line(tr: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "set -e", "set -u", "set -o ", "export ", "if [", "if [[", "fi", "then", "elif [", "for ",
        "done", "case ", "esac",
    ];
    PREFIXES
        .iter()
        .any(|p| tr == *p || (p.ends_with(' ') && tr.starts_with(p)))
}

fn is_pipe_table_row(tr: &str) -> bool {
    tr.len() >= 5
        && tr.starts_with('|')
        && tr.ends_with('|')
        && tr.bytes().filter(|&b| b == b'|').count() >= 3
}

fn count_csv_commas(tr: &str) -> Option<usize> {
    if tr.is_empty()
        || tr.starts_with('#')
        || tr.starts_with("//")
        || tr.starts_with('{')
        || tr.starts_with('[')
        || tr.starts_with('|')
    {
        return None;
    }
    let mut in_quote = false;
    let mut commas = 0usize;
    let mut tabs = 0usize;
    let bytes = tr.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                if in_quote && bytes.get(i + 1) == Some(&b'"') {
                    i += 2;
                    continue;
                }
                in_quote = !in_quote;
            }
            b',' if !in_quote => commas += 1,
            b'\t' if !in_quote => tabs += 1,
            _ => {}
        }
        i += 1;
    }
    if commas >= 2 {
        Some(commas.min(63))
    } else if tabs >= 2 {
        Some(64 + tabs.min(63))
    } else {
        None
    }
}

#[inline]
fn starts_with_ascii_ci(s: &str, prefix_lower: &[u8]) -> bool {
    s.len() >= prefix_lower.len()
        && s.as_bytes()[..prefix_lower.len()].eq_ignore_ascii_case(prefix_lower)
}

#[inline]
fn contains_ascii_ci(s: &str, needle_lower: &[u8]) -> bool {
    let hb = s.as_bytes();
    let nlen = needle_lower.len();
    if nlen == 0 {
        return true;
    }
    if nlen > hb.len() {
        return false;
    }
    let b0_lo = needle_lower[0];
    let b0_hi = b0_lo.to_ascii_uppercase();
    let rest = &needle_lower[1..];
    let last_start = hb.len() - nlen;
    let mut pos = 0usize;
    while pos <= last_start {
        let found = if b0_lo == b0_hi {
            memchr::memchr(b0_lo, &hb[pos..=last_start])
        } else {
            memchr::memchr2(b0_lo, b0_hi, &hb[pos..=last_start])
        };
        let Some(rel) = found else {
            return false;
        };
        let idx = pos + rel;
        if hb[idx + 1..idx + nlen].eq_ignore_ascii_case(rest) {
            return true;
        }
        pos = idx + 1;
    }
    false
}

fn classify_log_signals(trimmed: &str) -> (bool, bool, bool) {
    if trimmed.is_empty() {
        return (false, false, false);
    }
    let sample = if trimmed.len() > 512 {
        &trimmed[..floor_char_boundary(trimmed, 512)]
    } else {
        trimmed
    };
    let hard_err = section_has_error_signal(sample)
        || sample.starts_with("E   ")
        || sample.starts_with("FAIL ")
        || sample.contains(": error TS")
        || sample.contains(": fatal error:");
    let warn = starts_with_ascii_ci(sample, b"warning:")
        || starts_with_ascii_ci(sample, b"warning[")
        || starts_with_ascii_ci(sample, b"[warn]")
        || starts_with_ascii_ci(sample, b"warn ")
        || contains_ascii_ci(sample, b": warning:");
    let chatter = sample.starts_with("Compiling ")
        || sample.starts_with("Checking ")
        || sample.starts_with("Finished ")
        || sample.starts_with("Running ")
        || sample.starts_with("Downloading ")
        || sample.starts_with("Downloaded ")
        || sample.starts_with("Building ")
        || sample.starts_with("Fresh ")
        || sample.starts_with("=== RUN ")
        || sample.starts_with("--- PASS:")
        || sample.starts_with("PASS ")
        || (sample.starts_with("test ")
            && (sample.ends_with(" ... ok")
                || sample.ends_with(" ... FAILED")
                || sample.ends_with(" ... ignored")))
        || (sample.starts_with("---- ") && sample.ends_with(" ----"))
        || sample.starts_with("--> ")
        || (sample.contains("--> ") && sample.contains(':') && trimmed.len() < 160)
        || starts_with_ascii_ci(sample, b"[info]")
        || starts_with_ascii_ci(sample, b"info ")
        || starts_with_ascii_ci(sample, b"collecting ")
        || (starts_with_ascii_ci(sample, b"collected ") && contains_ascii_ci(sample, b" item"));
    (hard_err, warn, chatter)
}

struct DetectedJson {
    parsed: Option<Value>,
    ndjson_bookends: Option<(Value, Value, usize)>,
}

fn looks_like_truncated_json_start(trimmed: &str) -> bool {
    if let Some(rest) = trimmed.strip_prefix('{') {
        let next = rest.trim_start();
        next.starts_with('"') || next.starts_with('}')
    } else if let Some(rest) = trimmed.strip_prefix('[') {
        let next = rest.trim_start();
        next.starts_with('{') || next.starts_with('[')
    } else {
        false
    }
}

fn try_detect_json(
    text: &str,
    lines: &[LineSpan],
    kind_hint: Option<&str>,
) -> Option<DetectedJson> {
    let trimmed = text.trim();
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        return None;
    }
    if trimmed.len() <= MAX_JSON_PARSE_BYTES
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
    {
        return Some(DetectedJson {
            parsed: Some(val),
            ndjson_bookends: None,
        });
    }
    if kind_hint == Some("json") {
        return Some(DetectedJson {
            parsed: None,
            ndjson_bookends: None,
        });
    }
    // Check NDJSON: first two non-empty lines are valid JSON objects/arrays AND sampled subsequent
    // non-empty lines remain predominantly JSON-like (preventing 2 JSON lines + 1000 prose lines).
    let non_empty: Vec<&str> = lines
        .iter()
        .filter_map(|sp| {
            let t = sp.as_str(text).trim();
            (!t.is_empty()).then_some(t)
        })
        .collect();
    if let [first_s, second_s, ..] = non_empty.as_slice()
        && (first_s.starts_with('{') || first_s.starts_with('['))
        && (second_s.starts_with('{') || second_s.starts_with('['))
        && first_s.len() <= 256 * 1024
        && second_s.len() <= 256 * 1024
        && let (Ok(first_v), Ok(_second_v)) = (
            serde_json::from_str::<Value>(first_s),
            serde_json::from_str::<Value>(second_s),
        )
    {
        let total_records = non_empty.len();
        let step = (total_records / 16).max(1);
        let mut sampled = 0usize;
        let mut json_like = 0usize;
        for row in non_empty.iter().step_by(step).take(16) {
            sampled += 1;
            if row.starts_with('{') || row.starts_with('[') {
                json_like += 1;
            }
        }
        if sampled == 0 || json_like * 100 / sampled >= 80 {
            let last_v = non_empty
                .last()
                .and_then(|t| serde_json::from_str::<Value>(t).ok())
                .unwrap_or_else(|| first_v.clone());
            return Some(DetectedJson {
                parsed: None,
                ndjson_bookends: Some((first_v, last_v, total_records)),
            });
        }
    }
    if lines.len() <= 2
        && text.len() > 1024
        && trimmed.contains("\":")
        && looks_like_truncated_json_start(trimmed)
    {
        return Some(DetectedJson {
            parsed: None,
            ndjson_bookends: None,
        });
    }
    None
}

impl DocProfile {
    pub(in crate::code_mode) fn analyze(
        text: &str,
        kind_hint: Option<&str>,
        build_chunks: bool,
    ) -> Self {
        let lines = collect_line_spans(text);
        let line_count = lines.len();
        let byte_len = text.len();

        if let Some(DetectedJson {
            parsed: parsed_json,
            ndjson_bookends,
        }) = try_detect_json(text, &lines, kind_hint)
        {
            let line_signals = vec![0u8; line_count];
            let (chunks, sub_chunks) = if build_chunks {
                build_chunks_for_kind(text, DocKind::Json, &lines, &line_signals)
            } else {
                (Vec::new(), Vec::new())
            };
            return Self {
                kind: DocKind::Json,
                byte_len,
                line_count,
                lines,
                line_signals,
                fences: None,
                chunks,
                sub_chunks,
                parsed_json,
                ndjson_bookends,
            };
        }

        let is_log_hint = matches!(kind_hint, Some("log" | "failed"));
        let mut line_signals = Vec::with_capacity(line_count);
        let mut fences: Vec<DocFenceSpan> = Vec::new();
        let mut fence = FenceTracker::new();
        let mut fence_open = false;
        let mut in_block_comment = false;

        let mut has_diff_git = false;
        let mut has_diff_minus = false;
        let mut has_diff_plus = false;
        let mut has_diff_hunk = false;

        let mut code_sym_cnt = 0usize;
        let mut yaml_kv_cnt = 0usize;
        let mut shell_kw_cnt = 0usize;
        let mut has_shebang = false;

        let mut sample_non_empty = 0usize;
        let mut pipe_rows = 0usize;
        let mut csv_hist = [0u16; 128];

        let mut heading_cnt = 0usize;
        let mut h2_plus_cnt = 0usize;

        let mut hard_err = 0usize;
        let mut warn_cnt = 0usize;
        let mut chatter_or_pass = 0usize;

        for (idx, span) in lines.iter().enumerate() {
            let line = span.as_str(text);
            let was_open = fence_open;
            fence.feed_line(line);
            let now_open = fence.is_open();
            fence_open = now_open;
            if !was_open && now_open {
                if let (Some(opening_text), Some(closing_text)) =
                    (fence.opening_line(), fence.closing_line())
                {
                    fences.push(DocFenceSpan {
                        open_line: idx,
                        close_line: None,
                        opening_text,
                        closing_text,
                    });
                }
            } else if was_open
                && !now_open
                && let Some(last) = fences.last_mut()
            {
                last.close_line = Some(idx);
            }
            let in_or_on_fence = was_open || now_open;

            let mut sig = 0u8;
            if in_or_on_fence {
                sig |= SIG_IN_FENCE;
            }
            let tr = line.trim();
            if idx == 0 && line.starts_with("#!") {
                has_shebang = true;
            }

            if !in_or_on_fence {
                let in_blk = update_block_comment_state(tr, &mut in_block_comment);
                if in_blk || is_source_comment_line(tr) {
                    sig |= SIG_COMMENT;
                }

                if idx < 400 {
                    if line.starts_with("diff --git ") {
                        has_diff_git = true;
                    } else if line.starts_with("--- a/")
                        || line.starts_with("--- \"a/")
                        || line.starts_with("--- /dev/null")
                        || (line.starts_with("--- ") && line.len() > 4 && !is_horizontal_rule(tr))
                    {
                        has_diff_minus = true;
                    } else if line.starts_with("+++ b/")
                        || line.starts_with("+++ \"b/")
                        || line.starts_with("+++ /dev/null")
                        || (line.starts_with("+++ ") && line.len() > 4)
                    {
                        has_diff_plus = true;
                    } else if line.starts_with("@@ -") && line.contains(" @@") {
                        has_diff_hunk = true;
                    }
                }

                if sig & SIG_COMMENT == 0 && idx < 300 {
                    if looks_like_code_symbol(line).is_some() {
                        sig |= SIG_CODE_SYM;
                        code_sym_cnt += 1;
                    } else if idx < 4 {
                        let minified = count_minified_js_signals(line);
                        if minified > 0 {
                            sig |= SIG_CODE_SYM;
                            code_sym_cnt += minified;
                        }
                    }
                    if is_yaml_kv_line(tr) {
                        yaml_kv_cnt += 1;
                    }
                    if is_shell_construct_line(tr) {
                        shell_kw_cnt += 1;
                    }
                }

                if idx < 200 && !tr.is_empty() {
                    sample_non_empty += 1;
                    if is_pipe_table_row(tr) {
                        sig |= SIG_PIPE_ROW;
                        pipe_rows += 1;
                    } else if let Some(bucket) = count_csv_commas(tr) {
                        csv_hist[bucket] = csv_hist[bucket].saturating_add(1);
                    }
                }

                if !in_blk && let Some((lvl, _)) = parse_atx_heading(line) {
                    sig |= SIG_ATX;
                    heading_cnt += 1;
                    if lvl >= 2 {
                        h2_plus_cnt += 1;
                    }
                }
            } else if idx < 300 && looks_like_code_symbol(line).is_some() {
                sig |= SIG_CODE_SYM;
            }

            if is_log_hint || ((sig & (SIG_COMMENT | SIG_ATX)) == 0 && !in_or_on_fence) {
                let (is_err, is_warn, is_chat) = classify_log_signals(tr);
                if is_err {
                    sig |= SIG_HARD_ERR;
                    hard_err += 1;
                }
                if is_warn {
                    sig |= SIG_WARN;
                    warn_cnt += 1;
                }
                if is_chat {
                    sig |= SIG_CHATTER;
                    chatter_or_pass += 1;
                }
            }

            line_signals.push(sig);
        }

        let max_csv = csv_hist.iter().copied().max().unwrap_or(0) as usize;
        let crit_cnt = hard_err;

        let kind = if has_diff_git || (has_diff_minus && has_diff_plus && has_diff_hunk) {
            DocKind::Diff
        } else if chatter_or_pass >= 5
            || (crit_cnt >= 2 && chatter_or_pass >= 2)
            || (kind_hint == Some("log")
                && (hard_err >= 1 || warn_cnt >= 2 || chatter_or_pass >= 1))
        {
            DocKind::BuildLog
        } else if kind_hint == Some("failed") && crit_cnt >= 1 {
            DocKind::Flat
        } else if kind_hint == Some("csv")
            || (sample_non_empty >= 4
                && (pipe_rows * 100 / sample_non_empty >= 60
                    || max_csv * 100 / sample_non_empty >= 60))
        {
            DocKind::Table
        } else if code_sym_cnt >= 3 && kind_hint != Some("md") {
            DocKind::Code
        } else if kind_hint != Some("md")
            && h2_plus_cnt == 0
            && (has_shebang || code_sym_cnt >= 1 || yaml_kv_cnt >= 3 || shell_kw_cnt >= 2)
        {
            if code_sym_cnt >= 1 {
                DocKind::Code
            } else {
                DocKind::Flat
            }
        } else if heading_cnt >= 2 || (heading_cnt >= 1 && kind_hint == Some("md")) {
            DocKind::Markdown
        } else {
            DocKind::Flat
        };

        let (chunks, sub_chunks) = if build_chunks {
            build_chunks_for_kind(text, kind, &lines, &line_signals)
        } else {
            (Vec::new(), Vec::new())
        };

        Self {
            kind,
            byte_len,
            line_count,
            lines,
            line_signals,
            fences: Some(fences),
            chunks,
            sub_chunks,
            parsed_json: None,
            ndjson_bookends: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::looks_like_code_symbol;

    #[test]
    fn looks_like_code_symbol_recognizes_rust_scoped_visibility_prefixes() {
        assert_eq!(
            looks_like_code_symbol("pub(crate) fn helper() {}"),
            Some("fn")
        );
        assert_eq!(
            looks_like_code_symbol("pub(super) struct Guard;"),
            Some("struct")
        );
        assert_eq!(looks_like_code_symbol("pub enum Mode { A }"), Some("enum"));
        assert_eq!(
            looks_like_code_symbol("    pub(crate) async fn run() {}"),
            Some("fn")
        );
    }
}
