//! Structured 7-class spill distillation renderers (`Json`, `Table`, `BuildLog`,
//! `Markdown`, `Code`, `Diff`, `Flat`) within strict byte and CommonMark fence budgets.
// Adapted in part from QwinkleTee/fastsh (MIT License)

use super::super::{floor_char_boundary, render::truncate_head_tail};
use super::profile::{DocProfile, LineSpan, SIG_HARD_ERR, SIG_PIPE_ROW, SIG_WARN};
use super::{Chunk, DocKind, close_and_trim_fence_bounded};
use serde_json::Value;

const MIN_STRUCTURED_BUDGET_BYTES: usize = 480;
const JSON_MAX_DEPTH: usize = 4;
const JSON_MAX_KEYS: usize = 12;
const JSON_MAX_STR_BYTES: usize = 80;
const TABLE_MAX_SAMPLE_ROWS: usize = 8;
const LOG_PANIC_BLOCK_MAX_LINES: usize = 64;
const LOG_ERR_BLOCK_MAX_LINES: usize = 14;
const LOG_WARN_BLOCK_MAX_LINES: usize = 20;

fn spill_footer(
    total_bytes: usize,
    total_lines: usize,
    kind: DocKind,
    key: &str,
    can_jq: bool,
) -> String {
    let hint = if can_jq {
        format!("load(\"{key}\", {{jq}}) or load(\"{key}\", {{query}})")
    } else {
        format!("load(\"{key}\", {{query}})")
    };
    format!(
        "\n... [{total_bytes} bytes ({total_lines} lines, {kind_str}) -> saved in load(\"{key}\"); filter in JS without re-running, or {hint}] ...",
        kind_str = kind.as_str(),
    )
}

fn spill_section_footer(
    total_bytes: usize,
    total_lines: usize,
    kind: DocKind,
    key: &str,
    section_name: &str,
    can_jq: bool,
) -> String {
    let sec_json =
        serde_json::to_string(section_name).unwrap_or_else(|_| format!("\"{section_name}\""));
    let hint = if can_jq {
        format!("load(\"{key}\", {{section: {sec_json}, jq}})")
    } else {
        format!("load(\"{key}\", {{section: {sec_json}, query}})")
    };
    format!(
        "\n... [{total_bytes}B ({total_lines}L, {kind_str}) -> {hint}] ...",
        kind_str = kind.as_str(),
    )
}

/// Entry point called by `sections::budget_sections` for each oversized `=== <key> ===` section.
/// Applies 7-class semantic distillation (JSON skeleton, BuildLog error blocks, Diff/Code/Markdown
/// outline, Table sample) whenever `spill_key` is present and the section has sufficient budget,
/// falling back seamlessly to `truncate_head_tail` for `DocKind::Flat` or tight budgets.
pub(in crate::code_mode) fn render_spilled_section(
    text: &str,
    max_bytes: usize,
    spill_key: Option<&str>,
    section_name: &str,
) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    if text.len() <= max_bytes {
        return close_and_trim_fence_bounded(text, max_bytes);
    }
    let Some(key) = spill_key else {
        return close_and_trim_fence_bounded(&truncate_head_tail(text, max_bytes, None), max_bytes);
    };
    if max_bytes < MIN_STRUCTURED_BUDGET_BYTES {
        return close_and_trim_fence_bounded(&truncate_head_tail(text, max_bytes, None), max_bytes);
    }

    let profile = DocProfile::analyze(text, None, true);
    if profile.kind == DocKind::Flat {
        return close_and_trim_fence_bounded(&truncate_head_tail(text, max_bytes, None), max_bytes);
    }

    let footer = spill_section_footer(
        profile.byte_len,
        profile.line_count,
        profile.kind,
        key,
        section_name,
        profile.parsed_json.is_some(),
    );
    if footer.len() + 96 >= max_bytes {
        return close_and_trim_fence_bounded(&truncate_head_tail(text, max_bytes, None), max_bytes);
    }
    let body_budget = max_bytes - footer.len();

    let body = match profile.kind {
        DocKind::Json => render_json_digest(text, &profile, body_budget),
        DocKind::Table => render_table_digest(text, &profile, body_budget),
        DocKind::BuildLog => render_build_log_digest(text, &profile, body_budget),
        DocKind::Markdown | DocKind::Code | DocKind::Diff => {
            render_chunk_map_digest(text, &profile, body_budget)
        }
        DocKind::Flat => None,
    };

    let Some(mut rendered_body) = body else {
        return close_and_trim_fence_bounded(&truncate_head_tail(text, max_bytes, None), max_bytes);
    };

    rendered_body = close_and_trim_fence_bounded(&rendered_body, body_budget);
    if rendered_body.is_empty() {
        return close_and_trim_fence_bounded(&truncate_head_tail(text, max_bytes, None), max_bytes);
    }

    let mut out = String::with_capacity(rendered_body.len() + footer.len());
    out.push_str(&rendered_body);
    out.push_str(&footer);
    close_and_trim_fence_bounded(&out, max_bytes)
}

/// Entry point called by `render_collected` when non-sectioned output exceeds budget.
/// Preserves exact `truncate_head_tail` behavior when `spill_key` is `None`, budget is tiny,
/// or document is `DocKind::Flat` (preserving `starts_with(HEAD)` and `ends_with(TAIL)` invariants).
#[cfg(test)]
pub(in crate::code_mode) fn render_spilled_with_digest(
    text: &str,
    max_bytes: usize,
    spill_key: Option<&str>,
) -> String {
    let mut cached_profile = None;
    render_spilled_with_profile(text, max_bytes, spill_key, &mut cached_profile)
}

/// Entry point called by `render_collected` that reuses a pre-analyzed `DocProfile` across
/// wire-cap convergence iterations so `DocProfile::analyze` executes at most once per cell drain.
pub(in crate::code_mode) fn render_spilled_with_profile(
    text: &str,
    max_bytes: usize,
    spill_key: Option<&str>,
    cached_profile: &mut Option<DocProfile>,
) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let Some(key) = spill_key else {
        return truncate_head_tail(text, max_bytes, None);
    };
    if max_bytes < MIN_STRUCTURED_BUDGET_BYTES {
        return truncate_head_tail(text, max_bytes, Some(key));
    }

    let profile = cached_profile.get_or_insert_with(|| DocProfile::analyze(text, None, true));
    if profile.kind == DocKind::Flat {
        return truncate_head_tail(text, max_bytes, Some(key));
    }

    let footer = spill_footer(
        profile.byte_len,
        profile.line_count,
        profile.kind,
        key,
        profile.parsed_json.is_some(),
    );
    if footer.len() + 96 >= max_bytes {
        return truncate_head_tail(text, max_bytes, Some(key));
    }
    let body_budget = max_bytes - footer.len();

    let body = match profile.kind {
        DocKind::Json => render_json_digest(text, profile, body_budget),
        DocKind::Table => render_table_digest(text, profile, body_budget),
        DocKind::BuildLog => render_build_log_digest(text, profile, body_budget),
        DocKind::Markdown | DocKind::Code | DocKind::Diff => {
            render_chunk_map_digest(text, profile, body_budget)
        }
        DocKind::Flat => None,
    };

    let Some(mut rendered_body) = body else {
        return truncate_head_tail(text, max_bytes, Some(key));
    };

    // Ensure no unclosed CommonMark fence leaks out of `rendered_body` into `footer`,
    // even when `rendered_body.len() <= body_budget`.
    rendered_body = close_and_trim_fence_bounded(&rendered_body, body_budget);
    if rendered_body.is_empty() {
        return truncate_head_tail(text, max_bytes, Some(key));
    }

    let mut out = String::with_capacity(rendered_body.len() + footer.len());
    out.push_str(&rendered_body);
    out.push_str(&footer);
    close_and_trim_fence_bounded(&out, max_bytes)
}

fn format_json_str_preview(s: &str) -> String {
    if s.len() <= JSON_MAX_STR_BYTES {
        serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
    } else {
        let cut = floor_char_boundary(s, JSON_MAX_STR_BYTES);
        let prefix = &s[..cut];
        let quoted = serde_json::to_string(prefix).unwrap_or_else(|_| "\"...\"".to_owned());
        let inner = quoted.strip_suffix('"').unwrap_or(&quoted);
        format!("{inner}… (+{}B)\"", s.len() - cut)
    }
}

pub(in crate::code_mode) fn json_skeleton(
    val: &Value,
    depth: usize,
    indent: usize,
    out: &mut String,
) {
    let pad = "  ".repeat(indent);
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&format_json_str_preview(s)),
        Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]");
                return;
            }
            if depth >= JSON_MAX_DEPTH {
                out.push_str(&format!("[… ({} items)]", arr.len()));
                return;
            }
            let has_compound = arr.iter().take(4).any(|v| v.is_object() || v.is_array());
            let sample_cap = if has_compound { 1 } else { 3 };
            let take_n = arr.len().min(sample_cap);
            if !has_compound {
                out.push('[');
                for (i, item) in arr.iter().take(take_n).enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    json_skeleton(item, depth + 1, indent, out);
                }
                if arr.len() > take_n {
                    out.push_str(&format!(", … (+{} more items)", arr.len() - take_n));
                }
                out.push(']');
                return;
            }
            out.push_str("[\n");
            let child_pad = "  ".repeat(indent + 1);
            for (i, item) in arr.iter().take(take_n).enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                out.push_str(&child_pad);
                json_skeleton(item, depth + 1, indent + 1, out);
            }
            if arr.len() > take_n {
                out.push_str(&format!(
                    "\n{child_pad}// … (+{} more items)",
                    arr.len() - take_n
                ));
            }
            out.push('\n');
            out.push_str(&pad);
            out.push(']');
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            if depth >= JSON_MAX_DEPTH {
                out.push_str(&format!("{{… ({} keys)}}", map.len()));
                return;
            }
            out.push_str("{\n");
            let child_pad = "  ".repeat(indent + 1);
            let take_n = map.len().min(JSON_MAX_KEYS);
            for (i, (k, v)) in map.iter().take(take_n).enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                let key_str = serde_json::to_string(k).unwrap_or_else(|_| format!("\"{k}\""));
                out.push_str(&child_pad);
                out.push_str(&key_str);
                out.push_str(": ");
                json_skeleton(v, depth + 1, indent + 1, out);
            }
            if map.len() > take_n {
                out.push_str(&format!(
                    "\n{child_pad}// … (+{} more keys)",
                    map.len() - take_n
                ));
            }
            out.push('\n');
            out.push_str(&pad);
            out.push('}');
        }
    }
}

fn scan_truncated_json_top_keys(text: &str, max_keys: usize) -> Vec<String> {
    let trimmed = text.trim_start();
    let bytes = trimmed.as_bytes();
    if bytes.first() != Some(&b'{') {
        return Vec::new();
    }
    let cap = bytes.len().min(512 * 1024);
    let mut keys = Vec::new();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < cap && keys.len() < max_keys {
        match bytes[i] {
            b'"' => {
                let str_start = i + 1;
                i += 1;
                while i < cap {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
                let str_end = i.min(cap);
                i += 1;
                if depth == 1 {
                    let mut j = i;
                    while j < cap && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < cap && bytes[j] == b':' {
                        let raw_key = &trimmed[str_start..str_end];
                        let k_cut = floor_char_boundary(raw_key, 48);
                        keys.push(raw_key[..k_cut].to_owned());
                    }
                }
            }
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    keys
}

fn render_json_digest(text: &str, profile: &DocProfile, budget: usize) -> Option<String> {
    let mut out = String::new();
    if let Some(ref val) = profile.parsed_json {
        let root_desc = match val {
            Value::Object(m) => format!("object with {} top-level keys", m.len()),
            Value::Array(a) => format!("array with {} items", a.len()),
            _ => "scalar value".to_owned(),
        };
        out.push_str(&format!(
            "[digest: json ({root_desc}, {}L)]\n",
            profile.line_count
        ));
        json_skeleton(val, 0, 0, &mut out);
    } else if let Some((ref first_v, ref last_v, total_records)) = profile.ndjson_bookends {
        out.push_str(&format!(
            "[digest: json (ndjson, {total_records} records, {}L)]\n// First record (L1):\n",
            profile.line_count
        ));
        json_skeleton(first_v, 0, 0, &mut out);
        if total_records > 1 {
            out.push_str(&format!(
                "\n// … (+{} intermediate records) …\n// Last record (L{}):\n",
                total_records.saturating_sub(2),
                profile.line_count
            ));
            json_skeleton(last_v, 0, 0, &mut out);
        }
    } else {
        let keys = scan_truncated_json_top_keys(text, JSON_MAX_KEYS);
        out.push_str(&format!(
            "[digest: json (large/unclosed, {}B, {}L)",
            profile.byte_len, profile.line_count
        ));
        if !keys.is_empty() {
            out.push_str(" | top keys: ");
            out.push_str(&keys.join(", "));
        }
        out.push_str("]\n");
        let preview_budget = budget.saturating_sub(out.len());
        if preview_budget >= 64 {
            let head_cut = floor_char_boundary(text, preview_budget);
            out.push_str(&text[..head_cut]);
        }
    }
    if out.len() > budget {
        let cut = floor_char_boundary(&out, budget);
        out.truncate(cut);
    }
    (!out.is_empty()).then_some(out)
}

fn is_md_table_separator_row(line: &str) -> bool {
    let tr = line.trim();
    tr.starts_with('|')
        && tr.ends_with('|')
        && tr
            .bytes()
            .all(|b| matches!(b, b'|' | b'-' | b':' | b' ' | b'\t'))
        && tr.contains('-')
}

fn clip_row(line: &str, max_row_bytes: usize) -> String {
    if line.len() <= max_row_bytes {
        line.to_owned()
    } else {
        let cut = floor_char_boundary(line, max_row_bytes.saturating_sub(3));
        format!("{}…", &line[..cut])
    }
}

fn render_table_digest(text: &str, profile: &DocProfile, budget: usize) -> Option<String> {
    let non_empty: Vec<(usize, &str)> = profile
        .lines
        .iter()
        .enumerate()
        .filter_map(|(i, sp)| {
            let s = sp.as_str(text);
            (!s.trim().is_empty()).then_some((i + 1, s))
        })
        .collect();
    if non_empty.len() < 4 {
        return None;
    }

    let has_sep = non_empty
        .get(1)
        .is_some_and(|(_, l)| is_md_table_separator_row(l));
    let header_count = if has_sep { 2 } else { 1 };
    let data_rows = &non_empty[header_count..];
    if data_rows.is_empty() {
        return None;
    }

    let is_pipe = profile
        .line_signals
        .iter()
        .take(20)
        .filter(|&&s| s & SIG_PIPE_ROW != 0)
        .count()
        >= 2;
    let table_sub = if is_pipe { "markdown, " } else { "csv, " };

    for sample_n in [TABLE_MAX_SAMPLE_ROWS, 4, 2, 1] {
        let max_row_b = (budget / (sample_n + 4)).max(64);
        let mut out = format!(
            "[digest: table ({table_sub}{} data rows, {}L)]\n",
            data_rows.len(),
            profile.line_count
        );
        for &(_, hline) in &non_empty[..header_count] {
            out.push_str(&clip_row(hline, max_row_b));
            out.push('\n');
        }
        if data_rows.len() <= sample_n + 1 {
            for &(_, rline) in data_rows {
                out.push_str(&clip_row(rline, max_row_b));
                out.push('\n');
            }
        } else {
            let head_rows = &data_rows[..sample_n];
            let &(last_ln, last_row) = data_rows.last()?;
            let omit_count = data_rows.len() - sample_n - 1;
            let omit_first_ln = data_rows[sample_n].0;
            let omit_last_ln = data_rows[data_rows.len() - 2].0;
            for &(_, rline) in head_rows {
                out.push_str(&clip_row(rline, max_row_b));
                out.push('\n');
            }
            out.push_str(&format!(
                "... (+{omit_count} rows omitted; lines L{omit_first_ln}-L{omit_last_ln}) ...\n"
            ));
            let _ = last_ln;
            out.push_str(&clip_row(last_row, max_row_b));
        }
        if out.len() <= budget {
            return Some(out);
        }
    }
    None
}

fn is_error_pre_context(line: &str) -> bool {
    let tr = line.trim();
    (tr.starts_with("---- ") && tr.ends_with(" ----"))
        || tr.starts_with("=== RUN ")
        || tr.starts_with("FAIL ")
        || tr.starts_with("Compiling ")
        || tr.starts_with("Running ")
}

fn is_panic_or_traceback_start(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("panicked at")
        || lower.contains("traceback (most recent call last)")
        || lower.contains("stack backtrace:")
}

fn is_build_step_chatter(tr: &str) -> bool {
    tr.starts_with("Compiling ")
        || tr.starts_with("Checking ")
        || tr.starts_with("Finished ")
        || tr.starts_with("Running ")
        || tr.starts_with("Downloading ")
        || tr.starts_with("Downloaded ")
        || tr.starts_with("Building ")
        || tr.starts_with("Fresh ")
        || tr.starts_with("=== RUN ")
        || tr.starts_with("--- PASS:")
}

fn is_error_continuation(raw_line: &str) -> bool {
    let tr = raw_line.trim();
    if tr.is_empty() || is_build_step_chatter(tr) {
        return false;
    }
    if raw_line.starts_with("  ") || raw_line.starts_with('\t') {
        return true;
    }
    if tr.starts_with("-->")
        || tr.starts_with("= note:")
        || tr.starts_with("= help:")
        || tr.starts_with("E   ")
        || tr.starts_with("at ")
        || tr.starts_with("File \"")
        || tr.starts_with("Caused by:")
        || tr.starts_with("left:")
        || tr.starts_with("right:")
        || tr.starts_with('|')
    {
        return true;
    }
    let digits = tr.bytes().take_while(u8::is_ascii_digit).count();
    digits > 0 && tr[digits..].trim_start().starts_with('|')
}

fn format_log_block(text: &str, lines: &[LineSpan], start: usize, end: usize) -> String {
    let mut block = format!("[L{}-L{}]\n", start + 1, end + 1);
    for (idx, sp) in lines[start..=end].iter().enumerate() {
        if idx > 0 {
            block.push('\n');
        }
        let raw = sp.as_str(text);
        if raw.len() <= 320 {
            block.push_str(raw);
        } else {
            let cut = floor_char_boundary(raw, 317);
            block.push_str(&raw[..cut]);
            block.push('…');
        }
    }
    block
}

fn render_build_log_digest(text: &str, profile: &DocProfile, budget: usize) -> Option<String> {
    let n = profile.lines.len();
    if n == 0 {
        return None;
    }
    let mut blocks: Vec<(usize, usize, bool)> = Vec::new();
    let mut i = 0usize;
    let mut err_count = 0usize;
    let mut warn_count = 0usize;

    while i < n {
        let sig = profile.line_signals[i];
        let is_err = sig & SIG_HARD_ERR != 0;
        let is_warn = !is_err && (sig & SIG_WARN != 0);
        if !is_err && !is_warn {
            i += 1;
            continue;
        }
        if is_err {
            err_count += 1;
        } else {
            warn_count += 1;
        }

        let mut start = i;
        for back in 1..=2 {
            if i >= back && is_error_pre_context(profile.lines[i - back].as_str(text)) {
                start = i - back;
            }
        }
        let line_str = profile.lines[i].as_str(text);
        let max_span = if is_err && is_panic_or_traceback_start(line_str) {
            LOG_PANIC_BLOCK_MAX_LINES
        } else if is_err {
            LOG_ERR_BLOCK_MAX_LINES
        } else {
            LOG_WARN_BLOCK_MAX_LINES
        };
        let mut end = i;
        while end + 1 < n && (end + 1 - i) < max_span {
            let next_raw = profile.lines[end + 1].as_str(text);
            let next_sig = profile.line_signals[end + 1];
            if is_error_continuation(next_raw)
                || (is_err && is_panic_or_traceback_start(line_str) && !next_raw.trim().is_empty())
                || (next_sig & SIG_HARD_ERR != 0 && end + 1 - i <= 3)
            {
                end += 1;
            } else {
                break;
            }
        }

        if let Some(last) = blocks.last_mut()
            && start <= last.1 + 1
            && end.saturating_sub(last.0) < LOG_PANIC_BLOCK_MAX_LINES
        {
            last.1 = last.1.max(end);
            last.2 |= is_err;
        } else {
            blocks.push((start, end, is_err));
        }
        i = end + 1;
    }

    if blocks.is_empty() {
        return None;
    }

    // Always append trailing summary lines (last up to 4 non-empty lines) if not already covered.
    let mut tail_summary_start = n;
    let mut non_empty_seen = 0usize;
    for idx in (0..n).rev() {
        if !profile.lines[idx].as_str(text).trim().is_empty() {
            tail_summary_start = idx;
            non_empty_seen += 1;
            if non_empty_seen >= 4 {
                break;
            }
        }
    }
    let diag_block_count = blocks.len();
    if tail_summary_start < n {
        if let Some(last) = blocks.last_mut()
            && tail_summary_start <= last.1 + 2
        {
            last.1 = n - 1;
        } else {
            blocks.push((tail_summary_start, n - 1, false));
        }
    }

    let header = format!(
        "[digest: build_log ({}L, {} errors, {} warnings, {} diagnostic blocks)]\n",
        profile.line_count, err_count, warn_count, diag_block_count
    );
    if header.len() + 48 >= budget {
        return None;
    }
    let rem_budget = budget - header.len();
    let formatted_blocks: Vec<String> = blocks
        .iter()
        .map(|&(s, e, _)| format_log_block(text, &profile.lines, s, e))
        .collect();

    let total_blocks_len: usize = formatted_blocks.iter().map(|b| b.len() + 2).sum::<usize>();
    let mut out = header;
    if total_blocks_len <= rem_budget {
        out.push_str(&formatted_blocks.join("\n\n"));
        return Some(out);
    }

    // 55% head blocks + `[N blocks omitted]` + 45% tail blocks.
    let omit_reserve = 40usize;
    let pool = rem_budget.saturating_sub(omit_reserve);
    let head_cap = (pool * 55) / 100;
    let tail_cap = pool.saturating_sub(head_cap);

    let mut head_idx = 0usize;
    let mut head_used = 0usize;
    while head_idx < formatted_blocks.len() {
        let sep = if head_idx == 0 { 0 } else { 2 };
        let cost = sep + formatted_blocks[head_idx].len();
        if head_used + cost > head_cap {
            break;
        }
        head_used += cost;
        head_idx += 1;
    }

    let mut tail_start = formatted_blocks.len();
    let mut tail_used = 0usize;
    while tail_start > head_idx {
        let cand = tail_start - 1;
        let sep = if tail_start == formatted_blocks.len() {
            0
        } else {
            2
        };
        let cost = sep + formatted_blocks[cand].len();
        if tail_used + cost > tail_cap {
            break;
        }
        tail_used += cost;
        tail_start = cand;
    }

    // Ensure at least partial first block if single huge diagnostic block exceeded head_cap.
    if head_idx == 0 && tail_start == formatted_blocks.len() {
        let cut = floor_char_boundary(&formatted_blocks[0], rem_budget);
        out.push_str(&formatted_blocks[0][..cut]);
        return Some(out);
    }

    for (k, blk) in formatted_blocks[..head_idx].iter().enumerate() {
        if k > 0 {
            out.push_str("\n\n");
        }
        out.push_str(blk);
    }
    let omitted = tail_start.saturating_sub(head_idx);
    if omitted > 0 {
        if head_idx > 0 {
            out.push('\n');
        }
        out.push_str(&format!("\n... [{omitted} blocks omitted] ...\n"));
        if tail_start < formatted_blocks.len() {
            out.push('\n');
        }
    } else if head_idx > 0 && tail_start < formatted_blocks.len() {
        out.push_str("\n\n");
    }
    for (k, blk) in formatted_blocks[tail_start..].iter().enumerate() {
        if k > 0 {
            out.push_str("\n\n");
        }
        out.push_str(blk);
    }

    if out.len() > budget {
        let cut = floor_char_boundary(&out, budget);
        out.truncate(cut);
    }
    Some(out)
}

fn sanitize_map_label(s: &str) -> String {
    // Prevent leading backticks/tildes from ever altering outer FenceTracker state.
    s.trim_start_matches(['`', '~']).trim().to_owned()
}

pub(in crate::code_mode) fn format_chunk_outline_line(chunk: &Chunk) -> String {
    let indent = if chunk.level > 1 {
        "  ".repeat((chunk.level as usize - 1).min(4))
    } else {
        String::new()
    };
    let span = if chunk.start_line == chunk.end_line {
        format!("L{}", chunk.start_line)
    } else {
        format!("L{}-{}", chunk.start_line, chunk.end_line)
    };
    let title = if !chunk.heading.is_empty() {
        if chunk.level >= 1 && chunk.breadcrumb.starts_with('#') {
            format!(
                "{} {}",
                "#".repeat(chunk.level as usize),
                sanitize_map_label(&chunk.heading)
            )
        } else {
            sanitize_map_label(&chunk.heading)
        }
    } else {
        sanitize_map_label(&chunk.breadcrumb)
    };
    if chunk.preview.is_empty() || chunk.preview == chunk.heading {
        format!("  {indent}{span}: {title}")
    } else {
        let prev = sanitize_map_label(&chunk.preview);
        format!("  {indent}{span}: {title} — {prev}")
    }
}

pub(in crate::code_mode) fn render_structure_map_only(
    profile: &DocProfile,
    budget: usize,
) -> String {
    let primary: Vec<&Chunk> = profile
        .chunks
        .iter()
        .filter(|c| !c.is_boilerplate)
        .collect();
    let boiler: Vec<&Chunk> = profile.chunks.iter().filter(|c| c.is_boilerplate).collect();

    let mut out = format!(
        "[digest: {} ({}L, {} sections)]\n",
        profile.kind.as_str(),
        profile.line_count,
        profile.chunks.len()
    );
    let boiler_reserve = if boiler.is_empty() { 0 } else { 96 };
    let map_cap = budget.saturating_sub(boiler_reserve);

    for (shown, chunk) in primary.iter().enumerate() {
        let line = format_chunk_outline_line(chunk);
        if out.len() + line.len() + 1 > map_cap && shown > 0 {
            let rem = primary.len() - shown;
            let rem_note = format!("  ... (+{rem} more sections)\n");
            if out.len() + rem_note.len() <= map_cap {
                out.push_str(&rem_note);
            }
            break;
        }
        if out.len() + line.len() + 1 > map_cap {
            break;
        }
        out.push_str(&line);
        out.push('\n');
    }

    if !boiler.is_empty() {
        let first_ln = boiler.first().map_or(0, |c| c.start_line);
        let last_ln = boiler.last().map_or(0, |c| c.end_line);
        let mut names: Vec<&str> = Vec::new();
        for b in &boiler {
            let h = b.heading.as_str();
            if !h.is_empty() && !names.contains(&h) && names.len() < 3 {
                names.push(h);
            }
        }
        let sample = if names.is_empty() {
            String::new()
        } else {
            format!(": {}", names.join(", "))
        };
        let note = format!(
            "  (+{} boilerplate sections suppressed, L{first_ln}-L{last_ln}{sample})\n",
            boiler.len()
        );
        if out.len() + note.len() <= budget {
            out.push_str(&note);
        }
    }
    if out.ends_with('\n') {
        out.pop();
    }
    if out.len() > budget {
        let cut = floor_char_boundary(&out, budget);
        out.truncate(cut);
    }
    out
}

fn render_chunk_map_digest(text: &str, profile: &DocProfile, budget: usize) -> Option<String> {
    if profile.chunks.is_empty() {
        return None;
    }
    // Allocate up to 60% of body budget to the L-line structural map, and use any generous
    // remaining budget (>= 320 B) for a fence-safe opening preview of the document.
    let map_budget = ((budget * 3) / 5).max(360).min(budget);
    let mut out = render_structure_map_only(profile, map_budget);
    let rem = budget.saturating_sub(out.len());
    if rem >= 320 {
        let head_header = "\n--- preview ---\n";
        let head_cap = rem - head_header.len();
        let raw_cut = floor_char_boundary(text, head_cap);
        let nl_cut = text[..raw_cut]
            .rfind('\n')
            .filter(|&p| p >= raw_cut / 2)
            .unwrap_or(raw_cut);
        let preview = close_and_trim_fence_bounded(&text[..nl_cut], head_cap);
        if !preview.trim().is_empty() {
            out.push_str(head_header);
            out.push_str(&preview);
        }
    }

    // Verify fence safety even when `out.len() <= budget`.
    out = close_and_trim_fence_bounded(&out, budget);
    (!out.is_empty()).then_some(out)
}
