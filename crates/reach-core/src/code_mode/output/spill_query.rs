//! Native Rust-side section extraction, BM25 semantic query, regex/literal filtering,
//! and bounded pagination for `load(key, opts)` over stored Spill-to-Store (`_out_N`) entries.
// Adapted in part from QwinkleTee/fastsh (MIT License)
use super::digest::DocProfile;
use super::digest::bm25::{Bm25QueryParams, bm25_query, bm25_query_with_profile};
use super::{floor_char_boundary, sections};
use crate::util::lock_or_recover;
use hashlink::LruCache;
use regex::RegexBuilder;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, OnceLock};

pub(crate) const MAX_SPILL_QUERY_BYTES: usize = 256 * 1024;
const MAX_SPILL_REGEX_SIZE: usize = 2 * 1024 * 1024;
const MAX_SPILL_CONTEXT: usize = 5;
const FOOTER_RESERVE_BYTES: usize = 128;
const MAX_REGEX_CACHE_ENTRIES: usize = 32;
const MAX_REGEX_CACHE_PATTERN_BYTES: usize = 1024;

type RegexCacheKey = (String, bool, bool);
type RegexCacheMap = LruCache<RegexCacheKey, (regex::Regex, bool)>;

static SPILL_REGEX_CACHE: OnceLock<Mutex<RegexCacheMap>> = OnceLock::new();

/// Per-spill-slot lazy cache holding the decoded UTF-8 payload (`Arc<str>`), full-document
/// `DocProfile` (`Arc<DocProfile>`), and parsed JSON tree (`Arc<serde_json::Value>`).
/// Automatically dropped when the owning `_out_N` slot evicts.
#[derive(Default)]
pub(crate) struct SpillDecodedCache {
    decoded: OnceLock<Result<Arc<str>, ()>>,
    full_profile: OnceLock<Arc<DocProfile>>,
    parsed_json: OnceLock<Result<Arc<serde_json::Value>, ()>>,
}

impl std::fmt::Debug for SpillDecodedCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpillDecodedCache")
            .field("has_decoded", &self.decoded.get().is_some())
            .field("has_profile", &self.full_profile.get().is_some())
            .field("has_json", &self.parsed_json.get().is_some())
            .finish()
    }
}

impl SpillDecodedCache {
    pub(crate) fn decode_str(&self, raw_json: &str) -> Result<Arc<str>, String> {
        match self.decoded.get_or_init(|| {
            serde_json::from_str::<String>(raw_json)
                .map(Arc::<str>::from)
                .map_err(|_| ())
        }) {
            Ok(s) => Ok(Arc::clone(s)),
            Err(()) => Err("load(key, opts) requires the stored value to be a string".to_string()),
        }
    }

    /// Decode a stored value as JSON for `load(key, { jq })`, supporting BOTH spilled JSON strings
    /// (`_out_N`) and structured `store()` JSON objects/arrays without copying the full value into V8.
    pub(crate) fn decode_json(&self, raw_json: &str) -> Result<Arc<serde_json::Value>, String> {
        match self
            .parsed_json
            .get_or_init(|| parse_stored_json_value(raw_json, Some(self)).map(Arc::new))
        {
            Ok(v) => Ok(Arc::clone(v)),
            Err(()) => Err(
                "load(key, { jq }) requires the stored value to be JSON or a JSON-encoded string"
                    .to_string(),
            ),
        }
    }

    pub(in crate::code_mode) fn full_doc_profile(&self, text: &str) -> Arc<DocProfile> {
        Arc::clone(
            self.full_profile
                .get_or_init(|| Arc::new(DocProfile::analyze(text, None, true))),
        )
    }
}

fn parse_stored_json_value(
    raw_json: &str,
    cache: Option<&SpillDecodedCache>,
) -> Result<serde_json::Value, ()> {
    let trimmed = raw_json.trim_start();
    if trimmed.starts_with('"') {
        let inner = match cache {
            Some(c) => c.decode_str(raw_json).map_err(|_| ())?,
            None => serde_json::from_str::<String>(raw_json)
                .map(Arc::<str>::from)
                .map_err(|_| ())?,
        };
        serde_json::from_str::<serde_json::Value>(&inner).map_err(|_| ())
    } else {
        serde_json::from_str::<serde_json::Value>(raw_json).map_err(|_| ())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SpillQueryOpts {
    pub(crate) section: Option<String>,
    pub(crate) query: Option<String>,
    pub(crate) grep: Option<String>,
    pub(crate) jq: Option<String>,
    pub(crate) fixed_strings: bool,
    pub(crate) case_insensitive: bool,
    pub(crate) context: usize,
    pub(crate) offset: usize,
    pub(crate) limit: Option<usize>,
    pub(crate) tail: Option<usize>,
}

fn compile_grep_regex(
    pattern: &str,
    fixed_strings: bool,
    case_insensitive: bool,
) -> Result<(regex::Regex, bool), String> {
    if fixed_strings {
        let re = RegexBuilder::new(&regex::escape(pattern))
            .case_insensitive(case_insensitive)
            .size_limit(MAX_SPILL_REGEX_SIZE)
            .build()
            .map_err(|e| format!("load.grep pattern exceeds regex size limit: {e}"))?;
        return Ok((re, false));
    }
    match RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .size_limit(MAX_SPILL_REGEX_SIZE)
        .build()
    {
        Ok(re) => Ok((re, false)),
        Err(regex::Error::Syntax(_)) => {
            let re = RegexBuilder::new(&regex::escape(pattern))
                .case_insensitive(case_insensitive)
                .size_limit(MAX_SPILL_REGEX_SIZE)
                .build()
                .map_err(|e| format!("load.grep pattern exceeds regex size limit: {e}"))?;
            Ok((re, true))
        }
        Err(e) => Err(format!("load.grep regex error: {e}")),
    }
}

fn build_grep_regex(
    pattern: &str,
    fixed_strings: bool,
    case_insensitive: bool,
) -> Result<(regex::Regex, bool), String> {
    if pattern.len() > MAX_REGEX_CACHE_PATTERN_BYTES {
        return compile_grep_regex(pattern, fixed_strings, case_insensitive);
    }
    let cache = SPILL_REGEX_CACHE.get_or_init(|| Mutex::new(LruCache::new_unbounded()));
    let key = (pattern.to_owned(), fixed_strings, case_insensitive);
    {
        let mut guard = lock_or_recover(cache);
        if let Some(hit) = guard.get(&key) {
            return Ok(hit.clone());
        }
    }
    let compiled = compile_grep_regex(pattern, fixed_strings, case_insensitive)?;
    {
        let mut guard = lock_or_recover(cache);
        if guard.len() >= MAX_REGEX_CACHE_ENTRIES && !guard.contains_key(&key) {
            let _ = guard.remove_lru();
        }
        guard.insert(key, compiled.clone());
    }
    Ok(compiled)
}

#[inline]
fn compute_window_bounds(total: usize, opts: &SpillQueryOpts) -> (usize, usize) {
    if let Some(tail_n) = opts.tail {
        let start = total.saturating_sub(tail_n);
        let end = match opts.limit {
            Some(lim) => start.saturating_add(lim).min(total),
            None => total,
        };
        (start, end)
    } else {
        let offset_1 = opts.offset.max(1);
        let start = offset_1 - 1;
        let end = match opts.limit {
            Some(lim) => start.saturating_add(lim).min(total),
            None => total,
        };
        (start, end)
    }
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn emit_virtual_line(
    out: &mut String,
    body_start: usize,
    body_budget: usize,
    taken: &mut usize,
    hit_byte_cap: &mut bool,
    line_truncated: &mut bool,
    line_no_prefix: Option<usize>,
    raw_line: &str,
) -> bool {
    let prefix_len = match line_no_prefix {
        Some(ln) => (ln.max(1).ilog10() as usize) + 3,
        None => 0,
    };
    let vlen = prefix_len.saturating_add(raw_line.len());
    let sep = usize::from(*taken > 0);
    let used = out.len() - body_start;
    if used.saturating_add(sep).saturating_add(vlen) > body_budget {
        if *taken == 0 {
            match line_no_prefix {
                Some(ln) => {
                    let formatted = format!("{ln}: {raw_line}");
                    let cut = floor_char_boundary(&formatted, body_budget);
                    out.push_str(&formatted[..cut]);
                }
                None => {
                    let cut = floor_char_boundary(raw_line, body_budget);
                    out.push_str(&raw_line[..cut]);
                }
            }
            *taken = 1;
            *line_truncated = true;
        }
        *hit_byte_cap = true;
        return false;
    }
    if sep > 0 {
        out.push('\n');
    }
    if let Some(ln) = line_no_prefix {
        let _ = write!(out, "{ln}: ");
    }
    out.push_str(raw_line);
    *taken += 1;
    true
}

fn append_truncation_footer(
    out: &mut String,
    start_idx: usize,
    taken: usize,
    total: usize,
    hit_byte_cap: bool,
    line_truncated: bool,
) {
    let shown_end = start_idx + taken;
    if hit_byte_cap || shown_end < total {
        let shown_start = start_idx + 1;
        let next_offset = shown_end + 1;
        if line_truncated {
            let _ = write!(
                out,
                "\n[truncated; shown L{shown_start}-L{shown_end} (line truncated) of {total}, next_offset={next_offset}]"
            );
        } else {
            let _ = write!(
                out,
                "\n[truncated; shown L{shown_start}-L{shown_end} of {total}, next_offset={next_offset}]"
            );
        }
    }
}

/// Query a JSON-encoded stored value in Rust without copying the full string into V8.
#[cfg(test)]
pub(crate) fn query_stored_raw(raw_json: &str, opts: &SpillQueryOpts) -> Result<String, String> {
    query_stored_cached(raw_json, None, opts)
}

fn paginate_plain_text(working: &str, opts: &SpillQueryOpts) -> String {
    if working.is_empty() || opts.limit == Some(0) || opts.tail == Some(0) {
        return String::new();
    }
    let trimmed_eof = working.strip_suffix('\n').unwrap_or(working);
    let bytes = trimmed_eof.as_bytes();
    let total = memchr::memchr_iter(b'\n', bytes).count() + 1;
    let (start_idx, end_limit) = compute_window_bounds(total, opts);
    if start_idx >= total {
        return String::new();
    }
    let mut byte_pos = if start_idx == 0 {
        0
    } else {
        match memchr::memchr_iter(b'\n', bytes).nth(start_idx - 1) {
            Some(nl) => nl + 1,
            None => return String::new(),
        }
    };
    let body_budget = MAX_SPILL_QUERY_BYTES.saturating_sub(FOOTER_RESERVE_BYTES);
    let mut out = String::with_capacity(4096);
    let mut taken = 0usize;
    let mut hit_byte_cap = false;
    let mut line_truncated = false;
    let max_lines = end_limit - start_idx;

    for _ in 0..max_lines {
        let (line_end, next_pos, at_eof) = match memchr::memchr(b'\n', &bytes[byte_pos..]) {
            Some(rel) => (byte_pos + rel, byte_pos + rel + 1, false),
            None => (bytes.len(), bytes.len(), true),
        };
        let raw_line = trimmed_eof[byte_pos..line_end]
            .strip_suffix('\r')
            .unwrap_or(&trimmed_eof[byte_pos..line_end]);
        if !emit_virtual_line(
            &mut out,
            0,
            body_budget,
            &mut taken,
            &mut hit_byte_cap,
            &mut line_truncated,
            None,
            raw_line,
        ) {
            break;
        }
        if at_eof {
            break;
        }
        byte_pos = next_pos;
    }
    append_truncation_footer(
        &mut out,
        start_idx,
        taken,
        total,
        hit_byte_cap,
        line_truncated,
    );
    out
}

/// Query a JSON-encoded stored value using an optional lazy per-slot [`SpillDecodedCache`].
pub(crate) fn query_stored_cached(
    raw_json: &str,
    cache: Option<&SpillDecodedCache>,
    opts: &SpillQueryOpts,
) -> Result<String, String> {
    if let Some(ref jq_expr) = opts.jq {
        if opts.query.is_some() || opts.grep.is_some() {
            return Err("load() option `jq` cannot be combined with `query` or `grep`".to_string());
        }
        if opts.fixed_strings || opts.case_insensitive || opts.context > 0 {
            return Err(
                "load() options `fixed_strings`, `case_insensitive`, and `context` do not apply to `jq`"
                    .to_string(),
            );
        }
        if let Some(ref target) = opts.section {
            let cached_arc;
            let owned_text;
            let text: &str = match cache {
                Some(c) => {
                    cached_arc = c.decode_str(raw_json)?;
                    &cached_arc
                }
                None => {
                    owned_text = serde_json::from_str::<String>(raw_json).map_err(|_| {
                        "load(key, { section, jq }) requires the stored value to be a string"
                            .to_string()
                    })?;
                    &owned_text
                }
            };
            let target_json =
                serde_json::to_string(target).unwrap_or_else(|_| format!("\"{target}\""));
            let Some(secs) = sections::parse_sections_with_min(text, 1) else {
                return Ok(format!(
                    "[section {target_json} not found; available: (none)]"
                ));
            };
            let Some(found) = secs.iter().find(|s| s.name == target.as_str()) else {
                let mut msg = format!("[section {target_json} not found; available: ");
                for (idx, sec) in secs.iter().enumerate() {
                    let sep = if idx == 0 { "" } else { ", " };
                    if msg.len() + sep.len() + sec.name.len() + 6 > MAX_SPILL_QUERY_BYTES {
                        msg.push_str(", ...");
                        break;
                    }
                    msg.push_str(sep);
                    msg.push_str(sec.name);
                }
                msg.push(']');
                return Ok(msg);
            };
            let json_val: serde_json::Value = serde_json::from_str(found.body.trim()).map_err(
                |_| {
                    format!(
                        "load(key, {{ section: {target_json}, jq }}) requires that section to contain valid JSON"
                    )
                },
            )?;
            let extracted = super::jq::eval_jq_to_text(&json_val, jq_expr)?;
            return Ok(paginate_plain_text(&extracted, opts));
        }
        let json_val = match cache {
            Some(c) => c.decode_json(raw_json)?,
            None => Arc::new(parse_stored_json_value(raw_json, None).map_err(|()| {
                "load(key, { jq }) requires the stored value to be JSON or a JSON-encoded string"
                    .to_string()
            })?),
        };
        let extracted = super::jq::eval_jq_to_text(&json_val, jq_expr)?;
        return Ok(paginate_plain_text(&extracted, opts));
    }
    if opts.query.is_some() && opts.grep.is_some() {
        return Err(
            "load() options `query` and `grep` are mutually exclusive; pass `query` for BM25 ranking or `grep` for regex/literal filtering"
                .to_string(),
        );
    }
    if opts.query.is_some() && opts.fixed_strings {
        return Err(
            "load() option `fixed_strings` applies only to `grep`, not BM25 `query`".to_string(),
        );
    }

    let cached_arc;
    let owned_text;
    let text: &str = match cache {
        Some(c) => {
            cached_arc = c.decode_str(raw_json)?;
            &cached_arc
        }
        None => {
            owned_text = serde_json::from_str::<String>(raw_json).map_err(|_| {
                "load(key, opts) requires the stored value to be a string".to_string()
            })?;
            &owned_text
        }
    };

    let (working, is_full_doc): (&str, bool) = if let Some(ref target) = opts.section {
        let target_json = serde_json::to_string(target).unwrap_or_else(|_| format!("\"{target}\""));
        match sections::parse_sections_with_min(text, 1) {
            Some(secs) => match secs.iter().find(|s| s.name == target.as_str()) {
                Some(found) => (found.body, false),
                None => {
                    let mut msg = format!("[section {target_json} not found; available: ");
                    for (idx, sec) in secs.iter().enumerate() {
                        let sep = if idx == 0 { "" } else { ", " };
                        if msg.len() + sep.len() + sec.name.len() + 6 > MAX_SPILL_QUERY_BYTES {
                            msg.push_str(", ...");
                            break;
                        }
                        msg.push_str(sep);
                        msg.push_str(sec.name);
                    }
                    msg.push(']');
                    return Ok(msg);
                }
            },
            None => {
                return Ok(format!(
                    "[section {target_json} not found; available: (none)]"
                ));
            }
        }
    } else {
        (text, true)
    };

    if let Some(ref q) = opts.query {
        let params = Bm25QueryParams {
            query: q,
            offset: opts.offset.max(1),
            limit: opts.limit,
            context: opts.context.min(MAX_SPILL_CONTEXT),
            max_bytes: MAX_SPILL_QUERY_BYTES,
        };
        if is_full_doc
            && let Some(c) = cache
            && !q.trim().is_empty()
            && opts.limit != Some(0)
            && !working.trim().is_empty()
        {
            let prof = c.full_doc_profile(working);
            return bm25_query_with_profile(working, &prof, &params);
        }
        return bm25_query(working, &params);
    }

    // Plain pagination / `tail` without `grep`: zero `Vec<&str>` line allocation.
    let Some(ref pattern) = opts.grep else {
        return Ok(paginate_plain_text(working, opts));
    };

    // Regex / literal `grep` path.
    let (re, fell_back_literal) =
        build_grep_regex(pattern, opts.fixed_strings, opts.case_insensitive)?;
    let prefix = if fell_back_literal {
        "[load.grep: invalid regex syntax, auto-matched as literal]\n"
    } else {
        ""
    };
    let empty_reply = || -> String { prefix.trim_end_matches('\n').to_owned() };
    if working.is_empty() || opts.limit == Some(0) || opts.tail == Some(0) {
        return Ok(empty_reply());
    }
    let ctx = opts.context.min(MAX_SPILL_CONTEXT);
    let trimmed_eof = working.strip_suffix('\n').unwrap_or(working);
    let bytes = trimmed_eof.as_bytes();
    let body_budget = MAX_SPILL_QUERY_BYTES
        .saturating_sub(prefix.len())
        .saturating_sub(FOOTER_RESERVE_BYTES);

    // Streaming fast path when `context == 0` and `tail` is not requested: zero per-line
    // `Vec` allocations and zero `format!` allocations outside `[start_idx .. end_limit]`.
    if ctx == 0 && opts.tail.is_none() {
        let start_idx = opts.offset.max(1) - 1;
        let max_to_take = opts.limit.unwrap_or(usize::MAX);
        let mut out = String::with_capacity(prefix.len().saturating_add(4096));
        out.push_str(prefix);
        let body_start = out.len();
        let mut taken = 0usize;
        let mut total = 0usize;
        let mut hit_byte_cap = false;
        let mut line_truncated = false;
        let mut byte_pos = 0usize;
        let mut line_idx = 0usize;

        loop {
            let (line_end, next_pos, at_eof) = match memchr::memchr(b'\n', &bytes[byte_pos..]) {
                Some(rel) => (byte_pos + rel, byte_pos + rel + 1, false),
                None => (bytes.len(), bytes.len(), true),
            };
            let raw_line = trimmed_eof[byte_pos..line_end]
                .strip_suffix('\r')
                .unwrap_or(&trimmed_eof[byte_pos..line_end]);
            if re.is_match(raw_line) {
                let match_idx = total;
                total += 1;
                if !hit_byte_cap && match_idx >= start_idx && taken < max_to_take {
                    let _ = emit_virtual_line(
                        &mut out,
                        body_start,
                        body_budget,
                        &mut taken,
                        &mut hit_byte_cap,
                        &mut line_truncated,
                        Some(line_idx + 1),
                        raw_line,
                    );
                }
            }
            if at_eof {
                break;
            }
            byte_pos = next_pos;
            line_idx += 1;
        }
        if start_idx >= total {
            return Ok(empty_reply());
        }
        append_truncation_footer(
            &mut out,
            start_idx,
            taken,
            total,
            hit_byte_cap,
            line_truncated,
        );
        return Ok(out);
    }

    // Context-window or `tail` grep path: record byte spans & merged line ranges, compute
    // exact `total` in O(R), skip pre-window hunks in O(1), and format only visible lines.
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut match_indices: Vec<usize> = Vec::new();
    let mut byte_pos = 0usize;
    loop {
        let (line_end, next_pos, at_eof) = match memchr::memchr(b'\n', &bytes[byte_pos..]) {
            Some(rel) => (byte_pos + rel, byte_pos + rel + 1, false),
            None => (bytes.len(), bytes.len(), true),
        };
        let content_end = if line_end > byte_pos && bytes[line_end - 1] == b'\r' {
            line_end - 1
        } else {
            line_end
        };
        let idx = spans.len();
        spans.push((byte_pos, content_end));
        if re.is_match(&trimmed_eof[byte_pos..content_end]) {
            match_indices.push(idx);
        }
        if at_eof {
            break;
        }
        byte_pos = next_pos;
    }

    let total_raw = spans.len();
    let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(match_indices.len());
    for idx in match_indices {
        let start = idx.saturating_sub(ctx);
        let end = idx.saturating_add(ctx).min(total_raw.saturating_sub(1));
        if let Some(last) = ranges.last_mut()
            && start <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(end);
        } else {
            ranges.push((start, end));
        }
    }

    let total: usize = ranges
        .iter()
        .enumerate()
        .map(|(r_idx, &(s, e))| (e - s + 1) + usize::from(r_idx > 0 && ctx > 0))
        .sum();
    let (start_idx, end_limit) = compute_window_bounds(total, opts);
    if start_idx >= total {
        return Ok(empty_reply());
    }

    let mut out = String::with_capacity(prefix.len().saturating_add(4096));
    out.push_str(prefix);
    let body_start = out.len();
    let mut taken = 0usize;
    let mut hit_byte_cap = false;
    let mut line_truncated = false;
    let mut v_idx = 0usize;

    'hunks: for (r_idx, &(s, e)) in ranges.iter().enumerate() {
        let has_sep = r_idx > 0 && ctx > 0;
        let hunk_vlen = (e - s + 1) + usize::from(has_sep);
        if v_idx + hunk_vlen <= start_idx {
            v_idx += hunk_vlen;
            continue;
        }
        if has_sep {
            if v_idx >= start_idx {
                if v_idx >= end_limit {
                    break 'hunks;
                }
                if !emit_virtual_line(
                    &mut out,
                    body_start,
                    body_budget,
                    &mut taken,
                    &mut hit_byte_cap,
                    &mut line_truncated,
                    None,
                    "---",
                ) {
                    break 'hunks;
                }
            }
            v_idx += 1;
        }
        for (i, &(bs, be)) in spans.iter().enumerate().take(e + 1).skip(s) {
            if v_idx >= end_limit {
                break 'hunks;
            }
            if v_idx >= start_idx
                && !emit_virtual_line(
                    &mut out,
                    body_start,
                    body_budget,
                    &mut taken,
                    &mut hit_byte_cap,
                    &mut line_truncated,
                    Some(i + 1),
                    &trimmed_eof[bs..be],
                )
            {
                break 'hunks;
            }
            v_idx += 1;
        }
    }

    append_truncation_footer(
        &mut out,
        start_idx,
        taken,
        total,
        hit_byte_cap,
        line_truncated,
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_raw_json(s: &str) -> String {
        serde_json::to_string(s).expect("json string")
    }

    #[test]
    fn extracts_section_and_lists_available_when_missing() {
        let doc = "=== alpha ===\nline1\nline2\n\n=== beta ===\nhello\nworld";
        let raw = to_raw_json(doc);
        let hit = query_stored_raw(
            &raw,
            &SpillQueryOpts {
                section: Some("beta".into()),
                ..Default::default()
            },
        )
        .expect("section query");
        assert_eq!(hit, "hello\nworld");

        let miss = query_stored_raw(
            &raw,
            &SpillQueryOpts {
                section: Some("gamma".into()),
                ..Default::default()
            },
        )
        .expect("missing section");
        assert_eq!(
            miss,
            "[section \"gamma\" not found; available: alpha, beta]"
        );
    }

    #[test]
    fn grep_supports_context_case_insensitive_and_invalid_regex_fallback() {
        let doc = "first\nERROR: boom\nthird\nfourth\n[unclosed\nsixth";
        let raw = to_raw_json(doc);
        let matched = query_stored_raw(
            &raw,
            &SpillQueryOpts {
                grep: Some("error:".into()),
                case_insensitive: true,
                context: 1,
                ..Default::default()
            },
        )
        .expect("grep");
        assert_eq!(matched, "1: first\n2: ERROR: boom\n3: third");

        let fallback = query_stored_raw(
            &raw,
            &SpillQueryOpts {
                grep: Some("[unclosed".into()),
                ..Default::default()
            },
        )
        .expect("fallback");
        assert!(
            fallback.starts_with("[load.grep: invalid regex syntax, auto-matched as literal]\n")
        );
        assert!(fallback.contains("5: [unclosed"));
    }

    #[test]
    fn rejects_non_string_and_paginates_with_footer() {
        let err = query_stored_raw("{\"a\":1}", &SpillQueryOpts::default()).unwrap_err();
        assert!(err.contains("string"));

        let doc = (1..=10)
            .map(|i| format!("row {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let raw = to_raw_json(&doc);
        let page = query_stored_raw(
            &raw,
            &SpillQueryOpts {
                offset: 3,
                limit: Some(2),
                ..Default::default()
            },
        )
        .expect("page");
        assert_eq!(
            page,
            "row 3\nrow 4\n[truncated; shown L3-L4 of 10, next_offset=5]"
        );
    }

    #[test]
    fn grep_compiled_too_big_returns_err() {
        let raw = to_raw_json("sample");
        let err = query_stored_raw(
            &raw,
            &SpillQueryOpts {
                grep: Some("(?:a{1000}){1000}".into()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(
            err.starts_with("load.grep regex error:"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn bm25_query_composes_with_section_and_rejects_grep_conflict() {
        let doc = "=== docs ===\n# Overview\nIntro text\n\n## Rate Limiter\nUses tokenBucketRefillV2 for throttling.\n\n=== other ===\nunrelated";
        let raw = to_raw_json(doc);
        let hit = query_stored_raw(
            &raw,
            &SpillQueryOpts {
                section: Some("docs".into()),
                query: Some("token bucket v2".into()),
                ..Default::default()
            },
        )
        .expect("bm25 in section");
        assert!(hit.contains("Rate Limiter"), "{hit}");
        assert!(hit.contains("tokenBucketRefillV2"), "{hit}");

        let conflict = query_stored_raw(
            &raw,
            &SpillQueryOpts {
                query: Some("bucket".into()),
                grep: Some("bucket".into()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(conflict.contains("mutually exclusive"), "{conflict}");
    }

    #[test]
    fn grep_with_context_inserts_separator_between_non_contiguous_hunks() {
        let doc = (1..=10)
            .map(|i| {
                if i == 2 || i == 9 {
                    format!("HIT {i}")
                } else {
                    format!("line {i}")
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let raw = to_raw_json(&doc);
        let out = query_stored_raw(
            &raw,
            &SpillQueryOpts {
                grep: Some("HIT".into()),
                context: 1,
                ..Default::default()
            },
        )
        .expect("grep with context");
        assert_eq!(
            out,
            "1: line 1\n2: HIT 2\n3: line 3\n---\n8: line 8\n9: HIT 9\n10: line 10"
        );
    }

    #[test]
    fn grep_zero_matches_returns_empty_string() {
        let raw = to_raw_json("alpha\nbeta\ngamma");
        let out = query_stored_raw(
            &raw,
            &SpillQueryOpts {
                grep: Some("does_not_exist".into()),
                ..Default::default()
            },
        )
        .expect("zero match grep");
        assert_eq!(out, "");
    }

    #[test]
    fn grep_invalid_regex_zero_matches_keeps_fallback_notice() {
        let raw = to_raw_json("alpha\nbeta\ngamma");
        let out = query_stored_raw(
            &raw,
            &SpillQueryOpts {
                grep: Some("[unclosed".into()),
                ..Default::default()
            },
        )
        .expect("zero match invalid regex grep");
        assert_eq!(
            out,
            "[load.grep: invalid regex syntax, auto-matched as literal]"
        );
    }

    #[test]
    fn tail_slices_last_n_lines_after_section_and_grep() {
        let doc = (1..=10)
            .map(|i| format!("row {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let raw = to_raw_json(&doc);
        let last_3 = query_stored_raw(
            &raw,
            &SpillQueryOpts {
                tail: Some(3),
                ..Default::default()
            },
        )
        .expect("tail 3");
        assert_eq!(last_3, "row 8\nrow 9\nrow 10");

        let last_4_limit_2 = query_stored_raw(
            &raw,
            &SpillQueryOpts {
                tail: Some(4),
                limit: Some(2),
                ..Default::default()
            },
        )
        .expect("tail 4 limit 2");
        assert_eq!(
            last_4_limit_2,
            "row 7\nrow 8\n[truncated; shown L7-L8 of 10, next_offset=9]"
        );

        let sec_doc = "=== log ===\nERR 1\nok\nERR 2\nok\nERR 3\nok\nERR 4";
        let sec_raw = to_raw_json(sec_doc);
        let tail_grep = query_stored_raw(
            &sec_raw,
            &SpillQueryOpts {
                section: Some("log".into()),
                grep: Some("ERR".into()),
                tail: Some(2),
                ..Default::default()
            },
        )
        .expect("section + grep + tail");
        assert_eq!(tail_grep, "5: ERR 3\n7: ERR 4");
    }
}
