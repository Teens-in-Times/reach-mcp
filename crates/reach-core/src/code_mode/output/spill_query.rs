//! Native Rust-side section extraction, BM25 semantic query, regex/literal filtering,
//! and bounded pagination for `load(key, opts)` over stored Spill-to-Store (`_out_N`) entries.
// Adapted in part from QwinkleTee/fastsh (MIT License)
use super::digest::bm25::{Bm25QueryParams, bm25_query};
use super::{floor_char_boundary, sections};
use regex::RegexBuilder;

pub(crate) const MAX_SPILL_QUERY_BYTES: usize = 256 * 1024;
const MAX_SPILL_REGEX_SIZE: usize = 2 * 1024 * 1024;
const MAX_SPILL_CONTEXT: usize = 5;
const FOOTER_RESERVE_BYTES: usize = 128;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SpillQueryOpts {
    pub(crate) section: Option<String>,
    pub(crate) query: Option<String>,
    pub(crate) grep: Option<String>,
    pub(crate) fixed_strings: bool,
    pub(crate) case_insensitive: bool,
    pub(crate) context: usize,
    pub(crate) offset: usize,
    pub(crate) limit: Option<usize>,
    pub(crate) tail: Option<usize>,
}

fn split_lines_lossless(s: &str) -> Vec<&str> {
    if s.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&str> = s
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    if s.ends_with('\n') {
        let _ = lines.pop();
    }
    lines
}

fn build_grep_regex(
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

/// Query a JSON-encoded stored value in Rust without copying the full string into V8.
pub(crate) fn query_stored_raw(raw_json: &str, opts: &SpillQueryOpts) -> Result<String, String> {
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

    let text: String = serde_json::from_str(raw_json)
        .map_err(|_| "load(key, opts) requires the stored value to be a string".to_string())?;

    let working: &str = if let Some(ref target) = opts.section {
        match sections::parse_sections_with_min(&text, 1) {
            Some(secs) => match secs.iter().find(|s| s.name == target.as_str()) {
                Some(found) => found.body,
                None => {
                    let mut msg = format!("[section \"{target}\" not found; available: ");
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
                    "[section \"{target}\" not found; available: (none)]"
                ));
            }
        }
    } else {
        &text
    };

    if let Some(ref q) = opts.query {
        return bm25_query(
            working,
            &Bm25QueryParams {
                query: q,
                offset: opts.offset.max(1),
                limit: opts.limit,
                context: opts.context.min(MAX_SPILL_CONTEXT),
                max_bytes: MAX_SPILL_QUERY_BYTES,
            },
        );
    }

    let raw_lines = split_lines_lossless(working);
    let mut prefix = String::new();
    let owned_lines: Vec<String>;
    let line_refs: Vec<&str>;

    let mut fell_back_literal = false;
    if let Some(ref pattern) = opts.grep {
        let (re, fell_back) = build_grep_regex(pattern, opts.fixed_strings, opts.case_insensitive)?;
        fell_back_literal = fell_back;
        let ctx = opts.context.min(MAX_SPILL_CONTEXT);
        let total_raw = raw_lines.len();
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        for (idx, line) in raw_lines.iter().enumerate() {
            if re.is_match(line) {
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
        }
        let mut built: Vec<String> = Vec::new();
        for (r_idx, (s, e)) in ranges.iter().copied().enumerate() {
            if r_idx > 0 && ctx > 0 {
                built.push("---".to_string());
            }
            for (i, line) in raw_lines.iter().enumerate().take(e + 1).skip(s) {
                let line_no = i + 1;
                built.push(format!("{line_no}: {line}"));
            }
        }
        owned_lines = built;
        line_refs = owned_lines.iter().map(String::as_str).collect();
    } else {
        line_refs = raw_lines;
    }

    let total = line_refs.len();
    if fell_back_literal {
        prefix.push_str("[load.grep: invalid regex syntax, auto-matched as literal]\n");
    }
    let (start_idx, end_limit) = if let Some(tail_n) = opts.tail {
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
    };
    if start_idx >= total || opts.limit == Some(0) || opts.tail == Some(0) {
        if prefix.ends_with('\n') {
            prefix.pop();
        }
        return Ok(prefix);
    }
    let body_budget = MAX_SPILL_QUERY_BYTES
        .saturating_sub(prefix.len())
        .saturating_sub(FOOTER_RESERVE_BYTES);

    let mut out = String::with_capacity(prefix.len().saturating_add(4096));
    out.push_str(&prefix);
    let body_start = out.len();
    let mut taken = 0usize;
    let mut hit_byte_cap = false;
    let mut line_truncated = false;

    for &line in &line_refs[start_idx..end_limit] {
        let sep = usize::from(taken > 0);
        let used = out.len() - body_start;
        if used.saturating_add(sep).saturating_add(line.len()) > body_budget {
            if taken == 0 {
                let cut = floor_char_boundary(line, body_budget);
                out.push_str(&line[..cut]);
                taken = 1;
                line_truncated = true;
            }
            hit_byte_cap = true;
            break;
        }
        if sep > 0 {
            out.push('\n');
        }
        out.push_str(line);
        taken += 1;
    }

    let shown_end = start_idx + taken;
    if hit_byte_cap || shown_end < total {
        let shown_start = start_idx + 1;
        let next_offset = shown_end + 1;
        if line_truncated {
            out.push_str(&format!(
                "\n[truncated; shown L{shown_start}-L{shown_end} (line truncated) of {total}, next_offset={next_offset}]"
            ));
        } else {
            out.push_str(&format!(
                "\n[truncated; shown L{shown_start}-L{shown_end} of {total}, next_offset={next_offset}]"
            ));
        }
    }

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
