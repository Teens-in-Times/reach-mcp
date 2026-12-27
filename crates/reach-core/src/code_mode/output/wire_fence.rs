//! JSON-escaped wire-budget accounting and CommonMark-aware fenced code block tracking.
//! Keeps conservative Antigravity responses within the JSON-RPC inline wire limit and
//! ensures truncation never leaves unclosed or orphaned Markdown code fences.
use super::floor_char_boundary;

pub(crate) const ANTIGRAVITY_CONSERVATIVE_RAW_BYTES: usize = 8_800;
pub(crate) const ANTIGRAVITY_MAX_WIRE_BYTES: usize = 9_200;

/// Exact escaped length matching `serde_json::to_string(s).len() - 2`.
pub(crate) fn json_escaped_len(s: &str) -> usize {
    let mut len = 0usize;
    for b in s.bytes() {
        len = len.saturating_add(match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 2,
            0x00..=0x1f => 6,
            _ => 1,
        });
    }
    len
}

/// Returns the JSON-escaped wire cap when `raw_max_bytes` falls in the conservative host tier.
pub(crate) fn wire_cap_for_raw_budget(raw_max_bytes: usize) -> Option<usize> {
    (raw_max_bytes > 0 && raw_max_bytes <= ANTIGRAVITY_CONSERVATIVE_RAW_BYTES)
        .then_some(ANTIGRAVITY_MAX_WIRE_BYTES)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OpenFence {
    ch: char,
    len: usize,
    opening_line: String,
}

/// CommonMark fenced code block state machine (up to 3 leading ASCII spaces,
/// fence run of >= 3 `` ` `` or `~`, backtick info strings cannot contain backticks,
/// closing fence must match char and be at least as long with trailing whitespace only).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct FenceTracker {
    open: Option<OpenFence>,
}

impl FenceTracker {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn feed_line(&mut self, line: &str) {
        let line = line.strip_suffix('\n').unwrap_or(line);
        let line = line.strip_suffix('\r').unwrap_or(line);
        let bytes = line.as_bytes();
        let mut indent = 0usize;
        while indent < bytes.len() && bytes[indent] == b' ' {
            indent += 1;
        }
        if indent > 3 || indent >= bytes.len() {
            return;
        }
        let fence_byte = bytes[indent];
        if fence_byte != b'`' && fence_byte != b'~' {
            return;
        }
        let mut run_len = 0usize;
        while indent + run_len < bytes.len() && bytes[indent + run_len] == fence_byte {
            run_len += 1;
        }
        if run_len < 3 {
            return;
        }
        let rest = &line[indent + run_len..];
        match &self.open {
            Some(cur) => {
                if fence_byte as char == cur.ch
                    && run_len >= cur.len
                    && rest.bytes().all(|b| b == b' ' || b == b'\t')
                {
                    self.open = None;
                }
            }
            None => {
                if fence_byte == b'`' && rest.contains('`') {
                    return;
                }
                self.open = Some(OpenFence {
                    ch: fence_byte as char,
                    len: run_len,
                    opening_line: line.to_owned(),
                });
            }
        }
    }

    pub(crate) fn feed_str(&mut self, s: &str) {
        for line in s.split('\n') {
            self.feed_line(line);
        }
    }

    #[cfg(test)]
    pub(crate) fn is_open(&self) -> bool {
        self.open.is_some()
    }

    pub(crate) fn closing_line(&self) -> Option<String> {
        self.open
            .as_ref()
            .map(|f| std::iter::repeat_n(f.ch, f.len).collect())
    }

    pub(crate) fn opening_line(&self) -> Option<String> {
        self.open.as_ref().map(|f| f.opening_line.clone())
    }
}

fn cost_of(s: &str, wire: bool) -> usize {
    if wire { json_escaped_len(s) } else { s.len() }
}

fn prefix_end_within_cost(s: &str, max_cost: usize, wire: bool) -> usize {
    if !wire {
        return floor_char_boundary(s, max_cost);
    }
    let mut acc = 0usize;
    let mut end = 0usize;
    for ch in s.chars() {
        let mut buf = [0u8; 4];
        let step = json_escaped_len(ch.encode_utf8(&mut buf));
        if acc.saturating_add(step) > max_cost {
            break;
        }
        acc = acc.saturating_add(step);
        end += ch.len_utf8();
    }
    end
}

fn trim_utf8_fence_safe(s: &str, max_limit: usize, wire: bool) -> String {
    if max_limit == 0 {
        return String::new();
    }
    if cost_of(s, wire) <= max_limit {
        return s.to_owned();
    }
    let mut end = prefix_end_within_cost(s, max_limit, wire);
    for _ in 0..16 {
        let prefix = &s[..end];
        let mut tracker = FenceTracker::new();
        tracker.feed_str(prefix);
        let Some(close) = tracker.closing_line() else {
            return prefix.to_owned();
        };
        let suffix = if prefix.is_empty() || prefix.ends_with('\n') {
            close
        } else {
            format!("\n{close}")
        };
        let suffix_cost = cost_of(&suffix, wire);
        if suffix_cost > max_limit {
            return prefix.to_owned();
        }
        let target_prefix_cost = max_limit - suffix_cost;
        if cost_of(prefix, wire) <= target_prefix_cost {
            let mut out = String::with_capacity(prefix.len() + suffix.len());
            out.push_str(prefix);
            out.push_str(&suffix);
            return out;
        }
        let next_end = prefix_end_within_cost(s, target_prefix_cost, wire);
        if next_end == end {
            return String::new();
        }
        end = next_end;
    }
    s[..end].to_owned()
}

#[cfg(test)]
pub(crate) fn trim_utf8_fence_safe_to_wire_budget(s: &str, max_wire_bytes: usize) -> String {
    trim_utf8_fence_safe(s, max_wire_bytes, true)
}

pub(crate) fn trim_utf8_fence_safe_to_bytes(s: &str, max_bytes: usize) -> String {
    trim_utf8_fence_safe(s, max_bytes, false)
}

/// Trim `s` so that both `out.len() <= max_bytes` and `json_escaped_len(&out) <= max_wire_bytes`
/// hold on a valid UTF-8 boundary, closing any open Markdown code fence within both budgets.
pub(super) fn trim_utf8_fence_safe_to_dual_budget(
    s: &str,
    max_bytes: usize,
    max_wire_bytes: usize,
) -> String {
    if max_bytes == 0 || max_wire_bytes == 0 {
        return String::new();
    }
    if s.len() <= max_bytes && json_escaped_len(s) <= max_wire_bytes {
        return s.to_owned();
    }
    let mut end = prefix_end_within_cost(s, max_bytes, false).min(prefix_end_within_cost(
        s,
        max_wire_bytes,
        true,
    ));
    for _ in 0..16 {
        let prefix = &s[..end];
        let mut tracker = FenceTracker::new();
        tracker.feed_str(prefix);
        let Some(close) = tracker.closing_line() else {
            return prefix.to_owned();
        };
        let suffix = if prefix.is_empty() || prefix.ends_with('\n') {
            close
        } else {
            format!("\n{close}")
        };
        let suffix_bytes = suffix.len();
        let suffix_wire = json_escaped_len(&suffix);
        if suffix_bytes > max_bytes || suffix_wire > max_wire_bytes {
            return prefix.to_owned();
        }
        let target_bytes = max_bytes - suffix_bytes;
        let target_wire = max_wire_bytes - suffix_wire;
        if prefix.len() <= target_bytes && json_escaped_len(prefix) <= target_wire {
            let mut out = String::with_capacity(prefix.len() + suffix.len());
            out.push_str(prefix);
            out.push_str(&suffix);
            return out;
        }
        let next_end = prefix_end_within_cost(s, target_bytes, false).min(prefix_end_within_cost(
            s,
            target_wire,
            true,
        ));
        if next_end == end {
            return String::new();
        }
        end = next_end;
    }
    s[..end].to_owned()
}

fn is_fence_like_line(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut indent = 0usize;
    while indent < bytes.len() && bytes[indent] == b' ' {
        indent += 1;
    }
    indent <= 3 && indent < bytes.len() && matches!(bytes[indent], b'`' | b'~')
}

/// Snap split boundaries away from the middle of fence-like lines (0-3 leading ASCII spaces
/// followed by `` ` `` or `~`) so partial lines cannot forge or corrupt code fence tracking.
pub(super) fn snap_split_away_from_fence_lines(
    s: &str,
    mut head_end: usize,
    mut tail_start: usize,
) -> (usize, usize) {
    if head_end > 0 && head_end < s.len() && !s[..head_end].ends_with('\n') {
        let line_start = s[..head_end].rfind('\n').map_or(0, |nl| nl + 1);
        let line_end = s[head_end..]
            .find('\n')
            .map_or(s.len(), |rel| head_end + rel);
        if is_fence_like_line(&s[line_start..line_end]) {
            head_end = line_start.saturating_sub(1);
        }
    }
    if tail_start > 0 && tail_start < s.len() && !s[..tail_start].ends_with('\n') {
        let line_start = s[..tail_start].rfind('\n').map_or(0, |nl| nl + 1);
        let line_end = s[tail_start..]
            .find('\n')
            .map_or(s.len(), |rel| tail_start + rel);
        if is_fence_like_line(&s[line_start..line_end]) {
            tail_start = if line_end < s.len() {
                line_end + 1
            } else {
                s.len()
            };
        }
    }
    tail_start = tail_start.max(head_end);
    (head_end, tail_start)
}

/// Compute the fence-balancing wrappers needed when splitting `s` into `s[..head_end]` and
/// `s[tail_start..]` around an omission marker: `(head_close, tail_open, tail_close)`.
pub(super) fn fence_wrappers_for_split(
    s: &str,
    head_end: usize,
    tail_start: usize,
) -> (String, String, String) {
    let head = &s[..head_end];
    let mut head_tracker = FenceTracker::new();
    head_tracker.feed_str(head);
    let head_close = match head_tracker.closing_line() {
        Some(close) if head.ends_with('\n') => close,
        Some(close) => format!("\n{close}"),
        None => String::new(),
    };

    if tail_start >= s.len() {
        return (head_close, String::new(), String::new());
    }

    let pre_tail_end = if tail_start > 0 && !s[..tail_start].ends_with('\n') {
        s[..tail_start].rfind('\n').map_or(0, |nl| nl + 1)
    } else {
        tail_start
    };
    let mut pre_tail_tracker = FenceTracker::new();
    pre_tail_tracker.feed_str(&s[..pre_tail_end]);
    let tail_open = match pre_tail_tracker.opening_line() {
        Some(open) => format!("{open}\n"),
        None => String::new(),
    };

    let tail = &s[tail_start..];
    let mut tail_tracker = pre_tail_tracker;
    tail_tracker.feed_str(tail);
    let tail_close = match tail_tracker.closing_line() {
        Some(close) if tail.ends_with('\n') => close,
        Some(close) => format!("\n{close}"),
        None => String::new(),
    };

    (head_close, tail_open, tail_close)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code_mode::{
        common::OutputItem,
        output::{CollectedOutput, render_collected, truncate_head_tail},
        types::BYTES_PER_TOKEN,
    };

    #[test]
    fn json_escaped_len_matches_serde_json_exactly() {
        let samples = [
            "",
            "hello world",
            "C:\\Users\\test\\Documents\\project\\src\\main.rs",
            "line1\nline2\r\n\t\"quoted\"\\slash",
            "中文测试日本語한국어🚀🎯🔥",
            "\x00\x01\x07\x08\x0b\x0c\x0e\x1b\x1f\x7f",
            "mixed ```rust\nlet p = \"C:\\\\a\\\\b\";\n```\n\x03end",
        ];
        for sample in samples {
            let expected = serde_json::to_string(sample).expect("serialize").len() - 2;
            assert_eq!(
                json_escaped_len(sample),
                expected,
                "mismatch for {sample:?}"
            );
        }
        // Exhaustively check every ASCII byte 0x00..=0x7f.
        for b in 0u8..=0x7f {
            let s = String::from(b as char);
            let expected = serde_json::to_string(&s).expect("serialize").len() - 2;
            assert_eq!(json_escaped_len(&s), expected, "byte 0x{b:02x}");
        }
    }

    #[test]
    fn wire_cap_applies_only_to_positive_conservative_budgets() {
        assert_eq!(wire_cap_for_raw_budget(0), None);
        assert_eq!(
            wire_cap_for_raw_budget(100),
            Some(ANTIGRAVITY_MAX_WIRE_BYTES)
        );
        assert_eq!(
            wire_cap_for_raw_budget(ANTIGRAVITY_CONSERVATIVE_RAW_BYTES),
            Some(ANTIGRAVITY_MAX_WIRE_BYTES)
        );
        assert_eq!(
            wire_cap_for_raw_budget(ANTIGRAVITY_CONSERVATIVE_RAW_BYTES + 1),
            None
        );
        assert_eq!(wire_cap_for_raw_budget(40_000), None);
    }

    #[test]
    fn fence_tracker_follows_commonmark_rules() {
        // 4-space indented backticks do not open a fence.
        let mut t = FenceTracker::new();
        t.feed_str("    ```rust\nlet x = 1;\n");
        assert!(!t.is_open());

        // Info string containing backtick does not open a backtick fence.
        let mut t = FenceTracker::new();
        t.feed_str("```foo`bar\nnot fenced\n");
        assert!(!t.is_open());

        // Nested 3-backtick fence inside 4-backtick fence stays open until 4+ backticks.
        let mut t = FenceTracker::new();
        t.feed_str("````md\n```rust\nfn main() {}\n```\nstill inside\n");
        assert!(t.is_open());
        assert_eq!(t.closing_line().as_deref(), Some("````"));
        assert_eq!(t.opening_line().as_deref(), Some("````md"));
        t.feed_line("```");
        assert!(t.is_open());
        t.feed_line("```   ");
        assert!(t.is_open());
        t.feed_line("  ````  ");
        assert!(!t.is_open());

        // Malformed closing fence with trailing text does not close.
        let mut t = FenceTracker::new();
        t.feed_str("~~~python\nprint(1)\n~~~ extra\n");
        assert!(t.is_open());
        assert_eq!(t.closing_line().as_deref(), Some("~~~"));
        t.feed_line("~~~~\r");
        assert!(!t.is_open());

        // Mismatched fence char does not close.
        let mut t = FenceTracker::new();
        t.feed_str("```json\n{}\n~~~\n");
        assert!(t.is_open());
        t.feed_line("```");
        assert!(!t.is_open());
    }

    #[test]
    fn truncate_head_tail_balances_fences_and_respects_budget() {
        let mut body = String::from("Header line\n```rust\n");
        for i in 0..80 {
            body.push_str(&format!(
                "let line_{i:02} = \"value_{i:02}_payload_abcdef\";\n"
            ));
        }
        body.push_str("```\nFooter line\n");
        let max_bytes = 500;
        let out = truncate_head_tail(&body, max_bytes, Some("_out_1"));
        assert!(out.len() <= max_bytes, "len={} > {max_bytes}", out.len());
        let mut t = FenceTracker::new();
        t.feed_str(&out);
        assert!(!t.is_open(), "unclosed fence in output:\n{out}");
        assert!(out.contains("Header line"));
        assert!(out.contains("Footer line"));

        // Tilde fence.
        let mut tilde = String::from("~~~~yaml\n");
        for i in 0..80 {
            tilde.push_str(&format!("key_{i:02}: val_{i:02}_0123456789\n"));
        }
        tilde.push_str("~~~~\n");
        let out_t = truncate_head_tail(&tilde, 420, None);
        assert!(out_t.len() <= 420, "len={}", out_t.len());
        let mut tt = FenceTracker::new();
        tt.feed_str(&out_t);
        assert!(!tt.is_open(), "unclosed tilde fence:\n{out_t}");

        // Tiny budget regression check.
        assert_eq!(truncate_head_tail("aaaa\nbbbb", 8, None).len(), 8);
    }

    #[test]
    fn render_collected_converges_wire_bytes_and_spills_once() {
        // Exactly 8,800 raw bytes, but heavy '\\' and '\n' pushes JSON-escaped length > 13,000 B.
        let unit = "C:\\\\a\\\\b\\\\\"c\"\n"; // 11 raw bytes, 18 escaped bytes -> ~14,400 escaped for 8,800 raw
        let mut raw = unit.repeat(8_800 / unit.len());
        while raw.len() < 8_800 {
            raw.push('\\');
        }
        assert_eq!(raw.len(), 8_800);
        assert!(json_escaped_len(&raw) > 13_000);

        let mut spill_calls = 0usize;
        let mut spill_cb = |s: &str| {
            spill_calls += 1;
            assert_eq!(s.len(), 8_800);
            Some("_out_1".to_owned())
        };
        let collected = CollectedOutput {
            items: vec![OutputItem::Text { text: raw }],
            gaps: Vec::new(),
        };
        let max_tokens = 8_800 / BYTES_PER_TOKEN; // 2,200
        let (items, truncated) =
            render_collected(collected, max_tokens, false, Some(&mut spill_cb));
        assert!(truncated);
        assert_eq!(spill_calls, 1, "spill callback must be called exactly once");
        assert_eq!(items.len(), 1);
        let OutputItem::Text { text } = &items[0] else {
            panic!("expected text item");
        };
        assert!(
            json_escaped_len(text) <= ANTIGRAVITY_MAX_WIRE_BYTES,
            "wire={} > {}",
            json_escaped_len(text),
            ANTIGRAVITY_MAX_WIRE_BYTES
        );
        assert!(text.contains("_out_1"), "{text}");
    }

    #[test]
    fn trim_utf8_fence_safe_closes_open_fence_within_wire_budget() {
        let s = format!("```text\n{}\n```", "a\\b\n中文\n".repeat(40));
        let out = trim_utf8_fence_safe_to_wire_budget(&s, 64);
        assert!(
            json_escaped_len(&out) <= 64,
            "wire={}",
            json_escaped_len(&out)
        );
        let mut t = FenceTracker::new();
        t.feed_str(&out);
        assert!(!t.is_open(), "unclosed fence: {out:?}");
    }

    #[test]
    fn truncate_head_tail_snaps_away_from_fence_lines_and_keeps_footer_outside() {
        let doc = concat!(
            "Intro_text_without_breaks_0123456789\n",
            "```rust\n",
            "let payload_alpha = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\";\n",
            "```foo`bar\n",
            "let payload_beta = \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\";\n",
            "````\n",
            "let payload_gamma = \"cccccccccccccccccccccccccccccccc\";\n",
            "Footer line MUST stay outside any code block.\n",
        );
        for max_bytes in 120..doc.len() {
            let out = truncate_head_tail(doc, max_bytes, Some("_out_1"));
            assert!(
                out.len() <= max_bytes,
                "max_bytes={max_bytes} len={}",
                out.len()
            );
            let mut tracker = FenceTracker::new();
            let mut footer_in_fence = false;
            for line in out.split('\n') {
                if line.contains("Footer line MUST stay outside") && tracker.is_open() {
                    footer_in_fence = true;
                }
                // Check for mangled/partial opening fence lines injected by mid-line slicing.
                assert!(
                    !line.starts_with("```ru") || line == "```rust",
                    "truncated opening fence at max_bytes={max_bytes}: {line:?}\nfull:\n{out}"
                );
                assert!(
                    !line.starts_with("oo`bar") && !line.starts_with("o`bar"),
                    "leaked partial backtick line at max_bytes={max_bytes}: {line:?}\nfull:\n{out}"
                );
                tracker.feed_line(line);
            }
            assert!(
                !tracker.is_open(),
                "unclosed fence at max_bytes={max_bytes}:\n{out}"
            );
            assert!(
                !footer_in_fence,
                "footer swallowed into code block at max_bytes={max_bytes}:\n{out}"
            );
        }
    }

    #[test]
    fn render_collected_reports_truncated_when_wire_exceeded_resolved_by_dedup() {
        // Two identical passing sections: raw bytes <= 8_800, wire bytes > 9_200.
        let line = "path\\to\\file\\with\\escapes\\n\n"; // 28 raw, 34 escaped
        let body = line.repeat(140); // 3,920 raw, 4,760 escaped each
        let combined = format!("=== sec_a ===\n{body}\n=== sec_b ===\n{body}");
        assert!(
            combined.len() <= ANTIGRAVITY_CONSERVATIVE_RAW_BYTES,
            "raw={} > 8800",
            combined.len()
        );
        assert!(
            json_escaped_len(&combined) > ANTIGRAVITY_MAX_WIRE_BYTES,
            "wire={} <= 9200",
            json_escaped_len(&combined)
        );

        let mut spill_calls = 0usize;
        let mut spill_cb = |_s: &str| {
            spill_calls += 1;
            Some("_out_1".to_owned())
        };
        let collected = CollectedOutput {
            items: vec![OutputItem::Text { text: combined }],
            gaps: Vec::new(),
        };
        let max_tokens = ANTIGRAVITY_CONSERVATIVE_RAW_BYTES / BYTES_PER_TOKEN; // 2_200
        let (items, truncated) =
            render_collected(collected, max_tokens, false, Some(&mut spill_cb));
        assert_eq!(spill_calls, 1, "spill callback must be called once");
        assert!(
            truncated,
            "must report truncated=true when wire_exceeded caused dedup/folding"
        );
        let OutputItem::Text { text } = &items[0] else {
            panic!("expected text item");
        };
        assert!(
            text.len() <= ANTIGRAVITY_CONSERVATIVE_RAW_BYTES,
            "raw={}",
            text.len()
        );
        assert!(
            json_escaped_len(text) <= ANTIGRAVITY_MAX_WIRE_BYTES,
            "wire={}",
            json_escaped_len(text)
        );
    }

    #[test]
    fn trim_utf8_fence_safe_to_dual_budget_respects_both_raw_and_wire_caps() {
        // Construct unclosed code block: raw len == 8_800, wire len == 9_201, trailing \x00.
        // Header "```text\n" is 8 raw / 9 wire. Trailing "\x00" is 1 raw / 6 wire.
        // Remaining 8_791 raw bytes need 9_201 - 9 - 6 = 9_186 wire bytes -> 395 backslashes.
        let backslashes = 9_186 - 8_791; // 395
        let mut s = String::from("```text\n");
        s.push_str(&"\\".repeat(backslashes));
        s.push_str(&"a".repeat(8_791 - backslashes));
        s.push('\x00');
        assert_eq!(s.len(), ANTIGRAVITY_CONSERVATIVE_RAW_BYTES);
        assert_eq!(json_escaped_len(&s), ANTIGRAVITY_MAX_WIRE_BYTES + 1);

        let trimmed = trim_utf8_fence_safe_to_dual_budget(
            &s,
            ANTIGRAVITY_CONSERVATIVE_RAW_BYTES,
            ANTIGRAVITY_MAX_WIRE_BYTES,
        );
        assert!(
            trimmed.len() <= ANTIGRAVITY_CONSERVATIVE_RAW_BYTES,
            "dual trim raw={} > 8800",
            trimmed.len()
        );
        assert!(
            json_escaped_len(&trimmed) <= ANTIGRAVITY_MAX_WIRE_BYTES,
            "dual trim wire={} > 9200",
            json_escaped_len(&trimmed)
        );
        let mut t = FenceTracker::new();
        t.feed_str(&trimmed);
        assert!(!t.is_open(), "dual trim left unclosed fence");

        let mut spill_cb = |_s: &str| Some("_out_1".to_owned());
        let collected = CollectedOutput {
            items: vec![OutputItem::Text { text: s }],
            gaps: Vec::new(),
        };
        let (items, truncated) = render_collected(
            collected,
            ANTIGRAVITY_CONSERVATIVE_RAW_BYTES / BYTES_PER_TOKEN,
            false,
            Some(&mut spill_cb),
        );
        assert!(truncated);
        let OutputItem::Text { text } = &items[0] else {
            panic!("expected text item");
        };
        assert!(
            text.len() <= ANTIGRAVITY_CONSERVATIVE_RAW_BYTES,
            "rendered raw={} > 8800",
            text.len()
        );
        assert!(
            json_escaped_len(text) <= ANTIGRAVITY_MAX_WIRE_BYTES,
            "rendered wire={} > 9200",
            json_escaped_len(text)
        );
        let mut rt = FenceTracker::new();
        rt.feed_str(text);
        assert!(!rt.is_open(), "rendered output left unclosed fence");
    }
}
