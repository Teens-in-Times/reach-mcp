//! JSON-escaped wire-budget accounting and CommonMark-aware fenced code block tracking.
//! Keeps conservative Antigravity responses within the JSON-RPC inline wire limit and
//! ensures truncation never leaves unclosed or orphaned Markdown code fences.
use super::floor_char_boundary;

pub(crate) const ANTIGRAVITY_CONSERVATIVE_RAW_BYTES: usize = 8_800;
pub(crate) const ANTIGRAVITY_MAX_WIRE_BYTES: usize = 9_200;

/// Precomputed per-byte JSON string escape cost (`serde_json::to_string` byte contribution).
/// Non-ASCII UTF-8 bytes (`0x80..=0xFF`) pass through verbatim in `serde_json` (`1` byte each).
const ESCAPE_COST: [u8; 256] = {
    let mut table = [1u8; 256];
    let mut b = 0usize;
    while b < 0x20 {
        table[b] = 6;
        b += 1;
    }
    table[0x08] = 2;
    table[b'\t' as usize] = 2;
    table[b'\n' as usize] = 2;
    table[0x0c] = 2;
    table[b'\r' as usize] = 2;
    table[b'"' as usize] = 2;
    table[b'\\' as usize] = 2;
    table
};

/// Exact escaped length matching `serde_json::to_string(s).len() - 2`.
pub(crate) fn json_escaped_len(s: &str) -> usize {
    let mut len = 0usize;
    for &b in s.as_bytes() {
        len = len.saturating_add(ESCAPE_COST[b as usize] as usize);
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

#[derive(Clone, Debug)]
struct FenceBlock {
    open_line_start: usize,
    open_after_nl: usize,
    open_fence: OpenFence,
    close_line: String,
    close: Option<(usize, usize)>,
}

/// Pre-indexed CommonMark fenced code blocks over a document enabling `O(log F)` boundary
/// queries across `truncate_head_tail` convergence iterations and dual-budget trimming.
pub(super) struct FenceIndex {
    blocks: Vec<FenceBlock>,
}

impl FenceIndex {
    pub(super) fn build(s: &str) -> Self {
        let bytes = s.as_bytes();
        let mut blocks: Vec<FenceBlock> = Vec::new();
        let mut tracker = FenceTracker::new();
        let mut line_start = 0usize;
        while line_start <= bytes.len() {
            let (line_end, after_nl) = match memchr::memchr(b'\n', &bytes[line_start..]) {
                Some(rel) => (line_start + rel, line_start + rel + 1),
                None => (bytes.len(), bytes.len()),
            };
            let was_open = tracker.is_open();
            tracker.feed_line(&s[line_start..line_end]);
            let now_open = tracker.is_open();
            if !was_open && now_open {
                if let (Some(open_fence), Some(close_line)) =
                    (tracker.open.clone(), tracker.closing_line())
                {
                    blocks.push(FenceBlock {
                        open_line_start: line_start,
                        open_after_nl: after_nl,
                        open_fence,
                        close_line,
                        close: None,
                    });
                }
            } else if was_open
                && !now_open
                && let Some(last) = blocks.last_mut()
            {
                last.close = Some((line_start, after_nl));
            }
            if line_end == bytes.len() {
                break;
            }
            line_start = after_nl;
        }
        Self { blocks }
    }

    #[inline]
    fn active_at_boundary(&self, pos: usize) -> Option<&FenceBlock> {
        let k = self.blocks.partition_point(|b| b.open_after_nl <= pos);
        if k == 0 {
            return None;
        }
        let b = &self.blocks[k - 1];
        b.close
            .is_none_or(|(_, close_after_nl)| pos < close_after_nl)
            .then_some(b)
    }

    fn resolve_at_prefix_end<'a>(
        &'a self,
        s: &str,
        end: usize,
    ) -> (usize, Option<(usize, usize, &'a str)>, bool) {
        let k = self.blocks.partition_point(|b| b.open_line_start < end);
        if k == 0 {
            return (end, None, false);
        }
        let b = &self.blocks[k - 1];
        if end < b.open_after_nl {
            return (b.open_line_start, None, false);
        }
        match b.close {
            Some((close_start, close_after_nl)) => {
                if end >= close_after_nl {
                    (end, None, false)
                } else if end <= close_start {
                    (
                        end,
                        Some((b.open_line_start, b.open_after_nl, b.close_line.as_str())),
                        false,
                    )
                } else {
                    let mut probe = FenceTracker {
                        open: Some(b.open_fence.clone()),
                    };
                    probe.feed_line(&s[close_start..end]);
                    if !probe.is_open() {
                        (end, None, true)
                    } else {
                        (
                            close_start,
                            Some((b.open_line_start, b.open_after_nl, b.close_line.as_str())),
                            false,
                        )
                    }
                }
            }
            None => (
                end,
                Some((b.open_line_start, b.open_after_nl, b.close_line.as_str())),
                false,
            ),
        }
    }

    pub(super) fn wrappers_for_split(
        &self,
        s: &str,
        head_end: usize,
        tail_start: usize,
    ) -> (String, String, String) {
        let head = &s[..head_end];
        let head_boundary = if head_end == 0 || head.ends_with('\n') {
            head_end
        } else {
            head.rfind('\n').map_or(0, |nl| nl + 1)
        };
        let mut head_tracker = FenceTracker {
            open: self
                .active_at_boundary(head_boundary)
                .map(|b| b.open_fence.clone()),
        };
        if head_boundary < head_end {
            head_tracker.feed_line(&s[head_boundary..head_end]);
        }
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
        let pre_tail_block = self.active_at_boundary(pre_tail_end);
        let tail_open = match pre_tail_block {
            Some(b) => format!("{}\n", b.open_fence.opening_line),
            None => String::new(),
        };

        let tail = &s[tail_start..];
        let raw_close = if tail_start == pre_tail_end {
            self.active_at_boundary(s.len())
                .map(|b| b.close_line.clone())
        } else {
            let mut probe = FenceTracker {
                open: pre_tail_block.map(|b| b.open_fence.clone()),
            };
            match memchr::memchr(b'\n', tail.as_bytes()) {
                None => {
                    probe.feed_line(tail);
                    probe.closing_line()
                }
                Some(rel) => {
                    probe.feed_line(&tail[..rel]);
                    let next_boundary = tail_start + rel + 1;
                    let probe_spec = probe.open.as_ref().map(|f| (f.ch, f.len));
                    let idx_spec = self
                        .active_at_boundary(next_boundary)
                        .map(|b| (b.open_fence.ch, b.open_fence.len));
                    if probe_spec == idx_spec {
                        self.active_at_boundary(s.len())
                            .map(|b| b.close_line.clone())
                    } else {
                        probe.feed_str(&s[next_boundary..]);
                        probe.closing_line()
                    }
                }
            }
        };
        let tail_close = match raw_close {
            Some(close) if tail.ends_with('\n') => close,
            Some(close) => format!("\n{close}"),
            None => String::new(),
        };

        (head_close, tail_open, tail_close)
    }
}

/// Longest UTF-8 char-aligned prefix `<= cap_end` satisfying both `end <= max_bytes`
/// and (when `max_wire_bytes < usize::MAX`) `json_escaped_len(&s[..end]) <= max_wire_bytes`.
fn dual_prefix_end_up_to(
    s: &str,
    cap_end: usize,
    max_bytes: usize,
    max_wire_bytes: usize,
) -> usize {
    let byte_end = floor_char_boundary(s, cap_end.min(max_bytes));
    if max_wire_bytes == usize::MAX {
        return byte_end;
    }
    let slice = &s[..byte_end];
    let bytes = slice.as_bytes();
    let mut acc_wire = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let next_wire = acc_wire + ESCAPE_COST[b as usize] as usize;
        if next_wire > max_wire_bytes {
            return floor_char_boundary(slice, i);
        }
        acc_wire = next_wire;
    }
    byte_end
}

fn non_forging_prefix_of_non_fence_line(line_prefix: &str) -> usize {
    let bytes = line_prefix.as_bytes();
    let mut indent = 0usize;
    while indent < bytes.len() && bytes[indent] == b' ' {
        indent += 1;
    }
    (indent + 2).min(bytes.len())
}

fn trim_utf8_fence_safe(s: &str, max_limit: usize, wire: bool) -> String {
    if wire {
        trim_utf8_fence_safe_to_dual_budget(s, usize::MAX, max_limit)
    } else {
        trim_utf8_fence_safe_to_dual_budget(s, max_limit, usize::MAX)
    }
}

#[cfg(test)]
pub(crate) fn trim_utf8_fence_safe_to_wire_budget(s: &str, max_wire_bytes: usize) -> String {
    trim_utf8_fence_safe(s, max_wire_bytes, true)
}

pub(crate) fn trim_utf8_fence_safe_to_bytes(s: &str, max_bytes: usize) -> String {
    trim_utf8_fence_safe(s, max_bytes, false)
}

/// Trim `s` so that both `out.len() <= max_bytes` and `json_escaped_len(&out) <= max_wire_bytes`
/// hold on a valid UTF-8 boundary, guaranteeing zero unclosed or mutated Markdown code fences.
pub(crate) fn trim_utf8_fence_safe_to_dual_budget(
    s: &str,
    max_bytes: usize,
    max_wire_bytes: usize,
) -> String {
    if max_bytes == 0 || max_wire_bytes == 0 || s.is_empty() {
        return String::new();
    }
    let fits_bytes = s.len() <= max_bytes;
    let fits_wire = max_wire_bytes == usize::MAX || json_escaped_len(s) <= max_wire_bytes;
    if fits_bytes && fits_wire {
        return s.to_owned();
    }

    let fence_idx = FenceIndex::build(s);
    let raw_end = dual_prefix_end_up_to(s, s.len(), max_bytes, max_wire_bytes);
    if raw_end == 0 {
        return String::new();
    }

    // Resolve active open fence at `end` in O(log F), retreating cleanly before any opening
    // fence line if `end` falls inside `[open.line_start .. open.after_nl]` so opening fence
    // lengths and info strings are never truncated or mutated.
    let (mut end, active_open, closed_on_partial_close_line) =
        fence_idx.resolve_at_prefix_end(s, raw_end);

    let Some((open_start, open_after_nl, close)) = active_open else {
        // Outside any open fence (and not ending on a valid closing fence line): guard against
        // slicing a non-fence backtick line (e.g. "```foo`bar") right before its later backtick.
        if !closed_on_partial_close_line && end > 0 && !s[..end].ends_with('\n') {
            let last_line_start = s[..end].rfind('\n').map_or(0, |nl| nl + 1);
            let mut probe = FenceTracker::new();
            probe.feed_line(&s[last_line_start..end]);
            if probe.is_open() {
                end = if last_line_start > 0 {
                    last_line_start
                } else {
                    non_forging_prefix_of_non_fence_line(&s[..end])
                };
            }
        }
        return s[..end].to_owned();
    };

    // An opening fence `[open_start .. open_after_nl]` (ending with `\n`) is active at `end`.
    // Note `close` consists solely of ASCII `` ` `` or `~`, so `json_escaped_len(close) == close.len()`.
    let close_len = close.len();
    let min_bytes = open_after_nl.saturating_add(close_len);
    let min_wire = if max_wire_bytes == usize::MAX {
        0
    } else {
        json_escaped_len(&s[..open_after_nl]).saturating_add(close_len)
    };
    if min_bytes > max_bytes || min_wire > max_wire_bytes {
        // Budget cannot physically hold both the intact opening fence line and its closing line;
        // retreat before `open_start` (preserving all pre-fence content, or "" if `open_start == 0`).
        return s[..open_start].to_owned();
    }

    // Fast path: check if a newline-terminated prefix up to `end` fits `close` directly without extra `\n`.
    let cand_no_nl = dual_prefix_end_up_to(
        s,
        end,
        max_bytes - close_len,
        if max_wire_bytes == usize::MAX {
            usize::MAX
        } else {
            max_wire_bytes - close_len
        },
    );
    if cand_no_nl >= open_after_nl && s[..cand_no_nl].ends_with('\n') {
        let mut out = String::with_capacity(cand_no_nl + close_len);
        out.push_str(&s[..cand_no_nl]);
        out.push_str(close);
        return out;
    }

    // General path: reserve `"\n" + close` (`1 + close_len` raw bytes, `2 + close_len` wire bytes).
    let nl_close_bytes = 1 + close_len;
    let nl_close_wire = 2 + close_len;
    if max_bytes < nl_close_bytes
        || (max_wire_bytes != usize::MAX && max_wire_bytes < nl_close_wire)
    {
        let mut out = String::with_capacity(open_after_nl + close_len);
        out.push_str(&s[..open_after_nl]);
        out.push_str(close);
        return out;
    }

    let mut k = dual_prefix_end_up_to(
        s,
        end,
        max_bytes - nl_close_bytes,
        if max_wire_bytes == usize::MAX {
            usize::MAX
        } else {
            max_wire_bytes - nl_close_wire
        },
    );
    if k <= open_after_nl {
        let mut out = String::with_capacity(open_after_nl + close_len);
        out.push_str(&s[..open_after_nl]);
        out.push_str(close);
        return out;
    }

    // Guard against cutting a code line like "```not_closing" into "```" and prematurely
    // closing the fence before our appended closing fence (which would re-open a new fence).
    if !s[..k].ends_with('\n') {
        let last_line_start = s[..k].rfind('\n').map_or(0, |nl| nl + 1);
        let mut probe = FenceTracker::new();
        probe.feed_line(&s[open_start..open_after_nl]);
        probe.feed_line(&s[last_line_start..k]);
        if !probe.is_open() {
            k = last_line_start;
        }
    }

    if s[..k].ends_with('\n') {
        let mut out = String::with_capacity(k + close_len);
        out.push_str(&s[..k]);
        out.push_str(close);
        out
    } else {
        let mut out = String::with_capacity(k + 1 + close_len);
        out.push_str(&s[..k]);
        out.push('\n');
        out.push_str(close);
        out
    }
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
        let mut t = FenceTracker::new();
        t.feed_str("    ```rust\nlet x = 1;\n");
        assert!(!t.is_open());

        let mut t = FenceTracker::new();
        t.feed_str("```foo`bar\nnot fenced\n");
        assert!(!t.is_open());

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

        let mut t = FenceTracker::new();
        t.feed_str("~~~python\nprint(1)\n~~~ extra\n");
        assert!(t.is_open());
        assert_eq!(t.closing_line().as_deref(), Some("~~~"));
        t.feed_line("~~~~\r");
        assert!(!t.is_open());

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

        assert_eq!(truncate_head_tail("aaaa\nbbbb", 8, None).len(), 8);
    }

    #[test]
    fn render_collected_converges_wire_bytes_and_spills_once() {
        let unit = "C:\\\\a\\\\b\\\\\"c\"\n";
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
        let max_tokens = 8_800 / BYTES_PER_TOKEN;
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
        let line = "path\\to\\file\\with\\escapes\\n\n";
        let body = line.repeat(140);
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
        let max_tokens = ANTIGRAVITY_CONSERVATIVE_RAW_BYTES / BYTES_PER_TOKEN;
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
        let backslashes = 9_186 - 8_791;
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

    #[test]
    fn bug06_micro_budgets_long_opening_fences_and_forged_lines_never_leave_open_or_mutated_fences()
    {
        // 1. Micro-budget smaller than opening+closing fence at byte 0 -> "" (zero unclosed fence).
        assert_eq!(
            trim_utf8_fence_safe_to_bytes("```rust\nfn main() {}\n```", 5),
            ""
        );
        assert_eq!(
            trim_utf8_fence_safe_to_bytes("``````rust\nfn main() {}\n``````", 9),
            ""
        );

        // 2. Pre-fence text is ALWAYS preserved even when budget falls inside a long opening fence
        //    or cannot fit opening + closing fence.
        let with_intro = "Intro OK\n``````rust\nlet x = 1;\n``````\n";
        for budget in 9..26 {
            let out = trim_utf8_fence_safe_to_bytes(with_intro, budget);
            assert_eq!(out, "Intro OK\n", "budget={budget} out={out:?}");
            let mut t = FenceTracker::new();
            t.feed_str(&out);
            assert!(!t.is_open());
        }
        // At budget == 26 ("Intro OK\n" [9] + "``````rust\n" [11] + "``````" [6] = 26),
        // the intact 6-backtick opening fence + closing fence fit without mutating fence length!
        assert_eq!(
            trim_utf8_fence_safe_to_bytes(with_intro, 26),
            "Intro OK\n``````rust\n``````"
        );

        // 3. Non-fence backtick line ("```foo`bar") cut mid-line never forges an unclosed fence.
        let non_fence = "Header\n```foo`bar\nplain\n";
        for budget in 1..non_fence.len() {
            let out = trim_utf8_fence_safe_to_bytes(non_fence, budget);
            assert!(out.len() <= budget);
            let mut t = FenceTracker::new();
            t.feed_str(&out);
            assert!(!t.is_open(), "forged fence at budget={budget}: {out:?}");
        }

        // 4. Adversarial pseudo-closing line inside code block ("```not_closing") never re-opens fence.
        let pseudo_close = "```rust\n```not_closing_line\nmore\n```\n";
        for budget in 1..pseudo_close.len() {
            let out = trim_utf8_fence_safe_to_bytes(pseudo_close, budget);
            assert!(out.len() <= budget);
            let mut t = FenceTracker::new();
            t.feed_str(&out);
            assert!(
                !t.is_open(),
                "pseudo-close re-opened fence at budget={budget}: {out:?}"
            );
        }
    }

    #[test]
    fn bug06_property_fuzz_3_to_10_fences_escaped_json_and_cjk_invariants() {
        struct SplitMix64(u64);
        impl SplitMix64 {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            }
            fn range(&mut self, lo: usize, hi_excl: usize) -> usize {
                lo + (self.next_u64() as usize % (hi_excl - lo))
            }
        }

        let mut rng = SplitMix64(0xB06F_E4CE_2026_0407);
        let infos = ["", "rust", "json", "ts", "中文_info", "  py  "];
        let atoms = [
            "plain_ascii",
            "\"escaped\\json\\path\"\t\x01\x07",
            "中文多字节测试🚀🔥漢字",
            "```inline`code`line",
            "~~~not_closing_extra",
            "   ```````not_closing",
            "\x00\x1f\"\\\\",
        ];

        for case_idx in 0..160 {
            let mut doc = String::new();
            let mut source_open_lines: Vec<String> = Vec::new();
            let segments = rng.range(1, 6);
            if rng.range(0, 3) > 0 {
                doc.push_str(atoms[rng.range(0, atoms.len())]);
                doc.push('\n');
            }
            for _ in 0..segments {
                let ch = if rng.range(0, 2) == 0 { '`' } else { '~' };
                let run = rng.range(3, 11); // 3..=10 backticks or tildes
                let indent = " ".repeat(rng.range(0, 4));
                let info = infos[rng.range(0, infos.len())];
                let eol = if rng.range(0, 4) == 0 { "\r\n" } else { "\n" };
                let open_header = format!(
                    "{indent}{}{info}",
                    std::iter::repeat_n(ch, run).collect::<String>()
                );
                source_open_lines.push(open_header.clone());
                doc.push_str(&open_header);
                doc.push_str(eol);
                let lines = rng.range(1, 6);
                for _ in 0..lines {
                    doc.push_str(atoms[rng.range(0, atoms.len())]);
                    doc.push_str(eol);
                }
                if rng.range(0, 4) > 0 {
                    let close_run = run + rng.range(0, 3);
                    let close_indent = " ".repeat(rng.range(0, 4));
                    doc.push_str(&close_indent);
                    doc.push_str(&std::iter::repeat_n(ch, close_run).collect::<String>());
                    doc.push_str(eol);
                }
            }

            let fence_idx = FenceIndex::build(&doc);
            source_open_lines.clear();
            for b in &fence_idx.blocks {
                source_open_lines.push(b.open_fence.opening_line.clone());
            }
            let first_open = fence_idx
                .blocks
                .first()
                .map(|b| (b.open_line_start, b.open_after_nl, &b.close_line));

            for sample in 0..18 {
                let max_bytes = if sample < 12 {
                    sample * 3 + (case_idx % 5)
                } else {
                    rng.range(1, doc.len() + 16)
                };
                let max_wire = if sample % 2 == 0 {
                    max_bytes.saturating_add(rng.range(0, 24)).max(1)
                } else {
                    usize::MAX
                };
                let out = trim_utf8_fence_safe_to_dual_budget(&doc, max_bytes, max_wire);

                // Invariant 1: Strict dual-budget compliance.
                assert!(
                    out.len() <= max_bytes,
                    "case={case_idx} out.len()={} > max_bytes={max_bytes}",
                    out.len()
                );
                if max_wire != usize::MAX {
                    assert!(
                        json_escaped_len(&out) <= max_wire,
                        "case={case_idx} wire={} > max_wire={max_wire}",
                        json_escaped_len(&out)
                    );
                }

                let did_trim = doc.len() > max_bytes
                    || (max_wire != usize::MAX && json_escaped_len(&doc) > max_wire);
                if !did_trim {
                    assert_eq!(out, doc);
                    continue;
                }

                // Invariant 2: Whenever trimming occurs, NEVER return an unclosed CommonMark fence.
                let mut tracker = FenceTracker::new();
                for line in out.split('\n') {
                    let was_open = tracker.is_open();
                    tracker.feed_line(line);
                    if !was_open && tracker.is_open() {
                        let clean = line.strip_suffix('\r').unwrap_or(line);
                        // Invariant 3: Every opening fence line in `out` must match an intact
                        // opening fence header from `doc` (never shortened or mutated!).
                        assert!(
                            source_open_lines.iter().any(|src| src == clean),
                            "case={case_idx} mutated opening fence {clean:?} not in {source_open_lines:?}\nout={out:?}"
                        );
                    }
                }
                assert!(
                    !tracker.is_open(),
                    "case={case_idx} max_bytes={max_bytes} max_wire={max_wire} left open fence:\n{out:?}\ndoc:\n{doc:?}"
                );

                // Invariant 4: Never drop to empty if pre-fence text fits >= 1 char OR first open+close fits.
                if max_bytes > 0 && max_wire > 0 {
                    let first_char_fits = doc.chars().next().is_some_and(|ch| {
                        let mut b = [0u8; 4];
                        let s = ch.encode_utf8(&mut b);
                        s.len() <= max_bytes
                            && (max_wire == usize::MAX || json_escaped_len(s) <= max_wire)
                    });
                    if let Some((open_start, open_after_nl, close_line)) = first_open {
                        if open_start > 0 && first_char_fits {
                            // Ensure pre-fence isn't itself a forged non-fence backtick at byte 0 with <1 char
                            let pre_end =
                                dual_prefix_end_up_to(&doc, open_start, max_bytes, max_wire);
                            if pre_end > 0
                                && !doc[..pre_end].starts_with("```")
                                && !doc[..pre_end].starts_with(" ```")
                                && !doc[..pre_end].starts_with("  ```")
                                && !doc[..pre_end].starts_with("   ```")
                            {
                                assert!(
                                    !out.is_empty(),
                                    "case={case_idx} dropped pre-fence text at max_bytes={max_bytes} max_wire={max_wire}"
                                );
                            }
                        } else if open_start == 0 && open_after_nl < doc.len() {
                            let min_b = open_after_nl + close_line.len();
                            let min_w = json_escaped_len(&doc[..open_after_nl]) + close_line.len();
                            if min_b <= max_bytes && (max_wire == usize::MAX || min_w <= max_wire) {
                                assert!(
                                    !out.is_empty(),
                                    "case={case_idx} dropped closable fence at max_bytes={max_bytes} max_wire={max_wire}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
