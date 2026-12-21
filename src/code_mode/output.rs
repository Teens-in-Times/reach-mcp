//! Output buffering, token-budgeted head/tail truncation with Spill-to-Store, and error formatting.
use crate::code_mode::{
    common::{self, OutputItem},
    types::{
        BYTES_PER_TOKEN, MAX_CELL_OUTPUT_ITEMS, MAX_CELL_OUTPUT_TEXT_BYTES, MAX_IMAGES_PER_RESPONSE,
    },
};
use std::collections::VecDeque;

pub(super) fn has_js_error_prefix(err: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "Error:",
        "TypeError:",
        "ReferenceError:",
        "SyntaxError:",
        "RangeError:",
        "URIError:",
        "EvalError:",
        "AggregateError:",
    ];
    PREFIXES.iter().any(|p| {
        err.starts_with(p)
            || err == p.trim_end_matches(':')
            || err.starts_with(&format!("{}\n", p.trim_end_matches(':')))
    })
}

pub(crate) type SpillCallback<'a> = Option<&'a mut dyn FnMut(&str) -> Option<String>>;

#[derive(Default)]
pub(crate) struct OutputBuffer {
    buffer: VecDeque<OutputItem>,
    emitted_items_total: usize,
    emitted_text_total: usize,
    emitted_images_total: usize,
    emitted_image_bytes_total: usize,
    cell_capped: bool,
}

impl OutputBuffer {
    pub(crate) fn push(&mut self, item: OutputItem) {
        if self.emitted_items_total >= MAX_CELL_OUTPUT_ITEMS {
            self.cell_capped = true;
            return;
        }
        match &item {
            OutputItem::Text { text } => {
                if self.emitted_text_total.saturating_add(text.len()) > MAX_CELL_OUTPUT_TEXT_BYTES {
                    self.cell_capped = true;
                    return;
                }
                self.emitted_text_total += text.len();
            }
            OutputItem::Image { data, .. } => {
                if self.emitted_images_total >= common::MAX_CELL_IMAGES
                    || self.emitted_image_bytes_total.saturating_add(data.len())
                        > common::MAX_CELL_IMAGE_B64_BYTES
                {
                    self.cell_capped = true;
                    return;
                }
                self.emitted_images_total += 1;
                self.emitted_image_bytes_total += data.len();
            }
        }
        self.emitted_items_total += 1;
        self.buffer.push_back(item);
    }

    pub(super) fn mark_truncated(&mut self) {
        self.cell_capped = true;
    }

    #[cfg(test)]
    pub(crate) fn drain(
        &mut self,
        max_tokens: usize,
        spill: SpillCallback<'_>,
    ) -> (Vec<OutputItem>, bool) {
        drain_budgeted(&mut self.buffer, max_tokens, self.cell_capped, spill)
    }

    /// Move all buffered items out without applying token or image-count truncation.
    /// Used by deferred-spill delivery so images 9..=16 and `cell_capped` are never dropped.
    pub(super) fn drain_raw(&mut self) -> (Vec<OutputItem>, bool) {
        let items: Vec<OutputItem> = self.buffer.drain(..).collect();
        (items, self.cell_capped)
    }

    pub(super) fn restore_front(&mut self, items: Vec<OutputItem>) {
        for item in items.into_iter().rev() {
            self.buffer.push_front(item);
        }
    }
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn omission_marker(omitted: usize, spill_key: Option<&str>) -> String {
    match spill_key {
        Some(k) => format!(
            "\n... [{omitted} bytes omitted -> saved in load(\"{k}\"); filter in JS without re-running] ...\n"
        ),
        None => format!("\n... [{omitted} bytes omitted to fit output token budget] ...\n"),
    }
}

/// Truncate `s` to strictly `<= max_bytes` by keeping ~60% head and ~40% tail
/// (preferring newline boundaries and strictly respecting UTF-8 char boundaries).
pub(crate) fn truncate_head_tail(s: &str, max_bytes: usize, spill_key: Option<&str>) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let max_marker_len = omission_marker(s.len(), spill_key).len();
    if max_bytes < max_marker_len + 2 {
        let end = floor_char_boundary(s, max_bytes);
        return s[..end].to_owned();
    }
    let content_budget = max_bytes - max_marker_len;
    let head_budget = (content_budget * 3) / 5;
    let tail_budget = content_budget - head_budget;

    let raw_head_end = floor_char_boundary(s, head_budget);
    let head_end = match s[..raw_head_end].rfind('\n') {
        Some(nl) if nl >= raw_head_end / 2 => nl,
        _ => raw_head_end,
    };

    let min_tail_start = s.len().saturating_sub(tail_budget).max(head_end);
    let raw_tail_start = ceil_char_boundary(s, min_tail_start);
    let tail_start = match s[raw_tail_start..].find('\n') {
        Some(rel) => {
            let candidate = raw_tail_start + rel + 1;
            let raw_tail_len = s.len().saturating_sub(raw_tail_start);
            if s.len().saturating_sub(candidate) >= raw_tail_len / 2 {
                candidate
            } else {
                raw_tail_start
            }
        }
        None => raw_tail_start,
    };
    let tail_start = tail_start.max(head_end);
    let omitted = tail_start - head_end;
    let marker = omission_marker(omitted, spill_key);
    let mut out = String::with_capacity(head_end + marker.len() + (s.len() - tail_start));
    out.push_str(&s[..head_end]);
    out.push_str(&marker);
    out.push_str(&s[tail_start..]);
    out
}

/// Drain the current observation's buffer within `max_tokens` (text) and `MAX_IMAGES_PER_RESPONSE`
/// (images) independently so overflowing images never discard text. When text exceeds `max_bytes`,
/// spills the full raw output into `_out_K` (if `spill` is provided) and keeps ~60% head + ~40% tail.
pub(crate) fn drain_budgeted(
    buffer: &mut VecDeque<OutputItem>,
    max_tokens: usize,
    runtime_truncated: bool,
    spill: SpillCallback<'_>,
) -> (Vec<OutputItem>, bool) {
    let max_bytes = max_tokens.saturating_mul(BYTES_PER_TOKEN);
    let mut total_text_bytes = 0usize;
    let mut images = 0usize;
    let mut images_truncated = false;
    let mut kept = Vec::with_capacity(buffer.len());

    while let Some(item) = buffer.pop_front() {
        match item {
            OutputItem::Text { text } => {
                total_text_bytes = total_text_bytes
                    .saturating_add(text.len())
                    .saturating_add(usize::from(!text.ends_with('\n')));
                kept.push(OutputItem::Text { text });
            }
            OutputItem::Image {
                data,
                mime_type,
                bytes,
            } => {
                if images < MAX_IMAGES_PER_RESPONSE {
                    images += 1;
                    kept.push(OutputItem::Image {
                        data,
                        mime_type,
                        bytes,
                    });
                } else {
                    images_truncated = true;
                }
            }
        }
    }

    if total_text_bytes <= max_bytes {
        return (kept, runtime_truncated || images_truncated);
    }

    let mut combined = String::with_capacity(total_text_bytes);
    let mut kept_images = Vec::with_capacity(images);
    for item in kept {
        match item {
            OutputItem::Text { text } => {
                combined.push_str(&text);
                if !text.ends_with('\n') {
                    combined.push('\n');
                }
            }
            img @ OutputItem::Image { .. } => kept_images.push(img),
        }
    }

    let trimmed = combined.trim_end_matches('\n');
    let text_truncated = trimmed.len() > max_bytes;
    let final_text = if text_truncated {
        let spill_key = spill.and_then(|f| f(trimmed));
        truncate_head_tail(trimmed, max_bytes, spill_key.as_deref())
    } else {
        trimmed.to_owned()
    };
    let mut items = Vec::with_capacity(1 + kept_images.len());
    if !final_text.is_empty() {
        items.push(OutputItem::Text { text: final_text });
    }
    items.extend(kept_images);
    (
        items,
        runtime_truncated || images_truncated || text_truncated,
    )
}

#[cfg(test)]
mod drain_tests {
    use super::*;
    use crate::code_mode::{
        CodeMode, nested_call::track_durable_task, store::merge_store, types::TaskTracker,
    };
    use crate::util::lock_or_recover;
    use serde_json::value::RawValue;
    use std::sync::{Arc, Mutex};

    #[test]
    fn drain_budgeted_spills_on_truncation_and_preserves_head_and_tail() {
        let mut buf = VecDeque::new();
        buf.push_back(OutputItem::Text {
            text: "HEAD_MARKER_START\n".to_string(),
        });
        for i in 0..80 {
            buf.push_back(OutputItem::Text {
                text: format!("middle_line_{i:03}_payload_abcdefghij\n"),
            });
        }
        buf.push_back(OutputItem::Text {
            text: "TAIL_SUMMARY_ERROR: 2 failed".to_string(),
        });
        let max_tokens = 120; // 480 bytes
        let max_bytes = max_tokens * BYTES_PER_TOKEN;
        let mut spilled = String::new();
        let mut spill_cb = |raw: &str| {
            spilled = raw.to_owned();
            Some("_out_1".to_owned())
        };
        let (items, truncated) = drain_budgeted(&mut buf, max_tokens, false, Some(&mut spill_cb));
        assert!(truncated);
        assert!(spilled.contains("middle_line_040"));
        assert_eq!(items.len(), 1);
        let OutputItem::Text { text } = &items[0] else {
            panic!("expected text");
        };
        assert!(text.len() <= max_bytes, "len={} > {max_bytes}", text.len());
        assert!(text.contains("HEAD_MARKER_START"), "{text}");
        assert!(text.contains("TAIL_SUMMARY_ERROR: 2 failed"), "{text}");
        assert!(
            text.contains("saved in load(\"_out_1\"); filter in JS without re-running"),
            "{text}"
        );

        // Multi-byte UTF-8 and tiny budgets never panic and stay <= max_bytes.
        let utf8_body = format!(
            "开头日志🚀\n{}结尾错误🔥",
            "中文测试行🎯这是一段较长的多字节输出内容\n".repeat(40)
        );
        for tiny_tokens in [0usize, 1, 2, 5, 16, 40, 100] {
            let mut b = VecDeque::new();
            b.push_back(OutputItem::Text {
                text: utf8_body.clone(),
            });
            let cap = tiny_tokens * BYTES_PER_TOKEN;
            let (out, trunc) = drain_budgeted(&mut b, tiny_tokens, false, None);
            assert!(trunc);
            let total: usize = out
                .iter()
                .map(|it| match it {
                    OutputItem::Text { text } => text.len(),
                    _ => 0,
                })
                .sum();
            assert!(total <= cap, "tiny_tokens={tiny_tokens}: {total} > {cap}");
        }
    }

    #[test]
    fn poisoned_code_mode_mutexes_recover_without_panicking() {
        let cm = CodeMode::new();
        let cells_ref = Arc::clone(&cm.cells);
        let _ = std::thread::spawn(move || {
            let _guard = cells_ref.lock().unwrap();
            panic!("intentional poison for cells mutex");
        })
        .join();
        assert!(cm.cells.is_poisoned());
        assert_eq!(cm.active_count(), 0);
        assert!(!cm.cells.is_poisoned());

        let stores_ref = Arc::clone(&cm.stores);
        let _ = std::thread::spawn(move || {
            let _guard = stores_ref.lock().unwrap();
            panic!("intentional poison for stores mutex");
        })
        .join();
        assert!(cm.stores.is_poisoned());
        let raw = Arc::new(RawValue::from_string("42".to_string()).expect("valid json"));
        merge_store(
            &cm.stores,
            "cred-1",
            vec![("k".to_string(), Some((raw, 2)))],
        );
        assert!(!cm.stores.is_poisoned());
        assert!(
            lock_or_recover(&cm.stores)
                .buckets
                .get("cred-1")
                .is_some_and(|b| b.entries.contains_key("k"))
        );

        let tasks = Arc::new(Mutex::new(TaskTracker::default()));
        let tasks_ref = Arc::clone(&tasks);
        let _ = std::thread::spawn(move || {
            let _guard = tasks_ref.lock().unwrap();
            panic!("intentional poison for tasks mutex");
        })
        .join();
        assert!(tasks.is_poisoned());
        assert!(track_durable_task(&tasks, "{}").is_some());
        assert!(!tasks.is_poisoned());

        cm.shutdown();
    }
}
