//! Rolling HeadTail output buffering, token-budgeted truncation with Spill-to-Store,
//! positioned omission notices, and error pre-truncation.
// Adapted in part from openai/codex (codex-rs/code-mode-runtime/src/output/mod.rs),
// Copyright 2025 OpenAI, licensed under Apache-2.0; modified for Reach.
mod collection;
pub(crate) mod digest;
mod jq;
mod render;
mod sections;
mod spill_query;
mod wire_fence;

use crate::code_mode::{
    common::{MAX_CELL_TEXT_BYTES, OutputItem},
    types::MAX_IMAGES_PER_RESPONSE,
};
use std::collections::VecDeque;

pub(crate) use collection::BoundedOutput;
#[cfg(test)]
pub(crate) use render::drain_budgeted;
pub(crate) use render::{render_collected, truncate_head_tail};
#[cfg(test)]
pub(crate) use sections::{budget_sections, section_has_error_signal};
#[cfg(test)]
pub(crate) use spill_query::query_stored_raw;
pub(crate) use spill_query::{SpillDecodedCache, SpillQueryOpts, query_stored_cached};
#[cfg(test)]
pub(crate) use wire_fence::{
    ANTIGRAVITY_CONSERVATIVE_RAW_BYTES, ANTIGRAVITY_MAX_WIRE_BYTES, FenceTracker,
};
pub(crate) use wire_fence::{
    json_escaped_len, trim_utf8_fence_safe_to_dual_budget, wire_cap_for_raw_budget,
};

pub(crate) const MAX_OUTPUT_BYTES: usize = MAX_CELL_TEXT_BYTES;
pub(crate) const MAX_SERVER_DIAGNOSTIC_BYTES: usize = 64 * 1024;
pub(crate) const MAX_POSITIONED_NOTICES: usize = 4;
pub(crate) const MAX_RENDER_IMAGES: usize = MAX_IMAGES_PER_RESPONSE;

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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OutputBoundary {
    pub(crate) item_index: usize,
    pub(crate) text_offset: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OutputOmission {
    pub(crate) text_bytes: u64,
    pub(crate) text_items: u64,
    pub(crate) image_items: u64,
}

impl OutputOmission {
    pub(crate) fn is_empty(&self) -> bool {
        self.text_bytes == 0 && self.text_items == 0 && self.image_items == 0
    }

    pub(crate) fn combine(&mut self, other: Self) {
        self.text_bytes = self.text_bytes.saturating_add(other.text_bytes);
        self.text_items = self.text_items.saturating_add(other.text_items);
        self.image_items = self.image_items.saturating_add(other.image_items);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OutputGap {
    pub(crate) boundary: OutputBoundary,
    pub(crate) omitted: OutputOmission,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CollectedOutput {
    pub(crate) items: Vec<OutputItem>,
    pub(crate) gaps: Vec<OutputGap>,
}

impl CollectedOutput {
    pub(crate) fn push_gap(&mut self, boundary: OutputBoundary, omitted: OutputOmission) {
        if omitted.is_empty() {
            return;
        }
        if let Some(last) = self.gaps.last_mut()
            && last.boundary == boundary
        {
            last.omitted.combine(omitted);
        } else {
            self.gaps.push(OutputGap { boundary, omitted });
        }
    }
}

/// Lossless snapshot of buffered output + collector gaps for deferred spill & rollback.
#[derive(Clone, Debug, Default)]
pub(crate) struct RawSnapshot {
    pub(crate) collected: CollectedOutput,
    pub(crate) runtime_truncated: bool,
}

impl RawSnapshot {
    pub(crate) fn approx_bytes(&self) -> usize {
        self.collected
            .items
            .iter()
            .map(|i| match i {
                OutputItem::Text { text } => text.len(),
                OutputItem::Image { data, bytes, .. }
                | OutputItem::Audio { data, bytes, .. }
                | OutputItem::ResourceBlob { data, bytes, .. } => data.len().max(*bytes),
            })
            .sum()
    }
}

/// Bound an arbitrarily large error string via head+tail pre-truncation so `TerminalState::error`
/// and MCP responses never OOM while preserving both the error header and trailing stack/cause.
pub(crate) fn bound_error_text(error: &str) -> String {
    if error.len() <= MAX_SERVER_DIAGNOSTIC_BYTES {
        return error.to_owned();
    }
    truncate_head_tail(error, MAX_SERVER_DIAGNOSTIC_BYTES, None)
}

#[inline]
pub(super) fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

#[inline]
pub(super) fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

#[derive(Default)]
pub(crate) struct OutputBuffer {
    inner: Option<Box<BoundedOutput>>,
    /// Restored prefix snapshot from a rolled-back delivery attempt (rare path).
    restored_prefix: VecDeque<RawSnapshot>,
    cell_capped: bool,
}

impl OutputBuffer {
    pub(crate) fn push(&mut self, item: OutputItem) {
        self.inner.get_or_insert_default().push(item);
    }

    pub(crate) fn push_text_continuation(&mut self, text: String) {
        self.inner
            .get_or_insert_default()
            .push_text_continuation(text);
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
        let snap = self.drain_raw();
        render_collected(snap.collected, max_tokens, snap.runtime_truncated, spill)
    }

    /// Move all buffered items and collector gaps out without applying token or image-count
    /// truncation. Used by deferred-spill delivery so images 9..=16 and gaps are preserved.
    pub(super) fn drain_raw(&mut self) -> RawSnapshot {
        let mut collected = CollectedOutput::default();
        let mut runtime_truncated = self.cell_capped;
        self.cell_capped = false;

        while let Some(prefix) = self.restored_prefix.pop_front() {
            runtime_truncated |= prefix.runtime_truncated;
            let base = collected.items.len();
            collected.items.extend(prefix.collected.items);
            for gap in prefix.collected.gaps {
                collected.push_gap(
                    OutputBoundary {
                        item_index: base + gap.boundary.item_index,
                        text_offset: gap.boundary.text_offset,
                    },
                    gap.omitted,
                );
            }
        }
        if let Some(inner) = self.inner.take() {
            let current = inner.into_collected_output();
            let base = collected.items.len();
            collected.items.extend(current.items);
            for gap in current.gaps {
                collected.push_gap(
                    OutputBoundary {
                        item_index: base + gap.boundary.item_index,
                        text_offset: gap.boundary.text_offset,
                    },
                    gap.omitted,
                );
            }
        }
        RawSnapshot {
            collected,
            runtime_truncated,
        }
    }

    pub(super) fn restore_front(&mut self, snap: RawSnapshot) {
        if snap.runtime_truncated {
            self.cell_capped = true;
        }
        if !snap.collected.items.is_empty() || !snap.collected.gaps.is_empty() {
            self.restored_prefix.push_front(snap);
        }
    }
}

#[cfg(test)]
mod drain_tests {
    use super::*;
    use crate::code_mode::{
        CodeMode, nested_call::track_durable_task, store::merge_store, types::BYTES_PER_TOKEN,
        types::TaskTracker,
    };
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
            text.contains("cell spill load(\"_out_1\", {query?, section?, grep?, tail?})"),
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
            let _guard = stores_ref.write().unwrap();
            panic!("intentional poison for stores rwlock");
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
            crate::util::rwlock_read_or_recover(&cm.stores)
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
