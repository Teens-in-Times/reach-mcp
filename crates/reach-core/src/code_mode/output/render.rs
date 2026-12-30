//! Token-budgeted output rendering, zero-copy image preservation, Spill-to-Store integration,
//! and positioned omission notices (auto-merging >4 gaps into a single summary).
// Adapted in part from openai/codex (codex-rs/code-mode-runtime/src/output/output_render.rs),
// Copyright 2025 OpenAI, licensed under Apache-2.0; fused with Reach _out_N Spill-to-Store.
use super::{
    CollectedOutput, MAX_POSITIONED_NOTICES, MAX_RENDER_IMAGES, OutputBoundary, OutputGap,
    OutputOmission, SpillCallback, ceil_char_boundary, floor_char_boundary,
};
use crate::code_mode::{common::OutputItem, types::BYTES_PER_TOKEN};
#[cfg(test)]
use std::collections::VecDeque;

fn approx_lines(s: &str) -> usize {
    if s.is_empty() {
        0
    } else {
        memchr::memchr_iter(b'\n', s.as_bytes()).count() + usize::from(!s.ends_with('\n'))
    }
}

fn omission_marker(
    omitted_bytes: usize,
    omitted_lines: usize,
    spill_key: Option<&str>,
    include_meta: bool,
) -> String {
    if include_meta {
        let approx_tokens = omitted_bytes.div_ceil(BYTES_PER_TOKEN);
        match spill_key {
            Some(k) => format!(
                "\n... [{omitted_bytes} B (~{approx_tokens} tok, {omitted_lines} lines) omitted -> cell spill load(\"{k}\", {{query?, section?, grep?, tail?}})] ...\n"
            ),
            None => format!(
                "\n... [{omitted_bytes} bytes omitted to fit output token budget (~{approx_tokens} tokens, {omitted_lines} lines)] ...\n"
            ),
        }
    } else {
        match spill_key {
            Some(k) => format!(
                "\n... [{omitted_bytes} B omitted -> cell spill load(\"{k}\", {{query?, section?, grep?, tail?}})] ...\n"
            ),
            None => {
                format!("\n... [{omitted_bytes} bytes omitted to fit output token budget] ...\n")
            }
        }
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
    let total_lines = approx_lines(s);
    let meta_marker_len = omission_marker(s.len(), total_lines, spill_key, true).len();
    let (include_meta, max_marker_len) = if max_bytes >= meta_marker_len + 2 {
        (true, meta_marker_len)
    } else {
        (
            false,
            omission_marker(s.len(), total_lines, spill_key, false).len(),
        )
    };
    if max_bytes < max_marker_len + 2 {
        let end = floor_char_boundary(s, max_bytes);
        return s[..end].to_owned();
    }
    let fence_idx = super::wire_fence::FenceIndex::build(s);
    let mut content_budget = max_bytes - max_marker_len;
    let mut head_end = 0usize;
    let mut tail_start = s.len();
    for _ in 0..8 {
        let head_budget = (content_budget * 3) / 5;
        let tail_budget = content_budget - head_budget;

        let raw_head_end = floor_char_boundary(s, head_budget);
        head_end = match s[..raw_head_end].rfind('\n') {
            Some(nl) if nl >= raw_head_end / 2 => nl,
            _ => raw_head_end,
        };

        let min_tail_start = s.len().saturating_sub(tail_budget).max(head_end);
        let raw_tail_start = ceil_char_boundary(s, min_tail_start);
        tail_start = match s[raw_tail_start..].find('\n') {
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
        tail_start = tail_start.max(head_end);
        (head_end, tail_start) =
            super::wire_fence::snap_split_away_from_fence_lines(s, head_end, tail_start);

        let (head_close, tail_open, tail_close) =
            fence_idx.wrappers_for_split(s, head_end, tail_start);
        let omitted_slice = &s[head_end..tail_start];
        let marker = omission_marker(
            omitted_slice.len(),
            approx_lines(omitted_slice),
            spill_key,
            include_meta,
        );
        let total_len = head_end
            + head_close.len()
            + marker.len()
            + tail_open.len()
            + (s.len() - tail_start)
            + tail_close.len();
        if total_len <= max_bytes {
            let mut out = String::with_capacity(total_len);
            out.push_str(&s[..head_end]);
            out.push_str(&head_close);
            out.push_str(&marker);
            out.push_str(&tail_open);
            out.push_str(&s[tail_start..]);
            out.push_str(&tail_close);
            return out;
        }
        let excess = total_len - max_bytes;
        if content_budget <= excess {
            break;
        }
        content_budget -= excess;
    }

    let (head_close, tail_open, tail_close) = fence_idx.wrappers_for_split(s, head_end, tail_start);
    let omitted_slice = &s[head_end..tail_start];
    let marker = omission_marker(
        omitted_slice.len(),
        approx_lines(omitted_slice),
        spill_key,
        include_meta,
    );
    let mut out = String::with_capacity(
        head_end
            + head_close.len()
            + marker.len()
            + tail_open.len()
            + (s.len() - tail_start)
            + tail_close.len(),
    );
    out.push_str(&s[..head_end]);
    out.push_str(&head_close);
    out.push_str(&marker);
    out.push_str(&tail_open);
    out.push_str(&s[tail_start..]);
    out.push_str(&tail_close);
    if out.len() > max_bytes {
        super::wire_fence::trim_utf8_fence_safe_to_bytes(&out, max_bytes)
    } else {
        out
    }
}

fn format_gap_notice(scope: &str, omission: OutputOmission) -> String {
    format!(
        "[Code Mode session output limit reached: {scope}omitted {} text bytes; discarded {} text segments, {} images]",
        omission.text_bytes, omission.text_items, omission.image_items
    )
}

/// Insert up to `MAX_POSITIONED_NOTICES` (4) inline omission notices at exact boundaries;
/// when more than 4 distinct positions exist, auto-merge into a single observation-wide summary.
fn insert_loss_notices(mut formatted: Vec<OutputItem>, gaps: Vec<OutputGap>) -> Vec<OutputItem> {
    if gaps.is_empty() {
        return formatted;
    }
    let mut notices = [((0usize, 0usize), OutputOmission::default()); MAX_POSITIONED_NOTICES + 1];
    let mut notice_count = 0usize;
    let mut total = OutputOmission::default();
    let mut summary_position = (formatted.len(), 0usize);

    for gap in gaps {
        total.combine(gap.omitted);
        let item_index = gap.boundary.item_index.min(formatted.len());
        let text_offset = match formatted.get(item_index) {
            Some(OutputItem::Text { text }) => {
                floor_char_boundary(text, gap.boundary.text_offset.min(text.len()))
            }
            _ => 0,
        };
        let position = if text_offset != 0
            && let Some(OutputItem::Text { text }) = formatted.get(item_index)
            && text_offset == text.len()
        {
            (item_index + 1, 0)
        } else {
            (item_index, text_offset)
        };
        if gap.boundary.text_offset != 0 {
            summary_position = position;
        }
        if notice_count == notices.len() {
            continue;
        }
        if let Some((last, omitted)) = notices[..notice_count].last_mut()
            && *last == position
        {
            omitted.combine(gap.omitted);
        } else {
            notices[notice_count] = (position, gap.omitted);
            notice_count += 1;
        }
    }

    let scope = if notice_count == notices.len() {
        notices[0] = (summary_position, total);
        notice_count = 1;
        "across this observation, "
    } else {
        ""
    };

    let mut reversed = Vec::with_capacity(formatted.len() + 2 * notice_count);
    for &((index, offset), omission) in notices[..notice_count].iter().rev() {
        let after = (index + usize::from(offset != 0)).min(formatted.len());
        reversed.extend(formatted.drain(after..).rev());
        if offset != 0
            && let Some(OutputItem::Text { text }) = formatted.get_mut(index)
            && offset < text.len()
        {
            let tail = text.split_off(offset);
            reversed.push(OutputItem::Text { text: tail });
        }
        reversed.push(OutputItem::Text {
            text: format_gap_notice(scope, omission),
        });
    }
    reversed.extend(formatted.into_iter().rev());
    reversed.reverse();
    reversed
}

enum PlaceholderItem {
    Text(String),
    ImageMarker,
}

/// Render a collected observation within `max_tokens` (text) and `MAX_RENDER_IMAGES` (images)
/// independently, preserving interleaved source order and avoiding image payload copies during
/// budgeting. When text exceeds `max_bytes`, spills retained text to `_out_N` (if `spill` is
/// provided) and distills structured non-sectioned outputs via `DocProfile` (or keeps ~60% head +
/// ~40% tail for flat text). Omission metadata notices are always preserved for observability.
pub(crate) fn render_collected(
    collected: CollectedOutput,
    max_tokens: usize,
    runtime_truncated: bool,
    spill: SpillCallback<'_>,
) -> (Vec<OutputItem>, bool) {
    let max_bytes = max_tokens.saturating_mul(BYTES_PER_TOKEN);
    let wire_cap = super::wire_fence::wire_cap_for_raw_budget(max_bytes);
    let had_collector_gaps = !collected.gaps.is_empty();

    // Step 1: enforce MAX_RENDER_IMAGES while remapping collector gap boundaries and
    // separating image payloads into a side vec (zero-copy placeholders during text budgeting).
    let mut placeholders = Vec::with_capacity(collected.items.len());
    let mut kept_images = Vec::new();
    let mut old_to_new = Vec::with_capacity(collected.items.len() + 1);
    let mut total_text_bytes = 0usize;
    let mut total_wire_bytes = 0usize;
    let mut prev_text_needs_nl = false;
    let mut images_truncated = false;

    for item in collected.items {
        old_to_new.push(placeholders.len());
        match item {
            OutputItem::Text { text } => {
                if prev_text_needs_nl {
                    total_text_bytes = total_text_bytes.saturating_add(1);
                    if wire_cap.is_some() {
                        total_wire_bytes = total_wire_bytes.saturating_add(2);
                    }
                }
                total_text_bytes = total_text_bytes.saturating_add(text.len());
                if wire_cap.is_some() {
                    total_wire_bytes =
                        total_wire_bytes.saturating_add(super::wire_fence::json_escaped_len(&text));
                }
                prev_text_needs_nl = !text.ends_with('\n');
                placeholders.push(PlaceholderItem::Text(text));
            }
            img @ (OutputItem::Image { .. }
            | OutputItem::Audio { .. }
            | OutputItem::ResourceBlob { .. }) => {
                if kept_images.len() < MAX_RENDER_IMAGES {
                    kept_images.push(img);
                    placeholders.push(PlaceholderItem::ImageMarker);
                } else {
                    images_truncated = true;
                }
            }
        }
    }
    old_to_new.push(placeholders.len());

    let remapped_gaps: Vec<OutputGap> = collected
        .gaps
        .into_iter()
        .map(|gap| {
            let new_idx = old_to_new
                .get(gap.boundary.item_index)
                .copied()
                .unwrap_or(placeholders.len());
            OutputGap {
                boundary: OutputBoundary {
                    item_index: new_idx,
                    text_offset: gap.boundary.text_offset,
                },
                omitted: gap.omitted,
            }
        })
        .collect();

    // Fast path: all retained text fits within both raw and wire budgets -> restore images in
    // exact interleaved source order and splice positioned collector loss notices.
    let wire_ok = wire_cap.is_none_or(|cap| total_wire_bytes <= cap);
    if total_text_bytes <= max_bytes && wire_ok {
        let mut img_iter = kept_images.into_iter();
        let mut rendered = Vec::with_capacity(placeholders.len());
        for ph in placeholders {
            match ph {
                PlaceholderItem::Text(text) => rendered.push(OutputItem::Text { text }),
                PlaceholderItem::ImageMarker => {
                    if let Some(img) = img_iter.next() {
                        rendered.push(img);
                    }
                }
            }
        }
        let rendered = insert_loss_notices(rendered, remapped_gaps);
        return (
            rendered,
            runtime_truncated || images_truncated || had_collector_gaps,
        );
    }

    // Over-budget or wire-exceeded path: combine retained text for lossless Spill-to-Store +
    // structured digest / head+tail truncation, keeping images zero-copy in `kept_images`.
    let gap_notice = if had_collector_gaps {
        let mut total = OutputOmission::default();
        for gap in &remapped_gaps {
            total.combine(gap.omitted);
        }
        (!total.is_empty()).then(|| format_gap_notice("across this observation, ", total))
    } else {
        None
    };
    let text_budget = match &gap_notice {
        Some(notice) => max_bytes.saturating_sub(notice.len()),
        None => max_bytes,
    };
    let text_wire_cap = wire_cap.map(|c| match &gap_notice {
        Some(notice) => c.saturating_sub(super::wire_fence::json_escaped_len(notice)),
        None => c,
    });
    let text_truncated = total_text_bytes > text_budget;
    let wire_exceeded = text_wire_cap.is_some_and(|c| total_wire_bytes > c);

    let has_non_empty_text = placeholders
        .iter()
        .any(|p| matches!(p, PlaceholderItem::Text(t) if !t.is_empty()));
    if !has_non_empty_text {
        let mut items = Vec::with_capacity(kept_images.len() + usize::from(gap_notice.is_some()));
        items.extend(kept_images);
        if let Some(notice) = gap_notice {
            items.push(OutputItem::Text { text: notice });
        }
        return (
            items,
            runtime_truncated || images_truncated || had_collector_gaps,
        );
    }

    let mut combined = String::with_capacity(total_text_bytes);
    let mut prev_nl = false;
    for ph in placeholders {
        if let PlaceholderItem::Text(text) = ph {
            if prev_nl {
                combined.push('\n');
            }
            prev_nl = !text.ends_with('\n');
            combined.push_str(&text);
        }
    }
    let can_display_spill_marker = (text_truncated || wire_exceeded)
        && text_budget
            >= omission_marker(
                combined.len(),
                approx_lines(&combined),
                Some("_out_999999"),
                false,
            )
            .len()
                + 2;
    let spill_key = if can_display_spill_marker {
        spill.and_then(|f| f(&combined))
    } else {
        None
    };

    let mut cached_profile: Option<super::digest::DocProfile> = None;
    let mut attempt_budget = text_budget;
    let mut final_text =
        super::sections::budget_sections(&combined, attempt_budget, spill_key.as_deref())
            .unwrap_or_else(|| {
                super::digest::render_spilled_with_profile(
                    &combined,
                    attempt_budget,
                    spill_key.as_deref(),
                    &mut cached_profile,
                )
            });

    let mut wire_truncated = wire_exceeded && final_text != combined;
    if let Some(wcap) = text_wire_cap {
        for _ in 0..3 {
            let cur_wire = super::wire_fence::json_escaped_len(&final_text);
            if cur_wire <= wcap {
                break;
            }
            wire_truncated = true;
            let base = attempt_budget.min(final_text.len());
            let scaled = ((base as u128).saturating_mul(wcap as u128) / cur_wire as u128) as usize;
            let next_budget = scaled.min(base.saturating_sub(1));
            if next_budget == attempt_budget {
                break;
            }
            attempt_budget = next_budget;
            final_text =
                super::sections::budget_sections(&combined, attempt_budget, spill_key.as_deref())
                    .unwrap_or_else(|| {
                        super::digest::render_spilled_with_profile(
                            &combined,
                            attempt_budget,
                            spill_key.as_deref(),
                            &mut cached_profile,
                        )
                    });
        }
        if final_text.len() > text_budget || super::wire_fence::json_escaped_len(&final_text) > wcap
        {
            wire_truncated = true;
            final_text = super::wire_fence::trim_utf8_fence_safe_to_dual_budget(
                &final_text,
                text_budget,
                wcap,
            );
        }
    }

    let mut items = Vec::with_capacity(1 + kept_images.len() + usize::from(gap_notice.is_some()));
    if !final_text.is_empty() {
        items.push(OutputItem::Text { text: final_text });
    }
    items.extend(kept_images);
    if let Some(notice) = gap_notice {
        items.push(OutputItem::Text { text: notice });
    }
    (
        items,
        runtime_truncated
            || images_truncated
            || text_truncated
            || wire_truncated
            || had_collector_gaps,
    )
}

/// Convenience wrapper for draining a plain `VecDeque<OutputItem>` within `max_tokens`.
#[cfg(test)]
pub(crate) fn drain_budgeted(
    buffer: &mut VecDeque<OutputItem>,
    max_tokens: usize,
    runtime_truncated: bool,
    spill: SpillCallback<'_>,
) -> (Vec<OutputItem>, bool) {
    let collected = CollectedOutput {
        items: buffer.drain(..).collect(),
        gaps: Vec::new(),
    };
    render_collected(collected, max_tokens, runtime_truncated, spill)
}
