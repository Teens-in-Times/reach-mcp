//! Bounded rolling HeadTail retention for raw Code Mode output.
//!
//! Text has a rolling 1 MiB byte allowance with 4 KiB chunked `PartialText` O(1) tail eviction.
//! Images are admitted in source order against independent count and byte allowances.
// Adapted from openai/codex (codex-rs/code-mode-runtime/src/output/output_collection.rs),
// Copyright 2025 OpenAI, licensed under Apache-2.0; modified for Reach (removed audio,
// enforced Reach image count+byte quotas, eliminated all unreachable!() panics).
use super::{
    CollectedOutput, MAX_OUTPUT_BYTES, OutputBoundary, OutputOmission, ceil_char_boundary,
    floor_char_boundary,
};
use crate::code_mode::common::{self, OutputItem};
use std::collections::VecDeque;

/// Logical item cap independent of payload bytes.
pub(crate) const MAX_OUTPUT_ITEMS: usize = 32 * 1024;
const TEXT_BLOCK_BYTES: usize = 4096;

#[derive(Clone, Debug)]
enum RetainedItem {
    Content(OutputItem),
    Partial(Box<PartialText>),
    Gap(OutputOmission),
}

/// Partially evicted text suffix stored in 4 KiB blocks so later writes can release
/// its oldest bytes in O(1) amortized time without copying the surviving tail.
#[derive(Clone, Debug)]
struct PartialText {
    blocks: VecDeque<String>,
    front_offset: usize,
    bytes: usize,
    omitted: u64,
    continues_prefix: bool,
}

impl RetainedItem {
    fn retain(mut item: OutputItem) -> Self {
        match &mut item {
            OutputItem::Image { data, .. }
            | OutputItem::Audio { data, .. }
            | OutputItem::ResourceBlob { data, .. } => data.shrink_to_fit(),
            OutputItem::Text { text } if text.len() > MAX_OUTPUT_BYTES => {
                return Self::Content(item);
            }
            OutputItem::Text { text } => text.shrink_to_fit(),
        }
        Self::Content(item)
    }

    /// Wrap a streaming continuation slice of a split oversized `OutputItem::Text` in 4 KiB
    /// blocks with `continues_prefix = true` so `HeadTailOutput` can evict in O(1) while
    /// `move_into` coalesces surviving bytes into the preceding `OutputItem::Text` without `\n`.
    fn continuation(text: &str) -> Self {
        let bytes = text.len();
        let mut suffix = text;
        let mut blocks = VecDeque::with_capacity(bytes.div_ceil(TEXT_BLOCK_BYTES));
        while !suffix.is_empty() {
            let mut end = floor_char_boundary(suffix, suffix.len().min(TEXT_BLOCK_BYTES));
            if end == 0 {
                end = ceil_char_boundary(suffix, 1);
            }
            blocks.push_back(suffix[..end].to_owned());
            suffix = &suffix[end..];
        }
        Self::Partial(Box::new(PartialText {
            blocks,
            front_offset: 0,
            bytes,
            omitted: 0,
            continues_prefix: true,
        }))
    }

    /// Evict bytes after the retained prefix and keep any surviving suffix in 4 KiB blocks.
    fn text_suffix(text: &str, prefix_len: usize, bytes_to_evict: usize) -> Self {
        let tail = &text[prefix_len..];
        let omitted = ceil_char_boundary(tail, bytes_to_evict.min(tail.len()));
        let mut suffix = &tail[omitted..];
        if suffix.is_empty() {
            return Self::Gap(OutputOmission {
                text_bytes: omitted as u64,
                text_items: u64::from(prefix_len == 0),
                image_items: 0,
            });
        }
        let bytes = suffix.len();
        let mut blocks = VecDeque::new();
        while !suffix.is_empty() {
            let mut end = floor_char_boundary(suffix, suffix.len().min(TEXT_BLOCK_BYTES));
            if end == 0 {
                end = ceil_char_boundary(suffix, 1);
            }
            blocks.push_back(suffix[..end].to_owned());
            suffix = &suffix[end..];
        }
        Self::Partial(Box::new(PartialText {
            blocks,
            front_offset: 0,
            bytes,
            omitted: omitted as u64,
            continues_prefix: prefix_len > 0,
        }))
    }

    fn content_bytes(&self) -> usize {
        match self {
            Self::Content(OutputItem::Text { text }) => text.len(),
            Self::Partial(text) => text.bytes,
            Self::Content(
                OutputItem::Image { .. }
                | OutputItem::Audio { .. }
                | OutputItem::ResourceBlob { .. },
            )
            | Self::Gap(_) => 0,
        }
    }

    fn omission(&self) -> OutputOmission {
        let mut loss = OutputOmission::default();
        match self {
            Self::Content(OutputItem::Text { text }) => {
                loss.text_bytes = text.len() as u64;
                loss.text_items = 1;
            }
            Self::Content(
                OutputItem::Image { .. }
                | OutputItem::Audio { .. }
                | OutputItem::ResourceBlob { .. },
            ) => loss.image_items = 1,
            Self::Partial(text) => {
                loss.text_bytes = text.omitted.saturating_add(text.bytes as u64);
                loss.text_items = u64::from(!text.continues_prefix);
            }
            Self::Gap(omitted) => loss = *omitted,
        }
        loss
    }

    fn move_into(self, output: &mut CollectedOutput) {
        match self {
            Self::Content(item) => output.items.push(item),
            Self::Gap(loss) => output.push_gap(
                OutputBoundary {
                    item_index: output.items.len(),
                    text_offset: 0,
                },
                loss,
            ),
            Self::Partial(text) => {
                let prev_items_len = output.items.len();
                let can_append_prev = text.continues_prefix
                    && matches!(output.items.last(), Some(OutputItem::Text { .. }));
                if !can_append_prev {
                    output.items.push(OutputItem::Text {
                        text: String::new(),
                    });
                }
                let item_index = output.items.len().saturating_sub(1);
                if let Some(OutputItem::Text { text: retained }) = output.items.get_mut(item_index)
                {
                    let text_offset = retained.len();
                    if can_append_prev {
                        // Relocate any middle `Gap` recorded at `(prev_items_len, 0)` onto the
                        // exact seam offset `(item_index, text_offset)` inside the unified string.
                        let seam = OutputBoundary {
                            item_index,
                            text_offset,
                        };
                        if let Some(last_gap) = output.gaps.last_mut()
                            && last_gap.boundary.item_index == prev_items_len
                            && last_gap.boundary.text_offset == 0
                        {
                            last_gap.boundary = seam;
                        }
                    }
                    retained.reserve_exact(text.bytes);
                    for (i, block) in text.blocks.into_iter().enumerate() {
                        let start = if i == 0 {
                            text.front_offset.min(block.len())
                        } else {
                            0
                        };
                        retained.push_str(&block[start..]);
                    }
                    if text.omitted > 0 {
                        output.push_gap(
                            OutputBoundary {
                                item_index,
                                text_offset,
                            },
                            OutputOmission {
                                text_bytes: text.omitted,
                                text_items: 0,
                                image_items: 0,
                            },
                        );
                    }
                }
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
struct OpenOutput {
    items: VecDeque<RetainedItem>,
    content_bytes: usize,
}

#[derive(Clone, Debug, Default)]
struct MediaQuota {
    image_count: usize,
    image_bytes: usize,
}

impl MediaQuota {
    fn admit(&mut self, item: &OutputItem) -> Result<(), OutputOmission> {
        let Some(data_len) = item.media_b64_len() else {
            return Ok(());
        };
        if self.image_count >= common::MAX_CELL_IMAGES
            || data_len > common::MAX_CELL_IMAGE_B64_BYTES.saturating_sub(self.image_bytes)
        {
            return Err(OutputOmission {
                text_bytes: 0,
                text_items: 0,
                image_items: 1,
            });
        }
        self.image_count += 1;
        self.image_bytes += data_len;
        Ok(())
    }

    fn release_if_image(&mut self, item: &RetainedItem) {
        if let RetainedItem::Content(inner) = item
            && let Some(data_len) = inner.media_b64_len()
        {
            self.image_count = self.image_count.saturating_sub(1);
            self.image_bytes = self.image_bytes.saturating_sub(data_len);
        }
    }
}

#[derive(Clone, Debug)]
enum Retention {
    Open(OpenOutput),
    HeadTail(HeadTailOutput),
}

#[derive(Clone, Debug)]
pub(crate) struct BoundedOutput {
    state: Retention,
    media: MediaQuota,
}

impl Default for BoundedOutput {
    fn default() -> Self {
        Self {
            state: Retention::Open(OpenOutput::default()),
            media: MediaQuota::default(),
        }
    }
}

#[derive(Clone, Debug)]
struct HeadTailOutput {
    head: Vec<RetainedItem>,
    head_bytes: usize,
    tail: VecDeque<RetainedItem>,
    cursor: usize,
    adjacent_gaps: usize,
    content_bytes: usize,
    middle: OutputOmission,
}

impl HeadTailOutput {
    fn from_open(open: OpenOutput) -> Self {
        let mut output = Self {
            head: Vec::new(),
            head_bytes: 0,
            tail: open.items,
            cursor: 0,
            adjacent_gaps: 0,
            content_bytes: open.content_bytes,
            middle: OutputOmission::default(),
        };
        while output.head.len() < MAX_OUTPUT_ITEMS / 2 {
            let Some(item) = output.tail.pop_front() else {
                break;
            };
            let bytes = item.content_bytes();
            let remaining = (MAX_OUTPUT_BYTES / 2).saturating_sub(output.head_bytes);
            if bytes <= remaining {
                output.head_bytes += bytes;
                output.head.push(item);
            } else if output.content_bytes <= MAX_OUTPUT_BYTES {
                output.head_bytes += bytes;
                output.head.push(item);
                break;
            } else {
                output.tail.push_front(item);
                output.split_front(remaining);
                break;
            }
        }
        output
    }

    fn split_front(&mut self, remaining: usize) {
        let Some(RetainedItem::Content(OutputItem::Text { text })) = self.tail.front() else {
            return;
        };
        let split = floor_char_boundary(text, remaining);
        if split == 0 {
            return;
        }
        let head_prefix = text[..split].to_owned();
        let excess = self.content_bytes.saturating_sub(MAX_OUTPUT_BYTES);
        let suffix = RetainedItem::text_suffix(text, split, excess);
        let old_len = text.len();
        let suffix_bytes = suffix.content_bytes();
        self.head.push(RetainedItem::Content(OutputItem::Text {
            text: head_prefix,
        }));
        self.head_bytes += split;
        self.content_bytes = self
            .content_bytes
            .saturating_sub(old_len.saturating_sub(split).saturating_sub(suffix_bytes));
        if matches!(suffix, RetainedItem::Gap(_))
            && matches!(self.tail.get(1), Some(RetainedItem::Gap(_)))
        {
            self.adjacent_gaps += 1;
        }
        if let Some(front) = self.tail.front_mut() {
            *front = suffix;
        }
    }

    fn advance_front(&mut self) -> Option<RetainedItem> {
        self.cursor = self.cursor.saturating_sub(1);
        let item = self.tail.pop_front()?;
        if matches!(item, RetainedItem::Gap(_))
            && matches!(self.tail.front(), Some(RetainedItem::Gap(_)))
        {
            self.adjacent_gaps = self.adjacent_gaps.saturating_sub(1);
        }
        Some(item)
    }

    fn trim(&mut self, media: &mut MediaQuota) {
        if self.content_bytes > MAX_OUTPUT_BYTES
            && self.head_bytes > MAX_OUTPUT_BYTES / 2
            && let Some(item) = self.head.pop()
        {
            self.head_bytes = self.head_bytes.saturating_sub(item.content_bytes());
            if !self.middle.is_empty() {
                self.tail
                    .push_front(RetainedItem::Gap(std::mem::take(&mut self.middle)));
            }
            self.tail.push_front(item);
            self.cursor = 0;
            let remaining = (MAX_OUTPUT_BYTES / 2).saturating_sub(self.head_bytes);
            self.split_front(remaining);
        }
        let used = &mut self.content_bytes;
        let cursor = &mut self.cursor;
        while *used > MAX_OUTPUT_BYTES && *cursor < self.tail.len() {
            let slot = &mut self.tail[*cursor];
            let old_bytes = slot.content_bytes();
            if old_bytes > 0 {
                let excess = *used - MAX_OUTPUT_BYTES;
                let remaining = old_bytes.saturating_sub(excess);
                match slot {
                    RetainedItem::Content(OutputItem::Text { text }) if remaining > 0 => {
                        *slot = RetainedItem::text_suffix(text, 0, excess);
                    }
                    RetainedItem::Partial(text) if remaining > 0 => {
                        while text.bytes > remaining {
                            let Some(front_block) = text.blocks.front() else {
                                break;
                            };
                            let front = &front_block[text.front_offset.min(front_block.len())..];
                            let removed = ceil_char_boundary(
                                front,
                                (text.bytes - remaining).min(front.len()),
                            );
                            text.bytes = text.bytes.saturating_sub(removed);
                            text.omitted = text.omitted.saturating_add(removed as u64);
                            if removed >= front.len() {
                                text.blocks.pop_front();
                                text.front_offset = 0;
                            } else {
                                text.front_offset += removed;
                            }
                        }
                        if text.bytes == 0 {
                            *slot = RetainedItem::Gap(slot.omission());
                        }
                    }
                    _ => *slot = RetainedItem::Gap(slot.omission()),
                }
                let new_bytes = slot.content_bytes();
                *used = used.saturating_sub(old_bytes.saturating_sub(new_bytes));
                if new_bytes > 0 {
                    break;
                }
                self.adjacent_gaps += usize::from(
                    *cursor > 0 && matches!(self.tail[*cursor - 1], RetainedItem::Gap(_)),
                ) + usize::from(matches!(
                    self.tail.get(*cursor + 1),
                    Some(RetainedItem::Gap(_))
                ));
            }
            *cursor += 1;
        }
        if self.adjacent_gaps >= MAX_OUTPUT_ITEMS.div_ceil(8) {
            let slots = self.tail.make_contiguous();
            for i in 1..slots.len() {
                let (prior, rest) = slots.split_at_mut(i);
                if let (RetainedItem::Gap(left), RetainedItem::Gap(right)) =
                    (&mut prior[i - 1], &mut rest[0])
                {
                    right.combine(std::mem::take(left));
                }
            }
            self.tail
                .retain(|item| !matches!(item, RetainedItem::Gap(loss) if loss.is_empty()));
            self.cursor = 0;
            self.adjacent_gaps = 0;
        }
        let split_suffix = if matches!(self.tail.front(), Some(RetainedItem::Partial(text)) if text.continues_prefix)
        {
            if self.head.len() + self.tail.len() - self.adjacent_gaps <= MAX_OUTPUT_ITEMS + 1 {
                return;
            }
            self.advance_front()
        } else {
            None
        };
        while self.head.len() + self.tail.len() - self.adjacent_gaps
            + usize::from(!self.middle.is_empty())
            > MAX_OUTPUT_ITEMS
        {
            let Some(item) = self.advance_front() else {
                break;
            };
            self.content_bytes = self.content_bytes.saturating_sub(item.content_bytes());
            media.release_if_image(&item);
            self.middle.combine(item.omission());
        }
        while matches!(self.tail.front(), Some(RetainedItem::Gap(_))) {
            let Some(item) = self.advance_front() else {
                break;
            };
            self.middle.combine(item.omission());
        }
        if let Some(suffix) = split_suffix {
            if !self.middle.is_empty() {
                self.tail
                    .push_front(RetainedItem::Gap(std::mem::take(&mut self.middle)));
            }
            self.tail.push_front(suffix);
            self.cursor = 0;
        }
    }
}

impl BoundedOutput {
    pub(crate) fn push(&mut self, item: OutputItem) {
        if let Err(loss) = self.media.admit(&item) {
            self.push_retained(RetainedItem::Gap(loss));
            if let Retention::HeadTail(split) = &mut self.state {
                let can_retry = matches!(
                    split.tail.back(),
                    Some(RetainedItem::Gap(omitted))
                        if omitted.text_bytes >= loss.text_bytes
                            && omitted.text_items >= loss.text_items
                            && omitted.image_items >= loss.image_items
                );
                if can_retry && self.media.admit(&item).is_ok() {
                    let drop_gap = if let Some(RetainedItem::Gap(omitted)) = split.tail.back_mut() {
                        omitted.text_bytes -= loss.text_bytes;
                        omitted.text_items -= loss.text_items;
                        omitted.image_items -= loss.image_items;
                        omitted.is_empty()
                    } else {
                        false
                    };
                    if drop_gap {
                        split.tail.pop_back();
                        if matches!(split.tail.back(), Some(RetainedItem::Gap(_))) {
                            split.adjacent_gaps = split.adjacent_gaps.saturating_sub(1);
                        }
                    }
                    self.push_retained(RetainedItem::retain(item));
                }
            }
            return;
        }
        self.push_retained(RetainedItem::retain(item));
    }

    pub(crate) fn push_text_continuation(&mut self, text: String) {
        if text.is_empty() {
            return;
        }
        self.push_retained(RetainedItem::continuation(&text));
    }

    fn push_retained(&mut self, item: RetainedItem) {
        let bytes = item.content_bytes();
        let (tail, retained) = match &mut self.state {
            Retention::Open(open) => (&mut open.items, &mut open.content_bytes),
            Retention::HeadTail(split) => (&mut split.tail, &mut split.content_bytes),
        };
        if let RetainedItem::Gap(loss) = &item
            && let Some(RetainedItem::Gap(last)) = tail.back_mut()
        {
            last.combine(*loss);
            return;
        }
        tail.push_back(item);
        *retained = retained.saturating_add(bytes);
        if let Retention::Open(open) = &mut self.state {
            if open.content_bytes <= MAX_OUTPUT_BYTES && open.items.len() <= MAX_OUTPUT_ITEMS {
                return;
            }
            self.state = Retention::HeadTail(HeadTailOutput::from_open(std::mem::take(open)));
        }
        if let Retention::HeadTail(split) = &mut self.state {
            split.trim(&mut self.media);
        }
    }

    fn collect(items: impl Iterator<Item = RetainedItem>) -> CollectedOutput {
        let mut output = CollectedOutput::default();
        for item in items {
            item.move_into(&mut output);
        }
        output
    }

    pub(crate) fn into_collected_output(self) -> CollectedOutput {
        match self.state {
            Retention::Open(open) => Self::collect(open.items.into_iter()),
            Retention::HeadTail(split) => Self::collect(
                split
                    .head
                    .into_iter()
                    .chain((!split.middle.is_empty()).then_some(RetainedItem::Gap(split.middle)))
                    .chain(split.tail),
            ),
        }
    }
}
