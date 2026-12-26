use crate::util::truncate_chars_cow;
use std::{borrow::Cow, collections::VecDeque};

pub(super) const MAX_LINE_CHARS: usize = 2000;
const MAX_USIZE_DIGITS: usize = 20;
const COMPACT_DEAD_BYTES_THRESHOLD: usize = 256 * 1024;

pub(super) fn strip_line_ending(raw: &str) -> &str {
    raw.strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw)
}

#[inline]
fn decimal_len(mut n: usize) -> usize {
    let mut len = 1usize;
    while n >= 10 {
        n /= 10;
        len += 1;
    }
    len
}

#[inline]
fn push_decimal(out: &mut String, mut n: usize) {
    let mut digits = [0u8; MAX_USIZE_DIGITS];
    let mut idx = MAX_USIZE_DIGITS;
    loop {
        idx -= 1;
        digits[idx] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if let Ok(s) = std::str::from_utf8(&digits[idx..]) {
        out.push_str(s);
    }
}

#[inline]
pub(super) fn formatted_row_len(line_no: usize, body_len: usize, raw: bool) -> usize {
    if raw {
        body_len
    } else {
        decimal_len(line_no) + 2 + body_len
    }
}

pub(super) struct FormattedLines {
    pub(super) text: String,
    pub(super) budget_used: usize,
    pub(super) long_lines_truncated: bool,
    pub(super) budget_truncated: bool,
}

impl FormattedLines {
    pub(super) fn empty() -> Self {
        Self {
            text: String::new(),
            budget_used: 0,
            long_lines_truncated: false,
            budget_truncated: false,
        }
    }
}

/// Encapsulates single-buffer streaming line formatting with strict byte budgeting
/// and zero intermediate `Vec<String>` allocations.
pub(super) struct LineBufferFormatter {
    buf: String,
    budget: usize,
    raw: bool,
    line_count: usize,
    budget_used: usize,
    long_lines_truncated: bool,
    budget_truncated: bool,
}

impl LineBufferFormatter {
    pub(super) fn with_capacity(capacity: usize, budget: usize, raw: bool) -> Self {
        Self {
            buf: String::with_capacity(capacity),
            budget,
            raw,
            line_count: 0,
            budget_used: 0,
            long_lines_truncated: false,
            budget_truncated: false,
        }
    }

    pub(super) fn push_line(&mut self, line_no: usize, body: &str) -> bool {
        let (shown, was_trunc) = truncate_chars_cow(body, MAX_LINE_CHARS);
        self.push_pre_truncated(line_no, &shown, was_trunc)
    }

    pub(super) fn push_pre_truncated(
        &mut self,
        line_no: usize,
        shown: &str,
        was_trunc: bool,
    ) -> bool {
        let row_len = formatted_row_len(line_no, shown.len(), self.raw);
        let cost = row_len + 1;
        if self.budget_used.saturating_add(cost) > self.budget && self.line_count > 0 {
            self.budget_truncated = true;
            return false;
        }
        if self.line_count > 0 {
            self.buf.push('\n');
        }
        if !self.raw {
            push_decimal(&mut self.buf, line_no);
            self.buf.push_str(": ");
        }
        self.buf.push_str(shown);
        self.budget_used = self.budget_used.saturating_add(cost);
        self.long_lines_truncated |= was_trunc;
        self.line_count += 1;
        true
    }

    pub(super) fn line_count(&self) -> usize {
        self.line_count
    }

    pub(super) fn finish(self) -> FormattedLines {
        FormattedLines {
            text: self.buf,
            budget_used: self.budget_used,
            long_lines_truncated: self.long_lines_truncated,
            budget_truncated: self.budget_truncated,
        }
    }
}

#[derive(Clone, Copy)]
struct TailSlot {
    line_no: usize,
    start: usize,
    len: usize,
    was_trunc: bool,
}

/// Arena-backed ring buffer for streaming `tail: true` reads on large files.
/// Retains only the last `limit` truncated line bodies without per-line `String` allocations.
pub(super) struct TailLineRing {
    limit: usize,
    slots: VecDeque<TailSlot>,
    arena: String,
}

impl TailLineRing {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit,
            slots: VecDeque::new(),
            arena: String::new(),
        }
    }

    pub(super) fn push(&mut self, line_no: usize, body: &str) {
        if self.limit == 0 {
            return;
        }
        let (shown, was_trunc) = truncate_chars_cow(body, MAX_LINE_CHARS);
        if self.slots.len() == self.limit {
            self.slots.pop_front();
        }
        let start = self.arena.len();
        self.arena.push_str(&shown);
        self.slots.push_back(TailSlot {
            line_no,
            start,
            len: shown.len(),
            was_trunc,
        });
        self.compact_if_needed();
    }

    fn compact_if_needed(&mut self) {
        let Some(first) = self.slots.front() else {
            self.arena.clear();
            return;
        };
        let dead = first.start;
        if dead >= COMPACT_DEAD_BYTES_THRESHOLD && dead >= self.arena.len() / 2 {
            self.arena.drain(..dead);
            for slot in &mut self.slots {
                slot.start -= dead;
            }
        }
    }

    pub(super) fn format(self, raw: bool, budget: usize) -> FormattedLines {
        if self.slots.is_empty() {
            return FormattedLines::empty();
        }
        let mut used = 0usize;
        let mut kept_count = 0usize;
        let mut budget_truncated = false;
        let mut out_cap = 0usize;

        for slot in self.slots.iter().rev() {
            let row_len = formatted_row_len(slot.line_no, slot.len, raw);
            let cost = row_len + 1;
            if used.saturating_add(cost) > budget && kept_count > 0 {
                budget_truncated = true;
                break;
            }
            used = used.saturating_add(cost);
            out_cap = out_cap.saturating_add(cost);
            kept_count += 1;
        }

        let skip = self.slots.len().saturating_sub(kept_count);
        let mut fmt = LineBufferFormatter::with_capacity(out_cap.saturating_sub(1), budget, raw);
        for slot in self.slots.iter().skip(skip) {
            let text = &self.arena[slot.start..slot.start + slot.len];
            fmt.push_pre_truncated(slot.line_no, text, slot.was_trunc);
        }
        let mut result = fmt.finish();
        result.budget_truncated |= budget_truncated;
        result
    }
}

/// Select the longest trailing suffix of borrowed lines that fit within `budget`
/// and format them into a single pre-sized `String` buffer.
pub(super) fn format_borrowed_tail(
    entries: &[(usize, Cow<'_, str>, bool)],
    raw: bool,
    budget: usize,
) -> FormattedLines {
    if entries.is_empty() {
        return FormattedLines::empty();
    }
    let mut used = 0usize;
    let mut kept_count = 0usize;
    let mut budget_truncated = false;
    let mut out_cap = 0usize;

    for (line_no, shown, _) in entries.iter().rev() {
        let row_len = formatted_row_len(*line_no, shown.len(), raw);
        let cost = row_len + 1;
        if used.saturating_add(cost) > budget && kept_count > 0 {
            budget_truncated = true;
            break;
        }
        used = used.saturating_add(cost);
        out_cap = out_cap.saturating_add(cost);
        kept_count += 1;
    }

    let keep_from = entries.len().saturating_sub(kept_count);
    let mut fmt = LineBufferFormatter::with_capacity(out_cap.saturating_sub(1), budget, raw);
    for (line_no, shown, was_trunc) in &entries[keep_from..] {
        fmt.push_pre_truncated(*line_no, shown, *was_trunc);
    }
    let mut result = fmt.finish();
    result.budget_truncated |= budget_truncated;
    result
}
