//! A continuously drained, bounded PTY stream and a real VT screen model.
use crate::error::{Code, Failure, Result};
use base64::Engine;
use serde::Serialize;
use std::collections::VecDeque;

#[derive(Default)]
struct Responses {
    bytes: Vec<Vec<u8>>,
}
impl vt100::Callbacks for Responses {
    fn unhandled_csi(
        &mut self,
        s: &mut vt100::Screen,
        i1: Option<u8>,
        _: Option<u8>,
        p: &[&[u16]],
        c: char,
    ) {
        if self.bytes.len() >= 16 {
            return;
        }
        let first = p.first().and_then(|p| p.first()).copied().unwrap_or(0);
        let reply = match (i1, c, first) {
            (None, 'n', 5) => Some(b"\x1b[0n".to_vec()),
            (None, 'n', 6) => {
                let (r, c) = s.cursor_position();
                Some(format!("\x1b[{};{}R", r + 1, c + 1).into_bytes())
            }
            (None, 'c', 0) => Some(b"\x1b[?1;2c".to_vec()),
            (Some(b'>'), 'c', _) => Some(b"\x1b[>0;1;0c".to_vec()),
            _ => None,
        };
        if let Some(r) = reply {
            self.bytes.push(r);
        }
    }
    fn unhandled_osc(&mut self, _: &mut vt100::Screen, p: &[&[u8]]) {
        if self.bytes.len() >= 16 {
            return;
        }
        if p.get(1) == Some(&b"?".as_slice()) {
            let color = match p.first().copied() {
                Some(b"10") => "10;rgb:dddd/dddd/dddd",
                Some(b"11") => "11;rgb:1111/1111/1111",
                _ => return,
            };
            self.bytes.push(format!("\x1b]{color}\x1b\\").into_bytes());
        }
    }
}
pub struct Output {
    bytes: VecDeque<u8>,
    start: u64,
    end: u64,
    capacity: usize,
    rows: u16,
    cols: u16,
    /// Eagerly initialized for `pty: true` sessions (`Output::new`) and lazily materialized on
    /// first screen/version query for `pty: false` piped sessions (`Output::new_piped`).
    parser: Option<vt100::Parser<Responses>>,
    /// Lazily computed and invalidated on every parser/buffer mutation, so polling loops
    /// never re-hash an unchanged screen.
    version_cache: Option<String>,
}
use crate::util::is_false;
#[derive(Debug, Clone, Serialize)]
pub struct Gap {
    pub from: u64,
    pub to: u64,
}
#[derive(Debug, Clone, Serialize)]
pub struct Stream {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_base64: Option<String>,
    pub next_cursor: u64,
    pub oldest_cursor: u64,
    pub end_cursor: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gap: Option<Gap>,
    #[serde(skip_serializing_if = "is_false")]
    pub has_more: bool,
}
#[derive(Debug, Clone, Serialize)]
pub struct Screen {
    pub version: String,
    pub rows: u16,
    pub cols: u16,
    pub cursor: (u16, u16),
    pub cursor_visible: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub alternate_screen: bool,
    pub start_row: u16,
    pub lines: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_row: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scrollback: Vec<String>,
}
impl Output {
    fn build_parser(rows: u16, cols: u16) -> vt100::Parser<Responses> {
        vt100::Parser::new_with_callbacks(
            std::num::NonZeroU16::new(rows.max(1)).unwrap_or(std::num::NonZeroU16::MIN),
            std::num::NonZeroU16::new(cols.max(1)).unwrap_or(std::num::NonZeroU16::MIN),
            500,
            Responses::default(),
        )
    }

    pub fn new(rows: u16, cols: u16, capacity: usize) -> Self {
        let r = rows.max(1);
        let c = cols.max(1);
        Self {
            bytes: VecDeque::new(),
            start: 0,
            end: 0,
            capacity,
            rows: r,
            cols: c,
            parser: Some(Self::build_parser(r, c)),
            version_cache: None,
        }
    }

    /// Construct a non-PTY piped output buffer that defers allocating or driving `vt100::Parser`
    /// unless a caller explicitly requests a VT `screen` view.
    pub fn new_piped(rows: u16, cols: u16, capacity: usize) -> Self {
        Self {
            bytes: VecDeque::new(),
            start: 0,
            end: 0,
            capacity,
            rows: rows.max(1),
            cols: cols.max(1),
            parser: None,
            version_cache: None,
        }
    }

    fn ensure_parser(&mut self) -> &mut vt100::Parser<Responses> {
        if self.parser.is_none() {
            let mut p = Self::build_parser(self.rows, self.cols);
            if !self.bytes.is_empty() {
                let mut skip = 0usize;
                if self.start > 0 {
                    // Skip up to 3 leading UTF-8 continuation bytes if ring eviction cut mid-scalar.
                    while skip < 3
                        && skip < self.bytes.len()
                        && (self.bytes[skip] & 0b1100_0000) == 0b1000_0000
                    {
                        skip += 1;
                    }
                }
                let (first, second) = self.bytes.as_slices();
                if skip < first.len() {
                    p.process(&first[skip..]);
                    if !second.is_empty() {
                        p.process(second);
                    }
                } else if skip < first.len() + second.len() {
                    p.process(&second[skip - first.len()..]);
                }
                p.callbacks_mut().bytes.clear();
            }
            self.parser = Some(p);
        }
        let r = self.rows;
        let c = self.cols;
        self.parser.get_or_insert_with(|| Self::build_parser(r, c))
    }

    #[cfg(test)]
    pub(crate) fn has_live_parser(&self) -> bool {
        self.parser.is_some()
    }

    pub fn push(&mut self, b: &[u8]) -> Vec<Vec<u8>> {
        self.version_cache = None;
        self.end += b.len() as u64;
        if b.len() >= self.capacity {
            self.bytes.clear();
            self.bytes.extend(&b[b.len() - self.capacity..]);
        } else {
            let remove = (self.bytes.len() + b.len()).saturating_sub(self.capacity);
            self.bytes.drain(..remove);
            self.bytes.extend(b);
        }
        self.start = self.end - self.bytes.len() as u64;
        if let Some(parser) = &mut self.parser {
            parser.process(b);
            std::mem::take(&mut parser.callbacks_mut().bytes)
        } else {
            Vec::new()
        }
    }
    pub fn resize(&mut self, rows: u16, cols: u16) {
        self.rows = rows.max(1);
        self.cols = cols.max(1);
        if let Some(parser) = &mut self.parser {
            parser.set_size(
                std::num::NonZeroU16::new(self.rows).unwrap_or(std::num::NonZeroU16::MIN),
                std::num::NonZeroU16::new(self.cols).unwrap_or(std::num::NonZeroU16::MIN),
            );
        }
        self.version_cache = None;
    }
    pub fn end(&self) -> u64 {
        self.end
    }
    /// Counts logical lines (`\n`-delimited, plus 1 for a non-empty trailing partial line,
    /// matching `str::lines().count()`) across retained raw bytes in `[from_cursor..to_cursor]`.
    pub fn count_lines_in_range(&self, from_cursor: u64, to_cursor: u64) -> u64 {
        let lo = from_cursor.max(self.start);
        let hi = to_cursor.min(self.end);
        if hi <= lo || self.bytes.is_empty() {
            return 0;
        }
        let start_idx = usize::try_from(lo - self.start).unwrap_or(self.bytes.len());
        let end_idx = usize::try_from(hi - self.start)
            .unwrap_or(self.bytes.len())
            .min(self.bytes.len());
        if end_idx <= start_idx {
            return 0;
        }
        let (front, back) = self.bytes.as_slices();
        let front_len = front.len();
        let count_nl = |slice: &[u8]| slice.iter().filter(|&&b| b == b'\n').count() as u64;
        let nl = if start_idx < front_len {
            let f_end = end_idx.min(front_len);
            let mut c = count_nl(&front[start_idx..f_end]);
            if end_idx > front_len {
                c += count_nl(&back[..end_idx - front_len]);
            }
            c
        } else {
            count_nl(&back[start_idx - front_len..end_idx - front_len])
        };
        if self.bytes[end_idx - 1] == b'\n' {
            nl
        } else {
            nl + 1
        }
    }
    #[cfg(test)]
    pub(crate) fn has_cached_screen_version(&self) -> bool {
        self.version_cache.is_some()
    }
    /// Copy up to `limit` raw buffered bytes starting at `from` (clamped to `self.start` when
    /// older bytes have been evicted from the ring buffer) directly into caller-reused `out`
    /// without Base64 or UTF-8 conversion, returning the exact `next_cursor`.
    pub fn copy_raw_range(&self, from: u64, limit: usize, out: &mut Vec<u8>) -> u64 {
        out.clear();
        if from >= self.end {
            return self.end;
        }
        let actual = from.max(self.start);
        if limit == 0 {
            return actual;
        }
        let skip = usize::try_from(actual - self.start).unwrap_or(self.bytes.len());
        let avail = self.bytes.len().saturating_sub(skip);
        let take = limit.min(avail);
        out.reserve(take);
        copy_deque_range(&self.bytes, skip, take, out);
        actual.saturating_add(out.len() as u64)
    }
    /// Incrementally scan raw buffered bytes starting from `from_cursor` up to `self.end`
    /// for `needle` (regardless of `stream` page `limit` or base64 output encoding).
    /// Returns `(matched, next_scan_cursor)` where `next_scan_cursor` keeps a `needle.len() - 1`
    /// overlap so multi-chunk markers spanning consecutive `push()` calls are never missed.
    pub fn contains_bytes_from(&self, from_cursor: u64, needle: &[u8]) -> (bool, u64) {
        if needle.is_empty() {
            return (false, self.end);
        }
        let actual = from_cursor.max(self.start);
        if actual >= self.end {
            return (false, self.end);
        }
        let skip = (actual - self.start) as usize;
        let avail = self.bytes.len().saturating_sub(skip);
        if avail < needle.len() {
            return (false, actual);
        }
        let (first, second) = self.bytes.as_slices();
        let found = if skip < first.len() {
            let s1 = &first[skip..];
            if memchr::memmem::find(s1, needle).is_some() {
                true
            } else if !second.is_empty() {
                let tail_len = s1.len().min(needle.len() - 1);
                let head_len = second.len().min(needle.len() - 1);
                let mut bridge = Vec::with_capacity(tail_len + head_len);
                bridge.extend_from_slice(&s1[s1.len() - tail_len..]);
                bridge.extend_from_slice(&second[..head_len]);
                memchr::memmem::find(&bridge, needle).is_some()
                    || memchr::memmem::find(second, needle).is_some()
            } else {
                false
            }
        } else {
            let s2 = &second[skip - first.len()..];
            memchr::memmem::find(s2, needle).is_some()
        };
        if found {
            (true, self.end)
        } else {
            let next_scan = self
                .end
                .saturating_sub((needle.len() - 1) as u64)
                .max(actual);
            (false, next_scan)
        }
    }
    pub fn bracketed_paste(&self) -> bool {
        self.parser
            .as_ref()
            .is_some_and(|p| p.screen().bracketed_paste())
    }
    pub fn application_cursor(&self) -> bool {
        self.parser
            .as_ref()
            .is_some_and(|p| p.screen().application_cursor())
    }
    pub fn screen_version(&mut self) -> String {
        if let Some(version) = &self.version_cache {
            return version.clone();
        }
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;
        struct HashWriter(Sha256);
        impl std::fmt::Write for HashWriter {
            fn write_str(&mut self, s: &str) -> std::fmt::Result {
                self.0.update(s.as_bytes());
                Ok(())
            }
        }
        let s = self.ensure_parser().screen();
        let (rows, cols) = s.size();
        let mut hw = HashWriter(Sha256::new());
        let _ = write!(
            hw,
            "{}:{}:{:?}:{}:{}:{}:",
            rows,
            cols,
            s.cursor_position(),
            s.alternate_screen(),
            s.hide_cursor(),
            s.scrollback_len(),
        );
        hw.0.update(s.contents().as_bytes());
        let version = format!("{:x}", hw.0.finalize());
        self.version_cache = Some(version.clone());
        version
    }
    #[cfg(test)]
    pub fn stream(&self, cursor: u64, limit: usize) -> Result<Stream> {
        self.stream_encoded(cursor, limit, crate::types::OutputEncoding::Text)
    }
    pub fn stream_encoded(
        &self,
        cursor: u64,
        limit: usize,
        encoding: crate::types::OutputEncoding,
    ) -> Result<Stream> {
        self.stream_encoded_with_tail(cursor, limit, encoding, false)
    }
    pub(crate) fn copy_stream_raw(
        &self,
        cursor: u64,
        limit: usize,
        out: &mut Vec<u8>,
    ) -> Result<RawStreamMeta> {
        out.clear();
        if cursor > self.end {
            return Err(Failure::new(
                Code::CursorInvalid,
                "Cursor is ahead of terminal output",
                "Use a cursor returned by this terminal, or 0 to read available history.",
            ));
        }
        let actual = cursor.max(self.start);
        if limit == 0 {
            return Ok(RawStreamMeta {
                cursor,
                actual,
                oldest_cursor: self.start,
                end_cursor: self.end,
                limit: 0,
                take: 0,
            });
        }
        let skip = usize::try_from(actual - self.start).unwrap_or(self.bytes.len());
        let avail = self.bytes.len().saturating_sub(skip);
        let take = limit.min(avail);
        // Copy up to 3 lookahead bytes beyond `take` when present in the ring so small `limit`
        // (< 4) multi-byte UTF-8 scalar completion can run lock-free without stalling the cursor.
        let copy_len = take.saturating_add(3).min(avail);
        out.reserve(copy_len);
        copy_deque_range(&self.bytes, skip, copy_len, out);
        Ok(RawStreamMeta {
            cursor,
            actual,
            oldest_cursor: self.start,
            end_cursor: self.end,
            limit,
            take,
        })
    }
    pub fn stream_encoded_with_tail(
        &self,
        cursor: u64,
        limit: usize,
        encoding: crate::types::OutputEncoding,
        allow_defer_utf8_tail: bool,
    ) -> Result<Stream> {
        let mut b = Vec::new();
        let meta = self.copy_stream_raw(cursor, limit, &mut b)?;
        Ok(meta.decode(&b, encoding, allow_defer_utf8_tail))
    }
    fn collect_scrollback(&mut self, rows: u16, cols: u16, scrollback_lines: u16) -> Vec<String> {
        let mut scrollback = Vec::new();
        let mut sb_budget = 24000usize;
        let parser = self.ensure_parser();
        parser
            .screen_mut()
            .set_scrollback(scrollback_lines as usize);
        let total = parser.screen().scrollback();
        let height = rows as usize;
        let mut collected = 0usize;
        while collected < total {
            let step = (total - collected).min(height);
            let offset = collected + step;
            parser.screen_mut().set_scrollback(offset);
            let chunk: Vec<String> = parser.screen().rows(0, cols).take(step).collect();
            let mut exhausted = false;
            for line in chunk.into_iter().rev() {
                if line.len() > sb_budget {
                    exhausted = true;
                    break;
                }
                sb_budget -= line.len();
                scrollback.push(line);
            }
            if exhausted {
                break;
            }
            collected += step;
        }
        parser.screen_mut().set_scrollback(0);
        scrollback.reverse();
        scrollback
    }
    #[cfg(test)]
    pub fn screen(
        &mut self,
        since: Option<&str>,
        start_row: u16,
        max_rows: u16,
        scrollback_lines: u16,
    ) -> Result<Option<Screen>> {
        self.screen_with_options(since, start_row, max_rows, scrollback_lines, false)
    }
    pub fn screen_with_options(
        &mut self,
        since: Option<&str>,
        start_row: u16,
        max_rows: u16,
        scrollback_lines: u16,
        trim_trailing_blank: bool,
    ) -> Result<Option<Screen>> {
        let version = self.screen_version();
        let mut lines = Vec::new();
        let mut budget = 32000usize;
        let mut next = start_row;
        let (rows, cols, cursor, cursor_visible, alternate_screen) = {
            let s = self.ensure_parser().screen();
            let (rows, cols) = s.size();
            if start_row >= rows.get() {
                return Err(Failure::invalid("start_row exceeds terminal height"));
            }
            if since == Some(version.as_str()) {
                return Ok(None);
            }
            for line in s
                .rows(0, cols.get())
                .skip(start_row as usize)
                .take(max_rows as usize)
            {
                if !lines.is_empty() && line.len() > budget {
                    break;
                }
                if lines.is_empty() && line.len() > budget {
                    let mut end = budget;
                    while end > 0 && !line.is_char_boundary(end) {
                        end -= 1;
                    }
                    lines.push(line[..end].to_owned());
                    next += 1;
                    break;
                }
                budget -= line.len();
                lines.push(line);
                next += 1;
            }
            (
                rows.get(),
                cols.get(),
                s.cursor_position(),
                !s.hide_cursor(),
                s.alternate_screen(),
            )
        };
        let scrollback = if scrollback_lines > 0 && !alternate_screen {
            self.collect_scrollback(rows, cols, scrollback_lines)
        } else {
            Vec::new()
        };
        let next_row = (next < rows).then_some(next);
        if trim_trailing_blank && start_row == 0 && next_row.is_none() {
            let last_non_empty_end = lines
                .iter()
                .rposition(|l| !l.trim_end().is_empty())
                .map(|i| i + 1)
                .unwrap_or(0);
            let cursor_end = (cursor.0 as usize).saturating_add(1).min(lines.len());
            let keep = last_non_empty_end.max(cursor_end);
            lines.truncate(keep);
        }
        Ok(Some(Screen {
            version,
            rows,
            cols,
            cursor,
            cursor_visible,
            alternate_screen,
            start_row,
            lines,
            next_row,
            scrollback,
        }))
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RawStreamMeta {
    cursor: u64,
    actual: u64,
    oldest_cursor: u64,
    end_cursor: u64,
    limit: usize,
    take: usize,
}

impl RawStreamMeta {
    pub(crate) fn decode(
        self,
        raw_with_lookahead: &[u8],
        encoding: crate::types::OutputEncoding,
        allow_defer_utf8_tail: bool,
    ) -> Stream {
        if self.limit == 0 {
            return Stream {
                text: matches!(encoding, crate::types::OutputEncoding::Text).then(String::new),
                data_base64: matches!(encoding, crate::types::OutputEncoding::Base64)
                    .then(String::new),
                next_cursor: self.actual,
                oldest_cursor: self.oldest_cursor,
                end_cursor: self.end_cursor,
                gap: (self.cursor < self.oldest_cursor).then_some(Gap {
                    from: self.cursor,
                    to: self.oldest_cursor,
                }),
                has_more: self.actual < self.end_cursor,
            };
        }
        let take_len = self.take.min(raw_with_lookahead.len());
        let b_take = &raw_with_lookahead[..take_len];
        let (text, data_base64, consumed) = match encoding {
            crate::types::OutputEncoding::Text => {
                let more_follows = self.actual + (b_take.len() as u64) < self.end_cursor;
                let slice = if more_follows || allow_defer_utf8_tail {
                    let trimmed_len = crate::jobs::trim_incomplete_utf8_tail(b_take).len();
                    if trimmed_len == 0 && more_follows {
                        let ext_trimmed =
                            crate::jobs::trim_incomplete_utf8_tail(raw_with_lookahead);
                        if !ext_trimmed.is_empty() {
                            let first_len = match std::str::from_utf8(ext_trimmed) {
                                Ok(s) => s.chars().next().map_or(ext_trimmed.len(), char::len_utf8),
                                Err(e) if e.valid_up_to() > 0 => e.valid_up_to(),
                                Err(e) => e.error_len().unwrap_or(1),
                            };
                            &ext_trimmed[..first_len]
                        } else if !allow_defer_utf8_tail {
                            raw_with_lookahead
                        } else {
                            &b_take[..trimmed_len]
                        }
                    } else {
                        &b_take[..trimmed_len]
                    }
                } else {
                    b_take
                };
                let (decoded, used) = decode_text_bounded(slice, self.limit);
                (Some(decoded), None, used)
            }
            crate::types::OutputEncoding::Base64 => (
                None,
                Some(base64::engine::general_purpose::STANDARD.encode(b_take)),
                b_take.len(),
            ),
        };
        let next = self.actual + consumed as u64;
        Stream {
            text,
            data_base64,
            next_cursor: next,
            oldest_cursor: self.oldest_cursor,
            end_cursor: self.end_cursor,
            gap: (self.cursor < self.oldest_cursor).then_some(Gap {
                from: self.cursor,
                to: self.oldest_cursor,
            }),
            has_more: next < self.end_cursor,
        }
    }
}

fn decode_text_bounded(slice: &[u8], max_out_bytes: usize) -> (String, usize) {
    if let Ok(s) = std::str::from_utf8(slice) {
        return (s.to_owned(), slice.len());
    }
    let mut out = String::with_capacity(slice.len().min(max_out_bytes.saturating_add(4)));
    let mut consumed = 0usize;
    for chunk in slice.utf8_chunks() {
        let valid = chunk.valid();
        if !valid.is_empty() {
            if out.len().saturating_add(valid.len()) <= max_out_bytes {
                out.push_str(valid);
                consumed += valid.len();
            } else {
                for ch in valid.chars() {
                    let n = ch.len_utf8();
                    if consumed > 0 && out.len().saturating_add(n) > max_out_bytes {
                        return (out, consumed);
                    }
                    out.push(ch);
                    consumed += n;
                }
            }
        }
        let invalid = chunk.invalid();
        if !invalid.is_empty() {
            if consumed > 0 && out.len().saturating_add(3) > max_out_bytes {
                return (out, consumed);
            }
            out.push('\u{FFFD}');
            consumed += invalid.len();
        }
    }
    (out, consumed)
}

fn copy_deque_range(q: &VecDeque<u8>, start: usize, len: usize, out: &mut Vec<u8>) {
    if len == 0 || start >= q.len() {
        return;
    }
    let end = start.saturating_add(len).min(q.len());
    let (front, back) = q.as_slices();
    let front_len = front.len();
    if start < front_len {
        let f_end = end.min(front_len);
        out.extend_from_slice(&front[start..f_end]);
        if end > front_len {
            out.extend_from_slice(&back[..end - front_len]);
        }
    } else {
        out.extend_from_slice(&back[start - front_len..end - front_len]);
    }
}

/// Minimum stream payload size (`2 KiB`) before repetitive progress-line folding engages.
pub const STREAM_FOLD_MIN_BYTES: usize = 2_048;

/// Minimum wait wall-clock time (`5,000 ms`) before emitting throughput summary in proc headers.
pub const WAIT_THROUGHPUT_HEADER_MIN_MS: u64 = 5_000;

const DIAG_PREFIX_KEYWORDS: &[&[u8]] = &[
    b"error",
    b"warn",
    b"fail",
    b"panic",
    b"fatal",
    b"exception",
    b"traceback",
    b"critical",
    b"segfault",
];

const DIAG_EXACT_KEYWORDS: &[&[u8]] = &[b"oom", b"denied", b"killed"];

fn strip_ansi_for_fold(s: &str) -> String {
    if !s.contains('\x1b') {
        return s.to_owned();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'[' => {
                    let mut j = i + 2;
                    while j < bytes.len() && (0x20..=0x3f).contains(&bytes[j]) {
                        j += 1;
                    }
                    if j < bytes.len() && (0x40..=0x7e).contains(&bytes[j]) {
                        i = j + 1;
                        continue;
                    }
                }
                b']' => {
                    let limit = bytes.len().min(i + 2 + 2048);
                    let mut j = i + 2;
                    let mut end = None;
                    while j < limit {
                        if bytes[j] == 0x07 {
                            end = Some(j + 1);
                            break;
                        }
                        if bytes[j] == 0x1b && j + 1 < limit && bytes[j + 1] == b'\\' {
                            end = Some(j + 2);
                            break;
                        }
                        j += 1;
                    }
                    if let Some(next_i) = end {
                        i = next_i;
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(&e.into_bytes()).into_owned())
}

fn has_diag_word_start(b: &[u8], start: usize) -> bool {
    if start == 0 || !b[start - 1].is_ascii_alphabetic() {
        return true;
    }
    // CamelCase boundary (`RuntimeError`, `DeprecationWarning`, `PermissionDenied`)
    if b[start - 1].is_ascii_lowercase() && b[start].is_ascii_uppercase() {
        return true;
    }
    // Acronym + TitleCase boundary (`IOError`, `OSError`, `EOFError`, `OOMKilled`)
    b[start - 1].is_ascii_uppercase()
        && b[start].is_ascii_uppercase()
        && start + 1 < b.len()
        && b[start + 1].is_ascii_lowercase()
}

fn has_diag_word_end(b: &[u8], end: usize) -> bool {
    if end >= b.len() || !b[end].is_ascii_alphabetic() {
        return true;
    }
    (b[end - 1].is_ascii_lowercase() && b[end].is_ascii_uppercase())
        || (b[end].is_ascii_uppercase() && end + 1 < b.len() && b[end + 1].is_ascii_lowercase())
}

fn matches_kw_at(b: &[u8], start: usize, kw: &[u8], require_end: bool) -> bool {
    let end = start + kw.len();
    if end > b.len() || !b[start..end].eq_ignore_ascii_case(kw) || !has_diag_word_start(b, start) {
        return false;
    }
    !require_end || has_diag_word_end(b, end)
}

fn contains_diag_keyword(stripped: &str) -> bool {
    let b = stripped.as_bytes();
    for i in 0..b.len() {
        if !b[i].is_ascii_alphabetic() || !has_diag_word_start(b, i) {
            continue;
        }
        if DIAG_PREFIX_KEYWORDS
            .iter()
            .any(|kw| matches_kw_at(b, i, kw, false))
            || DIAG_EXACT_KEYWORDS
                .iter()
                .any(|kw| matches_kw_at(b, i, kw, true))
        {
            return true;
        }
    }
    false
}

fn looks_like_exception_summary(trimmed: &str) -> bool {
    let Some((head, _)) = trimmed.split_once(':') else {
        return false;
    };
    !head.is_empty()
        && head.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
        && head
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

fn looks_like_json_object_line(trimmed: &str) -> bool {
    trimmed.starts_with('{') && (trimmed.ends_with('}') || trimmed.ends_with("},"))
}

fn looks_like_trace_or_diag_line(trimmed: &str) -> bool {
    if trimmed.starts_with("File \"")
        || trimmed.starts_with("at ")
        || trimmed.starts_with("-->")
        || trimmed.starts_with('|')
        || trimmed.starts_with('=')
        || trimmed.starts_with('^')
        || trimmed.starts_with('~')
    {
        return true;
    }
    for prefix in ["note:", "help:", "hint:", "info:"] {
        if trimmed
            .get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
        {
            return true;
        }
    }
    // GDB / LLDB (`#0 0x...`) or Rust std::backtrace (`0: std::...`) numbered stack frames.
    if let Some(rest) = trimmed.strip_prefix('#') {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && rest.as_bytes().get(digits) == Some(&b' ') {
            return true;
        }
    }
    let digits = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    digits > 0 && trimmed.as_bytes().get(digits) == Some(&b':')
}

fn indent_width(s: &str) -> usize {
    s.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum()
}

fn split_stream_segments(text: &str) -> Vec<&str> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\r' {
            if i + 1 < b.len() && b[i + 1] == b'\n' {
                out.push(&text[start..i + 2]);
                i += 2;
                start = i;
            } else {
                out.push(&text[start..i + 1]);
                i += 1;
                start = i;
            }
        } else if b[i] == b'\n' {
            out.push(&text[start..i + 1]);
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < b.len() {
        out.push(&text[start..]);
    }
    out
}

fn build_line_skeleton(trimmed: &str) -> String {
    if !trimmed.chars().any(char::is_alphabetic) {
        return String::new();
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_ascii_digit() {
            while chars.peek().is_some_and(char::is_ascii_digit) {
                let _ = chars.next();
            }
            out.push('#');
        } else if matches!(ch, ' ' | '\t') {
            while chars.peek().is_some_and(|c| matches!(c, ' ' | '\t')) {
                let _ = chars.next();
            }
            // Collapse alignment spaces right between `=`, `[`, `(`, `:`, `,` and a number `#`.
            let prev_align_punct = out
                .as_bytes()
                .last()
                .is_some_and(|b| matches!(b, b'=' | b'[' | b'(' | b':' | b','));
            let next_is_digit = chars.peek().is_some_and(char::is_ascii_digit);
            if !(prev_align_punct && next_is_digit) {
                out.push(' ');
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Folds runs of `>= 6` consecutive progress lines sharing an identical non-empty structural
/// skeleton in `>= 2 KiB` non-JSON incremental terminal streams, while preserving 100% of
/// warnings, errors, panics, and indented traceback blocks verbatim (`v0.6.0` §4.3).
pub fn fold_repetitive_stream_lines(text: &str) -> String {
    if text.len() < STREAM_FOLD_MIN_BYTES {
        return text.to_owned();
    }
    let trimmed = text.trim();
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        return text.to_owned();
    }

    let raw_lines = split_stream_segments(text);
    if raw_lines.len() < 6 {
        return text.to_owned();
    }

    struct LineClass {
        exempt: bool,
        skeleton: String,
    }

    let mut classes = Vec::with_capacity(raw_lines.len());
    let mut in_diag_block = false;
    let mut diag_indent = 0usize;
    let mut after_indented_trace = false;
    let mut prev_was_file_loc = false;
    for &raw in &raw_lines {
        let body = raw
            .strip_suffix("\r\n")
            .or_else(|| raw.strip_suffix('\n'))
            .or_else(|| raw.strip_suffix('\r'))
            .unwrap_or(raw);
        let stripped = strip_ansi_for_fold(body);
        let trimmed_body = stripped.trim();
        if trimmed_body.is_empty() {
            in_diag_block = false;
            after_indented_trace = false;
            prev_was_file_loc = false;
            classes.push(LineClass {
                exempt: false,
                skeleton: String::new(),
            });
            continue;
        }
        if looks_like_json_object_line(trimmed_body) {
            classes.push(LineClass {
                exempt: true,
                skeleton: String::new(),
            });
            continue;
        }

        let line_indent = indent_width(&stripped);
        let is_indented = line_indent > 0;
        let has_kw = contains_diag_keyword(&stripped);

        let exempt = if has_kw {
            in_diag_block = true;
            diag_indent = line_indent;
            after_indented_trace = false;
            prev_was_file_loc =
                trimmed_body.starts_with("File \"") || trimmed_body.starts_with("-->");
            true
        } else if in_diag_block {
            if trimmed_body
                .get(..10)
                .is_some_and(|p| p.eq_ignore_ascii_case("caused by:"))
                || trimmed_body
                    .get(..16)
                    .is_some_and(|p| p.eq_ignore_ascii_case("stack backtrace:"))
            {
                prev_was_file_loc = false;
                true
            } else if is_indented
                && (looks_like_trace_or_diag_line(trimmed_body)
                    || (prev_was_file_loc && line_indent > diag_indent))
            {
                after_indented_trace = true;
                prev_was_file_loc =
                    trimmed_body.starts_with("File \"") || trimmed_body.starts_with("-->");
                true
            } else if after_indented_trace
                && !is_indented
                && looks_like_exception_summary(trimmed_body)
            {
                in_diag_block = false;
                after_indented_trace = false;
                prev_was_file_loc = false;
                true
            } else {
                in_diag_block = false;
                after_indented_trace = false;
                prev_was_file_loc = false;
                false
            }
        } else {
            false
        };

        let skeleton = if exempt {
            String::new()
        } else {
            build_line_skeleton(trimmed_body)
        };
        classes.push(LineClass { exempt, skeleton });
    }

    let mut out = String::with_capacity(text.len() / 2);
    let mut did_fold = false;
    let mut i = 0usize;
    while i < raw_lines.len() {
        if !classes[i].exempt && !classes[i].skeleton.is_empty() {
            let mut j = i + 1;
            while j < raw_lines.len()
                && !classes[j].exempt
                && classes[j].skeleton == classes[i].skeleton
            {
                j += 1;
            }
            let run_len = j - i;
            if run_len >= 6 {
                did_fold = true;
                let le = if raw_lines[i].ends_with("\r\n") {
                    "\r\n"
                } else if raw_lines[i].ends_with('\r') {
                    "\r"
                } else {
                    "\n"
                };
                out.push_str(raw_lines[i]);
                out.push_str(raw_lines[i + 1]);
                if !raw_lines[i + 1].ends_with(['\n', '\r']) {
                    out.push_str(le);
                }
                let omitted = run_len - 4;
                out.push_str(&format!(
                    "  [... {omitted} similar progress lines folded ...]{le}"
                ));
                out.push_str(raw_lines[j - 2]);
                out.push_str(raw_lines[j - 1]);
                i = j;
                continue;
            }
        }
        out.push_str(raw_lines[i]);
        i += 1;
    }

    if did_fold { out } else { text.to_owned() }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unicode_cursor_alternate_screen_and_overflow_are_explicit() {
        let mut o = Output::new(10, 40, 32);
        for b in "東京🙂".as_bytes().chunks(1) {
            o.push(b);
        }
        let s = o.screen(None, 0, 10, 0).unwrap().unwrap();
        assert!(s.lines[0].contains("東京🙂"));
        assert!(o.screen(Some(&s.version), 0, 10, 0).unwrap().is_none());
        o.push(b"\x1b[2J\x1b[H\x1b[?1049hTUI");
        assert!(o.screen(None, 0, 10, 0).unwrap().unwrap().alternate_screen);
        o.push(b"\x1b[?1049l");
        assert!(!o.screen(None, 0, 10, 0).unwrap().unwrap().alternate_screen);
        o.push(&[b'x'; 100]);
        let r = o.stream(0, 12).unwrap();
        assert!(r.gap.is_some());
        assert!(r.has_more);
        assert_eq!(r.text.as_deref(), Some("xxxxxxxxxxxx"));
        assert!(r.data_base64.is_none());
        let rb = o
            .stream_encoded(0, 12, crate::types::OutputEncoding::Base64)
            .unwrap();
        assert!(rb.text.is_none());
        assert!(rb.data_base64.is_some());
        assert!(o.stream(9999, 12).is_err());
    }
    #[test]
    fn scrollback_returns_lines_scrolled_off_top_without_corrupting_screen() {
        let mut o = Output::new(4, 40, 4096);
        for i in 1..=10 {
            o.push(format!("row-{i}\r\n").as_bytes());
        }
        let s = o.screen(None, 0, 4, 20).unwrap().unwrap();
        assert!(
            s.scrollback.iter().any(|l| l.contains("row-1")),
            "expected scrollback to contain row-1: {:?}",
            s.scrollback
        );
        assert!(
            s.lines.iter().any(|l| l.contains("row-10")),
            "live screen must remain at bottom: {:?}",
            s.lines
        );
    }
    #[test]
    fn scrollback_budget_keeps_newest_lines_adjacent_to_viewport() {
        let mut o = Output::new(4, 200, 65536);
        let pad = "x".repeat(150);
        for i in 1..=250 {
            o.push(format!("line-{i:03}-{pad}\r\n").as_bytes());
        }
        let s = o.screen(None, 0, 4, 300).unwrap().unwrap();
        assert!(!s.scrollback.is_empty());
        let total_bytes: usize = s.scrollback.iter().map(String::len).sum();
        assert!(total_bytes <= 24000);
        // The last scrollback line must be immediately before `lines[0]`.
        let first_visible = s.lines[0]
            .strip_prefix("line-")
            .and_then(|rest| rest.get(..3))
            .and_then(|n| n.parse::<usize>().ok())
            .expect("visible line number");
        let last_sb = s
            .scrollback
            .last()
            .unwrap()
            .strip_prefix("line-")
            .and_then(|rest| rest.get(..3))
            .and_then(|n| n.parse::<usize>().ok())
            .expect("last scrollback line number");
        assert_eq!(last_sb + 1, first_visible);
    }
    #[test]
    fn screen_version_changes_when_scrollback_grows_with_identical_viewport() {
        let mut o = Output::new(3, 40, 4096);
        for _ in 0..4 {
            o.push(b"same\r\n");
        }
        let v1 = o.screen_version();
        o.push(b"same\r\n");
        let v2 = o.screen_version();
        assert_ne!(v1, v2);
    }
    #[test]
    fn stream_encoded_with_tail_defers_split_utf8_until_complete_or_closed() {
        let mut o = Output::new(4, 40, 1024);
        // "中" = [0xE4, 0xB8, 0xAD], split after 2 bytes across live chunks.
        o.push(&[0xE4, 0xB8]);
        let r1 = o
            .stream_encoded_with_tail(0, 12000, crate::types::OutputEncoding::Text, true)
            .unwrap();
        assert_eq!(r1.text.as_deref(), Some(""));
        assert_eq!(r1.next_cursor, 0);

        o.push(&[0xAD]);
        let r2 = o
            .stream_encoded_with_tail(
                r1.next_cursor,
                12000,
                crate::types::OutputEncoding::Text,
                true,
            )
            .unwrap();
        assert_eq!(r2.text.as_deref(), Some("中"));
        assert_eq!(r2.next_cursor, 3);

        // When allow_defer_utf8_tail is false (closed/timeout), incomplete tail flushes with U+FFFD.
        o.push(&[0xE4, 0xB8]);
        let r3 = o
            .stream_encoded_with_tail(3, 12000, crate::types::OutputEncoding::Text, false)
            .unwrap();
        assert_eq!(r3.text.as_deref(), Some("\u{FFFD}"));
        assert_eq!(r3.next_cursor, 5);
    }
    #[test]
    fn screen_trim_trailing_blank_preserves_version_interior_blanks_cursor_and_explicit_paging() {
        let mut o = Output::new(20, 40, 4096);
        // Blank screen: cursor at (0,0) -> keeps 1 line; version matches untrimmed.
        let full_blank = o.screen(None, 0, 20, 0).unwrap().unwrap();
        let trim_blank = o
            .screen_with_options(None, 0, 20, 0, true)
            .unwrap()
            .unwrap();
        assert_eq!(full_blank.version, trim_blank.version);
        assert_eq!(trim_blank.rows, 20);
        assert_eq!(trim_blank.cols, 40);
        assert_eq!(trim_blank.cursor, (0, 0));
        assert_eq!(trim_blank.lines.len(), 1);
        assert!(trim_blank.next_row.is_none());

        // Content with interior blank line (row 0 = "first", row 1 = "", row 2 = "third", cursor at row 2).
        o.push(b"first\r\n\r\nthird");
        let full = o.screen(None, 0, 20, 0).unwrap().unwrap();
        let trimmed = o
            .screen_with_options(None, 0, 20, 0, true)
            .unwrap()
            .unwrap();
        assert_eq!(full.version, trimmed.version);
        assert_eq!(full.lines.len(), 20);
        assert_eq!(trimmed.lines.len(), 3);
        assert_eq!(trimmed.lines[0], "first");
        assert_eq!(trimmed.lines[1], "");
        assert_eq!(trimmed.lines[2], "third");
        assert!(
            o.screen_with_options(Some(&trimmed.version), 0, 20, 0, true)
                .unwrap()
                .is_none()
        );

        // Cursor moved down to blank row 6 -> keeps rows 0..=6 (7 lines).
        o.push(b"\x1b[7;1H");
        let cur_trimmed = o
            .screen_with_options(None, 0, 20, 0, true)
            .unwrap()
            .unwrap();
        assert_eq!(cur_trimmed.cursor, (6, 0));
        assert_eq!(cur_trimmed.lines.len(), 7);
        assert_eq!(cur_trimmed.lines[2], "third");
        assert_eq!(cur_trimmed.lines[6], "");

        // Explicit slice / paging (trim_trailing_blank = false) keeps exact row count and next_row.
        let page1 = o
            .screen_with_options(None, 0, 10, 0, false)
            .unwrap()
            .unwrap();
        assert_eq!(page1.lines.len(), 10);
        assert_eq!(page1.next_row, Some(10));
        let page2 = o
            .screen_with_options(None, 10, 10, 0, false)
            .unwrap()
            .unwrap();
        assert_eq!(page2.lines.len(), 10);
        assert!(page2.next_row.is_none());

        // Tall screen (>120 rows) where max_rows=120 leaves next_row=Some(120) must NOT trim.
        let mut tall = Output::new(130, 40, 4096);
        tall.push(b"top");
        let tall_page = tall
            .screen_with_options(None, 0, 120, 0, true)
            .unwrap()
            .unwrap();
        assert_eq!(tall_page.lines.len(), 120);
        assert_eq!(tall_page.next_row, Some(120));
    }

    #[test]
    fn stream_encoded_with_tail_small_limit_does_not_split_utf8() {
        let mut out = Output::new(24, 80, 4096);
        out.push("中x".as_bytes());
        for limit in 1..=3 {
            let page = out
                .stream_encoded_with_tail(0, limit, crate::types::OutputEncoding::Text, false)
                .unwrap();
            assert_eq!(page.text.as_deref(), Some("中"), "limit={limit}");
            assert_eq!(page.next_cursor, 3, "limit={limit}");
        }
    }

    #[test]
    fn copy_raw_range_handles_wraparound_evicted_cursor_empty_and_split_utf8() {
        let mut o = Output::new(24, 80, 16);
        let mut buf = b"stale_bytes".to_vec();

        // 1. Empty buffer & out-of-range `from` always clear `buf` and return `end` (0).
        assert_eq!(o.copy_raw_range(0, 64, &mut buf), 0);
        assert!(buf.is_empty());
        buf.extend_from_slice(b"stale");
        assert_eq!(o.copy_raw_range(99, 64, &mut buf), 0);
        assert!(buf.is_empty());

        // 2. Drive ring buffer through small odd chunks until `VecDeque::as_slices()` genuinely wraps.
        let mut model = Vec::new();
        for step in 0..20u8 {
            let chunk = [
                b'A' + (step % 26),
                b'0' + (step % 10),
                0xE4,
                0xB8,
                0xAD, // "中" (3-byte UTF-8)
            ];
            o.push(&chunk);
            model.extend_from_slice(&chunk);
        }
        let (front, back) = o.bytes.as_slices();
        assert!(
            !front.is_empty() && !back.is_empty(),
            "expected wrapped VecDeque slices, got front={}, back={}",
            front.len(),
            back.len()
        );
        let end = o.end();
        let start = end - 16;
        assert_eq!(end, 100);
        assert_eq!(o.start, start);
        let expected_ring = &model[model.len() - 16..];

        // 3. Stale `from < start` truncates cleanly to `start` and preserves `next_cursor - buf.len() == start`.
        let next_all = o.copy_raw_range(0, 64, &mut buf);
        assert_eq!(next_all, end);
        assert_eq!(buf.as_slice(), expected_ring);
        assert_eq!(next_all - buf.len() as u64, start);

        let next_stale_partial = o.copy_raw_range(12, 7, &mut buf);
        assert_eq!(next_stale_partial, start + 7);
        assert_eq!(buf.as_slice(), &expected_ring[..7]);

        // `limit == 0` with stale `from` clamps `next_cursor` to `start` and clears `buf`.
        assert_eq!(o.copy_raw_range(5, 0, &mut buf), start);
        assert!(buf.is_empty());

        // 4. Every sub-slice across front-only, wrap-boundary, and back-only matches `expected_ring`.
        for off in 0..=16usize {
            for lim in 0..=20usize {
                buf.extend_from_slice(b"dirty");
                let from = start + off as u64;
                let next = o.copy_raw_range(from, lim, &mut buf);
                let take = lim.min(16 - off);
                assert_eq!(buf.as_slice(), &expected_ring[off..off + take]);
                assert_eq!(next, from + take as u64);
            }
        }

        // 5. `from >= end` clears `buf` and returns `end`.
        buf.extend_from_slice(b"dirty");
        assert_eq!(o.copy_raw_range(end + 50, 16, &mut buf), end);
        assert!(buf.is_empty());

        // 6. Multi-byte UTF-8 split mid-scalar (`limit` cuts inside 4-byte emoji `🚀` = F0 9F 9A 80)
        // preserves exact raw bytes with zero U+FFFD substitution.
        let mut utf8_out = Output::new(24, 80, 16);
        let raw_emoji = "ok🚀!".as_bytes();
        utf8_out.push(raw_emoji);
        for split in 1..raw_emoji.len() {
            let c1 = utf8_out.copy_raw_range(0, split, &mut buf);
            assert_eq!(c1, split as u64);
            assert_eq!(buf.as_slice(), &raw_emoji[..split]);
            let mut rest = Vec::new();
            let c2 = utf8_out.copy_raw_range(c1, 16, &mut rest);
            assert_eq!(c2, raw_emoji.len() as u64);
            buf.extend_from_slice(&rest);
            assert_eq!(std::str::from_utf8(&buf).unwrap(), "ok🚀!");
        }

        // 7. `OutputEncoding::Base64` with small `limit` (< 4) never leaks lookahead bytes.
        let b64_small = utf8_out
            .stream_encoded(2, 2, crate::types::OutputEncoding::Base64)
            .unwrap();
        assert_eq!(b64_small.next_cursor, 4);
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(b64_small.data_base64.unwrap())
                .unwrap(),
            &raw_emoji[2..4]
        );
    }

    #[test]
    fn piped_output_defers_vt_parser_until_screen_is_queried_and_aligns_utf8_on_replay() {
        let mut piped = Output::new_piped(6, 40, 24);
        assert!(!piped.has_live_parser());
        // Stream reads and byte-needle predicates must NOT allocate `vt100::Parser`.
        piped.push("alpha🚀\nbeta\ngamma\n".as_bytes());
        assert!(!piped.has_live_parser());
        assert_eq!(piped.contains_bytes_from(0, b"beta"), (true, piped.end()));
        let st = piped.stream(0, 64).unwrap();
        assert!(st.text.as_deref().unwrap_or("").contains("beta"));
        assert!(!piped.has_live_parser());

        // Evict mid-emoji (capacity=24) then materialize screen lazily without U+FFFD corruption.
        piped.push(b"delta-line\n");
        let scr = piped.screen(None, 0, 6, 10).unwrap().unwrap();
        assert!(piped.has_live_parser());
        let joined = scr.lines.join("\n");
        assert!(joined.contains("delta-line"), "got: {joined}");
        assert!(
            !joined.contains('\u{fffd}'),
            "got U+FFFD on replay: {joined}"
        );
    }

    #[test]
    fn fold_repetitive_stream_lines_preserves_json_small_chunks_and_diagnostics() {
        // 1. Below 2 KiB -> untouched even with >6 repetitive lines.
        let small: String = (1..=20).map(|i| format!("Step {i}/20\n")).collect();
        assert!(small.len() < STREAM_FOLD_MIN_BYTES);
        assert_eq!(fold_repetitive_stream_lines(&small), small);

        // 2. JSON array/object or NDJSON >= 2 KiB -> untouched.
        let ndjson: String = (1..=80)
            .map(|i| format!("{{\"frame\":{i},\"status\":\"saved_ok_payload_padding\"}}\n"))
            .collect();
        assert!(ndjson.len() >= STREAM_FOLD_MIN_BYTES);
        assert_eq!(fold_repetitive_stream_lines(&ndjson), ndjson);

        // 3. 200 progress lines + warning + traceback -> >85% reduction & 100% diagnostic fidelity.
        let mut raw = String::new();
        for i in 1..=100 {
            raw.push_str(&format!("Saved: frame_{i:05}.png (elapsed 12.{i:02}s)\n"));
        }
        raw.push_str("WARNING Topology differs\n");
        raw.push_str("Traceback (most recent call last):\n");
        raw.push_str("  File \"sim.py\", line 88, in step\n");
        raw.push_str("RuntimeError: mesh diverged\n");
        for i in 101..=200 {
            raw.push_str(&format!("Saved: frame_{i:05}.png (elapsed 18.{i:02}s)\n"));
        }
        let folded = fold_repetitive_stream_lines(&raw);
        let ratio = 1.0 - (folded.len() as f64 / raw.len() as f64);
        assert!(
            ratio > 0.85,
            "expected >85% folding reduction, got {:.1}%:\n{folded}",
            ratio * 100.0
        );
        assert_eq!(
            folded
                .matches("  [... 96 similar progress lines folded ...]")
                .count(),
            2,
            "{folded}"
        );
        for must_keep in [
            "Saved: frame_00001.png",
            "Saved: frame_00002.png",
            "Saved: frame_00099.png",
            "Saved: frame_00100.png",
            "WARNING Topology differs",
            "Traceback (most recent call last):",
            "  File \"sim.py\", line 88, in step",
            "RuntimeError: mesh diverged",
            "Saved: frame_00101.png",
            "Saved: frame_00102.png",
            "Saved: frame_00199.png",
            "Saved: frame_00200.png",
        ] {
            assert!(
                folded.contains(must_keep),
                "missing {must_keep:?}:\n{folded}"
            );
        }

        // 4. Cargo-style warning + indented snippet + blank/direct transition does NOT block
        // subsequent 3-space indented `   Compiling ...` progress runs, and words like `room`/`zoom`
        // do not false-trigger `"oom"`.
        let mut cargo_out = String::from(
            "warning: unused variable `x`\n  --> src/lib.rs:10:9\n   |\n   = note: `#[warn(unused_variables)]`\n\n",
        );
        for i in 1..=80 {
            cargo_out.push_str(&format!("   Compiling room_zoom_crate_{i} v0.1.{i}\n"));
        }
        let folded_cargo = fold_repetitive_stream_lines(&cargo_out);
        assert!(
            folded_cargo.contains("  [... 76 similar progress lines folded ...]"),
            "expected cargo indented progress to fold:\n{folded_cargo}"
        );
        assert!(folded_cargo.contains("warning: unused variable `x`"));
        assert!(folded_cargo.contains("  --> src/lib.rs:10:9"));

        // 5. Mid-line chunk-truncated NDJSON is never corrupted by folding.
        let mut truncated_ndjson = ndjson.clone();
        truncated_ndjson.push_str("{\"frame\":81,\"stat");
        assert_eq!(
            fold_repetitive_stream_lines(&truncated_ndjson),
            truncated_ndjson
        );

        // 6. Standalone `\r` carriage-return progress bars & CJK progress lines fold cleanly.
        let cr_only: String = (1..=100)
            .map(|i| format!("Downloading model weights {i}/100 ({i}%)\r"))
            .collect();
        let folded_cr = fold_repetitive_stream_lines(&cr_only);
        assert!(
            folded_cr.contains("  [... 96 similar progress lines folded ...]\r"),
            "{folded_cr:?}"
        );

        let cjk_only: String = (1..=100)
            .map(|i| format!("已完成 {i}/100 帧渲染并保存输出文件\n"))
            .collect();
        let folded_cjk = fold_repetitive_stream_lines(&cjk_only);
        assert!(
            folded_cjk.contains("  [... 96 similar progress lines folded ...]\n"),
            "{folded_cjk}"
        );
    }

    #[test]
    fn count_lines_in_range_tracks_exact_wait_window_delta_lines() {
        let mut o = Output::new(24, 80, 128);
        assert_eq!(o.count_lines_in_range(0, 0), 0);
        o.push(b"line1\nline2\n");
        let c1 = o.end();
        assert_eq!(o.count_lines_in_range(0, c1), 2);
        assert_eq!(o.count_lines_in_range(c1, c1), 0);
        o.push(b"partial");
        let c2 = o.end();
        assert_eq!(o.count_lines_in_range(c1, c2), 1);
    }
}
