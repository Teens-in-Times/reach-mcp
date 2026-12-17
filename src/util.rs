//! Small pure helpers shared across modules (serde skip predicates, clocks, bounded text).
use std::time::{SystemTime, UNIX_EPOCH};

#[inline]
pub(crate) fn is_false(b: &bool) -> bool {
    !*b
}

#[inline]
pub(crate) fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[inline]
pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[inline]
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Truncate a string to at most `max_chars` Unicode scalar values, reporting whether truncation occurred.
#[inline]
pub(crate) fn truncate_chars(line: &str, max_chars: usize) -> (String, bool) {
    if line.len() <= max_chars {
        return (line.to_owned(), false);
    }
    match line.char_indices().nth(max_chars) {
        Some((idx, _)) => (line[..idx].to_owned(), true),
        None => (line.to_owned(), false),
    }
}
