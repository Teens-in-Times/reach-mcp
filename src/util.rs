//! Small pure helpers shared across modules (serde skip predicates, clocks, bounded text, lock recovery).
use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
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

/// Lock a `std::sync::Mutex`, recovering the inner guard if a previous holder panicked
/// and clearing the poison flag so a single panic does not cascade across unrelated requests.
#[inline]
pub(crate) fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            mutex.clear_poison();
            poisoned.into_inner()
        }
    }
}

/// Lock a `std::sync::Mutex` protecting discardable cache state; if poisoned, reset the
/// inner state to `T::default()` and clear the poison flag so stale/half-updated invariants
/// are never observed.
#[inline]
pub(crate) fn lock_reset_on_poison<T: Default>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            *guard = T::default();
            mutex.clear_poison();
            guard
        }
    }
}

/// Acquire a read guard on a `std::sync::RwLock`, recovering cleanly if poisoned.
#[inline]
pub(crate) fn rwlock_read_or_recover<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    match lock.read() {
        Ok(guard) => guard,
        Err(poisoned) => {
            lock.clear_poison();
            poisoned.into_inner()
        }
    }
}

/// Acquire a write guard on a `std::sync::RwLock`, recovering cleanly if poisoned.
#[inline]
pub(crate) fn rwlock_write_or_recover<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    match lock.write() {
        Ok(guard) => guard,
        Err(poisoned) => {
            lock.clear_poison();
            poisoned.into_inner()
        }
    }
}

/// Sanitize a host label into a safe, bounded identifier (max 64 chars, no control chars or backticks).
pub(crate) fn sanitize_host_label(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control() && *c != '`')
        .take(64)
        .collect::<String>()
        .trim()
        .to_string()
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
