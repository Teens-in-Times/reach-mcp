//! Process-wide mutex-serialized environment variable guard for integration tests.

use std::{
    ffi::{OsStr, OsString},
    sync::{Mutex, MutexGuard},
};

static GLOBAL_ENV_LOCK: Mutex<()> = Mutex::new(());

/// Serializes process-environment mutations across concurrent test threads in the same binary
/// and restores all modified variables on drop (even if a test panics).
///
/// # Concurrency & Tokio Runtime Contract
/// - Safe across parallel `#[test]` and default `#[tokio::test]` tests (each runs on its own OS
///   thread + single-threaded runtime) and recovers from mutex poison if a holding test panics.
/// - Do **not** call `ScopedEnvGuard::lock()` inside a child `tokio::spawn` task on a
///   `current_thread` runtime while the parent test holds an active `ScopedEnvGuard` (which would
///   re-entrantly block the runtime thread), and keep guard lifetimes minimal when used on
///   multi-threaded runtimes.
pub struct ScopedEnvGuard {
    _lock: MutexGuard<'static, ()>,
    saved: Vec<(OsString, Option<OsString>)>,
}

impl ScopedEnvGuard {
    /// Acquire the process-wide environment lock without mutating any variable yet.
    pub fn lock() -> Self {
        let guard = GLOBAL_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        Self {
            _lock: guard,
            saved: Vec::new(),
        }
    }

    /// Acquire the process-wide lock and set `key = val`.
    pub fn set<K: AsRef<OsStr>, V: AsRef<OsStr>>(key: K, val: V) -> Self {
        let mut this = Self::lock();
        this.update(key, val);
        this
    }

    /// Acquire the process-wide lock and set multiple `(key, val)` pairs atomically.
    pub fn set_many<K: AsRef<OsStr>, V: AsRef<OsStr>>(pairs: &[(K, V)]) -> Self {
        let mut this = Self::lock();
        for (k, v) in pairs {
            this.update(k, v);
        }
        this
    }

    /// Acquire the process-wide lock and remove `key`.
    pub fn remove<K: AsRef<OsStr>>(key: K) -> Self {
        let mut this = Self::lock();
        this.unset(key);
        this
    }

    /// Set or update `key = val` while holding the guard, recording its original state once.
    pub fn update<K: AsRef<OsStr>, V: AsRef<OsStr>>(&mut self, key: K, val: V) {
        let k = key.as_ref().to_os_string();
        self.record_original_once(&k);
        // SAFETY: all mutations to process environment in this test binary are serialized
        // under `GLOBAL_ENV_LOCK`.
        unsafe {
            std::env::set_var(&k, val.as_ref());
        }
    }

    /// Unset `key` while holding the guard, recording its original state once.
    pub fn unset<K: AsRef<OsStr>>(&mut self, key: K) {
        let k = key.as_ref().to_os_string();
        self.record_original_once(&k);
        // SAFETY: serialized under `GLOBAL_ENV_LOCK`.
        unsafe {
            std::env::remove_var(&k);
        }
    }

    fn record_original_once(&mut self, key: &OsString) {
        if !self.saved.iter().any(|(existing, _)| existing == key) {
            let prev = std::env::var_os(key);
            self.saved.push((key.clone(), prev));
        }
    }
}

impl Drop for ScopedEnvGuard {
    fn drop(&mut self) {
        for (key, prev) in self.saved.iter().rev() {
            // SAFETY: `_lock` is still held throughout `Drop::drop`.
            unsafe {
                match prev {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}
