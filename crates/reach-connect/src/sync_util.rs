//! Poison-recovering `std::sync::{Mutex, RwLock}` wrappers (`LOCK-07`).
//!
//! Pure T0 leaf module (zero internal `crate::*` dependencies) clearing poison flags on recovery
//! so a panicked thread never triggers cascading panics across surviving relay or daemon tasks.

use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Acquire `mutex`, recovering the inner value and clearing the poison flag if a prior holder panicked.
#[inline]
pub fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            mutex.clear_poison();
            poisoned.into_inner()
        }
    }
}

/// Acquire a shared read guard on `rwlock`, recovering and clearing poison if a prior writer panicked.
#[inline]
pub fn rwlock_read_or_recover<T>(rwlock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    match rwlock.read() {
        Ok(guard) => guard,
        Err(poisoned) => {
            rwlock.clear_poison();
            poisoned.into_inner()
        }
    }
}

/// Acquire an exclusive write guard on `rwlock`, recovering and clearing poison if a prior writer panicked.
#[inline]
pub fn rwlock_write_or_recover<T>(rwlock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    match rwlock.write() {
        Ok(guard) => guard,
        Err(poisoned) => {
            rwlock.clear_poison();
            poisoned.into_inner()
        }
    }
}
