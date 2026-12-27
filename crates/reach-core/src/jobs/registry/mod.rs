//! In-memory task registry facade and shared core types.
//!
//! Submodule responsibility map:
//! - `index`: `Registry` state, encapsulated `OwnerIndex`, `ActiveTaskGuard`, and `task()`.
//! - `open`: `Jobs` startup reload, journal hydration, ownership lookups, cancellation, shutdown.
//! - `lifecycle`: task submission, lock-free initial persistence, transitions, and reporting.
//! - `recovery`: cell-grouped recovery queries, ID resolution, and reverted-marker updates.
mod index;
mod lifecycle;
mod open;
mod recovery;

pub(crate) use index::ActiveTaskGuard;
pub(in crate::jobs) use index::{Registry, task};

use super::record::{ExpiredTombstone, Record, StreamStats};
use crate::{operation::Kind, types::Durability};
use serde::Serialize;
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64},
    },
    time::Duration,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub struct Task {
    pub task_id: Uuid,
    pub owner: Arc<str>,
    pub tool: Kind,
    pub cell_id: Option<Arc<str>>,
    pub submitted_ms: u64,
    pub record: Mutex<Record>,
    /// Serializes per-task transitions and disk writes without blocking `record` readers.
    pub(super) persist_lock: Mutex<()>,
    pub cancel: CancellationToken,
    pub changed: Notify,
    pub streams: Mutex<[Option<StreamStats>; 2]>,
    /// Cached journal existence to avoid hot-path recovery directory stats.
    pub recovery: AtomicBool,
    /// Cached journal reverted marker to avoid disk stats while holding `Jobs.registry`.
    pub reverted: AtomicBool,
    pub log_bytes: AtomicU64,
    pub log_sizes_known: AtomicBool,
    pub recovery_bytes: AtomicU64,
    /// True once `finish()` Phase 2 or startup accounted this terminal task in `Registry`.
    pub accounted: AtomicBool,
    /// Monotonic completion sequence for tie-breaking `latest_recovery_task`.
    pub finished_seq: AtomicU64,
    /// Set when a partial `persist_delta` write fails to truncate back; forces the next
    /// `persist_delta` to atomically rewrite the full record instead of appending onto torn JSON.
    pub(super) needs_rewrite: AtomicBool,
}

/// Parameters for reserving or deduplicating a task via `Jobs::start_owned_with_spec`.
pub(crate) struct StartTaskSpec<'a, A: Serialize> {
    pub owner: &'a str,
    pub tool: Kind,
    pub cwd: &'a Path,
    pub args: &'a A,
    pub id: Option<Uuid>,
    pub internal_id: Option<Uuid>,
    pub start_running: bool,
    pub cell_id: Option<&'a str>,
}

#[derive(Clone)]
pub struct Limits {
    pub active: usize,
    pub per_owner: usize,
    pub workers: usize,
    pub ledger: usize,
    pub retained: usize,
    pub log_bytes: u64,
    pub recovery_bytes: u64,
    pub retention: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            active: 32,
            per_owner: 8,
            workers: 4,
            ledger: 10000,
            retained: 128,
            log_bytes: 256 * 1024 * 1024,
            recovery_bytes: 256 * 1024 * 1024,
            retention: Duration::from_secs(7 * 24 * 3600),
        }
    }
}

pub(in crate::jobs) type ExpiredTaskBatch = (Vec<(Uuid, ExpiredTombstone)>, Vec<(Uuid, Arc<Task>)>);

/// Fixed lock ordering (must be respected across all `Jobs` methods to prevent deadlocks):
/// - `cleanup_lock -> cleanup_pending / registry / t.record`
/// - `registry -> t.record`
/// - `t.persist_lock -> t.record`
/// - Never nest `registry -> cleanup_pending`.
pub struct Jobs {
    pub(in crate::jobs) root: PathBuf,
    pub(in crate::jobs) recovery_root: PathBuf,
    pub(in crate::jobs) durability: Durability,
    pub(in crate::jobs) registry: Mutex<Registry>,
    pub(super) persist_cv: Condvar,
    pub(in crate::jobs) cleanup_pending: Mutex<HashSet<Uuid>>,
    pub(in crate::jobs) cleanup_lock: Mutex<()>,
    pub(in crate::jobs) cleanup_running: AtomicBool,
    pub(in crate::jobs) cleanup_dirty: AtomicBool,
    pub(in crate::jobs) stopped: AtomicBool,
    pub(in crate::jobs) limits: Limits,
    pub mutation_gate: Arc<tokio::sync::Mutex<()>>,
    pub slots: Arc<tokio::sync::Semaphore>,
    pub(super) completion_seq: AtomicU64,
}
