//! Concurrency-safe in-flight operation stage tracker for `Promise.all` Code Mode cells.
//!
//! Tracks up to `MAX_INFLIGHT_TOOLS_PER_CELL = 8` concurrent nested tool calls by monotonic
//! `op_seq` with RAII `InflightOpGuard` cleanup so fast completing operations never clobber
//! an in-flight long-running `shell` milestone, and survives `Exec` yield -> `Wait` rebinding.

use super::types::MAX_INFLIGHT_TOOLS_PER_CELL;
use crate::{operation::OperationKind, process::LiveTail, util::lock_or_recover};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

pub struct InflightOpEntry {
    pub op_seq: u64,
    pub kind: OperationKind,
    pub started_at: Instant,
    pub live_tail: Option<Arc<LiveTail>>,
}

pub struct CellStageTracker {
    next_seq: AtomicU64,
    /// Capacity <= 8; lock holds only nanosecond `Vec` mutations/clones (zero nested locks or I/O).
    inflight: Mutex<Vec<InflightOpEntry>>,
}

impl Default for CellStageTracker {
    fn default() -> Self {
        Self {
            next_seq: AtomicU64::new(1),
            inflight: Mutex::new(Vec::with_capacity(MAX_INFLIGHT_TOOLS_PER_CELL)),
        }
    }
}

impl CellStageTracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn enter(
        self: &Arc<Self>,
        kind: OperationKind,
        live_tail: Option<Arc<LiveTail>>,
    ) -> InflightOpGuard {
        let op_seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        lock_or_recover(&self.inflight).push(InflightOpEntry {
            op_seq,
            kind,
            started_at: Instant::now(),
            live_tail,
        });
        InflightOpGuard {
            tracker: Arc::clone(self),
            op_seq,
        }
    }

    #[cfg(test)]
    pub fn inflight_count(&self) -> usize {
        lock_or_recover(&self.inflight).len()
    }

    /// Elects the primary stage summary across concurrent `Promise.all` operations:
    /// prefers the earliest-started operation carrying a `LiveTail` (e.g. `shell`),
    /// falling back to the earliest-started active operation, and appends `+{N} active`
    /// when parallel operations are in flight.
    pub fn format_stage_hint(&self) -> Option<String> {
        let (op_seq, kind, live_tail, total_active) = {
            let guard = lock_or_recover(&self.inflight);
            if guard.is_empty() {
                return None;
            }
            let primary = guard
                .iter()
                .filter(|e| e.live_tail.is_some())
                .min_by_key(|e| (e.started_at, e.op_seq))
                .or_else(|| guard.iter().min_by_key(|e| (e.started_at, e.op_seq)))?;
            (
                primary.op_seq,
                primary.kind,
                primary.live_tail.clone(),
                guard.len(),
            )
        };

        let op_label = kind.js_name();
        let milestone = live_tail.as_ref().and_then(|lt| lt.peek_milestone());
        let extra = total_active.saturating_sub(1);
        Some(match (milestone, extra) {
            (Some(ms), n) if n > 0 => format!("op #{op_seq}: {op_label} - {ms}, +{n} active"),
            (Some(ms), _) => format!("op #{op_seq}: {op_label} - {ms}"),
            (None, n) if n > 0 => format!("op #{op_seq}: {op_label}, +{n} active"),
            (None, _) => format!("op #{op_seq}: {op_label}"),
        })
    }
}

pub struct InflightOpGuard {
    tracker: Arc<CellStageTracker>,
    op_seq: u64,
}

impl InflightOpGuard {
    #[cfg(test)]
    pub fn op_seq(&self) -> u64 {
        self.op_seq
    }
}

impl Drop for InflightOpGuard {
    fn drop(&mut self) {
        lock_or_recover(&self.tracker.inflight).retain(|e| e.op_seq != self.op_seq);
    }
}
