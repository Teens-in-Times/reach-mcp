//! Bounded per-principal + global FIFO cache for finished yielded-cell outputs.
//!
//! Decouples unclaimed finished cell outputs from their JS runtime/worker and active `cells` slot
//! so runtimes are released immediately upon completion while deep-thinking callers still recover
//! the final output within `FINISHED_CELL_TTL`.
use crate::{
    audit::Audit,
    code_mode::{
        output::RawSnapshot,
        telemetry::{CellTelemetryRecord, CellTelemetryStore},
        types::CellStatus,
    },
};
use std::{collections::VecDeque, sync::Arc, time::Duration};

/// Retention window for unclaimed finished yielded-cell outputs after the JS runtime/worker exits.
/// Long enough that deep-thinking models (often 60–300s between tool calls) never lose cell results.
pub(super) const FINISHED_CELL_TTL: Duration = Duration::from_secs(900);
pub(super) const MAX_FINISHED_CELLS_PER_PRINCIPAL: usize = 32;
pub(super) const MAX_FINISHED_CELLS_GLOBAL: usize = 128;
pub(super) const MAX_FINISHED_CELL_BYTES_GLOBAL: usize = 32 * 1024 * 1024;

/// Deferred cell telemetry flushed once when a parked `FinishedCell` is consumed via `Wait`,
/// or flushed with actual delivered bytes if the parked cell expires/evicts unconsumed.
pub(super) struct PendingParkedTelemetry {
    store: Arc<CellTelemetryStore>,
    record: Option<CellTelemetryRecord>,
}

impl PendingParkedTelemetry {
    pub(super) fn new(store: Arc<CellTelemetryStore>, record: CellTelemetryRecord) -> Self {
        Self {
            store,
            record: Some(record),
        }
    }

    pub(super) fn finish_consumed(&mut self, delivered_bytes: usize, spilled: bool) {
        if let Some(mut rec) = self.record.take() {
            rec.returned_bytes = rec.returned_bytes.saturating_add(delivered_bytes);
            rec.raw_intermediate_bytes = rec.raw_intermediate_bytes.max(rec.returned_bytes);
            rec.spilled = rec.spilled || spilled;
            self.store.record(rec);
        }
    }
}

impl Drop for PendingParkedTelemetry {
    fn drop(&mut self) {
        if let Some(rec) = self.record.take() {
            self.store.record(rec);
        }
    }
}

pub(super) struct FinishedCell {
    pub(super) owner: String,
    pub(super) client_kind: crate::types::CodingAgentKind,
    pub(super) cell_id: String,
    pub(super) status: CellStatus,
    pub(super) error: Option<String>,
    pub(super) raw: RawSnapshot,
    pub(super) approx_bytes: usize,
    pub(super) truncated_recorded: bool,
    pub(super) finished_at: tokio::time::Instant,
    pub(super) audit: Option<Arc<Audit>>,
    pub(super) pending_telemetry: Option<PendingParkedTelemetry>,
}

/// Bounded per-principal + global FIFO cache holding finished yielded-cell outputs after their
/// JS runtime/worker and `cells` slot have already been released.
#[derive(Default)]
pub(super) struct FinishedCellRegistry {
    entries: VecDeque<FinishedCell>,
    total_bytes: usize,
}

impl FinishedCellRegistry {
    pub(super) fn prune_expired(&mut self, now: tokio::time::Instant, ttl: Duration) {
        let mut retained = VecDeque::with_capacity(self.entries.len());
        let mut bytes = 0usize;
        while let Some(entry) = self.entries.pop_front() {
            if now.saturating_duration_since(entry.finished_at) < ttl {
                bytes = bytes.saturating_add(entry.approx_bytes);
                retained.push_back(entry);
            }
        }
        self.entries = retained;
        self.total_bytes = bytes;
    }

    pub(super) fn insert(&mut self, cell: FinishedCell, ttl: Duration) {
        self.prune_expired(cell.finished_at, ttl);
        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.cell_id == cell.cell_id && e.owner == cell.owner)
            && let Some(prev) = self.entries.remove(pos)
        {
            self.total_bytes = self.total_bytes.saturating_sub(prev.approx_bytes);
        }
        let mut owned_count = self
            .entries
            .iter()
            .filter(|e| e.owner == cell.owner)
            .count();
        while owned_count >= MAX_FINISHED_CELLS_PER_PRINCIPAL {
            let Some(pos) = self.entries.iter().position(|e| e.owner == cell.owner) else {
                break;
            };
            if let Some(evicted) = self.entries.remove(pos) {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.approx_bytes);
                owned_count = owned_count.saturating_sub(1);
            }
        }
        while self.entries.len() >= MAX_FINISHED_CELLS_GLOBAL {
            if let Some(evicted) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.approx_bytes);
            }
        }
        while !self.entries.is_empty()
            && self.total_bytes.saturating_add(cell.approx_bytes) > MAX_FINISHED_CELL_BYTES_GLOBAL
        {
            if let Some(evicted) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.approx_bytes);
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(cell.approx_bytes);
        self.entries.push_back(cell);
    }

    pub(super) fn take_owned(
        &mut self,
        owner: &str,
        cell_id: &str,
        now: tokio::time::Instant,
        ttl: Duration,
    ) -> Option<FinishedCell> {
        self.prune_expired(now, ttl);
        let pos = self
            .entries
            .iter()
            .position(|e| e.cell_id == cell_id && e.owner == owner)?;
        let entry = self.entries.remove(pos)?;
        self.total_bytes = self.total_bytes.saturating_sub(entry.approx_bytes);
        Some(entry)
    }

    pub(super) fn contains_id(&self, cell_id: &str) -> bool {
        self.entries.iter().any(|e| e.cell_id == cell_id)
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
}
