//! Bounded in-memory telemetry ring buffer for completed Code Mode cells:
//! tracks per-cell inner tool calls, intermediate vs returned bytes, and estimated tokens saved.

use crate::util::{lock_or_recover, now_secs};
use serde::Serialize;
use std::{
    collections::VecDeque,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

const MAX_TELEMETRY_CELLS: usize = 100;
const MAX_CALLS_PER_CELL_RECORD: usize = 64;
const MAX_V2_DELTA_SLOTS: usize = 256;

/// Incremental Telemetry v2 cell accumulator drained by outer `Exec` / `Explore` / `Wait` / `Cancel`.
#[derive(Clone, Debug, Default)]
pub struct CellV2TelemetryDelta {
    pub op_calls: Vec<crate::audit::telemetry_db::TelemetryOpCallInsert>,
    pub op_pascal_names: Vec<&'static str>,
    pub shell_saved_bytes: u64,
    pub cell_saved_bytes: u64,
    pub spill_reads: u64,
    pub last_tip_emitted: Option<crate::audit::telemetry_v2::TipEmitted>,
}

/// Summary of one inner `tools.*` call executed inside a Code Mode cell.
#[derive(Clone, Debug, Serialize)]
pub struct InnerToolCallStat {
    pub tool: String,
    pub ok: bool,
    pub duration_ms: u64,
    pub raw_bytes: usize,
}

/// Completed Code Mode cell execution telemetry entry.
#[derive(Clone, Debug, Serialize)]
pub struct CellTelemetryRecord {
    pub cell_id: String,
    pub principal: String,
    pub read_only: bool,
    pub ok: bool,
    pub spilled: bool,
    pub duration_ms: u64,
    pub tool_call_count: usize,
    pub raw_intermediate_bytes: usize,
    pub returned_bytes: usize,
    pub estimated_tokens_saved: usize,
    pub ts_unix: u64,
    pub calls: Vec<InnerToolCallStat>,
}

/// Aggregate summary across all recorded cells since server startup.
#[derive(Clone, Debug, Default, Serialize)]
pub struct CellTelemetrySummary {
    pub total_cells: u64,
    pub successful_cells: u64,
    pub failed_cells: u64,
    pub total_inner_tool_calls: u64,
    pub total_raw_intermediate_bytes: u64,
    pub total_returned_bytes: u64,
    pub total_estimated_tokens_saved: u64,
    pub total_turns_collapsed: u64,
}

/// Serializable snapshot returned by `GET /api/runtime/cells`.
#[derive(Clone, Debug, Default, Serialize)]
pub struct CellTelemetrySnapshot {
    pub summary: CellTelemetrySummary,
    pub cells: Vec<CellTelemetryRecord>,
}

#[derive(Default)]
struct InnerState {
    summary: CellTelemetrySummary,
    cells: VecDeque<CellTelemetryRecord>,
    v2_deltas: VecDeque<(String, CellV2TelemetryDelta)>,
}

/// Thread-safe bounded ring buffer recording recent completed Code Mode cells.
#[derive(Default)]
pub struct CellTelemetryStore {
    inner: Mutex<InnerState>,
    v2_delta_overflows: AtomicU64,
}

impl CellTelemetryStore {
    pub fn record(&self, mut record: CellTelemetryRecord) {
        if record.calls.len() > MAX_CALLS_PER_CELL_RECORD {
            record.calls.truncate(MAX_CALLS_PER_CELL_RECORD);
        }
        if record.ts_unix == 0 {
            record.ts_unix = now_secs();
        }
        let saved_bytes = record
            .raw_intermediate_bytes
            .saturating_sub(record.returned_bytes);
        record.estimated_tokens_saved = saved_bytes / 4;

        let mut guard = lock_or_recover(&self.inner);
        guard.summary.total_cells = guard.summary.total_cells.saturating_add(1);
        if record.ok {
            guard.summary.successful_cells = guard.summary.successful_cells.saturating_add(1);
        } else {
            guard.summary.failed_cells = guard.summary.failed_cells.saturating_add(1);
        }
        guard.summary.total_inner_tool_calls = guard
            .summary
            .total_inner_tool_calls
            .saturating_add(record.tool_call_count as u64);
        guard.summary.total_raw_intermediate_bytes = guard
            .summary
            .total_raw_intermediate_bytes
            .saturating_add(record.raw_intermediate_bytes as u64);
        guard.summary.total_returned_bytes = guard
            .summary
            .total_returned_bytes
            .saturating_add(record.returned_bytes as u64);
        guard.summary.total_estimated_tokens_saved = guard
            .summary
            .total_estimated_tokens_saved
            .saturating_add(record.estimated_tokens_saved as u64);
        if record.tool_call_count > 1 {
            guard.summary.total_turns_collapsed = guard
                .summary
                .total_turns_collapsed
                .saturating_add((record.tool_call_count - 1) as u64);
        }

        if guard.cells.len() >= MAX_TELEMETRY_CELLS {
            guard.cells.pop_front();
        }
        guard.cells.push_back(record);
    }

    pub fn snapshot(&self, limit: usize) -> CellTelemetrySnapshot {
        let guard = lock_or_recover(&self.inner);
        let take = limit.clamp(1, MAX_TELEMETRY_CELLS);
        let cells = guard.cells.iter().rev().take(take).cloned().collect();
        CellTelemetrySnapshot {
            summary: guard.summary.clone(),
            cells,
        }
    }

    pub(crate) fn push_v2_op(
        &self,
        cell_id: &str,
        op_pascal: Option<&'static str>,
        op_call: crate::audit::telemetry_db::TelemetryOpCallInsert,
        shell_saved_bytes: u64,
        tip_emitted: Option<crate::audit::telemetry_v2::TipEmitted>,
    ) {
        let mut guard = lock_or_recover(&self.inner);
        let pos = guard.v2_deltas.iter().position(|(id, _)| id == cell_id);
        let entry = if let Some(idx) = pos {
            &mut guard.v2_deltas[idx].1
        } else {
            if guard.v2_deltas.len() >= MAX_V2_DELTA_SLOTS {
                guard.v2_deltas.pop_front();
                self.v2_delta_overflows.fetch_add(1, Ordering::Relaxed);
            }
            guard
                .v2_deltas
                .push_back((cell_id.to_owned(), CellV2TelemetryDelta::default()));
            let last_idx = guard.v2_deltas.len() - 1;
            &mut guard.v2_deltas[last_idx].1
        };
        if let Some(p) = op_pascal {
            entry.op_pascal_names.push(p);
        }
        entry.op_calls.push(op_call);
        entry.shell_saved_bytes = entry.shell_saved_bytes.saturating_add(shell_saved_bytes);
        if tip_emitted.is_some() {
            entry.last_tip_emitted = tip_emitted;
        }
    }

    pub(crate) fn add_v2_delivery_meta(
        &self,
        cell_id: &str,
        cell_saved_bytes: u64,
        spill_reads: u64,
    ) {
        if cell_saved_bytes == 0 && spill_reads == 0 {
            return;
        }
        let mut guard = lock_or_recover(&self.inner);
        if let Some((_, entry)) = guard.v2_deltas.iter_mut().find(|(id, _)| id == cell_id) {
            entry.cell_saved_bytes = entry.cell_saved_bytes.saturating_add(cell_saved_bytes);
            entry.spill_reads = entry.spill_reads.saturating_add(spill_reads);
        } else {
            if guard.v2_deltas.len() >= MAX_V2_DELTA_SLOTS {
                guard.v2_deltas.pop_front();
                self.v2_delta_overflows.fetch_add(1, Ordering::Relaxed);
            }
            guard.v2_deltas.push_back((
                cell_id.to_owned(),
                CellV2TelemetryDelta {
                    cell_saved_bytes,
                    spill_reads,
                    ..Default::default()
                },
            ));
        }
    }

    pub(crate) fn take_v2_delta(&self, cell_id: &str) -> CellV2TelemetryDelta {
        let mut guard = lock_or_recover(&self.inner);
        if let Some(idx) = guard.v2_deltas.iter().position(|(id, _)| id == cell_id) {
            guard
                .v2_deltas
                .remove(idx)
                .map(|(_, d)| d)
                .unwrap_or_default()
        } else {
            CellV2TelemetryDelta::default()
        }
    }

    pub fn v2_delta_overflows(&self) -> u64 {
        self.v2_delta_overflows.load(Ordering::Relaxed)
    }

    pub fn reset_v2_overflows(&self) {
        self.v2_delta_overflows.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_ring_caps_size_and_computes_savings() {
        let store = CellTelemetryStore::default();
        for i in 0..105usize {
            store.record(CellTelemetryRecord {
                cell_id: format!("c_{i:06x}"),
                principal: "dev".to_owned(),
                read_only: true,
                ok: i % 10 != 0,
                spilled: false,
                duration_ms: 42,
                tool_call_count: 5,
                raw_intermediate_bytes: 20_000,
                returned_bytes: 1_000,
                estimated_tokens_saved: 0,
                ts_unix: 1_700_000_000 + i as u64,
                calls: vec![InnerToolCallStat {
                    tool: "read".to_owned(),
                    ok: true,
                    duration_ms: 3,
                    raw_bytes: 4_000,
                }],
            });
        }
        let snap = store.snapshot(200);
        assert_eq!(snap.cells.len(), MAX_TELEMETRY_CELLS);
        assert_eq!(snap.summary.total_cells, 105);
        assert_eq!(snap.summary.total_turns_collapsed, 105 * 4);
        assert_eq!(snap.cells[0].estimated_tokens_saved, (20_000 - 1_000) / 4);
    }
}
