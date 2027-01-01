//! Bounded in-memory telemetry ring buffer for completed Code Mode cells:
//! tracks per-cell inner tool calls, intermediate vs returned bytes, and estimated tokens saved.

use crate::util::{lock_or_recover, now_secs};
use serde::Serialize;
use std::{collections::VecDeque, sync::Mutex};

const MAX_TELEMETRY_CELLS: usize = 100;
const MAX_CALLS_PER_CELL_RECORD: usize = 64;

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
}

/// Thread-safe bounded ring buffer recording recent completed Code Mode cells.
#[derive(Default)]
pub struct CellTelemetryStore {
    inner: Mutex<InnerState>,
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
