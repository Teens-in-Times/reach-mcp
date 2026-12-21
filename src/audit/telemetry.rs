//! Privacy-preserving in-memory telemetry for Reach MCP.
//!
//! Strictly excludes file paths, file contents, command text, stdout/stderr,
//! inputs, and credentials/tokens. Only aggregated counters and bounded
//! friction metadata (`ts_ms`, `principal`, `tool`, `code`, `duration_ms`) are kept.

use crate::util::{lock_or_recover, now_ms};
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

pub(crate) const RECENT_FRICTION_CAP: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CellOutcome {
    Completed,
    Failed,
    Yielded,
    Cancelled,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub(crate) struct ToolStats {
    pub calls: u64,
    pub errors: u64,
    pub total_duration_ms: u64,
    pub max_duration_ms: u64,
}

impl ToolStats {
    fn record(&mut self, ok: bool, duration_ms: u64) {
        self.calls = self.calls.saturating_add(1);
        if !ok {
            self.errors = self.errors.saturating_add(1);
        }
        self.total_duration_ms = self.total_duration_ms.saturating_add(duration_ms);
        self.max_duration_ms = self.max_duration_ms.max(duration_ms);
    }
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub(crate) struct InnerOpStats {
    pub calls: u64,
    pub errors: u64,
    pub total_duration_ms: u64,
    pub max_duration_ms: u64,
    pub error_codes: BTreeMap<String, u64>,
}

impl InnerOpStats {
    fn record(&mut self, ok: bool, duration_ms: u64, error_code: Option<&str>) {
        self.calls = self.calls.saturating_add(1);
        if !ok {
            self.errors = self.errors.saturating_add(1);
            if let Some(code) = error_code {
                let entry = self.error_codes.entry(code.to_owned()).or_insert(0);
                *entry = entry.saturating_add(1);
            }
        }
        self.total_duration_ms = self.total_duration_ms.saturating_add(duration_ms);
        self.max_duration_ms = self.max_duration_ms.max(duration_ms);
    }
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub(crate) struct CodeModeStats {
    pub cells_total: u64,
    pub cells_completed: u64,
    pub cells_failed: u64,
    pub cells_yielded: u64,
    pub cells_cancelled: u64,
    pub inner_ops_total: u64,
    pub output_truncated_cells: u64,
    pub output_bytes_total: u64,
    pub spill_to_store_count: u64,
    pub spill_reads_count: u64,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub(crate) struct ErgonomicsStats {
    pub alias_rewrites: u64,
    pub bound_clamps: u64,
    pub occ_cache_hits: u64,
    pub occ_cache_misses: u64,
    pub shell_hints_emitted: u64,
    pub sandbox_tips_emitted: u64,
    pub read_many_budget_overflows: u64,
    pub dedent_edit_hits: u64,
    pub edit_not_found_count: u64,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub(crate) struct FrictionEvent {
    pub ts_ms: u64,
    pub principal: String,
    pub tool: String,
    pub code: String,
    pub duration_ms: u64,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub(crate) struct ErrorCodeCount {
    pub code: String,
    pub count: u64,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct TelemetrySnapshot {
    pub started_at_ms: u64,
    pub uptime_ms: u64,
    pub outer_tools: BTreeMap<String, ToolStats>,
    pub inner_ops: BTreeMap<String, InnerOpStats>,
    pub code_mode: CodeModeStats,
    pub ergonomics: ErgonomicsStats,
    pub recent_friction: VecDeque<FrictionEvent>,
    pub avg_ops_per_cell: f64,
    pub output_bytes_total: u64,
    pub avg_output_bytes_per_cell: f64,
    pub spill_to_store_count: u64,
    pub spill_reads_count: u64,
    pub dedent_edit_hits: u64,
    pub edit_not_found_count: u64,
    pub overall_success_rate: f64,
    pub occ_hit_rate: f64,
    pub top_error_codes: Vec<ErrorCodeCount>,
}

struct TelemetryState {
    started_at_ms: u64,
    outer_tools: BTreeMap<String, ToolStats>,
    inner_ops: BTreeMap<String, InnerOpStats>,
    code_mode: CodeModeStats,
    ergonomics: ErgonomicsStats,
    recent_friction: VecDeque<FrictionEvent>,
}

impl TelemetryState {
    fn new(started_at_ms: u64) -> Self {
        Self {
            started_at_ms,
            outer_tools: BTreeMap::new(),
            inner_ops: BTreeMap::new(),
            code_mode: CodeModeStats::default(),
            ergonomics: ErgonomicsStats::default(),
            recent_friction: VecDeque::new(),
        }
    }

    fn push_friction(&mut self, principal: &str, tool: &str, code: &str, duration_ms: u64) {
        if self.recent_friction.len() >= RECENT_FRICTION_CAP {
            self.recent_friction.pop_front();
        }
        self.recent_friction.push_back(FrictionEvent {
            ts_ms: now_ms(),
            principal: principal.to_owned(),
            tool: tool.to_owned(),
            code: code.to_owned(),
            duration_ms,
        });
    }

    fn snapshot(&self, now: u64) -> TelemetrySnapshot {
        let uptime_ms = now.saturating_sub(self.started_at_ms);

        let avg_ops_per_cell = if self.code_mode.cells_total > 0 {
            self.code_mode.inner_ops_total as f64 / self.code_mode.cells_total as f64
        } else {
            0.0
        };
        let avg_output_bytes_per_cell = if self.code_mode.cells_total > 0 {
            self.code_mode.output_bytes_total as f64 / self.code_mode.cells_total as f64
        } else {
            0.0
        };

        let mut total_calls: u64 = 0;
        let mut total_errors: u64 = 0;
        for s in self.outer_tools.values() {
            total_calls = total_calls.saturating_add(s.calls);
            total_errors = total_errors.saturating_add(s.errors);
        }
        for s in self.inner_ops.values() {
            total_calls = total_calls.saturating_add(s.calls);
            total_errors = total_errors.saturating_add(s.errors);
        }
        let overall_success_rate = if total_calls > 0 {
            total_calls.saturating_sub(total_errors) as f64 / total_calls as f64
        } else {
            0.0
        };

        let occ_total = self
            .ergonomics
            .occ_cache_hits
            .saturating_add(self.ergonomics.occ_cache_misses);
        let occ_hit_rate = if occ_total > 0 {
            self.ergonomics.occ_cache_hits as f64 / occ_total as f64
        } else {
            0.0
        };

        let mut code_totals: BTreeMap<String, u64> = BTreeMap::new();
        for op_stats in self.inner_ops.values() {
            for (code, count) in &op_stats.error_codes {
                let entry = code_totals.entry(code.clone()).or_insert(0);
                *entry = entry.saturating_add(*count);
            }
        }
        let mut top_error_codes: Vec<ErrorCodeCount> = code_totals
            .into_iter()
            .map(|(code, count)| ErrorCodeCount { code, count })
            .collect();
        top_error_codes.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.code.cmp(&b.code)));

        TelemetrySnapshot {
            started_at_ms: self.started_at_ms,
            uptime_ms,
            outer_tools: self.outer_tools.clone(),
            inner_ops: self.inner_ops.clone(),
            code_mode: self.code_mode.clone(),
            ergonomics: self.ergonomics.clone(),
            recent_friction: self.recent_friction.clone(),
            avg_ops_per_cell,
            output_bytes_total: self.code_mode.output_bytes_total,
            avg_output_bytes_per_cell,
            spill_to_store_count: self.code_mode.spill_to_store_count,
            spill_reads_count: self.code_mode.spill_reads_count,
            dedent_edit_hits: self.ergonomics.dedent_edit_hits,
            edit_not_found_count: self.ergonomics.edit_not_found_count,
            overall_success_rate,
            occ_hit_rate,
            top_error_codes,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Telemetry {
    state: Arc<Mutex<TelemetryState>>,
}

impl Default for Telemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl Telemetry {
    pub(crate) fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(TelemetryState::new(now_ms()))),
        }
    }

    pub(crate) fn record_outer_tool(
        &self,
        principal: &str,
        tool: &str,
        ok: bool,
        duration_ms: u64,
        error_code: Option<&str>,
    ) {
        let mut state = lock_or_recover(&self.state);
        state
            .outer_tools
            .entry(tool.to_owned())
            .or_default()
            .record(ok, duration_ms);
        if !ok {
            state.push_friction(
                principal,
                tool,
                error_code.unwrap_or("unknown"),
                duration_ms,
            );
        }
    }

    pub(crate) fn record_inner_op(
        &self,
        principal: &str,
        op: &str,
        ok: bool,
        duration_ms: u64,
        error_code: Option<&str>,
    ) {
        let mut state = lock_or_recover(&self.state);
        state.code_mode.inner_ops_total = state.code_mode.inner_ops_total.saturating_add(1);
        state
            .inner_ops
            .entry(op.to_owned())
            .or_default()
            .record(ok, duration_ms, error_code);
        if !ok {
            state.push_friction(principal, op, error_code.unwrap_or("unknown"), duration_ms);
        }
    }

    pub(crate) fn record_cell_start(&self) {
        let mut state = lock_or_recover(&self.state);
        state.code_mode.cells_total = state.code_mode.cells_total.saturating_add(1);
    }

    pub(crate) fn record_cell_outcome(&self, outcome: CellOutcome, output_truncated: bool) {
        let mut state = lock_or_recover(&self.state);
        match outcome {
            CellOutcome::Completed => {
                state.code_mode.cells_completed = state.code_mode.cells_completed.saturating_add(1);
            }
            CellOutcome::Failed => {
                state.code_mode.cells_failed = state.code_mode.cells_failed.saturating_add(1);
            }
            CellOutcome::Yielded => {
                state.code_mode.cells_yielded = state.code_mode.cells_yielded.saturating_add(1);
            }
            CellOutcome::Cancelled => {
                state.code_mode.cells_cancelled = state.code_mode.cells_cancelled.saturating_add(1);
            }
        }
        if output_truncated {
            state.code_mode.output_truncated_cells =
                state.code_mode.output_truncated_cells.saturating_add(1);
        }
    }

    pub(crate) fn record_cell_output_bytes(&self, bytes: u64) {
        let mut state = lock_or_recover(&self.state);
        state.code_mode.output_bytes_total =
            state.code_mode.output_bytes_total.saturating_add(bytes);
    }

    pub(crate) fn record_spill_to_store(&self) {
        let mut state = lock_or_recover(&self.state);
        state.code_mode.spill_to_store_count =
            state.code_mode.spill_to_store_count.saturating_add(1);
    }

    #[cfg(test)]
    pub(crate) fn record_spill_read(&self) {
        self.record_spill_reads(1);
    }

    pub(crate) fn record_spill_reads(&self, n: u64) {
        let clamped = n.min(10_000);
        if clamped == 0 {
            return;
        }
        let mut state = lock_or_recover(&self.state);
        state.code_mode.spill_reads_count =
            state.code_mode.spill_reads_count.saturating_add(clamped);
    }

    pub(crate) fn record_alias_rewrite(&self) {
        let mut state = lock_or_recover(&self.state);
        state.ergonomics.alias_rewrites = state.ergonomics.alias_rewrites.saturating_add(1);
    }

    pub(crate) fn record_bound_clamp(&self) {
        let mut state = lock_or_recover(&self.state);
        state.ergonomics.bound_clamps = state.ergonomics.bound_clamps.saturating_add(1);
    }

    pub(crate) fn record_occ_cache_hit(&self) {
        let mut state = lock_or_recover(&self.state);
        state.ergonomics.occ_cache_hits = state.ergonomics.occ_cache_hits.saturating_add(1);
    }

    pub(crate) fn record_occ_cache_miss(&self) {
        let mut state = lock_or_recover(&self.state);
        state.ergonomics.occ_cache_misses = state.ergonomics.occ_cache_misses.saturating_add(1);
    }

    pub(crate) fn record_shell_hint(&self) {
        let mut state = lock_or_recover(&self.state);
        state.ergonomics.shell_hints_emitted =
            state.ergonomics.shell_hints_emitted.saturating_add(1);
    }

    pub(crate) fn record_sandbox_tip(&self) {
        let mut state = lock_or_recover(&self.state);
        state.ergonomics.sandbox_tips_emitted =
            state.ergonomics.sandbox_tips_emitted.saturating_add(1);
    }

    pub(crate) fn record_dedent_edit_hit(&self) {
        let mut state = lock_or_recover(&self.state);
        state.ergonomics.dedent_edit_hits = state.ergonomics.dedent_edit_hits.saturating_add(1);
    }

    pub(crate) fn record_edit_not_found(&self) {
        let mut state = lock_or_recover(&self.state);
        state.ergonomics.edit_not_found_count =
            state.ergonomics.edit_not_found_count.saturating_add(1);
    }

    pub(crate) fn snapshot(&self) -> TelemetrySnapshot {
        let state = lock_or_recover(&self.state);
        state.snapshot(now_ms())
    }

    pub(crate) fn reset(&self) {
        let mut state = lock_or_recover(&self.state);
        *state = TelemetryState::new(now_ms());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_tracks_counters_derived_metrics_and_resets() {
        let t = Telemetry::new();
        t.record_cell_start();
        t.record_cell_start();
        t.record_cell_outcome(CellOutcome::Completed, true);
        t.record_cell_outcome(CellOutcome::Failed, false);
        t.record_cell_output_bytes(300);
        t.record_cell_output_bytes(500);
        t.record_spill_to_store();
        t.record_spill_read();
        t.record_dedent_edit_hit();
        t.record_edit_not_found();

        t.record_outer_tool("alice", "Exec", true, 10, None);
        t.record_outer_tool("alice", "Exec", false, 40, Some("timeout"));

        t.record_inner_op("alice", "Read", true, 5, None);
        t.record_inner_op("alice", "Edit", false, 20, Some("stale_hash"));
        t.record_inner_op("bob", "Edit", false, 30, Some("stale_hash"));
        t.record_inner_op("bob", "Write", false, 15, Some("permission_denied"));

        t.record_alias_rewrite();
        t.record_bound_clamp();
        t.record_occ_cache_hit();
        t.record_occ_cache_hit();
        t.record_occ_cache_hit();
        t.record_occ_cache_miss();
        t.record_shell_hint();
        t.record_sandbox_tip();

        let snap = t.snapshot();
        assert_eq!(snap.code_mode.cells_total, 2);
        assert_eq!(snap.code_mode.cells_completed, 1);
        assert_eq!(snap.code_mode.cells_failed, 1);
        assert_eq!(snap.code_mode.inner_ops_total, 4);
        assert_eq!(snap.code_mode.output_truncated_cells, 1);
        assert_eq!(snap.output_bytes_total, 800);
        assert!((snap.avg_output_bytes_per_cell - 400.0).abs() < f64::EPSILON);
        assert_eq!(snap.spill_to_store_count, 1);
        assert_eq!(snap.spill_reads_count, 1);
        assert_eq!(snap.dedent_edit_hits, 1);
        assert_eq!(snap.edit_not_found_count, 1);
        assert!((snap.avg_ops_per_cell - 2.0).abs() < f64::EPSILON);

        assert_eq!(snap.outer_tools["Exec"].calls, 2);
        assert_eq!(snap.outer_tools["Exec"].errors, 1);
        assert_eq!(snap.outer_tools["Exec"].total_duration_ms, 50);
        assert_eq!(snap.outer_tools["Exec"].max_duration_ms, 40);

        assert!((snap.overall_success_rate - (2.0 / 6.0)).abs() < 1e-9);
        assert!((snap.occ_hit_rate - 0.75).abs() < f64::EPSILON);

        let json = serde_json::to_value(&snap).unwrap();
        assert_eq!(json["output_bytes_total"], 800);
        assert_eq!(json["spill_to_store_count"], 1);
        assert_eq!(json["spill_reads_count"], 1);
        assert_eq!(json["dedent_edit_hits"], 1);
        assert_eq!(json["edit_not_found_count"], 1);

        t.reset();
        let after = t.snapshot();
        assert_eq!(after.code_mode.cells_total, 0);
        assert_eq!(after.output_bytes_total, 0);
        assert_eq!(after.avg_output_bytes_per_cell, 0.0);
        assert_eq!(after.spill_to_store_count, 0);
        assert_eq!(after.spill_reads_count, 0);
        assert_eq!(after.dedent_edit_hits, 0);
        assert_eq!(after.edit_not_found_count, 0);
    }

    #[test]
    fn recent_friction_is_bounded_to_cap() {
        let t = Telemetry::new();
        for i in 0..(RECENT_FRICTION_CAP + 25) {
            t.record_inner_op("p", "Read", false, i as u64, Some("io_error"));
        }
        let snap = t.snapshot();
        assert_eq!(snap.recent_friction.len(), RECENT_FRICTION_CAP);
        assert_eq!(snap.recent_friction.front().unwrap().duration_ms, 25);
        assert_eq!(
            snap.recent_friction.back().unwrap().duration_ms,
            (RECENT_FRICTION_CAP + 24) as u64
        );
    }
}
