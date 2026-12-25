//! Privacy-preserving in-memory telemetry for Reach MCP.
//!
//! Strictly excludes file paths, file contents, command text, stdout/stderr,
//! inputs, and credentials/tokens. Only aggregated counters and bounded
//! friction metadata (`ts_ms`, `principal`, `tool`, `code`, `duration_ms`) are kept.

use crate::util::{lock_or_recover, now_ms};
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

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
    pub dedent_edit_hits: u64,
    pub edit_not_found_count: u64,
    pub media_audio_emits: u64,
    pub transfer_downloads: u64,
    pub git_calls: u64,
    pub shell_compact_bytes_saved: u64,
    pub proc_cursor_gap_events: u64,
    pub progress_notifications_sent: u64,
    pub policy_hook_denials: u64,
}

#[derive(Default)]
struct AtomicCounters {
    // CodeMode counters (10)
    cells_total: AtomicU64,
    cells_completed: AtomicU64,
    cells_failed: AtomicU64,
    cells_yielded: AtomicU64,
    cells_cancelled: AtomicU64,
    inner_ops_total: AtomicU64,
    output_truncated_cells: AtomicU64,
    output_bytes_total: AtomicU64,
    spill_to_store_count: AtomicU64,
    spill_reads_count: AtomicU64,
    // Ergonomics counters (8)
    alias_rewrites: AtomicU64,
    bound_clamps: AtomicU64,
    occ_cache_hits: AtomicU64,
    occ_cache_misses: AtomicU64,
    shell_hints_emitted: AtomicU64,
    sandbox_tips_emitted: AtomicU64,
    dedent_edit_hits: AtomicU64,
    edit_not_found_count: AtomicU64,
    media_audio_emits: AtomicU64,
    transfer_downloads: AtomicU64,
    git_calls: AtomicU64,
    shell_compact_bytes_saved: AtomicU64,
    proc_cursor_gap_events: AtomicU64,
    progress_notifications_sent: AtomicU64,
    policy_hook_denials: AtomicU64,
}

impl AtomicCounters {
    fn snapshot(&self) -> (CodeModeStats, ErgonomicsStats) {
        let code_mode = CodeModeStats {
            cells_total: self.cells_total.load(Ordering::Relaxed),
            cells_completed: self.cells_completed.load(Ordering::Relaxed),
            cells_failed: self.cells_failed.load(Ordering::Relaxed),
            cells_yielded: self.cells_yielded.load(Ordering::Relaxed),
            cells_cancelled: self.cells_cancelled.load(Ordering::Relaxed),
            inner_ops_total: self.inner_ops_total.load(Ordering::Relaxed),
            output_truncated_cells: self.output_truncated_cells.load(Ordering::Relaxed),
            output_bytes_total: self.output_bytes_total.load(Ordering::Relaxed),
            spill_to_store_count: self.spill_to_store_count.load(Ordering::Relaxed),
            spill_reads_count: self.spill_reads_count.load(Ordering::Relaxed),
        };
        let ergonomics = ErgonomicsStats {
            alias_rewrites: self.alias_rewrites.load(Ordering::Relaxed),
            bound_clamps: self.bound_clamps.load(Ordering::Relaxed),
            occ_cache_hits: self.occ_cache_hits.load(Ordering::Relaxed),
            occ_cache_misses: self.occ_cache_misses.load(Ordering::Relaxed),
            shell_hints_emitted: self.shell_hints_emitted.load(Ordering::Relaxed),
            sandbox_tips_emitted: self.sandbox_tips_emitted.load(Ordering::Relaxed),
            dedent_edit_hits: self.dedent_edit_hits.load(Ordering::Relaxed),
            edit_not_found_count: self.edit_not_found_count.load(Ordering::Relaxed),
            media_audio_emits: self.media_audio_emits.load(Ordering::Relaxed),
            transfer_downloads: self.transfer_downloads.load(Ordering::Relaxed),
            git_calls: self.git_calls.load(Ordering::Relaxed),
            shell_compact_bytes_saved: self.shell_compact_bytes_saved.load(Ordering::Relaxed),
            proc_cursor_gap_events: self.proc_cursor_gap_events.load(Ordering::Relaxed),
            progress_notifications_sent: self.progress_notifications_sent.load(Ordering::Relaxed),
            policy_hook_denials: self.policy_hook_denials.load(Ordering::Relaxed),
        };
        (code_mode, ergonomics)
    }

    fn reset(&self) {
        self.cells_total.store(0, Ordering::Relaxed);
        self.cells_completed.store(0, Ordering::Relaxed);
        self.cells_failed.store(0, Ordering::Relaxed);
        self.cells_yielded.store(0, Ordering::Relaxed);
        self.cells_cancelled.store(0, Ordering::Relaxed);
        self.inner_ops_total.store(0, Ordering::Relaxed);
        self.output_truncated_cells.store(0, Ordering::Relaxed);
        self.output_bytes_total.store(0, Ordering::Relaxed);
        self.spill_to_store_count.store(0, Ordering::Relaxed);
        self.spill_reads_count.store(0, Ordering::Relaxed);
        self.alias_rewrites.store(0, Ordering::Relaxed);
        self.bound_clamps.store(0, Ordering::Relaxed);
        self.occ_cache_hits.store(0, Ordering::Relaxed);
        self.occ_cache_misses.store(0, Ordering::Relaxed);
        self.shell_hints_emitted.store(0, Ordering::Relaxed);
        self.sandbox_tips_emitted.store(0, Ordering::Relaxed);
        self.dedent_edit_hits.store(0, Ordering::Relaxed);
        self.edit_not_found_count.store(0, Ordering::Relaxed);
        self.media_audio_emits.store(0, Ordering::Relaxed);
        self.transfer_downloads.store(0, Ordering::Relaxed);
        self.git_calls.store(0, Ordering::Relaxed);
        self.shell_compact_bytes_saved.store(0, Ordering::Relaxed);
        self.proc_cursor_gap_events.store(0, Ordering::Relaxed);
        self.progress_notifications_sent.store(0, Ordering::Relaxed);
        self.policy_hook_denials.store(0, Ordering::Relaxed);
    }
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
    recent_friction: VecDeque<FrictionEvent>,
}

impl TelemetryState {
    fn new(started_at_ms: u64) -> Self {
        Self {
            started_at_ms,
            outer_tools: BTreeMap::new(),
            inner_ops: BTreeMap::new(),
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

    fn snapshot(
        &self,
        now: u64,
        code_mode: CodeModeStats,
        ergonomics: ErgonomicsStats,
    ) -> TelemetrySnapshot {
        let uptime_ms = now.saturating_sub(self.started_at_ms);

        let avg_ops_per_cell = if code_mode.cells_total > 0 {
            code_mode.inner_ops_total as f64 / code_mode.cells_total as f64
        } else {
            0.0
        };
        let avg_output_bytes_per_cell = if code_mode.cells_total > 0 {
            code_mode.output_bytes_total as f64 / code_mode.cells_total as f64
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

        let occ_total = ergonomics
            .occ_cache_hits
            .saturating_add(ergonomics.occ_cache_misses);
        let occ_hit_rate = if occ_total > 0 {
            ergonomics.occ_cache_hits as f64 / occ_total as f64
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

        let output_bytes_total = code_mode.output_bytes_total;
        let spill_to_store_count = code_mode.spill_to_store_count;
        let spill_reads_count = code_mode.spill_reads_count;
        let dedent_edit_hits = ergonomics.dedent_edit_hits;
        let edit_not_found_count = ergonomics.edit_not_found_count;

        TelemetrySnapshot {
            started_at_ms: self.started_at_ms,
            uptime_ms,
            outer_tools: self.outer_tools.clone(),
            inner_ops: self.inner_ops.clone(),
            code_mode,
            ergonomics,
            recent_friction: self.recent_friction.clone(),
            avg_ops_per_cell,
            output_bytes_total,
            avg_output_bytes_per_cell,
            spill_to_store_count,
            spill_reads_count,
            dedent_edit_hits,
            edit_not_found_count,
            overall_success_rate,
            occ_hit_rate,
            top_error_codes,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Telemetry {
    counters: Arc<AtomicCounters>,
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
            counters: Arc::new(AtomicCounters::default()),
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
        self.counters
            .inner_ops_total
            .fetch_add(1, Ordering::Relaxed);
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
        self.counters.cells_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_cell_outcome(&self, outcome: CellOutcome, output_truncated: bool) {
        match outcome {
            CellOutcome::Completed => {
                self.counters
                    .cells_completed
                    .fetch_add(1, Ordering::Relaxed);
            }
            CellOutcome::Failed => {
                self.counters.cells_failed.fetch_add(1, Ordering::Relaxed);
            }
            CellOutcome::Yielded => {
                self.counters.cells_yielded.fetch_add(1, Ordering::Relaxed);
            }
            CellOutcome::Cancelled => {
                self.counters
                    .cells_cancelled
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        if output_truncated {
            self.counters
                .output_truncated_cells
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_cell_output_bytes(&self, bytes: u64) {
        self.counters
            .output_bytes_total
            .fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn record_spill_to_store(&self) {
        self.counters
            .spill_to_store_count
            .fetch_add(1, Ordering::Relaxed);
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
        self.counters
            .spill_reads_count
            .fetch_add(clamped, Ordering::Relaxed);
    }

    pub(crate) fn record_alias_rewrite(&self) {
        self.counters.alias_rewrites.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_bound_clamp(&self) {
        self.counters.bound_clamps.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_occ_cache_hit(&self) {
        self.counters.occ_cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_occ_cache_miss(&self) {
        self.counters
            .occ_cache_misses
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_shell_hint(&self) {
        self.counters
            .shell_hints_emitted
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_sandbox_tip(&self) {
        self.counters
            .sandbox_tips_emitted
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_dedent_edit_hit(&self) {
        self.counters
            .dedent_edit_hits
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_edit_not_found(&self) {
        self.counters
            .edit_not_found_count
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_media_audio_emit(&self) {
        self.counters
            .media_audio_emits
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_transfer_download(&self) {
        self.counters
            .transfer_downloads
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_git_call(&self) {
        self.counters.git_calls.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_shell_compact_bytes_saved(&self, bytes: u64) {
        self.counters
            .shell_compact_bytes_saved
            .fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn record_proc_cursor_gap(&self) {
        self.counters
            .proc_cursor_gap_events
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_progress_notification(&self) {
        self.counters
            .progress_notifications_sent
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_policy_hook_denial(&self) {
        self.counters
            .policy_hook_denials
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> TelemetrySnapshot {
        let state = lock_or_recover(&self.state);
        let (code_mode, ergonomics) = self.counters.snapshot();
        state.snapshot(now_ms(), code_mode, ergonomics)
    }

    pub(crate) fn reset(&self) {
        let mut state = lock_or_recover(&self.state);
        self.counters.reset();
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
