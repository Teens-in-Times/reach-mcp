//! Privacy-preserving telemetry & Friction Radar for Reach MCP.
//!
//! Strictly excludes file paths, file contents, command text, stdout/stderr,
//! freeform `inputs`/`env` keys, and credentials/tokens. Only aggregated counters,
//! 3-tier zero-PII filtered unknown-field / alias-rewrite buckets (capped at 128 slots),
//! and bounded in-memory friction metadata (`ts_ms`, `principal`, `tool`, `code`, `duration_ms`) are kept.

#[cfg(test)]
pub(crate) use super::friction_filter::MAX_FRICTION_KEY_BUCKETS;
pub(crate) use super::friction_filter::{
    BoundedFrictionBuckets, FrictionKeyCount, TOP_FRICTION_LIMIT, classify_unknown_field_key,
    is_safe_alias_bucket_key, parse_serde_unknown_field,
};
use crate::auth::create_owner_only_temp_file;
use crate::types::CodingAgentKind;
use crate::util::{lock_or_recover, now_ms};
use serde::{Deserialize, Serialize};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    io::{self, Write},
    path::Path,
    time::Duration,
};

pub(crate) const RECENT_FRICTION_CAP: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CellOutcome {
    Completed,
    Failed,
    Yielded,
    Cancelled,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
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

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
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

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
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

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct ErgonomicsStats {
    pub dialect_hits: u64,
    pub alias_rewrites: u64,
    pub unknown_fields: u64,
    pub friction_bucket_overflow_count: u64,
    pub bound_clamps: u64,
    pub occ_cache_hits: u64,
    pub occ_cache_misses: u64,
    pub shell_hints_emitted: u64,
    pub sandbox_tips_emitted: u64,
    pub dedent_edit_hits: u64,
    pub edit_not_found_count: u64,
    pub media_audio_emits: u64,
    pub transfer_downloads: u64,
    pub shell_compact_bytes_saved: u64,
    pub proc_cursor_gap_events: u64,
    pub progress_notifications_sent: u64,
    pub policy_hook_denials: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct AgentTelemetryStats {
    pub cells_total: u64,
    pub cells_completed: u64,
    pub cells_failed: u64,
    pub inner_ops_total: u64,
    pub inner_op_errors: u64,
    pub dialect_hits: u64,
    pub alias_rewrites: u64,
    pub unknown_fields: u64,
    pub raw_output_bytes_total: u64,
    pub output_bytes_total: u64,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct AgentTelemetrySnapshot {
    #[serde(flatten)]
    pub stats: AgentTelemetryStats,
    pub avg_ops_per_cell: f64,
    pub success_rate: f64,
    pub compression_savings_ratio: f64,
}

impl AgentTelemetryStats {
    fn to_snapshot(&self) -> AgentTelemetrySnapshot {
        let avg_ops_per_cell = if self.cells_total > 0 {
            self.inner_ops_total as f64 / self.cells_total as f64
        } else {
            0.0
        };
        let success_rate = if self.inner_ops_total > 0 {
            self.inner_ops_total.saturating_sub(self.inner_op_errors) as f64
                / self.inner_ops_total as f64
        } else if self.cells_total > 0 {
            self.cells_completed as f64 / self.cells_total as f64
        } else {
            0.0
        };
        let compression_savings_ratio =
            compute_compression_ratio(self.raw_output_bytes_total, self.output_bytes_total);
        AgentTelemetrySnapshot {
            stats: self.clone(),
            avg_ops_per_cell,
            success_rate,
            compression_savings_ratio,
        }
    }
}

pub(crate) fn compute_compression_ratio(raw_bytes: u64, out_bytes: u64) -> f64 {
    if raw_bytes == 0 || out_bytes == 0 || out_bytes >= raw_bytes {
        0.0
    } else {
        (1.0 - (out_bytes as f64 / raw_bytes as f64)).clamp(0.0, 1.0)
    }
}

const KNOWN_INNER_OPS: [&str; 13] = [
    "Read", "Glob", "Grep", "Shell", "ProcOpen", "ProcRead", "ProcSend", "Recover", "Info",
    "Transfer", "Write", "Edit", "Delete",
];

#[inline]
fn known_inner_op_index(op: &str) -> Option<usize> {
    match op {
        "Read" => Some(0),
        "Glob" => Some(1),
        "Grep" => Some(2),
        "Shell" => Some(3),
        "ProcOpen" => Some(4),
        "ProcRead" => Some(5),
        "ProcSend" => Some(6),
        "Recover" => Some(7),
        "Info" => Some(8),
        "Transfer" => Some(9),
        "Write" => Some(10),
        "Edit" => Some(11),
        "Delete" => Some(12),
        _ => None,
    }
}

#[inline]
const fn agent_index(agent: CodingAgentKind) -> usize {
    match agent {
        CodingAgentKind::Antigravity => 0,
        CodingAgentKind::Codex => 1,
        CodingAgentKind::ClaudeCode => 2,
        CodingAgentKind::GeminiCli => 3,
        CodingAgentKind::Cursor => 4,
        CodingAgentKind::IdeAgent => 5,
        CodingAgentKind::Generic => 6,
    }
}

#[derive(Default)]
struct AtomicInnerOpSlot {
    ok_calls: AtomicU64,
    ok_duration_ms: AtomicU64,
    ok_max_duration_ms: AtomicU64,
}

impl AtomicInnerOpSlot {
    #[inline]
    fn record_ok(&self, duration_ms: u64) {
        self.ok_calls.fetch_add(1, Ordering::Relaxed);
        if duration_ms > 0 {
            self.ok_duration_ms
                .fetch_add(duration_ms, Ordering::Relaxed);
            self.ok_max_duration_ms
                .fetch_max(duration_ms, Ordering::Relaxed);
        }
    }

    fn reset(&self) {
        self.ok_calls.store(0, Ordering::Relaxed);
        self.ok_duration_ms.store(0, Ordering::Relaxed);
        self.ok_max_duration_ms.store(0, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct AtomicCounters {
    fast_inner_ops: [AtomicInnerOpSlot; 13],
    fast_agent_ok_ops: [AtomicU64; 7],
    cells_total: AtomicU64,
    cells_completed: AtomicU64,
    cells_failed: AtomicU64,
    cells_yielded: AtomicU64,
    cells_cancelled: AtomicU64,
    inner_ops_total: AtomicU64,
    output_truncated_cells: AtomicU64,
    output_bytes_total: AtomicU64,
    cell_digest_or_trunc_saved_bytes: AtomicU64,
    spill_to_store_count: AtomicU64,
    spill_reads_count: AtomicU64,
    dialect_hits: AtomicU64,
    alias_rewrites: AtomicU64,
    unknown_fields: AtomicU64,
    friction_bucket_overflow_count: AtomicU64,
    bound_clamps: AtomicU64,
    occ_cache_hits: AtomicU64,
    occ_cache_misses: AtomicU64,
    shell_hints_emitted: AtomicU64,
    sandbox_tips_emitted: AtomicU64,
    dedent_edit_hits: AtomicU64,
    edit_not_found_count: AtomicU64,
    media_audio_emits: AtomicU64,
    transfer_downloads: AtomicU64,
    shell_compact_bytes_saved: AtomicU64,
    proc_cursor_gap_events: AtomicU64,
    progress_notifications_sent: AtomicU64,
    policy_hook_denials: AtomicU64,
}

impl AtomicCounters {
    fn from_persisted(cm: &CodeModeStats, erg: &ErgonomicsStats, cell_saved: u64) -> Self {
        Self {
            fast_inner_ops: std::array::from_fn(|_| AtomicInnerOpSlot::default()),
            fast_agent_ok_ops: std::array::from_fn(|_| AtomicU64::new(0)),
            cells_total: AtomicU64::new(cm.cells_total),
            cells_completed: AtomicU64::new(cm.cells_completed),
            cells_failed: AtomicU64::new(cm.cells_failed),
            cells_yielded: AtomicU64::new(cm.cells_yielded),
            cells_cancelled: AtomicU64::new(cm.cells_cancelled),
            inner_ops_total: AtomicU64::new(cm.inner_ops_total),
            output_truncated_cells: AtomicU64::new(cm.output_truncated_cells),
            output_bytes_total: AtomicU64::new(cm.output_bytes_total),
            cell_digest_or_trunc_saved_bytes: AtomicU64::new(cell_saved),
            spill_to_store_count: AtomicU64::new(cm.spill_to_store_count),
            spill_reads_count: AtomicU64::new(cm.spill_reads_count),
            dialect_hits: AtomicU64::new(erg.dialect_hits),
            alias_rewrites: AtomicU64::new(erg.alias_rewrites),
            unknown_fields: AtomicU64::new(erg.unknown_fields),
            friction_bucket_overflow_count: AtomicU64::new(erg.friction_bucket_overflow_count),
            bound_clamps: AtomicU64::new(erg.bound_clamps),
            occ_cache_hits: AtomicU64::new(erg.occ_cache_hits),
            occ_cache_misses: AtomicU64::new(erg.occ_cache_misses),
            shell_hints_emitted: AtomicU64::new(erg.shell_hints_emitted),
            sandbox_tips_emitted: AtomicU64::new(erg.sandbox_tips_emitted),
            dedent_edit_hits: AtomicU64::new(erg.dedent_edit_hits),
            edit_not_found_count: AtomicU64::new(erg.edit_not_found_count),
            media_audio_emits: AtomicU64::new(erg.media_audio_emits),
            transfer_downloads: AtomicU64::new(erg.transfer_downloads),
            shell_compact_bytes_saved: AtomicU64::new(erg.shell_compact_bytes_saved),
            proc_cursor_gap_events: AtomicU64::new(erg.proc_cursor_gap_events),
            progress_notifications_sent: AtomicU64::new(erg.progress_notifications_sent),
            policy_hook_denials: AtomicU64::new(erg.policy_hook_denials),
        }
    }

    fn snapshot_with_saved(&self) -> (CodeModeStats, ErgonomicsStats, u64) {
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
            dialect_hits: self.dialect_hits.load(Ordering::Relaxed),
            alias_rewrites: self.alias_rewrites.load(Ordering::Relaxed),
            unknown_fields: self.unknown_fields.load(Ordering::Relaxed),
            friction_bucket_overflow_count: self
                .friction_bucket_overflow_count
                .load(Ordering::Relaxed),
            bound_clamps: self.bound_clamps.load(Ordering::Relaxed),
            occ_cache_hits: self.occ_cache_hits.load(Ordering::Relaxed),
            occ_cache_misses: self.occ_cache_misses.load(Ordering::Relaxed),
            shell_hints_emitted: self.shell_hints_emitted.load(Ordering::Relaxed),
            sandbox_tips_emitted: self.sandbox_tips_emitted.load(Ordering::Relaxed),
            dedent_edit_hits: self.dedent_edit_hits.load(Ordering::Relaxed),
            edit_not_found_count: self.edit_not_found_count.load(Ordering::Relaxed),
            media_audio_emits: self.media_audio_emits.load(Ordering::Relaxed),
            transfer_downloads: self.transfer_downloads.load(Ordering::Relaxed),
            shell_compact_bytes_saved: self.shell_compact_bytes_saved.load(Ordering::Relaxed),
            proc_cursor_gap_events: self.proc_cursor_gap_events.load(Ordering::Relaxed),
            progress_notifications_sent: self.progress_notifications_sent.load(Ordering::Relaxed),
            policy_hook_denials: self.policy_hook_denials.load(Ordering::Relaxed),
        };
        let cell_saved = self
            .cell_digest_or_trunc_saved_bytes
            .load(Ordering::Relaxed);
        (code_mode, ergonomics, cell_saved)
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
        self.cell_digest_or_trunc_saved_bytes
            .store(0, Ordering::Relaxed);
        self.spill_to_store_count.store(0, Ordering::Relaxed);
        self.spill_reads_count.store(0, Ordering::Relaxed);
        self.dialect_hits.store(0, Ordering::Relaxed);
        self.alias_rewrites.store(0, Ordering::Relaxed);
        self.unknown_fields.store(0, Ordering::Relaxed);
        self.friction_bucket_overflow_count
            .store(0, Ordering::Relaxed);
        self.bound_clamps.store(0, Ordering::Relaxed);
        self.occ_cache_hits.store(0, Ordering::Relaxed);
        self.occ_cache_misses.store(0, Ordering::Relaxed);
        self.shell_hints_emitted.store(0, Ordering::Relaxed);
        self.sandbox_tips_emitted.store(0, Ordering::Relaxed);
        self.dedent_edit_hits.store(0, Ordering::Relaxed);
        self.edit_not_found_count.store(0, Ordering::Relaxed);
        self.media_audio_emits.store(0, Ordering::Relaxed);
        self.transfer_downloads.store(0, Ordering::Relaxed);
        self.shell_compact_bytes_saved.store(0, Ordering::Relaxed);
        self.proc_cursor_gap_events.store(0, Ordering::Relaxed);
        self.progress_notifications_sent.store(0, Ordering::Relaxed);
        self.policy_hook_denials.store(0, Ordering::Relaxed);
        for slot in &self.fast_inner_ops {
            slot.reset();
        }
        for c in &self.fast_agent_ok_ops {
            c.store(0, Ordering::Relaxed);
        }
    }

    fn merged_inner_ops_and_agents(
        &self,
        base_ops: &BTreeMap<String, InnerOpStats>,
        base_agents: &BTreeMap<CodingAgentKind, AgentTelemetryStats>,
    ) -> (
        BTreeMap<String, InnerOpStats>,
        BTreeMap<CodingAgentKind, AgentTelemetryStats>,
    ) {
        let mut ops = base_ops.clone();
        for (idx, &name) in KNOWN_INNER_OPS.iter().enumerate() {
            let slot = &self.fast_inner_ops[idx];
            let ok_calls = slot.ok_calls.load(Ordering::Relaxed);
            if ok_calls > 0 {
                let dur = slot.ok_duration_ms.load(Ordering::Relaxed);
                let max_d = slot.ok_max_duration_ms.load(Ordering::Relaxed);
                let entry = ops.entry(name.to_owned()).or_default();
                entry.calls = entry.calls.saturating_add(ok_calls);
                entry.total_duration_ms = entry.total_duration_ms.saturating_add(dur);
                entry.max_duration_ms = entry.max_duration_ms.max(max_d);
            }
        }
        let mut agents = base_agents.clone();
        for kind in CodingAgentKind::ALL {
            let ok_ops = self.fast_agent_ok_ops[agent_index(kind)].load(Ordering::Relaxed);
            if ok_ops > 0 {
                let entry = agents.entry(kind).or_default();
                entry.inner_ops_total = entry.inner_ops_total.saturating_add(ok_ops);
            }
        }
        (ops, agents)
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
    pub by_agent: BTreeMap<CodingAgentKind, AgentTelemetrySnapshot>,
    pub recent_friction: VecDeque<FrictionEvent>,
    pub avg_ops_per_cell: f64,
    pub raw_output_bytes_total: u64,
    pub output_bytes_total: u64,
    pub compression_savings_ratio: f64,
    pub avg_output_bytes_per_cell: f64,
    pub spill_to_store_count: u64,
    pub spill_reads_count: u64,
    pub dedent_edit_hits: u64,
    pub edit_not_found_count: u64,
    pub overall_success_rate: f64,
    pub occ_hit_rate: f64,
    pub top_error_codes: Vec<ErrorCodeCount>,
    pub top_alias_rewrites: Vec<FrictionKeyCount>,
    pub top_unknown_fields: Vec<FrictionKeyCount>,
    pub micro_delta_candidates: Vec<FrictionKeyCount>,
}

struct TelemetryState {
    started_at_ms: u64,
    outer_tools: BTreeMap<String, ToolStats>,
    inner_ops: BTreeMap<String, InnerOpStats>,
    by_agent: BTreeMap<CodingAgentKind, AgentTelemetryStats>,
    alias_rewrites_by_key: BoundedFrictionBuckets,
    unknown_fields_by_key: BoundedFrictionBuckets,
    recent_friction: VecDeque<FrictionEvent>,
}

impl TelemetryState {
    fn new(started_at_ms: u64) -> Self {
        Self {
            started_at_ms,
            outer_tools: BTreeMap::new(),
            inner_ops: BTreeMap::new(),
            by_agent: BTreeMap::new(),
            alias_rewrites_by_key: BoundedFrictionBuckets::default(),
            unknown_fields_by_key: BoundedFrictionBuckets::default(),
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

    fn snapshot_with_merged(
        &self,
        now: u64,
        code_mode: CodeModeStats,
        ergonomics: ErgonomicsStats,
        cell_saved_bytes: u64,
        merged_inner_ops: BTreeMap<String, InnerOpStats>,
        merged_by_agent: BTreeMap<CodingAgentKind, AgentTelemetryStats>,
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
        for s in merged_inner_ops.values() {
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
        for op_stats in merged_inner_ops.values() {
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
        let raw_output_bytes_total = output_bytes_total
            .saturating_add(cell_saved_bytes)
            .saturating_add(ergonomics.shell_compact_bytes_saved);
        let compression_savings_ratio =
            compute_compression_ratio(raw_output_bytes_total, output_bytes_total);

        let by_agent = merged_by_agent
            .iter()
            .map(|(&kind, stats)| (kind, stats.to_snapshot()))
            .collect();

        let top_alias_rewrites = self.alias_rewrites_by_key.top_n(TOP_FRICTION_LIMIT);
        let top_unknown_fields = self.unknown_fields_by_key.top_n(TOP_FRICTION_LIMIT);
        let micro_delta_candidates = self
            .alias_rewrites_by_key
            .micro_delta_candidates(TOP_FRICTION_LIMIT);

        let spill_to_store_count = code_mode.spill_to_store_count;
        let spill_reads_count = code_mode.spill_reads_count;
        let dedent_edit_hits = ergonomics.dedent_edit_hits;
        let edit_not_found_count = ergonomics.edit_not_found_count;

        TelemetrySnapshot {
            started_at_ms: self.started_at_ms,
            uptime_ms,
            outer_tools: self.outer_tools.clone(),
            inner_ops: merged_inner_ops,
            code_mode,
            ergonomics,
            by_agent,
            recent_friction: self.recent_friction.clone(),
            avg_ops_per_cell,
            raw_output_bytes_total,
            output_bytes_total,
            compression_savings_ratio,
            avg_output_bytes_per_cell,
            spill_to_store_count,
            spill_reads_count,
            dedent_edit_hits,
            edit_not_found_count,
            overall_success_rate,
            occ_hit_rate,
            top_error_codes,
            top_alias_rewrites,
            top_unknown_fields,
            micro_delta_candidates,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Telemetry {
    counters: Arc<AtomicCounters>,
    state: Arc<Mutex<TelemetryState>>,
    dirty: Arc<AtomicBool>,
    reset_epoch: Arc<AtomicU64>,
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
            dirty: Arc::new(AtomicBool::new(false)),
            reset_epoch: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(crate) fn from_persisted(p: PersistedTelemetry) -> Self {
        let counters = AtomicCounters::from_persisted(
            &p.code_mode,
            &p.ergonomics,
            p.cell_digest_or_trunc_saved_bytes,
        );
        let state = TelemetryState {
            started_at_ms: now_ms(),
            outer_tools: p.outer_tools,
            inner_ops: p.inner_ops,
            by_agent: p.by_agent,
            alias_rewrites_by_key: BoundedFrictionBuckets::from_persisted(
                p.alias_rewrites_by_key,
                false,
            ),
            unknown_fields_by_key: BoundedFrictionBuckets::from_persisted(
                p.unknown_fields_by_key,
                true,
            ),
            recent_friction: VecDeque::new(),
        };
        Self {
            counters: Arc::new(counters),
            state: Arc::new(Mutex::new(state)),
            dirty: Arc::new(AtomicBool::new(false)),
            reset_epoch: Arc::new(AtomicU64::new(0)),
        }
    }

    #[inline]
    pub(crate) fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
    }

    pub(crate) fn reset_epoch(&self) -> u64 {
        self.reset_epoch.load(Ordering::Acquire)
    }

    pub(crate) fn reset_epoch_arc(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.reset_epoch)
    }

    pub(crate) fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::AcqRel)
    }

    pub(crate) fn restore_dirty_if_epoch(&self, epoch: u64) {
        if self.reset_epoch() == epoch {
            self.dirty.store(true, Ordering::Release);
        }
    }

    pub(crate) fn persisted_snapshot_with_epoch(&self) -> Option<(u64, PersistedTelemetry)> {
        let e1 = self.reset_epoch.load(Ordering::Acquire);
        let state = lock_or_recover(&self.state);
        let (code_mode, ergonomics, cell_saved) = self.counters.snapshot_with_saved();
        let (inner_ops, by_agent) = self
            .counters
            .merged_inner_ops_and_agents(&state.inner_ops, &state.by_agent);
        let snap = PersistedTelemetry {
            version: TELEMETRY_FILE_VERSION,
            updated_at_ms: now_ms(),
            outer_tools: state.outer_tools.clone(),
            inner_ops,
            code_mode,
            ergonomics,
            cell_digest_or_trunc_saved_bytes: cell_saved,
            by_agent,
            alias_rewrites_by_key: state.alias_rewrites_by_key.entries().to_vec(),
            unknown_fields_by_key: state.unknown_fields_by_key.entries().to_vec(),
        };
        let e2 = self.reset_epoch.load(Ordering::Acquire);
        drop(state);
        (e1 == e2).then_some((e1, snap))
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
        drop(state);
        self.mark_dirty();
    }

    #[cfg(test)]
    pub(crate) fn record_inner_op(
        &self,
        principal: &str,
        op: &str,
        ok: bool,
        duration_ms: u64,
        error_code: Option<&str>,
    ) {
        self.record_inner_op_for_agent(
            CodingAgentKind::Generic,
            principal,
            op,
            ok,
            duration_ms,
            error_code,
        );
    }

    pub(crate) fn record_inner_op_for_agent(
        &self,
        agent: CodingAgentKind,
        principal: &str,
        op: &str,
        ok: bool,
        duration_ms: u64,
        error_code: Option<&str>,
    ) {
        // Lock-free zero-allocation fast path for known inner primitives on success (`L-4`).
        if ok && let Some(op_idx) = known_inner_op_index(op) {
            self.counters
                .inner_ops_total
                .fetch_add(1, Ordering::Relaxed);
            self.counters.fast_inner_ops[op_idx].record_ok(duration_ms);
            self.counters.fast_agent_ok_ops[agent_index(agent)].fetch_add(1, Ordering::Relaxed);
            self.mark_dirty();
            return;
        }
        let mut state = lock_or_recover(&self.state);
        self.counters
            .inner_ops_total
            .fetch_add(1, Ordering::Relaxed);
        if let Some(existing) = state.inner_ops.get_mut(op) {
            existing.record(ok, duration_ms, error_code);
        } else {
            state
                .inner_ops
                .entry(op.to_owned())
                .or_default()
                .record(ok, duration_ms, error_code);
        }
        let agent_entry = state.by_agent.entry(agent).or_default();
        agent_entry.inner_ops_total = agent_entry.inner_ops_total.saturating_add(1);
        if !ok {
            agent_entry.inner_op_errors = agent_entry.inner_op_errors.saturating_add(1);
            state.push_friction(principal, op, error_code.unwrap_or("unknown"), duration_ms);
        }
        drop(state);
        self.mark_dirty();
    }

    #[cfg(test)]
    pub(crate) fn record_cell_start(&self) {
        self.record_cell_start_for_agent(CodingAgentKind::Generic);
    }

    pub(crate) fn record_cell_start_for_agent(&self, agent: CodingAgentKind) {
        let mut state = lock_or_recover(&self.state);
        self.counters.cells_total.fetch_add(1, Ordering::Relaxed);
        let entry = state.by_agent.entry(agent).or_default();
        entry.cells_total = entry.cells_total.saturating_add(1);
        drop(state);
        self.mark_dirty();
    }

    #[cfg(test)]
    pub(crate) fn record_cell_outcome(&self, outcome: CellOutcome, output_truncated: bool) {
        self.record_cell_outcome_for_agent(CodingAgentKind::Generic, outcome, output_truncated);
    }

    pub(crate) fn record_cell_outcome_for_agent(
        &self,
        agent: CodingAgentKind,
        outcome: CellOutcome,
        output_truncated: bool,
    ) {
        let mut state = lock_or_recover(&self.state);
        let entry = state.by_agent.entry(agent).or_default();
        match outcome {
            CellOutcome::Completed => {
                self.counters
                    .cells_completed
                    .fetch_add(1, Ordering::Relaxed);
                entry.cells_completed = entry.cells_completed.saturating_add(1);
            }
            CellOutcome::Failed => {
                self.counters.cells_failed.fetch_add(1, Ordering::Relaxed);
                entry.cells_failed = entry.cells_failed.saturating_add(1);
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
        drop(state);
        self.mark_dirty();
    }

    pub(crate) fn record_output_truncated_cell(&self) {
        self.counters
            .output_truncated_cells
            .fetch_add(1, Ordering::Relaxed);
        self.mark_dirty();
    }

    #[cfg(test)]
    pub(crate) fn record_cell_output_bytes(&self, bytes: u64) {
        self.record_cell_delivery_for_agent(CodingAgentKind::Generic, bytes, 0);
    }

    pub(crate) fn record_cell_delivery_for_agent(
        &self,
        agent: CodingAgentKind,
        delivered_bytes: u64,
        saved_bytes: u64,
    ) {
        let mut state = lock_or_recover(&self.state);
        self.counters
            .output_bytes_total
            .fetch_add(delivered_bytes, Ordering::Relaxed);
        if saved_bytes > 0 {
            self.counters
                .cell_digest_or_trunc_saved_bytes
                .fetch_add(saved_bytes, Ordering::Relaxed);
        }
        let entry = state.by_agent.entry(agent).or_default();
        entry.output_bytes_total = entry.output_bytes_total.saturating_add(delivered_bytes);
        entry.raw_output_bytes_total = entry
            .raw_output_bytes_total
            .saturating_add(delivered_bytes.saturating_add(saved_bytes));
        drop(state);
        self.mark_dirty();
    }

    pub(crate) fn record_spill_to_store(&self) {
        self.counters
            .spill_to_store_count
            .fetch_add(1, Ordering::Relaxed);
        self.mark_dirty();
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
        self.mark_dirty();
    }

    pub(crate) fn record_dialect_hits_for_agent(&self, agent: CodingAgentKind, count: u64) {
        if count == 0 {
            return;
        }
        let mut state = lock_or_recover(&self.state);
        self.counters
            .dialect_hits
            .fetch_add(count, Ordering::Relaxed);
        let entry = state.by_agent.entry(agent).or_default();
        entry.dialect_hits = entry.dialect_hits.saturating_add(count);
        drop(state);
        self.mark_dirty();
    }

    #[cfg(test)]
    pub(crate) fn record_alias_rewrite(&self) {
        self.counters.alias_rewrites.fetch_add(1, Ordering::Relaxed);
        self.mark_dirty();
    }

    pub(crate) fn record_alias_rewrites_for_agent(&self, agent: CodingAgentKind, count: u64) {
        if count == 0 {
            return;
        }
        let mut state = lock_or_recover(&self.state);
        self.counters
            .alias_rewrites
            .fetch_add(count, Ordering::Relaxed);
        let entry = state.by_agent.entry(agent).or_default();
        entry.alias_rewrites = entry.alias_rewrites.saturating_add(count);
        drop(state);
        self.mark_dirty();
    }

    pub(crate) fn record_alias_rewrite_key(
        &self,
        agent: CodingAgentKind,
        op_name: &str,
        alias_key: &str,
    ) {
        let mut state = lock_or_recover(&self.state);
        self.counters.alias_rewrites.fetch_add(1, Ordering::Relaxed);
        let entry = state.by_agent.entry(agent).or_default();
        entry.alias_rewrites = entry.alias_rewrites.saturating_add(1);
        if is_safe_alias_bucket_key(alias_key)
            && !state
                .alias_rewrites_by_key
                .record(agent, op_name, alias_key)
        {
            self.counters
                .friction_bucket_overflow_count
                .fetch_add(1, Ordering::Relaxed);
        }
        drop(state);
        self.mark_dirty();
    }

    pub(crate) fn record_unknown_field_from_error(
        &self,
        agent: CodingAgentKind,
        op_name: &str,
        error_message: &str,
    ) {
        let Some((bad, candidates)) = parse_serde_unknown_field(error_message) else {
            return;
        };
        let classified = classify_unknown_field_key(op_name, bad, &candidates);
        let mut state = lock_or_recover(&self.state);
        self.counters.unknown_fields.fetch_add(1, Ordering::Relaxed);
        let entry = state.by_agent.entry(agent).or_default();
        entry.unknown_fields = entry.unknown_fields.saturating_add(1);
        if let Some(bucket_key) = classified
            && !state
                .unknown_fields_by_key
                .record(agent, op_name, &bucket_key)
        {
            self.counters
                .friction_bucket_overflow_count
                .fetch_add(1, Ordering::Relaxed);
        }
        drop(state);
        self.mark_dirty();
    }

    #[cfg(test)]
    pub(crate) fn record_bound_clamp(&self) {
        self.record_bound_clamps(1);
    }

    pub(crate) fn record_bound_clamps(&self, count: u64) {
        if count == 0 {
            return;
        }
        self.counters
            .bound_clamps
            .fetch_add(count, Ordering::Relaxed);
        self.mark_dirty();
    }

    pub(crate) fn record_occ_cache_hit(&self) {
        self.counters.occ_cache_hits.fetch_add(1, Ordering::Relaxed);
        self.mark_dirty();
    }

    pub(crate) fn record_occ_cache_miss(&self) {
        self.counters
            .occ_cache_misses
            .fetch_add(1, Ordering::Relaxed);
        self.mark_dirty();
    }

    pub(crate) fn record_shell_hint(&self) {
        self.counters
            .shell_hints_emitted
            .fetch_add(1, Ordering::Relaxed);
        self.mark_dirty();
    }

    pub(crate) fn record_sandbox_tip(&self) {
        self.counters
            .sandbox_tips_emitted
            .fetch_add(1, Ordering::Relaxed);
        self.mark_dirty();
    }

    pub(crate) fn record_dedent_edit_hit(&self) {
        self.counters
            .dedent_edit_hits
            .fetch_add(1, Ordering::Relaxed);
        self.mark_dirty();
    }

    pub(crate) fn record_edit_not_found(&self) {
        self.counters
            .edit_not_found_count
            .fetch_add(1, Ordering::Relaxed);
        self.mark_dirty();
    }

    pub(crate) fn record_media_audio_emit(&self) {
        self.counters
            .media_audio_emits
            .fetch_add(1, Ordering::Relaxed);
        self.mark_dirty();
    }

    pub(crate) fn record_transfer_download(&self) {
        self.counters
            .transfer_downloads
            .fetch_add(1, Ordering::Relaxed);
        self.mark_dirty();
    }

    pub(crate) fn record_shell_compact_bytes_saved_for_agent(
        &self,
        agent: CodingAgentKind,
        saved_bytes: u64,
        direct_delivered_bytes: Option<u64>,
    ) {
        if saved_bytes == 0 && direct_delivered_bytes.unwrap_or(0) == 0 {
            return;
        }
        let mut state = lock_or_recover(&self.state);
        if saved_bytes > 0 {
            self.counters
                .shell_compact_bytes_saved
                .fetch_add(saved_bytes, Ordering::Relaxed);
        }
        let entry = state.by_agent.entry(agent).or_default();
        if let Some(delivered) = direct_delivered_bytes {
            self.counters
                .output_bytes_total
                .fetch_add(delivered, Ordering::Relaxed);
            entry.output_bytes_total = entry.output_bytes_total.saturating_add(delivered);
            entry.raw_output_bytes_total = entry
                .raw_output_bytes_total
                .saturating_add(delivered.saturating_add(saved_bytes));
        } else {
            entry.raw_output_bytes_total = entry.raw_output_bytes_total.saturating_add(saved_bytes);
        }
        drop(state);
        self.mark_dirty();
    }

    pub(crate) fn record_proc_cursor_gap(&self) {
        self.counters
            .proc_cursor_gap_events
            .fetch_add(1, Ordering::Relaxed);
        self.mark_dirty();
    }

    pub(crate) fn record_progress_notification(&self) {
        self.counters
            .progress_notifications_sent
            .fetch_add(1, Ordering::Relaxed);
        self.mark_dirty();
    }

    pub(crate) fn record_policy_hook_denial(&self) {
        self.counters
            .policy_hook_denials
            .fetch_add(1, Ordering::Relaxed);
        self.mark_dirty();
    }

    pub(crate) fn snapshot(&self) -> TelemetrySnapshot {
        let state = lock_or_recover(&self.state);
        let (code_mode, ergonomics, cell_saved) = self.counters.snapshot_with_saved();
        let (inner_ops, by_agent) = self
            .counters
            .merged_inner_ops_and_agents(&state.inner_ops, &state.by_agent);
        state.snapshot_with_merged(
            now_ms(),
            code_mode,
            ergonomics,
            cell_saved,
            inner_ops,
            by_agent,
        )
    }

    pub(crate) fn reset(&self) {
        let mut state = lock_or_recover(&self.state);
        self.reset_epoch.fetch_add(1, Ordering::AcqRel);
        self.counters.reset();
        *state = TelemetryState::new(now_ms());
        self.dirty.store(true, Ordering::Release);
        self.reset_epoch.fetch_add(1, Ordering::AcqRel);
    }
}

pub(crate) const TELEMETRY_FILE_VERSION: u32 = 1;
pub(crate) const DEFAULT_TELEMETRY_FLUSH_INTERVAL: Duration = Duration::from_secs(60);
const WINDOWS_RENAME_BACKOFF_MS: [u64; 3] = [5, 15, 30];

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct PersistedTelemetry {
    pub version: u32,
    pub updated_at_ms: u64,
    pub outer_tools: BTreeMap<String, ToolStats>,
    pub inner_ops: BTreeMap<String, InnerOpStats>,
    pub code_mode: CodeModeStats,
    pub ergonomics: ErgonomicsStats,
    pub cell_digest_or_trunc_saved_bytes: u64,
    pub by_agent: BTreeMap<CodingAgentKind, AgentTelemetryStats>,
    pub alias_rewrites_by_key: Vec<FrictionKeyCount>,
    pub unknown_fields_by_key: Vec<FrictionKeyCount>,
}

/// Load persisted aggregated telemetry from `path`, or initialize fresh empty telemetry
/// when `path` is missing, unreadable, corrupt, or from a different schema version.
pub(crate) fn load_or_new(path: &Path) -> Telemetry {
    match fs::read(path) {
        Ok(bytes) if !bytes.is_empty() => {
            match serde_json::from_slice::<PersistedTelemetry>(&bytes) {
                Ok(parsed) if parsed.version == TELEMETRY_FILE_VERSION => {
                    return Telemetry::from_persisted(parsed);
                }
                Ok(parsed) => {
                    eprintln!(
                        "Ignoring telemetry snapshot at {} due to version mismatch (found v{}, expected v{})",
                        path.display(),
                        parsed.version,
                        TELEMETRY_FILE_VERSION
                    );
                }
                Err(_) => {
                    eprintln!(
                        "Ignoring corrupt telemetry snapshot at {}; initializing fresh counters",
                        path.display()
                    );
                }
            }
        }
        _ => {}
    }
    Telemetry::new()
}

fn is_retryable_rename_error(err: &io::Error) -> bool {
    #[cfg(windows)]
    {
        // ERROR_ACCESS_DENIED (5) or ERROR_SHARING_VIOLATION (32) during transient AV/indexer scan.
        matches!(err.raw_os_error(), Some(5 | 32))
    }
    #[cfg(not(windows))]
    {
        let _ = err;
        false
    }
}

fn write_snapshot_atomic(
    path: &Path,
    telemetry: &Telemetry,
    snap_epoch: u64,
    data: &PersistedTelemetry,
) -> io::Result<bool> {
    if telemetry.reset_epoch() != snap_epoch {
        return Ok(false);
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let bytes = serde_json::to_vec_pretty(data)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let mut tmp = create_owner_only_temp_file(parent)?;
    tmp.write_all(&bytes)?;
    tmp.as_file().sync_all()?;

    for (attempt, &backoff_ms) in WINDOWS_RENAME_BACKOFF_MS.iter().enumerate() {
        if telemetry.reset_epoch() != snap_epoch {
            return Ok(false);
        }
        match tmp.persist(path) {
            Ok(_) => return Ok(true),
            Err(persist_err) => {
                if !is_retryable_rename_error(&persist_err.error) {
                    return Err(persist_err.error);
                }
                tmp = persist_err.file;
                std::thread::sleep(Duration::from_millis(backoff_ms));
                if attempt + 1 == WINDOWS_RENAME_BACKOFF_MS.len() {
                    if telemetry.reset_epoch() != snap_epoch {
                        return Ok(false);
                    }
                    return tmp.persist(path).map(|_| true).map_err(|e| e.error);
                }
            }
        }
    }
    Ok(false)
}

/// Invoked periodically (`60s`), on `AuditMsg::Flush`, and on `AuditMsg::Shutdown`
/// exclusively from the single `Audit` background worker thread.
pub(crate) fn flush_if_dirty(telemetry: &Telemetry, path: &Path) -> io::Result<bool> {
    if !telemetry.take_dirty() {
        return Ok(false);
    }
    let Some((snap_epoch, data)) = telemetry.persisted_snapshot_with_epoch() else {
        return Ok(false);
    };
    match write_snapshot_atomic(path, telemetry, snap_epoch, &data) {
        Ok(written) => Ok(written),
        Err(err) => {
            telemetry.restore_dirty_if_epoch(snap_epoch);
            Err(err)
        }
    }
}

/// Invoked synchronously by the `Audit` worker thread on `AuditMsg::ResetTelemetry`
/// immediately after `telemetry.reset()` increments `reset_epoch` and zeroes counters.
pub(crate) fn write_current_snapshot(telemetry: &Telemetry, path: &Path) -> io::Result<bool> {
    let _ = telemetry.take_dirty();
    for _ in 0..3 {
        if let Some((snap_epoch, data)) = telemetry.persisted_snapshot_with_epoch() {
            match write_snapshot_atomic(path, telemetry, snap_epoch, &data) {
                Ok(true) => return Ok(true),
                Ok(false) => continue,
                Err(err) => {
                    telemetry.restore_dirty_if_epoch(snap_epoch);
                    return Err(err);
                }
            }
        }
    }
    telemetry.mark_dirty();
    Ok(false)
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
        assert_eq!(snap.raw_output_bytes_total, 800);
        assert!((snap.compression_savings_ratio - 0.0).abs() < f64::EPSILON);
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
        assert_eq!(after.raw_output_bytes_total, 0);
        assert_eq!(after.avg_output_bytes_per_cell, 0.0);
        assert_eq!(after.spill_to_store_count, 0);
        assert_eq!(after.spill_reads_count, 0);
        assert_eq!(after.dedent_edit_hits, 0);
        assert_eq!(after.edit_not_found_count, 0);
        assert!(after.by_agent.is_empty());
        assert!(after.top_alias_rewrites.is_empty());
        assert!(after.top_unknown_fields.is_empty());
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

    #[test]
    fn friction_buckets_cap_at_128_and_protect_high_frequency_entries_from_flooding() {
        let t = Telemetry::new();
        for i in 0..MAX_FRICTION_KEY_BUCKETS {
            let op = format!("Op{i}");
            let msg = "unknown field `description`, expected `path`";
            t.record_unknown_field_from_error(CodingAgentKind::ClaudeCode, &op, msg);
            t.record_unknown_field_from_error(CodingAgentKind::ClaudeCode, &op, msg);
        }
        for i in 0..50 {
            let op = format!("Flood{i}");
            t.record_unknown_field_from_error(
                CodingAgentKind::Codex,
                &op,
                "unknown field `explanation`, expected `path`",
            );
        }
        let snap = t.snapshot();
        assert_eq!(snap.ergonomics.friction_bucket_overflow_count, 50);
        assert!(
            snap.top_unknown_fields
                .iter()
                .all(|e| e.agent == CodingAgentKind::ClaudeCode && e.count == 2)
        );
    }

    #[test]
    fn shell_compact_compression_ratio_preserves_conservation_and_never_inflates_to_100_pct() {
        let t = Telemetry::new();
        t.record_shell_compact_bytes_saved_for_agent(CodingAgentKind::Codex, 8_000, None);
        let inflight = t.snapshot();
        assert_eq!(inflight.output_bytes_total, 0);
        assert_eq!(inflight.compression_savings_ratio, 0.0);
        assert_eq!(
            inflight.by_agent[&CodingAgentKind::Codex].compression_savings_ratio,
            0.0
        );

        t.reset();
        t.record_shell_compact_bytes_saved_for_agent(
            CodingAgentKind::ClaudeCode,
            8_000,
            Some(2_000),
        );
        let direct = t.snapshot();
        assert_eq!(direct.output_bytes_total, 2_000);
        assert_eq!(direct.raw_output_bytes_total, 10_000);
        assert!((direct.compression_savings_ratio - 0.80).abs() < 1e-9);
        let claude = &direct.by_agent[&CodingAgentKind::ClaudeCode];
        assert_eq!(claude.stats.output_bytes_total, 2_000);
        assert_eq!(claude.stats.raw_output_bytes_total, 10_000);
        assert!((claude.compression_savings_ratio - 0.80).abs() < 1e-9);
    }
}
