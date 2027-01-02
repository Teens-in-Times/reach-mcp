//! Read-only parameterized SQLite query engine, Version/Profile A-vs-B comparator,
//! zero-PII redacted JSON exporter, and CLI `reach telemetry summary` formatter.
//!
//! Opens `<state_dir>/telemetry.db` strictly with `SQLITE_OPEN_READ_ONLY` when present:
//! querying or summarizing never creates or mutates `telemetry.db` when telemetry is `off`.

use super::telemetry::compute_compression_ratio;
use super::telemetry_db::{ensure_not_symlink_or_reparse, sidecar_path};
use super::telemetry_v2::{canonical_keys_for_op, is_valid_profile_tag};
use crate::{
    error::{Code, Failure},
    operation::OperationKind,
    types::{CodingAgentKind, TelemetryMode, is_telemetry_env_forced_off, reach_git_sha},
    util::now_ms,
};
use rusqlite::{Connection, OpenFlags, params_from_iter, types::Value as SqlValue};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path, time::Duration};

mod compare;
mod sections;

pub(crate) use compare::build_redacted_export;
pub use compare::{
    RedactedM0Snapshot, RedactedTelemetryExport, compare_telemetry_db, format_cli_summary,
};
use sections::{
    query_by_agent, query_errors_and_tips, query_params_and_idioms, query_sequences,
    query_trend_series,
};

pub(super) const MS_PER_HOUR: i64 = 3_600_000;
pub(super) const MS_PER_DAY: i64 = 86_400_000;

/// Validated time window for `/api/metrics/query`, `/api/metrics/compare`, and CLI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeWindow {
    Hours24,
    Days7,
    Days30,
    DaysCustom(u32),
    All,
}

impl TimeWindow {
    pub fn parse(window: Option<&str>, days: Option<u32>) -> Result<Self, Failure> {
        if let Some(d) = days {
            if !(1..=3650).contains(&d) {
                return Err(Failure::new(
                    Code::InvalidArguments,
                    "`days` must be between 1 and 3650",
                    "Pass --days 7 or --days 30.",
                ));
            }
            return Ok(match d {
                1 => Self::Hours24,
                7 => Self::Days7,
                30 => Self::Days30,
                other => Self::DaysCustom(other),
            });
        }
        let Some(raw) = window.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::All);
        };
        match raw.to_ascii_lowercase().as_str() {
            "24h" | "1d" => Ok(Self::Hours24),
            "7d" => Ok(Self::Days7),
            "30d" => Ok(Self::Days30),
            "90d" => Ok(Self::DaysCustom(90)),
            "all" => Ok(Self::All),
            _ => Err(Failure::new(
                Code::InvalidArguments,
                format!("Invalid `window` `{raw}`; expected `24h`, `7d`, `30d`, `90d`, or `all`"),
                "Use one of: 24h, 7d, 30d, all.",
            )),
        }
    }

    pub fn label(self) -> String {
        match self {
            Self::Hours24 => "24h".to_owned(),
            Self::Days7 => "7d".to_owned(),
            Self::Days30 => "30d".to_owned(),
            Self::DaysCustom(d) => format!("{d}d"),
            Self::All => "all".to_owned(),
        }
    }

    pub fn span_ms(self) -> Option<i64> {
        match self {
            Self::Hours24 => Some(24 * MS_PER_HOUR),
            Self::Days7 => Some(7 * MS_PER_DAY),
            Self::Days30 => Some(30 * MS_PER_DAY),
            Self::DaysCustom(d) => Some(i64::from(d).saturating_mul(MS_PER_DAY)),
            Self::All => None,
        }
    }
}

/// Validated filter criteria for `query_telemetry_db`.
#[derive(Clone, Debug)]
pub struct TelemetryQueryFilter {
    pub window: TimeWindow,
    pub version: Option<String>,
    pub agent: Option<CodingAgentKind>,
    pub profile: Option<String>,
}

/// Raw query parameters accepted by `GET /api/metrics/query` & `GET /api/metrics/export`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawMetricsQueryParams {
    pub window: Option<String>,
    pub days: Option<u32>,
    pub version: Option<String>,
    pub agent: Option<String>,
    pub profile: Option<String>,
}

/// Raw query parameters accepted by `GET /api/metrics/compare`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawMetricsCompareParams {
    pub ver_a: Option<String>,
    pub ver_b: Option<String>,
    pub a: Option<String>,
    pub b: Option<String>,
    pub profile_a: Option<String>,
    pub profile_b: Option<String>,
    pub window: Option<String>,
    pub days: Option<u32>,
    pub agent: Option<String>,
}

pub fn validate_version_param(raw: Option<&str>) -> Result<Option<String>, Failure> {
    let Some(s) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    if s.eq_ignore_ascii_case("all") || s == "*" {
        return Ok(None);
    }
    if s.eq_ignore_ascii_case("current") {
        return Ok(Some(env!("CARGO_PKG_VERSION").to_owned()));
    }
    let clean = s.strip_prefix('v').unwrap_or(s);
    if clean.is_empty()
        || clean.len() > 32
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_'))
    {
        return Err(Failure::new(
            Code::InvalidArguments,
            "Invalid `version` filter token",
            "Pass a valid semver version like `0.5.0`, `current`, or `all`.",
        ));
    }
    Ok(Some(clean.to_owned()))
}

pub fn validate_agent_param(raw: Option<&str>) -> Result<Option<CodingAgentKind>, Failure> {
    let Some(s) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    if s.eq_ignore_ascii_case("all") || s == "*" {
        return Ok(None);
    }
    let lower = s.to_ascii_lowercase();
    for kind in CodingAgentKind::ALL {
        if kind.as_str() == lower {
            return Ok(Some(kind));
        }
    }
    Err(Failure::new(
        Code::InvalidArguments,
        format!("Invalid `agent` filter `{s}`"),
        "Expected one of: all, antigravity, codex, claude_code, gemini_cli, cursor, ide_agent, generic.",
    ))
}

pub fn validate_profile_param(raw: Option<&str>) -> Result<Option<String>, Failure> {
    let Some(s) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    if s.eq_ignore_ascii_case("all") || s == "*" {
        return Ok(None);
    }
    if !is_valid_profile_tag(s) {
        return Err(Failure::new(
            Code::InvalidArguments,
            "Invalid `profile` filter tag",
            "Profile tags use lowercase `[a-z0-9_:-]` format `<surface>:<style>:<dialect>`.",
        ));
    }
    Ok(Some(s.to_owned()))
}

impl TelemetryQueryFilter {
    pub fn from_raw(raw: &RawMetricsQueryParams) -> Result<Self, Failure> {
        Ok(Self {
            window: TimeWindow::parse(raw.window.as_deref(), raw.days)?,
            version: validate_version_param(raw.version.as_deref())?,
            agent: validate_agent_param(raw.agent.as_deref())?,
            profile: validate_profile_param(raw.profile.as_deref())?,
        })
    }
}

// ── Response DTOs ────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Default, Serialize)]
pub struct VersionSummaryEntry {
    pub reach_version: String,
    pub git_sha: String,
    pub first_ts_ms: i64,
    pub last_ts_ms: i64,
    pub events_count: u64,
    pub cells_total: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct HeroDelta {
    pub basis: String,
    pub basis_label: String,
    pub turns_saved_pct: Option<f64>,
    pub tokens_saved_pct: Option<f64>,
    pub ops_per_cell_diff: Option<f64>,
    pub success_rate_pp: Option<f64>,
    pub recovery_rate_pp: Option<f64>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct HeroMetrics {
    pub events_total: u64,
    pub cells_total: u64,
    pub cells_ok: u64,
    pub inner_ops_total: u64,
    pub turns_saved: u64,
    pub direct_tokens_saved: u64,
    pub shell_compact_tokens_saved: u64,
    pub cell_trunc_tokens_saved: u64,
    pub context_replay_tokens_saved_floor: u64,
    pub total_tokens_saved_floor: u64,
    pub avg_ops_per_cell: f64,
    pub cell_success_rate: f64,
    pub op_success_rate: f64,
    pub failed_events_total: u64,
    pub recovered_1turn_total: u64,
    pub recovery_1turn_rate: f64,
    pub raw_bytes_total: u64,
    pub out_bytes_total: u64,
    pub compression_savings_ratio: f64,
    pub delta: Option<HeroDelta>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct TrendPoint {
    pub bucket_key: String,
    pub label: String,
    pub ts_ms: i64,
    pub calls: u64,
    pub cells_total: u64,
    pub errors: u64,
    pub error_rate: f64,
    pub direct_tokens_saved: u64,
    pub replay_tokens_saved: u64,
    pub tokens_saved: u64,
    pub avg_ops_per_cell: f64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ReleaseMarker {
    pub reach_version: String,
    pub git_sha: String,
    pub first_ts_ms: i64,
    pub bucket_index: usize,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ErrorBreakdownRow {
    pub err_cat: String,
    pub err_sub: String,
    pub count: u64,
    pub share: f64,
    pub primary_tip: Option<String>,
    pub recovered_count: u64,
    pub recovery_1turn_rate: f64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct TipRecoveryRow {
    pub tip_emitted: String,
    pub emitted_count: u64,
    pub recovered_count: u64,
    pub recovery_1turn_rate: f64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SequenceMotifRow {
    pub seq_motif: String,
    pub count: u64,
    pub share: f64,
    pub avg_dur_ms: f64,
    pub error_rate: f64,
    pub avg_ops: f64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct AgentParamUsage {
    pub total_calls: u64,
    pub present_calls: u64,
    pub usage_rate: f64,
    pub error_calls: u64,
    pub error_rate: f64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ParamMatrixRow {
    pub param_key: String,
    pub total_calls: u64,
    pub present_calls: u64,
    pub usage_rate: f64,
    pub error_calls: u64,
    pub error_rate: f64,
    pub by_agent: BTreeMap<String, AgentParamUsage>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct IdiomBarRow {
    pub id: String,
    pub count: u64,
    pub rate: f64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct IdiomAdoptionSummary {
    pub exec_cells_total: u64,
    pub op_calls_total: u64,
    pub pos_calls: u64,
    pub obj_calls: u64,
    pub pos_rate: f64,
    pub items: Vec<IdiomBarRow>,
    pub shell_flavors: BTreeMap<String, u64>,
    pub compact_modes: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct AgentV2Rollup {
    pub agent_kind: String,
    pub cells_total: u64,
    pub cells_ok: u64,
    pub inner_ops_total: u64,
    pub turns_saved: u64,
    pub avg_ops_per_cell: f64,
    pub success_rate: f64,
    pub direct_tokens_saved: u64,
    pub replay_tokens_saved: u64,
    pub recovery_1turn_rate: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct TelemetryQueryResponse {
    pub telemetry_mode: TelemetryMode,
    pub env_forced_off: bool,
    pub current_version: &'static str,
    pub current_git_sha: &'static str,
    pub db_exists: bool,
    pub dropped_events: u64,
    pub filter_window: String,
    pub filter_version: Option<String>,
    pub filter_agent: Option<String>,
    pub filter_profile: Option<String>,
    pub available_versions: Vec<VersionSummaryEntry>,
    pub available_profiles: Vec<String>,
    pub hero: HeroMetrics,
    pub series: Vec<TrendPoint>,
    pub release_markers: Vec<ReleaseMarker>,
    pub errors: Vec<ErrorBreakdownRow>,
    pub tips: Vec<TipRecoveryRow>,
    pub sequences: Vec<SequenceMotifRow>,
    pub param_matrix: BTreeMap<String, Vec<ParamMatrixRow>>,
    pub idioms: IdiomAdoptionSummary,
    pub by_agent: Vec<AgentV2Rollup>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct CohortMetrics {
    pub label: String,
    pub version: Option<String>,
    pub profile: Option<String>,
    pub events_total: u64,
    pub cells_total: u64,
    pub op_calls_total: u64,
    pub avg_ops_per_cell: f64,
    pub error_rate: f64,
    pub syntax_error_rate: f64,
    pub alias_rewrite_rate: f64,
    pub unknown_field_rate: f64,
    pub compression_savings_ratio: f64,
    pub inputs_adoption_rate: f64,
    pub raw_obj_return_rate: f64,
    pub recovery_1turn_rate: f64,
    pub turns_saved_per_cell: f64,
    pub direct_tokens_saved: u64,
    pub replay_tokens_saved: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DiffMetricRow {
    pub metric_id: &'static str,
    pub unit: &'static str,
    pub higher_is_better: bool,
    pub val_a: f64,
    pub val_b: f64,
    pub delta: f64,
    pub improved: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TelemetryCompareResponse {
    pub ready: bool,
    pub available_versions: Vec<VersionSummaryEntry>,
    pub available_profiles: Vec<String>,
    pub cohort_a: CohortMetrics,
    pub cohort_b: CohortMetrics,
    pub diffs: Vec<DiffMetricRow>,
}

// ── Read-Only Connection Opener ──────────────────────────────────────────────

pub(super) fn open_readonly_if_exists(db_path: &Path) -> Result<Option<Connection>, Failure> {
    ensure_not_symlink_or_reparse(db_path).map_err(|e| {
        Failure::new(
            Code::PermissionDenied,
            format!("Refusing unsafe telemetry DB path: {e}"),
            "Inspect REACH_HOME/state permissions.",
        )
    })?;
    for suffix in ["-wal", "-shm"] {
        ensure_not_symlink_or_reparse(&sidecar_path(db_path, suffix)).map_err(|e| {
            Failure::new(
                Code::PermissionDenied,
                format!("Refusing unsafe telemetry sidecar path: {e}"),
                "Inspect REACH_HOME/state permissions.",
            )
        })?;
    }
    match std::fs::symlink_metadata(db_path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(Failure::invalid(format!(
                    "Telemetry DB path is not a regular file: {}",
                    db_path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Failure::new(
                Code::Io,
                format!("Failed to inspect telemetry DB metadata: {e}"),
                "Check REACH_HOME/state permissions.",
            ));
        }
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| {
        Failure::new(
            Code::Io,
            format!("Failed to open telemetry DB read-only: {e}"),
            "Check REACH_HOME/state/telemetry.db integrity.",
        )
    })?;
    let _ = conn.busy_timeout(Duration::from_millis(2500));
    Ok(Some(conn))
}

pub(super) fn empty_param_matrix() -> BTreeMap<String, Vec<ParamMatrixRow>> {
    let mut map = BTreeMap::new();
    for &kind in OperationKind::ALL {
        let rows = canonical_keys_for_op(kind)
            .iter()
            .map(|&k| ParamMatrixRow {
                param_key: k.to_owned(),
                ..Default::default()
            })
            .collect();
        map.insert(kind.js_name().to_owned(), rows);
    }
    map
}

fn empty_query_response(
    mode: TelemetryMode,
    dropped_events: u64,
    filter: &TelemetryQueryFilter,
    db_exists: bool,
) -> TelemetryQueryResponse {
    TelemetryQueryResponse {
        telemetry_mode: mode,
        env_forced_off: is_telemetry_env_forced_off(),
        current_version: env!("CARGO_PKG_VERSION"),
        current_git_sha: reach_git_sha(),
        db_exists,
        dropped_events,
        filter_window: filter.window.label(),
        filter_version: filter.version.clone(),
        filter_agent: filter.agent.map(|a| a.as_str().to_owned()),
        filter_profile: filter.profile.clone(),
        available_versions: Vec::new(),
        available_profiles: Vec::new(),
        hero: HeroMetrics::default(),
        series: Vec::new(),
        release_markers: Vec::new(),
        errors: Vec::new(),
        tips: Vec::new(),
        sequences: Vec::new(),
        param_matrix: empty_param_matrix(),
        idioms: IdiomAdoptionSummary::default(),
        by_agent: Vec::new(),
    }
}

// ── SQL Filter Builder (100% Bound Parameters) ───────────────────────────────

pub(super) struct SqlClause {
    pub(super) where_sql: String,
    pub(super) params: Vec<SqlValue>,
}

pub(super) fn build_events_where(
    alias: &str,
    min_ts_ms: Option<i64>,
    max_ts_ms: Option<i64>,
    version: Option<&str>,
    agent: Option<CodingAgentKind>,
    profile: Option<&str>,
) -> SqlClause {
    let pfx = if alias.is_empty() {
        String::new()
    } else {
        format!("{alias}.")
    };
    let mut conds: Vec<String> = Vec::new();
    let mut params: Vec<SqlValue> = Vec::new();
    if let Some(lo) = min_ts_ms {
        params.push(SqlValue::Integer(lo));
        conds.push(format!("{pfx}ts_ms >= ?{}", params.len()));
    }
    if let Some(hi) = max_ts_ms {
        params.push(SqlValue::Integer(hi));
        conds.push(format!("{pfx}ts_ms < ?{}", params.len()));
    }
    if let Some(ver) = version {
        params.push(SqlValue::Text(ver.to_owned()));
        conds.push(format!("{pfx}reach_version = ?{}", params.len()));
    }
    if let Some(ag) = agent {
        params.push(SqlValue::Text(ag.as_str().to_owned()));
        conds.push(format!("{pfx}agent_kind = ?{}", params.len()));
    }
    if let Some(pr) = profile {
        params.push(SqlValue::Text(pr.to_owned()));
        conds.push(format!("{pfx}profile_tag = ?{}", params.len()));
    }
    let where_sql = if conds.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", conds.join(" AND "))
    };
    SqlClause { where_sql, params }
}

pub(super) fn build_rollups_where(
    min_day_utc: Option<&str>,
    max_day_utc: Option<&str>,
    version: Option<&str>,
    agent: Option<CodingAgentKind>,
    profile: Option<&str>,
) -> SqlClause {
    let mut conds: Vec<String> = Vec::new();
    let mut params: Vec<SqlValue> = Vec::new();
    if let Some(lo) = min_day_utc {
        params.push(SqlValue::Text(lo.to_owned()));
        conds.push(format!("day_utc >= ?{}", params.len()));
    }
    if let Some(hi) = max_day_utc {
        params.push(SqlValue::Text(hi.to_owned()));
        conds.push(format!("day_utc < ?{}", params.len()));
    }
    if let Some(ver) = version {
        params.push(SqlValue::Text(ver.to_owned()));
        conds.push(format!("reach_version = ?{}", params.len()));
    }
    if let Some(ag) = agent {
        params.push(SqlValue::Text(ag.as_str().to_owned()));
        conds.push(format!("agent_kind = ?{}", params.len()));
    }
    if let Some(pr) = profile {
        params.push(SqlValue::Text(pr.to_owned()));
        conds.push(format!("profile_tag = ?{}", params.len()));
    }
    let where_sql = if conds.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", conds.join(" AND "))
    };
    SqlClause { where_sql, params }
}

/// Howard Hinnant civil-from-days UTC formatter (`"YYYY-MM-DD"`).
pub(super) fn format_day_utc_ms(ts_ms: i64) -> String {
    let days = ts_ms.max(0).div_euclid(MS_PER_DAY);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

pub(super) fn load_versions_and_profiles(
    conn: &Connection,
) -> (Vec<VersionSummaryEntry>, Vec<String>) {
    let mut versions: Vec<VersionSummaryEntry> = Vec::new();
    let sql = "
        WITH combined AS (
            SELECT reach_version,
                   git_sha,
                   MIN(ts_ms) AS first_ts,
                   MAX(ts_ms) AS last_ts,
                   COUNT(*) AS ev_cnt,
                   SUM(CASE WHEN outer_tool IN ('Explore', 'Exec') THEN 1 ELSE 0 END) AS cells_cnt
            FROM telemetry_events
            GROUP BY reach_version, git_sha
            UNION ALL
            SELECT reach_version,
                   git_sha,
                   CAST(strftime('%s', day_utc) AS INTEGER) * 1000 AS first_ts,
                   CAST(strftime('%s', day_utc) AS INTEGER) * 1000 AS last_ts,
                   CASE WHEN events_total > 0 THEN events_total ELSE cells_total END AS ev_cnt,
                   cells_total AS cells_cnt
            FROM telemetry_daily_rollups
        ),
        ranked_sha AS (
            SELECT reach_version,
                   git_sha,
                   ROW_NUMBER() OVER (
                       PARTITION BY reach_version
                       ORDER BY CASE WHEN git_sha != '' AND git_sha != 'unknown' THEN 0 ELSE 1 END ASC,
                                MAX(last_ts) DESC,
                                git_sha DESC
                   ) AS rn
            FROM combined
            GROUP BY reach_version, git_sha
        ),
        agg AS (
            SELECT reach_version,
                   MIN(first_ts) AS first_ts,
                   MAX(last_ts) AS last_ts,
                   SUM(ev_cnt) AS ev_cnt,
                   SUM(cells_cnt) AS cells_cnt
            FROM combined
            GROUP BY reach_version
        )
        SELECT a.reach_version,
               COALESCE(r.git_sha, 'unknown') AS git_sha,
               a.first_ts,
               a.last_ts,
               a.ev_cnt,
               a.cells_cnt
        FROM agg a
        LEFT JOIN ranked_sha r ON r.reach_version = a.reach_version AND r.rn = 1
        ORDER BY a.first_ts ASC, a.reach_version ASC;";
    if let Ok(mut stmt) = conn.prepare(sql)
        && let Ok(rows) = stmt.query_map([], |r| {
            Ok(VersionSummaryEntry {
                reach_version: r.get::<_, String>(0)?,
                git_sha: r.get::<_, String>(1).unwrap_or_else(|_| "unknown".into()),
                first_ts_ms: r.get::<_, i64>(2).unwrap_or(0),
                last_ts_ms: r.get::<_, i64>(3).unwrap_or(0),
                events_count: r.get::<_, i64>(4).unwrap_or(0).max(0) as u64,
                cells_total: r.get::<_, i64>(5).unwrap_or(0).max(0) as u64,
            })
        })
    {
        for item in rows.flatten() {
            versions.push(item);
        }
    }

    let mut profiles: Vec<String> = Vec::new();
    let prof_sql = "
        SELECT DISTINCT profile_tag FROM (
            SELECT profile_tag FROM telemetry_events
            UNION
            SELECT profile_tag FROM telemetry_daily_rollups
        )
        ORDER BY profile_tag ASC;";
    if let Ok(mut stmt) = conn.prepare(prof_sql)
        && let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0))
    {
        for p in rows.flatten() {
            profiles.push(p);
        }
    }
    (versions, profiles)
}

/// O(1) partial-index probe checking whether any row in `telemetry_events` has `prior_saved_tok IS NULL`.
pub(super) fn has_any_null_prior_saved_tok(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM telemetry_events WHERE prior_saved_tok IS NULL LIMIT 1);",
        [],
        |r| r.get::<_, i64>(0),
    )
    .map(|v| v != 0)
    .unwrap_or(true)
}

pub(super) fn query_hero_for_range(
    conn: &Connection,
    min_ts_ms: Option<i64>,
    max_ts_ms: Option<i64>,
    version: Option<&str>,
    agent: Option<CodingAgentKind>,
    profile: Option<&str>,
) -> HeroMetrics {
    let ev_clause = build_events_where("", min_ts_ms, max_ts_ms, version, agent, profile);
    let min_day = min_ts_ms.map(format_day_utc_ms);
    let max_day = max_ts_ms.map(format_day_utc_ms);
    let ro_clause = build_rollups_where(
        min_day.as_deref(),
        max_day.as_deref(),
        version,
        agent,
        profile,
    );

    let mut hero = HeroMetrics::default();
    let has_null_prior = has_any_null_prior_saved_tok(conn);

    // Index-direct fast path (`T-3`): when every row has `prior_saved_tok` populated (99.99%
    // steady state), skip the full-table `WITH sess_ranked` window sort so SQLite scans only the
    // matching `idx_te_ts` / `idx_te_ver_agent` range.
    let ev_sql = if !has_null_prior {
        format!(
            "SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN outer_tool IN ('Explore', 'Exec') THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE
                    WHEN outer_tool IN ('Explore', 'Exec') AND ok = 1 THEN 1
                    WHEN outer_tool IN ('Wait', 'Cancel') AND ok = 0
                         AND (inner_ops_count > 0 OR err_cat IN ('js_syntax', 'js_runtime')) THEN -1
                    ELSE 0
                END), 0),
                COALESCE(SUM(inner_ops_count), 0),
                COALESCE(SUM(turns_saved), 0),
                COALESCE(SUM(raw_bytes), 0),
                COALESCE(SUM(out_bytes), 0),
                COALESCE(SUM(shell_saved_bytes), 0),
                COALESCE(SUM(COALESCE(prior_saved_tok, 0) + (turns_saved * ctx_floor_tokens)), 0),
                COALESCE(SUM(CASE WHEN ok = 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN recovered_prev = 1 THEN 1 ELSE 0 END), 0)
            FROM telemetry_events
            {};",
            ev_clause.where_sql
        )
    } else {
        format!(
            "WITH sess_ranked AS (
                SELECT
                    id, ts_ms, reach_version, profile_tag, agent_kind, outer_tool,
                    inner_ops_count, turns_saved, raw_bytes, out_bytes, shell_saved_bytes,
                    ok, err_cat, recovered_prev,
                    COALESCE(
                        prior_saved_tok,
                        SUM(MAX(0, raw_bytes - out_bytes) / 4) OVER (
                            PARTITION BY sess_hash
                            ORDER BY turn_idx ASC, id ASC
                            ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
                        ),
                        0
                    ) + (turns_saved * ctx_floor_tokens) AS marginal_replay_tok
                FROM telemetry_events
            )
            SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN outer_tool IN ('Explore', 'Exec') THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE
                    WHEN outer_tool IN ('Explore', 'Exec') AND ok = 1 THEN 1
                    WHEN outer_tool IN ('Wait', 'Cancel') AND ok = 0
                         AND (inner_ops_count > 0 OR err_cat IN ('js_syntax', 'js_runtime')) THEN -1
                    ELSE 0
                END), 0),
                COALESCE(SUM(inner_ops_count), 0),
                COALESCE(SUM(turns_saved), 0),
                COALESCE(SUM(raw_bytes), 0),
                COALESCE(SUM(out_bytes), 0),
                COALESCE(SUM(shell_saved_bytes), 0),
                COALESCE(SUM(marginal_replay_tok), 0),
                COALESCE(SUM(CASE WHEN ok = 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN recovered_prev = 1 THEN 1 ELSE 0 END), 0)
            FROM sess_ranked
            {};",
            ev_clause.where_sql
        )
    };

    let mut shell_saved_bytes_total = 0u64;
    let mut signed_cells_ok: i64 = 0;
    if let Ok(mut stmt) = conn.prepare(&ev_sql)
        && let Ok(row) = stmt.query_row(params_from_iter(ev_clause.params.iter()), |r| {
            Ok((
                r.get::<_, i64>(0).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(1).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(2).unwrap_or(0),
                r.get::<_, i64>(3).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(4).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(5).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(6).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(7).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(8).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(9).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(10).unwrap_or(0).max(0) as u64,
            ))
        })
    {
        hero.events_total = row.0;
        hero.cells_total = row.1;
        signed_cells_ok = row.2;
        hero.inner_ops_total = row.3;
        hero.turns_saved = row.4;
        hero.raw_bytes_total = row.5;
        hero.out_bytes_total = row.6;
        shell_saved_bytes_total = row.7;
        hero.context_replay_tokens_saved_floor = row.8;
        hero.failed_events_total = row.9;
        hero.recovered_1turn_total = row.10;
    }

    let ro_sql = format!(
        "SELECT
            COALESCE(SUM(CASE WHEN events_total > 0 THEN events_total ELSE cells_total END), 0),
            COALESCE(SUM(CASE WHEN events_total > 0 THEN MAX(0, events_total - events_ok) ELSE MAX(0, cells_total - cells_ok) END), 0),
            COALESCE(SUM(recovered_1turn_total), 0),
            COALESCE(SUM(cells_total), 0),
            COALESCE(SUM(cells_ok), 0),
            COALESCE(SUM(inner_ops_total), 0),
            COALESCE(SUM(turns_saved), 0),
            COALESCE(SUM(raw_bytes_total), 0),
            COALESCE(SUM(out_bytes_total), 0),
            COALESCE(SUM(replay_tok_saved), 0)
         FROM telemetry_daily_rollups
         {};",
        ro_clause.where_sql
    );
    if let Ok(mut stmt) = conn.prepare(&ro_sql)
        && let Ok(ro) = stmt.query_row(params_from_iter(ro_clause.params.iter()), |r| {
            Ok((
                r.get::<_, i64>(0).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(1).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(2).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(3).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(4).unwrap_or(0),
                r.get::<_, i64>(5).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(6).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(7).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(8).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(9).unwrap_or(0).max(0) as u64,
            ))
        })
    {
        hero.events_total = hero.events_total.saturating_add(ro.0);
        hero.failed_events_total = hero.failed_events_total.saturating_add(ro.1);
        hero.recovered_1turn_total = hero.recovered_1turn_total.saturating_add(ro.2);
        hero.cells_total = hero.cells_total.saturating_add(ro.3);
        signed_cells_ok = signed_cells_ok.saturating_add(ro.4);
        hero.inner_ops_total = hero.inner_ops_total.saturating_add(ro.5);
        hero.turns_saved = hero.turns_saved.saturating_add(ro.6);
        hero.raw_bytes_total = hero.raw_bytes_total.saturating_add(ro.7);
        hero.out_bytes_total = hero.out_bytes_total.saturating_add(ro.8);
        hero.context_replay_tokens_saved_floor =
            hero.context_replay_tokens_saved_floor.saturating_add(ro.9);
    }
    hero.cells_ok = (signed_cells_ok.max(0) as u64).min(hero.cells_total);

    // Op-level success rate from `telemetry_op_calls` joined to `telemetry_events`.
    let toc_clause = build_events_where("e", min_ts_ms, max_ts_ms, version, agent, profile);
    let toc_sql = format!(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN c.ok = 1 THEN 1 ELSE 0 END), 0)
         FROM telemetry_op_calls c
         JOIN telemetry_events e ON e.id = c.event_id
         {};",
        toc_clause.where_sql
    );
    let mut op_calls_cnt = 0u64;
    let mut op_ok_cnt = 0u64;
    if let Ok(mut stmt) = conn.prepare(&toc_sql)
        && let Ok((tot, ok)) = stmt.query_row(params_from_iter(toc_clause.params.iter()), |r| {
            Ok((
                r.get::<_, i64>(0).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(1).unwrap_or(0).max(0) as u64,
            ))
        })
    {
        op_calls_cnt = tot;
        op_ok_cnt = ok;
    }

    let total_saved_bytes = hero.raw_bytes_total.saturating_sub(hero.out_bytes_total);
    hero.direct_tokens_saved = total_saved_bytes / 4;
    let clamped_shell_bytes = shell_saved_bytes_total.min(total_saved_bytes);
    hero.shell_compact_tokens_saved = clamped_shell_bytes / 4;
    hero.cell_trunc_tokens_saved = hero
        .direct_tokens_saved
        .saturating_sub(hero.shell_compact_tokens_saved);
    hero.total_tokens_saved_floor = hero
        .direct_tokens_saved
        .saturating_add(hero.context_replay_tokens_saved_floor);
    hero.avg_ops_per_cell = if hero.cells_total > 0 {
        hero.inner_ops_total as f64 / hero.cells_total as f64
    } else {
        0.0
    };
    hero.cell_success_rate = if hero.cells_total > 0 {
        hero.cells_ok as f64 / hero.cells_total as f64
    } else if hero.events_total > 0 {
        hero.events_total.saturating_sub(hero.failed_events_total) as f64 / hero.events_total as f64
    } else {
        0.0
    };
    hero.op_success_rate = if op_calls_cnt > 0 {
        op_ok_cnt as f64 / op_calls_cnt as f64
    } else {
        hero.cell_success_rate
    };
    hero.recovery_1turn_rate = if hero.failed_events_total > 0 {
        (hero.recovered_1turn_total as f64 / hero.failed_events_total as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    hero.compression_savings_ratio =
        compute_compression_ratio(hero.raw_bytes_total, hero.out_bytes_total);
    hero
}

fn pct_change(prev: u64, curr: u64) -> Option<f64> {
    if prev == 0 {
        None
    } else {
        Some(((curr as f64 - prev as f64) / prev as f64) * 100.0)
    }
}

/// Execute the full multi-dimensional Telemetry v2 query against `db_path`.
pub fn query_telemetry_db(
    db_path: &Path,
    mode: TelemetryMode,
    dropped_events: u64,
    filter: &TelemetryQueryFilter,
) -> Result<TelemetryQueryResponse, Failure> {
    let Some(conn) = open_readonly_if_exists(db_path)? else {
        return Ok(empty_query_response(mode, dropped_events, filter, false));
    };

    let now = i64::try_from(now_ms()).unwrap_or(i64::MAX);
    let min_ts = filter.window.span_ms().map(|span| now.saturating_sub(span));
    let (available_versions, available_profiles) = load_versions_and_profiles(&conn);

    let mut hero = query_hero_for_range(
        &conn,
        min_ts,
        None,
        filter.version.as_deref(),
        filter.agent,
        filter.profile.as_deref(),
    );

    // Compute Hero directional delta against prior equal time window or prior version.
    if let Some(span) = filter.window.span_ms() {
        let prev_hi = now.saturating_sub(span);
        let prev_lo = prev_hi.saturating_sub(span);
        let prev = query_hero_for_range(
            &conn,
            Some(prev_lo),
            Some(prev_hi),
            filter.version.as_deref(),
            filter.agent,
            filter.profile.as_deref(),
        );
        if prev.events_total > 0 {
            hero.delta = Some(HeroDelta {
                basis: "prev_window".to_owned(),
                basis_label: format!("vs prev {}", filter.window.label()),
                turns_saved_pct: pct_change(prev.turns_saved, hero.turns_saved),
                tokens_saved_pct: pct_change(
                    prev.total_tokens_saved_floor,
                    hero.total_tokens_saved_floor,
                ),
                ops_per_cell_diff: (prev.cells_total > 0)
                    .then_some(hero.avg_ops_per_cell - prev.avg_ops_per_cell),
                success_rate_pp: (prev.cells_total > 0)
                    .then_some((hero.cell_success_rate - prev.cell_success_rate) * 100.0),
                recovery_rate_pp: (prev.failed_events_total > 0)
                    .then_some((hero.recovery_1turn_rate - prev.recovery_1turn_rate) * 100.0),
            });
        }
    } else if available_versions.len() >= 2 {
        let target_ver = filter
            .version
            .as_deref()
            .or_else(|| available_versions.last().map(|v| v.reach_version.as_str()));
        if let Some(tv) = target_ver
            && let Some(pos) = available_versions
                .iter()
                .position(|v| v.reach_version == tv)
            && pos > 0
        {
            let prev_ver = &available_versions[pos - 1].reach_version;
            let prev = query_hero_for_range(
                &conn,
                None,
                None,
                Some(prev_ver.as_str()),
                filter.agent,
                filter.profile.as_deref(),
            );
            if prev.events_total > 0 {
                hero.delta = Some(HeroDelta {
                    basis: "prev_version".to_owned(),
                    basis_label: format!("vs v{prev_ver}"),
                    turns_saved_pct: pct_change(prev.turns_saved, hero.turns_saved),
                    tokens_saved_pct: pct_change(
                        prev.total_tokens_saved_floor,
                        hero.total_tokens_saved_floor,
                    ),
                    ops_per_cell_diff: (prev.cells_total > 0)
                        .then_some(hero.avg_ops_per_cell - prev.avg_ops_per_cell),
                    success_rate_pp: (prev.cells_total > 0)
                        .then_some((hero.cell_success_rate - prev.cell_success_rate) * 100.0),
                    recovery_rate_pp: (prev.failed_events_total > 0)
                        .then_some((hero.recovery_1turn_rate - prev.recovery_1turn_rate) * 100.0),
                });
            }
        }
    }

    // ── Time Series + Release Vertical Markers ───────────────────────────────
    let hourly = matches!(filter.window, TimeWindow::Hours24);
    let series = query_trend_series(&conn, filter, min_ts, hourly);
    let mut release_markers = Vec::new();
    if let Some(last_pt) = series.last() {
        for v in &available_versions {
            if let Some(ref wanted_ver) = filter.version
                && v.reach_version != *wanted_ver
            {
                continue;
            }
            if v.first_ts_ms < min_ts.unwrap_or(0) {
                continue;
            }
            let idx_opt = if hourly {
                let hr_ts = (v.first_ts_ms / MS_PER_HOUR) * MS_PER_HOUR;
                if hr_ts > last_pt.ts_ms {
                    None
                } else {
                    series.iter().position(|pt| pt.ts_ms >= hr_ts)
                }
            } else {
                let key = format_day_utc_ms(v.first_ts_ms);
                if key.as_str() > last_pt.bucket_key.as_str() {
                    None
                } else {
                    series
                        .iter()
                        .position(|pt| pt.bucket_key.as_str() >= key.as_str())
                }
            };
            if let Some(idx) = idx_opt {
                release_markers.push(ReleaseMarker {
                    reach_version: v.reach_version.clone(),
                    git_sha: v.git_sha.clone(),
                    first_ts_ms: v.first_ts_ms,
                    bucket_index: idx,
                });
            }
        }
    }

    // ── Error Taxonomy & Tip 1-Turn Recovery Matrix ──────────────────────────
    let (errors, tips) = query_errors_and_tips(&conn, filter, min_ts);

    // ── Top Sequence Motifs ──────────────────────────────────────────────────
    let sequences = query_sequences(&conn, filter, min_ts);

    // ── Parameter Presence Heatmap + Idiom Adoption ──────────────────────────
    let (param_matrix, idioms) = query_params_and_idioms(&conn, filter, min_ts);

    // ── Per-Agent V2 Rollup ──────────────────────────────────────────────────
    let by_agent = query_by_agent(&conn, filter, min_ts);

    Ok(TelemetryQueryResponse {
        telemetry_mode: mode,
        env_forced_off: is_telemetry_env_forced_off(),
        current_version: env!("CARGO_PKG_VERSION"),
        current_git_sha: reach_git_sha(),
        db_exists: true,
        dropped_events,
        filter_window: filter.window.label(),
        filter_version: filter.version.clone(),
        filter_agent: filter.agent.map(|a| a.as_str().to_owned()),
        filter_profile: filter.profile.clone(),
        available_versions,
        available_profiles,
        hero,
        series,
        release_markers,
        errors,
        tips,
        sequences,
        param_matrix,
        idioms,
        by_agent,
    })
}
