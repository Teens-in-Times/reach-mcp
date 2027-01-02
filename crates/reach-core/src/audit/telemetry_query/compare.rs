//! Version/Profile A-vs-B comparator, redacted zero-PII JSON exporter, and CLI report formatter.

use super::{
    CohortMetrics, DiffMetricRow, RawMetricsCompareParams, RawMetricsQueryParams,
    TelemetryCompareResponse, TelemetryQueryFilter, TelemetryQueryResponse, TimeWindow,
    build_events_where, load_versions_and_profiles, open_readonly_if_exists, query_hero_for_range,
    query_telemetry_db, validate_agent_param, validate_profile_param, validate_version_param,
};
use crate::audit::{
    telemetry::TelemetrySnapshot,
    telemetry_v2::{IDIOM_INPUTS, IDIOM_RAW_OBJ},
};
use crate::{
    error::Failure,
    types::{CodingAgentKind, TelemetryMode, reach_git_sha},
    util::now_ms,
};
use rusqlite::{Connection, params_from_iter};
use serde::Serialize;
use std::path::Path;

fn query_cohort(
    conn: &Connection,
    label: String,
    version: Option<&str>,
    profile: Option<&str>,
    agent: Option<CodingAgentKind>,
    min_ts: Option<i64>,
) -> CohortMetrics {
    let h = query_hero_for_range(conn, min_ts, None, version, agent, profile);
    let ev_clause = build_events_where("", min_ts, None, version, agent, profile);
    let ev_sql = format!(
        "SELECT
            COALESCE(SUM(CASE WHEN outer_tool IN ('Explore', 'Exec') THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN err_cat = 'js_syntax' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN outer_tool IN ('Explore', 'Exec') AND (idioms_mask & {inp}) != 0 THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN outer_tool IN ('Explore', 'Exec') AND (idioms_mask & {ro}) != 0 THEN 1 ELSE 0 END), 0)
         FROM telemetry_events
         {};",
        ev_clause.where_sql,
        inp = IDIOM_INPUTS,
        ro = IDIOM_RAW_OBJ,
    );
    let mut live_exec_cells = 0u64;
    let mut syntax_errs = 0u64;
    let mut inputs_cells = 0u64;
    let mut raw_obj_cells = 0u64;
    if let Ok(mut stmt) = conn.prepare(&ev_sql)
        && let Ok(row) = stmt.query_row(params_from_iter(ev_clause.params.iter()), |r| {
            Ok((
                r.get::<_, i64>(0).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(1).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(2).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(3).unwrap_or(0).max(0) as u64,
            ))
        })
    {
        live_exec_cells = row.0;
        syntax_errs = row.1;
        inputs_cells = row.2;
        raw_obj_cells = row.3;
    }

    let toc_clause = build_events_where("e", min_ts, None, version, agent, profile);
    let toc_sql = format!(
        "SELECT
            COUNT(*),
            COALESCE(SUM(CASE WHEN c.aliases_json IS NOT NULL THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN c.unknown_keys_json IS NOT NULL THEN 1 ELSE 0 END), 0)
         FROM telemetry_op_calls c
         JOIN telemetry_events e ON e.id = c.event_id
         {};",
        toc_clause.where_sql
    );
    let mut op_calls_total = 0u64;
    let mut alias_calls = 0u64;
    let mut unknown_calls = 0u64;
    if let Ok(mut stmt) = conn.prepare(&toc_sql)
        && let Ok(row) = stmt.query_row(params_from_iter(toc_clause.params.iter()), |r| {
            Ok((
                r.get::<_, i64>(0).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(1).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(2).unwrap_or(0).max(0) as u64,
            ))
        })
    {
        op_calls_total = row.0;
        alias_calls = row.1;
        unknown_calls = row.2;
    }

    let error_rate = if h.events_total > 0 {
        h.failed_events_total as f64 / h.events_total as f64
    } else {
        0.0
    };
    let syntax_error_rate = if live_exec_cells > 0 {
        syntax_errs as f64 / live_exec_cells as f64
    } else {
        0.0
    };
    let alias_rewrite_rate = if op_calls_total > 0 {
        alias_calls as f64 / op_calls_total as f64
    } else {
        0.0
    };
    let unknown_field_rate = if op_calls_total > 0 {
        unknown_calls as f64 / op_calls_total as f64
    } else {
        0.0
    };
    let inputs_adoption_rate = if live_exec_cells > 0 {
        inputs_cells as f64 / live_exec_cells as f64
    } else {
        0.0
    };
    let raw_obj_return_rate = if live_exec_cells > 0 {
        raw_obj_cells as f64 / live_exec_cells as f64
    } else {
        0.0
    };
    let turns_saved_per_cell = if h.cells_total > 0 {
        h.turns_saved as f64 / h.cells_total as f64
    } else {
        0.0
    };

    CohortMetrics {
        label,
        version: version.map(str::to_owned),
        profile: profile.map(str::to_owned),
        events_total: h.events_total,
        cells_total: h.cells_total,
        op_calls_total,
        avg_ops_per_cell: h.avg_ops_per_cell,
        error_rate,
        syntax_error_rate,
        alias_rewrite_rate,
        unknown_field_rate,
        compression_savings_ratio: h.compression_savings_ratio,
        inputs_adoption_rate,
        raw_obj_return_rate,
        recovery_1turn_rate: h.recovery_1turn_rate,
        turns_saved_per_cell,
        direct_tokens_saved: h.direct_tokens_saved,
        replay_tokens_saved: h.context_replay_tokens_saved_floor,
    }
}

fn build_diff_row(
    metric_id: &'static str,
    unit: &'static str,
    higher_is_better: bool,
    val_a: f64,
    val_b: f64,
) -> DiffMetricRow {
    let delta = val_b - val_a;
    let improved = if delta.abs() < 1e-6 {
        None
    } else if higher_is_better {
        Some(delta > 0.0)
    } else {
        Some(delta < 0.0)
    };
    DiffMetricRow {
        metric_id,
        unit,
        higher_is_better,
        val_a,
        val_b,
        delta,
        improved,
    }
}

pub fn compare_telemetry_db(
    db_path: &Path,
    raw: &RawMetricsCompareParams,
) -> Result<TelemetryCompareResponse, Failure> {
    let window = TimeWindow::parse(raw.window.as_deref(), raw.days)?;
    let agent = validate_agent_param(raw.agent.as_deref())?;
    let req_ver_a = validate_version_param(raw.ver_a.as_deref().or(raw.a.as_deref()))?;
    let req_ver_b = validate_version_param(raw.ver_b.as_deref().or(raw.b.as_deref()))?;
    let prof_a = validate_profile_param(raw.profile_a.as_deref())?;
    let prof_b = validate_profile_param(raw.profile_b.as_deref())?;

    let Some(conn) = open_readonly_if_exists(db_path)? else {
        return Ok(TelemetryCompareResponse {
            ready: false,
            available_versions: Vec::new(),
            available_profiles: Vec::new(),
            cohort_a: CohortMetrics::default(),
            cohort_b: CohortMetrics::default(),
            diffs: Vec::new(),
        });
    };

    let (available_versions, available_profiles) = load_versions_and_profiles(&conn);
    let now = i64::try_from(now_ms()).unwrap_or(i64::MAX);
    let min_ts = window.span_ms().map(|s| now.saturating_sub(s));

    let (ver_a, ver_b) = match (req_ver_a, req_ver_b) {
        (Some(a), Some(b)) => (Some(a), Some(b)),
        (Some(a), None) => (
            Some(a),
            available_versions
                .last()
                .map(|v| v.reach_version.clone())
                .or_else(|| Some(env!("CARGO_PKG_VERSION").to_owned())),
        ),
        (None, Some(b)) => {
            let prev = available_versions
                .iter()
                .rev()
                .find(|v| v.reach_version != b)
                .map(|v| v.reach_version.clone());
            (prev, Some(b))
        }
        (None, None) => {
            if prof_a.is_some() && prof_b.is_some() {
                (None, None)
            } else if available_versions.len() >= 2 {
                let len = available_versions.len();
                (
                    Some(available_versions[len - 2].reach_version.clone()),
                    Some(available_versions[len - 1].reach_version.clone()),
                )
            } else {
                let single = available_versions.first().map(|v| v.reach_version.clone());
                (single.clone(), single)
            }
        }
    };

    let format_cohort_label = |v: Option<&str>, p: Option<&str>, fallback: &str| match (v, p) {
        (Some(ver), Some(pr)) => format!("v{ver} ({pr})"),
        (Some(ver), None) => format!("v{ver}"),
        (None, Some(pr)) => pr.to_owned(),
        (None, None) => fallback.to_owned(),
    };

    let cohort_a = query_cohort(
        &conn,
        format_cohort_label(ver_a.as_deref(), prof_a.as_deref(), "A"),
        ver_a.as_deref(),
        prof_a.as_deref(),
        agent,
        min_ts,
    );
    let cohort_b = query_cohort(
        &conn,
        format_cohort_label(ver_b.as_deref(), prof_b.as_deref(), "B"),
        ver_b.as_deref(),
        prof_b.as_deref(),
        agent,
        min_ts,
    );

    let ready = (ver_a != ver_b || prof_a != prof_b)
        && (cohort_a.events_total > 0 || cohort_b.events_total > 0);

    let diffs = vec![
        build_diff_row(
            "avg_ops_per_cell",
            "ratio",
            true,
            cohort_a.avg_ops_per_cell,
            cohort_b.avg_ops_per_cell,
        ),
        build_diff_row(
            "error_rate",
            "pct",
            false,
            cohort_a.error_rate,
            cohort_b.error_rate,
        ),
        build_diff_row(
            "syntax_error_rate",
            "pct",
            false,
            cohort_a.syntax_error_rate,
            cohort_b.syntax_error_rate,
        ),
        build_diff_row(
            "alias_rewrite_rate",
            "pct",
            false,
            cohort_a.alias_rewrite_rate,
            cohort_b.alias_rewrite_rate,
        ),
        build_diff_row(
            "unknown_field_rate",
            "pct",
            false,
            cohort_a.unknown_field_rate,
            cohort_b.unknown_field_rate,
        ),
        build_diff_row(
            "compression_savings_ratio",
            "pct",
            true,
            cohort_a.compression_savings_ratio,
            cohort_b.compression_savings_ratio,
        ),
        build_diff_row(
            "inputs_adoption_rate",
            "pct",
            true,
            cohort_a.inputs_adoption_rate,
            cohort_b.inputs_adoption_rate,
        ),
        build_diff_row(
            "raw_obj_return_rate",
            "pct",
            true,
            cohort_a.raw_obj_return_rate,
            cohort_b.raw_obj_return_rate,
        ),
        build_diff_row(
            "recovery_1turn_rate",
            "pct",
            true,
            cohort_a.recovery_1turn_rate,
            cohort_b.recovery_1turn_rate,
        ),
    ];

    Ok(TelemetryCompareResponse {
        ready,
        available_versions,
        available_profiles,
        cohort_a,
        cohort_b,
        diffs,
    })
}

// ── Redacted Zero-PII JSON Exporter (`GET /api/metrics/export`) ──────────────

#[derive(Serialize)]
pub struct RedactedTelemetryExport {
    pub schema_version: u32,
    pub exported_at_ms: u64,
    pub reach_version: &'static str,
    pub git_sha: &'static str,
    pub privacy_policy: &'static str,
    pub v2: TelemetryQueryResponse,
    pub version_compare: TelemetryCompareResponse,
    pub m0_aggregates: RedactedM0Snapshot,
}

#[derive(Serialize)]
pub struct RedactedM0Snapshot {
    pub uptime_ms: u64,
    pub avg_ops_per_cell: f64,
    pub raw_output_bytes_total: u64,
    pub output_bytes_total: u64,
    pub compression_savings_ratio: f64,
    pub overall_success_rate: f64,
    pub occ_hit_rate: f64,
    pub top_alias_rewrites: serde_json::Value,
    pub top_unknown_fields: serde_json::Value,
    pub micro_delta_candidates: serde_json::Value,
}

pub(crate) fn build_redacted_export(
    db_path: &Path,
    mode: TelemetryMode,
    dropped_events: u64,
    m0: &TelemetrySnapshot,
    raw: &RawMetricsQueryParams,
) -> Result<RedactedTelemetryExport, Failure> {
    let filter = TelemetryQueryFilter::from_raw(raw)?;
    let v2 = query_telemetry_db(db_path, mode, dropped_events, &filter)?;
    let compare = compare_telemetry_db(
        db_path,
        &RawMetricsCompareParams {
            window: raw.window.clone(),
            days: raw.days,
            agent: raw.agent.clone(),
            ..Default::default()
        },
    )?;
    Ok(RedactedTelemetryExport {
        schema_version: 2,
        exported_at_ms: now_ms(),
        reach_version: env!("CARGO_PKG_VERSION"),
        git_sha: reach_git_sha(),
        privacy_policy: "100% local-only, zero PII (excludes paths, contents, code, commands, values, outputs, and principal IDs)",
        v2,
        version_compare: compare,
        m0_aggregates: RedactedM0Snapshot {
            uptime_ms: m0.uptime_ms,
            avg_ops_per_cell: m0.avg_ops_per_cell,
            raw_output_bytes_total: m0.raw_output_bytes_total,
            output_bytes_total: m0.output_bytes_total,
            compression_savings_ratio: m0.compression_savings_ratio,
            overall_success_rate: m0.overall_success_rate,
            occ_hit_rate: m0.occ_hit_rate,
            top_alias_rewrites: serde_json::to_value(&m0.top_alias_rewrites)
                .unwrap_or(serde_json::Value::Array(Vec::new())),
            top_unknown_fields: serde_json::to_value(&m0.top_unknown_fields)
                .unwrap_or(serde_json::Value::Array(Vec::new())),
            micro_delta_candidates: serde_json::to_value(&m0.micro_delta_candidates)
                .unwrap_or(serde_json::Value::Array(Vec::new())),
        },
    })
}

// ── Terminal Report Formatter (`reach telemetry summary`) ────────────────────

pub fn format_cli_summary(
    resp: &TelemetryQueryResponse,
    compare: Option<&TelemetryCompareResponse>,
) -> String {
    let mut out = String::with_capacity(1536);
    let mode_label = match (resp.telemetry_mode, resp.env_forced_off) {
        (_, true) => "off (REACH_TELEMETRY=off)",
        (TelemetryMode::Off, false) => "off (config.json -> advanced.telemetry = \"off\")",
        (TelemetryMode::Local, false) => "local (100% Local-Only SQLite · Zero Phone-Home)",
    };
    out.push_str(&format!(
        "Reach Telemetry v2 Summary — v{} ({})\n",
        resp.current_version, resp.current_git_sha
    ));
    out.push_str(&format!(
        "Mode: {} | Window: {} | Version: {}\n",
        mode_label,
        resp.filter_window,
        resp.filter_version.as_deref().unwrap_or("all")
    ));

    if !resp.db_exists || resp.hero.events_total == 0 {
        out.push_str("\nNo local telemetry events recorded matching the selected filter.\n");
    } else {
        let h = &resp.hero;
        out.push_str("\n[Executive KPIs]\n");
        out.push_str(&format!(
            "  Events / Cells / Inner Ops : {} / {} / {} ({:.2} Ops/Cell)\n",
            h.events_total, h.cells_total, h.inner_ops_total, h.avg_ops_per_cell
        ));
        out.push_str(&format!(
            "  Turns Saved                : {}\n",
            h.turns_saved
        ));
        out.push_str(&format!(
            "  Tokens Saved (Floor)       : {} total (direct: {} | compound replay floor: {})\n",
            h.total_tokens_saved_floor, h.direct_tokens_saved, h.context_replay_tokens_saved_floor
        ));
        out.push_str(&format!(
            "  Success / 1-Turn Recovery  : {:.1}% cell ok | {:.1}% op ok | {:.1}% 1-turn recovery ({}/{})\n",
            h.cell_success_rate * 100.0,
            h.op_success_rate * 100.0,
            h.recovery_1turn_rate * 100.0,
            h.recovered_1turn_total,
            h.failed_events_total
        ));
        out.push_str(&format!(
            "  Byte Compression           : {:.1}% ({} B raw -> {} B out)\n",
            h.compression_savings_ratio * 100.0,
            h.raw_bytes_total,
            h.out_bytes_total
        ));

        if !resp.by_agent.is_empty() {
            out.push_str("\n[By Coding Agent]\n");
            out.push_str(
                "  Agent            Cells   Ops/Cell   Success   TurnsSaved   TokensSaved\n",
            );
            for ag in &resp.by_agent {
                out.push_str(&format!(
                    "  {:<16} {:>5}   {:>8.2}   {:>6.1}%   {:>10}   {:>11}\n",
                    ag.agent_kind,
                    ag.cells_total,
                    ag.avg_ops_per_cell,
                    ag.success_rate * 100.0,
                    ag.turns_saved,
                    ag.direct_tokens_saved
                        .saturating_add(ag.replay_tokens_saved),
                ));
            }
        }

        if !resp.errors.is_empty() {
            out.push_str("\n[Top Error Taxonomy & 1-Turn Self-Healing]\n");
            for err in resp.errors.iter().take(6) {
                out.push_str(&format!(
                    "  {}/{} : {} ({:.1}%, 1-turn recovery {:.1}%)\n",
                    err.err_cat,
                    err.err_sub,
                    err.count,
                    err.share * 100.0,
                    err.recovery_1turn_rate * 100.0
                ));
            }
        }

        if !resp.sequences.is_empty() {
            out.push_str("\n[Top Tool Sequence Motifs]\n");
            for seq in resp.sequences.iter().take(5) {
                out.push_str(&format!(
                    "  {:<28} count={}  avg={:.0}ms  err={:.1}%\n",
                    seq.seq_motif,
                    seq.count,
                    seq.avg_dur_ms,
                    seq.error_rate * 100.0
                ));
            }
        }
    }

    if let Some(cmp) = compare {
        out.push_str(&format!(
            "\n[Version Comparison: {} vs {}]\n",
            cmp.cohort_a.label, cmp.cohort_b.label
        ));
        out.push_str("  Metric                       A          B        Delta\n");
        for row in &cmp.diffs {
            let fmt_v = |v: f64| {
                if row.unit == "pct" {
                    format!("{:>7.1}%", v * 100.0)
                } else {
                    format!("{:>8.2}", v)
                }
            };
            let fmt_d = if row.unit == "pct" {
                format!("{:+.1} pp", row.delta * 100.0)
            } else {
                format!("{:+.2}", row.delta)
            };
            let tag = match row.improved {
                Some(true) => " [improved]",
                Some(false) => " [regressed]",
                None => "",
            };
            out.push_str(&format!(
                "  {:<26} {}   {}   {}{}\n",
                row.metric_id,
                fmt_v(row.val_a),
                fmt_v(row.val_b),
                fmt_d,
                tag
            ));
        }
    }

    out
}
