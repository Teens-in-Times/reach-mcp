//! Trend series, 2-tier error/tip 1-turn recovery matrix, sequence motifs,
//! parameter presence heatmap, idiom bitmask, and per-agent rollups for Telemetry v2.

use super::{
    AgentV2Rollup, ErrorBreakdownRow, IdiomAdoptionSummary, IdiomBarRow, ParamMatrixRow,
    SequenceMotifRow, TelemetryQueryFilter, TipRecoveryRow, TrendPoint, build_events_where,
    build_rollups_where, empty_param_matrix, format_day_utc_ms, has_any_null_prior_saved_tok,
    query_hero_for_range,
};
use crate::audit::telemetry_v2::{
    IDIOM_CD, IDIOM_FENCE, IDIOM_HELP, IDIOM_INPUTS, IDIOM_LOAD, IDIOM_LOAD_SPILL,
    IDIOM_PROMISE_ALL, IDIOM_RAW_OBJ, IDIOM_STORE, IDIOM_UNPACK,
};
use crate::types::CodingAgentKind;
use rusqlite::{Connection, params_from_iter};
use std::collections::BTreeMap;

pub(super) fn query_trend_series(
    conn: &Connection,
    filter: &TelemetryQueryFilter,
    min_ts: Option<i64>,
    hourly: bool,
) -> Vec<TrendPoint> {
    let ev_clause = build_events_where(
        "",
        min_ts,
        None,
        filter.version.as_deref(),
        filter.agent,
        filter.profile.as_deref(),
    );

    if hourly {
        const MS_PER_HOUR: i64 = 3_600_000;
        #[derive(Default)]
        struct HourAcc {
            label: String,
            calls: u64,
            cells_total: u64,
            errors: u64,
            ops: u64,
            d_tok: u64,
            r_tok: u64,
        }
        let format_hour_utc_ms = |ts_ms: i64| -> String {
            let hr = (ts_ms.max(0) / MS_PER_HOUR).rem_euclid(24);
            format!("{hr:02}:00")
        };

        let mut by_hour: BTreeMap<i64, HourAcc> = BTreeMap::new();
        let has_null_prior = has_any_null_prior_saved_tok(conn);
        let sql = if !has_null_prior {
            format!(
                "SELECT
                    (ts_ms / 3600000) * 3600000 AS bucket_ts,
                    strftime('%H:00', MAX(0, ts_ms) / 1000, 'unixepoch') AS lbl,
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN outer_tool IN ('Explore', 'Exec') THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN ok = 0 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(inner_ops_count), 0),
                    COALESCE(SUM(MAX(0, raw_bytes - out_bytes) / 4), 0),
                    COALESCE(SUM(COALESCE(prior_saved_tok, 0) + (turns_saved * ctx_floor_tokens)), 0)
                FROM telemetry_events
                {}
                GROUP BY bucket_ts
                ORDER BY bucket_ts ASC;",
                ev_clause.where_sql
            )
        } else {
            format!(
                "WITH sess_ranked AS (
                    SELECT
                        id, ts_ms, reach_version, profile_tag, agent_kind, outer_tool,
                        inner_ops_count, turns_saved, raw_bytes, out_bytes, ok,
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
                    (ts_ms / 3600000) * 3600000 AS bucket_ts,
                    strftime('%H:00', MAX(0, ts_ms) / 1000, 'unixepoch') AS lbl,
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN outer_tool IN ('Explore', 'Exec') THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN ok = 0 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(inner_ops_count), 0),
                    COALESCE(SUM(MAX(0, raw_bytes - out_bytes) / 4), 0),
                    COALESCE(SUM(marginal_replay_tok), 0)
                FROM sess_ranked
                {}
                GROUP BY bucket_ts
                ORDER BY bucket_ts ASC;",
                ev_clause.where_sql
            )
        };
        if let Ok(mut stmt) = conn.prepare(&sql)
            && let Ok(rows) = stmt.query_map(params_from_iter(ev_clause.params.iter()), |r| {
                Ok((
                    r.get::<_, i64>(0).unwrap_or(0),
                    r.get::<_, String>(1).unwrap_or_default(),
                    r.get::<_, i64>(2).unwrap_or(0).max(0) as u64,
                    r.get::<_, i64>(3).unwrap_or(0).max(0) as u64,
                    r.get::<_, i64>(4).unwrap_or(0).max(0) as u64,
                    r.get::<_, i64>(5).unwrap_or(0).max(0) as u64,
                    r.get::<_, i64>(6).unwrap_or(0).max(0) as u64,
                    r.get::<_, i64>(7).unwrap_or(0).max(0) as u64,
                ))
            })
        {
            for (ts_ms, label, calls, cells, errs, ops, d_tok, r_tok) in rows.flatten() {
                let e = by_hour.entry(ts_ms).or_insert_with(|| HourAcc {
                    label: if label.is_empty() {
                        format_hour_utc_ms(ts_ms)
                    } else {
                        label
                    },
                    ..Default::default()
                });
                e.calls = e.calls.saturating_add(calls);
                e.cells_total = e.cells_total.saturating_add(cells);
                e.errors = e.errors.saturating_add(errs);
                e.ops = e.ops.saturating_add(ops);
                e.d_tok = e.d_tok.saturating_add(d_tok);
                e.r_tok = e.r_tok.saturating_add(r_tok);
            }
        }

        // Merge same-window daily rollups (created if high-volume 100k-row archival ran within 24h)
        // so the 24h trend series stays consistent with `query_hero_for_range`.
        let min_day = min_ts.map(format_day_utc_ms);
        let min_hour_ts = min_ts
            .map(|m| (m.max(0) / MS_PER_HOUR) * MS_PER_HOUR)
            .unwrap_or(0);
        let ro_clause = build_rollups_where(
            min_day.as_deref(),
            None,
            filter.version.as_deref(),
            filter.agent,
            filter.profile.as_deref(),
        );
        let ro_sql = format!(
            "SELECT
                CAST(strftime('%s', day_utc) AS INTEGER) * 1000,
                COALESCE(SUM(CASE WHEN events_total > 0 THEN events_total ELSE cells_total END), 0),
                COALESCE(SUM(cells_total), 0),
                COALESCE(SUM(CASE WHEN events_total > 0 THEN MAX(0, events_total - events_ok) ELSE MAX(0, cells_total - cells_ok) END), 0),
                COALESCE(SUM(inner_ops_total), 0),
                COALESCE(SUM(MAX(0, raw_bytes_total - out_bytes_total) / 4), 0),
                COALESCE(SUM(replay_tok_saved), 0)
             FROM telemetry_daily_rollups
             {}
             GROUP BY day_utc;",
            ro_clause.where_sql
        );
        if let Ok(mut stmt) = conn.prepare(&ro_sql)
            && let Ok(rows) = stmt.query_map(params_from_iter(ro_clause.params.iter()), |r| {
                Ok((
                    r.get::<_, i64>(0).unwrap_or(0),
                    r.get::<_, i64>(1).unwrap_or(0).max(0) as u64,
                    r.get::<_, i64>(2).unwrap_or(0).max(0) as u64,
                    r.get::<_, i64>(3).unwrap_or(0).max(0) as u64,
                    r.get::<_, i64>(4).unwrap_or(0).max(0) as u64,
                    r.get::<_, i64>(5).unwrap_or(0).max(0) as u64,
                    r.get::<_, i64>(6).unwrap_or(0).max(0) as u64,
                ))
            })
        {
            for (day_ts, calls, cells, errs, ops, d_tok, r_tok) in rows.flatten() {
                let bucket_ts = (day_ts.max(min_hour_ts) / MS_PER_HOUR) * MS_PER_HOUR;
                let e = by_hour.entry(bucket_ts).or_insert_with(|| HourAcc {
                    label: format_hour_utc_ms(bucket_ts),
                    ..Default::default()
                });
                e.calls = e.calls.saturating_add(calls);
                e.cells_total = e.cells_total.saturating_add(cells);
                e.errors = e.errors.saturating_add(errs);
                e.ops = e.ops.saturating_add(ops);
                e.d_tok = e.d_tok.saturating_add(d_tok);
                e.r_tok = e.r_tok.saturating_add(r_tok);
            }
        }

        return by_hour
            .into_iter()
            .map(|(ts_ms, acc)| TrendPoint {
                bucket_key: ts_ms.to_string(),
                label: acc.label,
                ts_ms,
                calls: acc.calls,
                cells_total: acc.cells_total,
                errors: acc.errors,
                error_rate: if acc.calls > 0 {
                    acc.errors as f64 / acc.calls as f64
                } else {
                    0.0
                },
                direct_tokens_saved: acc.d_tok,
                replay_tokens_saved: acc.r_tok,
                tokens_saved: acc.d_tok.saturating_add(acc.r_tok),
                avg_ops_per_cell: if acc.cells_total > 0 {
                    acc.ops as f64 / acc.cells_total as f64
                } else {
                    0.0
                },
            })
            .collect();
    }

    #[derive(Default)]
    struct DayAcc {
        ts_ms: i64,
        calls: u64,
        cells_total: u64,
        errors: u64,
        ops: u64,
        d_tok: u64,
        r_tok: u64,
    }

    // Daily buckets merging `telemetry_daily_rollups` + live `telemetry_events`.
    let mut by_day: BTreeMap<String, DayAcc> = BTreeMap::new();
    let has_null_prior = has_any_null_prior_saved_tok(conn);
    let ev_sql = if !has_null_prior {
        format!(
            "SELECT
                strftime('%Y-%m-%d', MAX(0, ts_ms) / 1000, 'unixepoch') AS day_key,
                MIN(ts_ms),
                COUNT(*),
                COALESCE(SUM(CASE WHEN outer_tool IN ('Explore', 'Exec') THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN ok = 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(inner_ops_count), 0),
                COALESCE(SUM(MAX(0, raw_bytes - out_bytes) / 4), 0),
                COALESCE(SUM(COALESCE(prior_saved_tok, 0) + (turns_saved * ctx_floor_tokens)), 0)
            FROM telemetry_events
            {}
            GROUP BY day_key;",
            ev_clause.where_sql
        )
    } else {
        format!(
            "WITH sess_ranked AS (
                SELECT
                    id, ts_ms, reach_version, profile_tag, agent_kind, outer_tool,
                    inner_ops_count, turns_saved, raw_bytes, out_bytes, ok,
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
                strftime('%Y-%m-%d', MAX(0, ts_ms) / 1000, 'unixepoch') AS day_key,
                MIN(ts_ms),
                COUNT(*),
                COALESCE(SUM(CASE WHEN outer_tool IN ('Explore', 'Exec') THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN ok = 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(inner_ops_count), 0),
                COALESCE(SUM(MAX(0, raw_bytes - out_bytes) / 4), 0),
                COALESCE(SUM(marginal_replay_tok), 0)
            FROM sess_ranked
            {}
            GROUP BY day_key;",
            ev_clause.where_sql
        )
    };
    if let Ok(mut stmt) = conn.prepare(&ev_sql)
        && let Ok(rows) = stmt.query_map(params_from_iter(ev_clause.params.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1).unwrap_or(0),
                r.get::<_, i64>(2).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(3).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(4).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(5).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(6).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(7).unwrap_or(0).max(0) as u64,
            ))
        })
    {
        for (day, ts, calls, cells, errs, ops, d_tok, r_tok) in rows.flatten() {
            let e = by_day.entry(day).or_insert_with(|| DayAcc {
                ts_ms: ts,
                ..Default::default()
            });
            e.calls = e.calls.saturating_add(calls);
            e.cells_total = e.cells_total.saturating_add(cells);
            e.errors = e.errors.saturating_add(errs);
            e.ops = e.ops.saturating_add(ops);
            e.d_tok = e.d_tok.saturating_add(d_tok);
            e.r_tok = e.r_tok.saturating_add(r_tok);
        }
    }

    let min_day = min_ts.map(format_day_utc_ms);
    let ro_clause = build_rollups_where(
        min_day.as_deref(),
        None,
        filter.version.as_deref(),
        filter.agent,
        filter.profile.as_deref(),
    );
    let ro_sql = format!(
        "SELECT
            day_utc,
            CAST(strftime('%s', day_utc) AS INTEGER) * 1000,
            COALESCE(SUM(CASE WHEN events_total > 0 THEN events_total ELSE cells_total END), 0),
            COALESCE(SUM(cells_total), 0),
            COALESCE(SUM(CASE WHEN events_total > 0 THEN MAX(0, events_total - events_ok) ELSE MAX(0, cells_total - cells_ok) END), 0),
            COALESCE(SUM(inner_ops_total), 0),
            COALESCE(SUM(MAX(0, raw_bytes_total - out_bytes_total) / 4), 0),
            COALESCE(SUM(replay_tok_saved), 0)
         FROM telemetry_daily_rollups
         {}
         GROUP BY day_utc;",
        ro_clause.where_sql
    );
    if let Ok(mut stmt) = conn.prepare(&ro_sql)
        && let Ok(rows) = stmt.query_map(params_from_iter(ro_clause.params.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1).unwrap_or(0),
                r.get::<_, i64>(2).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(3).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(4).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(5).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(6).unwrap_or(0).max(0) as u64,
                r.get::<_, i64>(7).unwrap_or(0).max(0) as u64,
            ))
        })
    {
        for (day, ts, calls, cells, errs, ops, d_tok, r_tok) in rows.flatten() {
            let e = by_day.entry(day).or_insert_with(|| DayAcc {
                ts_ms: ts,
                ..Default::default()
            });
            e.calls = e.calls.saturating_add(calls);
            e.cells_total = e.cells_total.saturating_add(cells);
            e.errors = e.errors.saturating_add(errs);
            e.ops = e.ops.saturating_add(ops);
            e.d_tok = e.d_tok.saturating_add(d_tok);
            e.r_tok = e.r_tok.saturating_add(r_tok);
        }
    }

    by_day
        .into_iter()
        .map(|(day, acc)| {
            let label = day.get(5..).unwrap_or(&day).to_owned();
            TrendPoint {
                bucket_key: day,
                label,
                ts_ms: acc.ts_ms,
                calls: acc.calls,
                cells_total: acc.cells_total,
                errors: acc.errors,
                error_rate: if acc.calls > 0 {
                    acc.errors as f64 / acc.calls as f64
                } else {
                    0.0
                },
                direct_tokens_saved: acc.d_tok,
                replay_tokens_saved: acc.r_tok,
                tokens_saved: acc.d_tok.saturating_add(acc.r_tok),
                avg_ops_per_cell: if acc.cells_total > 0 {
                    acc.ops as f64 / acc.cells_total as f64
                } else {
                    0.0
                },
            }
        })
        .collect()
}

pub(super) fn query_errors_and_tips(
    conn: &Connection,
    filter: &TelemetryQueryFilter,
    min_ts: Option<i64>,
) -> (Vec<ErrorBreakdownRow>, Vec<TipRecoveryRow>) {
    let clause = build_events_where(
        "e.",
        min_ts,
        None,
        filter.version.as_deref(),
        filter.agent,
        filter.profile.as_deref(),
    );
    let extra_fail = if clause.where_sql.is_empty() {
        "WHERE e.ok = 0 AND e.err_cat IS NOT NULL".to_owned()
    } else {
        format!(
            "{} AND e.ok = 0 AND e.err_cat IS NOT NULL",
            clause.where_sql
        )
    };
    let err_sql = format!(
        "WITH filtered AS (
            SELECT
                e.err_cat AS err_cat,
                COALESCE(e.err_sub, 'other') AS err_sub,
                e.tip_emitted AS tip_emitted,
                COALESCE((
                    SELECT n.recovered_prev
                    FROM telemetry_events n
                    WHERE n.sess_hash = e.sess_hash
                      AND (n.turn_idx > e.turn_idx OR (n.turn_idx = e.turn_idx AND n.id > e.id))
                    ORDER BY n.turn_idx ASC, n.id ASC
                    LIMIT 1
                ), 0) AS next_rec
            FROM telemetry_events e
            {extra_fail}
        ),
        tip_ranked AS (
            SELECT
                err_cat,
                err_sub,
                tip_emitted,
                ROW_NUMBER() OVER (
                    PARTITION BY err_cat, err_sub
                    ORDER BY COUNT(*) DESC, tip_emitted ASC
                ) AS rn
            FROM filtered
            WHERE tip_emitted IS NOT NULL
            GROUP BY err_cat, err_sub, tip_emitted
        )
        SELECT
            f.err_cat,
            f.err_sub,
            COUNT(*) AS cnt,
            (
                SELECT t.tip_emitted FROM tip_ranked t
                WHERE t.err_cat = f.err_cat AND t.err_sub = f.err_sub AND t.rn = 1
            ) AS modal_tip,
            COALESCE(SUM(CASE WHEN f.next_rec = 1 THEN 1 ELSE 0 END), 0) AS rec_cnt
        FROM filtered f
        GROUP BY f.err_cat, f.err_sub
        ORDER BY cnt DESC, f.err_cat ASC, f.err_sub ASC
        LIMIT 24;"
    );

    let mut errors = Vec::new();
    let mut total_err = 0u64;
    if let Ok(mut stmt) = conn.prepare(&err_sql)
        && let Ok(rows) = stmt.query_map(params_from_iter(clause.params.iter()), |r| {
            let err_cat = r.get::<_, String>(0)?;
            let err_sub = r.get::<_, String>(1)?;
            let count = r.get::<_, i64>(2).unwrap_or(0).max(0) as u64;
            let primary_tip = r.get::<_, Option<String>>(3).unwrap_or(None);
            let recovered_count = r.get::<_, i64>(4).unwrap_or(0).max(0) as u64;
            Ok(ErrorBreakdownRow {
                err_cat,
                err_sub,
                count,
                share: 0.0,
                primary_tip,
                recovered_count,
                recovery_1turn_rate: if count > 0 {
                    (recovered_count as f64 / count as f64).clamp(0.0, 1.0)
                } else {
                    0.0
                },
            })
        })
    {
        for item in rows.flatten() {
            total_err = total_err.saturating_add(item.count);
            errors.push(item);
        }
    }
    if total_err > 0 {
        for row in &mut errors {
            row.share = row.count as f64 / total_err as f64;
        }
    }

    let extra_tip = if clause.where_sql.is_empty() {
        "WHERE e.tip_emitted IS NOT NULL".to_owned()
    } else {
        format!("{} AND e.tip_emitted IS NOT NULL", clause.where_sql)
    };
    let tip_sql = format!(
        "WITH filtered_tips AS (
            SELECT
                e.tip_emitted AS tip_emitted,
                COALESCE((
                    SELECT n.recovered_prev
                    FROM telemetry_events n
                    WHERE n.sess_hash = e.sess_hash
                      AND (n.turn_idx > e.turn_idx OR (n.turn_idx = e.turn_idx AND n.id > e.id))
                    ORDER BY n.turn_idx ASC, n.id ASC
                    LIMIT 1
                ), 0) AS next_rec
            FROM telemetry_events e
            {extra_tip}
        )
        SELECT
            tip_emitted,
            COUNT(*) AS cnt,
            COALESCE(SUM(CASE WHEN next_rec = 1 THEN 1 ELSE 0 END), 0) AS rec_cnt
        FROM filtered_tips
        GROUP BY tip_emitted
        ORDER BY cnt DESC, tip_emitted ASC;"
    );

    let mut tips = Vec::new();
    if let Ok(mut stmt) = conn.prepare(&tip_sql)
        && let Ok(rows) = stmt.query_map(params_from_iter(clause.params.iter()), |r| {
            let tip_emitted = r.get::<_, String>(0)?;
            let emitted_count = r.get::<_, i64>(1).unwrap_or(0).max(0) as u64;
            let recovered_count = r.get::<_, i64>(2).unwrap_or(0).max(0) as u64;
            Ok(TipRecoveryRow {
                tip_emitted,
                emitted_count,
                recovered_count,
                recovery_1turn_rate: if emitted_count > 0 {
                    (recovered_count as f64 / emitted_count as f64).clamp(0.0, 1.0)
                } else {
                    0.0
                },
            })
        })
    {
        for item in rows.flatten() {
            tips.push(item);
        }
    }
    (errors, tips)
}

pub(super) fn query_sequences(
    conn: &Connection,
    filter: &TelemetryQueryFilter,
    min_ts: Option<i64>,
) -> Vec<SequenceMotifRow> {
    let clause = build_events_where(
        "",
        min_ts,
        None,
        filter.version.as_deref(),
        filter.agent,
        filter.profile.as_deref(),
    );
    let extra = if clause.where_sql.is_empty() {
        "WHERE seq_motif != ''".to_owned()
    } else {
        format!("{} AND seq_motif != ''", clause.where_sql)
    };
    let sql = format!(
        "SELECT
            seq_motif,
            COUNT(*) AS cnt,
            AVG(CAST(dur_ms AS REAL)),
            AVG(CASE WHEN ok = 0 THEN 1.0 ELSE 0.0 END),
            AVG(CAST(inner_ops_count AS REAL))
         FROM telemetry_events
         {extra}
         GROUP BY seq_motif
         ORDER BY cnt DESC, seq_motif ASC
         LIMIT 12;"
    );
    let mut out = Vec::new();
    let mut sum_cnt = 0u64;
    if let Ok(mut stmt) = conn.prepare(&sql)
        && let Ok(rows) = stmt.query_map(params_from_iter(clause.params.iter()), |r| {
            let count = r.get::<_, i64>(1).unwrap_or(0).max(0) as u64;
            Ok(SequenceMotifRow {
                seq_motif: r.get::<_, String>(0)?,
                count,
                share: 0.0,
                avg_dur_ms: r.get::<_, f64>(2).unwrap_or(0.0),
                error_rate: r.get::<_, f64>(3).unwrap_or(0.0),
                avg_ops: r.get::<_, f64>(4).unwrap_or(0.0),
            })
        })
    {
        for row in rows.flatten() {
            sum_cnt = sum_cnt.saturating_add(row.count);
            out.push(row);
        }
    }
    if sum_cnt > 0 {
        for r in &mut out {
            r.share = r.count as f64 / sum_cnt as f64;
        }
    }
    out
}

pub(super) fn query_params_and_idioms(
    conn: &Connection,
    filter: &TelemetryQueryFilter,
    min_ts: Option<i64>,
) -> (BTreeMap<String, Vec<ParamMatrixRow>>, IdiomAdoptionSummary) {
    let mut matrix = empty_param_matrix();
    let mut idioms = IdiomAdoptionSummary::default();

    // 1. Idiom bitmask aggregation across `Explore` / `Exec` cells.
    let ev_clause = build_events_where(
        "",
        min_ts,
        None,
        filter.version.as_deref(),
        filter.agent,
        filter.profile.as_deref(),
    );
    let ev_extra = if ev_clause.where_sql.is_empty() {
        "WHERE outer_tool IN ('Explore', 'Exec')".to_owned()
    } else {
        format!(
            "{} AND outer_tool IN ('Explore', 'Exec')",
            ev_clause.where_sql
        )
    };
    let idiom_sql = format!(
        "SELECT
            COUNT(*),
            COALESCE(SUM(CASE WHEN (idioms_mask & {p}) != 0 THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN (idioms_mask & {cd}) != 0 THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN (idioms_mask & {inp}) != 0 THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN (idioms_mask & {st}) != 0 THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN (idioms_mask & {ld}) != 0 THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN (idioms_mask & {sp}) != 0 THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN (idioms_mask & {hp}) != 0 THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN (idioms_mask & {ro}) != 0 THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN (idioms_mask & {up}) != 0 THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN (idioms_mask & {fn_}) != 0 THEN 1 ELSE 0 END), 0)
         FROM telemetry_events
         {ev_extra};",
        p = IDIOM_PROMISE_ALL,
        cd = IDIOM_CD,
        inp = IDIOM_INPUTS,
        st = IDIOM_STORE,
        ld = IDIOM_LOAD,
        sp = IDIOM_LOAD_SPILL,
        hp = IDIOM_HELP,
        ro = IDIOM_RAW_OBJ,
        up = IDIOM_UNPACK,
        fn_ = IDIOM_FENCE,
    );
    if let Ok(mut stmt) = conn.prepare(&idiom_sql)
        && let Ok(counts) = stmt.query_row(params_from_iter(ev_clause.params.iter()), |r| {
            let mut arr = [0u64; 11];
            for (i, slot) in arr.iter_mut().enumerate() {
                *slot = r.get::<_, i64>(i).unwrap_or(0).max(0) as u64;
            }
            Ok(arr)
        })
    {
        let total = counts[0];
        idioms.exec_cells_total = total;
        let labels = [
            ("promise_all", counts[1]),
            ("cd", counts[2]),
            ("inputs", counts[3]),
            ("store", counts[4]),
            ("load", counts[5]),
            ("load_spill", counts[6]),
            ("help", counts[7]),
            ("raw_obj", counts[8]),
            ("unpack", counts[9]),
            ("fence", counts[10]),
        ];
        idioms.items = labels
            .into_iter()
            .map(|(id, count)| IdiomBarRow {
                id: id.to_owned(),
                count,
                rate: if total > 0 {
                    count as f64 / total as f64
                } else {
                    0.0
                },
            })
            .collect();
    }

    // 2. Inner op parameter presence + shell flavors + compact modes + call forms.
    let toc_clause = build_events_where(
        "e",
        min_ts,
        None,
        filter.version.as_deref(),
        filter.agent,
        filter.profile.as_deref(),
    );
    let toc_sql = format!(
        "SELECT c.op_name, c.agent_kind, c.call_form, c.keys_json, c.shell_flavor, c.compact_mode, c.ok
         FROM telemetry_op_calls c
         JOIN telemetry_events e ON e.id = c.event_id
         {};",
        toc_clause.where_sql
    );

    let mut op_totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut op_agent_totals: BTreeMap<(String, String), u64> = BTreeMap::new();
    if let Ok(mut stmt) = conn.prepare(&toc_sql)
        && let Ok(rows) = stmt.query_map(params_from_iter(toc_clause.params.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4).unwrap_or(None),
                r.get::<_, Option<String>>(5).unwrap_or(None),
                r.get::<_, i64>(6).unwrap_or(1) != 0,
            ))
        })
    {
        for (op_name, agent, call_form, keys_json, shell_flavor, compact_mode, ok) in rows.flatten()
        {
            idioms.op_calls_total = idioms.op_calls_total.saturating_add(1);
            if call_form == "pos" {
                idioms.pos_calls = idioms.pos_calls.saturating_add(1);
            } else {
                idioms.obj_calls = idioms.obj_calls.saturating_add(1);
            }
            if let Some(sf) = shell_flavor {
                let entry = idioms.shell_flavors.entry(sf).or_insert(0);
                *entry = entry.saturating_add(1);
            }
            if let Some(cm) = compact_mode {
                let entry = idioms.compact_modes.entry(cm).or_insert(0);
                *entry = entry.saturating_add(1);
            }

            let op_tot = op_totals.entry(op_name.clone()).or_insert(0);
            *op_tot = op_tot.saturating_add(1);
            let oa_tot = op_agent_totals
                .entry((op_name.clone(), agent.clone()))
                .or_insert(0);
            *oa_tot = oa_tot.saturating_add(1);

            if let Some(param_rows) = matrix.get_mut(&op_name)
                && let Ok(present_keys) = serde_json::from_str::<Vec<String>>(&keys_json)
            {
                for key in present_keys {
                    if let Some(pr) = param_rows.iter_mut().find(|r| r.param_key == key) {
                        pr.present_calls = pr.present_calls.saturating_add(1);
                        if !ok {
                            pr.error_calls = pr.error_calls.saturating_add(1);
                        }
                        let ag_cell = pr.by_agent.entry(agent.clone()).or_default();
                        ag_cell.present_calls = ag_cell.present_calls.saturating_add(1);
                        if !ok {
                            ag_cell.error_calls = ag_cell.error_calls.saturating_add(1);
                        }
                    }
                }
            }
        }
    }

    if idioms.op_calls_total > 0 {
        idioms.pos_rate = idioms.pos_calls as f64 / idioms.op_calls_total as f64;
    }

    for (op_name, rows) in &mut matrix {
        let total = op_totals.get(op_name).copied().unwrap_or(0);
        for row in rows.iter_mut() {
            row.total_calls = total;
            row.usage_rate = if total > 0 {
                row.present_calls as f64 / total as f64
            } else {
                0.0
            };
            row.error_rate = if row.present_calls > 0 {
                row.error_calls as f64 / row.present_calls as f64
            } else {
                0.0
            };
            for (agent, cell) in &mut row.by_agent {
                let ag_tot = op_agent_totals
                    .get(&(op_name.clone(), agent.clone()))
                    .copied()
                    .unwrap_or(0);
                cell.total_calls = ag_tot;
                cell.usage_rate = if ag_tot > 0 {
                    cell.present_calls as f64 / ag_tot as f64
                } else {
                    0.0
                };
                cell.error_rate = if cell.present_calls > 0 {
                    cell.error_calls as f64 / cell.present_calls as f64
                } else {
                    0.0
                };
            }
        }
        rows.sort_by(|a, b| {
            b.present_calls
                .cmp(&a.present_calls)
                .then_with(|| a.param_key.cmp(&b.param_key))
        });
    }

    (matrix, idioms)
}

pub(super) fn query_by_agent(
    conn: &Connection,
    filter: &TelemetryQueryFilter,
    min_ts: Option<i64>,
) -> Vec<AgentV2Rollup> {
    let mut out = Vec::new();
    for kind in CodingAgentKind::ALL {
        if let Some(only) = filter.agent
            && only != kind
        {
            continue;
        }
        let h = query_hero_for_range(
            conn,
            min_ts,
            None,
            filter.version.as_deref(),
            Some(kind),
            filter.profile.as_deref(),
        );
        if h.events_total == 0 {
            continue;
        }
        out.push(AgentV2Rollup {
            agent_kind: kind.as_str().to_owned(),
            cells_total: h.cells_total,
            cells_ok: h.cells_ok,
            inner_ops_total: h.inner_ops_total,
            turns_saved: h.turns_saved,
            avg_ops_per_cell: h.avg_ops_per_cell,
            success_rate: h.op_success_rate,
            direct_tokens_saved: h.direct_tokens_saved,
            replay_tokens_saved: h.context_replay_tokens_saved_floor,
            recovery_1turn_rate: h.recovery_1turn_rate,
        });
    }
    out.sort_by(|a, b| {
        b.cells_total
            .cmp(&a.cells_total)
            .then_with(|| a.agent_kind.cmp(&b.agent_kind))
    });
    out
}
