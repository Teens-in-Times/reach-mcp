//! Offline CLI `reach telemetry summary` and `reach telemetry clear` subcommands.

use super::args::TelemetryCommand;
use anyhow::{Result, bail};
use reach_core::{
    Config, ReachHome, TelemetryMode,
    audit::{
        telemetry_db::{
            clear_sqlite_db_on_disk_with_policy, clear_sqlite_db_up_to_ms, telemetry_now_ms,
            write_external_reset_marker,
        },
        telemetry_query::{
            RawMetricsCompareParams, RawMetricsQueryParams, TelemetryQueryFilter,
            compare_telemetry_db, format_cli_summary, query_telemetry_db,
        },
    },
};

fn parse_compare_range(raw: &str) -> Result<(String, String)> {
    let trimmed = raw.trim();
    let Some((lhs, rhs)) = trimmed.split_once("..") else {
        bail!("Invalid `--compare` range `{raw}`; expected `<v1>..<v2>` (e.g. `0.4.13..0.5.0`)");
    };
    let a = lhs.trim();
    let b = rhs.trim();
    if a.is_empty() || b.is_empty() {
        bail!("Invalid `--compare` range `{raw}`; both `<v1>` and `<v2>` must be non-empty");
    }
    Ok((a.to_owned(), b.to_owned()))
}

pub(crate) fn cmd_telemetry(
    home: &ReachHome,
    config: Option<&Config>,
    command: TelemetryCommand,
) -> Result<()> {
    let effective_mode = config.map_or_else(
        || reach_core::types::resolve_effective_telemetry_mode(TelemetryMode::Local),
        Config::effective_telemetry_mode,
    );
    match command {
        TelemetryCommand::Summary {
            version,
            compare,
            days,
        } => {
            let raw_q = RawMetricsQueryParams {
                window: None,
                days,
                version,
                agent: None,
                profile: None,
            };
            let filter = TelemetryQueryFilter::from_raw(&raw_q)
                .map_err(|e| anyhow::anyhow!("{}", e.message))?;
            let db_path = home.telemetry_db_file();
            let resp = query_telemetry_db(&db_path, effective_mode, 0, &filter)
                .map_err(|e| anyhow::anyhow!("{}", e.message))?;
            let cmp = match compare {
                Some(spec) => {
                    let (ver_a, ver_b) = parse_compare_range(&spec)?;
                    Some(
                        compare_telemetry_db(
                            &db_path,
                            &RawMetricsCompareParams {
                                ver_a: Some(ver_a),
                                ver_b: Some(ver_b),
                                days,
                                ..Default::default()
                            },
                        )
                        .map_err(|e| anyhow::anyhow!("{}", e.message))?,
                    )
                }
                None => None,
            };
            print!("{}", format_cli_summary(&resp, cmp.as_ref()));
            Ok(())
        }
        TelemetryCommand::Clear => {
            let daemon_online = super::serve::is_core_lock_held(home);
            let reset_marker = home.state_dir().join("telemetry.reset");
            let json_path = home.telemetry_file();
            let db_path = home.telemetry_db_file();
            let mut cleared_any = false;
            if daemon_online && home.state_dir().exists() {
                let _ = write_external_reset_marker(&home.state_dir());
            } else if reset_marker.exists() {
                let _ = std::fs::remove_file(&reset_marker);
            }
            let clear_cutoff_ms = telemetry_now_ms();
            if json_path.exists() {
                std::fs::remove_file(&json_path)?;
                cleared_any = true;
            }
            if clear_sqlite_db_on_disk_with_policy(&db_path, !daemon_online)? {
                cleared_any = true;
            }
            if daemon_online && db_path.exists() && reset_marker.exists() {
                // Drain any in-flight 500 ms writer batch queued right before `clear` ran,
                // without deleting newer post-clear events if the daemon already consumed
                // the reset marker or recorded fresh calls during the sleep window.
                std::thread::sleep(std::time::Duration::from_millis(550));
                if reset_marker.exists() && clear_sqlite_db_up_to_ms(&db_path, clear_cutoff_ms)? {
                    cleared_any = true;
                }
            }
            if cleared_any {
                println!(
                    "Cleared local telemetry data under {}",
                    home.state_dir().display()
                );
            } else {
                println!(
                    "No local telemetry files present under {}",
                    home.state_dir().display()
                );
            }
            if daemon_online {
                println!(
                    "Note: Reach Core is running; queued an in-memory reset marker for the next request. For immediate live reset of M0 gauges and pending buffers, use Workbench Clear (POST /api/metrics/reset)."
                );
            }
            Ok(())
        }
    }
}
