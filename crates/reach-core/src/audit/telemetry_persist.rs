//! Single-writer atomic persistence for privacy-preserving telemetry (`<state_dir>/telemetry.json`).
//!
//! Exclusively written by the `Audit` background worker thread:
//! - Periodic `60s` dirty throttle + graceful `Flush` / `Shutdown` persistence
//! - Excludes `recent_friction` (strictly zero `principal` identifiers written to disk)
//! - `reset_epoch` double-check before and after owner-only temp file write (`0600` / Windows DACL)
//!   with short Windows sharing-violation backoff (`5ms -> 15ms -> 30ms`) so `/api/metrics/reset`
//!   can never have pre-reset counters resurrected by an in-flight snapshot.

use super::telemetry::{
    AgentTelemetryStats, CodeModeStats, ErgonomicsStats, FrictionKeyCount, InnerOpStats, Telemetry,
    ToolStats,
};
use crate::auth::create_owner_only_temp_file;
use crate::types::CodingAgentKind;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::Path,
    time::Duration,
};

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
