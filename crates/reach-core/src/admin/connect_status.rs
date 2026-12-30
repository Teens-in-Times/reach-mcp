//! Read-only reader for `reach-connect` status snapshot files surfaced in `/api/state`.
//!
//! Strictly decoupled from `reach-connect` (zero crate dependency): parses a bounded
//! (`<= 64 KiB`) JSON snapshot and degrades to `None` on absence, corruption, or I/O error
//! so `/api/state` never fails.

use crate::{auth, config::Config};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::Read as _;

const MAX_CONNECT_STATUS_BYTES: u64 = 64 * 1024;
const CONNECT_STATUS_STALE_SECS: u64 = 60;
const EXPECTED_SCHEMA_VERSION: u32 = 1;
const MAX_ENDPOINTS: usize = 64;

#[derive(Deserialize, Serialize)]
struct RawConnectEndpoint {
    name: String,
    kind: String,
    state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_error_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    #[serde(default)]
    reconnects: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    connected_since_unix: Option<u64>,
    #[serde(default)]
    updated_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_streams: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    total_connections: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bytes_tx: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bytes_rx: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cert_expires_at_unix: Option<u64>,
}

#[derive(Deserialize)]
struct RawConnectSnapshot {
    version: u32,
    pid: u32,
    updated_at_unix: u64,
    target: String,
    #[serde(default)]
    endpoints: Vec<RawConnectEndpoint>,
}

pub(super) fn read_connect_status(config: &Config) -> Option<Value> {
    let path = config.connect_status_file();
    let mut file = crate::changes::open_regular_read(&path, true).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_CONNECT_STATUS_BYTES {
        return None;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    std::io::Read::by_ref(&mut file)
        .take(MAX_CONNECT_STATUS_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if (bytes.len() as u64) > MAX_CONNECT_STATUS_BYTES {
        return None;
    }
    let mut parsed: RawConnectSnapshot = serde_json::from_slice(&bytes).ok()?;
    if parsed.version != EXPECTED_SCHEMA_VERSION {
        return None;
    }
    if parsed.endpoints.len() > MAX_ENDPOINTS {
        parsed.endpoints.truncate(MAX_ENDPOINTS);
    }
    let now_s = auth::now();
    let age_secs = now_s.saturating_sub(parsed.updated_at_unix);
    let stale = age_secs > CONNECT_STATUS_STALE_SECS;
    Some(json!({
        "version": parsed.version,
        "pid": parsed.pid,
        "updated_at_unix": parsed.updated_at_unix,
        "age_secs": age_secs,
        "stale": stale,
        "target": parsed.target,
        "endpoints": parsed.endpoints,
    }))
}
