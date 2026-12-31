//! Multi-endpoint connector status snapshot schema and atomic file persistence.
//!
//! Supports dynamic registration/removal of endpoints so `connect.json` hot-reload
//! reflects added, removed, and restarted endpoints without restarting the daemon.

use crate::{
    sanitize::sanitize_tunnel_error,
    status::{ConnectStatus, now_unix},
    sync_util::{rwlock_read_or_recover, rwlock_write_or_recover},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

pub const STATUS_SCHEMA_VERSION: u32 = 1;
pub const STATUS_HEARTBEAT_SECS: u64 = 15;
pub const STATUS_STALE_SECS: u64 = 60;
pub const MAX_STATUS_FILE_BYTES: u64 = 64 * 1024;
pub const STATUS_ERROR_DEBOUNCE_MS: u64 = 250;

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectEndpointStatus {
    pub name: String,
    pub kind: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub reconnects: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected_since_unix: Option<u64>,
    pub updated_at_unix: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub active_streams: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub total_connections: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub bytes_tx: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub bytes_rx: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_expires_at_unix: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectStatusSnapshot {
    pub version: u32,
    pub pid: u32,
    pub updated_at_unix: u64,
    pub target: String,
    pub endpoints: Vec<ConnectEndpointStatus>,
}

/// Shared dynamically-updatable registry of all active endpoints managed by `reach-connect`.
pub struct StatusRegistry {
    target: RwLock<String>,
    entries: RwLock<Vec<(String, &'static str, ConnectStatus)>>,
    urgent_notify: Arc<Notify>,
    error_notify: Arc<Notify>,
    change_seq: Arc<AtomicU64>,
}

impl StatusRegistry {
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: RwLock::new(target.into()),
            entries: RwLock::new(Vec::new()),
            urgent_notify: Arc::new(Notify::new()),
            error_notify: Arc::new(Notify::new()),
            change_seq: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn set_target(&self, target: impl Into<String>) {
        *rwlock_write_or_recover(&self.target) = target.into();
        self.change_seq.fetch_add(1, Ordering::AcqRel);
        self.urgent_notify.notify_one();
    }

    pub fn register(&self, kind: &'static str, name: impl Into<String>) -> ConnectStatus {
        let name = name.into();
        let status = ConnectStatus::with_dual_notifiers(
            name.clone(),
            true,
            Arc::clone(&self.urgent_notify),
            Arc::clone(&self.error_notify),
            Arc::clone(&self.change_seq),
        );
        let mut entries = rwlock_write_or_recover(&self.entries);
        if let Some(existing) = entries.iter_mut().find(|(n, _, _)| n == &name) {
            *existing = (name, kind, status.clone());
        } else {
            entries.push((name, kind, status.clone()));
        }
        drop(entries);
        self.change_seq.fetch_add(1, Ordering::AcqRel);
        self.urgent_notify.notify_one();
        status
    }

    pub fn unregister(&self, name: &str) {
        let mut entries = rwlock_write_or_recover(&self.entries);
        entries.retain(|(n, _, _)| n != name);
        drop(entries);
        self.change_seq.fetch_add(1, Ordering::AcqRel);
        self.urgent_notify.notify_one();
    }

    pub fn snapshot(&self, force_stopped: bool) -> ConnectStatusSnapshot {
        let now_s = now_unix();
        let target = rwlock_read_or_recover(&self.target).clone();
        let entries: Vec<(&'static str, ConnectStatus)> = rwlock_read_or_recover(&self.entries)
            .iter()
            .map(|(_, kind, st)| (*kind, st.clone()))
            .collect();
        let endpoints = entries
            .iter()
            .map(|(kind, status)| {
                let snap = status.snapshot();
                ConnectEndpointStatus {
                    name: snap.name,
                    kind: (*kind).to_owned(),
                    state: if force_stopped {
                        "stopped".to_owned()
                    } else {
                        snap.state.to_owned()
                    },
                    last_error_kind: if force_stopped {
                        None
                    } else {
                        snap.last_error_kind.map(str::to_owned)
                    },
                    detail: if force_stopped {
                        None
                    } else {
                        snap.last_error.map(|raw| sanitize_tunnel_error(&raw))
                    },
                    reconnects: snap.attempts.saturating_sub(1),
                    connected_since_unix: if force_stopped {
                        None
                    } else {
                        snap.connected_since_unix
                    },
                    updated_at_unix: if force_stopped {
                        now_s
                    } else {
                        snap.updated_at_unix
                    },
                    active_streams: if force_stopped {
                        0
                    } else {
                        snap.active_streams
                    },
                    total_connections: snap.total_connections,
                    bytes_tx: snap.bytes_tx,
                    bytes_rx: snap.bytes_rx,
                    rtt_ms: if force_stopped { None } else { snap.rtt_ms },
                    current_epoch: snap.current_epoch,
                    cert_expires_at_unix: snap.cert_expires_at_unix,
                }
            })
            .collect();
        ConnectStatusSnapshot {
            version: STATUS_SCHEMA_VERSION,
            pid: std::process::id(),
            updated_at_unix: now_s,
            target,
            endpoints,
        }
    }
}

/// Atomically persist a status snapshot to `path` via a same-directory temp file + rename.
pub fn write_status_snapshot_atomic(path: &Path, snapshot: &ConnectStatusSnapshot) -> Result<()> {
    let payload = serde_json::to_vec_pretty(snapshot)
        .context("failed to serialize connect status snapshot")?;
    crate::fs_util::write_file_atomic(path, &payload, true)
        .with_context(|| format!("failed to atomically replace '{}'", path.display()))
}

/// Read and parse a bounded status snapshot file (`<= 64 KiB`, rejecting symlinks).
pub fn read_status_snapshot(path: &Path) -> Result<Option<ConnectStatusSnapshot>> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("failed to stat '{}'", path.display())),
    }
    let (bytes, _) = crate::fs_util::read_regular_file_bounded(
        path,
        true,
        MAX_STATUS_FILE_BYTES,
        "status file",
    )?;
    let snap: ConnectStatusSnapshot = serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse status JSON '{}'", path.display()))?;
    ensure!(
        snap.version == STATUS_SCHEMA_VERSION,
        "unsupported status snapshot version {}",
        snap.version
    );
    Ok(Some(snap))
}

/// Spawn a single serialized writer task flushing urgent state transitions immediately,
/// coalescing high-frequency `record_error_without_state_change` bursts into a 250ms trailing
/// window, and emitting a heartbeat snapshot every 15s.
pub fn spawn_status_writer(
    path: PathBuf,
    registry: Arc<StatusRegistry>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let period = Duration::from_secs(STATUS_HEARTBEAT_SECS);
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let initial_seq = registry.change_seq.load(Ordering::Acquire);
        let initial_snap = registry.snapshot(false);
        let initial_path = path.clone();
        let initial_ok = tokio::task::spawn_blocking(move || {
            write_status_snapshot_atomic(&initial_path, &initial_snap).is_ok()
        })
        .await
        .unwrap_or(false);
        let mut flushed_seq = if initial_ok {
            initial_seq
        } else {
            initial_seq.wrapping_sub(1)
        };

        let mut pending_error_deadline: Option<tokio::time::Instant> = None;
        loop {
            tokio::select! {
                biased;
                _ = stop.cancelled() => {
                    if registry.change_seq.load(Ordering::Acquire) != flushed_seq {
                        let snap = registry.snapshot(false);
                        let p = path.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = write_status_snapshot_atomic(&p, &snap);
                        })
                        .await;
                    }
                    break;
                }
                _ = registry.urgent_notify.notified() => {
                    pending_error_deadline = None;
                }
                _ = registry.error_notify.notified(), if pending_error_deadline.is_none() => {
                    pending_error_deadline = Some(
                        tokio::time::Instant::now()
                            + Duration::from_millis(STATUS_ERROR_DEBOUNCE_MS),
                    );
                    continue;
                }
                _ = async {
                    if let Some(dl) = pending_error_deadline {
                        tokio::time::sleep_until(dl).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    pending_error_deadline = None;
                }
                _ = ticker.tick() => {
                    pending_error_deadline = None;
                }
            }

            let candidate_seq = registry.change_seq.load(Ordering::Acquire);
            let snap = registry.snapshot(false);
            let p = path.clone();
            if tokio::task::spawn_blocking(move || write_status_snapshot_atomic(&p, &snap).is_ok())
                .await
                .unwrap_or(false)
            {
                flushed_seq = candidate_seq;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static STATUS_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    #[tokio::test]
    async fn spawn_status_writer_flushes_under_sustained_error_notify_burst() {
        let seq = STATUS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "reach-connect-status-burst-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let status_path = dir.join("connect-status.json");

        let reg = Arc::new(StatusRegistry::new("127.0.0.1:42373"));
        let gw = reg.register("gateway", "gw-main");
        gw.set("connected", None, false);

        let stop = CancellationToken::new();
        let writer = spawn_status_writer(status_path.clone(), Arc::clone(&reg), stop.clone());

        // Wait briefly for initial snapshot flush.
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Fire a continuous high-rate error storm without state transitions.
        let storm_stop = CancellationToken::new();
        let storm_stop_bg = storm_stop.clone();
        let gw_storm = gw.clone();
        let storm_task = tokio::spawn(async move {
            let mut n = 0u64;
            while !storm_stop_bg.is_cancelled() {
                n += 1;
                gw_storm.record_error_without_state_change(format!("transient-burst-{n}"));
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });

        // Within ~450ms (well past the 250ms debounce window), disk snapshot MUST flush despite continuous notifications.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(750);
        let mut flushed = false;
        while tokio::time::Instant::now() < deadline {
            if let Ok(bytes) = std::fs::read(&status_path)
                && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
                && val["endpoints"][0]["detail"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("transient-burst-"))
            {
                flushed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        storm_stop.cancel();
        let _ = storm_task.await;
        stop.cancel();
        let _ = writer.await;
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            flushed,
            "debounced status writer must flush under sustained error_notify burst without starvation"
        );
    }

    #[test]
    fn atomic_snapshot_write_sanitizes_preserves_metrics_and_supports_dynamic_unregister() {
        let dir = std::env::temp_dir().join(format!(
            "reach-connect-status-file-{}-{}",
            std::process::id(),
            STATUS_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        let status_path = dir.join("connect-status.json");

        let reg = StatusRegistry::new("127.0.0.1:42373");
        let ssh = reg.register("ssh", "primary-ssh");
        let tls = reg.register("tls", "direct-tls");
        ssh.set(
            "reconnecting",
            Some(
                "socks5://user:supersecret@127.0.0.1:7890 failed on /home/alice/.ssh/id_ed25519"
                    .into(),
            ),
            true,
        );
        ssh.set("reconnecting", None, true);
        tls.set("connected", None, false);
        tls.record_rtt_ms(18);
        tls.set_epoch(3);
        let _g = tls.enter_stream();
        tls.metrics().bytes_tx.fetch_add(100, Ordering::Relaxed);
        tls.metrics().bytes_rx.fetch_add(200, Ordering::Relaxed);

        let snap = reg.snapshot(false);
        write_status_snapshot_atomic(&status_path, &snap).unwrap();

        let loaded = read_status_snapshot(&status_path).unwrap().unwrap();
        assert_eq!(loaded.version, 1);
        assert_eq!(loaded.target, "127.0.0.1:42373");
        assert_eq!(loaded.endpoints.len(), 2);
        assert_eq!(loaded.endpoints[0].name, "primary-ssh");
        assert_eq!(loaded.endpoints[0].kind, "ssh");
        assert_eq!(loaded.endpoints[0].reconnects, 1);
        assert_eq!(
            loaded.endpoints[0].last_error_kind.as_deref(),
            Some("other")
        );
        let detail = loaded.endpoints[0].detail.as_deref().unwrap_or("");
        assert!(!detail.contains("supersecret"));
        assert!(!detail.contains("/home/alice"));
        assert_eq!(loaded.endpoints[1].state, "connected");
        assert_eq!(loaded.endpoints[1].active_streams, 1);
        assert_eq!(loaded.endpoints[1].total_connections, 1);
        assert_eq!(loaded.endpoints[1].bytes_tx, 100);
        assert_eq!(loaded.endpoints[1].bytes_rx, 200);
        assert_eq!(loaded.endpoints[1].rtt_ms, Some(18));
        assert_eq!(loaded.endpoints[1].current_epoch, Some(3));
        assert!(loaded.endpoints[1].connected_since_unix.is_some());

        reg.unregister("primary-ssh");
        assert_eq!(reg.snapshot(false).endpoints.len(), 1);

        let stopped = reg.snapshot(true);
        write_status_snapshot_atomic(&status_path, &stopped).unwrap();
        let loaded_stopped = read_status_snapshot(&status_path).unwrap().unwrap();
        assert!(
            loaded_stopped
                .endpoints
                .iter()
                .all(|e| e.state == "stopped" && e.active_streams == 0 && e.rtt_ms.is_none())
        );
        assert!(
            loaded_stopped
                .endpoints
                .iter()
                .all(|e| e.connected_since_unix.is_none() && e.detail.is_none())
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn status_writer_coalesces_error_bursts_and_flushes_pending_on_shutdown() {
        let dir = std::env::temp_dir().join(format!(
            "reach-connect-status-coalesce-{}-{}",
            std::process::id(),
            STATUS_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        let status_path = dir.join("connect-status.json");

        let reg = Arc::new(StatusRegistry::new("127.0.0.1:42373"));
        let gw = reg.register("gateway", "main-gw");
        gw.set("connected", None, false);

        let stop = CancellationToken::new();
        let writer = spawn_status_writer(status_path.clone(), Arc::clone(&reg), stop.clone());
        // Wait briefly for initial snapshot flush.
        tokio::time::sleep(Duration::from_millis(60)).await;

        // Fire 40 rapid error-only updates within a few milliseconds, then cancel before 250ms expires:
        // writer MUST coalesce the burst and flush the latest error ("err-39") on graceful stop!
        for i in 0..40 {
            gw.record_error_without_state_change(format!("dial failure err-{i}"));
        }
        stop.cancel();
        writer.await.unwrap();

        let final_snap = read_status_snapshot(&status_path).unwrap().unwrap();
        assert_eq!(final_snap.endpoints[0].state, "connected");
        assert_eq!(
            final_snap.endpoints[0].detail.as_deref(),
            Some("dial failure err-39")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn read_status_snapshot_rejects_symlink() {
        let dir = std::env::temp_dir().join(format!(
            "reach-connect-status-symlink-{}-{}",
            std::process::id(),
            STATUS_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real.json");
        fs::write(
            &target,
            r#"{"version":1,"pid":1,"updated_at_unix":0,"target":"x","endpoints":[]}"#,
        )
        .unwrap();
        let link = dir.join("connect-status.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(read_status_snapshot(&link).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
