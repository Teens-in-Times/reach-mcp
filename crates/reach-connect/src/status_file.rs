//! Multi-endpoint connector status snapshot schema and atomic file persistence.

use crate::{
    sanitize::sanitize_tunnel_error,
    status::{ConnectStatus, now_unix},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    sync::{
        Arc,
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

static STATUS_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectEndpointStatus {
    pub name: String,
    pub kind: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub reconnects: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected_since_unix: Option<u64>,
    pub updated_at_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectStatusSnapshot {
    pub version: u32,
    pub pid: u32,
    pub updated_at_unix: u64,
    pub target: String,
    pub endpoints: Vec<ConnectEndpointStatus>,
}

/// Shared registry of all active endpoints managed by a `reach-connect` instance.
pub struct StatusRegistry {
    target: String,
    entries: Vec<(&'static str, ConnectStatus)>,
    notify: Arc<Notify>,
}

impl StatusRegistry {
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            entries: Vec::new(),
            notify: Arc::new(Notify::new()),
        }
    }

    pub fn register(&mut self, kind: &'static str, name: impl Into<String>) -> ConnectStatus {
        let status = ConnectStatus::with_notifier(name, true, Arc::clone(&self.notify));
        self.entries.push((kind, status.clone()));
        status
    }

    pub fn snapshot(&self, force_stopped: bool) -> ConnectStatusSnapshot {
        let now_s = now_unix();
        let endpoints = self
            .entries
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
                }
            })
            .collect();
        ConnectStatusSnapshot {
            version: STATUS_SCHEMA_VERSION,
            pid: std::process::id(),
            updated_at_unix: now_s,
            target: self.target.clone(),
            endpoints,
        }
    }
}

/// Atomically persist a status snapshot to `path` via a same-directory temp file + rename.
pub fn write_status_snapshot_atomic(path: &Path, snapshot: &ConnectStatusSnapshot) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create status dir '{}'", parent.display()))?;

    let payload = serde_json::to_vec_pretty(snapshot)
        .context("failed to serialize connect status snapshot")?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_else(|| "connect-status.json".into());
    let seq = STATUS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

    let write_res = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path).with_context(|| {
            format!("failed to create temp status file '{}'", tmp_path.display())
        })?;
        file.write_all(&payload)?;
        file.sync_all()?;
        drop(file);
        rename_with_retry(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn rename_with_retry(src: &Path, dst: &Path) -> Result<()> {
    let mut last_err = None;
    for attempt in 0..4 {
        match fs::rename(src, dst) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt < 3 {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }
    Err(last_err
        .map(anyhow::Error::from)
        .unwrap_or_else(|| anyhow::anyhow!("rename failed")))
    .with_context(|| format!("failed to atomically replace '{}'", dst.display()))
}

/// Read and parse a bounded status snapshot file (`<= 64 KiB`, rejecting symlinks).
pub fn read_status_snapshot(path: &Path) -> Result<Option<ConnectStatusSnapshot>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("failed to stat '{}'", path.display())),
    };
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "status file '{}' must be a regular file",
        path.display()
    );
    ensure!(
        meta.len() <= MAX_STATUS_FILE_BYTES,
        "status file '{}' exceeds {MAX_STATUS_FILE_BYTES}-byte limit",
        path.display()
    );
    let file = {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios"
        ))]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            const O_NOFOLLOW: i32 = 0x0002_0000;
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            const O_NOFOLLOW: i32 = 0x0100;
            opts.custom_flags(O_NOFOLLOW);
        }
        let f = opts
            .open(path)
            .with_context(|| format!("failed to open status file '{}'", path.display()))?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt as _;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            let fmeta = f
                .metadata()
                .with_context(|| format!("failed to stat status file '{}'", path.display()))?;
            ensure!(
                (fmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
                "status file '{}' changed into a reparse point during open",
                path.display()
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let fmeta = f.metadata().with_context(|| {
                format!("failed to stat opened status file '{}'", path.display())
            })?;
            ensure!(
                fmeta.dev() == meta.dev() && fmeta.ino() == meta.ino(),
                "status file '{}' changed during open (possible symlink swap)",
                path.display()
            );
        }
        f
    };
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_STATUS_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read status file '{}'", path.display()))?;
    ensure!(
        (bytes.len() as u64) <= MAX_STATUS_FILE_BYTES,
        "status file '{}' exceeded {MAX_STATUS_FILE_BYTES}-byte limit during read",
        path.display()
    );
    let snap: ConnectStatusSnapshot = serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse status JSON '{}'", path.display()))?;
    ensure!(
        snap.version == STATUS_SCHEMA_VERSION,
        "unsupported status snapshot version {}",
        snap.version
    );
    Ok(Some(snap))
}

/// Spawn a single serialized writer task flushing status on every change and every 15s heartbeat.
pub fn spawn_status_writer(
    path: PathBuf,
    registry: Arc<StatusRegistry>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(STATUS_HEARTBEAT_SECS));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let snap = registry.snapshot(false);
            let p = path.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = write_status_snapshot_atomic(&p, &snap);
            })
            .await;

            tokio::select! {
                _ = stop.cancelled() => break,
                _ = registry.notify.notified() => {}
                _ = ticker.tick() => {}
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_snapshot_write_sanitizes_and_marks_stopped() {
        let dir = std::env::temp_dir().join(format!(
            "reach-connect-status-file-{}-{}",
            std::process::id(),
            STATUS_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        let status_path = dir.join("connect-status.json");

        let mut reg = StatusRegistry::new("127.0.0.1:42373");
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

        let snap = reg.snapshot(false);
        write_status_snapshot_atomic(&status_path, &snap).unwrap();

        let loaded = read_status_snapshot(&status_path).unwrap().unwrap();
        assert_eq!(loaded.version, 1);
        assert_eq!(loaded.target, "127.0.0.1:42373");
        assert_eq!(loaded.endpoints.len(), 2);
        assert_eq!(loaded.endpoints[0].name, "primary-ssh");
        assert_eq!(loaded.endpoints[0].kind, "ssh");
        assert_eq!(loaded.endpoints[0].reconnects, 1);
        let detail = loaded.endpoints[0].detail.as_deref().unwrap_or("");
        assert!(!detail.contains("supersecret"));
        assert!(!detail.contains("/home/alice"));
        assert_eq!(loaded.endpoints[1].state, "connected");
        assert!(loaded.endpoints[1].connected_since_unix.is_some());

        let stopped = reg.snapshot(true);
        write_status_snapshot_atomic(&status_path, &stopped).unwrap();
        let loaded_stopped = read_status_snapshot(&status_path).unwrap().unwrap();
        assert!(
            loaded_stopped
                .endpoints
                .iter()
                .all(|e| e.state == "stopped")
        );
        assert!(
            loaded_stopped
                .endpoints
                .iter()
                .all(|e| e.connected_since_unix.is_none() && e.detail.is_none())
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
