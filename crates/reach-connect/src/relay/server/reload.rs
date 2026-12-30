//! Cross-platform hot-reload coordinator for `reach-relay` TLS certificates and `nodes.json`.
//!
//! Uses content-addressed SHA-256 fingerprints (`read_canonical_file`) to atomically swap
//! `Arc<NodeRegistry>` and `TlsStreamAcceptor` on valid updates while keeping the previously
//! active config intact on parse or validation failures.
//!
//! Triggers:
//! - Periodic polling (`poll_interval`)
//! - Unix `SIGHUP`
//! - Cross-platform / Windows reload request file (`relay.reload.req`)

use anyhow::Result;
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::{
    log_util,
    relay::server::{auth::NodeRegistry, metrics::RelayMetrics, router::RelayRouter},
    sync_util::{lock_or_recover, rwlock_read_or_recover, rwlock_write_or_recover},
    tls::{
        cert::{FileFingerprint, retry_delay_for_failure},
        server::TlsStreamAcceptor,
    },
};

const REQ_FILE_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Source of TLS acceptor snapshots for `reach-relay`.
#[derive(Clone)]
pub enum RelayTlsSource {
    Static(TlsAcceptor),
    HotReload(Arc<TlsStreamAcceptor>),
}

impl RelayTlsSource {
    /// Return a cheap snapshot clone of the currently active `TlsAcceptor`.
    pub fn current(&self) -> TlsAcceptor {
        match self {
            Self::Static(acceptor) => acceptor.clone(),
            Self::HotReload(reloader) => (*reloader.current_acceptor()).clone(),
        }
    }
}

/// Thread-safe, atomically swappable `NodeRegistry` wrapper.
///
/// Each control handshake calls [`Self::snapshot`] once so concurrent reloads never
/// disturb in-flight authentication. When bound to a [`RelayRouter`] via [`Self::bind_router`],
/// successful `nodes.json` reloads automatically prune idle slots for removed nodes while
/// preserving monotonic epochs for all still-registered nodes.
pub struct ReloadableRegistry {
    nodes_file: Option<PathBuf>,
    registry: RwLock<Arc<NodeRegistry>>,
    fingerprints: Mutex<Vec<FileFingerprint>>,
    bound_router: RwLock<Option<RelayRouter>>,
}

impl ReloadableRegistry {
    /// Wrap a static registry (no disk watching).
    pub fn from_static(registry: NodeRegistry) -> Self {
        Self {
            nodes_file: None,
            registry: RwLock::new(Arc::new(registry)),
            fingerprints: Mutex::new(Vec::new()),
            bound_router: RwLock::new(None),
        }
    }

    /// Load a registry from `nodes_file` and record its initial file fingerprints.
    pub fn load_file(nodes_file: &Path) -> Result<Self> {
        let (registry, fps) = NodeRegistry::load_file_with_fingerprints(nodes_file)?;
        Ok(Self {
            nodes_file: Some(nodes_file.to_path_buf()),
            registry: RwLock::new(Arc::new(registry)),
            fingerprints: Mutex::new(fps),
            bound_router: RwLock::new(None),
        })
    }

    /// Bind a live `RelayRouter` so `reload_if_changed` reconciles unregistered idle slots.
    pub fn bind_router(&self, router: RelayRouter) {
        *rwlock_write_or_recover(&self.bound_router) = Some(router);
    }

    /// Path to the watched `nodes.json`, if any.
    pub fn nodes_file(&self) -> Option<&Path> {
        self.nodes_file.as_deref()
    }

    /// Return a snapshot of the currently active `Arc<NodeRegistry>`.
    pub fn snapshot(&self) -> Arc<NodeRegistry> {
        rwlock_read_or_recover(&self.registry).clone()
    }

    /// Prune unregistered idle slots from the bound `RelayRouter` while holding `self.registry`
    /// shared read lock so a concurrent `reload_if_changed` swap cannot race a stale snapshot.
    ///
    /// Lock order: `self.registry (read)` -> `self.bound_router (read, cloned & dropped)` -> per-shard `router` write.
    pub fn prune_bound_router_idle(&self) {
        let reg_guard = rwlock_read_or_recover(&self.registry);
        let router_opt = rwlock_read_or_recover(&self.bound_router).clone();
        if let Some(router) = router_opt {
            let _ = router.prune_unregistered_idle(reg_guard.registered_sni_set());
        }
    }

    /// Actively disconnect revoked sessions and prune unregistered slots on `nodes.json` reload.
    pub fn disconnect_and_prune_bound_router(&self) {
        let reg_guard = rwlock_read_or_recover(&self.registry);
        let router_opt = rwlock_read_or_recover(&self.bound_router).clone();
        if let Some(router) = router_opt {
            let _ = router.disconnect_and_prune_unregistered(reg_guard.registered_sni_set());
        }
    }

    /// Fast-path prune used on session disconnect: skips scanning all 16 router shards when
    /// `sni_label` is still registered in the latest `NodeRegistry`.
    pub fn prune_if_unregistered(&self, sni_label: &str) {
        let reg_guard = rwlock_read_or_recover(&self.registry);
        if reg_guard.contains_sni(sni_label) {
            return;
        }
        let router_opt = rwlock_read_or_recover(&self.bound_router).clone();
        if let Some(router) = router_opt {
            let _ = router.prune_unregistered_idle(reg_guard.registered_sni_set());
        }
    }

    /// Check `nodes.json` and all referenced key files for SHA-256 or canonical-path changes.
    ///
    /// Executes disk reads, SHA-256 hashing, and JSON/key parsing outside locks, acquiring a brief
    /// lock only to compare baseline fingerprints and swap `Arc<NodeRegistry>`.
    pub fn reload_if_changed(&self) -> Result<bool> {
        let Some(path) = &self.nodes_file else {
            return Ok(false);
        };
        for _ in 0..2 {
            let prev_fps = lock_or_recover(&self.fingerprints).clone();
            let (next_reg, loaded_fps) = NodeRegistry::load_file_with_fingerprints(path)?;
            if prev_fps == loaded_fps {
                return Ok(false);
            }
            let next_arc = Arc::new(next_reg);
            let committed = {
                let mut fp_guard = lock_or_recover(&self.fingerprints);
                if *fp_guard == loaded_fps {
                    return Ok(false);
                }
                if *fp_guard == prev_fps {
                    *fp_guard = loaded_fps;
                    *rwlock_write_or_recover(&self.registry) = next_arc;
                    true
                } else {
                    false
                }
            };
            if committed {
                self.disconnect_and_prune_bound_router();
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// If `path` exists as a reload trigger file (`relay.reload.req`), remove it and return `true`.
pub fn consume_reload_request_file(path: &Path) -> bool {
    crate::fs_util::consume_reload_request_file(path)
}

/// Background hot-reload coordinator for `reach-relay`.
pub struct RelayHotReloader {
    tls_acceptor: Arc<TlsStreamAcceptor>,
    registry: Arc<ReloadableRegistry>,
    poll_interval: Duration,
    reload_req_file: Option<PathBuf>,
    metrics: Option<Arc<RelayMetrics>>,
}

impl RelayHotReloader {
    pub fn new(
        tls_acceptor: Arc<TlsStreamAcceptor>,
        registry: Arc<ReloadableRegistry>,
        poll_interval: Duration,
        reload_req_file: Option<PathBuf>,
    ) -> Self {
        Self {
            tls_acceptor,
            registry,
            poll_interval,
            reload_req_file,
            metrics: None,
        }
    }

    pub fn with_metrics(mut self, metrics: Arc<RelayMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Attempt to reload both TLS certificates and `nodes.json`, logging sanitized errors
    /// and returning `true` if all attempted reloads succeeded.
    pub fn reload_all_if_changed(&self) -> bool {
        let mut ok = true;
        let mut any_changed = false;
        match self.tls_acceptor.reload_if_changed() {
            Ok(changed) => any_changed |= changed,
            Err(err) => {
                ok = false;
                log_util::log_warn(
                    "reach-relay",
                    &format!("TLS certificate reload failed (keeping active cert): {err}"),
                );
            }
        }
        match self.registry.reload_if_changed() {
            Ok(changed) => any_changed |= changed,
            Err(err) => {
                ok = false;
                log_util::log_warn(
                    "reach-relay",
                    &format!("nodes.json reload failed (keeping active registry): {err}"),
                );
            }
        }
        if any_changed {
            log_util::log_info("reach-relay", "hot-reloaded TLS/nodes configuration");
            if let Some(m) = &self.metrics {
                m.mark_reloaded();
            }
        }
        ok
    }

    /// Spawn the background reload watcher loop until `stop` is cancelled.
    pub fn spawn(self: &Arc<Self>, stop: CancellationToken) -> tokio::task::JoinHandle<()> {
        let reloader = Arc::clone(self);
        tokio::spawn(async move {
            run_relay_reloader_loop(reloader, stop).await;
        })
    }
}

#[cfg(unix)]
async fn wait_reload_signal(sighup: Option<&mut tokio::signal::unix::Signal>) {
    match sighup {
        Some(sig) => {
            let _ = sig.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

#[cfg(not(unix))]
async fn wait_reload_signal() {
    std::future::pending::<()>().await;
}

async fn run_relay_reloader_loop(reloader: Arc<RelayHotReloader>, stop: CancellationToken) {
    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();

    let mut consecutive_failures = 0usize;
    let mut elapsed_since_poll = Duration::ZERO;

    loop {
        let target_poll = if consecutive_failures == 0 {
            reloader.poll_interval
        } else {
            retry_delay_for_failure(consecutive_failures, reloader.poll_interval)
        };
        let sleep_dur = if reloader.reload_req_file.is_some() {
            target_poll.min(REQ_FILE_POLL_INTERVAL)
        } else {
            target_poll
        };

        #[cfg(unix)]
        let should_reload = tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            _ = wait_reload_signal(sighup.as_mut()) => true,
            _ = tokio::time::sleep(sleep_dur) => {
                elapsed_since_poll = elapsed_since_poll.saturating_add(sleep_dur);
                let req = match reloader.reload_req_file.clone() {
                    Some(req_path) => tokio::task::spawn_blocking(move || {
                        consume_reload_request_file(&req_path)
                    })
                    .await
                    .unwrap_or(false),
                    None => false,
                };
                req || elapsed_since_poll >= target_poll
            }
        };

        #[cfg(not(unix))]
        let should_reload = tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            _ = wait_reload_signal() => true,
            _ = tokio::time::sleep(sleep_dur) => {
                elapsed_since_poll = elapsed_since_poll.saturating_add(sleep_dur);
                let req = match reloader.reload_req_file.clone() {
                    Some(req_path) => tokio::task::spawn_blocking(move || {
                        consume_reload_request_file(&req_path)
                    })
                    .await
                    .unwrap_or(false),
                    None => false,
                };
                req || elapsed_since_poll >= target_poll
            }
        };

        if !should_reload {
            continue;
        }
        elapsed_since_poll = Duration::ZERO;

        let r = Arc::clone(&reloader);
        let outcome = tokio::task::spawn_blocking(move || r.reload_all_if_changed()).await;
        match outcome {
            Ok(true) => consecutive_failures = 0,
            Ok(false) | Err(_) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::proto::{HostAuthKey, build_auth_frame};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "reach-relay-reload-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn reloadable_registry_swaps_atomically_and_keeps_old_on_invalid_edit() {
        let dir = temp_dir("reg");
        let k1 = b"0123456789abcdef0123456789abcdef";
        let k2 = b"fedcba9876543210fedcba9876543210";
        std::fs::write(dir.join("k1.psk"), k1).unwrap();
        std::fs::write(dir.join("k2.psk"), k2).unwrap();
        let nodes_path = dir.join("nodes.json");
        std::fs::write(
            &nodes_path,
            serde_json::json!({
                "nodes": [{
                    "node_id": "n1",
                    "sni_label": "n1.relay.test",
                    "auth": "hmac-sha256",
                    "key_file": "k1.psk"
                }]
            })
            .to_string(),
        )
        .unwrap();

        let reloadable = ReloadableRegistry::load_file(&nodes_path).unwrap();
        let snap1 = reloadable.snapshot();
        assert!(!reloadable.reload_if_changed().unwrap());

        // Write invalid JSON; reload must fail and keep snap1 active.
        std::fs::write(&nodes_path, "{broken json").unwrap();
        assert!(reloadable.reload_if_changed().is_err());

        let sn = [3u8; 32];
        let cn = [4u8; 32];
        let hk1 = HostAuthKey::load(
            crate::relay::proto::AuthAlgorithm::HmacSha256,
            &dir.join("k1.psk"),
        )
        .unwrap();
        let hk2 = HostAuthKey::load(
            crate::relay::proto::AuthAlgorithm::HmacSha256,
            &dir.join("k2.psk"),
        )
        .unwrap();
        let f1 = build_auth_frame("ctrl.test", "n1", "n1.relay.test", 1, &sn, &cn, &hk1).unwrap();
        let f2 = build_auth_frame("ctrl.test", "n1", "n1.relay.test", 1, &sn, &cn, &hk2).unwrap();
        assert_eq!(
            reloadable.snapshot().authenticate("ctrl.test", &sn, &f1),
            Ok("n1.relay.test".to_owned())
        );

        // Rotate to dual-key grace period [k1, k2].
        std::fs::write(
            &nodes_path,
            serde_json::json!({
                "nodes": [{
                    "node_id": "n1",
                    "sni_label": "n1.relay.test",
                    "keys": [
                        { "auth": "hmac-sha256", "key_file": "k1.psk" },
                        { "auth": "hmac-sha256", "key_file": "k2.psk" }
                    ]
                }]
            })
            .to_string(),
        )
        .unwrap();
        assert!(reloadable.reload_if_changed().unwrap());
        let snap2 = reloadable.snapshot();

        // In-flight snap1 still only knows k1.
        assert!(snap1.authenticate("ctrl.test", &sn, &f1).is_ok());
        assert!(snap1.authenticate("ctrl.test", &sn, &f2).is_err());
        // New snap2 accepts both k1 and k2.
        assert!(snap2.authenticate("ctrl.test", &sn, &f1).is_ok());
        assert!(snap2.authenticate("ctrl.test", &sn, &f2).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn consume_reload_request_file_removes_marker() {
        let dir = temp_dir("req");
        let req = dir.join("relay.reload.req");
        assert!(!consume_reload_request_file(&req));
        std::fs::write(&req, b"1").unwrap();
        assert!(consume_reload_request_file(&req));
        assert!(!req.exists());
        assert!(!consume_reload_request_file(&req));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
