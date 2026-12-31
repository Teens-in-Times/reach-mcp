//! Lock-free runtime telemetry for `reach-relay` (`/health`, `/metrics`, and `reach-relay status`).

use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use crate::{relay::ws::WsKeepaliveState, sync_util::lock_or_recover};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Lock-free per-session stream counters shared directly with `ActiveTunnel` so the L4
/// blind-forwarding hot path never locks `RelayMetrics.active_nodes`.
#[derive(Default)]
pub struct NodeStreamCounters {
    pub active_streams: AtomicU64,
    pub total_streams: AtomicU64,
}

#[derive(Clone)]
struct ActiveNodeRecord {
    session_id: u64,
    node_id: String,
    sni_label: String,
    epoch: u64,
    connected_since_unix: u64,
    counters: Arc<NodeStreamCounters>,
    keepalive: Option<Arc<WsKeepaliveState>>,
}

/// Serializable per-node live telemetry entry returned by `GET /metrics`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeMetricsSnapshot {
    pub node_id: String,
    pub sni_label: String,
    pub epoch: u64,
    pub connected_since_unix: u64,
    pub active_streams: u64,
    pub total_streams: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
}

/// Serializable full relay telemetry snapshot returned by `GET /metrics`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayMetricsSnapshot {
    pub ok: bool,
    pub uptime_secs: u64,
    pub registered_nodes: usize,
    pub active_nodes: usize,
    pub total_connections: u64,
    pub active_forwarded_streams: u64,
    pub total_forwarded_streams: u64,
    pub bytes_rx: u64,
    pub bytes_tx: u64,
    pub auth_successes: u64,
    pub auth_failures: u64,
    pub enroll_successes: u64,
    pub enroll_failures: u64,
    pub dos_conn_drops: u64,
    pub dos_pre_sni_drops: u64,
    pub dos_preauth_drops: u64,
    pub dos_stream_drops: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reload_unix: Option<u64>,
    pub nodes: Vec<NodeMetricsSnapshot>,
}

/// Shared lock-free telemetry collector for `reach-relay`.
pub struct RelayMetrics {
    started_at: Instant,
    pub total_connections: AtomicU64,
    pub active_forwarded_streams: AtomicU64,
    pub total_forwarded_streams: AtomicU64,
    pub bytes_rx: Arc<AtomicU64>,
    pub bytes_tx: Arc<AtomicU64>,
    pub auth_successes: AtomicU64,
    pub auth_failures: AtomicU64,
    pub enroll_successes: AtomicU64,
    pub enroll_failures: AtomicU64,
    pub dos_conn_drops: AtomicU64,
    pub dos_pre_sni_drops: AtomicU64,
    pub dos_preauth_drops: AtomicU64,
    pub dos_stream_drops: AtomicU64,
    last_reload_unix: AtomicU64,
    next_session_id: AtomicU64,
    active_nodes: Mutex<HashMap<String, ActiveNodeRecord>>,
}

impl Default for RelayMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayMetrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            total_connections: AtomicU64::new(0),
            active_forwarded_streams: AtomicU64::new(0),
            total_forwarded_streams: AtomicU64::new(0),
            bytes_rx: Arc::new(AtomicU64::new(0)),
            bytes_tx: Arc::new(AtomicU64::new(0)),
            auth_successes: AtomicU64::new(0),
            auth_failures: AtomicU64::new(0),
            enroll_successes: AtomicU64::new(0),
            enroll_failures: AtomicU64::new(0),
            dos_conn_drops: AtomicU64::new(0),
            dos_pre_sni_drops: AtomicU64::new(0),
            dos_preauth_drops: AtomicU64::new(0),
            dos_stream_drops: AtomicU64::new(0),
            last_reload_unix: AtomicU64::new(0),
            next_session_id: AtomicU64::new(1),
            active_nodes: Mutex::new(HashMap::new()),
        }
    }

    pub fn mark_reloaded(&self) {
        self.last_reload_unix.store(now_unix(), Ordering::Relaxed);
    }

    /// Monotonic uptime in seconds immune to NTP wall-clock steps.
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn active_node_count(&self) -> usize {
        lock_or_recover(&self.active_nodes).len()
    }

    /// Register a newly attached node control session iff `epoch >= cur.epoch`,
    /// binding pre-allocated lock-free `counters` already embedded in `ActiveTunnel`.
    pub fn register_node_session_with_counters(
        self: &Arc<Self>,
        node_id: String,
        sni_label: String,
        epoch: u64,
        keepalive: Option<Arc<WsKeepaliveState>>,
        counters: Arc<NodeStreamCounters>,
        session_stop: Option<&tokio_util::sync::CancellationToken>,
    ) -> NodeSessionMetricsGuard {
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let mut map = lock_or_recover(&self.active_nodes);
        let cancelled = session_stop.is_some_and(tokio_util::sync::CancellationToken::is_cancelled);
        let should_insert = !cancelled && map.get(&sni_label).is_none_or(|cur| epoch >= cur.epoch);
        if should_insert {
            map.insert(
                sni_label.clone(),
                ActiveNodeRecord {
                    session_id,
                    node_id,
                    sni_label: sni_label.clone(),
                    epoch,
                    connected_since_unix: now_unix(),
                    counters,
                    keepalive,
                },
            );
        }
        NodeSessionMetricsGuard {
            metrics: Arc::clone(self),
            sni_label,
            session_id,
            active: should_insert,
        }
    }

    pub fn register_node_session(
        self: &Arc<Self>,
        node_id: String,
        sni_label: String,
        epoch: u64,
        keepalive: Option<Arc<WsKeepaliveState>>,
    ) -> NodeSessionMetricsGuard {
        self.register_node_session_with_counters(
            node_id,
            sni_label,
            epoch,
            keepalive,
            Arc::new(NodeStreamCounters::default()),
            None,
        )
    }

    /// Lock-free hot-path stream counter increment using `ActiveTunnel.counters` directly.
    #[inline]
    pub fn enter_forwarded_stream_fast(
        self: &Arc<Self>,
        counters: &Arc<NodeStreamCounters>,
    ) -> ForwardedStreamGuard {
        self.total_forwarded_streams.fetch_add(1, Ordering::Relaxed);
        self.active_forwarded_streams
            .fetch_add(1, Ordering::Relaxed);
        counters.total_streams.fetch_add(1, Ordering::Relaxed);
        counters.active_streams.fetch_add(1, Ordering::Relaxed);
        ForwardedStreamGuard {
            metrics: Arc::clone(self),
            node_counters: Some(Arc::clone(counters)),
        }
    }

    pub fn enter_forwarded_stream(self: &Arc<Self>, sni_label: &str) -> ForwardedStreamGuard {
        self.total_forwarded_streams.fetch_add(1, Ordering::Relaxed);
        self.active_forwarded_streams
            .fetch_add(1, Ordering::Relaxed);
        let node_counters = {
            let map = lock_or_recover(&self.active_nodes);
            map.get(sni_label).map(|rec| {
                rec.counters.total_streams.fetch_add(1, Ordering::Relaxed);
                rec.counters.active_streams.fetch_add(1, Ordering::Relaxed);
                Arc::clone(&rec.counters)
            })
        };
        ForwardedStreamGuard {
            metrics: Arc::clone(self),
            node_counters,
        }
    }

    pub fn snapshot(&self, registered_nodes: usize) -> RelayMetricsSnapshot {
        let mut nodes: Vec<NodeMetricsSnapshot> = {
            let map = lock_or_recover(&self.active_nodes);
            map.values()
                .map(|r| NodeMetricsSnapshot {
                    node_id: r.node_id.clone(),
                    sni_label: r.sni_label.clone(),
                    epoch: r.epoch,
                    connected_since_unix: r.connected_since_unix,
                    active_streams: r.counters.active_streams.load(Ordering::Relaxed),
                    total_streams: r.counters.total_streams.load(Ordering::Relaxed),
                    rtt_ms: r
                        .keepalive
                        .as_deref()
                        .and_then(WsKeepaliveState::last_rtt_ms),
                })
                .collect()
        };
        nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        let last_reload = self.last_reload_unix.load(Ordering::Relaxed);
        RelayMetricsSnapshot {
            ok: true,
            uptime_secs: self.uptime_secs(),
            registered_nodes,
            active_nodes: nodes.len(),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            active_forwarded_streams: self.active_forwarded_streams.load(Ordering::Relaxed),
            total_forwarded_streams: self.total_forwarded_streams.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            auth_successes: self.auth_successes.load(Ordering::Relaxed),
            auth_failures: self.auth_failures.load(Ordering::Relaxed),
            enroll_successes: self.enroll_successes.load(Ordering::Relaxed),
            enroll_failures: self.enroll_failures.load(Ordering::Relaxed),
            dos_conn_drops: self.dos_conn_drops.load(Ordering::Relaxed),
            dos_pre_sni_drops: self.dos_pre_sni_drops.load(Ordering::Relaxed),
            dos_preauth_drops: self.dos_preauth_drops.load(Ordering::Relaxed),
            dos_stream_drops: self.dos_stream_drops.load(Ordering::Relaxed),
            last_reload_unix: (last_reload > 0).then_some(last_reload),
            nodes,
        }
    }
}

pub struct NodeSessionMetricsGuard {
    metrics: Arc<RelayMetrics>,
    sni_label: String,
    session_id: u64,
    active: bool,
}

impl Drop for NodeSessionMetricsGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut map = lock_or_recover(&self.metrics.active_nodes);
        if map
            .get(&self.sni_label)
            .is_some_and(|rec| rec.session_id == self.session_id)
        {
            map.remove(&self.sni_label);
        }
    }
}

pub struct ForwardedStreamGuard {
    metrics: Arc<RelayMetrics>,
    node_counters: Option<Arc<NodeStreamCounters>>,
}

impl Drop for ForwardedStreamGuard {
    fn drop(&mut self) {
        self.metrics
            .active_forwarded_streams
            .fetch_sub(1, Ordering::Relaxed);
        if let Some(node) = &self.node_counters {
            node.active_streams.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_epoch_reconnect_guard_drop_does_not_remove_newer_session() {
        let metrics = Arc::new(RelayMetrics::new());
        let g1 = metrics.register_node_session(
            "alice".to_owned(),
            "alice.reach.internal".to_owned(),
            1,
            None,
        );
        assert_eq!(metrics.active_node_count(), 1);

        // Simulate rapid revoke -> re-enroll at epoch 1 before old session finishes draining.
        let g2 = metrics.register_node_session(
            "alice".to_owned(),
            "alice.reach.internal".to_owned(),
            1,
            None,
        );
        assert_eq!(metrics.active_node_count(), 1);

        drop(g1);
        assert_eq!(
            metrics.active_node_count(),
            1,
            "dropping older epoch=1 guard must not erase newer epoch=1 session metrics"
        );

        drop(g2);
        assert_eq!(metrics.active_node_count(), 0);
    }
}
