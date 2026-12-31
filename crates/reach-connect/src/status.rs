//! Connector endpoint status snapshots, lock-free atomic telemetry metrics,
//! and jittered exponential backoff.

use crate::sanitize::{classify_tunnel_error, sanitize_tunnel_error};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Notify;

pub const TUNNEL_BACKOFF_MAX_SECS: u64 = 60;
pub const TUNNEL_STABLE_SECS: u64 = 60;
pub const TUNNEL_JITTER_MAX_PCT: u64 = 25;

const RTT_UNSET: u64 = u64::MAX;

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct EndpointSnapshot {
    pub name: String,
    pub state: &'static str,
    pub attempts: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_since_unix: Option<u64>,
    pub updated_at_unix: u64,
    pub updated_ms: u64,
    pub active_streams: u64,
    pub total_connections: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_expires_at_unix: Option<u64>,
}

/// Lock-free hot-path traffic & health telemetry counters shared per endpoint.
pub struct EndpointMetrics {
    pub active_streams: AtomicU64,
    pub total_connections: AtomicU64,
    pub bytes_tx: Arc<AtomicU64>,
    pub bytes_rx: Arc<AtomicU64>,
    pub rtt_ms: AtomicU64,
    pub current_epoch: AtomicU64,
    pub cert_expires_at_unix: AtomicU64,
}

impl Default for EndpointMetrics {
    fn default() -> Self {
        Self {
            active_streams: AtomicU64::new(0),
            total_connections: AtomicU64::new(0),
            bytes_tx: Arc::new(AtomicU64::new(0)),
            bytes_rx: Arc::new(AtomicU64::new(0)),
            rtt_ms: AtomicU64::new(RTT_UNSET),
            current_epoch: AtomicU64::new(0),
            cert_expires_at_unix: AtomicU64::new(0),
        }
    }
}

/// RAII guard tracking an active proxied connection / yamux stream.
pub struct ActiveStreamGuard {
    metrics: Arc<EndpointMetrics>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.metrics.active_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
pub struct ConnectStatus {
    inner: Arc<Mutex<EndpointSnapshot>>,
    metrics: Arc<EndpointMetrics>,
    urgent_notify: Option<Arc<Notify>>,
    error_notify: Option<Arc<Notify>>,
    change_seq: Option<Arc<AtomicU64>>,
}

impl ConnectStatus {
    pub fn new(name: impl Into<String>, enabled: bool) -> Self {
        Self::new_inner(name, enabled, None, None, None)
    }

    pub fn with_notifier(name: impl Into<String>, enabled: bool, notify: Arc<Notify>) -> Self {
        Self::new_inner(name, enabled, Some(Arc::clone(&notify)), Some(notify), None)
    }

    pub(crate) fn with_dual_notifiers(
        name: impl Into<String>,
        enabled: bool,
        urgent_notify: Arc<Notify>,
        error_notify: Arc<Notify>,
        change_seq: Arc<AtomicU64>,
    ) -> Self {
        Self::new_inner(
            name,
            enabled,
            Some(urgent_notify),
            Some(error_notify),
            Some(change_seq),
        )
    }

    fn new_inner(
        name: impl Into<String>,
        enabled: bool,
        urgent_notify: Option<Arc<Notify>>,
        error_notify: Option<Arc<Notify>>,
        change_seq: Option<Arc<AtomicU64>>,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(EndpointSnapshot {
                name: name.into(),
                state: if enabled { "starting" } else { "disabled" },
                attempts: 0,
                last_error_kind: None,
                last_error: None,
                connected_since_unix: None,
                updated_at_unix: now_unix(),
                updated_ms: now_ms(),
                active_streams: 0,
                total_connections: 0,
                bytes_tx: 0,
                bytes_rx: 0,
                rtt_ms: None,
                current_epoch: None,
                cert_expires_at_unix: None,
            })),
            metrics: Arc::new(EndpointMetrics::default()),
            urgent_notify,
            error_notify,
            change_seq,
        }
    }

    pub fn metrics(&self) -> &Arc<EndpointMetrics> {
        &self.metrics
    }

    /// Increment active & total connection counters and return an RAII guard that decrements
    /// `active_streams` on drop.
    pub fn enter_stream(&self) -> ActiveStreamGuard {
        self.metrics
            .total_connections
            .fetch_add(1, Ordering::Relaxed);
        self.metrics.active_streams.fetch_add(1, Ordering::Relaxed);
        ActiveStreamGuard {
            metrics: Arc::clone(&self.metrics),
        }
    }

    pub fn record_rtt_ms(&self, rtt_ms: u64) {
        self.metrics.rtt_ms.store(rtt_ms, Ordering::Relaxed);
    }

    pub fn clear_rtt(&self) {
        self.metrics.rtt_ms.store(RTT_UNSET, Ordering::Relaxed);
    }

    pub fn set_epoch(&self, epoch: u64) {
        self.metrics.current_epoch.store(epoch, Ordering::Relaxed);
        if let Some(seq) = &self.change_seq {
            seq.fetch_add(1, Ordering::AcqRel);
        }
    }

    pub fn set_cert_expires_at(&self, unix_secs: Option<u64>) {
        self.metrics
            .cert_expires_at_unix
            .store(unix_secs.unwrap_or(0), Ordering::Relaxed);
        if let Some(seq) = &self.change_seq {
            seq.fetch_add(1, Ordering::AcqRel);
        }
    }

    pub fn record_error_without_state_change(&self, raw_error: String) {
        {
            let mut s = crate::sync_util::lock_or_recover(&self.inner);
            s.last_error_kind = Some(classify_tunnel_error(&raw_error));
            s.last_error = Some(sanitize_tunnel_error(&raw_error));
            s.updated_at_unix = now_unix();
            s.updated_ms = now_ms();
        }
        if let Some(seq) = &self.change_seq {
            seq.fetch_add(1, Ordering::AcqRel);
        }
        if let Some(notify) = &self.error_notify {
            notify.notify_one();
        }
    }

    pub fn snapshot(&self) -> EndpointSnapshot {
        let mut snap = crate::sync_util::lock_or_recover(&self.inner).clone();
        snap.active_streams = self.metrics.active_streams.load(Ordering::Relaxed);
        snap.total_connections = self.metrics.total_connections.load(Ordering::Relaxed);
        snap.bytes_tx = self.metrics.bytes_tx.load(Ordering::Relaxed);
        snap.bytes_rx = self.metrics.bytes_rx.load(Ordering::Relaxed);
        let rtt = self.metrics.rtt_ms.load(Ordering::Relaxed);
        snap.rtt_ms = (rtt != RTT_UNSET).then_some(rtt);
        let ep = self.metrics.current_epoch.load(Ordering::Relaxed);
        snap.current_epoch = (ep > 0).then_some(ep);
        let exp = self.metrics.cert_expires_at_unix.load(Ordering::Relaxed);
        snap.cert_expires_at_unix = (exp > 0).then_some(exp);
        snap
    }

    pub fn set(&self, state: &'static str, last_error: Option<String>, bump_attempt: bool) {
        {
            let mut s = crate::sync_util::lock_or_recover(&self.inner);
            let now_s = now_unix();
            s.state = state;
            if bump_attempt {
                s.attempts += 1;
            }
            if state == "connected" {
                if s.connected_since_unix.is_none() {
                    s.connected_since_unix = Some(now_s);
                }
            } else {
                s.connected_since_unix = None;
                self.clear_rtt();
            }
            if let Some(raw) = last_error {
                s.last_error_kind = Some(classify_tunnel_error(&raw));
                s.last_error = Some(sanitize_tunnel_error(&raw));
            } else if state == "connected" {
                s.last_error_kind = None;
                s.last_error = None;
            }
            s.updated_at_unix = now_s;
            s.updated_ms = now_ms();
        }
        if let Some(seq) = &self.change_seq {
            seq.fetch_add(1, Ordering::AcqRel);
        }
        if let Some(notify) = &self.urgent_notify {
            notify.notify_one();
        }
    }
}

pub fn next_backoff_secs(current_secs: u64) -> u64 {
    current_secs.saturating_mul(2).min(TUNNEL_BACKOFF_MAX_SECS)
}

/// Apply +0..=25% jitter using an explicit random byte sample (0..=255) so jitter bounds are testable.
pub fn apply_jitter_with_sample(base_secs: u64, sample: u8) -> Duration {
    let base_ms = base_secs.saturating_mul(1000);
    let max_jitter_ms = base_ms.saturating_mul(TUNNEL_JITTER_MAX_PCT) / 100;
    let jitter_ms = max_jitter_ms.saturating_mul(u64::from(sample)) / 255;
    Duration::from_millis(base_ms.saturating_add(jitter_ms))
}

pub fn jittered_backoff(base_secs: u64) -> Duration {
    let mut buf = [0u8; 1];
    let sample = if getrandom::fill(&mut buf).is_ok() {
        buf[0]
    } else {
        0
    };
    apply_jitter_with_sample(base_secs, sample)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_and_caps_at_60s() {
        assert_eq!(next_backoff_secs(1), 2);
        assert_eq!(next_backoff_secs(2), 4);
        assert_eq!(next_backoff_secs(16), 32);
        assert_eq!(next_backoff_secs(32), 60);
        assert_eq!(next_backoff_secs(60), 60);
    }

    #[test]
    fn backoff_no_overflow_on_large_values() {
        assert_eq!(next_backoff_secs(u64::MAX), TUNNEL_BACKOFF_MAX_SECS);
    }

    #[test]
    fn jitter_bounds_within_0_to_25_percent() {
        assert_eq!(apply_jitter_with_sample(60, 0), Duration::from_secs(60));
        assert_eq!(apply_jitter_with_sample(60, 255), Duration::from_secs(75));
        let mid = apply_jitter_with_sample(40, 128);
        assert!(mid >= Duration::from_secs(40) && mid <= Duration::from_secs(50));
    }

    #[test]
    fn jitter_no_overflow_on_u64_max() {
        let dur = apply_jitter_with_sample(u64::MAX, 255);
        assert!(dur >= Duration::from_millis(u64::MAX));
    }

    #[test]
    fn tunnel_stable_window_exceeds_keepalive() {
        const { assert!(TUNNEL_STABLE_SECS > 40) };
        assert_eq!(TUNNEL_STABLE_SECS, 60);
    }

    #[test]
    fn status_sanitizes_clears_and_tracks_atomic_metrics() {
        let raw = "Identity file /home/alice/.ssh/id_ed25519 rejected for alice@prod.example.com";
        let status = ConnectStatus::new("primary", true);
        status.set("reconnecting", Some(raw.to_string()), true);
        status.record_rtt_ms(42);
        status.set_epoch(7);
        status.set_cert_expires_at(Some(1_900_000_000));
        let g = status.enter_stream();
        status.metrics().bytes_tx.fetch_add(128, Ordering::Relaxed);
        status.metrics().bytes_rx.fetch_add(256, Ordering::Relaxed);

        let snap = status.snapshot();
        assert_eq!(snap.name, "primary");
        assert_eq!(snap.attempts, 1);
        assert_eq!(snap.active_streams, 1);
        assert_eq!(snap.total_connections, 1);
        assert_eq!(snap.bytes_tx, 128);
        assert_eq!(snap.bytes_rx, 256);
        assert_eq!(snap.rtt_ms, Some(42));
        assert_eq!(snap.current_epoch, Some(7));
        assert_eq!(snap.cert_expires_at_unix, Some(1_900_000_000));
        assert_eq!(snap.connected_since_unix, None);
        assert_eq!(snap.last_error_kind, Some("other"));
        assert_eq!(
            snap.last_error.as_deref(),
            Some(sanitize_tunnel_error(raw).as_str())
        );

        drop(g);
        status.set("connected", None, false);
        let snap = status.snapshot();
        assert_eq!(snap.active_streams, 0);
        assert_eq!(snap.total_connections, 1);
        assert!(snap.connected_since_unix.is_some());
        assert_eq!(snap.last_error_kind, None);
        assert_eq!(snap.last_error, None);

        assert_eq!(snap.rtt_ms, Some(42));
        status.set("stopped", None, false);
        let snap = status.snapshot();
        assert_eq!(snap.connected_since_unix, None);
        assert_eq!(snap.rtt_ms, None);
    }
}
