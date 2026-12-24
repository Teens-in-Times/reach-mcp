//! Connector endpoint status snapshots and jittered exponential backoff.

use crate::sanitize::{classify_tunnel_error, sanitize_tunnel_error};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Notify;

pub const TUNNEL_BACKOFF_MAX_SECS: u64 = 60;
pub const TUNNEL_STABLE_SECS: u64 = 60;
pub const TUNNEL_JITTER_MAX_PCT: u64 = 25;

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
}

#[derive(Clone)]
pub struct ConnectStatus {
    inner: Arc<Mutex<EndpointSnapshot>>,
    notify: Option<Arc<Notify>>,
}

impl ConnectStatus {
    pub fn new(name: impl Into<String>, enabled: bool) -> Self {
        Self::new_inner(name, enabled, None)
    }

    pub fn with_notifier(name: impl Into<String>, enabled: bool, notify: Arc<Notify>) -> Self {
        Self::new_inner(name, enabled, Some(notify))
    }

    fn new_inner(name: impl Into<String>, enabled: bool, notify: Option<Arc<Notify>>) -> Self {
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
            })),
            notify,
        }
    }

    pub fn snapshot(&self) -> EndpointSnapshot {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn set(&self, state: &'static str, last_error: Option<String>, bump_attempt: bool) {
        {
            let mut s = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        if let Some(notify) = &self.notify {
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
    fn status_sanitizes_and_clears_on_connected() {
        let raw = "Identity file /home/alice/.ssh/id_ed25519 rejected for alice@prod.example.com";
        let status = ConnectStatus::new("primary", true);
        status.set("reconnecting", Some(raw.to_string()), true);
        let snap = status.snapshot();
        assert_eq!(snap.name, "primary");
        assert_eq!(snap.attempts, 1);
        assert_eq!(snap.connected_since_unix, None);
        assert_eq!(snap.last_error_kind, Some("other"));
        assert_eq!(
            snap.last_error.as_deref(),
            Some(sanitize_tunnel_error(raw).as_str())
        );

        status.set("connected", None, false);
        let snap = status.snapshot();
        assert!(snap.connected_since_unix.is_some());
        assert_eq!(snap.last_error_kind, None);
        assert_eq!(snap.last_error, None);

        status.set("stopped", None, false);
        let snap = status.snapshot();
        assert_eq!(snap.connected_since_unix, None);
    }
}
