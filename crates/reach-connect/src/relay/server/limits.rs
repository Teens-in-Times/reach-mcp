//! Anti-DoS guardrails for `reach-relay`: per-IP concurrency, token-bucket rate limit,
//! IPv4-mapped IPv6 canonicalization, bounded bucket table, and global stream semaphore.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const STALE_BUCKET_TTL: Duration = Duration::from_secs(120);
const PRUNE_THRESHOLD: usize = 1024;
const PRUNE_COOLDOWN: Duration = Duration::from_secs(1);
const MAX_BUCKETS: usize = 65_536;

#[derive(Debug, Clone)]
pub struct RelayLimitsConfig {
    pub max_conns_per_ip: usize,
    pub conn_rate_per_sec: f64,
    pub conn_burst: f64,
    pub max_global_streams: usize,
}

impl Default for RelayLimitsConfig {
    fn default() -> Self {
        Self {
            max_conns_per_ip: 32,
            conn_rate_per_sec: 20.0,
            conn_burst: 40.0,
            max_global_streams: 4096,
        }
    }
}

fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        other => other,
    }
}

struct IpBucket {
    active_conns: usize,
    tokens: f64,
    last_refill: Instant,
}

struct LimitsState {
    cfg: RelayLimitsConfig,
    buckets: HashMap<IpAddr, IpBucket>,
    last_prune: Instant,
}

impl LimitsState {
    fn maybe_prune(&mut self, now: Instant) {
        if self.buckets.len() < PRUNE_THRESHOLD {
            return;
        }
        if now.duration_since(self.last_prune) < PRUNE_COOLDOWN {
            return;
        }
        self.buckets.retain(|_, b| {
            b.active_conns > 0 || now.duration_since(b.last_refill) < STALE_BUCKET_TTL
        });
        self.last_prune = now;
    }
}

#[derive(Clone)]
pub struct RelayLimits {
    state: Arc<Mutex<LimitsState>>,
    global_streams: Arc<Semaphore>,
}

pub struct IpConnPermit {
    ip: IpAddr,
    state: Arc<Mutex<LimitsState>>,
}

impl Drop for IpConnPermit {
    fn drop(&mut self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(bucket) = guard.buckets.get_mut(&self.ip) {
            bucket.active_conns = bucket.active_conns.saturating_sub(1);
        }
    }
}

impl RelayLimits {
    pub fn new(cfg: RelayLimitsConfig) -> Self {
        let max_streams = cfg.max_global_streams.max(1);
        Self {
            state: Arc::new(Mutex::new(LimitsState {
                cfg,
                buckets: HashMap::new(),
                last_prune: Instant::now(),
            })),
            global_streams: Arc::new(Semaphore::new(max_streams)),
        }
    }

    /// Admit an incoming TCP connection if the source IP is within rate and concurrency limits.
    pub fn try_acquire_conn(&self, raw_ip: IpAddr) -> Option<IpConnPermit> {
        let ip = canonicalize_ip(raw_ip);
        let now = Instant::now();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.maybe_prune(now);

        if !guard.buckets.contains_key(&ip) && guard.buckets.len() >= MAX_BUCKETS {
            return None;
        }

        let max_conns = guard.cfg.max_conns_per_ip.max(1);
        let rate = guard.cfg.conn_rate_per_sec.max(0.1);
        let burst = guard.cfg.conn_burst.max(1.0);

        let bucket = guard.buckets.entry(ip).or_insert_with(|| IpBucket {
            active_conns: 0,
            tokens: burst,
            last_refill: now,
        });

        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
        bucket.last_refill = now;

        if bucket.active_conns >= max_conns || bucket.tokens < 1.0 {
            return None;
        }

        bucket.tokens -= 1.0;
        bucket.active_conns += 1;
        Some(IpConnPermit {
            ip,
            state: Arc::clone(&self.state),
        })
    }

    /// Acquire a global forwarding stream permit without blocking.
    pub fn try_acquire_stream(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.global_streams).try_acquire_owned().ok()
    }
}
