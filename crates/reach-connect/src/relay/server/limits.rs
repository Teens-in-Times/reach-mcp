//! Anti-DoS guardrails for `reach-relay`: per-IP concurrency, token-bucket rate limit,
//! IPv4-mapped IPv6 canonicalization, IPv6 `/64` bucketing, bounded bucket table with
//! force-prune + LRU idle eviction, pre-auth handshake cap, and global stream semaphore.

use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const STALE_BUCKET_TTL: Duration = Duration::from_secs(120);
const PRUNE_THRESHOLD: usize = 1024;
const PRUNE_COOLDOWN: Duration = Duration::from_secs(1);
const MAX_BUCKETS: usize = 65_536;
pub const DEFAULT_MAX_PREAUTH_HANDSHAKES: usize = 64;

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
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
        other => other,
    }
}

struct IpBucket {
    active_conns: usize,
    tokens: f64,
    last_refill: Instant,
    last_seen_seq: u64,
}

struct LimitsState {
    cfg: RelayLimitsConfig,
    buckets: HashMap<IpAddr, IpBucket>,
    idle_order: BTreeSet<(u64, IpAddr)>,
    last_prune: Instant,
    next_seq: u64,
    max_buckets: usize,
}

impl LimitsState {
    fn prune_stale(&mut self, now: Instant) {
        let mut stale = Vec::new();
        for &(seq, ip) in &self.idle_order {
            if let Some(b) = self.buckets.get(&ip)
                && now.duration_since(b.last_refill) >= STALE_BUCKET_TTL
            {
                stale.push((seq, ip));
            }
        }
        for (seq, ip) in stale {
            self.idle_order.remove(&(seq, ip));
            self.buckets.remove(&ip);
        }
        self.last_prune = now;
    }

    fn maybe_prune(&mut self, now: Instant) {
        if self.buckets.len() < PRUNE_THRESHOLD {
            return;
        }
        if now.duration_since(self.last_prune) < PRUNE_COOLDOWN {
            return;
        }
        self.prune_stale(now);
    }

    fn make_room_for_new_ip(&mut self) -> bool {
        if self.buckets.len() < self.max_buckets {
            return true;
        }
        // Evict the oldest idle bucket (active_conns == 0) in O(log N).
        if let Some((_seq, key)) = self.idle_order.pop_first() {
            self.buckets.remove(&key);
            return true;
        }
        false
    }

    fn bump_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }

    fn try_acquire(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.maybe_prune(now);
        if !self.buckets.contains_key(&ip) && !self.make_room_for_new_ip() {
            return false;
        }

        let max_conns = self.cfg.max_conns_per_ip.max(1);
        let rate = self.cfg.conn_rate_per_sec.max(0.1);
        let burst = self.cfg.conn_burst.max(1.0);
        let seq = self.bump_seq();

        let (was_idle, old_seq) = match self.buckets.get(&ip) {
            Some(b) => (b.active_conns == 0, Some(b.last_seen_seq)),
            None => (false, None),
        };

        let bucket = self.buckets.entry(ip).or_insert(IpBucket {
            active_conns: 0,
            tokens: burst,
            last_refill: now,
            last_seen_seq: seq,
        });

        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
        bucket.last_refill = now;
        bucket.last_seen_seq = seq;

        if bucket.active_conns >= max_conns || bucket.tokens < 1.0 {
            if was_idle && let Some(prev) = old_seq {
                self.idle_order.remove(&(prev, ip));
                self.idle_order.insert((seq, ip));
            }
            return false;
        }

        if was_idle && let Some(prev) = old_seq {
            self.idle_order.remove(&(prev, ip));
        }

        bucket.tokens -= 1.0;
        bucket.active_conns += 1;
        true
    }

    fn release(&mut self, ip: IpAddr) {
        if let Some(bucket) = self.buckets.get_mut(&ip) {
            bucket.active_conns = bucket.active_conns.saturating_sub(1);
            if bucket.active_conns == 0 {
                let seq = self.next_seq;
                self.next_seq = self.next_seq.wrapping_add(1);
                bucket.last_seen_seq = seq;
                self.idle_order.insert((seq, ip));
            }
        }
    }

    #[cfg(test)]
    fn set_max_buckets(&mut self, max_buckets: usize) {
        self.max_buckets = max_buckets.max(1);
    }
}

#[derive(Clone)]
pub struct RelayLimits {
    state: Arc<Mutex<LimitsState>>,
    global_streams: Arc<Semaphore>,
    preauth_handshakes: Arc<Semaphore>,
}

pub struct IpConnPermit {
    ip: IpAddr,
    state: Arc<Mutex<LimitsState>>,
}

impl Drop for IpConnPermit {
    fn drop(&mut self) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .release(self.ip);
    }
}

impl RelayLimits {
    pub fn new(cfg: RelayLimitsConfig) -> Self {
        let max_streams = cfg.max_global_streams.max(1);
        Self {
            state: Arc::new(Mutex::new(LimitsState {
                cfg,
                buckets: HashMap::new(),
                idle_order: BTreeSet::new(),
                last_prune: Instant::now(),
                next_seq: 0,
                max_buckets: MAX_BUCKETS,
            })),
            global_streams: Arc::new(Semaphore::new(max_streams)),
            preauth_handshakes: Arc::new(Semaphore::new(DEFAULT_MAX_PREAUTH_HANDSHAKES)),
        }
    }

    /// Override the maximum concurrent unauthenticated `control_sni` handshakes.
    pub fn with_max_preauth_handshakes(mut self, max_preauth: usize) -> Self {
        self.preauth_handshakes = Arc::new(Semaphore::new(max_preauth.max(1)));
        self
    }

    #[cfg(test)]
    pub(crate) fn with_max_buckets(self, max_buckets: usize) -> Self {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .set_max_buckets(max_buckets);
        self
    }

    /// Admit an incoming TCP connection if the source IP is within rate and concurrency limits.
    pub fn try_acquire_conn(&self, raw_ip: IpAddr) -> Option<IpConnPermit> {
        let ip = canonicalize_ip(raw_ip);
        let now = Instant::now();
        let acquired = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .try_acquire(ip, now);
        acquired.then(|| IpConnPermit {
            ip,
            state: Arc::clone(&self.state),
        })
    }

    /// Acquire a global forwarding stream permit without blocking.
    pub fn try_acquire_stream(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.global_streams).try_acquire_owned().ok()
    }

    /// Acquire a pre-auth `control_sni` handshake permit without blocking.
    pub fn try_acquire_preauth(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.preauth_handshakes)
            .try_acquire_owned()
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn ipv6_addresses_share_slash_64_bucket() {
        let limits = RelayLimits::new(RelayLimitsConfig {
            max_conns_per_ip: 1,
            conn_rate_per_sec: 1.0,
            conn_burst: 5.0,
            max_global_streams: 4,
        });
        let a: IpAddr = "2001:db8:abcd:0012::1".parse().unwrap();
        let b: IpAddr = "2001:db8:abcd:0012:ffff:ffff:ffff:fffe".parse().unwrap();
        let other_prefix: IpAddr = "2001:db8:abcd:0013::1".parse().unwrap();

        let _p1 = limits.try_acquire_conn(a).unwrap();
        assert!(
            limits.try_acquire_conn(b).is_none(),
            "same /64 prefix must share bucket"
        );
        let _p2 = limits.try_acquire_conn(other_prefix).unwrap();
    }

    #[test]
    fn max_buckets_evicts_oldest_idle_instead_of_global_lockout() {
        let limits = RelayLimits::new(RelayLimitsConfig {
            max_conns_per_ip: 2,
            conn_rate_per_sec: 1.0,
            conn_burst: 5.0,
            max_global_streams: 4,
        })
        .with_max_buckets(2);

        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let ip3 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));

        // ip1 is acquired and released (idle, oldest seq).
        drop(limits.try_acquire_conn(ip1).unwrap());
        // ip2 stays active.
        let p2 = limits.try_acquire_conn(ip2).unwrap();

        // New ip3 evicts idle ip1 instead of rejecting.
        let _p3 = limits.try_acquire_conn(ip3).unwrap();

        // Both ip2 and ip3 are active, so a 4th IP must be rejected.
        let ip4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4));
        assert!(limits.try_acquire_conn(ip4).is_none());

        // Releasing ip2 allows ip4 to evict ip2.
        drop(p2);
        let _p4 = limits.try_acquire_conn(ip4).unwrap();
    }

    #[test]
    fn preauth_semaphore_caps_concurrency() {
        let limits = RelayLimits::new(RelayLimitsConfig::default()).with_max_preauth_handshakes(2);
        let p1 = limits.try_acquire_preauth().unwrap();
        let p2 = limits.try_acquire_preauth().unwrap();
        assert!(limits.try_acquire_preauth().is_none());
        drop(p1);
        let _p3 = limits.try_acquire_preauth().unwrap();
        drop(p2);
    }
}
