//! Anti-DoS guardrails for `reach-relay`: 16-shard cache-line-aligned per-IP concurrency &
//! token-bucket rate limiter (`LOCK-03`), IPv4-mapped IPv6 canonicalization, IPv6 `/64` bucketing,
//! bounded per-shard bucket table with force-prune + LRU idle eviction, pre-SNI per-IP & global
//! handshake caps, pre-auth cap, and global stream semaphore.

use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, Ipv6Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::sync_util::lock_or_recover;

pub(crate) const NUM_LIMIT_SHARDS: usize = 16;
const _: () = assert!(NUM_LIMIT_SHARDS.is_power_of_two() && NUM_LIMIT_SHARDS <= u8::MAX as usize);
const STALE_BUCKET_TTL: Duration = Duration::from_secs(120);
const PRUNE_THRESHOLD: usize = 1024;
const SHARD_PRUNE_THRESHOLD: usize = PRUNE_THRESHOLD / NUM_LIMIT_SHARDS;
const PRUNE_COOLDOWN: Duration = Duration::from_secs(1);
const MAX_PRUNE_BATCH: usize = 512;
const SHARD_MAX_PRUNE_BATCH: usize = MAX_PRUNE_BATCH / NUM_LIMIT_SHARDS;
const MAX_BUCKETS: usize = 65_536;
pub const DEFAULT_MAX_PREAUTH_HANDSHAKES: usize = 64;
pub const DEFAULT_MAX_PRE_SNI_HANDSHAKES: usize = 256;
pub const DEFAULT_MAX_PRE_SNI_PER_IP: usize = 6;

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

#[inline]
fn fnv1a64_step(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Route a canonicalized `IpAddr` to one of the 16 `LimitShard`s using per-instance salted 64-bit FNV-1a.
#[inline]
fn ip_shard_index(canonical_ip: IpAddr, seed: u64) -> usize {
    let init = 0xcbf2_9ce4_8422_2325u64 ^ seed;
    let h = match canonical_ip {
        IpAddr::V4(v4) => {
            let h = fnv1a64_step(init, &[4]);
            fnv1a64_step(h, &v4.octets())
        }
        IpAddr::V6(v6) => {
            let h = fnv1a64_step(init, &[6]);
            fnv1a64_step(h, &v6.octets())
        }
    };
    ((h ^ (h >> 32)) as usize) & (NUM_LIMIT_SHARDS - 1)
}

struct IpBucket {
    active_conns: usize,
    active_pre_sni: usize,
    tokens: f64,
    last_refill: Instant,
    idle_since: Option<Instant>,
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

#[repr(align(64))]
struct LimitShard(Mutex<LimitsState>);

impl LimitsState {
    fn new(cfg: RelayLimitsConfig, max_buckets: usize, now: Instant) -> Self {
        Self {
            cfg,
            buckets: HashMap::new(),
            idle_order: BTreeSet::new(),
            last_prune: now,
            next_seq: 0,
            max_buckets: max_buckets.max(1),
        }
    }

    fn prune_stale(&mut self, now: Instant) -> usize {
        let mut stale = Vec::new();
        for &(seq, ip) in self.idle_order.iter().take(SHARD_MAX_PRUNE_BATCH) {
            let Some(b) = self.buckets.get(&ip) else {
                stale.push((seq, ip));
                continue;
            };
            if b.active_conns > 0 || b.active_pre_sni > 0 {
                continue;
            };
            let idle_since = b.idle_since.unwrap_or(b.last_refill);
            if now.duration_since(idle_since) >= STALE_BUCKET_TTL {
                stale.push((seq, ip));
            } else {
                // `idle_order` is strictly monotonic in `idle_since` (assigned only on `release`).
                break;
            }
        }
        let evicted = stale.len();
        for (seq, ip) in stale {
            self.idle_order.remove(&(seq, ip));
            self.buckets.remove(&ip);
        }
        self.last_prune = now;
        evicted
    }

    fn maybe_prune(&mut self, now: Instant) {
        if self.buckets.len() < SHARD_PRUNE_THRESHOLD {
            return;
        }
        if now.duration_since(self.last_prune) < PRUNE_COOLDOWN {
            return;
        }
        let _ = self.prune_stale(now);
    }

    fn make_room_for_new_ip(&mut self) -> bool {
        if self.buckets.len() < self.max_buckets {
            return true;
        }
        // Evict the oldest idle bucket (active_conns == 0 && active_pre_sni == 0) in O(log N).
        while let Some((seq, key)) = self.idle_order.pop_first() {
            let is_busy = self
                .buckets
                .get(&key)
                .is_some_and(|b| b.active_conns > 0 || b.active_pre_sni > 0);
            if is_busy {
                let _ = seq;
                continue;
            }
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
            Some(b) => (
                b.active_conns == 0 && b.active_pre_sni == 0,
                Some(b.last_seen_seq),
            ),
            None => (false, None),
        };

        let bucket = self.buckets.entry(ip).or_insert(IpBucket {
            active_conns: 0,
            active_pre_sni: 0,
            tokens: burst,
            last_refill: now,
            idle_since: None,
            last_seen_seq: seq,
        });

        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
        bucket.last_refill = now;

        if bucket.active_conns >= max_conns || bucket.tokens < 1.0 {
            // Do NOT refresh `idle_order` or `idle_since` when rejecting an already-idle IP,
            // otherwise continuously rate-limited IPs stay pinned at the LRU tail.
            return false;
        }

        if was_idle && let Some(prev) = old_seq {
            self.idle_order.remove(&(prev, ip));
        }

        bucket.idle_since = None;
        bucket.last_seen_seq = seq;
        bucket.tokens -= 1.0;
        bucket.active_conns += 1;
        true
    }

    fn release(&mut self, ip: IpAddr, now: Instant) {
        let rate = self.cfg.conn_rate_per_sec.max(0.1);
        let burst = self.cfg.conn_burst.max(1.0);
        let seq = self.bump_seq();
        if let Some(bucket) = self.buckets.get_mut(&ip) {
            let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
            bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
            bucket.last_refill = now;
            bucket.active_conns = bucket.active_conns.saturating_sub(1);
            if bucket.active_conns == 0 && bucket.active_pre_sni == 0 {
                bucket.idle_since = Some(now);
                bucket.last_seen_seq = seq;
                self.idle_order.insert((seq, ip));
            }
        }
    }

    fn try_acquire_pre_sni_for_ip(&mut self, ip: IpAddr, max_per_ip: usize, now: Instant) -> bool {
        self.maybe_prune(now);
        let cap = max_per_ip.max(1);
        if !self.buckets.contains_key(&ip) && !self.make_room_for_new_ip() {
            return false;
        }
        let burst = self.cfg.conn_burst.max(1.0);
        let seq = self.bump_seq();
        let (was_idle, old_seq) = match self.buckets.get(&ip) {
            Some(b) => (
                b.active_conns == 0 && b.active_pre_sni == 0,
                Some(b.last_seen_seq),
            ),
            None => (false, None),
        };
        let bucket = self.buckets.entry(ip).or_insert(IpBucket {
            active_conns: 0,
            active_pre_sni: 0,
            tokens: burst,
            last_refill: now,
            idle_since: None,
            last_seen_seq: seq,
        });
        if bucket.active_pre_sni >= cap {
            return false;
        }
        if was_idle && let Some(prev) = old_seq {
            self.idle_order.remove(&(prev, ip));
        }
        bucket.idle_since = None;
        bucket.last_seen_seq = seq;
        bucket.active_pre_sni += 1;
        true
    }

    fn release_pre_sni_for_ip(&mut self, ip: IpAddr, now: Instant) {
        let seq = self.bump_seq();
        if let Some(bucket) = self.buckets.get_mut(&ip) {
            bucket.active_pre_sni = bucket.active_pre_sni.saturating_sub(1);
            if bucket.active_conns == 0 && bucket.active_pre_sni == 0 {
                bucket.idle_since = Some(now);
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
    shards: Arc<[LimitShard; NUM_LIMIT_SHARDS]>,
    shard_seed: u64,
    global_streams: Arc<Semaphore>,
    preauth_handshakes: Arc<Semaphore>,
    pre_sni_handshakes: Arc<Semaphore>,
    max_pre_sni_per_ip: Arc<AtomicUsize>,
}

pub struct IpConnPermit {
    ip: IpAddr,
    shard_idx: u8,
    shards: Arc<[LimitShard; NUM_LIMIT_SHARDS]>,
}

impl Drop for IpConnPermit {
    fn drop(&mut self) {
        let mut st = lock_or_recover(&self.shards[usize::from(self.shard_idx)].0);
        st.release(self.ip, Instant::now());
    }
}

/// RAII permit enforcing both the global pre-SNI `ClientHello` peek semaphore AND the
/// per-canonical-IP pre-SNI concurrency sub-quota (`DEFAULT_MAX_PRE_SNI_PER_IP = 6`).
pub struct PreSniPermit {
    _global: OwnedSemaphorePermit,
    ip_shard: Option<(IpAddr, u8, Arc<[LimitShard; NUM_LIMIT_SHARDS]>)>,
}

impl Drop for PreSniPermit {
    fn drop(&mut self) {
        if let Some((ip, shard_idx, shards)) = self.ip_shard.take() {
            let mut st = lock_or_recover(&shards[usize::from(shard_idx)].0);
            st.release_pre_sni_for_ip(ip, Instant::now());
        }
    }
}

impl RelayLimits {
    pub fn new(cfg: RelayLimitsConfig) -> Self {
        let max_streams = cfg.max_global_streams.max(1);
        let per_shard_max = MAX_BUCKETS.div_ceil(NUM_LIMIT_SHARDS);
        let now = Instant::now();
        let shard_seed = crate::crypto::random_bytes::<8>().map_or(0, u64::from_le_bytes);
        let shards = Arc::new(std::array::from_fn(|_| {
            LimitShard(Mutex::new(LimitsState::new(
                cfg.clone(),
                per_shard_max,
                now,
            )))
        }));
        Self {
            shards,
            shard_seed,
            global_streams: Arc::new(Semaphore::new(max_streams)),
            preauth_handshakes: Arc::new(Semaphore::new(DEFAULT_MAX_PREAUTH_HANDSHAKES)),
            pre_sni_handshakes: Arc::new(Semaphore::new(DEFAULT_MAX_PRE_SNI_HANDSHAKES)),
            max_pre_sni_per_ip: Arc::new(AtomicUsize::new(DEFAULT_MAX_PRE_SNI_PER_IP)),
        }
    }

    /// Override the maximum concurrent unauthenticated `control_sni` handshakes.
    pub fn with_max_preauth_handshakes(mut self, max_preauth: usize) -> Self {
        self.preauth_handshakes = Arc::new(Semaphore::new(max_preauth.max(1)));
        self
    }

    /// Override the maximum concurrent global pre-SNI `ClientHello` peeks.
    pub fn with_max_pre_sni_handshakes(mut self, max_pre_sni: usize) -> Self {
        self.pre_sni_handshakes = Arc::new(Semaphore::new(max_pre_sni.max(1)));
        self
    }

    /// Override the per-IP concurrent pre-SNI `ClientHello` peek sub-quota (defaults to `6`).
    pub fn with_max_pre_sni_per_ip(self, max_per_ip: usize) -> Self {
        self.max_pre_sni_per_ip
            .store(max_per_ip.max(1), Ordering::Release);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_max_buckets(self, max_buckets: usize) -> Self {
        let per_shard = max_buckets.div_ceil(NUM_LIMIT_SHARDS).max(1);
        for shard in self.shards.iter() {
            lock_or_recover(&shard.0).set_max_buckets(per_shard);
        }
        self
    }

    /// Sum `(active_conns, active_pre_sni)` across all 16 shards (acquiring one shard lock at a time).
    pub fn active_totals(&self) -> (usize, usize) {
        let mut conns = 0usize;
        let mut pre_sni = 0usize;
        for shard in self.shards.iter() {
            let st = lock_or_recover(&shard.0);
            for b in st.buckets.values() {
                conns = conns.saturating_add(b.active_conns);
                pre_sni = pre_sni.saturating_add(b.active_pre_sni);
            }
        }
        (conns, pre_sni)
    }

    /// Admit an incoming TCP connection if the source IP is within rate and concurrency limits.
    pub fn try_acquire_conn(&self, raw_ip: IpAddr) -> Option<IpConnPermit> {
        let ip = canonicalize_ip(raw_ip);
        let shard_idx = ip_shard_index(ip, self.shard_seed);
        let acquired = lock_or_recover(&self.shards[shard_idx].0).try_acquire(ip, Instant::now());
        acquired.then(|| IpConnPermit {
            ip,
            shard_idx: shard_idx as u8,
            shards: Arc::clone(&self.shards),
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

    /// Acquire a global-only pre-SNI `ClientHello` peek permit without blocking.
    pub fn try_acquire_pre_sni(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.pre_sni_handshakes)
            .try_acquire_owned()
            .ok()
    }

    /// Acquire both the global pre-SNI permit AND the per-IP pre-SNI sub-quota without blocking.
    ///
    /// Lock ordering: acquires the lock-free `Semaphore` permit BEFORE locking the routed `LimitShard`
    /// and never awaits while holding a shard mutex, guaranteeing zero deadlock or cross-shard contention.
    pub fn try_acquire_pre_sni_for_ip(&self, raw_ip: IpAddr) -> Option<PreSniPermit> {
        let global = Arc::clone(&self.pre_sni_handshakes)
            .try_acquire_owned()
            .ok()?;
        let ip = canonicalize_ip(raw_ip);
        let shard_idx = ip_shard_index(ip, self.shard_seed);
        let per_ip_cap = self.max_pre_sni_per_ip.load(Ordering::Acquire).max(1);
        let ok = lock_or_recover(&self.shards[shard_idx].0).try_acquire_pre_sni_for_ip(
            ip,
            per_ip_cap,
            Instant::now(),
        );
        if !ok {
            drop(global);
            return None;
        }
        Some(PreSniPermit {
            _global: global,
            ip_shard: Some((ip, shard_idx as u8, Arc::clone(&self.shards))),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ips_in_shard(limits: &RelayLimits, target_shard: usize, count: usize) -> Vec<IpAddr> {
        let mut out = Vec::with_capacity(count);
        let mut raw = 0xC633_6401u32;
        while out.len() < count {
            let ip = IpAddr::V4(Ipv4Addr::from(raw));
            raw = raw.wrapping_add(1);
            if ip_shard_index(canonicalize_ip(ip), limits.shard_seed) == target_shard {
                out.push(ip);
            }
        }
        out
    }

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
        .with_max_buckets(2 * NUM_LIMIT_SHARDS);

        let same_shard = ips_in_shard(&limits, 0, 4);
        let (ip1, ip2, ip3, ip4) = (same_shard[0], same_shard[1], same_shard[2], same_shard[3]);

        // ip1 is acquired and released (idle, oldest seq).
        drop(limits.try_acquire_conn(ip1).unwrap());
        // ip2 stays active.
        let p2 = limits.try_acquire_conn(ip2).unwrap();

        // New ip3 evicts idle ip1 instead of rejecting.
        let _p3 = limits.try_acquire_conn(ip3).unwrap();

        // Both ip2 and ip3 are active in shard 0 (cap = 2), so a 4th IP in shard 0 must be rejected.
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

    #[test]
    fn pre_sni_semaphore_and_per_ip_sub_quota_prevent_8_ip_starvation() {
        let limits = RelayLimits::new(RelayLimitsConfig::default()).with_max_pre_sni_handshakes(2);
        let p1 = limits.try_acquire_pre_sni().unwrap();
        let p2 = limits.try_acquire_pre_sni().unwrap();
        assert!(limits.try_acquire_pre_sni().is_none());
        drop(p1);
        let _p3 = limits.try_acquire_pre_sni().unwrap();
        drop(p2);

        // Default global = 256, per-IP = 6: 8 slow IPs trying 32 handshakes each can hold at most
        // 8 * 6 = 48 pre-SNI permits, leaving 208 slots open for a 9th legitimate IP.
        let default_limits = RelayLimits::new(RelayLimitsConfig::default());
        let mut held = Vec::new();
        for attacker_idx in 1..=8u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, attacker_idx));
            let mut count = 0usize;
            for _ in 0..32 {
                if let Some(permit) = default_limits.try_acquire_pre_sni_for_ip(ip) {
                    held.push(permit);
                    count += 1;
                }
            }
            assert_eq!(count, DEFAULT_MAX_PRE_SNI_PER_IP);
        }
        let legit_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
        let legit_permit = default_limits.try_acquire_pre_sni_for_ip(legit_ip);
        assert!(
            legit_permit.is_some(),
            "9th legitimate IP must not be starved by 8 slow-handshake IPs"
        );
        drop(legit_permit);
        drop(held);
        assert_eq!(default_limits.active_totals(), (0, 0));

        // Verify reversed drop order (`IpConnPermit` dropped BEFORE `PreSniPermit`) keeps `idle_order`
        // consistent so idle LRU eviction still reclaims the bucket cleanly once both permits drop.
        let rev_limits = RelayLimits::new(RelayLimitsConfig::default()).with_max_buckets(1);
        let pair = ips_in_shard(&rev_limits, 0, 2);
        let (ip_a, ip_b) = (pair[0], pair[1]);
        let conn_a = rev_limits.try_acquire_conn(ip_a).unwrap();
        let pre_a = rev_limits.try_acquire_pre_sni_for_ip(ip_a).unwrap();
        drop(conn_a);
        assert!(rev_limits.try_acquire_conn(ip_b).is_none());
        drop(pre_a);
        assert!(rev_limits.try_acquire_conn(ip_b).is_some());
    }

    #[test]
    fn prune_stale_is_bounded_at_max_prune_batch_for_65536_buckets() {
        let limits = RelayLimits::new(RelayLimitsConfig::default());
        let t0 = Instant::now();
        let per_shard = MAX_BUCKETS / NUM_LIMIT_SHARDS;
        for shard_idx in 0..NUM_LIMIT_SHARDS {
            let ips = ips_in_shard(&limits, shard_idx, per_shard);
            let mut st = lock_or_recover(&limits.shards[shard_idx].0);
            for ip in ips {
                assert!(st.try_acquire(ip, t0));
                st.release(ip, t0);
            }
            assert_eq!(st.buckets.len(), per_shard);
        }
        let t_expired = t0 + STALE_BUCKET_TTL + Duration::from_secs(1);
        let mut total_evicted = 0usize;
        let mut total_remaining = 0usize;
        for shard in limits.shards.iter() {
            let mut st = lock_or_recover(&shard.0);
            total_evicted += st.prune_stale(t_expired);
            total_remaining += st.buckets.len();
        }
        assert_eq!(total_evicted, MAX_PRUNE_BATCH);
        assert_eq!(total_remaining, MAX_BUCKETS - MAX_PRUNE_BATCH);
    }

    #[test]
    fn continuously_rejected_idle_ip_is_evicted_after_ttl() {
        let limits = RelayLimits::new(RelayLimitsConfig {
            max_conns_per_ip: 1,
            conn_rate_per_sec: 0.1,
            conn_burst: 1.0,
            max_global_streams: 4,
        });
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let shard_idx = ip_shard_index(canonicalize_ip(ip), limits.shard_seed);
        let t0 = Instant::now();
        {
            let mut st = lock_or_recover(&limits.shards[shard_idx].0);
            assert!(st.try_acquire(ip, t0));
            st.release(ip, t0);
            let idle_since_initial = st.buckets.get(&ip).unwrap().idle_since.unwrap();

            // Repeated rejections at t0 + 1s..=t0 + 9s (before token refills to 1.0)
            // must NOT refresh `idle_since` or `idle_order`.
            for s in 1..=9 {
                let t = t0 + Duration::from_secs(s);
                assert!(!st.try_acquire(ip, t));
                assert_eq!(
                    st.buckets.get(&ip).unwrap().idle_since,
                    Some(idle_since_initial)
                );
            }

            // Simulate TTL elapsing from `idle_since_initial`: bucket is pruned cleanly.
            let t_after = idle_since_initial + STALE_BUCKET_TTL;
            assert_eq!(st.prune_stale(t_after), 1);
            assert!(!st.buckets.contains_key(&ip));
        }
    }
}
