use super::{Admin, fail};
use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

pub(super) const DEFAULT_LOGIN_RATE_LIMIT: usize = 30;
const LOGIN_RATE_WINDOW: Duration = Duration::from_secs(60);

const MAX_LOGIN_IP_BUCKETS: usize = 256;

struct IpLoginBucket {
    hits: VecDeque<Instant>,
    last_seq: u64,
}

#[derive(Default)]
pub(super) struct IpRateLimiter {
    buckets: HashMap<std::net::IpAddr, IpLoginBucket>,
    seq: u64,
}

impl IpRateLimiter {
    pub(super) fn check(
        &mut self,
        ip: std::net::IpAddr,
        now_inst: Instant,
        limit: usize,
    ) -> Option<u64> {
        if limit == 0 {
            return Some(60);
        }
        let ip = crate::util::normalize_rate_limit_ip(ip);
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        if let Some(bucket) = self.buckets.get_mut(&ip) {
            while bucket
                .hits
                .front()
                .is_some_and(|t| now_inst.duration_since(*t) >= LOGIN_RATE_WINDOW)
            {
                bucket.hits.pop_front();
            }
            // Refresh LRU recency even on throttled (429) attempts so active abusers
            // cannot evict themselves and reset their quota.
            bucket.last_seq = seq;
            if bucket.hits.len() >= limit {
                return Some(
                    bucket
                        .hits
                        .front()
                        .and_then(|oldest| {
                            LOGIN_RATE_WINDOW.checked_sub(now_inst.duration_since(*oldest))
                        })
                        .map(|d| d.as_secs().clamp(1, 60))
                        .unwrap_or(60),
                );
            }
            bucket.hits.push_back(now_inst);
            return None;
        }
        if self.buckets.len() >= MAX_LOGIN_IP_BUCKETS {
            self.buckets.retain(|_, b| {
                while b
                    .hits
                    .front()
                    .is_some_and(|t| now_inst.duration_since(*t) >= LOGIN_RATE_WINDOW)
                {
                    b.hits.pop_front();
                }
                !b.hits.is_empty()
            });
        }
        if self.buckets.len() >= MAX_LOGIN_IP_BUCKETS {
            // Fail closed when all buckets are still active so spoofed/distributed IPs
            // cannot evict active rate-limit records.
            return Some(60);
        }
        let mut hits = VecDeque::new();
        hits.push_back(now_inst);
        self.buckets.insert(
            ip,
            IpLoginBucket {
                hits,
                last_seq: seq,
            },
        );
        None
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.buckets.len()
    }
}

pub(super) fn check_login_rate_limit(admin: &Admin, ip: std::net::IpAddr) -> Option<Response> {
    let now_inst = Instant::now();
    let mut attempts = crate::util::lock_or_recover(&admin.login_attempts);
    if let Some(retry_after) = attempts.check(ip, now_inst, admin.login_rate_limit) {
        let mut resp = fail(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many login attempts; try again shortly",
        )
        .into_response();
        if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        return Some(resp);
    }
    None
}

#[cfg(test)]
mod login_rate_limit_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn login_ip_limiter_isolates_ips_and_bounds_lru_to_256() {
        let mut limiter = IpRateLimiter::default();
        let now = Instant::now();
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2));

        assert!(limiter.check(ip_a, now, 2).is_none());
        assert!(limiter.check(ip_a, now, 2).is_none());
        assert!(limiter.check(ip_a, now, 2).is_some());

        // Different IP is unaffected.
        assert!(limiter.check(ip_b, now, 2).is_none());
        assert!(limiter.check(ip_b, now, 2).is_none());
        assert!(limiter.check(ip_b, now, 2).is_some());

        // Exceeding 256 distinct IPs remains bounded at <= 256.
        for i in 0..300u16 {
            let ip = IpAddr::V4(Ipv4Addr::new(172, 16, (i / 256) as u8, (i % 256) as u8));
            let _ = limiter.check(ip, now, 2);
            assert!(limiter.len() <= MAX_LOGIN_IP_BUCKETS);
        }
        assert_eq!(limiter.len(), MAX_LOGIN_IP_BUCKETS);
    }

    #[test]
    fn login_ip_limiter_refreshes_lru_on_429_so_active_attacker_is_not_evicted() {
        let mut limiter = IpRateLimiter::default();
        let now = Instant::now();
        let attacker = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));

        assert!(limiter.check(attacker, now, 1).is_none());
        assert!(limiter.check(attacker, now, 1).is_some());

        for i in 1..256u16 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, (i / 256) as u8, (i % 256) as u8));
            assert!(limiter.check(ip, now, 1).is_none());
        }
        assert!(limiter.check(attacker, now, 1).is_some());

        let newcomer = IpAddr::V4(Ipv4Addr::new(198, 51, 200, 1));
        assert!(limiter.check(newcomer, now, 1).is_some());
        assert_eq!(limiter.len(), MAX_LOGIN_IP_BUCKETS);
        assert!(limiter.check(attacker, now, 1).is_some());
    }

    #[test]
    fn login_ip_limiter_rejects_zero_limit_and_normalizes_ipv6_slash64() {
        let mut limiter = IpRateLimiter::default();
        let now = Instant::now();
        let ipv6_a = IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0x0db8, 0xabcd, 0x0012, 0, 0, 0, 1,
        ));
        let ipv6_b = IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0x0db8, 0xabcd, 0x0012, 0xffff, 0, 0, 0x99,
        ));
        let ipv6_other = IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0x0db8, 0xabcd, 0x0013, 0, 0, 0, 1,
        ));

        assert_eq!(limiter.check(ipv6_a, now, 0), Some(60));
        assert_eq!(limiter.len(), 0);

        assert!(limiter.check(ipv6_a, now, 2).is_none());
        assert!(limiter.check(ipv6_b, now, 2).is_none());
        assert!(limiter.check(ipv6_b, now, 2).is_some());
        assert_eq!(limiter.len(), 1);
        assert!(limiter.check(ipv6_other, now, 2).is_none());
        assert_eq!(limiter.len(), 2);
    }
}
