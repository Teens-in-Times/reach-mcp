use super::*;
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn unauth_ip_limiter_isolates_ips_and_bounds_lru_to_256() {
    let mut limiter = IpRateLimiter::default();
    let now = Instant::now();
    let window = Duration::from_secs(60);
    let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    // Exhaust IP A's quota (limit = 2).
    assert!(limiter.check(ip_a, now, window, 2).is_none());
    assert!(limiter.check(ip_a, now, window, 2).is_none());
    assert!(limiter.check(ip_a, now, window, 2).is_some());

    // IP B is completely unaffected by IP A hitting 429.
    assert!(limiter.check(ip_b, now, window, 2).is_none());
    assert!(limiter.check(ip_b, now, window, 2).is_none());
    assert!(limiter.check(ip_b, now, window, 2).is_some());

    // Flood with > 256 distinct IPs; bucket count must remain bounded at <= 256.
    for i in 0..300u16 {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, (i / 256) as u8, (i % 256) as u8));
        let _ = limiter.check(ip, now, window, 2);
        assert!(limiter.len() <= MAX_UNAUTH_IP_BUCKETS);
    }
    assert_eq!(limiter.len(), MAX_UNAUTH_IP_BUCKETS);
}

#[test]
fn unauth_ip_limiter_refreshes_lru_on_429_so_active_attacker_is_not_evicted() {
    let mut limiter = IpRateLimiter::default();
    let now = Instant::now();
    let window = Duration::from_secs(60);
    let attacker = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));

    // Exhaust attacker quota (limit = 1).
    assert!(limiter.check(attacker, now, window, 1).is_none());
    assert!(limiter.check(attacker, now, window, 1).is_some());

    // Fill remaining 255 slots.
    for i in 1..256u16 {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, (i / 256) as u8, (i % 256) as u8));
        assert!(limiter.check(ip, now, window, 1).is_none());
    }
    // Attacker hits 429 again, refreshing its LRU recency.
    assert!(limiter.check(attacker, now, window, 1).is_some());

    // A new IP arrives when all 256 buckets are active: fail closed without evicting attacker.
    let newcomer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    assert_eq!(limiter.check(newcomer, now, window, 1), Some(60));
    assert_eq!(limiter.len(), MAX_UNAUTH_IP_BUCKETS);
    assert!(limiter.check(attacker, now, window, 1).is_some());
}

#[test]
fn unauth_ip_limiter_aggregates_ipv6_by_64_prefix() {
    use std::net::Ipv6Addr;
    let mut limiter = IpRateLimiter::default();
    let now = Instant::now();
    let window = Duration::from_secs(60);
    let ip1 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, 1));
    let ip2 = IpAddr::V6(Ipv6Addr::new(
        0x2001, 0xdb8, 1, 2, 0xffff, 0xffff, 0xffff, 0xfffe,
    ));
    let other = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 3, 0, 0, 0, 1));

    assert!(limiter.check(ip1, now, window, 1).is_none());
    assert!(limiter.check(ip2, now, window, 1).is_some());
    assert_eq!(limiter.len(), 1);
    assert!(limiter.check(other, now, window, 1).is_none());
    assert_eq!(limiter.len(), 2);
}
