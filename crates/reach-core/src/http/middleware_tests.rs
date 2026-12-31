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

#[test]
fn sharded_auth_rate_limiter_enforces_rpm_zero_global_cap_and_cross_shard_expiry_sweep() {
    let limiter = ShardedAuthRateLimiter::new();
    let t0 = Instant::now();
    let window = Duration::from_secs(60);

    // 1. rpm == 0 must reject immediately on first miss without allocating bucket entries.
    assert!(limiter.check("cred-zero", t0, window, 0).is_some());
    assert_eq!(limiter.total_len(), 0);

    // 2. Normal hit path enforces exact sliding window per credential.
    assert!(limiter.check("cred-a", t0, window, 2).is_none());
    assert!(limiter.check("cred-a", t0, window, 2).is_none());
    assert!(limiter.check("cred-a", t0, window, 2).is_some());
    assert!(limiter.check("cred-b", t0, window, 2).is_none());

    // 3. Flooding > 4096 distinct credentials caps total_buckets <= MAX_AUTH_RATE_BUCKETS
    // and recovers cleanly once the 60s window expires across shards!
    for i in 0..4500usize {
        let _ = limiter.check(&format!("flood-cred-{i}"), t0, window, 2);
        assert!(limiter.total_len() <= MAX_AUTH_RATE_BUCKETS);
    }
    assert_eq!(
        limiter
            .global_sweep_runs
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "4500-credential burst within 1s must trigger at most 1 global cross-shard sweep"
    );
    // After the 60s window expires, new credentials across all shards sweep lazily and succeed!
    let t_after = t0 + Duration::from_secs(61);
    for i in 0..128usize {
        assert!(
            limiter
                .check(&format!("post-expiry-cred-{i}"), t_after, window, 2)
                .is_none(),
            "post-expiry credential {i} must not be locked out"
        );
    }
    assert_eq!(limiter.total_len(), 128);
}

#[test]
fn request_max_output_tokens_header_query_and_credential_cap() {
    use super::super::overrides::extract_request_max_output_tokens;
    use axum::http::{HeaderMap, HeaderValue, Uri};

    let mut headers = HeaderMap::new();
    let uri: Uri = "/mcp".parse().unwrap();
    assert_eq!(extract_request_max_output_tokens(&headers, &uri), Ok(None));

    headers.insert(
        "x-reach-max-output-tokens",
        HeaderValue::from_static("2300"),
    );
    assert_eq!(
        extract_request_max_output_tokens(&headers, &uri),
        Ok(Some(2300))
    );

    headers.insert(
        "x-reach-max-output-tokens",
        HeaderValue::from_static("auto"),
    );
    assert_eq!(extract_request_max_output_tokens(&headers, &uri), Ok(None));

    headers.insert("x-reach-max-output-tokens", HeaderValue::from_static("10"));
    assert!(extract_request_max_output_tokens(&headers, &uri).is_err());

    headers.insert(
        "x-reach-max-output-tokens",
        HeaderValue::from_static("not_a_num"),
    );
    assert!(extract_request_max_output_tokens(&headers, &uri).is_err());

    let empty = HeaderMap::new();
    let q_ok: Uri = "/mcp?max_output_tokens=2048".parse().unwrap();
    assert_eq!(
        extract_request_max_output_tokens(&empty, &q_ok),
        Ok(Some(2048))
    );
    let q_dup: Uri = "/mcp?max_output_tokens=2048&max_output_tokens=1024"
        .parse()
        .unwrap();
    assert!(extract_request_max_output_tokens(&empty, &q_dup).is_err());
    let q_bad: Uri = "/mcp?max_output_tokens=9999999".parse().unwrap();
    assert!(extract_request_max_output_tokens(&empty, &q_bad).is_err());

    let mut p = crate::auth::Principal::full("p1");
    p.max_output_tokens = Some(2300);
    p.request_max_output_tokens = Some(8000);
    assert_eq!(p.effective_max_output_tokens(10_000), 2300);
    assert_eq!(p.cap_explicit_max_output_tokens(Some(9000)), Some(2300));
    assert_eq!(p.cap_explicit_max_output_tokens(Some(1024)), Some(1024));
    p.request_max_output_tokens = Some(1500);
    assert_eq!(p.effective_max_output_tokens(10_000), 1500);
}

#[test]
fn valid_transfer_ticket_uses_auth_pool_and_survives_256_ip_invalid_flood() {
    use axum::{
        Router,
        body::Body,
        extract::{ConnectInfo, Extension},
        http::Request,
        routing::get,
    };
    use std::net::SocketAddr;
    use tower::ServiceExt;

    let tmp = tempfile::tempdir().unwrap();
    let home = crate::ReachHome::new(tmp.path().to_path_buf());
    let mut config = crate::Config::for_home(&home, tmp.path().to_path_buf());
    config.advanced.requests_per_minute = 2;
    let creds_path = tmp.path().join("creds.json");
    let mut store = crate::auth::Store::default();
    let (cred_id, _) = store
        .issue("dl-owner", "DownloadOwner", vec!["read".into()], Some(600))
        .unwrap();
    let (revoked_id, _) = store
        .issue(
            "revoked-owner",
            "RevokedOwner",
            vec!["read".into()],
            Some(600),
        )
        .unwrap();
    store.credentials.get_mut(&revoked_id).unwrap().revoked = true;
    store.save(&creds_path).unwrap();

    let auth = Arc::new(CachedStore::new(creds_path));
    let tickets = Arc::new(crate::transfer::TransferTicketStore::new());
    let valid_path = tmp.path().join("hello.txt");
    std::fs::write(&valid_path, b"hello").unwrap();
    let valid_ticket = tickets
        .issue(valid_path.clone(), Some(cred_id), Some(60))
        .unwrap()
        .0
        .ticket;
    let revoked_ticket = tickets
        .issue(valid_path, Some(revoked_id), Some(60))
        .unwrap()
        .0
        .ticket;
    let guard = Guard::new(Arc::new(config), auth, Arc::clone(&tickets));

    let app = Router::new()
        .route(
            "/transfer/{ticket}",
            get(
                |Extension(rec): Extension<crate::transfer::TicketRecord>,
                 Extension(_p): Extension<crate::auth::Principal>| async move {
                    assert!(rec.ticket.starts_with("rt_"));
                    StatusCode::OK
                },
            ),
        )
        .layer(axum::middleware::from_fn_with_state(guard, authenticate));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // Fill all 256 unauth IP buckets with invalid ticket probes.
        for i in 0..256u16 {
            let ip = IpAddr::V4(Ipv4Addr::new(192, 0, (i / 256) as u8, (i % 256) as u8));
            let mut req = Request::builder()
                .uri("/transfer/rt_invalid")
                .header(header::HOST, "127.0.0.1")
                .body(Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(ip, 1234)));
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
            assert_eq!(
                resp.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store"
            );
            assert_eq!(
                resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
                "nosniff"
            );
        }

        // 257th IP probing an invalid ticket fails closed with 429.
        let ip_257 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let mut req_bad = Request::builder()
            .uri("/transfer/rt_invalid")
            .header(header::HOST, "127.0.0.1")
            .body(Body::empty())
            .unwrap();
        req_bad
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(ip_257, 1234)));
        let resp_bad = app.clone().oneshot(req_bad).await.unwrap();
        assert_eq!(resp_bad.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = resp_bad
            .headers()
            .get(header::RETRY_AFTER)
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(retry_after >= 1);

        // 257th IP presenting a VALID ticket still succeeds via the 4096-bucket auth pool
        // and receives the injected TicketRecord + Principal extensions.
        let mut req_ok = Request::builder()
            .uri(format!("/transfer/{valid_ticket}"))
            .header(header::HOST, "127.0.0.1")
            .body(Body::empty())
            .unwrap();
        req_ok
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(ip_257, 1234)));
        let resp_ok = app.clone().oneshot(req_ok).await.unwrap();
        assert_eq!(resp_ok.status(), StatusCode::OK);

        // Revoked credential ticket is rejected at middleware before reaching handler and purged.
        let ip_known = IpAddr::V4(Ipv4Addr::new(192, 0, 0, 0));
        let mut req_revoked = Request::builder()
            .uri(format!("/transfer/{revoked_ticket}"))
            .header(header::HOST, "127.0.0.1")
            .body(Body::empty())
            .unwrap();
        req_revoked
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(ip_known, 1234)));
        let resp_revoked = app.clone().oneshot(req_revoked).await.unwrap();
        assert_eq!(resp_revoked.status(), StatusCode::UNAUTHORIZED);
        assert!(tickets.get(&revoked_ticket).is_none());
    });
}

#[test]
fn reject_sets_security_headers_and_preserves_www_authenticate() {
    let r401 = reject(StatusCode::UNAUTHORIZED, "Unauthorized", None);
    assert_eq!(r401.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        r401.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(
        r401.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(
        r401.headers().get(header::WWW_AUTHENTICATE).unwrap(),
        "Bearer realm=\"reach\""
    );

    let r429 = reject(StatusCode::TOO_MANY_REQUESTS, "Slow down", Some(0));
    assert_eq!(r429.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        r429.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(
        r429.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(r429.headers().get(header::RETRY_AFTER).unwrap(), "1");
}

#[test]
fn sharded_auth_rate_limiter_respects_custom_window_retry_after_and_strict_global_cap() {
    let limiter = ShardedAuthRateLimiter::new();
    let t0 = Instant::now();
    let window = Duration::from_secs(120);

    assert_eq!(limiter.check("cred-a", t0, window, 1), None);
    assert_eq!(
        limiter.check("cred-a", t0 + Duration::from_secs(30), window, 1),
        Some(90),
        "Retry-After must reflect configured window rather than hardcoded 60s"
    );

    // Fill global cap across distinct credentials; total_len() must never exceed MAX_AUTH_RATE_BUCKETS (4096).
    for i in 0..5500 {
        let _ = limiter.check(&format!("flood-cred-{i}"), t0, window, 10);
    }
    assert!(
        limiter.total_len() <= MAX_AUTH_RATE_BUCKETS,
        "global bucket count {} exceeded cap {}",
        limiter.total_len(),
        MAX_AUTH_RATE_BUCKETS
    );
}
