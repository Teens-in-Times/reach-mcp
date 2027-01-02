use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

fn fixture_with_restart_hook(hook: Arc<dyn Fn() + Send + Sync>) -> Fixture {
    let mut f = fixture();
    f.app = crate::admin::router_for_test_with_restart_hook(f.hand.clone(), f.admin_listen, hook);
    f
}

async fn send_raw(
    app: &Router,
    method: &str,
    path: &str,
    host: &str,
    body: Option<String>,
    content_type: Option<&str>,
    headers: RequestHeaders<'_>,
) -> (StatusCode, String, HeaderMap) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", host);
    if let Some(c) = headers.cookie {
        req = req.header("cookie", c);
    }
    if let Some(s) = headers.session {
        req = req.header("x-reach-session", s);
    }
    if let Some(c) = headers.csrf {
        req = req.header("x-reach-csrf", c);
    }
    if let Some(o) = headers.origin {
        req = req.header("origin", o);
    }
    if let Some(ct) = content_type {
        req = req.header("content-type", ct);
    }
    let body = body.map(Body::from).unwrap_or_else(Body::empty);
    let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned(), hdrs)
}

#[tokio::test]
async fn v4_routes_enforce_auth_csrf_host_origin_and_body_limits() {
    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;
    let host = f.admin_listen.to_string();
    let good_origin = format!("http://{host}");

    // Unauthenticated requests to all new routes must fail with 401.
    for (method, path, body) in [
        ("GET", "/api/config", None),
        ("PUT", "/api/config", Some("{}".to_owned())),
        ("GET", "/api/connect/config", None),
        ("PUT", "/api/connect/config", Some("{}".to_owned())),
        ("GET", "/api/connect/gateway/status", None),
        ("POST", "/api/connect/start", Some("{}".to_owned())),
        ("POST", "/api/connect/stop", Some("{}".to_owned())),
        ("POST", "/api/connect/restart", Some("{}".to_owned())),
        ("POST", "/api/connect/keygen", Some("{}".to_owned())),
        ("GET", "/api/runtime/cells", None),
        ("GET", "/api/logs/core", None),
        ("POST", "/api/service/restart", Some("{}".to_owned())),
        ("POST", "/api/service/upgrade", Some("{}".to_owned())),
        ("POST", "/api/service/rollback", Some("{}".to_owned())),
        ("GET", "/api/service/upgrade/status", None),
    ] {
        let ct = body.as_ref().map(|_| "application/json");
        let (st, _, hdrs) = send_raw(
            &f.app,
            method,
            path,
            &host,
            body,
            ct,
            RequestHeaders::default(),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "{method} {path} should require auth"
        );
        assert_security_headers(&hdrs);
    }

    // Write routes must reject missing CSRF with 403.
    for (method, path) in [
        ("PUT", "/api/config"),
        ("PUT", "/api/connect/config"),
        ("POST", "/api/connect/start"),
        ("POST", "/api/connect/keygen"),
        ("POST", "/api/service/restart"),
        ("POST", "/api/service/upgrade"),
        ("POST", "/api/service/rollback"),
    ] {
        let (st, _, _) = send_raw(
            &f.app,
            method,
            path,
            &host,
            Some("{}".to_owned()),
            Some("application/json"),
            RequestHeaders {
                cookie: Some(&cookie),
                session: Some(&session),
                csrf: None,
                origin: Some(&good_origin),
            },
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "{method} {path} must require CSRF"
        );
    }

    // Bad Host and bad Origin must be rejected with 403.
    let (st_host, _, _) = send_raw(
        &f.app,
        "GET",
        "/api/config",
        "evil.example.com:42374",
        None,
        None,
        RequestHeaders {
            cookie: Some(&cookie),
            session: Some(&session),
            csrf: Some(&csrf),
            origin: Some(&good_origin),
        },
    )
    .await;
    assert_eq!(st_host, StatusCode::FORBIDDEN);

    let (st_origin, _, _) = send_raw(
        &f.app,
        "GET",
        "/api/logs/core",
        &host,
        None,
        None,
        RequestHeaders {
            cookie: Some(&cookie),
            session: Some(&session),
            csrf: Some(&csrf),
            origin: Some("http://evil.example.com"),
        },
    )
    .await;
    assert_eq!(st_origin, StatusCode::FORBIDDEN);

    // Body limit: > 8 KiB rejected on /api/credentials (413), > 64 KiB rejected on /api/config (413),
    // while 12 KiB is accepted through the body limit layer on /api/config (reaches validation, not 413).
    let pad_10k = "a".repeat(10 * 1024);
    let (st_cred_big, _, _) = send_raw(
        &f.app,
        "POST",
        "/api/credentials",
        &host,
        Some(json!({"label": pad_10k, "ttl_hours": 1}).to_string()),
        Some("application/json"),
        RequestHeaders {
            cookie: Some(&cookie),
            session: Some(&session),
            csrf: Some(&csrf),
            origin: Some(&good_origin),
        },
    )
    .await;
    assert_eq!(st_cred_big, StatusCode::PAYLOAD_TOO_LARGE);

    let big_cfg_12k = json!({
        "listen": f.config.listen,
        "admin_listen": f.config.admin_listen,
        "default_cwd": f.config.default_cwd,
        "allowed_hosts": vec!["example.com"; 600],
    })
    .to_string();
    assert!(big_cfg_12k.len() > 8192 && big_cfg_12k.len() < 65536);
    let (st_cfg_12k, _, _) = send_raw(
        &f.app,
        "PUT",
        "/api/config",
        &host,
        Some(big_cfg_12k),
        Some("application/json"),
        RequestHeaders {
            cookie: Some(&cookie),
            session: Some(&session),
            csrf: Some(&csrf),
            origin: Some(&good_origin),
        },
    )
    .await;
    assert_eq!(st_cfg_12k, StatusCode::OK);

    let huge_cfg_70k = json!({
        "listen": f.config.listen,
        "default_cwd": f.config.default_cwd,
        "allowed_hosts": vec!["example.com"; 5000],
    })
    .to_string();
    assert!(huge_cfg_70k.len() > 65536);
    let (st_cfg_70k, _, _) = send_raw(
        &f.app,
        "PUT",
        "/api/config",
        &host,
        Some(huge_cfg_70k),
        Some("application/json"),
        RequestHeaders {
            cookie: Some(&cookie),
            session: Some(&session),
            csrf: Some(&csrf),
            origin: Some(&good_origin),
        },
    )
    .await;
    assert_eq!(st_cfg_70k, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn config_api_validates_creates_backup_and_diffs_restart_required() {
    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;
    let host = f.admin_listen.to_string();
    let origin = format!("http://{host}");
    let auth_hdrs = || RequestHeaders {
        cookie: Some(&cookie),
        session: Some(&session),
        csrf: Some(&csrf),
        origin: Some(&origin),
    };

    // GET /api/config returns full Core + advanced + home_dir + detected_shells + restart_required_fields.
    let (st, raw, _) = request_with_method(&f, "GET", "/api/config", None, auth_hdrs()).await;
    assert_eq!(st, StatusCode::OK);
    let get_val: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(get_val["home_dir"], f.config.home_dir.display().to_string());
    assert!(get_val["detected_shells"].is_array());
    assert!(get_val["config"]["advanced"]["requests_per_minute"].is_u64());
    assert!(get_val["restart_required_fields"].is_array());

    // Initial save writes config.json.
    let mut cfg_val = get_val["config"].clone();
    let (st, raw, _) =
        request_with_method(&f, "PUT", "/api/config", Some(cfg_val.clone()), auth_hdrs()).await;
    assert_eq!(st, StatusCode::OK, "initial save failed: {raw}");
    let home = ReachHome::new(f.config.home_dir.clone());
    assert!(home.config_file().is_file());

    // Invalid config (requests_per_minute = 1) must be rejected with 400 and leave config.json intact.
    let before = std::fs::read(home.config_file()).unwrap();
    let mut bad_cfg = cfg_val.clone();
    bad_cfg["advanced"]["requests_per_minute"] = json!(1);
    let (st, _, _) =
        request_with_method(&f, "PUT", "/api/config", Some(bad_cfg), auth_hdrs()).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(std::fs::read(home.config_file()).unwrap(), before);

    // Non-loopback listen must also be rejected with 400.
    let mut bad_listen = cfg_val.clone();
    bad_listen["listen"] = json!("0.0.0.0:42373");
    let (st, _, _) =
        request_with_method(&f, "PUT", "/api/config", Some(bad_listen), auth_hdrs()).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Valid update modifies fields, creates .bak, and reports exact changed_fields + restart_required=true.
    cfg_val["mode"] = json!("remote");
    cfg_val["advanced"]["requests_per_minute"] = json!(900);
    let (st, raw, _) =
        request_with_method(&f, "PUT", "/api/config", Some(cfg_val.clone()), auth_hdrs()).await;
    assert_eq!(st, StatusCode::OK, "updated save failed: {raw}");
    let res: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["saved"], true);
    assert_eq!(res["restart_required"], true);
    assert_eq!(
        res["changed_fields"],
        json!(["mode", "advanced.requests_per_minute"])
    );
    assert!(home.config_backup_file().is_file());

    // Saving identical config again reports restart_required=false and empty changed_fields.
    let (st, raw, _) =
        request_with_method(&f, "PUT", "/api/config", Some(cfg_val), auth_hdrs()).await;
    assert_eq!(st, StatusCode::OK);
    let res2: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(res2["restart_required"], false);
    assert_eq!(res2["changed_fields"], json!([]));
}

#[tokio::test]
async fn connect_keygen_rejects_traversal_and_never_leaks_private_keys() {
    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;
    let origin = format!("http://{}", f.admin_listen);
    let auth_hdrs = || RequestHeaders {
        cookie: Some(&cookie),
        session: Some(&session),
        csrf: Some(&csrf),
        origin: Some(&origin),
    };

    for bad_name in [
        "",
        "../escape",
        "a/b",
        "a\\b",
        "..",
        "foo.bar",
        "-foo",
        "_bar",
        &"x".repeat(49),
    ] {
        let (st, raw, _) = request_with_method(
            &f,
            "POST",
            "/api/connect/keygen",
            Some(json!({"kind": "ed25519", "name": bad_name})),
            auth_hdrs(),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 for name={bad_name:?}, got {raw}"
        );
        assert!(!raw.contains("BEGIN PRIVATE KEY"));
    }

    // Invalid kind rejected with 400.
    let (st, _, _) = request_with_method(
        &f,
        "POST",
        "/api/connect/keygen",
        Some(json!({"kind": "rsa", "name": "node-1"})),
        auth_hdrs(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // self_signed without SAN rejected with 400.
    let (st, _, _) = request_with_method(
        &f,
        "POST",
        "/api/connect/keygen",
        Some(json!({"kind": "self_signed", "name": "tls-1"})),
        auth_hdrs(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Valid slug: either succeeds (if reach-connect is in PATH/target) or fails closed (503),
    // and NEVER leaks private key PEM markers in the response.
    let (st, raw, _) = request_with_method(
        &f,
        "POST",
        "/api/connect/keygen",
        Some(json!({"kind": "self_signed", "name": "node_ok", "san": "node-1.reach.internal", "days": 30})),
        auth_hdrs(),
    )
    .await;
    assert!(
        st == StatusCode::OK || st == StatusCode::SERVICE_UNAVAILABLE,
        "unexpected status {st}: {raw}"
    );
    assert!(!raw.contains("BEGIN PRIVATE KEY"));
}

#[tokio::test]
async fn logs_api_enforces_whitelist_and_clamps_tail_and_filter() {
    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;
    let origin = format!("http://{}", f.admin_listen);
    let auth_hdrs = || RequestHeaders {
        cookie: Some(&cookie),
        session: Some(&session),
        csrf: Some(&csrf),
        origin: Some(&origin),
    };

    // Unknown or traversal targets must be rejected with 400.
    for bad in ["unknown", "config", "secret", ".."] {
        let (st, _, _) =
            request_with_method(&f, "GET", &format!("/api/logs/{bad}"), None, auth_hdrs()).await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "target {bad} should be rejected"
        );
    }

    // Write 600 lines to core.log and verify clamping (1..=500) and case-insensitive filter.
    let home = ReachHome::new(f.config.home_dir.clone());
    std::fs::create_dir_all(home.state_dir()).unwrap();
    let mut body = String::new();
    for i in 1..=600 {
        let level = if i % 10 == 0 { "ERROR" } else { "INFO" };
        body.push_str(&format!("{level} line {i}\n"));
    }
    std::fs::write(home.core_log_file(), body).unwrap();

    let (st, raw, _) =
        request_with_method(&f, "GET", "/api/logs/core?lines=9999", None, auth_hdrs()).await;
    assert_eq!(st, StatusCode::OK);
    let val: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(val["target"], "core");
    assert_eq!(val["max_lines"], 500);
    assert_eq!(val["count"], 500);
    assert_eq!(val["lines"][499], "ERROR line 600");

    let (st, raw, _) = request_with_method(
        &f,
        "GET",
        "/api/logs/core?lines=0&q=error",
        None,
        auth_hdrs(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let val2: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(val2["max_lines"], 1);
    assert_eq!(val2["lines"], json!(["ERROR line 600"]));
}

#[tokio::test]
async fn service_restart_returns_202_and_invokes_test_hook() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let f = fixture_with_restart_hook(Arc::new(move || {
        calls_clone.fetch_add(1, Ordering::SeqCst);
    }));
    let (cookie, session, csrf) = login(&f).await;
    let origin = format!("http://{}", f.admin_listen);

    let (st, raw, hdrs) = request_with_method(
        &f,
        "POST",
        "/api/service/restart",
        Some(json!({})),
        RequestHeaders {
            cookie: Some(&cookie),
            session: Some(&session),
            csrf: Some(&csrf),
            origin: Some(&origin),
        },
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_security_headers(&hdrs);
    let val: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(val["restarting"], true);

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(1_500);
    while calls.load(Ordering::SeqCst) < 1 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn service_upgrade_rollback_status_and_shared_lease_end_to_end() {
    let upgrade_calls = Arc::new(AtomicUsize::new(0));
    let upgrade_calls_c = Arc::clone(&upgrade_calls);
    let rollback_calls = Arc::new(AtomicUsize::new(0));
    let rollback_calls_c = Arc::clone(&rollback_calls);

    let mut f = fixture();
    f.app = crate::admin::router_for_test_with_service_hooks(
        f.hand.clone(),
        f.admin_listen,
        Some(Arc::new(|| {})),
        Some(Arc::new(move |req| {
            if req.version.as_deref() == Some("v9.9.9-fail") {
                anyhow::bail!("simulated staging failure");
            }
            assert!(
                req.core_only,
                "admin upgrade must default to core_only=true"
            );
            upgrade_calls_c.fetch_add(1, Ordering::SeqCst);
            Ok(req.version.unwrap_or_else(|| "v0.4.7".to_owned()))
        })),
        Some(Arc::new(move |core_only, no_restart| {
            assert!(core_only);
            assert!(!no_restart);
            rollback_calls_c.fetch_add(1, Ordering::SeqCst);
        })),
    );
    let (cookie, session, csrf) = login(&f).await;
    let origin = format!("http://{}", f.admin_listen);
    let hdrs = || RequestHeaders {
        cookie: Some(&cookie),
        session: Some(&session),
        csrf: Some(&csrf),
        origin: Some(&origin),
    };

    // 0. /health and /api/state expose matching non-empty per-process boot_id.
    let (st_h, raw_h, _) = request_with_method(&f, "GET", "/health", None, hdrs()).await;
    assert_eq!(st_h, StatusCode::OK);
    let health_val: Value = serde_json::from_str(&raw_h).unwrap();
    let boot_id = health_val["boot_id"].as_str().expect("health boot_id");
    assert!(!boot_id.is_empty());
    let (st_s, raw_s, _) = request_with_method(&f, "GET", "/api/state", None, hdrs()).await;
    assert_eq!(st_s, StatusCode::OK);
    let state_val: Value = serde_json::from_str(&raw_s).unwrap();
    assert_eq!(state_val["boot_id"].as_str(), Some(boot_id));

    // 1. Initial status is idle with no persisted status record.
    let (st, raw, _) =
        request_with_method(&f, "GET", "/api/service/upgrade/status", None, hdrs()).await;
    assert_eq!(st, StatusCode::OK);
    let initial: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(initial["current_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(initial["active"], false);
    assert_eq!(initial["stale_in_progress"], false);
    assert!(initial["status"].is_null());

    // 2. Invalid release tag / repo / sha256 rejected with 400.
    for bad_body in [
        json!({"version": "../evil"}),
        json!({"repo": "invalid/repo/extra"}),
        json!({"sha256": "not-hex"}),
        json!({"file": "relative/path.zip"}),
    ] {
        let (st, _, _) =
            request_with_method(&f, "POST", "/api/service/upgrade", Some(bad_body), hdrs()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    // 3. Phase 1 staging error returns 400 and releases gate immediately for retry.
    let (st, raw, _) = request_with_method(
        &f,
        "POST",
        "/api/service/upgrade",
        Some(json!({"version": "v9.9.9-fail"})),
        hdrs(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(raw.contains("simulated staging failure"));

    // 4. Valid upgrade succeeds with 202, persists Swapping status, and blocks concurrent restart/rollback.
    let (st, raw, res_hdrs) = request_with_method(
        &f,
        "POST",
        "/api/service/upgrade",
        Some(json!({"version": "v0.4.7"})),
        hdrs(),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_security_headers(&res_hdrs);
    let up_val: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(up_val["upgrading"], true);
    assert_eq!(up_val["core_only"], true);
    assert_eq!(up_val["to_version"], "v0.4.7");
    assert_eq!(up_val["status"]["phase"], "swapping");
    assert_eq!(upgrade_calls.load(Ordering::SeqCst), 1);

    // Shared lease blocks restart and rollback while detached lease is active.
    let (st_restart, _, _) =
        request_with_method(&f, "POST", "/api/service/restart", Some(json!({})), hdrs()).await;
    assert_eq!(st_restart, StatusCode::CONFLICT);
    let (st_rb_busy, _, _) =
        request_with_method(&f, "POST", "/api/service/rollback", Some(json!({})), hdrs()).await;
    assert_eq!(st_rb_busy, StatusCode::CONFLICT);

    // Status endpoint reports active=true while lease is armed.
    let (st, raw, _) =
        request_with_method(&f, "GET", "/api/service/upgrade/status", None, hdrs()).await;
    assert_eq!(st, StatusCode::OK);
    let mid: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(mid["active"], true);
    assert_eq!(mid["stale_in_progress"], false);
    assert_eq!(mid["status"]["phase"], "swapping");

    // Poll until test hook grace period finishes and releases lease.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(1_500);
    let mut stale = Value::Null;
    while tokio::time::Instant::now() < deadline {
        let (st, raw, _) =
            request_with_method(&f, "GET", "/api/service/upgrade/status", None, hdrs()).await;
        assert_eq!(st, StatusCode::OK);
        stale = serde_json::from_str(&raw).unwrap();
        if stale["active"] == false {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    // With status still 'swapping' and no active lock/lease, stale_in_progress is surfaced.
    assert_eq!(stale["active"], false);
    assert_eq!(stale["stale_in_progress"], true);

    // 5. Rollback endpoint succeeds with 202 and invokes rollback hook.
    let (st, raw, _) =
        request_with_method(&f, "POST", "/api/service/rollback", Some(json!({})), hdrs()).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let rb_val: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(rb_val["rolling_back"], true);
    assert_eq!(rb_val["core_only"], true);
    let rb_deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(1_500);
    while rollback_calls.load(Ordering::SeqCst) < 1 && tokio::time::Instant::now() < rb_deadline {
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    assert_eq!(rollback_calls.load(Ordering::SeqCst), 1);

    // 6. Holding disk upgrade.lock blocks restart, upgrade, and rollback with 409.
    let home = ReachHome::new(f.config.home_dir.clone());
    let _disk_lock = crate::ops::upgrade_status::try_acquire_upgrade_lock(&home).unwrap();
    for path in [
        "/api/service/restart",
        "/api/service/upgrade",
        "/api/service/rollback",
    ] {
        let (st, _, _) = request_with_method(&f, "POST", path, Some(json!({})), hdrs()).await;
        assert_eq!(
            st,
            StatusCode::CONFLICT,
            "{path} must respect disk upgrade.lock"
        );
    }
    let (st, raw, _) =
        request_with_method(&f, "GET", "/api/service/upgrade/status", None, hdrs()).await;
    assert_eq!(st, StatusCode::OK);
    let locked_status: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(locked_status["active"], true);
}

#[tokio::test]
async fn service_rollback_returns_404_when_no_slot_present() {
    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;
    let origin = format!("http://{}", f.admin_listen);
    let (st, _, _) = request_with_method(
        &f,
        "POST",
        "/api/service/rollback",
        Some(json!({})),
        RequestHeaders {
            cookie: Some(&cookie),
            session: Some(&session),
            csrf: Some(&csrf),
            origin: Some(&origin),
        },
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn credentials_v4_presets_short_ttl_and_state_v4_fields() {
    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;
    let origin = format!("http://{}", f.admin_listen);
    let auth_hdrs = || RequestHeaders {
        cookie: Some(&cookie),
        session: Some(&session),
        csrf: Some(&csrf),
        origin: Some(&origin),
    };

    // Legacy `remote` field must be rejected (422 Unprocessable Entity via deny_unknown_fields).
    let (st, _, _) = request_with_method(
        &f,
        "POST",
        "/api/credentials",
        Some(json!({"label": "Legacy", "preset": "read", "ttl_seconds": 900, "remote": false})),
        auth_hdrs(),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // 3-tier scope presets + short 15-minute TTL (900s).
    for (preset, expected) in [
        ("full", json!(["*"])),
        ("write", json!(["read", "write"])),
        ("read", json!(["read"])),
    ] {
        let (st, raw, _) = request_with_method(
            &f,
            "POST",
            "/api/credentials",
            Some(
                json!({"label": format!("Client {preset}"), "preset": preset, "ttl_seconds": 900}),
            ),
            auth_hdrs(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "preset {preset} failed: {raw}");
        let val: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(val["scopes"], expected);
    }

    // /api/state exposes home_dir, shell, detected_shells, connect_binary_available, no ssh_mcp.
    let (st, raw, _) = request_with_method(&f, "GET", "/api/state", None, auth_hdrs()).await;
    assert_eq!(st, StatusCode::OK);
    let state: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(state["home_dir"], f.config.home_dir.display().to_string());
    assert!(state["shell"].is_string());
    assert!(state["detected_shells"].is_array());
    assert!(state["connect_binary_available"].is_boolean());
    assert!(state.get("ssh_mcp").is_none());
}

#[tokio::test]
async fn static_esm_assets_serve_whitelisted_files_with_strict_headers_and_404_unknown() {
    let f = fixture();
    let host = f.admin_listen.to_string();

    let (st, html, hdrs) = send_raw(
        &f.app,
        "GET",
        "/",
        &host,
        None,
        None,
        RequestHeaders::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_security_headers(&hdrs);
    assert!(html.contains(r#"<script type="module" src="/web/js/app.js"></script>"#));

    let (st, js, hdrs) = send_raw(
        &f.app,
        "GET",
        "/web/js/app.js",
        &host,
        None,
        None,
        RequestHeaders::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_security_headers(&hdrs);
    assert_eq!(
        hdrs.get("content-type").and_then(|v| v.to_str().ok()),
        Some("text/javascript; charset=utf-8")
    );
    assert!(js.contains("export async function bootstrap"));

    let (st, css, hdrs) = send_raw(
        &f.app,
        "GET",
        "/web/css/tokens.css",
        &host,
        None,
        None,
        RequestHeaders::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_security_headers(&hdrs);
    assert_eq!(
        hdrs.get("content-type").and_then(|v| v.to_str().ok()),
        Some("text/css; charset=utf-8")
    );
    assert!(css.contains("--accent"));

    for asset in [
        "/web/css/viz.css",
        "/web/js/icons.js",
        "/web/js/topology.js",
        "/web/js/charts.js",
        "/web/js/log_viewer.js",
    ] {
        let (st, body, hdrs) = send_raw(
            &f.app,
            "GET",
            asset,
            &host,
            None,
            None,
            RequestHeaders::default(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{asset} should return 200");
        assert_security_headers(&hdrs);
        assert!(!body.is_empty(), "{asset} should be non-empty");
    }

    for missing in [
        "/web/js/unknown.js",
        "/web/js/..%2Findex.html",
        "/web/css/evil.css",
        "/app.js",
    ] {
        let (st, _, hdrs) = send_raw(
            &f.app,
            "GET",
            missing,
            &host,
            None,
            None,
            RequestHeaders::default(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{missing} should return 404");
        assert_security_headers(&hdrs);
    }
}

#[tokio::test]
async fn service_restart_coalesces_concurrent_requests_with_409_conflict() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_hook = Arc::clone(&calls);
    let f = fixture_with_restart_hook(Arc::new(move || {
        calls_hook.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(120));
    }));
    let (cookie, session, csrf) = login(&f).await;
    let host = f.admin_listen.to_string();
    let origin = format!("http://{host}");

    let req1 = send_raw(
        &f.app,
        "POST",
        "/api/service/restart",
        &host,
        Some("{}".to_owned()),
        Some("application/json"),
        RequestHeaders {
            cookie: Some(&cookie),
            session: Some(&session),
            csrf: Some(&csrf),
            origin: Some(&origin),
        },
    );
    let req2 = send_raw(
        &f.app,
        "POST",
        "/api/service/restart",
        &host,
        Some("{}".to_owned()),
        Some("application/json"),
        RequestHeaders {
            cookie: Some(&cookie),
            session: Some(&session),
            csrf: Some(&csrf),
            origin: Some(&origin),
        },
    );
    let ((st1, _, _), (st2, _, _)) = tokio::join!(req1, req2);
    let mut statuses = vec![st1, st2];
    statuses.sort_by_key(|s| s.as_u16());
    assert_eq!(statuses, vec![StatusCode::ACCEPTED, StatusCode::CONFLICT]);

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(1_500);
    while calls.load(Ordering::SeqCst) < 1 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn connect_config_get_reports_symlink_as_nonexistent() {
    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;
    let origin = format!("http://{}", f.admin_listen);
    let auth_hdrs = RequestHeaders {
        cookie: Some(&cookie),
        session: Some(&session),
        csrf: Some(&csrf),
        origin: Some(&origin),
    };

    let home = ReachHome::new(f.config.home_dir.clone());
    let target = home.root().join("secret.json");
    std::fs::write(
        &target,
        b"{\"target\":\"127.0.0.1:42373\",\"endpoints\":[]}",
    )
    .unwrap();
    std::os::unix::fs::symlink(&target, home.connect_config_file()).unwrap();

    let (st, raw, _) = request_with_method(&f, "GET", "/api/connect/config", None, auth_hdrs).await;
    assert_eq!(st, StatusCode::OK);
    let val: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(val["config_exists"], false);
}

#[tokio::test]
async fn runtime_cells_and_gateway_status_bridge_enforce_auth_and_loopback_only() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;
    let origin = format!("http://{}", f.admin_listen);
    let auth_hdrs = || RequestHeaders {
        cookie: Some(&cookie),
        session: Some(&session),
        csrf: Some(&csrf),
        origin: Some(&origin),
    };

    // 1. GET /api/runtime/cells returns structured summary + cells ring snapshot.
    let (st_cells, raw_cells, _) =
        request_with_method(&f, "GET", "/api/runtime/cells", None, auth_hdrs()).await;
    assert_eq!(
        st_cells,
        StatusCode::OK,
        "runtime cells failed: {raw_cells}"
    );
    let cells_val: Value = serde_json::from_str(&raw_cells).unwrap();
    assert_eq!(cells_val["summary"]["total_cells"], 0);
    assert!(cells_val["cells"].is_array());

    // 2. Spin up a mock loopback gateway /status server verifying Bearer auth.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let mock_task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap();
        let req_text = String::from_utf8_lossy(&buf[..n]);
        let authorized = req_text
            .lines()
            .any(|l| l.eq_ignore_ascii_case("authorization: bearer gw-bridge-secret"));
        let (status_line, body) = if authorized {
            (
                "HTTP/1.1 200 OK",
                json!({
                    "name": "gw-loop",
                    "listen": gw_addr.to_string(),
                    "default_peer": "desktop",
                    "fleet_enabled": true,
                    "fleet_mode": "auto_default",
                    "fleet_surface": "split",
                    "peers": [
                        {
                            "name": "desktop",
                            "policy": "full",
                            "lease_epoch": 2,
                            "routes": [
                                {
                                    "label": "lan",
                                    "kind": "tls",
                                    "target": "192.168.1.50:8443",
                                    "healthy": true,
                                    "circuit_state": "closed",
                                    "last_rtt_ms": 4,
                                    "cooldown_secs": 0
                                }
                            ]
                        }
                    ]
                })
                .to_string(),
            )
        } else {
            (
                "HTTP/1.1 401 Unauthorized",
                r#"{"error":"unauthorized"}"#.to_owned(),
            )
        };
        let resp = format!(
            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
    });

    let home = ReachHome::new(f.config.home_dir.clone());
    std::fs::create_dir_all(home.root().join("keys")).unwrap();
    std::fs::write(
        home.root().join("keys").join("gw.tok"),
        "gw-bridge-secret\n",
    )
    .unwrap();
    let connect_cfg = json!({
        "target": "127.0.0.1:42373",
        "endpoints": [
            {
                "kind": "gateway",
                "name": "gw-loop",
                "listen": gw_addr.to_string(),
                "auth_token_file": "keys/gw.tok",
                "peers": []
            },
            {
                "kind": "gateway",
                "name": "gw-remote",
                "listen": "198.51.100.1:42400",
                "peers": []
            }
        ]
    });
    std::fs::write(
        home.connect_config_file(),
        serde_json::to_vec_pretty(&connect_cfg).unwrap(),
    )
    .unwrap();

    let (st_gw, raw_gw, _) =
        request_with_method(&f, "GET", "/api/connect/gateway/status", None, auth_hdrs()).await;
    mock_task.await.unwrap();
    assert_eq!(st_gw, StatusCode::OK, "gateway status failed: {raw_gw}");
    assert!(
        !raw_gw.contains("gw-bridge-secret"),
        "gateway auth token must never leak in API response"
    );
    let gw_val: Value = serde_json::from_str(&raw_gw).unwrap();
    let gws = gw_val["gateways"].as_array().unwrap();
    assert_eq!(gws.len(), 2);
    assert_eq!(gws[0]["name"], "gw-loop");
    assert_eq!(gws[0]["reachable"], true);
    assert_eq!(gws[0]["status"]["fleet_enabled"], true);
    assert_eq!(gws[0]["status"]["peers"][0]["name"], "desktop");
    assert_eq!(gws[0]["status"]["peers"][0]["lease_epoch"], 2);
    assert_eq!(gws[1]["name"], "gw-remote");
    assert_eq!(gws[1]["reachable"], false);
    assert!(
        gws[1]["error"]
            .as_str()
            .unwrap_or("")
            .contains("non-loopback")
    );
}
