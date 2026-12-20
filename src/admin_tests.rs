use crate::{
    Config,
    auth::{self, Store},
    config::AdminConfig,
    engine::Hand,
};
use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

struct Fixture {
    _root: tempfile::TempDir,
    config: Config,
    admin: AdminConfig,
    hand: Hand,
    app: Router,
    mcp_token: String,
}
fn fixture() -> Fixture {
    fixture_with_login_limit(None)
}
fn fixture_with_login_limit(login_limit: Option<usize>) -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("project");
    let private = project.join(".private");
    std::fs::create_dir_all(&private).unwrap();
    let auth = private.join("credentials.json");
    let mut store = Store::default();
    let (_, token) = store
        .issue("agent", "Agent", vec!["read".into()], Some(600))
        .unwrap();
    store.save(&auth).unwrap();
    std::fs::write(private.join("secret.txt"), "NEVER_LEAK_PRIVATE_MARKER").unwrap();
    std::fs::write(project.join("hello.txt"), "hello").unwrap();
    let admin = AdminConfig {
        listen: "127.0.0.1:42374".parse().unwrap(),
        tickets_file: private.join("login-tickets.json"),
    };
    let config = Config {
        listen: "127.0.0.1:42373".parse().unwrap(),
        auth_file: auth,
        default_cwd: project,
        state_dir: private.join("state"),
        ssh: None,
        requests_per_minute: 240,
        admin: Some(admin.clone()),
        protected_paths: vec![private],
        shell: Default::default(),
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
    };
    let hand = Hand::open(config.clone()).unwrap();
    let app = match login_limit {
        Some(limit) => {
            crate::admin::router_for_test_with_login_limit(hand.clone(), admin.clone(), limit)
        }
        None => crate::admin::router(hand.clone(), admin.clone()),
    };
    Fixture {
        _root: root,
        config,
        admin,
        hand,
        app,
        mcp_token: token,
    }
}
async fn request(
    f: &Fixture,
    path: &str,
    body: Option<Value>,
    cookie: Option<&str>,
    session: Option<&str>,
    csrf: Option<&str>,
    origin: Option<&str>,
) -> (StatusCode, Value, HeaderMap) {
    let mut req = Request::builder()
        .uri(path)
        .header("host", f.admin.listen.to_string());
    if let Some(c) = cookie {
        req = req.header("cookie", c);
    }
    if let Some(s) = session {
        req = req.header("x-reach-session", s);
    }
    if let Some(c) = csrf {
        req = req.header("x-reach-csrf", c);
    }
    if let Some(o) = origin {
        req = req.header("origin", o);
    }
    let body = if let Some(body) = body {
        req = req
            .method("POST")
            .header("content-type", "application/json");
        Body::from(body.to_string())
    } else {
        Body::empty()
    };
    let response = f
        .app
        .clone()
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or_default(),
        headers,
    )
}
async fn login(f: &Fixture) -> (String, String, String) {
    let url = crate::admin::login_url(&f.admin).unwrap();
    let ticket = url.split("#ticket=").nth(1).unwrap();
    let (s, b, h) = request(
        f,
        "/api/login",
        Some(json!({"ticket":ticket})),
        None,
        None,
        None,
        Some("http://127.0.0.1:42374"),
    )
    .await;
    assert_eq!(s, 200);
    let set = h.get("set-cookie").unwrap().to_str().unwrap();
    assert!(set.starts_with("reach_admin_42374="));
    assert!(set.contains("HttpOnly") && set.contains("SameSite=Strict"));
    (
        set.split(';').next().unwrap().to_string(),
        b["session"].as_str().unwrap().to_string(),
        b["csrf"].as_str().unwrap().to_string(),
    )
}
fn assert_security_headers(headers: &HeaderMap) {
    assert!(headers.contains_key("content-security-policy"));
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}

#[tokio::test]
async fn local_ticket_is_one_use_and_agent_key_is_not_admin() {
    let f = fixture();
    assert_eq!(
        request(&f, "/api/state", None, None, None, None, None)
            .await
            .0,
        401
    );
    assert_eq!(
        request(
            &f,
            "/api/state",
            None,
            Some(&format!("reach_admin_42374={}", f.mcp_token)),
            Some(&f.mcp_token),
            None,
            None
        )
        .await
        .0,
        401
    );
    let url = crate::admin::login_url(&f.admin).unwrap();
    let ticket = url.split("#ticket=").nth(1).unwrap();
    let body = Some(json!({"ticket":ticket}));
    assert_eq!(
        request(
            &f,
            "/api/login",
            body.clone(),
            None,
            None,
            None,
            Some("https://evil.example")
        )
        .await
        .0,
        403
    );
    assert_eq!(
        request(&f, "/api/login", body.clone(), None, None, None, None)
            .await
            .0,
        200
    );
    assert_eq!(
        request(&f, "/api/login", body, None, None, None, None)
            .await
            .0,
        401
    );
    let (cookie, session, csrf) = login(&f).await;
    let (status, state, headers) = request(
        &f,
        "/api/state",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(state["name"], "Reach");
    assert!(!state.to_string().contains("sha256"));
    assert!(!state.to_string().contains(&f.mcp_token));
    assert_security_headers(&headers);
    assert_eq!(
        request(
            &f,
            "/api/credentials",
            Some(json!({})),
            Some(&cookie),
            Some(&session),
            None,
            None
        )
        .await
        .0,
        403
    );
    assert_eq!(
        request(
            &f,
            "/api/logout",
            Some(json!({})),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None
        )
        .await
        .0,
        200
    );
    assert_eq!(
        request(
            &f,
            "/api/state",
            None,
            Some(&cookie),
            Some(&session),
            None,
            None
        )
        .await
        .0,
        401
    );
}

#[tokio::test]
async fn management_issues_rotates_and_revokes_without_restarting() {
    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;
    let (s, created, _) = request(
        &f,
        "/api/credentials",
        Some(json!({"label":"New client","scopes":["read","tasks"],"roots":[f.config.default_cwd],"ttl_hours":24,"remote":false})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200);
    let token = created["token"].as_str().unwrap();
    let id = created["id"].as_str().unwrap();
    let before = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(token)
        .unwrap();
    assert!(!before.allows("Shell"));
    assert_eq!(before.roots, vec![f.config.default_cwd.clone()]);
    assert_eq!(
        created["config"]["mcpServers"]["reach"]["headers"]["Authorization"],
        format!("Bearer {token}")
    );
    let (s, rotated, _) = request(
        &f,
        &format!("/api/credentials/{id}/rotate"),
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200);
    let store = Store::load(&f.config.auth_file).unwrap();
    assert!(store.authenticate(token).is_none());
    let after = store
        .authenticate(rotated["token"].as_str().unwrap())
        .unwrap();
    assert_eq!(before.id, after.id);
    assert_eq!(before.roots, after.roots);
    assert_eq!(
        request(
            &f,
            &format!(
                "/api/credentials/{}/revoke",
                rotated["id"].as_str().unwrap()
            ),
            Some(json!({})),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None
        )
        .await
        .0,
        200
    );
    assert!(
        Store::load(&f.config.auth_file)
            .unwrap()
            .authenticate(rotated["token"].as_str().unwrap())
            .is_none()
    );
}

#[tokio::test]
async fn file_capabilities_cannot_read_credentials_or_escape_workspace() {
    let f = fixture();
    let p = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(&f.mcp_token)
        .unwrap();
    let read = f
        .hand
        .execute_for(
            &p,
            "ReadMany",
            json!({"paths":["hello.txt",f.config.auth_file]}),
        )
        .await
        .unwrap();
    let crate::results::Reply::ReadMany(read) = read else {
        panic!("wrong reply")
    };
    assert!(matches!(&read.files[0],crate::files::ReadEntry::Text(f)if f.text.contains("hello")));
    assert!(
        matches!(&read.files[1],crate::files::ReadEntry::Error(f)if f.error.code==crate::error::Code::PermissionDenied)
    );
    let found = f
        .hand
        .execute_for(&p, "Grep", json!({"pattern":"NEVER_LEAK_PRIVATE_MARKER"}))
        .await
        .unwrap();
    let crate::results::Reply::Grep(found) = found else {
        panic!("wrong reply")
    };
    assert!(found.matches.is_empty());
    let listing = f
        .hand
        .execute_for(&p, "Read", json!({"path":"."}))
        .await
        .unwrap();
    let crate::results::Reply::Read(listing) = listing else {
        panic!("wrong reply")
    };
    assert!(
        matches!(&listing, crate::files::ReadEntry::Directory(d) if !d.entries.iter().any(|e| e.name == ".private"))
    );
    assert!(
        f.hand
            .execute_for(&p, "Write", json!({"path":"bad","content":"bad"}))
            .await
            .is_err()
    );
    let mut p = p;
    p.scopes.push("write".into());
    assert!(
        f.hand
            .execute_for(
                &p,
                "Write",
                json!({"path":f.config.auth_file,"update":{"mode":"create","content":"bad"}})
            )
            .await
            .is_err()
    );
    assert!(
        f.hand
            .execute_for(
                &p,
                "ApplyPatch",
                json!({"patch":"*** Begin Patch\n*** Add File: .private/new\n+bad\n*** End Patch"})
            )
            .await
            .unwrap()
            .execution_failed()
    );
    assert!(!f.config.auth_file.parent().unwrap().join("new").exists());
}

#[tokio::test]
async fn admin_updates_credential_roots_live_without_restarting() {
    let f = fixture();
    let extra = f._root.path().join("extra-workspace");
    std::fs::create_dir_all(&extra).unwrap();
    let extra_file = extra.join("note.txt");
    std::fs::write(&extra_file, "extra-ok").unwrap();

    let (cookie, session, csrf) = login(&f).await;
    let (s, created, _) = request(
        &f,
        "/api/credentials",
        Some(json!({
            "label": "Scoped agent",
            "scopes": ["read"],
            "roots": [f.config.default_cwd],
            "ttl_hours": 24,
            "remote": false
        })),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200);
    let id = created["id"].as_str().unwrap();
    let token = created["token"].as_str().unwrap();

    // Before root expansion: extra_file is denied.
    let p_before = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(token)
        .unwrap();
    let denied = f
        .hand
        .execute_for(&p_before, "Read", json!({"path": &extra_file}))
        .await
        .err()
        .unwrap();
    assert_eq!(denied.code, crate::error::Code::PermissionDenied);

    // CSRF and validation checks.
    assert_eq!(
        request(
            &f,
            &format!("/api/credentials/{id}/roots"),
            Some(json!({"roots": [&f.config.default_cwd, &extra]})),
            Some(&cookie),
            Some(&session),
            None,
            None,
        )
        .await
        .0,
        403
    );
    assert_eq!(
        request(
            &f,
            &format!("/api/credentials/{id}/roots"),
            Some(json!({"roots": []})),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None,
        )
        .await
        .0,
        400
    );
    assert_eq!(
        request(
            &f,
            &format!("/api/credentials/{id}/roots"),
            Some(json!({"roots": ["relative/path"]})),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None,
        )
        .await
        .0,
        400
    );

    // Live root expansion succeeds and immediately grants Read + shows up in Info.
    let (s, updated, _) = request(
        &f,
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"roots": [&f.config.default_cwd, &extra, &extra]})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(updated["roots"].as_array().unwrap().len(), 2);

    let p_after = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(token)
        .unwrap();
    let allowed = f
        .hand
        .execute_for(&p_after, "Read", json!({"path": &extra_file}))
        .await
        .unwrap();
    let crate::results::Reply::Read(allowed) = allowed else {
        panic!("wrong reply")
    };
    assert!(matches!(&allowed, crate::files::ReadEntry::Text(t) if t.text.contains("extra-ok")));

    let info = f
        .hand
        .execute_for(&p_after, "Info", json!({}))
        .await
        .unwrap();
    let crate::results::Reply::Info(info) = info else {
        panic!("wrong reply")
    };
    assert_eq!(info.roots.len(), 2);
    assert!(!info.shell.is_empty());

    // Shrink back to default_cwd and confirm access is immediately removed.
    let (s, _, _) = request(
        &f,
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"roots": [&f.config.default_cwd]})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200);
    let p_shrunk = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(token)
        .unwrap();
    let denied_again = f
        .hand
        .execute_for(&p_shrunk, "Read", json!({"path": &extra_file}))
        .await
        .err()
        .unwrap();
    assert_eq!(denied_again.code, crate::error::Code::PermissionDenied);

    // Revoked credentials cannot have their roots modified.
    assert_eq!(
        request(
            &f,
            &format!("/api/credentials/{id}/revoke"),
            Some(json!({})),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None,
        )
        .await
        .0,
        200
    );
    assert_eq!(
        request(
            &f,
            &format!("/api/credentials/{id}/roots"),
            Some(json!({"roots": [&f.config.default_cwd]})),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None,
        )
        .await
        .0,
        404
    );
}

#[tokio::test]
async fn admin_state_exposes_diagnostics_custom_principal_and_terminal_close() {
    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;
    let (s, created, _) = request(
        &f,
        "/api/credentials",
        Some(json!({
            "label": "Shared team agent",
            "principal": "shared-team",
            "scopes": ["read", "exec", "terminal", "tasks"],
            "roots": [&f.config.default_cwd],
            "ttl_hours": 24,
            "remote": false
        })),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200);
    let token = created["token"].as_str().unwrap();
    let p = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(token)
        .unwrap();
    assert_eq!(p.id, "shared-team");
    let opened = f
        .hand
        .execute_for(&p, "TerminalOpen", json!({}))
        .await
        .unwrap();
    let crate::results::Reply::TerminalOpen(term) = opened else {
        panic!("expected TerminalOpen")
    };
    let (s, state, _) = request(
        &f,
        "/api/state",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert!(state["shell"].is_string());
    assert!(state["available_shells"].is_array());
    assert_eq!(state["active_terminals"], 1);
    assert!(state["ledger"]["tasks_limit"].as_u64().unwrap() == 10000);
    assert_eq!(state["tunnel"]["state"], "disabled");
    let (s, closed, _) = request(
        &f,
        &format!("/api/terminals/{}/close", term.terminal_id),
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{closed}");
    assert!(matches!(
        closed["state"].as_str(),
        Some("closing" | "closed" | "exited")
    ));
}

#[tokio::test]
async fn two_factor_auth_rejects_single_factor_and_survives_cookie_tossing() {
    let f = fixture();
    let (cookie, session, _csrf) = login(&f).await;

    // Cookie-only -> 401
    let (s, _, h) = request(&f, "/api/state", None, Some(&cookie), None, None, None).await;
    assert_eq!(s, 401);
    assert_security_headers(&h);

    // Header-only -> 401
    let (s, _, h) = request(&f, "/api/state", None, None, Some(&session), None, None).await;
    assert_eq!(s, 401);
    assert_security_headers(&h);

    // Cookie Tossing with forged prefix in same Cookie header still succeeds.
    let tossed = format!("reach_admin_42374=forged_attacker_value; {cookie}");
    let (s, state, _) = request(
        &f,
        "/api/state",
        None,
        Some(&tossed),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(state["name"], "Reach");

    // Cookie Tossing across multiple Cookie headers still succeeds.
    let req = Request::builder()
        .uri("/api/state")
        .header("host", f.admin.listen.to_string())
        .header("cookie", "reach_admin_42374=forged_header_1")
        .header("cookie", &cookie)
        .header("x-reach-session", &session)
        .body(Body::empty())
        .unwrap();
    let resp = f.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn login_rate_limit_returns_429_with_retry_after_and_security_headers() {
    let f = fixture();
    let bad_ticket = "0".repeat(64);
    for _ in 0..30 {
        let (s, _, h) = request(
            &f,
            "/api/login",
            Some(json!({"ticket": bad_ticket})),
            None,
            None,
            None,
            None,
        )
        .await;
        assert_eq!(s, 401);
        assert_security_headers(&h);
    }
    let (s, _, h) = request(
        &f,
        "/api/login",
        Some(json!({"ticket": bad_ticket})),
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(s, 429);
    assert!(h.contains_key("retry-after"));
    assert_security_headers(&h);
}

#[tokio::test]
async fn full_32_sessions_does_not_burn_unused_login_ticket() {
    let f = fixture_with_login_limit(Some(100));
    let mut sessions = Vec::new();
    for _ in 0..32 {
        sessions.push(login(&f).await);
    }

    // Issue a 33rd ticket while all 32 session slots are full.
    let url = crate::admin::login_url(&f.admin).unwrap();
    let ticket33 = url.split("#ticket=").nth(1).unwrap().to_string();

    let (s, _, h) = request(
        &f,
        "/api/login",
        Some(json!({"ticket": ticket33})),
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(s, 429);
    assert_security_headers(&h);

    // Free one session slot via logout, then retry with the EXACT SAME 33rd ticket.
    let (cookie0, session0, csrf0) = &sessions[0];
    assert_eq!(
        request(
            &f,
            "/api/logout",
            Some(json!({})),
            Some(cookie0),
            Some(session0),
            Some(csrf0),
            None
        )
        .await
        .0,
        200
    );

    let (s, b, _) = request(
        &f,
        "/api/login",
        Some(json!({"ticket": ticket33})),
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert!(b["session"].is_string());
    assert!(b["csrf"].is_string());
}

#[tokio::test]
async fn rotate_rejects_expired_key_and_preserves_never_expiring_key() {
    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;

    // 1. Insert an expired credential and verify rotate rejects it.
    let mut store = Store::load(&f.config.auth_file).unwrap();
    let (expired_id, _) = store
        .issue("exp-user", "Expired", vec!["read".into()], Some(60))
        .unwrap();
    store.credentials.get_mut(&expired_id).unwrap().expires_at =
        Some(auth::now().saturating_sub(10));
    // 2. Insert a never-expiring credential (`expires_at: None`).
    let (forever_id, _) = store
        .issue("forever-user", "Forever", vec!["read".into()], None)
        .unwrap();
    store.save(&f.config.auth_file).unwrap();

    let (s, _, _) = request(
        &f,
        &format!("/api/credentials/{expired_id}/rotate"),
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 400);

    // Never-expiring key rotates cleanly and preserves `expires_at == None`.
    let (s, rotated, _) = request(
        &f,
        &format!("/api/credentials/{forever_id}/rotate"),
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200);
    let new_id = rotated["id"].as_str().unwrap();
    let updated = Store::load(&f.config.auth_file).unwrap();
    assert_eq!(updated.credentials[new_id].expires_at, None);
    assert!(updated.credentials[&forever_id].revoked);
}

#[tokio::test]
async fn error_responses_carry_security_headers_charset_utf8_and_head_supported() {
    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;

    // 403 bad Host
    let bad_host = Request::builder()
        .uri("/api/state")
        .header("host", "evil.example:42374")
        .body(Body::empty())
        .unwrap();
    let resp = f.app.clone().oneshot(bad_host).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_security_headers(resp.headers());

    // 403 bad Origin
    let (s, _, h) = request(
        &f,
        "/api/state",
        None,
        Some(&cookie),
        Some(&session),
        None,
        Some("https://evil.example"),
    )
    .await;
    assert_eq!(s, 403);
    assert_security_headers(&h);

    // 415 wrong Content-Type
    let bad_ct = Request::builder()
        .method("POST")
        .uri("/api/logout")
        .header("host", f.admin.listen.to_string())
        .header("content-type", "text/plain")
        .header("cookie", &cookie)
        .header("x-reach-session", &session)
        .header("x-reach-csrf", &csrf)
        .body(Body::from("{}"))
        .unwrap();
    let resp = f.app.clone().oneshot(bad_ct).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_security_headers(resp.headers());

    // HEAD /api/state is treated as read-only (no Content-Type or CSRF required).
    let head_req = Request::builder()
        .method("HEAD")
        .uri("/api/state")
        .header("host", f.admin.listen.to_string())
        .header("cookie", &cookie)
        .header("x-reach-session", &session)
        .body(Body::empty())
        .unwrap();
    let resp = f.app.clone().oneshot(head_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_security_headers(resp.headers());

    // `application/json; charset=utf-8` is accepted on mutating endpoints.
    let utf8_req = Request::builder()
        .method("POST")
        .uri("/api/logout")
        .header("host", f.admin.listen.to_string())
        .header("content-type", "application/json; charset=utf-8")
        .header("cookie", &cookie)
        .header("x-reach-session", &session)
        .header("x-reach-csrf", &csrf)
        .body(Body::from("{}"))
        .unwrap();
    let resp = f.app.clone().oneshot(utf8_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_security_headers(resp.headers());
}

#[tokio::test]
async fn admin_auth_filters_non_hex_cookies_before_cap_and_rejects_bad_session_format() {
    let f = fixture();
    let (cookie, session, _csrf) = login(&f).await;

    // Non-64-hex x-reach-session is rejected immediately with 401.
    let (s, _, _) = request(
        &f,
        "/api/state",
        None,
        Some(&cookie),
        Some("not_64_hex_session"),
        None,
        None,
    )
    .await;
    assert_eq!(s, 401);

    // 30 non-64-hex garbage cookies BEFORE the real cookie are filtered out first,
    // so the real cookie is still accepted (cookie-tossing resilience).
    let mut junk_prefix = String::new();
    for i in 0..30 {
        junk_prefix.push_str(&format!("reach_admin_42374=garbage_{i}; "));
    }
    let tossed = format!("{junk_prefix}{cookie}");
    let (s, state, _) = request(
        &f,
        "/api/state",
        None,
        Some(&tossed),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(state["name"], "Reach");

    // Only non-64-hex cookies -> empty filtered set -> 401 immediately.
    let (s, _, _) = request(
        &f,
        "/api/state",
        None,
        Some("reach_admin_42374=not_hex_1; reach_admin_42374=not_hex_2"),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 401);

    // 16 valid-format 64-hex forged cookies BEFORE the real cookie hit the 16-candidate cap -> 401.
    let mut hex_prefix = String::new();
    for i in 0..16u8 {
        let fake = format!("{:064x}", i + 1);
        hex_prefix.push_str(&format!("reach_admin_42374={fake}; "));
    }
    let capped = format!("{hex_prefix}{cookie}");
    let (s, _, _) = request(
        &f,
        "/api/state",
        None,
        Some(&capped),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 401);
}

#[cfg(unix)]
#[test]
fn admin_prepare_creates_tickets_file_with_0o600_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let d = tempfile::tempdir().unwrap();
    let tickets = d.path().join("login-tickets.json");
    crate::admin::prepare(&tickets).unwrap();
    let mode = std::fs::metadata(&tickets).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[tokio::test]
async fn admin_default_yolo_path_modes_prompt_mode_hot_update_and_rotate() {
    let f = fixture();
    let outside = f._root.path().join("outside-dir");
    let blocked = outside.join("blocked-sub");
    std::fs::create_dir_all(&blocked).unwrap();
    let outside_ok = outside.join("ok.txt");
    let blocked_file = blocked.join("nope.txt");
    std::fs::write(&outside_ok, "OUTSIDE_OK").unwrap();
    std::fs::write(&blocked_file, "BLOCKED_NOPE").unwrap();

    let (cookie, session, csrf) = login(&f).await;

    // 1. Minimal issue payload defaults to YOLO (`*`) + `path_mode: "all"` + `mode: None`.
    let (s, created, _) = request(
        &f,
        "/api/credentials",
        Some(json!({"label": "Default YOLO", "ttl_hours": 24})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{created}");
    let id = created["id"].as_str().unwrap();
    let token = created["token"].as_str().unwrap();

    let p = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(token)
        .unwrap();
    assert_eq!(p.scopes, vec!["*"]);
    assert_eq!(p.path_mode, auth::PathMode::All);
    assert!(p.prompt_mode.is_none());

    // Can read outside default_cwd under PathMode::All, still blocked on auth_file.
    let ok_read = f
        .hand
        .execute_for(&p, "Read", json!({"path": &outside_ok}))
        .await
        .unwrap();
    assert!(matches!(
        ok_read,
        crate::results::Reply::Read(crate::files::ReadEntry::Text(t)) if t.text.contains("OUTSIDE_OK")
    ));
    let auth_err = f
        .hand
        .execute_for(&p, "Read", json!({"path": &f.config.auth_file}))
        .await
        .err()
        .unwrap();
    assert_eq!(auth_err.code, crate::error::Code::PermissionDenied);

    // /api/state exposes server_mode, effective_mode, host_label, and per-client path_mode/denied_paths/mode.
    let (s, state, _) = request(
        &f,
        "/api/state",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(state["server_mode"], "auto");
    assert_eq!(state["effective_mode"], "code");
    assert!(state["host_label"].as_str().is_some_and(|s| !s.is_empty()));
    let client_row = state["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap();
    assert_eq!(client_row["path_mode"], "all");

    // 2. Reject invalid policy combinations.
    for bad_payload in [
        json!({"path_mode": "all", "roots": [&f.config.default_cwd]}),
        json!({"path_mode": "deny", "denied_paths": ["relative/nope"]}),
        json!({"roots": [&f.config.default_cwd], "denied_paths": [&blocked]}),
        json!({"mode": "invalid-mode"}),
    ] {
        let (s, _, _) = request(
            &f,
            &format!("/api/credentials/{id}/roots"),
            Some(bad_payload),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(s, 400);
    }

    // 3. Hot-switch to `deny` + `remote` prompt mode.
    let (s, upd, _) = request(
        &f,
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"path_mode": "deny", "denied_paths": [&blocked], "mode": "remote"})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{upd}");
    assert_eq!(upd["path_mode"], "deny");
    assert_eq!(upd["mode"], "remote");

    let p_deny = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(token)
        .unwrap();
    assert_eq!(p_deny.path_mode, auth::PathMode::Deny);
    assert_eq!(p_deny.prompt_mode, Some(crate::PromptMode::Remote));
    assert!(
        f.hand
            .execute_for(&p_deny, "Read", json!({"path": &outside_ok}))
            .await
            .is_ok()
    );
    assert_eq!(
        f.hand
            .execute_for(&p_deny, "Read", json!({"path": &blocked_file}))
            .await
            .err()
            .unwrap()
            .code,
        crate::error::Code::PermissionDenied
    );
    let crate::results::Reply::Info(info) = f
        .hand
        .execute_for(&p_deny, "Info", json!({}))
        .await
        .unwrap()
    else {
        panic!("expected Info");
    };
    assert_eq!(info.path_mode, auth::PathMode::Deny);
    assert_eq!(info.prompt_mode, crate::PromptMode::Remote);
    assert_eq!(info.denied_paths.len(), 1);

    // 4. Rotate preserves `path_mode`, `denied_paths`, and `mode`.
    let (s, rot, _) = request(
        &f,
        &format!("/api/credentials/{id}/rotate"),
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{rot}");
    let rot_id = rot["id"].as_str().unwrap();
    let rot_tok = rot["token"].as_str().unwrap();
    let p_rot = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(rot_tok)
        .unwrap();
    assert_eq!(p_rot.path_mode, auth::PathMode::Deny);
    assert_eq!(p_rot.denied_paths, p_deny.denied_paths);
    assert_eq!(p_rot.prompt_mode, Some(crate::PromptMode::Remote));

    // 5. Hot-switch rotated credential back to `all` + `auto` prompt mode.
    let (s, upd_all, _) = request(
        &f,
        &format!("/api/credentials/{rot_id}/roots"),
        Some(json!({"path_mode": "all", "mode": "auto"})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{upd_all}");
    assert_eq!(upd_all["path_mode"], "all");
    assert!(upd_all["mode"].is_null());
    let p_all = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(rot_tok)
        .unwrap();
    assert_eq!(p_all.path_mode, auth::PathMode::All);
    assert!(p_all.denied_paths.is_empty());
    assert!(p_all.prompt_mode.is_none());
    assert!(
        f.hand
            .execute_for(&p_all, "Read", json!({"path": &blocked_file}))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn admin_tool_surface_issue_hot_update_and_rotate() {
    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;

    // 1. /api/state exposes server tool_surface and effective_surface.
    let (s, state, _) = request(
        &f,
        "/api/state",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(state["tool_surface"], "split");
    assert_eq!(state["effective_surface"], "split");

    // 2. Issue a client with surface: "unified".
    let (s, issued, _) = request(
        &f,
        "/api/credentials",
        Some(json!({
            "label": "YOLO Unified",
            "surface": "unified",
            "ttl_hours": 24
        })),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{issued}");
    assert_eq!(issued["surface"], "unified");
    let id = issued["id"].as_str().unwrap();
    let token = issued["token"].as_str().unwrap();

    let p = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(token)
        .unwrap();
    assert_eq!(p.tool_surface, Some(crate::ToolSurface::Unified));
    let crate::results::Reply::Info(info) =
        f.hand.execute_for(&p, "Info", json!({})).await.unwrap()
    else {
        panic!("expected Info");
    };
    assert_eq!(info.tool_surface, crate::ToolSurface::Unified);

    // 3. Reject invalid surface values.
    let (s, _, _) = request(
        &f,
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"surface": "bogus"})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 400);

    // 4. Hot-update surface to "split" without restart.
    let (s, upd_split, _) = request(
        &f,
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"surface": "split"})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{upd_split}");
    assert_eq!(upd_split["surface"], "split");
    let p_split = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(token)
        .unwrap();
    assert_eq!(p_split.tool_surface, Some(crate::ToolSurface::Split));

    // 5. Hot-update back to "unified", then rotate and verify preservation.
    let (s, _, _) = request(
        &f,
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"surface": "unified"})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200);

    let (s, rot, _) = request(
        &f,
        &format!("/api/credentials/{id}/rotate"),
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{rot}");
    assert_eq!(rot["surface"], "unified");
    let rot_id = rot["id"].as_str().unwrap();
    let rot_tok = rot["token"].as_str().unwrap();
    let p_rot = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(rot_tok)
        .unwrap();
    assert_eq!(p_rot.tool_surface, Some(crate::ToolSurface::Unified));

    // 6. Updating unrelated fields with `surface` omitted preserves existing `surface`.
    let (s, upd_omit, _) = request(
        &f,
        &format!("/api/credentials/{rot_id}/roots"),
        Some(json!({"path_mode": "all"})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{upd_omit}");
    assert_eq!(upd_omit["surface"], "unified");

    // 7. Reject empty/whitespace `surface` on both issue and roots update.
    let (s, _, _) = request(
        &f,
        "/api/credentials",
        Some(json!({
            "label": "empty-surface",
            "surface": "   ",
            "ttl_hours": 24,
        })),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 400);
    let (s, _, _) = request(
        &f,
        &format!("/api/credentials/{rot_id}/roots"),
        Some(json!({"surface": ""})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 400);

    // 8. Hot-update rotated credential back to "auto", "inherit", and null (all clear override -> None).
    for clear_val in [json!("auto"), json!("inherit"), json!(null)] {
        let (s, _, _) = request(
            &f,
            &format!("/api/credentials/{rot_id}/roots"),
            Some(json!({"surface": "unified"})),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(s, 200);

        let (s, upd_clear, _) = request(
            &f,
            &format!("/api/credentials/{rot_id}/roots"),
            Some(json!({"surface": clear_val})),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(s, 200, "{upd_clear}");
        assert!(upd_clear["surface"].is_null(), "{upd_clear}");
        let p_clear = Store::load(&f.config.auth_file)
            .unwrap()
            .authenticate(rot_tok)
            .unwrap();
        assert!(p_clear.tool_surface.is_none());
    }
}

#[allow(clippy::too_many_arguments)]
async fn request_with_method(
    f: &Fixture,
    method: &str,
    path: &str,
    body: Option<Value>,
    cookie: Option<&str>,
    session: Option<&str>,
    csrf: Option<&str>,
    origin: Option<&str>,
) -> (StatusCode, String, HeaderMap) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", f.admin.listen.to_string());
    if let Some(c) = cookie {
        req = req.header("cookie", c);
    }
    if let Some(s) = session {
        req = req.header("x-reach-session", s);
    }
    if let Some(c) = csrf {
        req = req.header("x-reach-csrf", c);
    }
    if let Some(o) = origin {
        req = req.header("origin", o);
    }
    let body = if let Some(body) = body {
        req = req.header("content-type", "application/json");
        Body::from(body.to_string())
    } else {
        Body::empty()
    };
    let response = f
        .app
        .clone()
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        String::from_utf8_lossy(&bytes).into_owned(),
        headers,
    )
}

async fn mcp_call_tool(
    mcp_app: &Router,
    token: &str,
    name: &str,
    args: Value,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": args
                }
            })
            .to_string(),
        ))
        .unwrap();
    let resp = mcp_app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val: Value = serde_json::from_slice(&bytes).unwrap_or_default();
    (status, val)
}

#[tokio::test]
async fn metrics_auth_csrf_and_reset_clears_state() {
    let f = fixture();

    // Unauthenticated GET /api/metrics -> 401 with security headers.
    let (s, _, h) = request(&f, "/api/metrics", None, None, None, None, None).await;
    assert_eq!(s, 401);
    assert_security_headers(&h);

    let (cookie, session, csrf) = login(&f).await;

    // Single-factor auth rejected -> 401.
    assert_eq!(
        request(&f, "/api/metrics", None, Some(&cookie), None, None, None)
            .await
            .0,
        401
    );
    assert_eq!(
        request(&f, "/api/metrics", None, None, Some(&session), None, None)
            .await
            .0,
        401
    );

    // Seed some telemetry before checking reset.
    let tel = f.hand.audit.telemetry();
    tel.record_outer_tool("alice", "Explore", true, 5, None);
    tel.record_inner_op("alice", "Read", false, 9, Some("not_found"));
    tel.record_cell_start();
    tel.record_cell_outcome(crate::audit::telemetry::CellOutcome::Completed, false);
    tel.record_alias_rewrite();

    let (s, before, h) = request(
        &f,
        "/api/metrics",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_security_headers(&h);
    assert_eq!(before["outer_tools"]["Explore"]["calls"], 1);
    assert_eq!(before["inner_ops"]["Read"]["errors"], 1);
    assert_eq!(before["recent_friction"].as_array().unwrap().len(), 1);

    // POST /api/metrics/reset without CSRF header -> 403 and does not clear state.
    let (s, _, h) = request(
        &f,
        "/api/metrics/reset",
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 403);
    assert_security_headers(&h);
    assert_eq!(f.hand.audit.telemetry().snapshot().recent_friction.len(), 1);

    // POST /api/metrics/reset with wrong CSRF header -> 403.
    let (s, _, _) = request(
        &f,
        "/api/metrics/reset",
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        Some("0000000000000000000000000000000000000000000000000000000000000000"),
        None,
    )
    .await;
    assert_eq!(s, 403);

    // Valid CSRF + JSON Content-Type -> 200 and clears all counters & friction ring buffer.
    let (s, reset_resp, h) = request(
        &f,
        "/api/metrics/reset",
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{reset_resp}");
    assert_security_headers(&h);
    assert_eq!(reset_resp["ok"], true);

    let (s, after, _) = request(
        &f,
        "/api/metrics",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert!(after["outer_tools"].as_object().unwrap().is_empty());
    assert!(after["inner_ops"].as_object().unwrap().is_empty());
    assert_eq!(after["code_mode"]["cells_total"], 0);
    assert_eq!(after["code_mode"]["inner_ops_total"], 0);
    assert_eq!(after["ergonomics"]["alias_rewrites"], 0);
    assert_eq!(after["ergonomics"]["bound_clamps"], 0);
    assert_eq!(after["ergonomics"]["occ_cache_hits"], 0);
    assert_eq!(after["ergonomics"]["occ_cache_misses"], 0);
    assert_eq!(after["ergonomics"]["shell_hints_emitted"], 0);
    assert_eq!(after["ergonomics"]["sandbox_tips_emitted"], 0);
    assert_eq!(after["ergonomics"]["read_many_budget_overflows"], 0);
    assert!(after["recent_friction"].as_array().unwrap().is_empty());
    assert!(after["top_error_codes"].as_array().unwrap().is_empty());
    assert_eq!(after["avg_ops_per_cell"], 0.0);
    assert_eq!(after["overall_success_rate"], 0.0);
    assert_eq!(after["occ_hit_rate"], 0.0);
}

#[tokio::test]
async fn metrics_end_to_end_telemetry_tracks_hand_ops_code_mode_and_shell_hints() {
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;

    // Issue a full-scope credential for realistic end-to-end execution.
    let (s, created, _) = request(
        &f,
        "/api/credentials",
        Some(json!({
            "label": "Telemetry Agent",
            "principal": "telemetry-agent",
            "scopes": ["*"],
            "path_mode": "allow",
            "roots": [&f.config.default_cwd],
            "default_cwd": &f.config.default_cwd,
            "ttl_hours": 24
        })),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{created}");
    let token = created["token"].as_str().unwrap().to_string();
    let p = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(&token)
        .unwrap();

    // Prepare workspace files: unread file for OCC miss, four multi-line files (~64 KiB total) for ReadMany 48 KiB overflow.
    std::fs::write(f.config.default_cwd.join("unread.txt"), "unread line 1\n").unwrap();
    let large_body = "line payload padding 0123456789abcdef\n".repeat(450); // ~17.1 KiB per file
    for name in ["big1.txt", "big2.txt", "big3.txt", "big4.txt"] {
        std::fs::write(f.config.default_cwd.join(name), &large_body).unwrap();
    }

    // 1. Real outer tool call via HTTP MCP router.
    let mcp_app = crate::http::router(f.hand.clone(), CancellationToken::new());
    let (mcp_status, mcp_body) =
        mcp_call_tool(&mcp_app, &token, "Explore", json!({"code": "return 1;"})).await;
    assert_eq!(mcp_status, StatusCode::OK, "{mcp_body}");

    // 2. Inner op with alias rewrite (`file_path` -> `path`) and bound clamp (`limit: 9999` -> 2000).
    let _read_res = f
        .hand
        .execute_for(&p, "Read", json!({"file_path": "hello.txt", "limit": 9999}))
        .await
        .unwrap_or_else(|e| panic!("Read failed: {e:?}"));

    // 3. OCC cache HIT: edit `hello.txt` omitting `expected_sha256` after reading it.
    let _edit_hit = f
        .hand
        .execute_for(
            &p,
            "Edit",
            json!({"path": "hello.txt", "old_string": "hello", "new_string": "hello world"}),
        )
        .await
        .unwrap_or_else(|e| panic!("Edit hit failed: {e:?}"));

    // 4. OCC cache MISS: edit `unread.txt` omitting `expected_sha256` without reading it first.
    let edit_miss = f
        .hand
        .execute_for(
            &p,
            "Edit",
            json!({"path": "unread.txt", "old_string": "unread", "new_string": "changed"}),
        )
        .await;
    let edit_miss_failed = match &edit_miss {
        Err(_) => true,
        Ok(reply) => reply.execution_failed(),
    };
    assert!(
        edit_miss_failed,
        "expected OCC miss failure without prior Read: {}",
        serde_json::to_string(&edit_miss.ok()).unwrap_or_default()
    );

    // 5. ReadMany triggering 48 KiB batch output budget overflow.
    let _batch = f
        .hand
        .execute_for(
            &p,
            "ReadMany",
            json!({"paths": ["big1.txt", "big2.txt", "big3.txt", "big4.txt"], "limit": 500}),
        )
        .await
        .unwrap_or_else(|e| panic!("ReadMany failed: {e:?}"));

    // 6. Shell command triggering `diagnose_shell_error` (`rg: command not found`).
    let shell_cmd = if cfg!(windows) {
        "Write-Error \"The term 'rg' is not recognized as the name of a cmdlet\"; exit 1"
    } else {
        "echo 'bash: rg: command not found' >&2; exit 127"
    };
    let _shell_res = f
        .hand
        .execute_for(&p, "Shell", json!({"command": shell_cmd}))
        .await
        .unwrap_or_else(|e| panic!("Shell failed: {e:?}"));

    // 7. Code Mode cell failing with `Buffer` usage -> triggers `sandbox_tips_emitted`.
    let cell_fail = f
        .hand
        .code_mode
        .execute(
            Arc::new(f.hand.clone()),
            p.clone(),
            false,
            crate::code_mode::ExecArgs {
                code: "return Buffer.from('hi').toString();".into(),
                inputs: Vec::new(),
                cwd: None,
                yield_time_ms: Some(10_000),
                max_output_tokens: None,
            },
        )
        .await
        .unwrap();
    assert!(
        cell_fail.status != crate::code_mode::CellStatus::Completed,
        "{cell_fail:?}"
    );

    // Fetch GET /api/metrics and verify all counters and derived rates.
    let (s, metrics, h) = request(
        &f,
        "/api/metrics",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_security_headers(&h);

    assert!(
        metrics["outer_tools"]
            .as_object()
            .unwrap()
            .values()
            .any(|v| v["calls"].as_u64().unwrap_or(0) >= 1),
        "expected outer_tools to record HTTP MCP call: {metrics}"
    );
    assert_eq!(metrics["inner_ops"]["Read"]["calls"], 1);
    assert_eq!(metrics["inner_ops"]["Edit"]["calls"], 2);
    assert_eq!(metrics["inner_ops"]["Edit"]["errors"], 1);
    assert_eq!(metrics["inner_ops"]["ReadMany"]["calls"], 1);
    assert_eq!(metrics["inner_ops"]["Shell"]["calls"], 1);

    assert_eq!(metrics["code_mode"]["cells_total"], 2, "{metrics}");
    assert_eq!(metrics["code_mode"]["cells_completed"], 1, "{metrics}");
    assert_eq!(metrics["code_mode"]["cells_failed"], 1, "{metrics}");

    let inner_ops_sum: u64 = metrics["inner_ops"]
        .as_object()
        .unwrap()
        .values()
        .map(|v| v["calls"].as_u64().unwrap_or(0))
        .sum();
    assert_eq!(metrics["code_mode"]["inner_ops_total"], inner_ops_sum);
    let expected_avg_ops = inner_ops_sum as f64 / 2.0;
    assert!(
        (metrics["avg_ops_per_cell"].as_f64().unwrap() - expected_avg_ops).abs() < 1e-9,
        "{metrics}"
    );

    let ergo = &metrics["ergonomics"];
    assert!(ergo["alias_rewrites"].as_u64().unwrap() >= 1, "{ergo}");
    assert!(ergo["bound_clamps"].as_u64().unwrap() >= 1, "{ergo}");
    assert_eq!(ergo["occ_cache_hits"], 1, "{ergo}");
    assert_eq!(ergo["occ_cache_misses"], 1, "{ergo}");
    assert!(ergo["shell_hints_emitted"].as_u64().unwrap() >= 1, "{ergo}");
    assert!(
        ergo["sandbox_tips_emitted"].as_u64().unwrap() >= 1,
        "{ergo}"
    );
    assert_eq!(ergo["read_many_budget_overflows"], 1, "{ergo}");

    assert!(
        (metrics["occ_hit_rate"].as_f64().unwrap() - 0.5).abs() < 1e-9,
        "{metrics}"
    );

    let mut total_calls = 0u64;
    let mut total_errors = 0u64;
    for map_key in ["outer_tools", "inner_ops"] {
        for stat in metrics[map_key].as_object().unwrap().values() {
            total_calls += stat["calls"].as_u64().unwrap_or(0);
            total_errors += stat["errors"].as_u64().unwrap_or(0);
        }
    }
    let expected_success_rate = (total_calls - total_errors) as f64 / total_calls as f64;
    assert!(
        (metrics["overall_success_rate"].as_f64().unwrap() - expected_success_rate).abs() < 1e-9,
        "{metrics}"
    );

    let top_codes = metrics["top_error_codes"].as_array().unwrap();
    assert!(!top_codes.is_empty(), "{metrics}");
    for pair in top_codes.windows(2) {
        let a_cnt = pair[0]["count"].as_u64().unwrap();
        let b_cnt = pair[1]["count"].as_u64().unwrap();
        let a_code = pair[0]["code"].as_str().unwrap();
        let b_code = pair[1]["code"].as_str().unwrap();
        assert!(a_cnt > b_cnt || (a_cnt == b_cnt && a_code <= b_code));
    }
}

#[tokio::test]
async fn metrics_ring_buffer_cap_and_strict_privacy_sentinels() {
    use tokio_util::sync::CancellationToken;

    const SENTINEL_PATH: &str = "secret_sentinel_path_98765.rs";
    const SENTINEL_CMD: &str = "SECRET_CMD_PAYLOAD_98765";
    const SENTINEL_BODY: &str = "SECRET_BODY_98765";

    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;

    let (s, created, _) = request(
        &f,
        "/api/credentials",
        Some(json!({
            "label": "Privacy Agent",
            "principal": "privacy-agent",
            "scopes": ["*"],
            "ttl_hours": 24
        })),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{created}");
    let sentinel_token = created["token"].as_str().unwrap().to_string();
    let p = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(&sentinel_token)
        .unwrap();

    // Write real file containing sentinel content at sentinel path.
    std::fs::write(
        f.config.default_cwd.join(SENTINEL_PATH),
        format!("fn main() {{ let s = \"{SENTINEL_BODY}\"; }}\n"),
    )
    .unwrap();

    // Trigger real Read + failing Edit carrying sentinel body text.
    assert!(
        f.hand
            .execute_for(&p, "Read", json!({"path": SENTINEL_PATH}))
            .await
            .is_ok()
    );
    let bad_edit = f
        .hand
        .execute_for(
            &p,
            "Edit",
            json!({
                "path": SENTINEL_PATH,
                "old_string": format!("NONEXISTENT_{SENTINEL_BODY}"),
                "new_string": "replacement"
            }),
        )
        .await;
    assert!(bad_edit.is_err() || bad_edit.as_ref().is_ok_and(|r| r.execution_failed()));

    // Trigger failing Shell command containing sentinel command payload.
    let cmd = if cfg!(windows) {
        format!("Write-Error \"{SENTINEL_CMD}\"; exit 2")
    } else {
        format!("echo '{SENTINEL_CMD}' >&2; exit 2")
    };
    assert!(
        f.hand
            .execute_for(&p, "Shell", json!({"command": cmd}))
            .await
            .is_ok()
    );

    // Trigger real outer HTTP MCP call using bearer sentinel_token that returns an error.
    let mcp_app = crate::http::router(f.hand.clone(), CancellationToken::new());
    let _ = mcp_call_tool(
        &mcp_app,
        &sentinel_token,
        "Read",
        json!({"path": format!("missing_{SENTINEL_PATH}")}),
    )
    .await;

    // Overflow the 100-entry ring buffer with >100 real failed Read operations on sentinel path.
    for i in 0..105 {
        let _ = f
            .hand
            .execute_for(
                &p,
                "Read",
                json!({"path": format!("missing_{i}_{SENTINEL_PATH}")}),
            )
            .await;
    }

    // Also verify ring-buffer ordering retains the latest 100 events.
    f.hand.audit.telemetry().record_inner_op(
        "privacy-agent",
        "Read",
        false,
        42_424,
        Some("sentinel_tail"),
    );

    let (s, raw_text, h) = request_with_method(
        &f,
        "GET",
        "/api/metrics",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_security_headers(&h);

    // Strict privacy assertions on the raw JSON response text.
    for forbidden in [
        SENTINEL_PATH,
        SENTINEL_CMD,
        SENTINEL_BODY,
        sentinel_token.as_str(),
        f.mcp_token.as_str(),
    ] {
        assert!(
            !raw_text.contains(forbidden),
            "GET /api/metrics leaked forbidden sentinel {forbidden:?}: {raw_text}"
        );
    }

    let metrics: Value = serde_json::from_str(&raw_text).unwrap();
    let friction = metrics["recent_friction"].as_array().unwrap();
    assert_eq!(friction.len(), 100);
    assert_eq!(friction.last().unwrap()["code"], "sentinel_tail");
    assert_eq!(friction.last().unwrap()["duration_ms"], 42_424);
}

#[tokio::test]
async fn admin_default_cwd_lifecycle_validation_hot_update_and_rotate() {
    let f = fixture();
    let dir_a = f._root.path().join("workspace-a");
    let dir_b = f._root.path().join("workspace-b");
    let blocked = dir_a.join("blocked-sub");
    let outside = f._root.path().join("outside-ws");
    std::fs::create_dir_all(&blocked).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let regular_file = dir_a.join("not-a-dir.txt");
    std::fs::write(&regular_file, "file").unwrap();

    let clean_a = crate::policy::clean_path(&dir_a.canonicalize().unwrap())
        .to_string_lossy()
        .into_owned();
    let clean_b = crate::policy::clean_path(&dir_b.canonicalize().unwrap())
        .to_string_lossy()
        .into_owned();

    let (cookie, session, csrf) = login(&f).await;

    // 1. Validation failures on POST /api/credentials (all 400).
    for bad_issue in [
        // Relative path
        json!({"label": "bad-rel", "ttl_hours": 24, "default_cwd": "relative/dir"}),
        // Nonexistent directory
        json!({"label": "bad-missing", "ttl_hours": 24, "default_cwd": f._root.path().join("no-such-dir")}),
        // Regular file, not directory
        json!({"label": "bad-file", "ttl_hours": 24, "default_cwd": &regular_file}),
        // Outside allowed roots
        json!({
            "label": "bad-outside",
            "ttl_hours": 24,
            "path_mode": "allow",
            "roots": [&dir_a],
            "default_cwd": &outside
        }),
        // Inside denied_paths
        json!({
            "label": "bad-denied",
            "ttl_hours": 24,
            "path_mode": "deny",
            "denied_paths": [&blocked],
            "default_cwd": &blocked
        }),
    ] {
        let (s, body, _) = request(
            &f,
            "/api/credentials",
            Some(bad_issue),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(s, 400, "expected 400, got {s}: {body}");
    }

    // 2. Create credential with valid default_cwd and verify visibility in GET /api/state.
    let (s, created, _) = request(
        &f,
        "/api/credentials",
        Some(json!({
            "label": "CWD Client",
            "scopes": ["*"],
            "path_mode": "allow",
            "roots": [&dir_a, &dir_b],
            "default_cwd": &dir_a,
            "ttl_hours": 24
        })),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{created}");
    assert_eq!(created["default_cwd"], clean_a);
    let id = created["id"].as_str().unwrap().to_string();

    let (s, state, _) = request(
        &f,
        "/api/state",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    let row = state["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap();
    assert_eq!(row["default_cwd"], clean_a);

    // 3. Hot-update default_cwd via PUT /api/credentials/{id}/roots.
    let (s, upd_raw, _) = request_with_method(
        &f,
        "PUT",
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"default_cwd": &dir_b})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{upd_raw}");
    let upd: Value = serde_json::from_str(&upd_raw).unwrap();
    assert_eq!(upd["default_cwd"], clean_b);

    // 4. Narrowing roots without updating/clearing now-invalid default_cwd -> 400.
    let (s, narrow_err, _) = request(
        &f,
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"roots": [&dir_a]})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 400, "{narrow_err}");
    assert_eq!(
        Store::load(&f.config.auth_file).unwrap().credentials[&id]
            .default_cwd
            .as_deref()
            .map(|p| crate::policy::clean_path(p).to_string_lossy().into_owned()),
        Some(clean_b.clone())
    );

    // Narrowing roots while simultaneously updating default_cwd -> 200.
    let (s, narrow_ok, _) = request(
        &f,
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"roots": [&dir_a], "default_cwd": &dir_a})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{narrow_ok}");
    assert_eq!(narrow_ok["default_cwd"], clean_a);

    // 5. Clearing default_cwd with null, "", and "auto" via PUT/POST.
    for (method, clear_val) in [
        ("PUT", json!(null)),
        ("POST", json!("")),
        ("PUT", json!("auto")),
    ] {
        // Ensure it is set before clearing.
        let (s, _, _) = request(
            &f,
            &format!("/api/credentials/{id}/roots"),
            Some(json!({"default_cwd": &dir_a})),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(s, 200);

        let (s, cleared_raw, _) = request_with_method(
            &f,
            method,
            &format!("/api/credentials/{id}/roots"),
            Some(json!({"default_cwd": clear_val})),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(s, 200, "{cleared_raw}");
        let cleared: Value = serde_json::from_str(&cleared_raw).unwrap();
        assert!(cleared["default_cwd"].is_null(), "{cleared}");
        assert!(
            Store::load(&f.config.auth_file).unwrap().credentials[&id]
                .default_cwd
                .is_none()
        );
    }

    // 6. Re-set default_cwd, then rotate credential and confirm default_cwd is preserved.
    let (s, _, _) = request(
        &f,
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"default_cwd": &dir_a})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200);

    let (s, rotated, _) = request(
        &f,
        &format!("/api/credentials/{id}/rotate"),
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{rotated}");
    assert_eq!(rotated["default_cwd"], clean_a);
    let new_id = rotated["id"].as_str().unwrap();
    let new_tok = rotated["token"].as_str().unwrap();
    let p_rot = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(new_tok)
        .unwrap();
    assert_eq!(
        p_rot
            .default_cwd
            .as_deref()
            .map(|p| crate::policy::clean_path(p).to_string_lossy().into_owned()),
        Some(clean_a.clone())
    );
    assert_eq!(
        Store::load(&f.config.auth_file).unwrap().credentials[new_id]
            .default_cwd
            .as_deref()
            .map(|p| crate::policy::clean_path(p).to_string_lossy().into_owned()),
        Some(clean_a)
    );
}
