use super::*;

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
    let url = crate::admin::login_url(f.admin_listen, &f.config.tickets_file).unwrap();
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
        Some(json!({"label":"New client","scopes":["read","tasks"],"roots":[f.config.default_cwd],"ttl_hours":24})),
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
        .execute_for(&p, "Read", json!({"path":"hello.txt"}))
        .await
        .unwrap();
    let crate::results::Reply::Read(crate::files::ReadEntry::Text(read_tf)) = read else {
        panic!("wrong reply")
    };
    assert!(read_tf.text.contains("hello"));
    let Err(denied) = f
        .hand
        .execute_for(&p, "Read", json!({"path": f.config.auth_file}))
        .await
    else {
        panic!("expected PermissionDenied");
    };
    assert_eq!(denied.code, crate::error::Code::PermissionDenied);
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
                "Edit",
                json!({"files":[{"path":".private/new","old_string":"a","new_string":"bad"}]})
            )
            .await
            .is_err()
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
            "ttl_hours": 24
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
            "ttl_hours": 24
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
        .execute_for(&p, "ProcOpen", json!({"pty": true}))
        .await
        .unwrap();
    let crate::results::Reply::ProcOpen(term) = opened else {
        panic!("expected ProcOpen")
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
    assert!(state.get("tunnel").is_none());
    assert!(state.get("ssh_mcp").is_none());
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
        .header("host", f.admin_listen.to_string())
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
    let url = crate::admin::login_url(f.admin_listen, &f.config.tickets_file).unwrap();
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
        .header("host", f.admin_listen.to_string())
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
        .header("host", f.admin_listen.to_string())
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
        .header("host", f.admin_listen.to_string())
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

#[tokio::test]
async fn credential_issue_rotate_preserves_policy_and_rejects_stale_or_missing_id() {
    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;
    let origin = format!("http://{}", f.admin_listen);

    let (status, issued, _) = request(
        &f,
        "/api/credentials",
        Some(json!({
            "label": "rotatable-worker",
            "principal": "worker-1",
            "scopes": ["read"],
            "ttl_hours": 12,
            "mode": "remote",
            "surface": "unified",
            "max_output_tokens": 4096
        })),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        Some(&origin),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "issue failed: {issued}");
    let old_id = issued["id"].as_str().expect("issued id").to_owned();
    assert_eq!(issued["max_output_tokens"], 4096);
    assert_eq!(issued["mode"], "remote");
    assert_eq!(issued["surface"], "unified");

    let (rot_status, rotated, _) = request(
        &f,
        &format!("/api/credentials/{old_id}/rotate"),
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        Some(&origin),
    )
    .await;
    assert_eq!(rot_status, StatusCode::OK, "rotate failed: {rotated}");
    let new_id = rotated["id"].as_str().expect("rotated id");
    assert_ne!(new_id, old_id);
    assert_eq!(rotated["max_output_tokens"], 4096);
    assert_eq!(rotated["mode"], "remote");
    assert_eq!(rotated["surface"], "unified");

    // Rotating the now-revoked old credential or a nonexistent ID returns 404 cleanly.
    for bad_id in [old_id.as_str(), "cred_does_not_exist"] {
        let (bad_status, bad_body, _) = request(
            &f,
            &format!("/api/credentials/{bad_id}/rotate"),
            Some(json!({})),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            Some(&origin),
        )
        .await;
        assert_eq!(bad_status, StatusCode::NOT_FOUND, "bad_id={bad_id}");
        assert_eq!(bad_body["error"], "Credential not found or already revoked");
    }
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
