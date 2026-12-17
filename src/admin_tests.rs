use crate::{
    Config,
    auth::{Profile, Store},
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
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("project");
    let private = project.join(".private");
    std::fs::create_dir_all(&private).unwrap();
    let auth = private.join("credentials.json");
    let mut store = Store::default();
    let (_, token) = store
        .issue(
            "agent",
            "Agent",
            vec!["read".into()],
            Profile::Code,
            Some(600),
        )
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
    };
    let hand = Hand::open(config.clone()).unwrap();
    let app = crate::admin::router(hand.clone(), admin.clone());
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
    csrf: Option<&str>,
    origin: Option<&str>,
) -> (StatusCode, Value, HeaderMap) {
    let mut req = Request::builder()
        .uri(path)
        .header("host", f.admin.listen.to_string());
    if let Some(c) = cookie {
        req = req.header("cookie", c);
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
async fn login(f: &Fixture) -> (String, String) {
    let url = crate::admin::login_url(&f.admin).unwrap();
    let ticket = url.split("#ticket=").nth(1).unwrap();
    let (s, b, h) = request(
        f,
        "/api/login",
        Some(json!({"ticket":ticket})),
        None,
        None,
        Some("http://127.0.0.1:42374"),
    )
    .await;
    assert_eq!(s, 200);
    let set = h.get("set-cookie").unwrap().to_str().unwrap();
    assert!(set.contains("HttpOnly") && set.contains("SameSite=Strict"));
    (
        set.split(';').next().unwrap().to_string(),
        b["csrf"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn local_ticket_is_one_use_and_agent_key_is_not_admin() {
    let f = fixture();
    assert_eq!(
        request(&f, "/api/state", None, None, None, None).await.0,
        401
    );
    assert_eq!(
        request(
            &f,
            "/api/state",
            None,
            Some(&format!("reach_admin={}", f.mcp_token)),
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
            Some("https://evil.example")
        )
        .await
        .0,
        403
    );
    assert_eq!(
        request(&f, "/api/login", body.clone(), None, None, None)
            .await
            .0,
        200
    );
    assert_eq!(
        request(&f, "/api/login", body, None, None, None).await.0,
        401
    );
    let (cookie, csrf) = login(&f).await;
    let (_, state, headers) = request(&f, "/api/state", None, Some(&cookie), None, None).await;
    assert_eq!(state["name"], "Reach");
    assert!(!state.to_string().contains("sha256"));
    assert!(!state.to_string().contains(&f.mcp_token));
    assert!(headers.contains_key("content-security-policy"));
    assert_eq!(
        request(
            &f,
            "/api/credentials",
            Some(json!({})),
            Some(&cookie),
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
            Some(&csrf),
            None
        )
        .await
        .0,
        200
    );
    assert_eq!(
        request(&f, "/api/state", None, Some(&cookie), None, None)
            .await
            .0,
        401
    );
}

#[tokio::test]
async fn management_issues_rotates_and_revokes_without_restarting() {
    let f = fixture();
    let (cookie, csrf) = login(&f).await;
    let(s,created,_)=request(&f,"/api/credentials",Some(json!({"label":"New client","scopes":["read","tasks"],"profile":"code","roots":[f.config.default_cwd],"ttl_hours":24,"remote":false})),Some(&cookie),Some(&csrf),None).await;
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
            "Read",
            json!({"paths":["hello.txt",f.config.auth_file]}),
        )
        .await
        .unwrap();
    let crate::operation::Reply::Read(read) = read else {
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
    let crate::operation::Reply::Grep(found) = found else {
        panic!("wrong reply")
    };
    assert!(found.matches.is_empty());
    let listing = f
        .hand
        .execute_for(&p, "Read", json!({"paths":["."]}))
        .await
        .unwrap();
    let crate::operation::Reply::Read(listing) = listing else {
        panic!("wrong reply")
    };
    assert!(
        matches!(&listing.files[0],crate::files::ReadEntry::Directory(d)if !d.entries.iter().any(|e|e.name==".private"))
    );
    assert!(
        f.hand
            .execute_for(
                &p,
                "Write",
                json!({"path":"bad","update":{"mode":"create","content":"bad"}})
            )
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

    let (cookie, csrf) = login(&f).await;
    let (s, created, _) = request(
        &f,
        "/api/credentials",
        Some(json!({
            "label": "Scoped agent",
            "scopes": ["read"],
            "profile": "code",
            "roots": [f.config.default_cwd],
            "ttl_hours": 24,
            "remote": false
        })),
        Some(&cookie),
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
        .execute_for(&p_before, "Read", json!({"paths": [&extra_file]}))
        .await
        .unwrap();
    let crate::operation::Reply::Read(denied) = denied else {
        panic!("wrong reply")
    };
    assert!(
        matches!(&denied.files[0], crate::files::ReadEntry::Error(e) if e.error.code == crate::error::Code::PermissionDenied)
    );

    // CSRF and validation checks.
    assert_eq!(
        request(
            &f,
            &format!("/api/credentials/{id}/roots"),
            Some(json!({"roots": [&f.config.default_cwd, &extra]})),
            Some(&cookie),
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
        .execute_for(&p_after, "Read", json!({"paths": [&extra_file]}))
        .await
        .unwrap();
    let crate::operation::Reply::Read(allowed) = allowed else {
        panic!("wrong reply")
    };
    assert!(
        matches!(&allowed.files[0], crate::files::ReadEntry::Text(t) if t.text.contains("extra-ok"))
    );

    let info = f
        .hand
        .execute_for(&p_after, "Info", json!({}))
        .await
        .unwrap();
    let crate::operation::Reply::Info(info) = info else {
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
        .execute_for(&p_shrunk, "Read", json!({"paths": [&extra_file]}))
        .await
        .unwrap();
    let crate::operation::Reply::Read(denied_again) = denied_again else {
        panic!("wrong reply")
    };
    assert!(
        matches!(&denied_again.files[0], crate::files::ReadEntry::Error(e) if e.error.code == crate::error::Code::PermissionDenied)
    );

    // Revoked credentials cannot have their roots modified.
    assert_eq!(
        request(
            &f,
            &format!("/api/credentials/{id}/revoke"),
            Some(json!({})),
            Some(&cookie),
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
    let (cookie, csrf) = login(&f).await;
    let (s, created, _) = request(
        &f,
        "/api/credentials",
        Some(json!({
            "label": "Shared team agent",
            "principal": "shared-team",
            "scopes": ["read", "exec", "terminal", "tasks"],
            "profile": "code",
            "roots": [&f.config.default_cwd],
            "ttl_hours": 24,
            "remote": false
        })),
        Some(&cookie),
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
    let crate::operation::Reply::TerminalOpen(term) = opened else {
        panic!("expected TerminalOpen")
    };
    let (s, state, _) = request(&f, "/api/state", None, Some(&cookie), None, None).await;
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
