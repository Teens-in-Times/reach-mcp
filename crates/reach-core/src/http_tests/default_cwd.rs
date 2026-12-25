use super::*;

fn percent_encode_query_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

async fn call_mcp_cwd(
    app: &Router,
    uri: &str,
    token: Option<&str>,
    cwd_headers: &[&str],
    method: &str,
    params: Value,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(axum::http::header::HOST, "127.0.0.1")
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .header(
            axum::http::header::ACCEPT,
            "application/json, text/event-stream",
        )
        .header("MCP-Protocol-Version", "2025-11-25");
    if let Some(tok) = token {
        req = req.header(axum::http::header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    for h in cwd_headers {
        req = req.header("x-reach-cwd", *h);
    }
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn http_default_cwd_four_tier_precedence_and_auto_inherit_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg_default");
    let cred_dir = dir.path().join("cred_default");
    let query_dir = dir.path().join("query_default");
    let header_dir = dir.path().join("header_default");
    let state_dir = dir.path().join("state");
    let auth_file = dir.path().join("credentials.json");
    for d in [&cfg_dir, &cred_dir, &query_dir, &header_dir, &state_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(cfg_dir.join("marker.txt"), "from-config").unwrap();
    std::fs::write(cred_dir.join("marker.txt"), "from-cred").unwrap();
    std::fs::write(query_dir.join("marker.txt"), "from-query").unwrap();
    std::fs::write(header_dir.join("marker.txt"), "from-header").unwrap();

    let mut store = Store::default();
    let (cred_id, tok_cred) = store
        .issue("cred-user", "Cred", vec!["*".into()], None)
        .unwrap();
    store.credentials.get_mut(&cred_id).unwrap().path_mode = Some(crate::auth::PathMode::All);
    store
        .set_default_cwd(&cred_id, Some(cred_dir.clone()))
        .unwrap();
    let (cfg_id, tok_cfg) = store
        .issue("cfg-user", "Cfg", vec!["*".into()], None)
        .unwrap();
    store.credentials.get_mut(&cfg_id).unwrap().path_mode = Some(crate::auth::PathMode::All);
    store.save(&auth_file).unwrap();

    let config = Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        default_cwd: cfg_dir.clone(),
        shell: Default::default(),
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec![],
        protected_paths: vec![],
        admin_listen: None,
        advanced: crate::config::AdvancedConfig {
            requests_per_minute: 240,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..crate::config::AdvancedConfig::default()
        },
        home_dir: (state_dir).clone(),
        config_file: Default::default(),
        auth_file,
        tickets_file: state_dir.join("login-tickets.json"),
        state_dir,
    };
    let app = crate::http::router(Hand::open(config).unwrap(), CancellationToken::new());

    let probe_code = r#"const info = await tools.info(); const r = await tools.read({ path: "marker.txt", raw: true }); text(JSON.stringify({ cwd: info.default_cwd, marker: r.text.trim() }));"#;

    let cases: Vec<(&str, String, Vec<String>, &std::path::Path, &str)> = vec![
        // Tier 4: Config.default_cwd
        (&tok_cfg, "/mcp".into(), vec![], &cfg_dir, "from-config"),
        // Tier 3: Credential.default_cwd > Config.default_cwd
        (&tok_cred, "/mcp".into(), vec![], &cred_dir, "from-cred"),
        // Tier 2: ?cwd= > Credential.default_cwd
        (
            &tok_cred,
            format!(
                "/mcp?cwd={}",
                percent_encode_query_value(&query_dir.to_string_lossy())
            ),
            vec![],
            &query_dir,
            "from-query",
        ),
        // Tier 1: X-Reach-Cwd > ?cwd= > Credential.default_cwd > Config.default_cwd
        (
            &tok_cred,
            format!(
                "/mcp?cwd={}",
                percent_encode_query_value(&query_dir.to_string_lossy())
            ),
            vec![header_dir.to_string_lossy().into_owned()],
            &header_dir,
            "from-header",
        ),
        // "auto" / "inherit" in header falls back to Credential.default_cwd / Config.default_cwd
        (
            &tok_cred,
            "/mcp".into(),
            vec!["auto".into()],
            &cred_dir,
            "from-cred",
        ),
        (
            &tok_cred,
            "/mcp".into(),
            vec!["INHERIT".into()],
            &cred_dir,
            "from-cred",
        ),
        (
            &tok_cfg,
            "/mcp".into(),
            vec!["Auto".into()],
            &cfg_dir,
            "from-config",
        ),
        // "auto" / "inherit" in query falls back to Credential.default_cwd / Config.default_cwd
        (
            &tok_cred,
            "/mcp?cwd=auto".into(),
            vec![],
            &cred_dir,
            "from-cred",
        ),
        (
            &tok_cred,
            "/mcp?cwd=inherit".into(),
            vec![],
            &cred_dir,
            "from-cred",
        ),
        (
            &tok_cfg,
            "/mcp?cwd=INHERIT".into(),
            vec![],
            &cfg_dir,
            "from-config",
        ),
        // Explicit X-Reach-Cwd: auto overrides query and falls back to Credential.default_cwd
        (
            &tok_cred,
            format!(
                "/mcp?cwd={}",
                percent_encode_query_value(&query_dir.to_string_lossy())
            ),
            vec!["auto".into()],
            &cred_dir,
            "from-cred",
        ),
    ];

    for (tok, uri, hdrs, expected_dir, expected_marker) in cases {
        let hdr_refs: Vec<&str> = hdrs.iter().map(String::as_str).collect();
        let (s, resp) = call_mcp_cwd(
            &app,
            &uri,
            Some(tok),
            &hdr_refs,
            "tools/call",
            json!({"name": "Explore", "arguments": {"code": probe_code}}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "uri={uri} hdrs={hdrs:?}");
        assert_eq!(resp["result"]["isError"], false, "{resp}");
        let out = cell_json(&resp);
        let expected_str = crate::policy::clean_path(expected_dir)
            .display()
            .to_string();
        assert_eq!(
            out["cwd"], expected_str,
            "uri={uri} hdrs={hdrs:?} resp={out}"
        );
        assert_eq!(
            out["marker"], expected_marker,
            "uri={uri} hdrs={hdrs:?} resp={out}"
        );
    }
}

#[tokio::test]
async fn http_default_cwd_percent_encoding_and_400_validation() {
    let dir = tempfile::tempdir().unwrap();
    let base_dir = dir.path().join("base");
    let space_dir = dir.path().join("my app");
    let state_dir = dir.path().join("state");
    let auth_file = dir.path().join("credentials.json");
    for d in [&base_dir, &space_dir, &state_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(space_dir.join("space.txt"), "hello-space").unwrap();

    assert_eq!(
        crate::http::percent_decode_utf8("D%3A%2FTemp%2Fmy%20app").as_deref(),
        Ok("D:/Temp/my app")
    );
    let mut store = Store::default();
    let (enc_id, tok) = store.issue("enc", "Enc", vec!["*".into()], None).unwrap();
    store.credentials.get_mut(&enc_id).unwrap().path_mode = Some(crate::auth::PathMode::All);
    store.save(&auth_file).unwrap();

    let config = Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        default_cwd: base_dir,
        shell: Default::default(),
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec![],
        protected_paths: vec![],
        admin_listen: None,
        advanced: crate::config::AdvancedConfig {
            requests_per_minute: 240,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..crate::config::AdvancedConfig::default()
        },
        home_dir: (state_dir).clone(),
        config_file: Default::default(),
        auth_file,
        tickets_file: state_dir.join("login-tickets.json"),
        state_dir,
    };
    let app = crate::http::router(Hand::open(config).unwrap(), CancellationToken::new());

    // 1. Space-containing directory encoded with %20 in ?cwd= succeeds end-to-end.
    let encoded_space = percent_encode_query_value(&space_dir.to_string_lossy());
    assert!(encoded_space.contains("my%20app"), "{encoded_space}");
    let (s, resp) = call_mcp_cwd(
        &app,
        &format!("/mcp?cwd={encoded_space}"),
        Some(&tok),
        &[],
        "tools/call",
        json!({
            "name": "Explore",
            "arguments": {
                "code": r#"const i = await tools.info(); const r = await tools.read({ path: "space.txt", raw: true }); text(JSON.stringify({ cwd: i.default_cwd, content: r.text.trim() }));"#
            }
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{resp}");
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    let out = cell_json(&resp);
    assert_eq!(
        out["cwd"],
        crate::policy::clean_path(&space_dir).display().to_string()
    );
    assert_eq!(out["content"], "hello-space");

    // 2. Auth runs before cwd query validation (401 before 400).
    let (s, _) = call_mcp_cwd(&app, "/mcp?cwd=./rel", None, &[], "tools/list", json!({})).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // 3. Duplicate X-Reach-Cwd headers -> 400.
    let space_str = space_dir.to_string_lossy().into_owned();
    let (s, _) = call_mcp_cwd(
        &app,
        "/mcp",
        Some(&tok),
        &[&space_str, &space_str],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // 4. Duplicate ?cwd= query params -> 400.
    let (s, _) = call_mcp_cwd(
        &app,
        &format!("/mcp?cwd={encoded_space}&cwd={encoded_space}"),
        Some(&tok),
        &[],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // 5. Invalid header values: empty, whitespace, relative paths -> 400.
    for bad_header in ["", "   ", "\t", "./sub", "foo/bar", "../escape"] {
        let (s, _) = call_mcp_cwd(
            &app,
            "/mcp",
            Some(&tok),
            &[bad_header],
            "tools/list",
            json!({}),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::BAD_REQUEST,
            "header={bad_header:?} should be 400"
        );
    }

    // 6. Invalid query values: empty, whitespace, NUL (%00), relative paths, invalid UTF-8, bad % -> 400.
    for bad_uri in [
        "/mcp?cwd=",
        "/mcp?cwd",
        "/mcp?cwd=%20%20",
        "/mcp?cwd=/tmp/a%00b",
        "/mcp?cwd=./sub",
        "/mcp?cwd=foo/bar",
        "/mcp?cwd=..%2Fescape",
        "/mcp?cwd=%FF",
        "/mcp?cwd=%C3%28",
        "/mcp?cwd=%2",
        "/mcp?cwd=/tmp/%ZZ",
    ] {
        let (s, _) = call_mcp_cwd(&app, bad_uri, Some(&tok), &[], "tools/list", json!({})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "uri={bad_uri} should be 400");
    }

    // 7. On non-Windows, Windows drive-letter encoded string is relative -> 400 Bad Request.
    #[cfg(not(windows))]
    {
        let (s, _) = call_mcp_cwd(
            &app,
            "/mcp?cwd=D%3A%2FTemp%2Fmy%20app",
            Some(&tok),
            &[],
            "tools/list",
            json!({}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn http_default_cwd_fail_closed_and_zero_path_leakage() {
    let dir = tempfile::tempdir().unwrap();
    let allow_root = dir.path().join("allow_root");
    let cred_dir = allow_root.join("cred_dir");
    let outside_dir = dir.path().join("outside_secret_dir");
    let protected_dir = allow_root.join("protected_secret_dir");
    let denied_dir = dir.path().join("denied_secret_dir");
    let missing_dir = allow_root.join("missing_secret_dir");
    let regular_file = allow_root.join("plain_secret_file.txt");
    let state_dir = dir.path().join("state");
    let auth_file = dir.path().join("credentials.json");
    for d in [
        &allow_root,
        &cred_dir,
        &outside_dir,
        &protected_dir,
        &denied_dir,
        &state_dir,
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(&regular_file, "not a directory").unwrap();

    let mut store = Store::default();
    let (allow_id, tok_allow) = store
        .issue("allow-u", "Allow", vec!["*".into()], None)
        .unwrap();
    store.credentials.get_mut(&allow_id).unwrap().path_mode = Some(crate::types::PathMode::Allow);
    store.credentials.get_mut(&allow_id).unwrap().roots = vec![allow_root.clone()];
    store
        .set_default_cwd(&allow_id, Some(cred_dir.clone()))
        .unwrap();

    let (deny_id, tok_deny) = store
        .issue("deny-u", "Deny", vec!["*".into()], None)
        .unwrap();
    store.credentials.get_mut(&deny_id).unwrap().path_mode = Some(crate::types::PathMode::Deny);
    store.credentials.get_mut(&deny_id).unwrap().denied_paths = vec![denied_dir.clone()];
    store
        .set_default_cwd(&deny_id, Some(cred_dir.clone()))
        .unwrap();
    store.save(&auth_file).unwrap();

    let config = Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        default_cwd: allow_root.clone(),
        shell: Default::default(),
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec![],
        protected_paths: vec![protected_dir.clone()],
        admin_listen: None,
        advanced: crate::config::AdvancedConfig {
            requests_per_minute: 240,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..crate::config::AdvancedConfig::default()
        },
        home_dir: (state_dir).clone(),
        config_file: Default::default(),
        auth_file,
        tickets_file: state_dir.join("login-tickets.json"),
        state_dir,
    };
    let app = crate::http::router(Hand::open(config).unwrap(), CancellationToken::new());

    let cases: Vec<(&str, &std::path::Path, &str, &str)> = vec![
        (
            &tok_allow,
            &outside_dir,
            "permission_denied",
            "outside_secret_dir",
        ),
        (
            &tok_allow,
            &protected_dir,
            "permission_denied",
            "protected_secret_dir",
        ),
        (
            &tok_deny,
            &denied_dir,
            "permission_denied",
            "denied_secret_dir",
        ),
        (
            &tok_deny,
            &protected_dir,
            "permission_denied",
            "protected_secret_dir",
        ),
        (
            &tok_allow,
            &missing_dir,
            "invalid_arguments",
            "missing_secret_dir",
        ),
        (
            &tok_allow,
            &regular_file,
            "invalid_arguments",
            "plain_secret_file.txt",
        ),
    ];

    for (tok, bad_path, expected_err_code, secret_needle) in cases {
        let bad_str = bad_path.to_string_lossy().into_owned();
        let bad_query = format!("/mcp?cwd={}", percent_encode_query_value(&bad_str));

        // 1. Both Header and Query must fail closed on Explore, Exec, and tools.info().
        for (uri, hdrs) in [
            ("/mcp".to_string(), vec![bad_str.as_str()]),
            (bad_query.clone(), vec![]),
        ] {
            for tool_name in ["Explore", "Exec"] {
                let (s, resp) = call_mcp_cwd(
                    &app,
                    &uri,
                    Some(tok),
                    &hdrs,
                    "tools/call",
                    json!({"name": tool_name, "arguments": {"code": "const i = await tools.info(); text(i.default_cwd);"}}),
                )
                .await;
                assert_eq!(s, StatusCode::OK, "tool={tool_name} uri={uri}");
                assert_eq!(
                    resp["result"]["isError"], true,
                    "must fail closed for {secret_needle} ({tool_name}): {resp}"
                );
                let txt = result_text(&resp);
                assert!(
                    txt.contains(&format!("[Error: {expected_err_code}]")),
                    "expected {expected_err_code} for {secret_needle}: {txt}"
                );
            }
        }

        // 2. initialize succeeds and MUST NOT leak the rejected/missing path in instructions.
        let (s, init_resp) = call_mcp_cwd(
            &app,
            "/mcp",
            Some(tok),
            &[&bad_str],
            "initialize",
            json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let instr = init_resp["result"]["instructions"].as_str().unwrap();
        assert!(
            !instr.contains(secret_needle) && !instr.contains(&bad_str),
            "initialize leaked forbidden X-Reach-Cwd {secret_needle}: {instr}"
        );

        // 3. tools/list succeeds and MUST NOT leak the rejected/missing path in any tool description.
        let (s, list_resp) = call_mcp_cwd(
            &app,
            "/mcp",
            Some(tok),
            &[&bad_str],
            "tools/list",
            json!({}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let raw_list = serde_json::to_string(&list_resp).unwrap();
        assert!(
            !raw_list.contains(secret_needle) && !raw_list.contains(&bad_str),
            "tools/list leaked forbidden X-Reach-Cwd {secret_needle}: {raw_list}"
        );
    }
}

#[tokio::test]
async fn http_default_cwd_multi_client_isolation_and_exec_nested_consistency() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg_base");
    let dir_a = dir.path().join("client_a");
    let dir_b = dir.path().join("client_b");
    let dir_exec_override = dir.path().join("exec_override");
    let state_dir = dir.path().join("state");
    let auth_file = dir.path().join("credentials.json");
    for d in [&cfg_dir, &dir_a, &dir_b, &dir_exec_override, &state_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(cfg_dir.join("marker.txt"), "cfg-marker").unwrap();
    std::fs::write(dir_a.join("marker.txt"), "marker-A").unwrap();
    std::fs::write(dir_b.join("marker.txt"), "marker-B").unwrap();
    std::fs::write(dir_exec_override.join("marker.txt"), "marker-OVERRIDE").unwrap();

    let mut store = Store::default();
    let (id_a, tok_a) = store
        .issue("client-a", "Client A", vec!["*".into()], None)
        .unwrap();
    store.credentials.get_mut(&id_a).unwrap().path_mode = Some(crate::auth::PathMode::All);
    store.set_default_cwd(&id_a, Some(dir_a.clone())).unwrap();
    let (id_b, tok_b) = store
        .issue("client-b", "Client B", vec!["*".into()], None)
        .unwrap();
    store.credentials.get_mut(&id_b).unwrap().path_mode = Some(crate::auth::PathMode::All);
    store.set_default_cwd(&id_b, Some(dir_b.clone())).unwrap();
    store.save(&auth_file).unwrap();

    let config = Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        default_cwd: cfg_dir,
        shell: Default::default(),
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec![],
        protected_paths: vec![],
        admin_listen: None,
        advanced: crate::config::AdvancedConfig {
            requests_per_minute: 240,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..crate::config::AdvancedConfig::default()
        },
        home_dir: (state_dir).clone(),
        config_file: Default::default(),
        auth_file,
        tickets_file: state_dir.join("login-tickets.json"),
        state_dir,
    };
    let app = crate::http::router(Hand::open(config).unwrap(), CancellationToken::new());

    let code = r#"const r = await tools.read({ path: "marker.txt", raw: true }); const i = await tools.info(); text(JSON.stringify({ marker: r.text.trim(), cwd: i.default_cwd }));"#;
    let expect_a = crate::policy::clean_path(&dir_a).display().to_string();
    let expect_b = crate::policy::clean_path(&dir_b).display().to_string();
    let expect_override = crate::policy::clean_path(&dir_exec_override)
        .display()
        .to_string();

    // 1. Concurrent Explore + Exec across client A and client B in the same Hand process.
    let (ra_exp, rb_exp, ra_exec, rb_exec) = tokio::join!(
        call_mcp_cwd(
            &app,
            "/mcp",
            Some(&tok_a),
            &[],
            "tools/call",
            json!({"name": "Explore", "arguments": {"code": code}}),
        ),
        call_mcp_cwd(
            &app,
            "/mcp",
            Some(&tok_b),
            &[],
            "tools/call",
            json!({"name": "Explore", "arguments": {"code": code}}),
        ),
        call_mcp_cwd(
            &app,
            "/mcp",
            Some(&tok_a),
            &[],
            "tools/call",
            json!({"name": "Exec", "arguments": {"code": code}}),
        ),
        call_mcp_cwd(
            &app,
            "/mcp",
            Some(&tok_b),
            &[],
            "tools/call",
            json!({"name": "Exec", "arguments": {"code": code}}),
        ),
    );
    for (label, (s, resp), exp_cwd, exp_marker) in [
        ("A Explore", ra_exp, &expect_a, "marker-A"),
        ("B Explore", rb_exp, &expect_b, "marker-B"),
        ("A Exec", ra_exec, &expect_a, "marker-A"),
        ("B Exec", rb_exec, &expect_b, "marker-B"),
    ] {
        assert_eq!(s, StatusCode::OK, "{label}");
        assert_eq!(resp["result"]["isError"], false, "{label}: {resp}");
        let out = cell_json(&resp);
        assert_eq!(out["cwd"], *exp_cwd, "{label}: {out}");
        assert_eq!(out["marker"], exp_marker, "{label}: {out}");
    }

    // 2. Exec nested tools.read() and tools.info() (without explicit cwd) follow X-Reach-Cwd.
    let override_hdr = dir_exec_override.to_string_lossy().into_owned();
    let (s, exec_override) = call_mcp_cwd(
        &app,
        "/mcp",
        Some(&tok_a),
        &[&override_hdr],
        "tools/call",
        json!({"name": "Exec", "arguments": {"code": code}}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(exec_override["result"]["isError"], false, "{exec_override}");
    let out = cell_json(&exec_override);
    assert_eq!(out["cwd"], expect_override);
    assert_eq!(out["marker"], "marker-OVERRIDE");
}
