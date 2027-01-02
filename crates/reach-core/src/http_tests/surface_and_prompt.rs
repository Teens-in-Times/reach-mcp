use super::*;

#[tokio::test]
async fn default_cwd_preference_matches_initialize_info_and_relative_read() {
    let base = tempfile::tempdir().unwrap();
    let root_a = base.path().join("root-a");
    let root_b = base.path().join("root-b");
    let sub_b = root_b.join("sub");
    let protected_b = root_b.join("secret-protected-dir");
    let outside = base.path().join("outside-default-dir");
    std::fs::create_dir_all(&root_a).unwrap();
    std::fs::create_dir_all(&sub_b).unwrap();
    std::fs::create_dir_all(&protected_b).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(root_a.join("marker.txt"), "from-a").unwrap();
    std::fs::write(root_b.join("marker.txt"), "from-b").unwrap();
    std::fs::write(sub_b.join("marker.txt"), "from-sub-b").unwrap();
    std::fs::write(outside.join("marker.txt"), "from-outside").unwrap();

    async fn check_case(
        base: &std::path::Path,
        default_cwd: std::path::PathBuf,
        protected: Vec<std::path::PathBuf>,
        roots: Vec<std::path::PathBuf>,
        expected_cwd: &std::path::Path,
        expected_marker: &str,
        must_not_leak: Option<&std::path::Path>,
    ) {
        let case_dir = tempfile::tempdir_in(base).unwrap();
        let auth = case_dir.path().join("credentials.json");
        let mut store = Store::default();
        let (cred_id, token) = store
            .issue("agent", "Agent", vec!["*".into()], Some(600))
            .unwrap();
        store.credentials.get_mut(&cred_id).unwrap().roots = roots;
        store.save(&auth).unwrap();

        let config = Config {
            listen: "127.0.0.1:1".parse().unwrap(),
            default_cwd,
            shell: Default::default(),
            mode: Default::default(),
            tool_surface: Default::default(),
            host_label: None,
            allowed_hosts: vec![],
            protected_paths: protected,
            admin_listen: None,
            advanced: crate::config::AdvancedConfig {
                requests_per_minute: 240,
                durability: Default::default(),
                protect_sensitive_paths: true,
                ..crate::config::AdvancedConfig::default()
            },
            home_dir: (case_dir.path().join("state")).clone(),
            config_file: Default::default(),
            auth_file: auth,
            state_dir: case_dir.path().join("state"),
            tickets_file: (case_dir.path().join("state")).join("login-tickets.json"),
        };
        let hand = Hand::open(config).unwrap();
        let app = crate::http::router(hand, CancellationToken::new());

        let init_req = Request::builder()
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
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "test", "version": "1.0"}
                    }
                })
                .to_string(),
            ))
            .unwrap();
        let init_res = app.clone().oneshot(init_req).await.unwrap();
        assert_eq!(init_res.status(), StatusCode::OK);
        let init_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(init_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let cleaned_expected = crate::policy::clean_path(expected_cwd);
        let expected_str = cleaned_expected.to_string_lossy().into_owned();
        let expected_display = crate::catalog::format_display_cwd(
            &cleaned_expected,
            crate::code_mode::DISPLAY_CWD_MAX_BYTES,
        );
        let instructions = init_body["result"]["instructions"].as_str().unwrap_or("");
        assert!(
            instructions.contains(&format!("cwd={expected_display}")),
            "expected default cwd={expected_display} in instructions: {instructions}"
        );
        if let Some(secret_dir) = must_not_leak {
            let cleaned_secret = crate::policy::clean_path(secret_dir);
            let secret_str = cleaned_secret.to_string_lossy().into_owned();
            let secret_display = crate::catalog::format_display_cwd(
                &cleaned_secret,
                crate::code_mode::DISPLAY_CWD_MAX_BYTES,
            );
            assert!(
                !instructions.contains(&secret_str) && !instructions.contains(&secret_display),
                "initialize instructions leaked forbidden default_cwd {secret_str}: {instructions}"
            );
        }

        // Verify Explore line-1 env anchor uses effective_default_cwd and never leaks forbidden paths.
        let list_req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", "127.0.0.1")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(Body::from(
                json!({ "jsonrpc": "2.0", "id": 99, "method": "tools/list", "params": {} })
                    .to_string(),
            ))
            .unwrap();
        let list_res = app.clone().oneshot(list_req).await.unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);
        let list_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(list_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let explore_desc = list_body["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "Explore")
            .unwrap()["description"]
            .as_str()
            .unwrap();
        let explore_line1 = explore_desc.lines().next().unwrap_or("");
        assert!(
            explore_line1.starts_with("Read-only. Env (local Code Mode): ")
                && explore_line1.contains(&format!("cwd={expected_display}")),
            "expected Explore line-1 env anchor with cwd={expected_display}, got: {explore_line1}"
        );
        if let Some(secret_dir) = must_not_leak {
            let cleaned_secret = crate::policy::clean_path(secret_dir);
            let secret_str = cleaned_secret.to_string_lossy().into_owned();
            let secret_display = crate::catalog::format_display_cwd(
                &cleaned_secret,
                crate::code_mode::DISPLAY_CWD_MAX_BYTES,
            );
            assert!(
                !explore_desc.contains(&secret_str) && !explore_desc.contains(&secret_display),
                "Explore description leaked forbidden default_cwd {secret_str}: {explore_desc}"
            );
        }

        let call_req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", "127.0.0.1")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "Explore",
                        "arguments": {
                            "code": "const info = await tools.info({}); const r = await tools.read({ path: 'marker.txt' }); text(JSON.stringify({ default_cwd: info.default_cwd, text: r.text }));"
                        }
                    }
                })
                .to_string(),
            ))
            .unwrap();
        let call_res = app.oneshot(call_req).await.unwrap();
        assert_eq!(call_res.status(), StatusCode::OK);
        let call_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(call_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_ne!(call_body["result"]["isError"], true, "{call_body}");
        let raw_text = call_body["result"]["content"][0]["text"]
            .as_str()
            .expect("Explore content text");
        let payload = raw_text
            .split_once("Output:\n")
            .map(|(_, body)| body)
            .unwrap_or(raw_text)
            .trim();
        let value: Value = serde_json::from_str(payload).expect("Explore JSON payload");
        assert_eq!(value["default_cwd"], expected_str);
        assert!(
            value["text"]
                .as_str()
                .unwrap_or("")
                .contains(expected_marker),
            "expected {expected_marker} in {:?}",
            value["text"]
        );
        if let Some(secret_dir) = must_not_leak {
            let secret_str = crate::policy::clean_path(secret_dir)
                .to_string_lossy()
                .into_owned();
            assert!(
                !raw_text.contains(&secret_str),
                "Info response leaked forbidden default_cwd {secret_str}: {raw_text}"
            );
        }
    }

    // 1a. default_cwd matches 2nd root -> initialize, Info, and relative read all use root_b.
    check_case(
        base.path(),
        root_b.clone(),
        vec![],
        vec![root_a.clone(), root_b.clone()],
        &root_b,
        "from-b",
        None,
    )
    .await;

    // 1b. default_cwd is a subdirectory of 2nd root -> all three use sub_b.
    check_case(
        base.path(),
        sub_b.clone(),
        vec![],
        vec![root_a.clone(), root_b.clone()],
        &sub_b,
        "from-sub-b",
        None,
    )
    .await;

    // 2. default_cwd outside credential roots -> fall back to roots[0] without leaking outside path.
    check_case(
        base.path(),
        outside.clone(),
        vec![],
        vec![root_a.clone(), root_b.clone()],
        &root_a,
        "from-a",
        Some(&outside),
    )
    .await;

    // 3. default_cwd inside root_b but denied by protected_paths -> fall back to roots[0] without leaking.
    check_case(
        base.path(),
        protected_b.clone(),
        vec![protected_b.clone()],
        vec![root_a.clone(), root_b.clone()],
        &root_a,
        "from-a",
        Some(&protected_b),
    )
    .await;

    // 4. Empty principal.roots -> use config.default_cwd directly.
    check_case(
        base.path(),
        outside.clone(),
        vec![],
        vec![],
        &outside,
        "from-outside",
        None,
    )
    .await;
}

#[tokio::test]
async fn http_per_client_prompt_mode_routing_precedence_and_validation() {
    let dir = tempfile::tempdir().unwrap();
    let auth = dir.path().join("credentials.json");
    let mut store = Store::default();
    let (_, tok_auto) = store
        .issue("claude", "Claude", vec!["*".into()], Some(600))
        .unwrap();
    let (remote_id, tok_remote) = store
        .issue("antigravity", "Antigravity", vec!["*".into()], Some(600))
        .unwrap();
    store.credentials.get_mut(&remote_id).unwrap().mode = Some(crate::PromptMode::Remote);
    store.save(&auth).unwrap();

    let config = Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        default_cwd: dir.path().to_path_buf(),
        shell: Default::default(),
        mode: crate::types::PromptMode::Code,
        tool_surface: Default::default(),
        host_label: Some("lab-win".into()),
        allowed_hosts: vec![],
        protected_paths: vec![],
        admin_listen: None,
        advanced: crate::config::AdvancedConfig {
            requests_per_minute: 240,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..crate::config::AdvancedConfig::default()
        },
        home_dir: (dir.path().join("state")).clone(),
        config_file: Default::default(),
        auth_file: auth,
        state_dir: dir.path().join("state"),
        tickets_file: (dir.path().join("state")).join("login-tickets.json"),
    };
    let hand = Hand::open(config).unwrap();
    let app = crate::http::router(hand, CancellationToken::new());

    async fn call_mcp(
        app: &Router,
        uri: &str,
        token: Option<&str>,
        mode_header: Option<&str>,
        method: &str,
        params: Value,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method("POST")
            .uri(uri)
            .header("host", "127.0.0.1")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        if let Some(m) = mode_header {
            req = req.header("x-reach-mode", m);
        }
        let res = app
            .clone()
            .oneshot(
                req.body(Body::from(
                    json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
                        .to_string(),
                ))
                .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    let init_params = json!({
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1.0"}
    });

    // 1. Default (Auto, no SSH) -> Code Mode; X-Reach-Mode: remote on same process -> Remote Mode.
    let (s, code_init) = call_mcp(
        &app,
        "/mcp",
        Some(&tok_auto),
        None,
        "initialize",
        init_params.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let code_instr = code_init["result"]["instructions"].as_str().unwrap();
    assert!(code_instr.contains("Code Mode"), "{code_instr}");
    assert!(
        !code_instr.contains("NOT the client machine"),
        "{code_instr}"
    );

    let (s, remote_init) = call_mcp(
        &app,
        "/mcp",
        Some(&tok_auto),
        Some("remote"),
        "initialize",
        init_params.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let remote_instr = remote_init["result"]["instructions"].as_str().unwrap();
    assert!(
        remote_instr.contains("remote host `lab-win`, NOT the client machine"),
        "{remote_instr}"
    );

    // 2. tools/list Explore line-1 env anchor differs per client mode on the same server.
    let (s, code_list) = call_mcp(
        &app,
        "/mcp",
        Some(&tok_auto),
        Some("code"),
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let code_explore = code_list["result"]["tools"][0]["description"]
        .as_str()
        .unwrap();
    assert!(
        code_explore.starts_with("Read-only. Env (local Code Mode): "),
        "{code_explore}"
    );

    let (s, remote_list) = call_mcp(
        &app,
        "/mcp?mode=remote",
        Some(&tok_auto),
        None,
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let remote_explore = remote_list["result"]["tools"][0]["description"]
        .as_str()
        .unwrap();
    assert!(
        remote_explore.starts_with("Read-only. Env (remote host `lab-win`, NOT client): "),
        "{remote_explore}"
    );

    // 3. Precedence: Header (`local` alias -> code) overrides query (`?mode=remote`) and credential mode (`remote`).
    let (s, cred_remote_init) = call_mcp(
        &app,
        "/mcp",
        Some(&tok_remote),
        None,
        "initialize",
        init_params.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        cred_remote_init["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("remote host `lab-win`, NOT the client machine")
    );
    let (s, override_list) = call_mcp(
        &app,
        "/mcp?mode=remote",
        Some(&tok_remote),
        Some("code"),
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        override_list["result"]["tools"][0]["description"]
            .as_str()
            .unwrap()
            .starts_with("Read-only. Env (local Code Mode): ")
    );

    // 4. tools.info() reflects effective prompt_mode & host_label.
    let (s, info_res) = call_mcp(
        &app,
        "/mcp?mode=remote",
        Some(&tok_auto),
        None,
        "tools/call",
        json!({
            "name": "Explore",
            "arguments": {"code": "const i = await tools.info({}); text(JSON.stringify({ prompt_mode: i.prompt_mode, host_label: i.host_label, path_mode: i.path_mode }));"}
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let info_txt = info_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        info_txt.contains("\"prompt_mode\":\"remote\""),
        "{info_txt}"
    );
    assert!(
        info_txt.contains("\"host_label\":\"lab-win\""),
        "{info_txt}"
    );
    assert!(info_txt.contains("\"path_mode\":\"allow\""), "{info_txt}");

    // 5. Invalid mode returns 400 AFTER auth, while unauth with invalid mode returns 401.
    let (s, _) = call_mcp(&app, "/mcp?mode=bogus", None, None, "tools/list", json!({})).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call_mcp(
        &app,
        "/mcp?mode=bogus",
        Some(&tok_auto),
        None,
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call_mcp(
        &app,
        "/mcp",
        Some(&tok_auto),
        Some("injected-prompt"),
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_tool_surface_precedence_isolation_and_readonly_sandbox_enforcement() {
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("workspace");
    let state_dir = dir.path().join("state");
    let auth_file = dir.path().join("credentials.json");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&state_dir).unwrap();
    let sample_file = workspace.join("hello.txt");
    std::fs::write(&sample_file, "hello unified\n").unwrap();

    let mut store = Store::default();
    let (_split_id, tok_split) = store
        .issue("client-split", "Split", vec!["*".into()], None)
        .unwrap();
    let (unified_id, tok_unified) = store
        .issue("client-unified", "Unified", vec!["*".into()], None)
        .unwrap();
    store.credentials.get_mut(&unified_id).unwrap().surface = Some(crate::ToolSurface::Unified);
    let (ro_id, tok_ro_unified) = store
        .issue("client-ro", "ReadOnly", vec!["read".into()], None)
        .unwrap();
    store.credentials.get_mut(&ro_id).unwrap().surface = Some(crate::ToolSurface::Unified);
    store.save(&auth_file).unwrap();

    let config = Config {
        listen: "127.0.0.1:42373".parse().unwrap(),
        default_cwd: workspace.clone(),
        shell: crate::ShellKind::Auto,
        mode: crate::types::PromptMode::Code,
        tool_surface: crate::ToolSurface::Split,
        host_label: Some("lab-box".into()),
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
    let hand = Hand::open(config).unwrap();
    let app = crate::http::router(hand, CancellationToken::new());

    async fn call_mcp_surface(
        app: &axum::Router,
        uri: &str,
        token: Option<&str>,
        surface_headers: &[&str],
        method: &str,
        params: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(axum::http::header::HOST, "127.0.0.1:42373")
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .header(
                axum::http::header::ACCEPT,
                "application/json, text/event-stream",
            );
        if let Some(tok) = token {
            req = req.header(axum::http::header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        for h in surface_headers {
            req = req.header("x-reach-surface", *h);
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
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    let tool_names = |resp: &serde_json::Value| -> Vec<String> {
        resp["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect()
    };

    // 1. Same-process per-credential isolation: split sees 5 tools, unified sees 4 tools.
    let (s, list_split) =
        call_mcp_surface(&app, "/mcp", Some(&tok_split), &[], "tools/list", json!({})).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        tool_names(&list_split),
        vec!["Explore", "Exec", "Wait", "Cancel"]
    );

    let (s, list_unified) = call_mcp_surface(
        &app,
        "/mcp",
        Some(&tok_unified),
        &[],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(tool_names(&list_unified), vec!["Exec", "Wait", "Cancel"]);

    // 2. 3-tier precedence: X-Reach-Surface > ?surface= > Credential.surface > Config.tool_surface.
    // Query overrides default split -> unified.
    let (s, q_unified) = call_mcp_surface(
        &app,
        "/mcp?surface=unified",
        Some(&tok_split),
        &[],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(tool_names(&q_unified), vec!["Exec", "Wait", "Cancel"]);

    // Header (`split`) overrides query (`unified`) and credential (`unified`).
    let (s, h_split) = call_mcp_surface(
        &app,
        "/mcp?surface=unified",
        Some(&tok_unified),
        &["split"],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        tool_names(&h_split),
        vec!["Explore", "Exec", "Wait", "Cancel"]
    );

    // Legacy header `inherit` is rejected in v4 (400 Bad Request).
    let (s, _) = call_mcp_surface(
        &app,
        "/mcp",
        Some(&tok_unified),
        &["inherit"],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // 3. Invalid & duplicate headers/query return 400 after auth (401 before auth).
    let (s, _) = call_mcp_surface(
        &app,
        "/mcp?surface=bogus",
        None,
        &[],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call_mcp_surface(
        &app,
        "/mcp?surface=bogus",
        Some(&tok_split),
        &[],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call_mcp_surface(
        &app,
        "/mcp",
        Some(&tok_split),
        &["bogus"],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call_mcp_surface(
        &app,
        "/mcp",
        Some(&tok_split),
        &["split", "unified"],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call_mcp_surface(
        &app,
        "/mcp?surface=split&surface=unified",
        Some(&tok_split),
        &[],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // 4. Unified rejects calling `Explore`.
    let (s, explore_err) = call_mcp_surface(
        &app,
        "/mcp",
        Some(&tok_unified),
        &[],
        "tools/call",
        json!({"name": "Explore", "arguments": {"code": "return 1;"}}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        explore_err.get("error").is_some(),
        "Unified Explore call must fail with JSON-RPC error: {explore_err}"
    );

    // 5. Unified `*` Exec runs both read + shell and reports `tool_surface: "unified"` in tools.info().
    let (s, exec_res) = call_mcp_surface(
        &app,
        "/mcp",
        Some(&tok_unified),
        &[],
        "tools/call",
        json!({
            "name": "Exec",
            "arguments": {
                "code": "const f = await tools.read({path: 'hello.txt', raw: true}); const sh = await tools.sh({command: 'echo ok-shell'}); const i = await tools.info({}); return {text: f.text.trim(), sh: sh.stdout.trim(), surface: i.tool_surface};"
            }
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let exec_txt = exec_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(exec_txt.contains("hello unified"), "{exec_txt}");
    assert!(exec_txt.contains("ok-shell"), "{exec_txt}");
    assert!(
        exec_txt.contains("\"surface\":\"unified\"")
            || exec_txt.contains("\"surface\": \"unified\""),
        "{exec_txt}"
    );

    // Also verify per-request header override propagates to tools.info() on a split credential.
    let (s, req_override_res) = call_mcp_surface(
        &app,
        "/mcp",
        Some(&tok_split),
        &["unified"],
        "tools/call",
        json!({
            "name": "Exec",
            "arguments": {
                "code": "const i = await tools.info({}); text(JSON.stringify({ tool_surface: i.tool_surface }));"
            }
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let override_txt = req_override_res["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(
        override_txt.contains("\"tool_surface\":\"unified\""),
        "{override_txt}"
    );

    // 6. Read-only credential in Unified: Exec has readOnlyHint=true, allows read, rejects shell/write.
    let (s, ro_list) = call_mcp_surface(
        &app,
        "/mcp",
        Some(&tok_ro_unified),
        &[],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(tool_names(&ro_list), vec!["Exec", "Wait", "Cancel"]);
    assert_eq!(
        ro_list["result"]["tools"][0]["annotations"]["readOnlyHint"],
        json!(true)
    );

    let (s, ro_read) = call_mcp_surface(
        &app,
        "/mcp",
        Some(&tok_ro_unified),
        &[],
        "tools/call",
        json!({
            "name": "Exec",
            "arguments": {"code": "const f = await tools.read({path: 'hello.txt', raw: true}); return f.text.trim();"}
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_ne!(ro_read["result"]["isError"], json!(true), "{ro_read}");
    assert!(
        ro_read["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("hello unified"),
        "{ro_read}"
    );

    let (s, ro_shell) = call_mcp_surface(
        &app,
        "/mcp",
        Some(&tok_ro_unified),
        &[],
        "tools/call",
        json!({
            "name": "Exec",
            "arguments": {"code": "return await tools.sh({command: 'echo forbidden'});"}
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(ro_shell["result"]["isError"], json!(true), "{ro_shell}");
    let ro_shell_txt = ro_shell["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        ro_shell_txt.contains("read-only cell under current scopes"),
        "{ro_shell_txt}"
    );
    assert!(
        !ro_shell_txt.contains("Explore") && !ro_shell_txt.contains("use the Exec tool"),
        "Unified read-only error must not leak Explore/Exec advice: {ro_shell_txt}"
    );
}
