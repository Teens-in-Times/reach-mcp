use super::*;

#[tokio::test]
async fn stateless_discovery_five_tool_surface_annotations_and_scope_enforcement() {
    let f = fixture(240);
    let mut store = Store::load(&f.auth).unwrap();
    let (_, code_full) = store
        .issue("cm", "CM", vec!["*".into()], Some(600))
        .unwrap();
    let (_, write_only) = store
        .issue("wo", "WO", vec!["write".into()], Some(600))
        .unwrap();
    store.save(&f.auth).unwrap();

    let (status, _, headers) = rpc(&f, None, "tools/list", json!({})).await;
    assert_eq!(status, 401);
    assert!(headers.contains_key("www-authenticate"));

    let (status, body, headers) = rpc(
        &f,
        Some(&code_full),
        "initialize",
        json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}),
    )
    .await;
    assert_eq!(status, 200);
    assert!(!headers.contains_key("Mcp-Session-Id"));
    let instr = body["result"]["instructions"].as_str().unwrap();
    assert!(
        instr.contains("Code Mode") && instr.contains("cwd="),
        "{instr}"
    );

    // Full scope exposes ONLY the 4-tool Code Mode surface with exact readOnlyHint annotations.
    let (_, listed, _) = rpc(&f, Some(&code_full), "tools/list", json!({})).await;
    let tools_arr = listed["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools_arr
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names, vec!["Explore", "Exec", "Wait", "Cancel"]);
    let by_name = |name: &str| tools_arr.iter().find(|t| t["name"] == name).unwrap();
    assert_eq!(by_name("Explore")["annotations"]["readOnlyHint"], true);
    assert_eq!(by_name("Explore")["annotations"]["destructiveHint"], false);
    assert_eq!(by_name("Exec")["annotations"]["readOnlyHint"], false);
    assert_eq!(by_name("Exec")["annotations"]["destructiveHint"], true);
    assert_eq!(by_name("Wait")["annotations"]["readOnlyHint"], true);
    assert_eq!(by_name("Wait")["annotations"]["destructiveHint"], false);
    assert_eq!(by_name("Cancel")["annotations"]["readOnlyHint"], false);
    assert_eq!(by_name("Cancel")["annotations"]["destructiveHint"], true);

    // Read-only scope omits Exec and Tasks.
    let (_, ro_listed, _) = rpc(&f, Some(&f.read), "tools/list", json!({})).await;
    let ro_names: Vec<&str> = ro_listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(ro_names, vec!["Explore", "Wait", "Cancel"]);

    // Write-only scope exposes Explore, Exec, Wait, Cancel (omits Tasks).
    let (_, wo_listed, _) = rpc(&f, Some(&write_only), "tools/list", json!({})).await;
    let wo_names: Vec<&str> = wo_listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(wo_names, vec!["Explore", "Exec", "Wait", "Cancel"]);

    // Legacy Native tool names are ALWAYS rejected even for full-scope credentials.
    for native in [
        "Read", "Write", "Edit", "Shell", "Poll", "Glob", "Grep", "Info",
    ] {
        let rejected = tool(&f, &code_full, native, json!({})).await;
        assert_eq!(
            rejected["error"]["code"], -32602,
            "Native tool {native} must be rejected: {rejected}"
        );
    }

    // Code Mode Explore can run tools.info
    let info = tool(
        &f,
        &code_full,
        "Explore",
        json!({"code":"const i = await tools.info(); text(i.principal);"}),
    )
    .await;
    assert_eq!(info["result"]["isError"], false, "{info}");
    assert!(
        info["result"].get("structuredContent").is_none(),
        "must not emit structuredContent without outputSchema: {info}"
    );
    let info_text = result_text(&info);
    assert!(
        info_text.starts_with("Script succeeded\nWall time ")
            && info_text.contains("\nOutput:\ncm"),
        "{info_text}"
    );

    // Read-only credential cannot call Exec, Tasks, or Shell
    let bypass_exec = tool(&f, &f.read, "Exec", json!({"code":"text(1)"})).await;
    assert!(bypass_exec["error"].is_object());
    let bypass_tasks = tool(&f, &f.read, "Tasks", json!({})).await;
    assert!(bypass_tasks["error"].is_object());
    let bypass_shell = tool(&f, &f.read, "Shell", json!({"command":"throw 'bypass'"})).await;
    assert!(bypass_shell["error"].is_object());

    // Inside Explore, tools.shell is undefined
    let no_shell = tool(
        &f,
        &f.read,
        "Explore",
        json!({"code":"await tools.sh({command:'must never run'});"}),
    )
    .await;
    assert_eq!(no_shell["result"]["isError"], true);
    assert!(
        !std::fs::read_to_string(f.root.path().join(".reach_home/state/audit.jsonl"))
            .unwrap()
            .contains("must never run")
    );
}

#[tokio::test]
async fn wait_rejects_terminate_and_cancel_handles_cells_and_tasks() {
    let f = fixture(240);
    std::fs::write(
        f.root.path().join("broken.rs"),
        "fn main() {\n    let x = bad;\n}\n",
    )
    .unwrap();

    // 1. Start a yielded cell via Exec.
    let started = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": "text('step1'); yield_control(); await new Promise(r => setTimeout(r, 15000)); text('step2');",
            "yield_time_ms": 5000
        }),
    )
    .await;
    assert_eq!(started["result"]["isError"], false, "{started}");
    assert!(
        started["result"].get("structuredContent").is_none(),
        "{started}"
    );
    let cell_id = yielded_cell_id(&started);
    assert!(result_text(&started).contains("step1"), "{started}");

    // 2. Wait MUST reject `terminate` as an unknown field.
    let bad_wait = tool(
        &f,
        &f.a,
        "Wait",
        json!({"cell_id": cell_id, "terminate": true}),
    )
    .await;
    assert_eq!(bad_wait["result"]["isError"], true, "{bad_wait}");
    assert!(
        bad_wait["result"].get("structuredContent").is_none(),
        "{bad_wait}"
    );
    assert!(
        result_text(&bad_wait).contains("[Error: invalid_arguments]"),
        "{bad_wait}"
    );

    // 3. Wait read-only observe works without terminating.
    let waited = tool(&f, &f.a, "Wait", json!({"id": cell_id, "wait_ms": 80})).await;
    assert_eq!(waited["result"]["isError"], false, "{waited}");
    assert!(
        waited["result"].get("structuredContent").is_none(),
        "{waited}"
    );
    assert!(
        result_text(&waited).contains(&format!("Script running with id {cell_id}")),
        "{waited}"
    );

    // 4. Cancel requires non-empty `id`.
    let cancel_neither = tool(&f, &f.a, "Cancel", json!({})).await;
    assert_eq!(
        cancel_neither["result"]["isError"], true,
        "{cancel_neither}"
    );
    assert!(
        result_text(&cancel_neither).contains("[Error: invalid_arguments]"),
        "{cancel_neither}"
    );

    // 5. Cross-principal Cancel({ id }) is denied with not_found.
    let other_cancel = tool(&f, &f.b, "Cancel", json!({"id": cell_id})).await;
    assert_eq!(other_cancel["result"]["isError"], true, "{other_cancel}");
    assert!(
        result_text(&other_cancel).contains("[Error: not_found]"),
        "{other_cancel}"
    );

    // 6. Owner Cancel({ id }) terminates the cell cleanly.
    let cancelled_cell = tool(&f, &f.a, "Cancel", json!({"id": cell_id})).await;
    assert_eq!(
        cancelled_cell["result"]["isError"], false,
        "{cancelled_cell}"
    );
    assert!(
        result_text(&cancelled_cell).starts_with("Script terminated\n"),
        "{cancelled_cell}"
    );

    // 7. Run a failing `sh` command inside Exec to verify auto-attached error_context.
    #[cfg(windows)]
    let fail_cmd = "Write-Error '--> broken.rs:2:13: not found'; exit 1";
    #[cfg(not(windows))]
    let fail_cmd = "echo '--> broken.rs:2:13: not found' >&2; exit 1";
    let run_fail = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": format!(
                "const r = await tools.sh({{ command: {} }}); text(JSON.stringify({{ exit_code: r.exit_code, ctx: r.error_context }}));",
                serde_json::to_string(fail_cmd).unwrap()
            )
        }),
    )
    .await;
    assert_eq!(run_fail["result"]["isError"], false, "{run_fail}");
    let fail_v = cell_json(&run_fail);
    assert_eq!(fail_v["exit_code"], 1);
    assert!(
        fail_v["ctx"][0]["snippet"]
            .as_str()
            .unwrap()
            .contains("let x = bad;")
    );

    // 8. Start a persistent proc and cancel it via outer Cancel({ id: p_* }).
    #[cfg(windows)]
    let sleep_cmd = "Start-Sleep -Seconds 30";
    #[cfg(not(windows))]
    let sleep_cmd = "sleep 30";
    let bg = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": format!(
                "const r = await tools.proc_open({{ command: {}, pty: false }}); text(JSON.stringify({{ id: r.id }}));",
                serde_json::to_string(sleep_cmd).unwrap()
            )
        }),
    )
    .await;
    assert_eq!(bg["result"]["isError"], false, "{bg}");
    let bg_pid = cell_json(&bg)["id"].as_str().unwrap().to_string();

    // Wait({}) lists owned persistent proc.
    let listed = tool(&f, &f.a, "Wait", json!({})).await;
    assert_eq!(listed["result"]["isError"], false, "{listed}");
    assert!(result_text(&listed).contains(&bg_pid), "{listed}");

    // Read-only credential cannot cancel procs (PermissionDenied).
    let ro_cancel = tool(&f, &f.read, "Cancel", json!({"id": bg_pid})).await;
    assert_eq!(ro_cancel["result"]["isError"], true, "{ro_cancel}");
    assert!(
        result_text(&ro_cancel).contains("[Error: permission_denied]"),
        "{ro_cancel}"
    );

    // Other principal cannot cancel `a`'s proc (NotFound).
    let b_cancel = tool(&f, &f.b, "Cancel", json!({"id": bg_pid})).await;
    assert_eq!(b_cancel["result"]["isError"], true, "{b_cancel}");
    assert!(
        result_text(&b_cancel).contains("[Error: not_found]"),
        "{b_cancel}"
    );

    // Owner cancels the running proc cleanly.
    let a_cancel = tool(&f, &f.a, "Cancel", json!({"id": bg_pid})).await;
    assert_eq!(a_cancel["result"]["isError"], false, "{a_cancel}");
    assert!(
        a_cancel["result"].get("structuredContent").is_none(),
        "{a_cancel}"
    );
    assert!(result_text(&a_cancel).contains(&bg_pid), "{a_cancel}");
}

#[tokio::test]
async fn ownership_retry_rotation_and_revocation_use_authenticated_identity() {
    let f = fixture(240);
    let created = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"const r = await tools.write({ path: "sample", content: "hello" }); text(JSON.stringify({ id: r.id }));"#
        }),
    )
    .await;
    assert_eq!(created["result"]["isError"], false, "{created}");
    let id = cell_json(&created)["id"].clone();
    assert!(id.is_string());

    // Principal b cannot retry principal a's operation_id or inspect a's recovery record.
    let retry = tool(
        &f,
        &f.b,
        "Exec",
        json!({
            "code": format!(
                r#"await tools.write({{ path: "sample", content: "hello", operation_id: {} }});"#,
                serde_json::to_string(id.as_str().unwrap()).unwrap()
            )
        }),
    )
    .await;
    assert_eq!(retry["result"]["isError"], true);
    let list = tool(&f, &f.b, "Wait", json!({})).await;
    assert_eq!(list["result"]["isError"], false, "{list}");

    let mut store = Store::load(&f.auth).unwrap();
    let (key, new) = store
        .issue(
            "a",
            "rotated",
            vec!["read".into(), "write".into()],
            Some(600),
        )
        .unwrap();
    let old = store
        .credentials
        .iter()
        .find(|(_, c)| c.principal == "a" && c.label == "A")
        .unwrap()
        .0
        .clone();
    store.credentials.get_mut(&old).unwrap().revoked = true;
    store.save(&f.auth).unwrap();
    let (status, _, _) = rpc(&f, Some(&f.a), "tools/list", json!({})).await;
    assert_eq!(status, 401);
    let owned = tool(
        &f,
        &new,
        "Exec",
        json!({
            "code": format!(
                r#"const r = await tools.recover({{ id: {} }}); text(JSON.stringify({{ id: r.source_task_id }}));"#,
                serde_json::to_string(id.as_str().unwrap()).unwrap()
            )
        }),
    )
    .await;
    assert_eq!(owned["result"]["isError"], false, "{owned}");
    assert_eq!(cell_json(&owned)["id"], id);
    store.credentials.get_mut(&key).unwrap().expires_at = Some(crate::auth::now());
    store.save(&f.auth).unwrap();
    let (status, _, _) = rpc(&f, Some(&new), "tools/list", json!({})).await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn origin_host_rate_and_native_image_contract() {
    use base64::Engine;
    let f = fixture(240);
    for (host, origin) in [
        ("evil.example", None),
        ("127.0.0.1", Some("https://evil.example")),
    ] {
        let mut req = Request::builder()
            .uri("/health")
            .header("host", host)
            .header("authorization", format!("Bearer {}", f.a));
        if let Some(o) = origin {
            req = req.header("origin", o);
        }
        assert_eq!(
            f.app
                .clone()
                .oneshot(req.body(Body::empty()).unwrap())
                .await
                .unwrap()
                .status(),
            403
        );
    }
    let png = base64::engine::general_purpose::STANDARD
        .decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jK0YAAAAASUVORK5CYII=")
        .unwrap();
    std::fs::write(f.root.path().join("pixel.png"), png).unwrap();
    let image = tool(
        &f,
        &f.a,
        "Explore",
        json!({"code": r#"const im = await tools.read({ path: "pixel.png" }); image(im);"#}),
    )
    .await;
    assert_eq!(image["result"]["isError"], false, "{image}");
    assert_eq!(image["result"]["content"][1]["type"], "image");
    assert_eq!(image["result"]["content"][1]["mimeType"], "image/png");
    assert!(
        image["result"].get("structuredContent").is_none(),
        "image response must not emit structuredContent: {image}"
    );
    let f = fixture(1);
    assert_eq!(rpc(&f, Some(&f.a), "tools/list", json!({})).await.0, 200);
    assert_eq!(rpc(&f, Some(&f.a), "tools/list", json!({})).await.0, 429);
}

#[tokio::test]
async fn bearer_auth_scheme_is_case_insensitive() {
    let f = fixture(240);
    let request = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("authorization", format!("bearer {}", f.a))
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}).to_string(),
        ))
        .unwrap();
    let response = f.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["result"]["tools"].as_array().unwrap().len(), 4);
}

#[cfg(windows)]
#[tokio::test]
async fn terminal_ownership_is_enforced_over_http() {
    let f = fixture(240);
    let opened = tool(
        &f,
        &f.a,
        "Exec",
        json!({"code": "const t = await tools.proc_open({ pty: true }); text(JSON.stringify({ id: t.id }));"}),
    )
    .await;
    assert_eq!(opened["result"]["isError"], false, "{opened}");
    let id = cell_json(&opened)["id"].as_str().unwrap().to_string();
    let check_b = tool(
        &f,
        &f.b,
        "Exec",
        json!({
            "code": format!(r#"
                const id = {id_json};
                const codes = [];
                for (const fn of [
                    () => tools.proc_read({{ id }}),
                    () => tools.proc_send({{ id, key: "enter" }}),
                    () => tools.proc_send({{ id, resize: {{ rows: 30, cols: 100 }} }}),
                    () => tools.proc_read({{ id }}),
                ]) {{
                    try {{ await fn(); codes.push("ok"); }} catch (e) {{ codes.push(e.code || "err"); }}
                }}
                text(JSON.stringify({{ codes, count: 0 }}));
            "#, id_json = serde_json::to_string(&id).unwrap())
        }),
    )
    .await;
    assert_eq!(check_b["result"]["isError"], false, "{check_b}");
    let res = cell_json(&check_b);
    assert_eq!(
        res["codes"],
        json!(["not_found", "not_found", "not_found", "not_found"])
    );
    assert_eq!(res["count"], 0);
    let closed = tool(
        &f,
        &f.a,
        "Exec",
        json!({"code": format!("await tools.proc_read({{ id: {} }}); text('ok');", serde_json::to_string(&id).unwrap())}),
    )
    .await;
    assert_eq!(closed["result"]["isError"], false);
}

#[tokio::test]
async fn recovery_inspection_restore_guards_and_retry_ownership_work_over_http() {
    let f = fixture(240);
    let created = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"const r = await tools.write({ path: "recover.txt", content: "original\r\n" }); text(JSON.stringify({ id: r.id }));"#
        }),
    )
    .await;
    assert_eq!(created["result"]["isError"], false, "{created}");
    let id = cell_json(&created)["id"].as_str().unwrap().to_string();

    // Principal `b` cannot inspect `a`'s task.
    let hidden = tool(
        &f,
        &f.b,
        "Exec",
        json!({
            "code": format!(
                r#"try {{ await tools.recover({{ id: {} }}); text(JSON.stringify({{ code: "ok" }})); }} catch (e) {{ text(JSON.stringify({{ code: e.code }})); }}"#,
                serde_json::to_string(&id).unwrap()
            )
        }),
    )
    .await;
    assert_eq!(cell_json(&hidden)["code"], "not_found");

    // External modification triggers OCC drift conflict on restore:true.
    std::fs::write(f.root.path().join("recover.txt"), "drifted\r\n").unwrap();
    let drifted = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": format!(
                r#"try {{ await tools.recover({{ id: {}, restore: true }}); text(JSON.stringify({{ code: "ok" }})); }} catch (e) {{ text(JSON.stringify({{ code: e.code }})); }}"#,
                serde_json::to_string(&id).unwrap()
            )
        }),
    )
    .await;
    assert_eq!(cell_json(&drifted)["code"], "conflict", "{drifted}");
    std::fs::write(f.root.path().join("recover.txt"), "original\r\n").unwrap();

    // Principal `a` inspects, previews, restores, and retries idempotently.
    let flow = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": format!(r#"
                const id = {id_json};
                const inspected = await tools.recover({{ id }});
                const file = inspected.files[0];
                const preview = await tools.recover({{ id, restore: true, preview: true }});
                const restored = await tools.recover({{ id, restore: true }});
                const retry = await tools.recover({{ id, restore: true, operation_id: restored.id }});
                text(JSON.stringify({{
                    before_state: file.before.state,
                    matches_proposed: file.matches_proposed,
                    preview: preview.status === "preview",
                    restored_status: restored.status,
                    restore_id: restored.id,
                    retry_matches: retry.id === restored.id && retry.status === restored.status,
                }}));
            "#, id_json = serde_json::to_string(&id).unwrap())
        }),
    )
    .await;
    assert_eq!(flow["result"]["isError"], false, "{flow}");
    let out = cell_json(&flow);
    assert_eq!(out["before_state"], "absent");
    assert_eq!(out["matches_proposed"], true);
    assert_eq!(out["preview"], true);
    assert_eq!(out["restored_status"], "completed");
    assert_ne!(out["restore_id"].as_str().unwrap(), id);
    assert_eq!(out["retry_matches"], true);
    assert!(!f.root.path().join("recover.txt").exists());
}

#[tokio::test]
async fn stateless_mcp_sets_connection_close_only_for_http11_when_ssh_or_remote() {
    use axum::http::{Version, header};

    // 1. Local mode without SSH on HTTP/1.1 -> no Connection: close.
    let local = fixture(240);
    let (status, _, headers) = rpc(&local, Some(&local.a), "tools/list", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers.get(header::CONNECTION).is_none(),
        "local non-SSH HTTP/1.1 should not force Connection: close: {headers:?}"
    );

    // 2. Local server + X-Reach-Mode: remote on HTTP/1.1 -> Connection: close.
    let req_remote_h1 = Request::builder()
        .method("POST")
        .uri("/mcp")
        .version(Version::HTTP_11)
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("x-reach-mode", "remote")
        .header("authorization", format!("Bearer {}", local.a))
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}).to_string(),
        ))
        .unwrap();
    let resp_remote_h1 = local.app.clone().oneshot(req_remote_h1).await.unwrap();
    assert_eq!(resp_remote_h1.status(), StatusCode::OK);
    assert_eq!(
        resp_remote_h1
            .headers()
            .get(header::CONNECTION)
            .and_then(|v| v.to_str().ok()),
        Some("close"),
        "remote mode HTTP/1.1 /mcp must attach Connection: close"
    );

    // 3. Remote mode on HTTP/2 -> NEVER set Connection header (RFC 9113).
    let req_remote_h2 = Request::builder()
        .method("POST")
        .uri("/mcp")
        .version(Version::HTTP_2)
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("x-reach-mode", "remote")
        .header("authorization", format!("Bearer {}", local.a))
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}).to_string(),
        ))
        .unwrap();
    let resp_remote_h2 = local.app.clone().oneshot(req_remote_h2).await.unwrap();
    assert_eq!(resp_remote_h2.status(), StatusCode::OK);
    assert!(
        resp_remote_h2.headers().get(header::CONNECTION).is_none(),
        "HTTP/2 /mcp must never set Connection header"
    );

    // 4. Per-credential remote mode on HTTP/1.1 /mcp -> Connection: close;
    //    on HTTP/2 /mcp -> NO Connection header; on HTTP/1.1 /health -> NO Connection header.
    let root = tempfile::tempdir().unwrap();
    let auth = root.path().join("credentials.json");
    let mut store = Store::default();
    let (cred_id, tok) = store.issue("a", "A", vec!["*".into()], Some(600)).unwrap();
    store.credentials.get_mut(&cred_id).unwrap().mode = Some(crate::PromptMode::Remote);
    store.save(&auth).unwrap();
    let config = Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        default_cwd: root.path().to_path_buf(),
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
        home_dir: (root.path().join("state")).clone(),
        config_file: Default::default(),
        auth_file: auth,
        state_dir: root.path().join("state"),
        tickets_file: (root.path().join("state")).join("login-tickets.json"),
    };
    let hand = Hand::open(config).unwrap();
    let app = crate::http::router(hand, CancellationToken::new());

    let req_ssh_h1 = Request::builder()
        .method("POST")
        .uri("/mcp")
        .version(Version::HTTP_11)
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("authorization", format!("Bearer {tok}"))
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}).to_string(),
        ))
        .unwrap();
    let resp_ssh_h1 = app.clone().oneshot(req_ssh_h1).await.unwrap();
    assert_eq!(resp_ssh_h1.status(), StatusCode::OK);
    assert_eq!(
        resp_ssh_h1
            .headers()
            .get(header::CONNECTION)
            .and_then(|v| v.to_str().ok()),
        Some("close"),
        "SSH-configured HTTP/1.1 /mcp must attach Connection: close"
    );

    let req_ssh_h2 = Request::builder()
        .method("POST")
        .uri("/mcp")
        .version(Version::HTTP_2)
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("authorization", format!("Bearer {tok}"))
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}).to_string(),
        ))
        .unwrap();
    let resp_ssh_h2 = app.clone().oneshot(req_ssh_h2).await.unwrap();
    assert_eq!(resp_ssh_h2.status(), StatusCode::OK);
    assert!(
        resp_ssh_h2.headers().get(header::CONNECTION).is_none(),
        "SSH-configured HTTP/2 /mcp must never set Connection header"
    );

    let req_health = Request::builder()
        .method("GET")
        .uri("/health")
        .version(Version::HTTP_11)
        .header("host", "127.0.0.1")
        .header("authorization", format!("Bearer {tok}"))
        .body(Body::empty())
        .unwrap();
    let resp_health = app.clone().oneshot(req_health).await.unwrap();
    assert_eq!(resp_health.status(), StatusCode::OK);
    assert!(
        resp_health.headers().get(header::CONNECTION).is_none(),
        "/health should not attach /mcp Connection: close"
    );
}

#[tokio::test]
async fn wait_list_defaults_to_active_only_and_include_closed_shows_history() {
    let f = fixture(240);
    let sleep_cmd = if cfg!(windows) {
        "Start-Sleep -Seconds 30"
    } else {
        "sleep 30"
    };
    let bg = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": format!(
                "const r = await tools.proc_open({{ command: {}, pty: false }}); text(JSON.stringify({{ id: r.id }}));",
                serde_json::to_string(sleep_cmd).unwrap()
            )
        }),
    )
    .await;
    assert_eq!(bg["result"]["isError"], false, "{bg}");
    let bg_pid = cell_json(&bg)["id"].as_str().unwrap().to_string();

    // Active proc appears in default Wait({}).
    let active_list = tool(&f, &f.a, "Wait", json!({})).await;
    assert!(result_text(&active_list).contains(&bg_pid), "{active_list}");

    // Cancel the proc and poll default Wait({}) until exit state settles.
    let cancel_res = tool(&f, &f.a, "Cancel", json!({"id": bg_pid})).await;
    assert_eq!(cancel_res["result"]["isError"], false, "{cancel_res}");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let after_text = loop {
        let after_close = tool(&f, &f.a, "Wait", json!({})).await;
        let text = result_text(&after_close).to_owned();
        if !text.contains(&bg_pid) || std::time::Instant::now() >= deadline {
            break text;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };
    assert!(
        !after_text.contains(&bg_pid),
        "default Wait({{}}) should only return active procs, got:\n{after_text}"
    );
    let with_closed = tool(&f, &f.a, "Wait", json!({"include_closed": true})).await;
    let closed_text = result_text(&with_closed);
    assert!(
        closed_text.contains(&bg_pid),
        "Wait({{ include_closed: true }}) must include closed procs, got:\n{closed_text}"
    );
}

#[tokio::test]
async fn allowed_hosts_permits_configured_hosts_and_blocks_unauthorized_or_malformed() {
    let root = tempfile::tempdir().unwrap();
    let auth = root.path().join("credentials.json");
    let mut store = Store::default();
    let (_, tok) = store.issue("a", "A", vec!["*".into()], Some(600)).unwrap();
    store.save(&auth).unwrap();

    let config = Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        default_cwd: root.path().to_path_buf(),
        shell: Default::default(),
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec!["reach.example.com".into(), "2001:db8::1".into()],
        protected_paths: vec![],
        admin_listen: None,
        advanced: crate::config::AdvancedConfig {
            requests_per_minute: 240,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..crate::config::AdvancedConfig::default()
        },
        home_dir: (root.path().join("state")).clone(),
        config_file: Default::default(),
        auth_file: auth,
        state_dir: root.path().join("state"),
        tickets_file: (root.path().join("state")).join("login-tickets.json"),
    };
    config.validate().unwrap();
    let hand = Hand::open(config).unwrap();
    let app = crate::http::router(hand, CancellationToken::new());

    // Exact match, case-insensitive, with port, loopback, and IPv6 (canonical + non-canonical)
    for host in [
        "127.0.0.1:42373",
        "localhost:42373",
        "[::1]:42373",
        "reach.example.com",
        "REACH.EXAMPLE.COM:443",
        "[2001:db8::1]",
        "[2001:0db8::1]:8443",
    ] {
        let req = Request::builder()
            .method("GET")
            .uri("/health")
            .header("host", host)
            .header("authorization", format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "expected OK for Host={host}");
    }

    // Unauthorized hosts, subdomain spoofing, wildcard-like, userinfo `@`
    for bad_host in [
        "evil.example.com",
        "sub.reach.example.com",
        "reach.example.com.evil.com",
        "reach.example.com@evil.com",
        "[2001:db8::2]:443",
    ] {
        let req = Request::builder()
            .method("GET")
            .uri("/health")
            .header("host", bad_host)
            .header("authorization", format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for Host={bad_host}"
        );
    }

    // Verify /mcp (rmcp StreamableHttpService) also honors configured allowed_hosts
    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "1.0" }
        }
    }))
    .unwrap();
    for mcp_host in [
        "reach.example.com",
        "REACH.EXAMPLE.COM:443",
        "[2001:db8::1]",
        "[2001:0db8::1]:8443",
        "[0:0:0:0:0:0:0:1]:42373",
    ] {
        let req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", mcp_host)
            .header("authorization", format!("Bearer {tok}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(Body::from(init_body.clone()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "expected /mcp OK for Host={mcp_host}"
        );
    }
    let bad_mcp = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "evil.example.com")
        .header("authorization", format!("Bearer {tok}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(Body::from(init_body))
        .unwrap();
    let bad_mcp_resp = app.clone().oneshot(bad_mcp).await.unwrap();
    assert_eq!(bad_mcp_resp.status(), StatusCode::FORBIDDEN);

    // Duplicate Host headers must be rejected
    let dup_req = Request::builder()
        .method("GET")
        .uri("/health")
        .header("host", "reach.example.com")
        .header("host", "127.0.0.1")
        .header("authorization", format!("Bearer {tok}"))
        .body(Body::empty())
        .unwrap();
    let dup_resp = app.clone().oneshot(dup_req).await.unwrap();
    assert_eq!(dup_resp.status(), StatusCode::FORBIDDEN);
}

#[test]
fn config_validates_allowed_hosts_and_accepts_legacy_ssh_block() {
    let root = tempfile::tempdir().unwrap();
    let auth = root.path().join("credentials.json");
    let store = Store::default();
    store.save(&auth).unwrap();

    // Legacy ssh / auth_file / state_dir fields are rejected strictly in v4.
    let legacy_json = json!({
        "listen": "127.0.0.1:42373",
        "default_cwd": root.path(),
        "ssh": {
            "host": "vps",
            "hostname": "203.0.113.10",
            "host_key_alias": "vps",
            "remote_port": 18080
        }
    });
    assert!(serde_json::from_value::<Config>(legacy_json).is_err());

    let home = crate::ReachHome::new(root.path().join(".reach_home"));
    std::fs::create_dir_all(home.root()).unwrap();
    store.save(&home.credentials_file()).unwrap();
    let mut cfg: Config = serde_json::from_value(json!({
        "listen": "127.0.0.1:42373",
        "default_cwd": root.path()
    }))
    .unwrap();
    cfg.bind_home(&home);
    assert_eq!(cfg.resolve_prompt_mode(None, None), crate::PromptMode::Code);
    cfg.validate().unwrap();

    // Invalid allowed_hosts entries must fail Config::validate().
    for bad in [
        "",
        "*.example.com",
        "example.com/path",
        "user@example.com",
        "example.com:8080",
        "bad host.com",
        "bad\nhost.com",
        "[2001:db8::1]",
        "not:an:ipv6",
        "reach.example.com.",
        "bad;host.com",
        "-leading-hyphen.com",
    ] {
        let mut bad_cfg = cfg.clone();
        bad_cfg.allowed_hosts = vec![bad.into()];
        assert!(
            bad_cfg.validate().is_err(),
            "expected allowed_hosts entry {bad:?} to fail validation"
        );
    }
}
