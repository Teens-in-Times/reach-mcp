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
        instr.contains("Code Mode") && instr.contains("default cwd="),
        "{instr}"
    );

    // Full scope exposes ONLY the 5-tool Code Mode surface with exact readOnlyHint annotations.
    let (_, listed, _) = rpc(&f, Some(&code_full), "tools/list", json!({})).await;
    let tools_arr = listed["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools_arr
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names, vec!["Explore", "Exec", "Wait", "Tasks", "Cancel"]);
    let by_name = |name: &str| tools_arr.iter().find(|t| t["name"] == name).unwrap();
    assert_eq!(by_name("Explore")["annotations"]["readOnlyHint"], true);
    assert_eq!(by_name("Explore")["annotations"]["destructiveHint"], false);
    assert_eq!(by_name("Exec")["annotations"]["readOnlyHint"], false);
    assert_eq!(by_name("Exec")["annotations"]["destructiveHint"], true);
    assert_eq!(by_name("Wait")["annotations"]["readOnlyHint"], true);
    assert_eq!(by_name("Wait")["annotations"]["destructiveHint"], false);
    assert_eq!(by_name("Tasks")["annotations"]["readOnlyHint"], true);
    assert_eq!(by_name("Tasks")["annotations"]["destructiveHint"], false);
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
        json!({"code":"await tools.shell({command:'must never run'});"}),
    )
    .await;
    assert_eq!(no_shell["result"]["isError"], true);
    assert!(
        !std::fs::read_to_string(f.root.path().join("state/audit.jsonl"))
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
            "code": "text('step1'); await new Promise(r => setTimeout(r, 15000)); text('step2');",
            "yield_time_ms": 150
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
    let waited = tool(
        &f,
        &f.a,
        "Wait",
        json!({"cell_id": cell_id, "yield_time_ms": 80}),
    )
    .await;
    assert_eq!(waited["result"]["isError"], false, "{waited}");
    assert!(
        waited["result"].get("structuredContent").is_none(),
        "{waited}"
    );
    assert!(
        result_text(&waited).contains(&format!("Script running with cell ID {cell_id}")),
        "{waited}"
    );

    // 4. Cancel validates mutually exclusive cell_id / task_id.
    let cancel_neither = tool(&f, &f.a, "Cancel", json!({})).await;
    assert_eq!(
        cancel_neither["result"]["isError"], true,
        "{cancel_neither}"
    );
    assert!(
        result_text(&cancel_neither).contains("[Error: invalid_arguments]"),
        "{cancel_neither}"
    );
    let cancel_both = tool(
        &f,
        &f.a,
        "Cancel",
        json!({"cell_id": cell_id, "task_id": uuid::Uuid::new_v4()}),
    )
    .await;
    assert_eq!(cancel_both["result"]["isError"], true, "{cancel_both}");
    assert!(
        result_text(&cancel_both).contains("[Error: invalid_arguments]"),
        "{cancel_both}"
    );

    // 5. Cross-principal Cancel({ cell_id }) is denied with not_found.
    let other_cancel = tool(&f, &f.b, "Cancel", json!({"cell_id": cell_id})).await;
    assert_eq!(other_cancel["result"]["isError"], true, "{other_cancel}");
    assert!(
        result_text(&other_cancel).contains("[Error: not_found]"),
        "{other_cancel}"
    );

    // 6. Owner Cancel({ cell_id }) terminates the cell cleanly.
    let cancelled_cell = tool(&f, &f.a, "Cancel", json!({"cell_id": cell_id})).await;
    assert_eq!(
        cancelled_cell["result"]["isError"], false,
        "{cancelled_cell}"
    );
    assert!(
        result_text(&cancelled_cell).starts_with("Script terminated\n"),
        "{cancelled_cell}"
    );

    // 7. Tasks tool: rejects poll-only args when task_id is omitted.
    for bad_args in [
        json!({"stdout_offset": 0}),
        json!({"stderr_offset": 0}),
        json!({"wait_seconds": 1}),
        json!({"tail": true}),
    ] {
        let resp = tool(&f, &f.a, "Tasks", bad_args.clone()).await;
        assert_eq!(resp["result"]["isError"], true, "{bad_args}: {resp}");
        assert!(
            result_text(&resp).contains("[Error: invalid_arguments]"),
            "{bad_args}: {resp}"
        );
    }

    // 8. Run a failing Shell command inside Exec to produce a durable task with error_context.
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
                "const r = await tools.shell({{ command: {}, wait_seconds: 10 }}); text(JSON.stringify({{ task_id: r.task_id }}));",
                serde_json::to_string(fail_cmd).unwrap()
            )
        }),
    )
    .await;
    assert_eq!(run_fail["result"]["isError"], false, "{run_fail}");
    let fail_tid = cell_json(&run_fail)["task_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Tasks without task_id lists owned tasks.
    let listed = tool(&f, &f.a, "Tasks", json!({})).await;
    assert_eq!(listed["result"]["isError"], false, "{listed}");
    assert!(
        listed["result"].get("structuredContent").is_none(),
        "{listed}"
    );
    let list_text = result_text(&listed);
    assert!(
        list_text.starts_with("# Tasks (") && list_text.contains(&fail_tid),
        "{list_text}"
    );

    // Tasks with task_id polls status, logs, and auto-attached error_context.
    let polled = tool(&f, &f.a, "Tasks", json!({"task_id": fail_tid, "cursor": 0})).await;
    assert_eq!(polled["result"]["isError"], false, "{polled}");
    assert!(
        polled["result"].get("structuredContent").is_none(),
        "{polled}"
    );
    let polled_text = result_text(&polled);
    assert!(
        polled_text.contains(&format!("[Poll exited exit=1 task={fail_tid}]"))
            && polled_text.contains("--- stderr (next=")
            && polled_text.contains("Error Context (auto-attached)")
            && polled_text.contains("let x = bad;"),
        "{polled_text}"
    );

    // 9. Start a long background Shell task and cancel it via outer Cancel({ task_id }).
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
                "const r = await tools.shell({{ command: {}, wait_seconds: 0 }}); text(JSON.stringify({{ task_id: r.task_id }}));",
                serde_json::to_string(sleep_cmd).unwrap()
            )
        }),
    )
    .await;
    assert_eq!(bg["result"]["isError"], false, "{bg}");
    let bg_tid = cell_json(&bg)["task_id"].as_str().unwrap().to_string();

    // Read-only credential cannot cancel tasks (PermissionDenied).
    let ro_cancel = tool(&f, &f.read, "Cancel", json!({"task_id": bg_tid})).await;
    assert_eq!(ro_cancel["result"]["isError"], true, "{ro_cancel}");
    assert!(
        result_text(&ro_cancel).contains("[Error: permission_denied]"),
        "{ro_cancel}"
    );

    // Other principal cannot cancel `a`'s task (NotFound).
    let b_cancel = tool(&f, &f.b, "Cancel", json!({"task_id": bg_tid})).await;
    assert_eq!(b_cancel["result"]["isError"], true, "{b_cancel}");
    assert!(
        result_text(&b_cancel).contains("[Error: not_found]"),
        "{b_cancel}"
    );

    // Owner cancels the running task cleanly.
    let a_cancel = tool(&f, &f.a, "Cancel", json!({"task_id": bg_tid})).await;
    assert_eq!(a_cancel["result"]["isError"], false, "{a_cancel}");
    assert!(
        a_cancel["result"].get("structuredContent").is_none(),
        "{a_cancel}"
    );
    assert!(
        result_text(&a_cancel).starts_with("[Shell cancelled ")
            && result_text(&a_cancel).contains(&bg_tid),
        "{a_cancel}"
    );
}

#[tokio::test]
async fn ownership_retry_rotation_and_revocation_use_authenticated_identity() {
    let f = fixture(240);
    let created = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"const r = await tools.write({ path: "sample", content: "hello", mode: "create" }); text(JSON.stringify({ task_id: r.task_id }));"#
        }),
    )
    .await;
    assert_eq!(created["result"]["isError"], false, "{created}");
    let id = cell_json(&created)["task_id"].clone();
    assert!(id.is_string());
    for name in ["Tasks", "Cancel"] {
        let response = tool(&f, &f.b, name, json!({"task_id":id})).await;
        assert_eq!(response["result"]["isError"], true);
    }
    let retry = tool(
        &f,
        &f.b,
        "Exec",
        json!({
            "code": format!(
                r#"await tools.write({{ path: "sample", content: "hello", mode: "create", operation_id: {} }});"#,
                serde_json::to_string(id.as_str().unwrap()).unwrap()
            )
        }),
    )
    .await;
    assert_eq!(retry["result"]["isError"], true);
    let list = tool(&f, &f.b, "Tasks", json!({})).await;
    assert_eq!(list["result"]["isError"], false, "{list}");
    assert_eq!(result_text(&list), "# Tasks (0/0)", "{list}");
    let mut store = Store::load(&f.auth).unwrap();
    let (key, new) = store
        .issue("a", "rotated", vec!["tasks".into()], Some(600))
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
    let owned = tool(&f, &new, "Tasks", json!({"task_id":id})).await;
    assert_eq!(owned["result"]["isError"], false, "{owned}");
    assert!(
        result_text(&owned).contains(" completed ")
            && result_text(&owned).contains(id.as_str().unwrap()),
        "{owned}"
    );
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
    assert_eq!(body["result"]["tools"].as_array().unwrap().len(), 5);
}

#[cfg(windows)]
#[tokio::test]
async fn terminal_ownership_is_enforced_over_http() {
    let f = fixture(240);
    let opened = tool(
        &f,
        &f.a,
        "Exec",
        json!({"code": "const t = await tools.terminal_open({}); text(JSON.stringify({ id: t.terminal_id }));"}),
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
                    () => tools.terminal_read({{ terminal_id: id }}),
                    () => tools.terminal_input({{ terminal_id: id, key: "enter" }}),
                    () => tools.terminal_resize({{ terminal_id: id, rows: 30, cols: 100 }}),
                    () => tools.terminal_close({{ terminal_id: id }}),
                ]) {{
                    try {{ await fn(); codes.push("ok"); }} catch (e) {{ codes.push(e.code || "err"); }}
                }}
                const list = await tools.terminals();
                text(JSON.stringify({{ codes, count: list.terminals.length }}));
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
        json!({"code": format!("await tools.terminal_close({{ terminal_id: {} }}); text('ok');", serde_json::to_string(&id).unwrap())}),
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
            "code": r#"const r = await tools.write({ path: "recover.txt", mode: "create", content: "original\r\n" }); text(JSON.stringify({ task_id: r.task_id }));"#
        }),
    )
    .await;
    assert_eq!(created["result"]["isError"], false, "{created}");
    let id = cell_json(&created)["task_id"].as_str().unwrap().to_string();

    // Principal `b` cannot inspect `a`'s task.
    let hidden = tool(
        &f,
        &f.b,
        "Exec",
        json!({
            "code": format!(
                r#"try {{ await tools.recover({{ source_task_id: {} }}); text(JSON.stringify({{ code: "ok" }})); }} catch (e) {{ text(JSON.stringify({{ code: e.code }})); }}"#,
                serde_json::to_string(&id).unwrap()
            )
        }),
    )
    .await;
    assert_eq!(cell_json(&hidden)["code"], "not_found");

    // Principal `a` inspects, gets conflict on stale version, previews, restores, and retries idempotently.
    let flow = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": format!(r#"
                const id = {id_json};
                const inspected = await tools.recover({{ source_task_id: id }});
                const file = inspected.files[0];
                let stale_code = "ok";
                try {{
                    await tools.recover({{ source_task_id: id, recovery: {{ action: "restore", versions: {{ [file.path]: {{ state: "absent" }} }} }} }});
                }} catch (e) {{
                    stale_code = e.code;
                }}
                const versions = {{ [file.path]: file.current }};
                const preview = await tools.recover({{ source_task_id: id, preview: true, recovery: {{ action: "restore", versions }} }});
                const restored = await tools.recover({{ source_task_id: id, recovery: {{ action: "restore", versions }} }});
                const retry = await tools.recover({{ source_task_id: id, operation_id: restored.task_id, recovery: {{ action: "restore", versions }} }});
                text(JSON.stringify({{
                    before_state: file.before.state,
                    matches_proposed: file.matches_proposed,
                    stale_code,
                    preview: preview.status === "preview",
                    restored_status: restored.status,
                    restore_id: restored.task_id,
                    retry_matches: retry.task_id === restored.task_id && retry.status === restored.status,
                }}));
            "#, id_json = serde_json::to_string(&id).unwrap())
        }),
    )
    .await;
    assert_eq!(flow["result"]["isError"], false, "{flow}");
    let out = cell_json(&flow);
    assert_eq!(out["before_state"], "absent");
    assert_eq!(out["matches_proposed"], true);
    assert_eq!(out["stale_code"], "conflict");
    assert_eq!(out["preview"], true);
    assert_eq!(out["restored_status"], "completed");
    assert_ne!(out["restore_id"].as_str().unwrap(), id);
    assert_eq!(out["retry_matches"], true);
    assert!(!f.root.path().join("recover.txt").exists());
}
