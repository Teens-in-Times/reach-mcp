use crate::{Config, auth::Store, engine::Hand};
use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

struct Fixture {
    root: tempfile::TempDir,
    app: Router,
    a: String,
    b: String,
    read: String,
    auth: std::path::PathBuf,
}
fn fixture(rate: u32) -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let auth = root.path().join("credentials.json");
    let mut store = Store::default();
    let (_, a) = store.issue("a", "A", vec!["*".into()], Some(600)).unwrap();
    let (_, b) = store.issue("b", "B", vec!["*".into()], Some(600)).unwrap();
    let (_, read) = store
        .issue("reader", "read", vec!["read".into()], Some(600))
        .unwrap();
    store.save(&auth).unwrap();
    let config = Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        auth_file: auth.clone(),
        default_cwd: root.path().to_path_buf(),
        state_dir: root.path().join("state"),
        ssh: None,
        requests_per_minute: rate,
        admin: None,
        protected_paths: vec![],
        shell: Default::default(),
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
    };
    let hand = Hand::open(config).unwrap();
    Fixture {
        app: crate::http::router(hand, CancellationToken::new()),
        root,
        a,
        b,
        read,
        auth,
    }
}
async fn rpc(
    f: &Fixture,
    token: Option<&str>,
    method: &str,
    params: Value,
) -> (StatusCode, Value, HeaderMap) {
    let mut req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25");
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let response = f
        .app
        .clone()
        .oneshot(
            req.body(Body::from(
                json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string(),
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body, headers)
}
async fn tool(f: &Fixture, token: &str, name: &str, args: Value) -> Value {
    let (status, body, _) = rpc(
        f,
        Some(token),
        "tools/call",
        json!({"name":name,"arguments":args}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    body
}
/// Helper: extract `result.content[0].text` from a `tools/call` JSON-RPC response.
fn result_text(resp: &Value) -> &str {
    resp["result"]["content"][0]["text"]
        .as_str()
        .expect("content[0].text")
}

/// Helper: extract `cell_id` from a yielded Code Mode cell response text.
fn yielded_cell_id(resp: &Value) -> String {
    let txt = result_text(resp);
    let rest = txt
        .strip_prefix("Script running with cell ID ")
        .unwrap_or_else(|| panic!("expected yielded cell header, got: {txt}"));
    rest.split('.')
        .next()
        .expect("cell_id before period")
        .to_string()
}

/// Helper: extract the JSON value emitted via `text(JSON.stringify(...))` from a completed cell.
fn cell_json(resp: &Value) -> Value {
    let txt = result_text(resp);
    let (_, body) = txt.split_once("Output:\n").expect("Output: section");
    let first = body.lines().next().unwrap_or("").trim();
    serde_json::from_str(first).unwrap_or_else(|e| panic!("invalid cell json ({e}): {body}"))
}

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

#[tokio::test]
async fn outer_tool_invalid_args_self_heal_with_signature() {
    let f = fixture(240);
    let bad_cancel = tool(&f, &f.a, "Cancel", json!({})).await;
    assert_eq!(bad_cancel["result"]["isError"], true);
    let err_text = bad_cancel["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err_text.contains("Signature: Cancel("), "{err_text}");

    let bad_wait = tool(&f, &f.a, "Wait", json!({})).await;
    assert_eq!(bad_wait["result"]["isError"], true);
    let wait_err = bad_wait["result"]["content"][0]["text"].as_str().unwrap();
    assert!(wait_err.contains("Signature: Wait("), "{wait_err}");
}

#[tokio::test]
async fn v060_code_mode_orchestration_and_piggyback_context_over_http() {
    let f = fixture(240);
    let mut store = Store::load(&f.auth).unwrap();
    let (_, code_tok) = store
        .issue(
            "cm-coder",
            "Code Mode Coder",
            vec!["read".into(), "write".into(), "exec".into(), "tasks".into()],
            Some(600),
        )
        .unwrap();
    store.save(&f.auth).unwrap();

    // 1. Single Exec round-trip: Write -> Read -> Edit -> Grep (verifying file_hashes piggyback)
    let pipeline = tool(
        &f,
        &code_tok,
        "Exec",
        json!({
            "code": r#"
                await tools.write({ path: "note.txt", mode: "create", content: "alpha\nbeta\n" });
                const r = await tools.read({ path: "note.txt" });
                const sha = r.sha256.slice(0, 12);
                const ed = await tools.edit({ path: "note.txt", old_string: "beta", new_string: "gamma", expected_sha256: sha });
                const g = await tools.grep({ pattern: "gamma" });
                text(JSON.stringify({
                    atomic: ed.success,
                    matches: g.matches.length,
                    hash_len: (g.file_hashes["note.txt"] || "").length
                }));
            "#
        }),
    )
    .await;
    assert_eq!(pipeline["result"]["isError"], false, "{pipeline}");
    let out_txt = pipeline["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        out_txt.contains("\"atomic\":true")
            && out_txt.contains("\"matches\":1")
            && out_txt.contains("\"hash_len\":8"),
        "{out_txt}"
    );

    // 2. Shell non-zero exit piggybacks error_context snippet with short hash
    std::fs::write(
        f.root.path().join("broken.rs"),
        "fn main() {\n    let x = bad;\n}\n",
    )
    .unwrap();
    #[cfg(windows)]
    let fail_cmd = "Write-Error '--> broken.rs:2:13: not found'; exit 1";
    #[cfg(not(windows))]
    let fail_cmd = "echo '--> broken.rs:2:13: not found' >&2; exit 1";
    let failed = tool(
        &f,
        &f.b,
        "Exec",
        json!({
            "code": format!(
                "const r = await tools.shell({{ command: {}, wait_seconds: 10 }}); text(JSON.stringify(r.error_context));",
                serde_json::to_string(fail_cmd).unwrap()
            )
        }),
    )
    .await;
    assert_eq!(failed["result"]["isError"], false, "{failed}");
    let ctx = cell_json(&failed);
    assert_eq!(ctx.as_array().unwrap().len(), 1);
    assert!(ctx[0]["snippet"].as_str().unwrap().contains("let x = bad;"));

    // 3. Edit conflict attaches unified diff when prior snapshot is cached
    std::fs::write(f.root.path().join("race.txt"), "one\ntwo\nthree\n").unwrap();
    let r1 = tool(
        &f,
        &f.b,
        "Explore",
        json!({"code": r#"const r = await tools.read({ path: "race.txt" }); text(JSON.stringify({ sha: r.sha256.slice(0, 12) }));"#}),
    )
    .await;
    let old_sha = cell_json(&r1)["sha"].as_str().unwrap().to_string();
    std::fs::write(f.root.path().join("race.txt"), "one\nTWO_EXT\nthree\n").unwrap();
    let conflict = tool(
        &f,
        &f.b,
        "Exec",
        json!({
            "code": format!(
                r#"try {{ await tools.edit({{ path: "race.txt", old_string: "two", new_string: "two_mine", expected_sha256: {} }}); }} catch (e) {{ text(e.message + "\n" + (e.recovery || "")); }}"#,
                serde_json::to_string(&old_sha).unwrap()
            )
        }),
    )
    .await;
    let conflict_text = conflict["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        conflict_text.contains("-two") && conflict_text.contains("+TWO_EXT"),
        "{conflict_text}"
    );

    // 3b. Cross-principal / empty-prefix SnapshotCache exfiltration MUST be blocked
    std::fs::write(f.root.path().join("bob_dummy.txt"), "hello\n").unwrap();
    let exfil = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"try { await tools.edit({ path: "bob_dummy.txt", old_string: "hello", new_string: "x", expected_sha256: "", preview: true }); } catch (e) { text(e.message + "\n" + (e.recovery || "")); }"#
        }),
    )
    .await;
    let exfil_text = exfil["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !exfil_text.contains("TWO_EXT") && !exfil_text.contains("three"),
        "{exfil_text}"
    );

    // 4. Native image block forwarded through Code Mode `image()`
    use base64::Engine;
    let b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jK0YAAAAASUVORK5CYII=";
    std::fs::write(
        f.root.path().join("dot.png"),
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap(),
    )
    .unwrap();
    let img = tool(
        &f,
        &code_tok,
        "Explore",
        json!({"code": r#"const im = await tools.read({ path: "dot.png" }); image(im);"#}),
    )
    .await;
    assert_eq!(img["result"]["isError"], false, "{img}");
    let content = img["result"]["content"].as_array().unwrap();
    assert_eq!(content.len(), 2, "{img}");
    assert_eq!(content[1]["type"], "image");
    assert_eq!(content[1]["mimeType"], "image/png");
}

#[tokio::test]
async fn sse_progress_notification_streams_for_long_running_call() {
    let f = fixture(240);
    #[cfg(windows)]
    let cmd = "Start-Sleep -Seconds 3; Write-Output DONE_SSE";
    #[cfg(not(windows))]
    let cmd = "sleep 3; echo DONE_SSE";
    let body = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "Exec",
            "arguments": {
                "code": format!(
                    "const r = await tools.shell({{ command: {}, wait_seconds: 15 }}); text(r.stdout);",
                    serde_json::to_string(cmd).unwrap()
                ),
                "yield_time_ms": 15000
            },
            "_meta": {"progressToken": "tok-sse-1"}
        }
    });
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("authorization", format!("Bearer {}", f.b))
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = f.app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        content_type.contains("text/event-stream"),
        "long call with progressToken should upgrade to SSE, got {content_type}"
    );
    let raw = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        raw.contains("notifications/progress") && raw.contains("tok-sse-1"),
        "expected progress notification in SSE stream: {raw}"
    );
    assert!(
        raw.contains("DONE_SSE"),
        "expected final tool result in SSE stream: {raw}"
    );
}

#[tokio::test]
async fn v041_shell_exit_not_mcp_error_terminal_scope_relative_cwd_and_roots_hint() {
    let f = fixture(240);
    std::fs::create_dir_all(f.root.path().join("sub")).unwrap();
    std::fs::write(f.root.path().join("sub/hello.txt"), "hi-sub\n").unwrap();

    // Default coding-agent scopes (without `terminal`) omit terminal_open from Exec description.
    let mut store = Store::load(&f.auth).unwrap();
    let (coder_id, coder_bal) = store
        .issue(
            "coder",
            "Coder",
            vec!["read".into(), "write".into(), "exec".into(), "tasks".into()],
            Some(600),
        )
        .unwrap();
    store.credentials.get_mut(&coder_id).unwrap().roots = vec![f.root.path().to_path_buf()];
    store.save(&f.auth).unwrap();

    let (status, listed, _) = rpc(&f, Some(&coder_bal), "tools/list", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let tools = listed["result"]["tools"].as_array().unwrap();
    let exec_desc = tools.iter().find(|t| t["name"] == "Exec").unwrap()["description"]
        .as_str()
        .unwrap();
    assert!(!exec_desc.contains("terminal_open("));
    let unexposed_term = tool(&f, &coder_bal, "TerminalOpen", json!({})).await;
    assert_eq!(unexposed_term["error"]["code"], -32602, "{unexposed_term}");

    // Relative cwd resolves cleanly against default_cwd + singular `path` works
    let read_rel = tool(
        &f,
        &coder_bal,
        "Explore",
        json!({"cwd": "sub", "code": r#"const r = await tools.read({ path: "hello.txt" }); text(r.text);"#}),
    )
    .await;
    assert_eq!(read_rel["result"]["isError"], false, "{read_rel}");
    assert!(
        read_rel["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("hi-sub")
    );

    // Non-zero Shell exit resolves normally in Exec, clean cwd (no \\?\), and outer Tasks polls with `cursor` alias.
    let nonzero = tool(
        &f,
        &coder_bal,
        "Exec",
        json!({
            "cwd": "sub",
            "code": r#"const r = await tools.shell({ command: "exit 7", wait_seconds: 10 }); const info = await tools.info(); text(JSON.stringify({ status: r.status, exit_code: r.exit_code, cwd: info.default_cwd, task_id: r.task_id }));"#
        }),
    )
    .await;
    assert_eq!(nonzero["result"]["isError"], false, "{nonzero}");
    let nz = cell_json(&nonzero);
    assert_eq!(nz["exit_code"], 7);
    assert!(!nz["cwd"].as_str().unwrap().starts_with(r"\\?\"));

    let tid = nz["task_id"].as_str().unwrap();
    let polled = tool(
        &f,
        &coder_bal,
        "Tasks",
        json!({"task_id": tid, "cursor": 0}),
    )
    .await;
    assert_eq!(polled["result"]["isError"], false, "{polled}");

    // One-shot Shell `stdin` passes multiline text cleanly and closes EOF without keep_stdin
    #[cfg(windows)]
    let stdin_cmd = "$in = [Console]::In.ReadToEnd(); Write-Output ('GOT:' + $in.Trim())";
    #[cfg(not(windows))]
    let stdin_cmd = "printf 'GOT:%s\n' \"$(cat)\"";
    let piped = tool(
        &f,
        &coder_bal,
        "Exec",
        json!({
            "code": format!(
                r#"const r = await tools.shell({{ command: {}, stdin: "alpha\nbeta\n", wait_seconds: 10 }}); text(r.stdout);"#,
                serde_json::to_string(stdin_cmd).unwrap()
            )
        }),
    )
    .await;
    assert_eq!(piped["result"]["isError"], false, "{piped}");
    let piped_out = piped["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        piped_out.contains("GOT:alpha") && piped_out.contains("beta"),
        "{piped}"
    );

    // Out-of-root Read returns actionable `Granted roots:` hint
    let outside = tempfile::tempdir().unwrap();
    let outside_file = outside.path().join("x.txt");
    std::fs::write(&outside_file, "x").unwrap();
    let denied = tool(
        &f,
        &coder_bal,
        "Explore",
        json!({
            "code": format!(
                "try {{ await tools.read({{ path: {} }}); }} catch (e) {{ text(e.recovery || String(e)); }}",
                serde_json::to_string(&outside_file).unwrap()
            )
        }),
    )
    .await;
    let recovery = denied["result"]["content"][0]["text"].as_str().unwrap();
    assert!(recovery.contains("Granted roots:"), "{denied}");
}

#[tokio::test]
async fn v050_http_gzip_compression_shell_argv_direct_exec_and_outline() {
    let f = fixture(240);
    let mut store = Store::load(&f.auth).unwrap();
    let (_, bal) = store
        .issue(
            "v05-coder",
            "v0.5 Coder",
            vec!["read".into(), "write".into(), "exec".into(), "tasks".into()],
            Some(600),
        )
        .unwrap();
    store.save(&f.auth).unwrap();

    // Large file triggers HTTP gzip compression when client sends Accept-Encoding: gzip
    let mut big_rs = String::from(
        "pub struct Worker;\nimpl Worker {\n    pub fn ping(&self) -> &'static str {\n        \"pong\"\n    }\n}\n",
    );
    for i in 0..80 {
        big_rs.push_str(&format!("pub fn pad_{i}() -> usize {{ {i} }}\n"));
    }
    std::fs::write(f.root.path().join("demo.rs"), &big_rs).unwrap();

    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("accept-encoding", "gzip")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("authorization", format!("Bearer {bal}"))
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "Explore",
                    "arguments": {"code": r#"const r = await tools.read({ path: "demo.rs", limit: 100 }); text(r.text);"#}
                }
            })
            .to_string(),
        ))
        .unwrap();
    let resp = f.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let gz_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let mut decoder = flate2::read::GzDecoder::new(gz_bytes.as_ref());
    let mut plain = String::new();
    std::io::Read::read_to_string(&mut decoder, &mut plain).unwrap();
    assert!(
        gz_bytes.len() < plain.len(),
        "gzip {} should shrink {}",
        gz_bytes.len(),
        plain.len()
    );
    let parsed: Value = serde_json::from_str(&plain).unwrap();
    assert_eq!(parsed["result"]["isError"], false);

    // Direct shell-less `argv` execution (zero shell wrapper) + mutual exclusion check
    #[cfg(windows)]
    let argv_json = r#"["cmd", "/c", "echo", "ARGV_DIRECT_OK"]"#;
    #[cfg(not(windows))]
    let argv_json = r#"["sh", "-c", "echo ARGV_DIRECT_OK"]"#;
    let direct = tool(
        &f,
        &bal,
        "Exec",
        json!({
            "code": format!("const r = await tools.shell({{ argv: {argv_json} }}); text(r.stdout);")
        }),
    )
    .await;
    assert_eq!(direct["result"]["isError"], false, "{direct}");
    assert!(
        direct["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("ARGV_DIRECT_OK"),
        "{direct}"
    );
    let both_bad = tool(
        &f,
        &bal,
        "Exec",
        json!({
            "code": r#"await tools.shell({ command: "echo a", argv: ["sh", "-c", "echo a"] });"#
        }),
    )
    .await;
    assert_eq!(both_bad["result"]["isError"], true);

    // Outline + inline `#Symbol` over HTTP Explore
    #[cfg(feature = "ast")]
    {
        let outline = tool(
            &f,
            &bal,
            "Explore",
            json!({"code": r#"const r = await tools.read({ path: "demo.rs", outline: true }); text(JSON.stringify(r));"#}),
        )
        .await;
        assert_eq!(outline["result"]["isError"], false, "{outline}");
        let outline_text = outline["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            outline_text.contains("\"language\":\"rust\""),
            "{outline_text}"
        );
        assert!(outline_text.contains("pub fn ping"), "{outline_text}");

        let sym = tool(
            &f,
            &bal,
            "Explore",
            json!({"code": r#"const r = await tools.read({ path: "demo.rs#Worker::ping" }); text(r.text);"#}),
        )
        .await;
        assert_eq!(sym["result"]["isError"], false, "{sym}");
        let sym_text = sym["result"]["content"][0]["text"].as_str().unwrap();
        assert!(sym_text.contains("\"pong\""), "{sym_text}");
    }
}

#[tokio::test]
async fn write_only_preview_does_not_leak_file_contents_over_http() {
    let f = fixture(240);
    let mut store = Store::load(&f.auth).unwrap();
    let (_, writer) = store
        .issue("w", "W", vec!["write".into()], Some(600))
        .unwrap();
    store.save(&f.auth).unwrap();

    let secret = "TOP_SECRET_MARKER_991827";
    let body = format!("line1\n{secret}\n");
    let sha = crate::files::hash(body.as_bytes());
    std::fs::write(f.root.path().join("secret.txt"), &body).unwrap();

    // Preview Write over an existing file must succeed without echoing existing secret in diff.
    let preview_write = tool(
        &f,
        &writer,
        "Exec",
        json!({
            "code": format!(
                r#"const r = await tools.write({{ path: "secret.txt", mode: "replace", content: "replaced\n", expected_sha256: {}, preview: true }}); text(JSON.stringify(r));"#,
                serde_json::to_string(&sha).unwrap()
            )
        }),
    )
    .await;
    assert_ne!(preview_write["result"]["isError"], true, "{preview_write}");
    let serialized = preview_write.to_string();
    assert!(
        !serialized.contains(secret),
        "write-only preview leaked secret: {serialized}"
    );

    // Preview and real Edit with a near-match old_string must return Conflict without leaking lines.
    for preview in [true, false] {
        let edit = tool(
            &f,
            &writer,
            "Exec",
            json!({
                "code": format!(
                    r#"await tools.edit({{ path: "secret.txt", old_string: "TOP_SECRET_MARKER_991828", new_string: "x", expected_sha256: {}, preview: {preview} }});"#,
                    serde_json::to_string(&sha).unwrap()
                )
            }),
        )
        .await;
        assert_eq!(edit["result"]["isError"], true, "preview={preview}: {edit}");
        let edit_serialized = edit.to_string();
        assert!(
            edit_serialized.contains("Edit target did not match current file"),
            "preview={preview} did not scrub conflict: {edit_serialized}"
        );
        assert!(
            !edit_serialized.contains(secret),
            "preview={preview} write-only edit conflict leaked secret: {edit_serialized}"
        );
    }

    // Real (non-preview) Write replace must also omit the replaced secret from its receipt diff.
    let applied_write = tool(
        &f,
        &writer,
        "Exec",
        json!({
            "code": format!(
                r#"const r = await tools.write({{ path: "secret.txt", mode: "replace", content: "replaced\n", expected_sha256: {}, preview: false }}); text(JSON.stringify(r));"#,
                serde_json::to_string(&sha).unwrap()
            )
        }),
    )
    .await;
    assert_ne!(applied_write["result"]["isError"], true, "{applied_write}");
    let applied_serialized = applied_write.to_string();
    assert!(
        !applied_serialized.contains(secret),
        "write-only non-preview write leaked secret: {applied_serialized}"
    );
}

#[tokio::test]
async fn restricted_credential_cwd_outside_root_and_protected_is_denied_over_http() {
    let outside = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let protected = root.path().join("protected_dir");
    std::fs::create_dir_all(&protected).unwrap();
    let auth = root.path().join("credentials.json");
    let mut store = Store::default();
    let (tasks_cred, tasks_only) = store
        .issue("t", "T", vec!["tasks".into()], Some(600))
        .unwrap();
    let (reader_cred, reader_rooted) = store
        .issue("r", "R", vec!["read".into()], Some(600))
        .unwrap();
    store.credentials.get_mut(&tasks_cred).unwrap().roots = vec![root.path().to_path_buf()];
    store.credentials.get_mut(&reader_cred).unwrap().roots = vec![root.path().to_path_buf()];
    store.save(&auth).unwrap();

    let config = Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        auth_file: auth.clone(),
        default_cwd: root.path().to_path_buf(),
        state_dir: root.path().join("state"),
        ssh: None,
        requests_per_minute: 240,
        admin: None,
        protected_paths: vec![protected.clone()],
        shell: Default::default(),
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
    };
    let hand = Hand::open(config).unwrap();
    let f = Fixture {
        app: crate::http::router(hand, CancellationToken::new()),
        root,
        a: tasks_only.clone(),
        b: reader_rooted.clone(),
        read: reader_rooted.clone(),
        auth,
    };

    // Reader with cwd outside root -> PermissionDenied
    let r_out = tool(
        &f,
        &reader_rooted,
        "Explore",
        json!({ "cwd": outside.path().to_string_lossy(), "code": r#"await tools.read({ path: "a.txt" });"# }),
    )
    .await;
    assert_eq!(r_out["result"]["isError"], true, "{r_out}");
    assert!(
        result_text(&r_out).contains("[Error: permission_denied]"),
        "{r_out}"
    );

    // Reader with cwd inside protected_paths -> PermissionDenied
    let r_prot = tool(
        &f,
        &reader_rooted,
        "Explore",
        json!({ "cwd": protected.to_string_lossy(), "code": r#"await tools.read({ path: "a.txt" });"# }),
    )
    .await;
    assert_eq!(r_prot["result"]["isError"], true, "{r_prot}");
    assert!(
        result_text(&r_prot).contains("[Error: permission_denied]"),
        "{r_prot}"
    );

    // Tasks-only credential with cwd outside root -> PermissionDenied
    let t_out = tool(
        &f,
        &tasks_only,
        "Tasks",
        json!({ "cwd": outside.path().to_string_lossy() }),
    )
    .await;
    assert_eq!(t_out["result"]["isError"], true, "{t_out}");
    assert!(
        result_text(&t_out).contains("[Error: permission_denied]"),
        "{t_out}"
    );

    // Tasks-only credential cannot invoke Read (not exposed)
    let t_read = tool(&f, &tasks_only, "Read", json!({ "path": "a.txt" })).await;
    assert_eq!(t_read["error"]["code"], -32602, "{t_read}");
}

#[tokio::test]
async fn host_header_rejects_at_sign_and_accepts_uppercase_localhost() {
    let f = fixture(240);

    let bad_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "localhost@evil.com")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("authorization", format!("Bearer {}", f.a))
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":1,"method":"ping","params":{}}).to_string(),
        ))
        .unwrap();
    let bad_resp = f.app.clone().oneshot(bad_req).await.unwrap();
    assert_eq!(bad_resp.status(), StatusCode::FORBIDDEN);

    let ok_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "LOCALHOST:8080")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("authorization", format!("Bearer {}", f.a))
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":1,"method":"ping","params":{}}).to_string(),
        ))
        .unwrap();
    let ok_resp = f.app.clone().oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn outer_cancel_and_tasks_enforce_empty_cell_readonly_cancel_and_limit_bounds() {
    let f = fixture(240);

    // Empty/whitespace cell_id returns InvalidArguments with signature hint.
    let empty_cancel = tool(&f, &f.a, "Cancel", json!({"cell_id": "   "})).await;
    assert_eq!(empty_cancel["result"]["isError"], true);
    let empty_text = empty_cancel["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        empty_text.contains("Provide exactly one") && empty_text.contains("Signature:"),
        "{empty_text}"
    );

    // Read-only credential can cancel its own running Explore cell.
    let started = tool(
        &f,
        &f.read,
        "Explore",
        json!({
            "code": "await new Promise(r => setTimeout(r, 15000)); text('late');",
            "yield_time_ms": 50
        }),
    )
    .await;
    assert_ne!(started["result"]["isError"], true, "{started}");
    let cell_id = yielded_cell_id(&started);
    let cancelled = tool(&f, &f.read, "Cancel", json!({"cell_id": cell_id})).await;
    assert_ne!(cancelled["result"]["isError"], true, "{cancelled}");
    assert!(
        result_text(&cancelled).starts_with("Script terminated\n"),
        "{cancelled}"
    );

    // Tasks rejects poll-only encoding without task_id and out-of-range limit bounds.
    let bad_enc = tool(&f, &f.a, "Tasks", json!({"encoding": "utf8"})).await;
    assert_eq!(bad_enc["result"]["isError"], true, "{bad_enc}");

    let bad_list_limit = tool(&f, &f.a, "Tasks", json!({"limit": 201})).await;
    assert_eq!(
        bad_list_limit["result"]["isError"], true,
        "{bad_list_limit}"
    );

    let bad_poll_limit = tool(
        &f,
        &f.a,
        "Tasks",
        json!({"task_id": uuid::Uuid::nil().to_string(), "limit": 2}),
    )
    .await;
    assert_eq!(
        bad_poll_limit["result"]["isError"], true,
        "{bad_poll_limit}"
    );
}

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
            auth_file: auth,
            default_cwd,
            state_dir: case_dir.path().join("state"),
            ssh: None,
            requests_per_minute: 240,
            admin: None,
            protected_paths: protected,
            shell: Default::default(),
            exec_limits: Default::default(),
            durability: Default::default(),
            js_engine: Default::default(),
            default_max_output_tokens: None,
            mode: Default::default(),
            tool_surface: Default::default(),
            host_label: None,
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
        let expected_str = crate::policy::clean_path(expected_cwd)
            .to_string_lossy()
            .into_owned();
        let instructions = init_body["result"]["instructions"].as_str().unwrap_or("");
        assert!(
            instructions.contains(&format!("default cwd={expected_str}")),
            "expected default cwd={expected_str} in instructions: {instructions}"
        );
        if let Some(secret_dir) = must_not_leak {
            let secret_str = crate::policy::clean_path(secret_dir)
                .to_string_lossy()
                .into_owned();
            assert!(
                !instructions.contains(&secret_str),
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
            explore_line1.starts_with("Read-only (no write/shell). Env (local Code Mode): ")
                && explore_line1.contains(&format!("cwd={expected_str}")),
            "expected Explore line-1 env anchor with cwd={expected_str}, got: {explore_line1}"
        );
        if let Some(secret_dir) = must_not_leak {
            let secret_str = crate::policy::clean_path(secret_dir)
                .to_string_lossy()
                .into_owned();
            assert!(
                !explore_desc.contains(&secret_str),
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
async fn outer_tasks_inspects_file_mutation_task_and_rejects_poll_only_args() {
    let f = fixture(240);

    // Create a non-shell file-mutation task via Exec -> tools.write.
    let write_res = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": "const r = await tools.write({ path: 'note.txt', mode: 'create', content: 'hello\\n' }); text(r.task_id);"
        }),
    )
    .await;
    assert_ne!(write_res["result"]["isError"], true, "{write_res}");
    let raw_write = write_res["result"]["content"][0]["text"]
        .as_str()
        .expect("file mutation task_id");
    let task_id = raw_write
        .split_once("Output:\n")
        .map(|(_, body)| body)
        .unwrap_or(raw_write)
        .trim()
        .to_string();

    // Pure status inspection via outer Tasks({ task_id }) succeeds for non-shell tasks.
    let inspected = tool(&f, &f.a, "Tasks", json!({"task_id": task_id})).await;
    assert_ne!(inspected["result"]["isError"], true, "{inspected}");
    assert!(
        result_text(&inspected).contains(" completed ")
            && result_text(&inspected).contains(&task_id),
        "{inspected}"
    );

    // Passing poll-only output cursor args on a non-shell task returns a clear Tasks-oriented error.
    let bad_poll = tool(
        &f,
        &f.a,
        "Tasks",
        json!({"task_id": task_id, "stdout_offset": 0}),
    )
    .await;
    assert_eq!(bad_poll["result"]["isError"], true, "{bad_poll}");
    let err_text = bad_poll["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        err_text.contains("Tasks({ task_id })"),
        "expected Tasks hint in error: {err_text}"
    );
}

#[tokio::test]
async fn unauth_malformed_tokens_short_circuit_before_store_load_and_use_isolated_bucket() {
    // 1. Separate unauth bucket rate-limits failed/missing auth without affecting authenticated principals.
    let f = fixture(2);
    let fake_valid_fmt = format!("reach_{}.{}", "a".repeat(32), "0".repeat(64));

    // Exhaust unauth bucket with 2 invalid requests (1 missing + 1 malformed).
    assert_eq!(rpc(&f, None, "tools/list", json!({})).await.0, 401);
    assert_eq!(
        rpc(&f, Some("not-a-reach-token"), "tools/list", json!({}))
            .await
            .0,
        401
    );
    // 3rd unauth request (malformed OR valid-format wrong token) is rate-limited with Retry-After.
    let (status, _, headers) = rpc(&f, Some("still-malformed"), "tools/list", json!({})).await;
    assert_eq!(status, 429);
    assert!(headers.contains_key("retry-after"));
    let (status, _, headers) = rpc(&f, Some(&fake_valid_fmt), "tools/list", json!({})).await;
    assert_eq!(status, 429);
    assert!(headers.contains_key("retry-after"));

    // Legitimate authenticated principal still has its full independent bucket (2/min).
    assert_eq!(rpc(&f, Some(&f.a), "tools/list", json!({})).await.0, 200);
    assert_eq!(rpc(&f, Some(&f.a), "tools/list", json!({})).await.0, 200);
    assert_eq!(rpc(&f, Some(&f.a), "tools/list", json!({})).await.0, 429);

    // 2. Missing/malformed tokens MUST short-circuit BEFORE `guard.auth.load().await`:
    // remove credentials.json so `load()` would fail with 503 if reached.
    let f2 = fixture(10);
    std::fs::remove_file(&f2.auth).unwrap();
    assert_eq!(
        rpc(&f2, None, "tools/list", json!({})).await.0,
        401,
        "missing Authorization must return 401 without calling auth.load()"
    );
    assert_eq!(
        rpc(&f2, Some("bad_format_token"), "tools/list", json!({}))
            .await
            .0,
        401,
        "malformed Bearer token must return 401 without calling auth.load()"
    );
    // By contrast, a syntactically valid 103-char reach_<32hex>.<64hex> token reaches auth.load() -> 503.
    assert_eq!(
        rpc(&f2, Some(&fake_valid_fmt), "tools/list", json!({}))
            .await
            .0,
        503
    );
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
        auth_file: auth,
        default_cwd: dir.path().to_path_buf(),
        state_dir: dir.path().join("state"),
        ssh: None,
        requests_per_minute: 240,
        admin: None,
        protected_paths: vec![],
        shell: Default::default(),
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        mode: crate::ServerMode::Auto,
        tool_surface: Default::default(),
        host_label: Some("lab-win".into()),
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
        code_explore.starts_with("Read-only (no write/shell). Env (local Code Mode): "),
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
        remote_explore
            .starts_with("Read-only (no write/shell). Env (remote host `lab-win`, NOT client): "),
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
        Some("local"),
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        override_list["result"]["tools"][0]["description"]
            .as_str()
            .unwrap()
            .starts_with("Read-only (no write/shell). Env (local Code Mode): ")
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
async fn http_path_mode_all_deny_and_self_protection_enforcement() {
    let outer = tempfile::tempdir().unwrap();
    let workspace = outer.path().join("workspace");
    let sibling = outer.path().join("sibling");
    let denied_dir = sibling.join("secret-zone");
    let protected_dir = outer.path().join("reach-private");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&denied_dir).unwrap();
    std::fs::create_dir_all(&protected_dir).unwrap();
    let sibling_file = sibling.join("hello.txt");
    let denied_file = denied_dir.join("blocked.txt");
    let protected_file = protected_dir.join("vault.txt");
    std::fs::write(&sibling_file, "SIBLING_OK").unwrap();
    std::fs::write(&denied_file, "DENIED_SECRET").unwrap();
    std::fs::write(&protected_file, "PROTECTED_SECRET").unwrap();

    let auth = protected_dir.join("credentials.json");
    let mut store = Store::default();
    let (all_id, tok_all) = store
        .issue("yolo", "YOLO", vec!["*".into()], Some(600))
        .unwrap();
    store.credentials.get_mut(&all_id).unwrap().path_mode = Some(crate::auth::PathMode::All);
    let (deny_id, tok_deny) = store
        .issue("denier", "Denier", vec!["*".into()], Some(600))
        .unwrap();
    {
        let c = store.credentials.get_mut(&deny_id).unwrap();
        c.path_mode = Some(crate::auth::PathMode::Deny);
        c.denied_paths = vec![denied_dir.clone()];
    }
    store.save(&auth).unwrap();

    let config = Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        auth_file: auth.clone(),
        default_cwd: workspace.clone(),
        state_dir: protected_dir.join("state"),
        ssh: None,
        requests_per_minute: 240,
        admin: None,
        protected_paths: vec![protected_dir.clone()],
        shell: Default::default(),
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
    };
    let hand = Hand::open(config).unwrap();
    let f = Fixture {
        app: crate::http::router(hand, CancellationToken::new()),
        root: outer,
        a: tok_all.clone(),
        b: tok_deny.clone(),
        read: tok_deny.clone(),
        auth: auth.clone(),
    };

    // 1. PathMode::All reads sibling outside default_cwd, still denies auth_file & protected_dir.
    let all_read = tool(
        &f,
        &tok_all,
        "Explore",
        json!({
            "code": format!(
                "const ok = await tools.read({{ path: {} }}); let authErr = '', protErr = ''; try {{ await tools.read({{ path: {} }}); }} catch (e) {{ authErr = e.code; }} try {{ await tools.read({{ path: {} }}); }} catch (e) {{ protErr = e.code; }} text(JSON.stringify({{ text: ok.text, authErr, protErr }}));",
                serde_json::to_string(&sibling_file).unwrap(),
                serde_json::to_string(&auth).unwrap(),
                serde_json::to_string(&protected_file).unwrap(),
            )
        }),
    )
    .await;
    let txt = all_read["result"]["content"][0]["text"].as_str().unwrap();
    assert!(txt.contains("SIBLING_OK"), "{txt}");
    assert!(txt.contains("\"authErr\":\"permission_denied\""), "{txt}");
    assert!(txt.contains("\"protErr\":\"permission_denied\""), "{txt}");

    // 2. PathMode::Deny reads sibling, blocks denied_dir in Read/Glob/Grep/Dir listing.
    let deny_check = tool(
        &f,
        &tok_deny,
        "Explore",
        json!({
            "code": format!(
                "const ok = await tools.read({{ path: {} }}); let dErr = ''; try {{ await tools.read({{ path: {} }}); }} catch (e) {{ dErr = e.code; }} const gl = await tools.glob({{ cwd: {}, pattern: '**/*' }}); const gr = await tools.grep({{ cwd: {}, pattern: 'DENIED_SECRET' }}); const info = await tools.info({{}}); text(JSON.stringify({{ text: ok.text, dErr, glob: gl.matches.map(m => m.path), grepCount: gr.matches.length, pathMode: info.path_mode, deniedCount: (info.denied_paths || []).length }}));",
                serde_json::to_string(&sibling_file).unwrap(),
                serde_json::to_string(&denied_file).unwrap(),
                serde_json::to_string(&sibling).unwrap(),
                serde_json::to_string(&sibling).unwrap(),
            )
        }),
    )
    .await;
    let dtxt = deny_check["result"]["content"][0]["text"].as_str().unwrap();
    assert!(dtxt.contains("SIBLING_OK"), "{dtxt}");
    assert!(dtxt.contains("\"dErr\":\"permission_denied\""), "{dtxt}");
    assert!(!dtxt.contains("blocked.txt"), "{dtxt}");
    assert!(dtxt.contains("\"grepCount\":0"), "{dtxt}");
    assert!(dtxt.contains("\"pathMode\":\"deny\""), "{dtxt}");
    assert!(dtxt.contains("\"deniedCount\":1"), "{dtxt}");

    // 3. Filesystem root deletion under PathMode::All is refused.
    let fs_root = workspace.ancestors().last().expect("fs root").to_path_buf();
    let root_del = tool(
        &f,
        &tok_all,
        "Exec",
        json!({
            "code": format!(
                "try {{ await tools.delete({{ path: {}, empty_dir: true }}); text('UNEXPECTED_OK'); }} catch (e) {{ text(e.code + ':' + e.message); }}",
                serde_json::to_string(&fs_root).unwrap()
            )
        }),
    )
    .await;
    let rtxt = root_del["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        (rtxt.contains("permission_denied") || rtxt.contains("invalid_arguments"))
            && !rtxt.contains("UNEXPECTED_OK"),
        "{rtxt}"
    );
}

#[tokio::test]
async fn http_cleaned_path_uri_tilde_whitespace_still_enforces_policy() {
    let outer = tempfile::tempdir().unwrap();
    let workspace = outer.path().join("workspace");
    let outside = outer.path().join("outside");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let allowed_file = workspace.join("allowed.txt");
    let outside_file = outside.join("secret.txt");
    std::fs::write(&allowed_file, "INSIDE_OK\n").unwrap();
    std::fs::write(&outside_file, "OUTSIDE_SECRET\n").unwrap();

    let auth = outer.path().join("credentials.json");
    let mut store = Store::default();
    let (allow_id, tok_allow) = store
        .issue("scoped", "Scoped", vec!["*".into()], Some(600))
        .unwrap();
    {
        let c = store.credentials.get_mut(&allow_id).unwrap();
        c.path_mode = Some(crate::auth::PathMode::Allow);
        c.roots = vec![workspace.clone()];
    }
    store.save(&auth).unwrap();

    let config = Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        auth_file: auth.clone(),
        default_cwd: workspace.clone(),
        state_dir: outer.path().join("state"),
        ssh: None,
        requests_per_minute: 240,
        admin: None,
        protected_paths: vec![],
        shell: Default::default(),
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
    };
    let hand = Hand::open(config).unwrap();
    let f = Fixture {
        app: crate::http::router(hand, CancellationToken::new()),
        root: outer,
        a: tok_allow.clone(),
        b: tok_allow.clone(),
        read: tok_allow.clone(),
        auth,
    };

    let to_file_url = |p: &std::path::Path| {
        let canon = crate::policy::clean_path(&std::fs::canonicalize(p).unwrap());
        let s = canon
            .to_string_lossy()
            .replace('\\', "/")
            .replace(' ', "%20");
        if s.starts_with('/') {
            format!("file://{s}")
        } else {
            format!("file:///{s}")
        }
    };
    let allowed_uri = format!("  {}  ", to_file_url(&allowed_file));
    let outside_uri = format!("  {}  ", to_file_url(&outside_file));

    // 1. Read probes via Explore: valid workspace file:// URI succeeds; escaped file:///etc/passwd,
    //    outside workspace file:// URI, and ~/... are 100% rejected by Policy.
    let probe = tool(
        &f,
        &tok_allow,
        "Explore",
        json!({
            "code": format!(
                r#"
                const ok = await tools.read({{ path: {allowed_uri} }});
                let etcErr = "", outErr = "", tildeErr = "";
                try {{ await tools.read({{ path: "  file:///etc/passwd  " }}); }} catch (e) {{ etcErr = e.code; }}
                try {{ await tools.read({{ path: {outside_uri} }}); }} catch (e) {{ outErr = e.code; }}
                try {{ await tools.read({{ path: "  ~/reach_outside_probe.txt  " }}); }} catch (e) {{ tildeErr = e.code; }}
                text(JSON.stringify({{ text: ok.text, etcErr, outErr, tildeErr }}));
                "#,
                allowed_uri = serde_json::to_string(&allowed_uri).unwrap(),
                outside_uri = serde_json::to_string(&outside_uri).unwrap(),
            )
        }),
    )
    .await;
    assert_eq!(probe["result"]["isError"], false, "{probe}");
    let v = cell_json(&probe);
    assert!(v["text"].as_str().unwrap().contains("INSIDE_OK"), "{v}");
    assert_eq!(v["etcErr"], "permission_denied", "{v}");
    assert_eq!(v["outErr"], "permission_denied", "{v}");
    assert_eq!(v["tildeErr"], "permission_denied", "{v}");

    // 2. Mutation probe via Exec using alias `file_path` + cleaned outside URI is also rejected by Policy.
    let write_probe = tool(
        &f,
        &tok_allow,
        "Exec",
        json!({
            "code": format!(
                r#"
                let writeErr = "";
                try {{
                    await tools.write({{ file_path: {outside_uri}, mode: "replace", text: "pwned\n" }});
                }} catch (e) {{
                    writeErr = e.code;
                }}
                text(JSON.stringify({{ writeErr }}));
                "#,
                outside_uri = serde_json::to_string(&outside_uri).unwrap(),
            )
        }),
    )
    .await;
    assert_eq!(write_probe["result"]["isError"], false, "{write_probe}");
    let wv = cell_json(&write_probe);
    assert_eq!(wv["writeErr"], "permission_denied", "{wv}");
    assert_eq!(
        std::fs::read_to_string(&outside_file).unwrap(),
        "OUTSIDE_SECRET\n"
    );
}

#[tokio::test]
async fn http_implicit_occ_cross_principal_strict_isolation() {
    let f = fixture(240);
    let shared = f.root.path().join("shared.txt");
    std::fs::write(&shared, "v1\ncommon\n").unwrap();

    // 1. Principal A reads shared.txt; Principal B has NOT read it and MUST NOT piggyback on A's cache.
    let a_read = tool(
        &f,
        &f.a,
        "Explore",
        json!({ "code": r#"const r = await tools.read("shared.txt"); text(JSON.stringify({ ok: r.text.includes("v1") }));"# }),
    )
    .await;
    assert_eq!(cell_json(&a_read)["ok"], true, "{a_read}");

    let b_no_read_edit = tool(
        &f,
        &f.b,
        "Exec",
        json!({
            "code": r#"
                try {
                    await tools.edit({ path: "shared.txt", old_string: "v1", new_string: "from_b" });
                    text(JSON.stringify({ ok: true }));
                } catch (e) {
                    text(JSON.stringify({ ok: false, code: e.code, msg: e.message }));
                }
            "#
        }),
    )
    .await;
    let b_no_read = cell_json(&b_no_read_edit);
    assert_eq!(b_no_read["ok"], false, "{b_no_read}");
    assert_eq!(b_no_read["code"], "invalid_arguments", "{b_no_read}");
    assert!(
        b_no_read["msg"]
            .as_str()
            .unwrap_or("")
            .contains("expected_sha256 is required"),
        "{b_no_read}"
    );
    assert_eq!(std::fs::read_to_string(&shared).unwrap(), "v1\ncommon\n");

    // 2. Principal B reads v1; Principal A then edits v1 -> v2 without SHA (updates A's cache only).
    let b_read = tool(
        &f,
        &f.b,
        "Explore",
        json!({ "code": r#"const r = await tools.read("shared.txt"); text(JSON.stringify({ ok: r.text.includes("v1") }));"# }),
    )
    .await;
    assert_eq!(cell_json(&b_read)["ok"], true, "{b_read}");

    let a_edit1 = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                const res = await tools.edit({ path: "shared.txt", old_string: "v1", new_string: "v2_by_a" });
                text(JSON.stringify({ status: res.status }));
            "#
        }),
    )
    .await;
    assert_eq!(cell_json(&a_edit1)["status"], "completed", "{a_edit1}");
    assert_eq!(
        std::fs::read_to_string(&shared).unwrap(),
        "v2_by_a\ncommon\n"
    );

    // 3. Principal B's cache still holds v1 (NOT synced by A's write), so B's SHA-less Edit detects Conflict + diff.
    let b_stale_edit = tool(
        &f,
        &f.b,
        "Exec",
        json!({
            "code": r#"
                try {
                    await tools.edit({ path: "shared.txt", old_string: "v2_by_a", new_string: "v3_by_b" });
                    text(JSON.stringify({ ok: true }));
                } catch (e) {
                    text(JSON.stringify({ ok: false, code: e.code, recovery: e.recovery || "" }));
                }
            "#
        }),
    )
    .await;
    let b_stale = cell_json(&b_stale_edit);
    assert_eq!(b_stale["ok"], false, "{b_stale}");
    assert_eq!(b_stale["code"], "conflict", "{b_stale}");
    assert!(
        b_stale["recovery"]
            .as_str()
            .unwrap_or("")
            .contains("+v2_by_a"),
        "expected conflict diff for B: {b_stale}"
    );
    assert_eq!(
        std::fs::read_to_string(&shared).unwrap(),
        "v2_by_a\ncommon\n"
    );

    // 4. Principal A's own cache WAS synced to v2, so A's consecutive SHA-less Edit succeeds.
    let a_edit2 = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                const res = await tools.edit({ path: "shared.txt", old_string: "v2_by_a", new_string: "v3_by_a" });
                text(JSON.stringify({ status: res.status }));
            "#
        }),
    )
    .await;
    assert_eq!(cell_json(&a_edit2)["status"], "completed", "{a_edit2}");
    assert_eq!(
        std::fs::read_to_string(&shared).unwrap(),
        "v3_by_a\ncommon\n"
    );
}

#[tokio::test]
async fn p0_tool_responses_omit_structured_content_across_all_outer_tools() {
    let f = fixture(240);

    let assert_no_sc = |label: &str, resp: &Value, expected_error: bool| -> String {
        assert!(
            resp["result"].get("structuredContent").is_none(),
            "{label}: wire response must omit structuredContent: {resp}"
        );
        assert_eq!(
            resp["result"]["isError"], expected_error,
            "{label}: unexpected isError: {resp}"
        );
        result_text(resp).to_string()
    };

    // 1. Explore: success + runtime error + invalid_arguments
    let explore_ok = tool(
        &f,
        &f.a,
        "Explore",
        json!({"code": "text('p0-explore-ok');"}),
    )
    .await;
    let txt = assert_no_sc("Explore ok", &explore_ok, false);
    assert!(
        txt.starts_with("Script succeeded\n") && txt.contains("p0-explore-ok"),
        "{txt}"
    );

    let explore_err = tool(
        &f,
        &f.a,
        "Explore",
        json!({"code": "throw new Error('boom-explore');"}),
    )
    .await;
    let txt = assert_no_sc("Explore runtime err", &explore_err, true);
    assert!(
        txt.starts_with("Script failed\n") && txt.contains("boom-explore"),
        "{txt}"
    );

    let explore_bad = tool(&f, &f.a, "Explore", json!({})).await;
    let txt = assert_no_sc("Explore invalid args", &explore_bad, true);
    assert!(
        txt.contains("[Error: invalid_arguments]") && txt.contains("Hint: Signature:"),
        "{txt}"
    );

    // 2. Exec: completed + yielded + invalid_arguments
    let exec_ok = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"const r = await tools.write({ path: "p0.txt", mode: "create", content: "ok" }); text(JSON.stringify({ task_id: r.task_id }));"#
        }),
    )
    .await;
    let txt = assert_no_sc("Exec ok", &exec_ok, false);
    assert!(txt.starts_with("Script succeeded\n"), "{txt}");
    let write_tid = cell_json(&exec_ok)["task_id"].as_str().unwrap().to_string();

    let exec_yield = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": "text('p0-yielded'); await new Promise(r => setTimeout(r, 15000));",
            "yield_time_ms": 100
        }),
    )
    .await;
    let txt = assert_no_sc("Exec yielded", &exec_yield, false);
    assert!(
        txt.contains("Script running with cell ID ")
            && txt.contains("Call Wait({ cell_id }) or Cancel({ cell_id }).")
            && txt.contains("p0-yielded"),
        "{txt}"
    );
    let cell_id = yielded_cell_id(&exec_yield);

    let exec_bad = tool(&f, &f.a, "Exec", json!({"unknown_field": 1})).await;
    let txt = assert_no_sc("Exec invalid args", &exec_bad, true);
    assert!(
        txt.contains("[Error: invalid_arguments]") && txt.contains("Hint: Signature:"),
        "{txt}"
    );

    // 3. Wait: success (still yielded) + error (not_found + invalid_arguments)
    let wait_ok = tool(
        &f,
        &f.a,
        "Wait",
        json!({"cell_id": cell_id, "yield_time_ms": 50}),
    )
    .await;
    let txt = assert_no_sc("Wait ok", &wait_ok, false);
    assert!(
        txt.contains(&format!("Script running with cell ID {cell_id}")),
        "{txt}"
    );

    let wait_missing = tool(&f, &f.a, "Wait", json!({"cell_id": "nonexistent-cell"})).await;
    let txt = assert_no_sc("Wait not_found", &wait_missing, true);
    assert!(
        txt.contains("[Error: not_found]") && txt.contains("Hint:"),
        "{txt}"
    );

    let wait_bad = tool(&f, &f.a, "Wait", json!({})).await;
    let txt = assert_no_sc("Wait invalid args", &wait_bad, true);
    assert!(
        txt.contains("[Error: invalid_arguments]") && txt.contains("Hint: Signature:"),
        "{txt}"
    );

    // 4. Tasks: list + inspect non-shell task + poll shell task + error (invalid_arguments & not_found)
    #[cfg(windows)]
    let sleep_cmd = "Start-Sleep -Seconds 30";
    #[cfg(not(windows))]
    let sleep_cmd = "sleep 30";
    let shell_bg = tool(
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
    assert_no_sc("Exec spawn shell", &shell_bg, false);
    let shell_tid = cell_json(&shell_bg)["task_id"]
        .as_str()
        .unwrap()
        .to_string();

    let tasks_list = tool(&f, &f.a, "Tasks", json!({})).await;
    let txt = assert_no_sc("Tasks list", &tasks_list, false);
    assert!(
        txt.starts_with("# Tasks (") && txt.contains(&write_tid) && txt.contains(&shell_tid),
        "{txt}"
    );

    let tasks_inspect = tool(&f, &f.a, "Tasks", json!({"task_id": write_tid})).await;
    let txt = assert_no_sc("Tasks inspect", &tasks_inspect, false);
    assert!(
        txt.contains(" completed ") && txt.contains(&write_tid),
        "{txt}"
    );

    let tasks_poll = tool(&f, &f.a, "Tasks", json!({"task_id": shell_tid})).await;
    let txt = assert_no_sc("Tasks poll", &tasks_poll, false);
    assert!(
        txt.starts_with("[Poll ") && txt.contains(&shell_tid),
        "{txt}"
    );

    let tasks_bad = tool(&f, &f.a, "Tasks", json!({"tail": true})).await;
    let txt = assert_no_sc("Tasks invalid args", &tasks_bad, true);
    assert!(
        txt.contains("[Error: invalid_arguments]") && txt.contains("Hint: Signature:"),
        "{txt}"
    );

    let tasks_missing = tool(
        &f,
        &f.a,
        "Tasks",
        json!({"task_id": uuid::Uuid::new_v4().to_string()}),
    )
    .await;
    let txt = assert_no_sc("Tasks not_found", &tasks_missing, true);
    assert!(
        txt.contains("[Error: not_found]") && txt.contains("Hint:"),
        "{txt}"
    );

    // 5. Cancel: error (invalid_arguments, not_found, permission_denied) + success (cell & task)
    let cancel_bad = tool(&f, &f.a, "Cancel", json!({})).await;
    let txt = assert_no_sc("Cancel invalid args", &cancel_bad, true);
    assert!(
        txt.contains("[Error: invalid_arguments]") && txt.contains("Hint: Signature:"),
        "{txt}"
    );

    let cancel_ro = tool(&f, &f.read, "Cancel", json!({"task_id": shell_tid})).await;
    let txt = assert_no_sc("Cancel permission_denied", &cancel_ro, true);
    assert!(
        txt.contains("[Error: permission_denied]") && txt.contains("Hint:"),
        "{txt}"
    );

    let cancel_missing = tool(&f, &f.b, "Cancel", json!({"cell_id": cell_id})).await;
    let txt = assert_no_sc("Cancel not_found", &cancel_missing, true);
    assert!(
        txt.contains("[Error: not_found]") && txt.contains("Hint:"),
        "{txt}"
    );

    let cancel_cell = tool(&f, &f.a, "Cancel", json!({"cell_id": cell_id})).await;
    let txt = assert_no_sc("Cancel cell ok", &cancel_cell, false);
    assert!(txt.starts_with("Script terminated\n"), "{txt}");

    let cancel_task = tool(&f, &f.a, "Cancel", json!({"task_id": shell_tid})).await;
    let txt = assert_no_sc("Cancel task ok", &cancel_task, false);
    assert!(
        txt.starts_with("[Shell cancelled ") && txt.contains(&shell_tid),
        "{txt}"
    );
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
        auth_file,
        default_cwd: workspace.clone(),
        state_dir,
        ssh: None,
        requests_per_minute: 240,
        admin: None,
        protected_paths: vec![],
        shell: crate::ShellKind::Auto,
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        mode: crate::ServerMode::Auto,
        tool_surface: crate::ToolSurface::Split,
        host_label: Some("lab-box".into()),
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
        vec!["Explore", "Exec", "Wait", "Tasks", "Cancel"]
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
    assert_eq!(
        tool_names(&list_unified),
        vec!["Exec", "Wait", "Tasks", "Cancel"]
    );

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
    assert_eq!(
        tool_names(&q_unified),
        vec!["Exec", "Wait", "Tasks", "Cancel"]
    );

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
        vec!["Explore", "Exec", "Wait", "Tasks", "Cancel"]
    );

    // Header `inherit` / `auto` falls through to credential (`unified`).
    let (s, h_inherit) = call_mcp_surface(
        &app,
        "/mcp",
        Some(&tok_unified),
        &["inherit"],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        tool_names(&h_inherit),
        vec!["Exec", "Wait", "Tasks", "Cancel"]
    );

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
                "code": "const f = await tools.read({path: 'hello.txt', raw: true}); const sh = await tools.shell({command: 'echo ok-shell'}); const i = await tools.info({}); return {text: f.text.trim(), sh: sh.stdout.trim(), surface: i.tool_surface};"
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
            "arguments": {"code": "return await tools.shell({command: 'echo forbidden'});"}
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
        auth_file,
        default_cwd: cfg_dir.clone(),
        state_dir,
        ssh: None,
        requests_per_minute: 240,
        admin: None,
        protected_paths: vec![],
        shell: Default::default(),
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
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
        auth_file,
        default_cwd: base_dir,
        state_dir,
        ssh: None,
        requests_per_minute: 240,
        admin: None,
        protected_paths: vec![],
        shell: Default::default(),
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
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
        auth_file,
        default_cwd: allow_root.clone(),
        state_dir,
        ssh: None,
        requests_per_minute: 240,
        admin: None,
        protected_paths: vec![protected_dir.clone()],
        shell: Default::default(),
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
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
        auth_file,
        default_cwd: cfg_dir,
        state_dir,
        ssh: None,
        requests_per_minute: 240,
        admin: None,
        protected_paths: vec![],
        shell: Default::default(),
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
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
