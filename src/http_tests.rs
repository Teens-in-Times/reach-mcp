use crate::{
    Config,
    auth::{Profile, Store},
    engine::Hand,
};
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
    let (_, a) = store
        .issue("a", "A", vec!["*".into()], Profile::Native, Some(600))
        .unwrap();
    let (_, b) = store
        .issue("b", "B", vec!["*".into()], Profile::Native, Some(600))
        .unwrap();
    let (_, read) = store
        .issue(
            "reader",
            "read",
            vec!["read".into()],
            Profile::Code,
            Some(600),
        )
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

#[tokio::test]
async fn stateless_discovery_code_mode_dispatch_and_scope_enforcement() {
    let f = fixture(240);
    let mut store = Store::load(&f.auth).unwrap();
    let (_, code_full) = store
        .issue("cm", "CM", vec!["*".into()], Profile::Code, Some(600))
        .unwrap();
    let (_, code_only) = store
        .issue("co", "CO", vec!["*".into()], Profile::CodeOnly, Some(600))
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
    assert!(instr.contains("Code Mode") && instr.contains("ApplyPatch"));

    // Profile::Code exposes Explore, Exec, Wait
    let (_, listed, _) = rpc(&f, Some(&code_full), "tools/list", json!({})).await;
    let names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names, vec!["Explore", "Exec", "Wait"]);

    // Profile::CodeOnly exposes Exec, Wait
    let (_, co_listed, _) = rpc(&f, Some(&code_only), "tools/list", json!({})).await;
    let co_names: Vec<&str> = co_listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(co_names, vec!["Exec", "Wait"]);

    // Profile::Native exposes 22 direct tools (including Delete and Rename)
    let (_, native, _) = rpc(&f, Some(&f.b), "tools/list", json!({})).await;
    assert_eq!(native["result"]["tools"].as_array().unwrap().len(), 22);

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
        info["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("cm")
    );
    // Code Mode structuredContent emits compact metadata only (no duplicated `items` text payload).
    let meta = &info["result"]["structuredContent"];
    assert_eq!(meta["status"], "completed", "{meta}");
    assert_eq!(meta["text_bytes"], 2, "{meta}");
    assert!(meta["wall_time_ms"].is_u64(), "{meta}");
    assert!(meta["cell_id"].is_string(), "{meta}");
    assert!(
        meta.get("items").is_none(),
        "must not duplicate items: {meta}"
    );

    // Read-only Code profile cannot call Exec or Shell
    let bypass_exec = tool(&f, &f.read, "Exec", json!({"code":"text(1)"})).await;
    assert!(bypass_exec["error"].is_object());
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
async fn ownership_retry_rotation_and_revocation_use_authenticated_identity() {
    let f = fixture(240);
    let created = tool(
        &f,
        &f.a,
        "Write",
        json!({"path":"sample","update":{"content":"hello","mode":"create"}}),
    )
    .await;
    let id = created["result"]["structuredContent"]["task_id"].clone();
    assert!(id.is_string());
    for name in ["Tasks", "Cancel"] {
        let response = tool(&f, &f.b, name, json!({"task_id":id})).await;
        assert_eq!(response["result"]["isError"], true);
    }
    let retry = tool(
        &f,
        &f.b,
        "Write",
        json!({"path":"sample","update":{"content":"hello","mode":"create"},"operation_id":id}),
    )
    .await;
    assert_eq!(retry["result"]["isError"], true);
    let list = tool(&f, &f.b, "Tasks", json!({})).await;
    assert_eq!(list["result"]["structuredContent"]["total"], 0);
    let mut store = Store::load(&f.auth).unwrap();
    let (key, new) = store
        .issue(
            "a",
            "rotated",
            vec!["tasks".into()],
            Profile::Native,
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
    let owned = tool(&f, &new, "Tasks", json!({"task_id":id})).await;
    assert_eq!(owned["result"]["structuredContent"]["status"], "completed");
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
    let png=base64::engine::general_purpose::STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jK0YAAAAASUVORK5CYII=").unwrap();
    std::fs::write(f.root.path().join("pixel.png"), png).unwrap();
    let image = tool(&f, &f.a, "Image", json!({"path":"pixel.png"})).await;
    assert_eq!(image["result"]["content"][1]["type"], "image");
    assert_eq!(image["result"]["content"][1]["mimeType"], "image/png");
    assert!(
        image["result"]["structuredContent"]
            .get("image_base64")
            .is_none()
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
    assert_eq!(body["result"]["tools"].as_array().unwrap().len(), 22);
}

#[cfg(windows)]
#[tokio::test]
async fn terminal_ownership_is_enforced_over_both_mcp_profiles() {
    let f = fixture(240);
    let opened = tool(&f, &f.a, "TerminalOpen", json!({})).await;
    let id = opened["result"]["structuredContent"]["terminal_id"].clone();
    assert!(id.is_string(), "{opened}");
    for (name, args) in [
        ("TerminalRead", json!({"terminal_id":id})),
        (
            "TerminalInput",
            json!({"terminal_id":id,"input":{"kind":"key","key":"enter"}}),
        ),
        (
            "TerminalResize",
            json!({"terminal_id":id,"rows":30,"cols":100}),
        ),
        ("TerminalClose", json!({"terminal_id":id})),
    ] {
        let response = tool(&f, &f.b, name, args).await;
        assert_eq!(response["result"]["isError"], true, "{response}");
        assert_eq!(
            response["result"]["structuredContent"]["error"]["code"],
            "not_found"
        );
    }
    let forbidden = tool(&f, &f.read, "TerminalOpen", json!({})).await;
    assert!(forbidden["error"].is_object(), "{forbidden}");
    let list = tool(&f, &f.b, "Terminals", json!({})).await;
    assert!(
        list["result"]["structuredContent"]["terminals"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let closed = tool(&f, &f.a, "TerminalClose", json!({"terminal_id":id})).await;
    assert_eq!(closed["result"]["isError"], false);
}

#[tokio::test]
async fn recovery_inspection_restore_guards_and_retry_ownership_work_over_http() {
    let f = fixture(240);
    let created = tool(
        &f,
        &f.a,
        "Write",
        json!({"path":"recover.txt","update":{"mode":"create","content":"original\r\n"}}),
    )
    .await;
    let id = created["result"]["structuredContent"]["task_id"].clone();
    assert!(id.is_string(), "{created}");
    let hidden = tool(&f, &f.b, "Recover", json!({"source_task_id":id})).await;
    assert_eq!(
        hidden["result"]["structuredContent"]["error"]["code"],
        "not_found"
    );
    let inspected = tool(&f, &f.a, "Recover", json!({"source_task_id":id})).await;
    let file = &inspected["result"]["structuredContent"]["files"][0];
    let path = file["path"].as_str().unwrap().to_owned();
    assert_eq!(file["before"]["state"], "absent");
    assert_eq!(file["matches_proposed"], true);
    let mut wrong = serde_json::Map::new();
    wrong.insert(path.clone(), json!({"state":"absent"}));
    let stale = tool(
        &f,
        &f.a,
        "Recover",
        json!({"source_task_id":id,"recovery":{"action":"restore","versions":wrong}}),
    )
    .await;
    assert_eq!(stale["result"]["isError"], true);
    assert_eq!(
        stale["result"]["structuredContent"]["error"]["code"],
        "conflict"
    );
    assert!(f.root.path().join("recover.txt").exists());
    let mut versions = serde_json::Map::new();
    versions.insert(path, file["current"].clone());
    let preview = tool(
        &f,
        &f.a,
        "Recover",
        json!({"source_task_id":id,"preview":true,"recovery":{"action":"restore","versions":versions}}),
    )
    .await;
    assert_eq!(preview["result"]["structuredContent"]["preview"], true);
    assert!(f.root.path().join("recover.txt").exists());
    let restored = tool(
        &f,
        &f.a,
        "Recover",
        json!({"source_task_id":id,"recovery":{"action":"restore","versions":versions}}),
    )
    .await;
    let restore_id = restored["result"]["structuredContent"]["task_id"].clone();
    assert_eq!(
        restored["result"]["structuredContent"]["status"],
        "completed"
    );
    assert_ne!(restore_id, id);
    assert!(!f.root.path().join("recover.txt").exists());
    let retry = tool(
        &f,
        &f.a,
        "Recover",
        json!({"source_task_id":id,"operation_id":restore_id,"recovery":{"action":"restore","versions":versions}}),
    )
    .await;
    assert_eq!(
        retry["result"]["structuredContent"],
        restored["result"]["structuredContent"]
    );
}

#[tokio::test]
async fn dual_track_compact_text_saves_tokens_and_self_heals_invalid_calls() {
    let f = fixture(240);
    let sample = "fn main() {\n    println!(\"hello \\\"world\\\"\");\n}\n".repeat(40);
    std::fs::write(f.root.path().join("demo.rs"), &sample).unwrap();
    let read = tool(&f, &f.a, "Read", json!({"paths":["demo.rs"]})).await;
    let text = read["result"]["content"][0]["text"].as_str().unwrap();
    let json_len = serde_json::to_string(&read["result"]["structuredContent"])
        .unwrap()
        .len();
    assert!(text.contains("demo.rs"), "{text}");
    assert!(text.contains("println!(\"hello \\\"world\\\"\")"), "{text}");
    assert!(
        !text.starts_with('{'),
        "content[0].text should be plain text"
    );
    assert!(
        text.len() < json_len,
        "compact text ({}) should be smaller than JSON ({json_len})",
        text.len()
    );
    // Self-healing invalid argument hint includes exact signature directly
    let bad_write = tool(&f, &f.a, "Write", json!({"path":"x.txt"})).await;
    assert_eq!(bad_write["result"]["isError"], true);
    let err_text = bad_write["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err_text.contains("Signature: Write("), "{err_text}");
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
            Profile::Code,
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
                await tools.write({ path: "note.txt", update: { mode: "create", content: "alpha\nbeta\n" } });
                const r = await tools.read({ path: "note.txt" });
                const sha = r.files[0].sha256.slice(0, 12);
                const ed = await tools.edit({ path: "note.txt", old_string: "beta", new_string: "gamma", expected_sha256: sha });
                const g = await tools.grep({ pattern: "gamma" });
                text(JSON.stringify({
                    atomic: ed.result.crash_atomic,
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
            && out_txt.contains("\"hash_len\":12"),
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
        "Shell",
        json!({"command": fail_cmd, "wait_seconds": 10}),
    )
    .await;
    let failed_text = failed["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        failed_text.contains("Error Context (auto-attached)")
            && failed_text.contains("let x = bad;"),
        "{failed_text}"
    );
    assert_eq!(
        failed["result"]["structuredContent"]["result"]["error_context"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 3. Edit conflict attaches unified diff when prior snapshot is cached
    std::fs::write(f.root.path().join("race.txt"), "one\ntwo\nthree\n").unwrap();
    let r1 = tool(&f, &f.b, "Read", json!({"path": "race.txt"})).await;
    let old_sha = r1["result"]["structuredContent"]["files"][0]["sha256"]
        .as_str()
        .unwrap()[..12]
        .to_string();
    std::fs::write(f.root.path().join("race.txt"), "one\nTWO_EXT\nthree\n").unwrap();
    let conflict = tool(
        &f,
        &f.b,
        "Edit",
        json!({
            "path": "race.txt",
            "old_string": "two",
            "new_string": "two_mine",
            "expected_sha256": old_sha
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
        "Edit",
        json!({
            "path": "bob_dummy.txt",
            "old_string": "hello",
            "new_string": "x",
            "expected_sha256": "",
            "preview": true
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
        json!({"code": r#"const im = await tools.read({ path: "dot.png" }); image(im.files[0]);"#}),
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
            "name": "Shell",
            "arguments": {"command": cmd, "wait_seconds": 15},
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

    // Default coding-agent scopes (without `terminal`) omit TerminalOpen in Native profile
    let mut store = Store::load(&f.auth).unwrap();
    let (_, coder_bal) = store
        .issue(
            "coder",
            "Coder",
            vec!["read".into(), "write".into(), "exec".into(), "tasks".into()],
            Profile::Native,
            Some(600),
        )
        .unwrap();
    store.save(&f.auth).unwrap();

    let (status, listed, _) = rpc(&f, Some(&coder_bal), "tools/list", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let tools = listed["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(!names.contains(&"TerminalOpen"));
    let unexposed_term = tool(&f, &coder_bal, "TerminalOpen", json!({})).await;
    assert_eq!(unexposed_term["error"]["code"], -32602, "{unexposed_term}");

    // Relative cwd resolves cleanly against default_cwd + singular `path` works
    let read_rel = tool(
        &f,
        &coder_bal,
        "Read",
        json!({"cwd": "sub", "path": "hello.txt"}),
    )
    .await;
    assert_eq!(read_rel["result"]["isError"], false, "{read_rel}");
    assert!(
        read_rel["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("hi-sub")
    );

    // Non-zero Shell exit is a normal observation (`isError: false`), clean cwd (no \\?\), no noisy boilerplate
    let nonzero = tool(
        &f,
        &coder_bal,
        "Shell",
        json!({"cwd": "sub", "command": "exit 7", "wait_seconds": 10}),
    )
    .await;
    assert_eq!(nonzero["result"]["isError"], false, "{nonzero}");
    assert_eq!(
        nonzero["result"]["structuredContent"]["result"]["exit_code"],
        7
    );
    assert!(
        !nonzero["result"]["structuredContent"]["cwd"]
            .as_str()
            .unwrap()
            .starts_with(r"\\?\")
    );
    let nz_text = nonzero["result"]["content"][0]["text"].as_str().unwrap();
    assert!(nz_text.contains("exit=7"), "{nz_text}");
    assert!(!nz_text.contains("[Error: execution_failed]"), "{nz_text}");

    // Poll accepts `cursor` alias for `stdout_offset`
    let tid = nonzero["result"]["structuredContent"]["task_id"]
        .as_str()
        .unwrap();
    let polled = tool(&f, &coder_bal, "Poll", json!({"task_id": tid, "cursor": 0})).await;
    assert_eq!(polled["result"]["isError"], false, "{polled}");

    // One-shot Shell `stdin` passes multiline text cleanly and closes EOF without keep_stdin
    #[cfg(windows)]
    let stdin_cmd = "$in = [Console]::In.ReadToEnd(); Write-Output ('GOT:' + $in.Trim())";
    #[cfg(not(windows))]
    let stdin_cmd = "printf 'GOT:%s\n' \"$(cat)\"";
    let piped = tool(
        &f,
        &coder_bal,
        "Shell",
        json!({
            "command": stdin_cmd,
            "stdin": "alpha\nbeta\n",
            "wait_seconds": 10
        }),
    )
    .await;
    assert_eq!(piped["result"]["isError"], false, "{piped}");
    let piped_out = piped["result"]["structuredContent"]["result"]["stdout"]
        .as_str()
        .unwrap();
    assert!(
        piped_out.contains("GOT:alpha") && piped_out.contains("beta"),
        "{piped}"
    );

    // Out-of-root Read returns actionable `Granted roots:` hint (while protected auth_file does not leak internals)
    let outside = tempfile::tempdir().unwrap();
    let outside_file = outside.path().join("x.txt");
    std::fs::write(&outside_file, "x").unwrap();
    let denied = tool(&f, &coder_bal, "Read", json!({"path": outside_file})).await;
    let recovery = denied["result"]["structuredContent"]["files"][0]["error"]["recovery"]
        .as_str()
        .unwrap();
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
            Profile::Native,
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
                "params": {"name": "Read", "arguments": {"path": "demo.rs", "limit": 100}}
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
    let argv_args = json!({"argv": ["cmd", "/c", "echo", "ARGV_DIRECT_OK"]});
    #[cfg(not(windows))]
    let argv_args = json!({"argv": ["sh", "-c", "echo ARGV_DIRECT_OK"]});
    let direct = tool(&f, &bal, "Shell", argv_args).await;
    assert_eq!(direct["result"]["isError"], false, "{direct}");
    assert!(
        direct["result"]["structuredContent"]["result"]["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("ARGV_DIRECT_OK"),
        "{direct}"
    );
    let both_bad = tool(
        &f,
        &bal,
        "Shell",
        json!({"command": "echo a", "argv": ["cmd", "/c", "echo", "a"]}),
    )
    .await;
    assert_eq!(both_bad["result"]["isError"], true);

    // Outline + inline `#Symbol` over HTTP Balanced profile
    #[cfg(feature = "ast")]
    {
        let outline = tool(
            &f,
            &bal,
            "Read",
            json!({"path": "demo.rs", "outline": true}),
        )
        .await;
        assert_eq!(outline["result"]["isError"], false, "{outline}");
        let outline_text = outline["result"]["content"][0]["text"].as_str().unwrap();
        assert!(outline_text.contains("outline rust"), "{outline_text}");
        assert!(outline_text.contains("pub fn ping"), "{outline_text}");

        let sym = tool(&f, &bal, "Read", json!({"path": "demo.rs#Worker::ping"})).await;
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
        .issue("w", "W", vec!["write".into()], Profile::Native, Some(600))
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
        "Write",
        json!({
            "path": "secret.txt",
            "update": { "mode": "replace", "content": "replaced\n", "expected_sha256": sha },
            "preview": true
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
            "Edit",
            json!({
                "path": "secret.txt",
                "old_string": "TOP_SECRET_MARKER_991828",
                "new_string": "x",
                "expected_sha256": sha,
                "preview": preview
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
        "Write",
        json!({
            "path": "secret.txt",
            "update": { "mode": "replace", "content": "replaced\n", "expected_sha256": sha },
            "preview": false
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
        .issue("t", "T", vec!["tasks".into()], Profile::Native, Some(600))
        .unwrap();
    let (reader_cred, reader_rooted) = store
        .issue("r", "R", vec!["read".into()], Profile::Native, Some(600))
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

    // Reader with cwd outside root -> PermissionDenied (not NotFound)
    let r_out = tool(
        &f,
        &reader_rooted,
        "Read",
        json!({ "cwd": outside.path().to_string_lossy(), "path": "a.txt" }),
    )
    .await;
    assert_eq!(r_out["result"]["isError"], true, "{r_out}");
    assert_eq!(
        r_out["result"]["structuredContent"]["error"]["code"], "permission_denied",
        "{r_out}"
    );

    // Reader with cwd inside protected_paths -> PermissionDenied
    let r_prot = tool(
        &f,
        &reader_rooted,
        "Read",
        json!({ "cwd": protected.to_string_lossy(), "path": "a.txt" }),
    )
    .await;
    assert_eq!(r_prot["result"]["isError"], true, "{r_prot}");
    assert_eq!(
        r_prot["result"]["structuredContent"]["error"]["code"], "permission_denied",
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
    assert_eq!(
        t_out["result"]["structuredContent"]["error"]["code"], "permission_denied",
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
