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
        .issue("a", "A", vec!["*".into()], Profile::Compact, Some(600))
        .unwrap();
    let (_, b) = store
        .issue("b", "B", vec!["*".into()], Profile::Native, Some(600))
        .unwrap();
    let (_, read) = store
        .issue(
            "reader",
            "read",
            vec!["read".into()],
            Profile::Compact,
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
async fn stateless_discovery_compact_dispatch_and_scope_enforcement() {
    let f = fixture(240);
    let (status, _, headers) = rpc(&f, None, "tools/list", json!({})).await;
    assert_eq!(status, 401);
    assert!(headers.contains_key("www-authenticate"));
    let(status,body,headers)=rpc(&f,Some(&f.a),"initialize",json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}})).await;
    assert_eq!(status, 200);
    assert!(!headers.contains_key("Mcp-Session-Id"));
    assert!(
        body["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("ApplyPatch")
    );
    let (_, compact, _) = rpc(&f, Some(&f.a), "tools/list", json!({})).await;
    assert_eq!(compact["result"]["tools"].as_array().unwrap().len(), 2);
    let compact_bytes = serde_json::to_vec(&compact["result"]["tools"])
        .unwrap()
        .len();
    assert!(compact_bytes < 1400);
    let (_, native, _) = rpc(&f, Some(&f.b), "tools/list", json!({})).await;
    assert_eq!(native["result"]["tools"].as_array().unwrap().len(), 20);
    let info = tool(&f, &f.a, "Run", json!({"tool":"Info","arguments":{}})).await;
    assert_eq!(info["result"]["structuredContent"]["principal"], "a");
    let denied = tool(
        &f,
        &f.read,
        "Run",
        json!({"tool":"Shell","arguments":{"command":"throw 'must never run'"}}),
    )
    .await;
    assert_eq!(denied["result"]["isError"], true);
    let hidden = tool(&f, &f.read, "Discover", json!({"tool":"Shell"})).await;
    assert_eq!(hidden["result"]["isError"], true);
    let strict = tool(
        &f,
        &f.a,
        "Run",
        json!({"tool":"Read","arguments":{"paths":[],"unexpected":true}}),
    )
    .await;
    assert_eq!(strict["result"]["isError"], true);
    let bypass = tool(&f, &f.read, "Shell", json!({"command":"throw 'bypass'"})).await;
    assert!(bypass["error"].is_object());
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
        "Run",
        json!({"tool":"Write","arguments":{"path":"sample","update":{"content":"hello","mode":"create"}}}),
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
        .find(|(_, c)| c.principal == "a" && c.profile == Profile::Compact)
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
    let image = tool(
        &f,
        &f.a,
        "Run",
        json!({"tool":"Image","arguments":{"path":"pixel.png"}}),
    )
    .await;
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
    assert_eq!(body["result"]["tools"].as_array().unwrap().len(), 2);
}

#[cfg(windows)]
#[tokio::test]
async fn terminal_ownership_is_enforced_over_both_mcp_profiles() {
    let f = fixture(240);
    let opened = tool(
        &f,
        &f.a,
        "Run",
        json!({"tool":"TerminalOpen","arguments":{}}),
    )
    .await;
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
    let forbidden = tool(
        &f,
        &f.read,
        "Run",
        json!({"tool":"TerminalOpen","arguments":{}}),
    )
    .await;
    assert_eq!(
        forbidden["result"]["structuredContent"]["error"]["code"],
        "permission_denied"
    );
    let list = tool(&f, &f.b, "Terminals", json!({})).await;
    assert!(
        list["result"]["structuredContent"]["terminals"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let closed = tool(
        &f,
        &f.a,
        "Run",
        json!({"tool":"TerminalClose","arguments":{"terminal_id":id}}),
    )
    .await;
    assert_eq!(closed["result"]["isError"], false);
}

#[tokio::test]
async fn recovery_inspection_restore_guards_and_retry_ownership_work_over_http() {
    let f = fixture(240);
    let created=tool(&f,&f.a,"Run",json!({"tool":"Write","arguments":{"path":"recover.txt","update":{"mode":"create","content":"original\r\n"}}})).await;
    let id = created["result"]["structuredContent"]["task_id"].clone();
    assert!(id.is_string(), "{created}");
    let hidden = tool(&f, &f.b, "Recover", json!({"source_task_id":id})).await;
    assert_eq!(
        hidden["result"]["structuredContent"]["error"]["code"],
        "not_found"
    );
    let inspected = tool(
        &f,
        &f.a,
        "Run",
        json!({"tool":"Recover","arguments":{"source_task_id":id}}),
    )
    .await;
    let file = &inspected["result"]["structuredContent"]["files"][0];
    let path = file["path"].as_str().unwrap().to_owned();
    assert_eq!(file["before"]["state"], "absent");
    assert_eq!(file["matches_proposed"], true);
    let mut wrong = serde_json::Map::new();
    wrong.insert(path.clone(), json!({"state":"absent"}));
    let stale=tool(&f,&f.a,"Run",json!({"tool":"Recover","arguments":{"source_task_id":id,"recovery":{"action":"restore","versions":wrong}}})).await;
    assert_eq!(stale["result"]["isError"], true);
    assert_eq!(
        stale["result"]["structuredContent"]["error"]["code"],
        "conflict"
    );
    assert!(f.root.path().join("recover.txt").exists());
    let mut versions = serde_json::Map::new();
    versions.insert(path, file["current"].clone());
    let preview=tool(&f,&f.a,"Run",json!({"tool":"Recover","arguments":{"source_task_id":id,"preview":true,"recovery":{"action":"restore","versions":versions}}})).await;
    assert_eq!(preview["result"]["structuredContent"]["preview"], true);
    assert!(f.root.path().join("recover.txt").exists());
    let restored=tool(&f,&f.a,"Run",json!({"tool":"Recover","arguments":{"source_task_id":id,"recovery":{"action":"restore","versions":versions}}})).await;
    let restore_id = restored["result"]["structuredContent"]["task_id"].clone();
    assert_eq!(
        restored["result"]["structuredContent"]["status"],
        "completed"
    );
    assert_ne!(restore_id, id);
    assert!(!f.root.path().join("recover.txt").exists());
    let retry=tool(&f,&f.a,"Run",json!({"tool":"Recover","arguments":{"source_task_id":id,"operation_id":restore_id,"recovery":{"action":"restore","versions":versions}}})).await;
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
    let read = tool(
        &f,
        &f.a,
        "Run",
        json!({"tool":"Read","arguments":{"paths":["demo.rs"]}}),
    )
    .await;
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
    // Self-healing alias suggestion: "bash" -> Shell with signature
    let alias = tool(
        &f,
        &f.a,
        "Run",
        json!({"tool":"bash","arguments":{"command":"echo hi"}}),
    )
    .await;
    assert_eq!(alias["result"]["isError"], true);
    let alias_text = alias["result"]["content"][0]["text"].as_str().unwrap();
    assert!(alias_text.contains("Shell("), "{alias_text}");
    // Self-healing invalid argument hint includes exact signature directly
    let bad_write = tool(
        &f,
        &f.a,
        "Run",
        json!({"tool":"Write","arguments":{"path":"x.txt"}}),
    )
    .await;
    assert_eq!(bad_write["result"]["isError"], true);
    let err_text = bad_write["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err_text.contains("Signature: Write("), "{err_text}");
}

#[tokio::test]
async fn balanced_profile_exposes_six_typed_tools_enforces_scopes_and_reads_images() {
    let f = fixture(240);
    let mut store = Store::load(&f.auth).unwrap();
    let (_, full_bal) = store
        .issue(
            "bal-full",
            "Balanced Full",
            vec!["*".into()],
            Profile::Balanced,
            Some(600),
        )
        .unwrap();
    let (_, read_bal) = store
        .issue(
            "bal-read",
            "Balanced Read",
            vec!["read".into()],
            Profile::Balanced,
            Some(600),
        )
        .unwrap();
    let (_, tasks_bal) = store
        .issue(
            "bal-tasks",
            "Balanced Tasks",
            vec!["tasks".into()],
            Profile::Balanced,
            Some(600),
        )
        .unwrap();
    store.save(&f.auth).unwrap();

    // Full balanced exposes exactly 6 tools with a tight JSON schema footprint
    let (status, listed, _) = rpc(&f, Some(&full_bal), "tools/list", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let tools = listed["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(
        names,
        vec!["Read", "Search", "Edit", "Shell", "Terminal", "Info"]
    );
    let schema_bytes = serde_json::to_string(tools).unwrap().len();
    assert!(
        schema_bytes < 16_000,
        "Balanced 6-tool schema should stay lean (<16KB), got {schema_bytes}"
    );

    // Read-only balanced only sees Read, Search, Info and rejects Edit at tool-exposure layer
    let (_, ro_listed, _) = rpc(&f, Some(&read_bal), "tools/list", json!({})).await;
    let ro_names: Vec<&str> = ro_listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(ro_names, vec!["Read", "Search", "Info"]);
    let unexposed = tool(
        &f,
        &read_bal,
        "Edit",
        json!({"action":"write","path":"no.txt","update":{"mode":"create","content":"x"}}),
    )
    .await;
    assert_eq!(unexposed["error"]["code"], -32602, "{unexposed}");

    // Tasks-only balanced sees Shell (for poll/tasks) but rejects Shell(action="run") with permission_denied
    let denied = tool(
        &f,
        &tasks_bal,
        "Shell",
        json!({"action":"run","command":"echo no"}),
    )
    .await;
    assert_eq!(denied["result"]["isError"], true, "{denied}");
    assert_eq!(
        denied["result"]["structuredContent"]["error"]["code"],
        "permission_denied"
    );

    // Edit(write) -> Read (shows 12-char v= prefix) -> Edit(edit with 12-char short hash) -> Search(grep)
    let created = tool(
        &f,
        &full_bal,
        "Edit",
        json!({"action":"write","path":"note.txt","update":{"mode":"create","content":"alpha\nbeta\n"}}),
    )
    .await;
    assert_eq!(created["result"]["isError"], false, "{created}");
    let read_res = tool(&f, &full_bal, "Read", json!({"paths":["note.txt"]})).await;
    let full_sha = read_res["result"]["structuredContent"]["files"][0]["sha256"]
        .as_str()
        .unwrap();
    let short_sha = &full_sha[..12];
    assert!(
        read_res["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains(&format!("v={short_sha}"))
    );
    let edited = tool(
        &f,
        &full_bal,
        "Edit",
        json!({
            "action":"edit",
            "path":"note.txt",
            "old_string":"beta",
            "new_string":"gamma",
            "expected_sha256": short_sha
        }),
    )
    .await;
    assert_eq!(edited["result"]["isError"], false, "{edited}");
    assert_eq!(
        edited["result"]["structuredContent"]["result"]["crash_atomic"], true,
        "{edited}"
    );
    let searched = tool(
        &f,
        &full_bal,
        "Search",
        json!({"mode":"grep","pattern":"gamma"}),
    )
    .await;
    assert_eq!(searched["result"]["isError"], false, "{searched}");
    assert_eq!(
        searched["result"]["structuredContent"]["matches"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Seamless native image block returned directly from Read
    std::fs::write(f.root.path().join("dot.png"), b"\x89PNG\r\n\x1a\n12345678").unwrap();
    let img = tool(&f, &full_bal, "Read", json!({"paths":["dot.png"]})).await;
    assert_eq!(img["result"]["isError"], false, "{img}");
    let content = img["result"]["content"].as_array().unwrap();
    assert_eq!(content.len(), 2, "{img}");
    assert_eq!(content[1]["type"], "image");
    assert_eq!(content[1]["mimeType"], "image/png");

    // Self-healing hint for Balanced tools includes per-action signature
    let bad_shell = tool(&f, &full_bal, "Shell", json!({"action":"bogus"})).await;
    assert_eq!(bad_shell["result"]["isError"], true);
    let hint = bad_shell["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        hint.contains("Signature: Shell(") && hint.contains("action:\"run\""),
        "{hint}"
    );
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

    // Default coding-agent scopes (without `terminal`) expose 5 lean Balanced tools
    let mut store = Store::load(&f.auth).unwrap();
    let (_, coder_bal) = store
        .issue(
            "coder",
            "Coder",
            vec!["read".into(), "write".into(), "exec".into(), "tasks".into()],
            Profile::Balanced,
            Some(600),
        )
        .unwrap();
    store.save(&f.auth).unwrap();

    let (status, listed, _) = rpc(&f, Some(&coder_bal), "tools/list", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let tools = listed["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(names, vec!["Read", "Search", "Edit", "Shell", "Info"]);
    let unexposed_term = tool(&f, &coder_bal, "Terminal", json!({"action":"list"})).await;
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
        json!({"action": "run", "cwd": "sub", "command": "exit 7", "wait_seconds": 10}),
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
    let polled = tool(
        &f,
        &coder_bal,
        "Shell",
        json!({"action": "poll", "task_id": tid, "cursor": 0}),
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
        "Shell",
        json!({
            "action": "run",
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
            Profile::Balanced,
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
    let argv_args = json!({"action": "run", "argv": ["cmd", "/c", "echo", "ARGV_DIRECT_OK"]});
    #[cfg(not(windows))]
    let argv_args = json!({"action": "run", "argv": ["sh", "-c", "echo ARGV_DIRECT_OK"]});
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
        json!({"action": "run", "command": "echo a", "argv": ["cmd", "/c", "echo", "a"]}),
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
