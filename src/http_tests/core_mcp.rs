use super::*;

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
