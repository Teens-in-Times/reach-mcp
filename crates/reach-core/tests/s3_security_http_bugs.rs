//! Session S3 end-to-end HTTP integration tests covering:
//! - `BUG-01` (`PUT /files` invalidates `WorkspaceCache` for overwritten and newly created files)
//! - `BUG-02` (`PUT /files` atomic `If-Match` OCC under concurrent `Barrier` racing + non-blocking body stream)
//! - `BUG-15` (Write-only `!can_read` zero line-count/snippet/SHA leakage on `Write`, `Edit(replace_all: true)`, and `ApplyPatch`)
//! - `BUG-17` (`http/overrides.rs` percent-decoded & case-normalized query keys, `/transfer/{ticket}` revocation & single-lookup extension)

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use reach_core::{
    Config, ShellKind,
    auth::{PathMode, Store},
    engine::Hand,
    http,
};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::{Barrier, Notify};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

struct HttpHarness {
    dir: tempfile::TempDir,
    auth_file: PathBuf,
    app: Router,
    hand: Hand,
    rw_token: String,
    wo_token: String,
    ro_id: String,
    ro_token: String,
}

fn setup_http_harness() -> HttpHarness {
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().join("workspace");
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&workspace).expect("mkdir workspace");
    std::fs::create_dir_all(&state_dir).expect("mkdir state");

    let auth_file = state_dir.join("credentials.json");
    let mut store = Store::default();
    let (rw_id, rw_token) = store
        .issue("rw-user", "ReadWriteAll", vec!["*".into()], Some(3600))
        .expect("issue rw");
    let (wo_id, wo_token) = store
        .issue("wo-user", "WriteOnly", vec!["write".into()], Some(3600))
        .expect("issue wo");
    let (ro_id, ro_token) = store
        .issue("ro-user", "ReadOnly", vec!["read".into()], Some(3600))
        .expect("issue ro");

    for id in [&rw_id, &wo_id, &ro_id] {
        let cred = store.credentials.get_mut(id).expect("cred");
        cred.path_mode = Some(PathMode::Allow);
        cred.roots = vec![workspace.clone()];
    }
    store.save(&auth_file).expect("save store");

    let cfg = Config {
        listen: "127.0.0.1:42373".parse().expect("listen"),
        default_cwd: workspace,
        shell: ShellKind::Auto,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec![],
        protected_paths: vec![],
        admin_listen: None,
        advanced: reach_core::config::AdvancedConfig {
            requests_per_minute: 2_000,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..reach_core::config::AdvancedConfig::default()
        },
        home_dir: state_dir.clone(),
        config_file: Default::default(),
        auth_file: auth_file.clone(),
        state_dir: state_dir.clone(),
        tickets_file: state_dir.join("login-tickets.json"),
    };

    let worker_exe = PathBuf::from(env!("CARGO_BIN_EXE_reach"));
    let hand = Hand::open_with_worker(cfg, worker_exe).expect("open hand");
    let app = http::router(hand.clone(), CancellationToken::new());

    HttpHarness {
        dir,
        auth_file,
        app,
        hand,
        rw_token,
        wo_token,
        ro_id,
        ro_token,
    }
}

async fn mcp_rpc(
    app: &Router,
    uri: &str,
    token: &str,
    method: &str,
    params: Value,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("host", "127.0.0.1:42373")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params
            })
            .to_string(),
        ))
        .expect("build mcp req");
    let resp = app.clone().oneshot(req).await.expect("oneshot mcp");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

async fn mcp_call_tool(app: &Router, token: &str, name: &str, arguments: Value) -> Value {
    let (status, body) = mcp_rpc(
        app,
        "/mcp",
        token,
        "tools/call",
        json!({ "name": name, "arguments": arguments }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "MCP call_tool {name} HTTP error: {body}"
    );
    body
}

fn extract_tool_text(resp: &Value) -> &str {
    resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
}

fn extract_cell_json(resp: &Value) -> Value {
    let txt = extract_tool_text(resp);
    for line in txt.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('{')
            && let Ok(v) = serde_json::from_str::<Value>(trimmed)
        {
            return v;
        }
    }
    panic!("no JSON line found in cell output:\n{txt}");
}

async fn http_put_file(
    app: &Router,
    token: &str,
    rel_path: &str,
    if_match: Option<&str>,
    body: Body,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("PUT")
        .uri(format!("/files?path={rel_path}"))
        .header("host", "127.0.0.1:42373")
        .header("authorization", format!("Bearer {token}"));
    if let Some(im) = if_match {
        builder = builder.header("if-match", im);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(body).expect("put body"))
        .await
        .expect("oneshot put");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("put resp")
        .to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn bug01_put_files_invalidates_workspace_cache_for_overwrite_and_new_file() {
    let h = setup_http_harness();
    let ws = h.dir.path().join("workspace");
    std::fs::write(ws.join("existing.txt"), "stale_version_alpha\n").expect("seed existing");

    // 1. Warm `WorkspaceCache` directory tree (`glob`) and file content (`grep`).
    let warm = mcp_call_tool(
        &h.app,
        &h.rw_token,
        "Explore",
        json!({
            "code": r#"
                const gl = await tools.glob({ pattern: "*.txt" });
                const gr = await tools.grep({ pattern: "stale_version_alpha" });
                text(JSON.stringify({
                    files: gl.matches.map(m => m.path),
                    grep_hits: gr.matches.length
                }));
            "#
        }),
    )
    .await;
    let warm_json = extract_cell_json(&warm);
    assert_eq!(warm_json["files"], json!(["existing.txt"]));
    assert_eq!(warm_json["grep_hits"], json!(1));

    // 2. Overwrite `existing.txt` AND upload a brand-new `created_via_put.txt` via `PUT /files`.
    let (st_over, over_body) = http_put_file(
        &h.app,
        &h.rw_token,
        "existing.txt",
        None,
        Body::from("fresh_version_omega\n"),
    )
    .await;
    assert_eq!(st_over, StatusCode::OK, "{over_body}");

    let (st_new, new_body) = http_put_file(
        &h.app,
        &h.rw_token,
        "created_via_put.txt",
        None,
        Body::from("brand_new_put_payload\n"),
    )
    .await;
    assert_eq!(st_new, StatusCode::OK, "{new_body}");

    // 3. Immediate `glob` and `grep` MUST hit the newly created file and updated content without
    // returning stale cached `stale_version_alpha`.
    let verify = mcp_call_tool(
        &h.app,
        &h.rw_token,
        "Explore",
        json!({
            "code": r#"
                const gl = await tools.glob({ pattern: "*.txt" });
                const grOld = await tools.grep({ pattern: "stale_version_alpha" });
                const grUpdated = await tools.grep({ pattern: "fresh_version_omega" });
                const grNew = await tools.grep({ pattern: "brand_new_put_payload" });
                text(JSON.stringify({
                    files: gl.matches.map(m => m.path).sort(),
                    old_hits: grOld.matches.length,
                    updated_hits: grUpdated.matches.length,
                    new_hits: grNew.matches.length
                }));
            "#
        }),
    )
    .await;
    let v = extract_cell_json(&verify);
    assert_eq!(
        v["files"],
        json!(["created_via_put.txt", "existing.txt"]),
        "glob missed file created via PUT /files: {v}"
    );
    assert_eq!(
        v["old_hits"],
        json!(0),
        "grep returned stale cached content after PUT /files: {v}"
    );
    assert_eq!(v["updated_hits"], json!(1), "{v}");
    assert_eq!(v["new_hits"], json!(1), "{v}");
}

#[tokio::test]
async fn bug02_concurrent_if_match_put_is_atomic_and_slow_stream_does_not_hold_mutation_gate() {
    let h = setup_http_harness();

    // Seed initial file via PUT /files and capture its SHA-256 ETag.
    let (st_init, init_body) = http_put_file(
        &h.app,
        &h.rw_token,
        "race.txt",
        None,
        Body::from("initial-v0\n"),
    )
    .await;
    assert_eq!(st_init, StatusCode::OK, "{init_body}");
    let init_sha = init_body["sha256"].as_str().expect("sha256").to_owned();
    let etag = format!("\"{init_sha}\"");

    // Part A: Race two concurrent `PUT /files` carrying the exact same `If-Match` synchronized
    // via a `tokio::sync::Barrier(2)`. Across multiple rounds, strictly ONE wins (`200 OK`) and
    // ONE loses (`412 Precondition Failed`).
    let mut current_etag = etag;
    for round in 0..8 {
        let barrier = Arc::new(Barrier::new(2));
        let app1 = h.app.clone();
        let app2 = h.app.clone();
        let tok1 = h.rw_token.clone();
        let tok2 = h.rw_token.clone();
        let tag1 = current_etag.clone();
        let tag2 = current_etag.clone();
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);

        let t1 = tokio::spawn(async move {
            b1.wait().await;
            http_put_file(
                &app1,
                &tok1,
                "race.txt",
                Some(&tag1),
                Body::from(format!("winner-A-round-{round}\n")),
            )
            .await
        });
        let t2 = tokio::spawn(async move {
            b2.wait().await;
            http_put_file(
                &app2,
                &tok2,
                "race.txt",
                Some(&tag2),
                Body::from(format!("winner-B-round-{round}\n")),
            )
            .await
        });

        let (r1, r2) = tokio::join!(t1, t2);
        let (s1, body1) = r1.expect("join t1");
        let (s2, body2) = r2.expect("join t2");

        let mut statuses = [s1, s2];
        statuses.sort_by_key(|s| s.as_u16());
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::PRECONDITION_FAILED],
            "round {round} TOCTOU violation! got ({s1}, {body1}) and ({s2}, {body2})"
        );
        let winning_sha = if s1 == StatusCode::OK {
            body1["sha256"].as_str().expect("sha1").to_owned()
        } else {
            body2["sha256"].as_str().expect("sha2").to_owned()
        };
        current_etag = format!("\"{winning_sha}\"");
    }

    // Part B: Verify `mutation_gate` is NOT held while streaming a slow HTTP upload body!
    let first_chunk_arrived = Arc::new(Notify::new());
    let release_rest = Arc::new(Notify::new());
    // Tiny 6-byte duplex buffer ensures `write_all` blocks or flushes right as the server reads `part1-`.
    let (mut body_writer, body_reader) = tokio::io::duplex(6);
    let f_notify = Arc::clone(&first_chunk_arrived);
    let r_notify = Arc::clone(&release_rest);
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt as _;
        body_writer.write_all(b"part1-").await.expect("write part1");
        // Write 1 extra byte so it blocks until `stream_upload_body_to_file` drains `part1-`!
        body_writer.write_all(b"p").await.expect("write p");
        f_notify.notify_one();
        r_notify.notified().await;
        body_writer.write_all(b"art2\n").await.expect("write art2");
        body_writer.shutdown().await.expect("shutdown body");
    });
    let slow_body = Body::from_stream(tokio_util::io::ReaderStream::new(body_reader));

    let app_slow = h.app.clone();
    let tok_slow = h.rw_token.clone();
    let slow_put_task = tokio::spawn(async move {
        http_put_file(&app_slow, &tok_slow, "slow_upload.txt", None, slow_body).await
    });

    // Wait until the slow PUT handler is actively inside `stream_upload_body_to_file`.
    tokio::time::timeout(Duration::from_secs(3), first_chunk_arrived.notified())
        .await
        .expect("first chunk must be polled");

    // While the slow upload is paused mid-stream, an unrelated `tools.write` via MCP `Exec`
    // MUST acquire `mutation_gate` and complete immediately without blocking!
    let concurrent_write = tokio::time::timeout(
        Duration::from_secs(5),
        mcp_call_tool(
            &h.app,
            &h.rw_token,
            "Exec",
            json!({
                "code": r#"
                    await tools.write({ path: "unblocked.txt", content: "fast-write-ok\n" });
                    text(JSON.stringify({ ok: true }));
                "#
            }),
        ),
    )
    .await
    .expect("concurrent tools.write was blocked by slow PUT /files body stream!");
    assert_eq!(extract_cell_json(&concurrent_write)["ok"], json!(true));

    // Now release the rest of the slow upload and confirm it finishes cleanly.
    release_rest.notify_one();
    let (st_slow, slow_json) = tokio::time::timeout(Duration::from_secs(5), slow_put_task)
        .await
        .expect("slow put completion")
        .expect("join slow put");
    assert_eq!(st_slow, StatusCode::OK, "{slow_json}");
    assert_eq!(
        std::fs::read_to_string(h.dir.path().join("workspace/slow_upload.txt")).unwrap(),
        "part1-part2\n"
    );
}

#[tokio::test]
async fn bug15_write_only_credential_leaks_zero_line_counts_snippets_or_sha256_over_http() {
    let h = setup_http_harness();
    let ws = h.dir.path().join("workspace");

    // Seed a confidential 7-line file with repeated target tokens and secret markers.
    let secret_content = concat!(
        "SECRET_HEADER_DO_NOT_LEAK_9911\n",
        "TARGET_TOKEN_ALPHA\n",
        "confidential_middle_line_1\n",
        "TARGET_TOKEN_ALPHA\n",
        "confidential_middle_line_2\n",
        "TARGET_TOKEN_ALPHA\n",
        "SECRET_FOOTER_DO_NOT_LEAK_8822\n"
    );
    std::fs::write(ws.join("edit_target.txt"), secret_content).expect("seed edit_target");
    std::fs::write(ws.join("overwrite_target.txt"), secret_content).expect("seed overwrite_target");

    // Compute actual SHA-256 so the write-only caller (supplying known expected_sha256) can
    // execute real committed `Edit(replace_all: true)` and `Write` over HTTP.
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(secret_content.as_bytes());
    let full_sha = format!("{:x}", hasher.finalize());
    let sha_prefix = &full_sha[..16];

    // 1. Write-only `Edit(replace_all: true)` across 3 occurrences in a 7-line file:
    let edit_resp = mcp_call_tool(
        &h.app,
        &h.wo_token,
        "Exec",
        json!({
            "code": format!(
                r#"
                const r = await tools.edit({{
                    path: "edit_target.txt",
                    old_string: "TARGET_TOKEN_ALPHA",
                    new_string: "REDACTED_BETA",
                    replace_all: true,
                    expected_sha256: {sha_prefix:?}
                }});
                text(JSON.stringify(r));
                "#
            )
        }),
    )
    .await;
    let edit_raw_txt = extract_tool_text(&edit_resp);
    let edit_json = extract_cell_json(&edit_resp);
    let ef = &edit_json["files"][0];
    assert_eq!(
        ef.get("added_lines").and_then(Value::as_u64).unwrap_or(0),
        0,
        "leaked added_lines: {edit_json}"
    );
    assert_eq!(
        ef.get("removed_lines").and_then(Value::as_u64).unwrap_or(0),
        0,
        "leaked removed_lines: {edit_json}"
    );
    assert!(ef["before_sha256"].is_null(), "{edit_json}");
    assert!(ef["sha256"].is_null(), "{edit_json}");
    assert!(ef["total_lines"].is_null(), "{edit_json}");
    assert!(ef["line_delta"].is_null(), "{edit_json}");
    assert!(ef["edit_spans"].is_null(), "{edit_json}");
    assert!(ef["seam_preview"].is_null(), "{edit_json}");
    assert_eq!(ef["diff"].as_str().unwrap_or(""), "", "{edit_json}");
    assert!(!edit_raw_txt.contains("SECRET_HEADER_DO_NOT_LEAK_9911"));
    assert!(!edit_raw_txt.contains("SECRET_FOOTER_DO_NOT_LEAK_8822"));
    assert!(!edit_raw_txt.contains(sha_prefix));
    assert!(!edit_raw_txt.contains("(+"));

    // 2. Write-only `Write` overwriting existing 7-line file with 2 lines:
    let write_resp = mcp_call_tool(
        &h.app,
        &h.wo_token,
        "Exec",
        json!({
            "code": format!(
                r#"
                const r = await tools.write({{
                    path: "overwrite_target.txt",
                    content: "short_1\nshort_2\n",
                    expected_sha256: {sha_prefix:?}
                }});
                text(JSON.stringify(r));
                "#
            )
        }),
    )
    .await;
    let write_raw_txt = extract_tool_text(&write_resp);
    let write_json = extract_cell_json(&write_resp);
    let wf = &write_json["files"][0];
    assert_eq!(
        wf.get("added_lines").and_then(Value::as_u64).unwrap_or(0),
        0,
        "leaked added_lines on Write: {write_json}"
    );
    assert_eq!(
        wf.get("removed_lines").and_then(Value::as_u64).unwrap_or(0),
        0,
        "leaked original file line count via removed_lines on Write: {write_json}"
    );
    assert!(wf["before_sha256"].is_null(), "{write_json}");
    assert!(wf["sha256"].is_null(), "{write_json}");
    assert!(wf["total_lines"].is_null(), "{write_json}");
    assert!(wf["line_delta"].is_null(), "{write_json}");
    assert!(!write_raw_txt.contains("SECRET_HEADER_DO_NOT_LEAK_9911"));
    assert!(!write_raw_txt.contains(sha_prefix));

    // 3. Write-only `Write` conflict (without expected_sha256 against an existing file) scrubs
    // SHA-256 and line counts completely.
    let conflict_resp = mcp_call_tool(
        &h.app,
        &h.wo_token,
        "Exec",
        json!({
            "code": r#"
                try {
                    await tools.write({ path: "edit_target.txt", content: "probe\n" });
                    text(JSON.stringify({ unexpected_ok: true }));
                } catch (e) {
                    text(JSON.stringify({ code: e.code, message: e.message }));
                }
            "#
        }),
    )
    .await;
    let conflict_txt = extract_tool_text(&conflict_resp);
    assert!(!conflict_txt.contains("SECRET_HEADER_DO_NOT_LEAK_9911"));
    assert!(!conflict_txt.contains("current v="));
    assert!(!conflict_txt.contains("lines"));

    // 4. Write-only multi-file `Edit({ files: [...] })` commits cleanly and zeros `added_lines`/`removed_lines`.
    let edit_file_a = ws.join("multi_edit_a.txt");
    std::fs::write(
        &edit_file_a,
        "SECRET_PATCH_HDR_7711\nOLD_PATCH_LINE\nSECRET_PATCH_FTR_6622\n",
    )
    .expect("seed multi_edit_a");
    let edit_sha = format!(
        "{:x}",
        <sha2::Sha256 as sha2::Digest>::digest(
            b"SECRET_PATCH_HDR_7711\nOLD_PATCH_LINE\nSECRET_PATCH_FTR_6622\n"
        )
    );
    let edit_prefix = &edit_sha[..12];
    let edit_resp = mcp_call_tool(
        &h.app,
        &h.wo_token,
        "Exec",
        json!({
            "code": format!(
                r#"
                const r = await tools.edit({{
                    files: [{{
                        path: "multi_edit_a.txt",
                        old_string: "OLD_PATCH_LINE",
                        new_string: "NEW_PATCH_LINE_1\nNEW_PATCH_LINE_2",
                        expected_sha256: {edit_prefix:?}
                    }}]
                }});
                text(JSON.stringify(r));
                "#
            )
        }),
    )
    .await;
    let edit_txt = extract_tool_text(&edit_resp);
    let edit_json = extract_cell_json(&edit_resp);
    let pf = &edit_json["files"][0];
    assert_eq!(
        pf.get("added_lines").and_then(Value::as_u64).unwrap_or(0),
        0,
        "{edit_json}"
    );
    assert_eq!(
        pf.get("removed_lines").and_then(Value::as_u64).unwrap_or(0),
        0,
        "{edit_json}"
    );
    assert!(pf["sha256"].is_null(), "{edit_json}");
    assert!(pf["before_sha256"].is_null(), "{edit_json}");
    assert!(!edit_txt.contains("SECRET_PATCH_HDR_7711"));
    assert!(!edit_txt.contains(edit_prefix));

    // 5. Write-only `Delete({ if_exists: true })` returns identical existence-neutral receipts
    // for an existing target vs. a missing target (`not_found == false`, zeroed line counts).
    std::fs::write(
        ws.join("del_existing.txt"),
        "top_secret_line1\ntop_secret_line2\n",
    )
    .expect("seed del_existing");
    let del_exist_resp = mcp_call_tool(
        &h.app,
        &h.wo_token,
        "Exec",
        json!({
            "code": r#"
                const a = await tools.delete({ path: "del_existing.txt", if_exists: true });
                const b = await tools.delete({ path: "del_missing_never_existed.txt", if_exists: true });
                text(JSON.stringify({ a, b }));
            "#
        }),
    )
    .await;
    let del_pair = extract_cell_json(&del_exist_resp);
    assert!(
        !del_pair["a"]["not_found"].as_bool().unwrap_or(false),
        "{del_pair}"
    );
    assert!(
        !del_pair["b"]["not_found"].as_bool().unwrap_or(false),
        "{del_pair}"
    );
    assert_eq!(
        del_pair["a"]["files"][0]
            .get("removed_lines")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        0,
        "{del_pair}"
    );
    assert_eq!(
        del_pair["b"]["files"][0]
            .get("removed_lines")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        0,
        "{del_pair}"
    );

    // 6. On Unix, `PUT /files` against a dangling leaf symlink fails closed with `403 Forbidden`
    // without following or creating the outside target.
    #[cfg(unix)]
    {
        let dangling_target = h.dir.path().join("outside_dangling_put.txt");
        std::os::unix::fs::symlink(&dangling_target, ws.join("dangling_leaf.txt"))
            .expect("create dangling symlink");
        let (d_st, _) = http_put_file(
            &h.app,
            &h.rw_token,
            "dangling_leaf.txt",
            None,
            Body::from("blocked"),
        )
        .await;
        assert_eq!(d_st, StatusCode::FORBIDDEN);
        assert!(!dangling_target.exists());
    }
}

#[tokio::test]
async fn bug17_query_override_normalization_and_transfer_ticket_revocation_guard() {
    let h = setup_http_harness();
    let ws = h.dir.path().join("workspace");
    std::fs::write(ws.join("asset.bin"), b"binary-ticket-payload").expect("write asset");

    // 1. `%6dode=remote` (percent-encoded key) and `Mode=remote` (mixed-case key) are strictly
    // parsed as `mode=remote` rather than silently ignored.
    for uri in ["/mcp?%6dode=remote", "/mcp?Mode=remote"] {
        let (st, init_body) = mcp_rpc(
            &h.app,
            uri,
            &h.rw_token,
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "1.0" }
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "uri={uri}: {init_body}");
        let instr = init_body["result"]["instructions"].as_str().unwrap_or("");
        assert!(
            instr.contains("Remote") || instr.contains("remote"),
            "expected remote mode instructions for {uri}, got: {instr}"
        );
    }

    // 2. Ambiguous / invalid percent-encoded or mixed-case override keys fail closed with `400 Bad Request`.
    for bad_uri in [
        "/mcp?%6dode=bogus",
        "/mcp?Mode=bogus",
        "/mcp?mode=code&%4dode=remote",
        "/mcp?%73urface=unified&Surface=split",
        "/mcp?%63wd=relative/path",
        "/mcp?Max_Output_Tokens=99999999",
    ] {
        let (st, body) = mcp_rpc(&h.app, bad_uri, &h.rw_token, "tools/list", json!({})).await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 Bad Request for {bad_uri}, got {st}: {body}"
        );
    }

    // 3. Issue a `/transfer/{ticket}` with `ro_token`, verify 200 OK download, then revoke `ro_id`
    // and confirm `/transfer/{ticket}` is immediately rejected at middleware with 401 Unauthorized.
    let ticket_resp = mcp_call_tool(
        &h.app,
        &h.ro_token,
        "Explore",
        json!({
            "code": r#"
                const t = await tools.transfer({ action: "download_ticket", path: "asset.bin" });
                text(JSON.stringify(t));
            "#
        }),
    )
    .await;
    let dl_path = extract_cell_json(&ticket_resp)["download_path"]
        .as_str()
        .expect("download_path")
        .to_owned();

    let ok_dl = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&dl_path)
                .header("host", "127.0.0.1:42373")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_dl.status(), StatusCode::OK);
    let dl_bytes = ok_dl.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(dl_bytes.as_ref(), b"binary-ticket-payload");

    // Revoke `ro_id` on disk and invalidate auth cache.
    {
        let mut store = Store::load(&h.auth_file).unwrap();
        store.credentials.get_mut(&h.ro_id).unwrap().revoked = true;
        store.save(&h.auth_file).unwrap();
    }

    let revoked_dl = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&dl_path)
                .header("host", "127.0.0.1:42373")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked_dl.status(), StatusCode::UNAUTHORIZED);
    let _ = h.hand;
}
