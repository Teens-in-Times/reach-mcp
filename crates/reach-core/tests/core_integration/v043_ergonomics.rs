use crate::common;

use common::{HandFixture, PrincipalSpec, TestWorkspaceBuilder, cell_text};
use reach_core::{
    Config,
    auth::Principal,
    code_mode::{CodeMode, ExecArgs, InputsArg},
    engine::Hand,
};
use serde_json::json;
use std::fs;

fn setup_v043_fixture(ws: TestWorkspaceBuilder) -> (HandFixture, Principal, Principal) {
    let fx = HandFixture::with_workspace(ws.build());
    let rw = fx.principal(PrincipalSpec::custom("v043-user", &["*"]).with_cred_id("cred-v043"));
    let wo = fx.principal(
        PrincipalSpec::custom("v043-user", &["write", "edit"]).with_cred_id("cred-v043"),
    );
    (fx, rw, wo)
}

#[test]
fn v043_host_adaptive_output_token_precedence() {
    let dir = tempfile::tempdir().unwrap();
    let mut p = PrincipalSpec::custom("v043-user", &["*"])
        .with_cred_id("cred-v043")
        .build(dir.path());

    // 1. Default without client profile -> 10_000
    assert_eq!(p.effective_max_output_tokens(10_000), 10_000);

    // 2. Client profile (Antigravity 2_200, Claude 6_000) applies when server default is 10_000
    p.client_default_max_output_tokens = Some(2_200);
    assert_eq!(p.effective_max_output_tokens(10_000), 2_200);
    p.client_default_max_output_tokens = Some(6_000);
    assert_eq!(p.effective_max_output_tokens(10_000), 6_000);

    // 3. Explicit non-default server config overrides client profile
    assert_eq!(p.effective_max_output_tokens(4_500), 4_500);

    // 4. Credential cap overrides client profile & server default
    p.max_output_tokens = Some(3_000);
    assert_eq!(p.effective_max_output_tokens(10_000), 3_000);
    // Explicit per-call cannot exceed credential cap
    assert_eq!(p.cap_explicit_max_output_tokens(Some(9_000)), Some(3_000));

    // 5. Request header/query override overrides client profile, still capped by credential
    p.request_max_output_tokens = Some(2_500);
    assert_eq!(p.effective_max_output_tokens(10_000), 2_500);
    p.request_max_output_tokens = Some(5_000);
    assert_eq!(p.effective_max_output_tokens(10_000), 3_000);
}

#[tokio::test]
async fn v043_grep_seeds_occ_write_conflict_and_write_only_scrub() {
    let (fx, rw, wo) = setup_v043_fixture(
        TestWorkspaceBuilder::new().file_utf8("target.rs", "fn alpha() {}\nfn beta() {}\n"),
    );

    // 1. grep -> edit works WITHOUT calling read first (implicit OCC seeded by grep)
    let _ = fx
        .exec_ok(
            &rw,
            "Grep",
            json!({ "pattern": "alpha", "path": "target.rs" }),
        )
        .await;

    let edit_json = fx
        .exec_ok(
            &rw,
            "Edit",
            json!({
                "path": "target.rs",
                "old_string": "fn alpha() {}",
                "new_string": "fn alpha_v2() {}"
            }),
        )
        .await;
    let seam = edit_json["files"][0]["seam_preview"]
        .as_str()
        .expect("single-file edit should attach seam_preview");
    assert!(seam.contains("alpha_v2"), "seam_preview: {seam}");
    assert!(seam.len() <= 240);

    // 2. write conflict on unread existing file (readable cred) surfaces current v=<sha8> and line count
    fx.workspace.write_utf8("unread.rs", "a\nb\nc\n");
    let rw_err = fx
        .exec_err(
            &rw,
            "Write",
            json!({ "path": "unread.rs", "content": "overwrite" }),
        )
        .await;
    assert!(
        rw_err.message.contains("current v=") && rw_err.message.contains("3 lines"),
        "expected current v= & 3 lines, got: {}",
        rw_err.message
    );

    // 3. write conflict on write-only (!can_read) cred MUST NOT leak current v= or line count
    let wo_err = fx
        .exec_err(
            &wo,
            "Write",
            json!({ "path": "unread.rs", "content": "overwrite" }),
        )
        .await;
    wo_err.assert_write_only_scrubbed(&[], &[]);
    assert!(
        !wo_err.message.contains("current v=")
            && !wo_err.message.contains("3 lines")
            && !wo_err.recovery.contains("current v="),
        "write-only conflict leaked hash or line count: msg={} rec={}",
        wo_err.message,
        wo_err.recovery
    );

    // 4. AmbiguousMatch includes ±2-line contexts on rw, scrubbed on write-only
    fx.workspace.write_utf8(
        "dup.rs",
        "let a = 1;\nfoo();\nlet b = 2;\nfoo();\nlet c = 3;\n",
    );
    let _ = fx.exec_ok(&rw, "Read", json!({ "path": "dup.rs" })).await;
    let rw_amb = fx
        .exec_err(
            &rw,
            "Edit",
            json!({ "path": "dup.rs", "old_string": "foo();", "new_string": "bar();" }),
        )
        .await;
    let rw_amb_both = rw_amb.combined_text();
    assert!(
        rw_amb_both.contains("let a = 1") && rw_amb_both.contains("let b = 2"),
        "expected inline ±2-line context on rw AmbiguousMatch, got: {rw_amb_both}"
    );

    let wo_amb = fx
        .exec_err(
            &wo,
            "Edit",
            json!({ "path": "dup.rs", "old_string": "foo();", "new_string": "bar();" }),
        )
        .await;
    wo_amb.assert_write_only_scrubbed(&["let a = 1", "let b = 2"], &[]);

    // 5. Write-only edit receipt scrubs seam_preview
    let wo_json = fx
        .exec_ok(
            &wo,
            "Edit",
            json!({
                "path": "target.rs",
                "old_string": "fn beta() {}",
                "new_string": "fn beta_v2() {}"
            }),
        )
        .await;
    assert!(
        wo_json["files"][0].get("seam_preview").is_none(),
        "write-only edit leaked seam_preview: {wo_json}"
    );
}

#[tokio::test]
async fn v043_auto_full_read_400_lines_and_aliases() {
    let content350: String = (1..=350).map(|i| format!("line {i}\n")).collect();
    let content850: String = (1..=850).map(|i| format!("line {i}\n")).collect();
    let (fx, p, _) = setup_v043_fixture(
        TestWorkspaceBuilder::new()
            .file_utf8("medium.txt", &content350)
            .file_utf8("large.txt", &content850)
            .file_utf8("sub/a.rs", "fn needle(x) {}\n"),
    );

    // <= 400 lines and <= 16 KiB returns full file without truncation
    let r350 = fx
        .exec_ok(&p, "Read", json!({ "path": "medium.txt" }))
        .await;
    assert_eq!(r350["total_lines"], 350);
    assert!(
        r350.get("next_offset").is_none(),
        "350-line file should not paginate: {r350}"
    );
    assert!(r350["text"].as_str().unwrap().contains("350: line 350"));

    // > 800 lines paginates at default 200 lines
    let r850 = fx.exec_ok(&p, "Read", json!({ "path": "large.txt" })).await;
    assert_eq!(r850["total_lines"], 850);
    assert_eq!(r850["next_offset"], 201);

    // Aliases: Glob { path }, Grep { file_glob, literal }, Shell { timeout_ms, wait_seconds }
    let g = fx
        .exec_ok(&p, "Glob", json!({ "pattern": "*.rs", "path": "sub" }))
        .await;
    assert_eq!(g["matches"].as_array().unwrap().len(), 1);

    let gr = fx
        .exec_ok(
            &p,
            "Grep",
            json!({ "pattern": "needle(x)", "file_glob": "*.rs", "literal": true }),
        )
        .await;
    assert_eq!(gr["matches"].as_array().unwrap().len(), 1);

    // Shell timeout_ms > 86_400_000 is rejected; conflicting timeout_s + timeout_ms rejected
    assert!(
        fx.hand
            .execute_for(
                &p,
                "Shell",
                json!({ "command": "echo ok", "timeout_ms": 90_000_000 })
            )
            .await
            .is_err()
    );
    assert!(
        fx.hand
            .execute_for(
                &p,
                "Shell",
                json!({ "command": "echo ok", "timeout_s": 5, "timeout_ms": 5000 })
            )
            .await
            .is_err()
    );
    // ExecArgs accepts timeout_ms alias for yield_ms
    let parsed_exec: ExecArgs =
        serde_json::from_value(json!({ "code": "return 1;", "timeout_ms": 2500 })).unwrap();
    assert_eq!(parsed_exec.yield_ms, Some(2500));
}

#[tokio::test]
async fn v043_v8_spill_query_and_idempotent_wait_cell() {
    let (fx, p, _) = setup_v043_fixture(TestWorkspaceBuilder::new());
    let other = Principal {
        credential_id: "cred-other".into(),
        id: "other".into(),
        ..p.clone()
    };

    // 1. Native Rust load(key, { section, grep, offset, limit }) inside V8 worker
    let out = fx
        .run_cell_raw(
            &p,
            false,
            ExecArgs {
                code: r#"
                    store("doc", "=== alpha ===\nline1\nneedle_hit\nline3\n\n=== beta ===\nb1\nb2\nb3\nb4");
                    const sec = load("doc", { section: "alpha" });
                    const miss = load("doc", { section: "missing" });
                    const gr = load("doc", { section: "alpha", grep: "needle", context: 1 });
                    const lit = load("doc", { section: "alpha", grep: "[unclosed" });
                    const paged = load("doc", { section: "beta", offset: 2, limit: 2 });
                    return { sec, miss, gr, lit, paged };
                "#
                .into(),
                inputs: InputsArg::default(),
                cwd: Some(fx.root().to_path_buf()),
                yield_ms: Some(15_000),
                max_output_tokens: None,
            },
        )
        .await
        .expect("exec spill_query");
    let combined = cell_text(&out.items);
    assert!(combined.contains("needle_hit"), "combined: {combined}");
    assert!(
        combined.contains("available: alpha, beta"),
        "combined: {combined}"
    );
    assert!(
        combined.contains("invalid regex syntax, auto-matched as literal"),
        "combined: {combined}"
    );
    assert!(combined.contains("next_offset=4"), "combined: {combined}");

    // 2. Idempotent Wait on finished cell (first Wait consumes, second Wait returns already_finished)
    let yielded = fx
        .run_cell_raw(
            &p,
            false,
            ExecArgs {
                code: "await new Promise(r => setTimeout(r, 150)); return 'done';".into(),
                inputs: InputsArg::default(),
                cwd: Some(fx.root().to_path_buf()),
                yield_ms: Some(10),
                max_output_tokens: None,
            },
        )
        .await
        .expect("yielded cell");
    let cid = yielded.cell_id.clone();
    let first = fx
        .hand
        .code_mode
        .wait_cell(&p, &cid, Some(5_000), None)
        .await
        .expect("first wait");
    assert!(!first.already_finished);

    let second = fx
        .hand
        .code_mode
        .wait_cell(&p, &cid, Some(1_000), None)
        .await
        .expect("second idempotent wait");
    assert!(second.already_finished);

    // Other principal still gets uniform NotFound
    assert!(
        fx.hand
            .code_mode
            .wait_cell(&other, &cid, Some(1_000), None)
            .await
            .is_err()
    );
}

async fn http_mcp_rpc(
    app: &axum::Router,
    token: &str,
    session_id: Option<&str>,
    method: &str,
    params: serde_json::Value,
) -> (
    axum::http::StatusCode,
    serde_json::Value,
    axum::http::HeaderMap,
) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let mut req = axum::http::Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("authorization", format!("Bearer {token}"));
    if let Some(sid) = session_id {
        req = req.header("Mcp-Session-Id", sid);
    }
    let resp = app
        .clone()
        .oneshot(
            req.body(axum::body::Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": method,
                    "params": params
                })
                .to_string(),
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, body, headers)
}

#[tokio::test]
async fn v043_host_profile_boundaries_and_false_positives() {
    let dir = tempfile::tempdir().unwrap();
    let home = reach_core::ReachHome::new(dir.path().join(".reach_home"));
    fs::create_dir_all(home.root()).unwrap();
    let mut store = reach_core::auth::Store::default();
    let (_, token) = store
        .issue("host-profile", "HP", vec!["*".into()], Some(600))
        .unwrap();
    let (_, bot_token) = store
        .issue("host-profile-bot", "HPBot", vec!["*".into()], Some(600))
        .unwrap();
    store.save(&home.credentials_file()).unwrap();

    let mut cfg = Config::for_home(&home, dir.path().to_path_buf());
    cfg.listen = "127.0.0.1:1".parse().unwrap();
    cfg.admin_listen = None;
    let mut hand = Hand::open(cfg).expect("open Hand");
    hand.code_mode = std::sync::Arc::new(CodeMode::with_worker_exe(std::path::PathBuf::from(
        env!("CARGO_BIN_EXE_reach"),
    )));
    let app = reach_core::http::router(hand, tokio_util::sync::CancellationToken::new());

    // Expected caps per clientInfo.name:
    // - "Antigravity" / "agy-cli" -> 2_200 tokens (truncates 16_000-byte payload)
    // - "Claude-Code" -> 6_000 tokens (fits 16_000 bytes, truncates 32_000 bytes)
    // - "strategy-bot" / "legacy-client" / "imagery-mcp" -> default 10_000 tokens (fits 32_000 bytes)
    let cases = [
        ("Antigravity", 2_200usize, true, true),
        ("agy-cli", 2_200, true, true),
        ("Claude-Code", 6_000, false, true),
        ("strategy-bot", 10_000, false, false),
        ("legacy-client", 10_000, false, false),
        ("imagery-mcp", 10_000, false, false),
    ];

    for (client_name, expected_cap, expect_trunc_16k, expect_trunc_32k) in cases {
        let (status, _, headers) = http_mcp_rpc(
            &app,
            &token,
            None,
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": client_name, "version": "1.0" }
            }),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK, "client={client_name}");
        let sid = headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        for (payload_len, expect_truncated) in [
            (16_000usize, expect_trunc_16k),
            (32_000usize, expect_trunc_32k),
        ] {
            let (call_status, body, _) = http_mcp_rpc(
                &app,
                &token,
                sid.as_deref(),
                "tools/call",
                json!({
                    "name": "Exec",
                    "arguments": {
                        "code": format!("text('x'.repeat({payload_len}));")
                    }
                }),
            )
            .await;
            assert_eq!(
                call_status,
                axum::http::StatusCode::OK,
                "client={client_name} len={payload_len}"
            );
            let txt = body["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_default();
            let is_truncated =
                txt.contains("truncated") || txt.contains("spilled") || txt.len() < payload_len;
            assert_eq!(
                is_truncated,
                expect_truncated,
                "client={client_name} expected cap={expected_cap} len={payload_len}: \
                 is_truncated={is_truncated}, txt_len={}",
                txt.len()
            );
        }
    }

    // End-to-end V8 -> Rust positional `tools.glob(pattern, dir)` returns workspace-relative
    // `m.path` directly readable by `tools.read(m.path)`.
    let sub_dir = dir.path().join("sub_glob");
    fs::create_dir_all(&sub_dir).unwrap();
    fs::write(sub_dir.join("mod_a.rs"), "pub const X: usize = 7;\n").unwrap();
    let (glob_status, glob_body, _) = http_mcp_rpc(
        &app,
        &token,
        None,
        "tools/call",
        json!({
            "name": "Exec",
            "arguments": {
                "code": r#"
                    const g = await tools.glob("*.rs", "sub_glob");
                    const r = await tools.read(g.matches[0].path);
                    return { path: g.matches[0].path, raw: r.raw_text };
                "#
            }
        }),
    )
    .await;
    assert_eq!(glob_status, axum::http::StatusCode::OK);
    let glob_txt = glob_body["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        glob_txt.contains("sub_glob/mod_a.rs") && glob_txt.contains("pub const X: usize = 7;"),
        "positional glob(pattern, dir) must keep workspace-relative m.path for tools.read: {glob_txt}"
    );

    // Concurrent credentials isolate their `clientInfo.name` host caps (`bot_token` 10_000
    // is unaffected when `token` initializes as `Antigravity` 2_200).
    let _ = http_mcp_rpc(
        &app,
        &bot_token,
        None,
        "initialize",
        json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "strategy-bot", "version": "1.0" }
        }),
    )
    .await;
    let _ = http_mcp_rpc(
        &app,
        &token,
        None,
        "initialize",
        json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "Antigravity", "version": "1.0" }
        }),
    )
    .await;

    let (bot_status, bot_body, _) = http_mcp_rpc(
        &app,
        &bot_token,
        None,
        "tools/call",
        json!({
            "name": "Exec",
            "arguments": { "code": "text('z'.repeat(16000));" }
        }),
    )
    .await;
    assert_eq!(bot_status, axum::http::StatusCode::OK);
    let bot_txt = bot_body["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        !bot_txt.contains("truncated") && !bot_txt.contains("spilled") && bot_txt.len() >= 16_000,
        "Antigravity initialize must not poison other credential's cap: len={}",
        bot_txt.len()
    );
}

#[tokio::test]
async fn v043_ambiguous_match_context_and_write_only_scrub() {
    let mut six_content = String::new();
    for i in 1..=6 {
        six_content.push_str(&format!("many_before_{i}\nmany_call();\nmany_after_{i}\n"));
    }
    let (fx, rw, wo) = setup_v043_fixture(
        TestWorkspaceBuilder::new()
            .file_utf8(
                "three_hits.rs",
                "ctx_before_1\n\
                 target_call();\n\
                 ctx_after_1\n\
                 sep_a\n\
                 ctx_before_2\n\
                 target_call();\n\
                 ctx_after_2\n\
                 sep_b\n\
                 ctx_before_3\n\
                 target_call();\n\
                 ctx_after_3\n",
            )
            .file_utf8("six_hits.rs", &six_content),
    );

    // 1. 2-5 hits (3 hits): readable cred gets `Match L...:` and ±2-line context for each hit
    let _ = fx
        .exec_ok(&rw, "Read", json!({ "path": "three_hits.rs" }))
        .await;

    let rw_err = fx
        .exec_err(
            &rw,
            "Edit",
            json!({
                "path": "three_hits.rs",
                "old_string": "target_call();",
                "new_string": "renamed_call();"
            }),
        )
        .await;
    let rw_both = rw_err.combined_text();
    assert!(
        rw_both.contains("Match L2:")
            && rw_both.contains("Match L6:")
            && rw_both.contains("Match L10:"),
        "expected Match L2:/L6:/L10: headers on 3-hit AmbiguousMatch, got: {rw_both}"
    );
    for needle in [
        "ctx_before_1",
        "ctx_after_1",
        "ctx_before_2",
        "ctx_after_2",
        "ctx_before_3",
        "ctx_after_3",
    ] {
        assert!(
            rw_both.contains(needle),
            "expected ±2-line context `{needle}` on 3-hit AmbiguousMatch, got: {rw_both}"
        );
    }

    // 2. >5 hits (6 hits): readable cred omits `Match L...:` context blocks
    let _ = fx
        .exec_ok(&rw, "Read", json!({ "path": "six_hits.rs" }))
        .await;

    let rw6_err = fx
        .exec_err(
            &rw,
            "Edit",
            json!({
                "path": "six_hits.rs",
                "old_string": "many_call();",
                "new_string": "other_call();"
            }),
        )
        .await;
    let rw6_both = rw6_err.combined_text();
    assert!(
        !rw6_both.contains("Match L")
            && !rw6_both.contains("many_before_")
            && !rw6_both.contains("many_after_"),
        "expected >5-hit AmbiguousMatch to omit context blocks, got: {rw6_both}"
    );

    // 3. `!can_read` write-only cred completely scrubs context headers and line content
    let wo_err = fx
        .exec_err(
            &wo,
            "Edit",
            json!({
                "path": "three_hits.rs",
                "old_string": "target_call();",
                "new_string": "renamed_call();"
            }),
        )
        .await;
    wo_err.assert_write_only_scrubbed(&["ctx_before_", "ctx_after_", "target_call"], &[]);
}

#[tokio::test]
async fn v043_write_replace_conflict_lines_and_write_only_scrub() {
    let (fx, rw, wo) = setup_v043_fixture(
        TestWorkspaceBuilder::new()
            .file_utf8("replace_target.rs", "line 1\nline 2\nline 3\nline 4\n"),
    );

    // 1. Readable cred (`can_read`) gets both `lines` and `current v=` on Write(Replace) conflict
    let rw_err = fx
        .exec_err(
            &rw,
            "Write",
            json!({
                "path": "replace_target.rs",
                "content": "replaced",
                "expected_sha256": "00000000"
            }),
        )
        .await;
    assert!(
        rw_err.message.contains("4 lines") && rw_err.message.contains("current v="),
        "expected 4 lines and current v= on rw Write(Replace) conflict, got: {}",
        rw_err.message
    );

    // 2. Write-only cred (`!can_read`) scrubs line count and hash from both message and recovery
    let wo_err = fx
        .exec_err(
            &wo,
            "Write",
            json!({
                "path": "replace_target.rs",
                "content": "replaced",
                "expected_sha256": "00000000"
            }),
        )
        .await;
    wo_err.assert_write_only_scrubbed(&["4 lines", "lines"], &[]);
}
