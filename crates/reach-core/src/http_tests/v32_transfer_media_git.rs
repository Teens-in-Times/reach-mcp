use super::*;
use std::fs;
use std::process::Command;

fn sample_wav_bytes() -> Vec<u8> {
    // Minimal 44-byte valid PCM WAV header + 8 bytes of silence.
    let mut wav = Vec::with_capacity(52);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(44u32).to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&(16u32).to_le_bytes());
    wav.extend_from_slice(&(1u16).to_le_bytes());
    wav.extend_from_slice(&(1u16).to_le_bytes());
    wav.extend_from_slice(&(8000u32).to_le_bytes());
    wav.extend_from_slice(&(8000u32).to_le_bytes());
    wav.extend_from_slice(&(1u16).to_le_bytes());
    wav.extend_from_slice(&(8u16).to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&(8u32).to_le_bytes());
    wav.extend_from_slice(&[0x80u8; 8]);
    wav
}

fn sample_mp4_bytes() -> Vec<u8> {
    let mut mp4 = Vec::with_capacity(32);
    mp4.extend_from_slice(&[
        0, 0, 0, 0x18, b'f', b't', b'y', b'p', b'i', b's', b'o', b'm',
    ]);
    mp4.extend_from_slice(&[
        0, 0, 0x02, 0, b'i', b's', b'o', b'm', b'm', b'p', b'4', b'1',
    ]);
    mp4.extend_from_slice(&[0, 0, 0, 8, b'm', b'd', b'a', b't']);
    mp4
}

#[tokio::test]
async fn v32_native_mcp_audio_and_blob_and_base64_chunk_and_ticket() {
    let f = fixture(240);
    let wav = sample_wav_bytes();
    let mp4 = sample_mp4_bytes();
    fs::write(f.root.path().join("voice.wav"), &wav).unwrap();
    fs::write(f.root.path().join("clip.mp4"), &mp4).unwrap();

    // 1. Auto-read WAV emits native MCP audio ContentBlock + Lean summary without base64 leak.
    let audio_resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({ "code": r#"return await tools.read("voice.wav");"# }),
    )
    .await;
    assert_ne!(audio_resp["result"]["isError"], true, "{audio_resp}");
    let blocks = audio_resp["result"]["content"].as_array().unwrap();
    let summary_text = blocks[0]["text"].as_str().unwrap();
    assert!(
        summary_text.contains("voice.wav") && summary_text.contains("audio/wav"),
        "expected lean audio summary: {summary_text}"
    );
    assert!(
        !summary_text.contains("UklGR"),
        "base64 audio data must not leak into text summary: {summary_text}"
    );
    let audio_block = blocks
        .iter()
        .find(|b| b["type"] == "audio")
        .unwrap_or_else(|| panic!("expected native MCP audio block, got: {blocks:?}"));
    assert_eq!(audio_block["mimeType"], "audio/wav");
    assert!(audio_block["data"].as_str().unwrap().starts_with("UklGR"));

    // 2. read("clip.mp4", { emit_blob: true }) emits EmbeddedResource (BlobResourceContents).
    let blob_resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({ "code": r#"return await tools.read("clip.mp4", { emit_blob: true });"# }),
    )
    .await;
    assert_ne!(blob_resp["result"]["isError"], true, "{blob_resp}");
    let blob_blocks = blob_resp["result"]["content"].as_array().unwrap();
    let res_block = blob_blocks
        .iter()
        .find(|b| b["type"] == "resource")
        .unwrap_or_else(|| panic!("expected MCP resource block, got: {blob_blocks:?}"));
    assert_eq!(res_block["resource"]["mimeType"], "video/mp4");
    assert!(res_block["resource"]["blob"].as_str().unwrap().len() >= 16);

    // 3. Chunked base64 read + download_ticket option on read()
    let chunk_resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                const c = await tools.read("clip.mp4", { encoding: "base64", byte_offset: 0, max_bytes: 16 });
                const m = await tools.read("clip.mp4", { download_ticket: true });
                text(JSON.stringify({
                    chunk_bytes: c.bytes,
                    chunk_total: c.total_bytes,
                    chunk_eof: c.eof,
                    has_b64: typeof c.data_base64 === "string" && c.data_base64.length > 0,
                    meta_kind: m.kind,
                    ticket_path: m.download_path
                }));
            "#
        }),
    )
    .await;
    let cv = cell_json(&chunk_resp);
    assert_eq!(cv["chunk_bytes"], 16);
    assert_eq!(cv["chunk_total"], mp4.len());
    assert_eq!(cv["chunk_eof"], false);
    assert_eq!(cv["has_b64"], true);
    assert_eq!(cv["meta_kind"], "video");
    let ticket_path = cv["ticket_path"].as_str().unwrap();
    assert!(ticket_path.starts_with("/transfer/rt_"), "{cv}");
}

#[tokio::test]
async fn v32_http_files_and_transfer_ticket_range_put_and_security() {
    let f = fixture(240);
    let payload = b"0123456789abcdef";
    let utf8_name = "测试文件.bin";
    fs::write(f.root.path().join(utf8_name), payload).unwrap();

    // 1. Issue ticket via cold `transfer` primitive
    let issue_resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": format!(
                r#"const t = await tools.transfer({{ action: "download_ticket", path: {utf8_name:?} }}); text(JSON.stringify(t));"#
            )
        }),
    )
    .await;
    let tv = cell_json(&issue_resp);
    let dl_path = tv["download_path"].as_str().unwrap().to_owned();
    assert!(dl_path.starts_with("/transfer/rt_"), "{tv}");

    // 2. GET /transfer/{ticket} returns 200 + Accept-Ranges + RFC 5987 Content-Disposition
    let res = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&dl_path)
                .header("host", "127.0.0.1:1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get("accept-ranges").unwrap(), "bytes");
    let cd = res
        .headers()
        .get("content-disposition")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cd.contains("filename*=UTF-8''"), "missing RFC5987 CD: {cd}");
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), payload);

    // 3. Range 206 Partial Content
    let range_res = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&dl_path)
                .header("host", "127.0.0.1:1")
                .header("range", "bytes=4-7")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(range_res.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range_res.headers().get("content-range").unwrap(),
        "bytes 4-7/16"
    );
    let part = range_res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(part.as_ref(), b"4567");

    // 4. HEAD with unsatisfiable range returns 416 with EMPTY body
    let head_416 = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("HEAD")
                .uri(&dl_path)
                .header("host", "127.0.0.1:1")
                .header("range", "bytes=99-100")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(head_416.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        head_416.headers().get("content-range").unwrap(),
        "bytes */16"
    );
    let empty = head_416.into_body().collect().await.unwrap().to_bytes();
    assert!(empty.is_empty(), "HEAD 416 must have empty body");

    // 5. Percent-encoded query token rejected on BOTH /transfer and /files
    let bad_q1 = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("{dl_path}?%74oken=secret"))
                .header("host", "127.0.0.1:1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_q1.status(), StatusCode::BAD_REQUEST);

    let bad_q2 = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/files?path=a.bin&%74oken=secret")
                .header("host", "127.0.0.1:1")
                .header("authorization", format!("Bearer {}", f.a))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_q2.status(), StatusCode::BAD_REQUEST);

    // 6. PUT /files streaming upload + If-Match OCC (strong, weak, mismatch, duplicate)
    let put_create = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/files?path=uploaded.bin")
                .header("host", "127.0.0.1:1")
                .header("authorization", format!("Bearer {}", f.a))
                .body(Body::from("hello-v1"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_create.status(), StatusCode::OK);
    let put_v1: Value =
        serde_json::from_slice(&put_create.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let sha1 = put_v1["sha256"].as_str().unwrap().to_owned();

    // Weak ETag is rejected per RFC 9110 strong comparison (412)
    let put_weak = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/files?path=uploaded.bin")
                .header("host", "127.0.0.1:1")
                .header("authorization", format!("Bearer {}", f.a))
                .header("if-match", format!("W/\"{}\"", &sha1[..12]))
                .body(Body::from("hello-v2"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_weak.status(), StatusCode::PRECONDITION_FAILED);

    // Strong ETag match succeeds (200)
    let put_strong = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/files?path=uploaded.bin")
                .header("host", "127.0.0.1:1")
                .header("authorization", format!("Bearer {}", f.a))
                .header("if-match", format!("\"{}\"", &sha1[..12]))
                .body(Body::from("hello-v2"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_strong.status(), StatusCode::OK);

    // Stale ETag returns 412 Precondition Failed
    let put_stale = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/files?path=uploaded.bin")
                .header("host", "127.0.0.1:1")
                .header("authorization", format!("Bearer {}", f.a))
                .header("if-match", format!("\"{sha1}\""))
                .body(Body::from("hello-v3"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_stale.status(), StatusCode::PRECONDITION_FAILED);

    // Duplicate If-Match headers rejected fail-closed with 400
    let put_dup = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/files?path=uploaded.bin")
                .header("host", "127.0.0.1:1")
                .header("authorization", format!("Bearer {}", f.a))
                .header("if-match", "\"aaaa\"")
                .header("if-match", "\"bbbb\"")
                .body(Body::from("hello-v4"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_dup.status(), StatusCode::BAD_REQUEST);

    // 7. Live credential revocation immediately invalidates previously issued ticket
    let mut store = Store::load(&f.auth).unwrap();
    let cred_id = store
        .credentials
        .iter()
        .find(|(_, c)| c.principal == "a")
        .unwrap()
        .0
        .clone();
    store.credentials.get_mut(&cred_id).unwrap().revoked = true;
    store.save(&f.auth).unwrap();

    let revoked_res = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&dl_path)
                .header("host", "127.0.0.1:1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked_res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn v32_git_ast_grep_and_shell_compact_e2e() {
    let f = fixture(240);

    // Initialize a real temporary git repo inside workspace root.
    let run_git = |args: &[&str]| {
        let status = Command::new("git")
            .current_dir(f.root.path())
            .args(args)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .status()
            .expect("git installed");
        assert!(status.success(), "git {args:?} failed");
    };
    run_git(&["init", "-b", "main"]);
    fs::write(
        f.root.path().join("lib.rs"),
        "// alpha comment\nfn alpha_fn() -> i32 {\n    42\n}\n",
    )
    .unwrap();
    run_git(&["add", "lib.rs"]);
    run_git(&["commit", "-m", "initial commit"]);
    fs::write(
        f.root.path().join("lib.rs"),
        "// alpha comment\nfn alpha_fn() -> i32 {\n    43\n}\n",
    )
    .unwrap();

    // 1. Cold `git`: status, diff, log, blame (contiguous folding)
    let git_resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                const st = await tools.git({ op: "status" });
                const df = await tools.git({ op: "diff", path: "lib.rs" });
                const lg = await tools.git({ op: "log", limit: 5 });
                const bl = await tools.git({ op: "blame", path: "lib.rs" });
                text(JSON.stringify({
                    branch: st.branch,
                    clean: st.clean,
                    diff_has_43: df.diff.includes("+    43"),
                    log_len: lg.commits.length,
                    blame_spans: bl.spans.length
                }));
            "#
        }),
    )
    .await;
    let gv = cell_json(&git_resp);
    assert_eq!(gv["branch"], "main");
    assert_eq!(gv["clean"], false);
    assert_eq!(gv["diff_has_43"], true);
    assert_eq!(gv["log_len"], 1);
    assert!(gv["blame_spans"].as_u64().unwrap() >= 1, "{gv}");

    // 2. AST `grep({ kind: ["function"] })` filters out comments when `ast` feature is enabled,
    //    or returns a clear InvalidArguments error when `ast` is disabled.
    let grep_resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                try {
                    const g = await tools.grep({ pattern: "alpha", path: "lib.rs", kind: ["definition"] });
                    text(JSON.stringify({ ok: true, lines: g.matches.map(m => m.line) }));
                } catch (e) {
                    text(JSON.stringify({ ok: false, err: String(e.message || e) }));
                }
            "#
        }),
    )
    .await;
    let astv = cell_json(&grep_resp);
    #[cfg(feature = "ast")]
    {
        assert_eq!(astv["ok"], true, "{astv}");
        assert_eq!(astv["lines"], json!([2]), "{astv}");
    }
    #[cfg(not(feature = "ast"))]
    {
        assert_eq!(astv["ok"], false, "{astv}");
        assert!(astv["err"].as_str().unwrap().contains("ast"), "{astv}");
    }

    // 3. Opt-in shell `compact: "auto"` folds repetitive build noise & spills full output
    let compact_cmd = if cfg!(windows) {
        r#"1..40 | ForEach-Object { Write-Output "   Compiling crate_$_ v0.1.0" }; Write-Output "    Finished dev profile""#
    } else {
        r#"for i in $(seq 1 40); do echo "   Compiling crate_$i v0.1.0"; done; echo "    Finished dev profile""#
    };
    let compact_cmd_js = serde_json::to_string(compact_cmd).unwrap();
    let sh_resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": format!(r#"
                const cmd = {compact_cmd_js};
                const r = await tools.sh({{ command: cmd, compact: "auto" }});
                text(JSON.stringify({{
                    exit_code: r.exit_code,
                    has_folded: r.stdout.includes("Compiling"),
                    has_load_hint: r.stdout.includes('load("_out_'),
                    len: r.stdout.length
                }}));
            "#)
        }),
    )
    .await;
    let sv = cell_json(&sh_resp);
    assert_eq!(sv["exit_code"], 0, "{sv}");
    assert_eq!(sv["has_load_hint"], true, "{sv}");
    assert!(sv["len"].as_u64().unwrap() < 400, "{sv}");
}

#[tokio::test]
async fn v32_round1_audit_regressions() {
    let f = fixture(240);
    fs::write(f.root.path().join("ftyp_note.txt"), "the ftyp box in MP4\n").unwrap();
    fs::write(
        f.root.path().join("flac_note.txt"),
        "fLaC is a lossless codec\n",
    )
    .unwrap();
    fs::create_dir_all(f.root.path().join("sub_dir")).unwrap();

    // 1. UTF-8 text files starting with magic-like prefixes stay Text, not MediaMeta.
    let txt_resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                const a = await tools.read("ftyp_note.txt");
                const b = await tools.read("flac_note.txt");
                text(JSON.stringify({
                    a_content: a.text,
                    b_content: b.text,
                    a_kind: a.kind || null,
                    b_kind: b.kind || null
                }));
            "#
        }),
    )
    .await;
    let tv = cell_json(&txt_resp);
    assert!(
        tv["a_content"]
            .as_str()
            .unwrap_or("")
            .contains("the ftyp box"),
        "{tv}"
    );
    assert!(
        tv["b_content"]
            .as_str()
            .unwrap_or("")
            .contains("fLaC is a lossless"),
        "{tv}"
    );
    assert!(tv["a_kind"].is_null(), "{tv}");
    assert!(tv["b_kind"].is_null(), "{tv}");

    // 2. emit_blob on a directory is rejected.
    let dir_resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                try {
                    await tools.read("sub_dir", { emit_blob: true });
                    text(JSON.stringify({ rejected: false }));
                } catch (e) {
                    text(JSON.stringify({ rejected: true, msg: String(e) }));
                }
            "#
        }),
    )
    .await;
    let dv = cell_json(&dir_resp);
    assert_eq!(dv["rejected"], true, "{dv}");

    // 3. Cross-credential transfer.revoke cannot revoke another credential's ticket.
    let mint_resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                const t = await tools.transfer({ action: "download_ticket", path: "ftyp_note.txt" });
                text(JSON.stringify({ ticket: t.ticket }));
            "#
        }),
    )
    .await;
    let ticket = cell_json(&mint_resp)["ticket"].as_str().unwrap().to_owned();
    let cross_revoke = tool(
        &f,
        &f.b,
        "Exec",
        json!({
            "code": format!(
                r#"const r = await tools.transfer({{ action: "revoke", ticket: {ticket:?} }}); text(JSON.stringify(r));"#
            )
        }),
    )
    .await;
    assert_eq!(cell_json(&cross_revoke)["revoked"], false, "{cross_revoke}");

    // 4. stderr-only shell compact: "auto" appends load("_out_...") hint to stderr.
    let stderr_cmd = if cfg!(windows) {
        r#"1..40 | ForEach-Object { [Console]::Error.WriteLine("   Compiling crate_$_ v0.1.0") }; [Console]::Error.WriteLine("    Finished dev profile")"#
    } else {
        r#"for i in $(seq 1 40); do echo "   Compiling crate_$i v0.1.0" >&2; done; echo "    Finished dev profile" >&2"#
    };
    let stderr_cmd_js = serde_json::to_string(stderr_cmd).unwrap();
    let sh_err = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": format!(r#"
                const cmd = {stderr_cmd_js};
                const r = await tools.sh({{ command: cmd, compact: "auto" }});
                text(JSON.stringify({{
                    stdout_empty: r.stdout.length === 0,
                    err_has_load: r.stderr.includes('load("_out_'),
                    err_len: r.stderr.length
                }}));
            "#)
        }),
    )
    .await;
    let sev = cell_json(&sh_err);
    assert_eq!(sev["stdout_empty"], true, "{sev}");
    assert_eq!(sev["err_has_load"], true, "{sev}");
    assert!(sev["err_len"].as_u64().unwrap() < 400, "{sev}");

    // 5. git blame [A, B, A] preserves author/date on non-adjacent repeated commit A.
    let repo = f.root.path().join("blame_aba");
    fs::create_dir_all(&repo).unwrap();
    let run_git = |args: &[&str], author: &str, email: &str| {
        let out = std::process::Command::new("git")
            .current_dir(&repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", author)
            .env("GIT_AUTHOR_EMAIL", email)
            .env("GIT_COMMITTER_NAME", author)
            .env("GIT_COMMITTER_EMAIL", email)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-b", "main"], "Alice", "alice@example.com");
    fs::write(repo.join("aba.txt"), "line1_a\nline2_a\nline3_a\n").unwrap();
    run_git(&["add", "aba.txt"], "Alice", "alice@example.com");
    run_git(&["commit", "-m", "commit A"], "Alice", "alice@example.com");
    fs::write(repo.join("aba.txt"), "line1_a\nline2_b\nline3_a\n").unwrap();
    run_git(&["add", "aba.txt"], "Bob", "bob@example.com");
    run_git(&["commit", "-m", "commit B"], "Bob", "bob@example.com");

    let blame_resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                const r = await tools.git({ op: "blame", cwd: "blame_aba", path: "aba.txt" });
                text(JSON.stringify(r.spans));
            "#
        }),
    )
    .await;
    let spans = cell_json(&blame_resp);
    let arr = spans.as_array().unwrap();
    assert_eq!(arr.len(), 3, "{spans}");
    assert_eq!(arr[0]["author"], "Alice", "{spans}");
    assert_eq!(arr[1]["author"], "Bob", "{spans}");
    assert_eq!(arr[2]["author"], "Alice", "{spans}");
    assert_eq!(arr[0]["hash"], arr[2]["hash"], "{spans}");
}
