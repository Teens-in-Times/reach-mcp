use super::*;
use std::process::Command;

fn minimal_1x1_png() -> Vec<u8> {
    let img = image::RgbaImage::from_pixel(1, 1, image::Rgba([255, 0, 0, 255]));
    let mut out = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgba8(img)
        .write_to(&mut out, image::ImageFormat::Png)
        .expect("encode 1x1 png");
    out.into_inner()
}

fn minimal_wav() -> Vec<u8> {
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

#[tokio::test]
async fn v33_module0_transfer_schema_ast_grep_flac_blame_and_image_ticket() {
    let f = fixture(200);

    // 1. TransferArgs rejects removed dead fields & accepts revoke_ticket alias + ttl_s up to 900.
    let bad_args = serde_json::from_value::<crate::operation::TransferArgs>(json!({
        "action": "download_ticket",
        "path": "a.txt",
        "max_uses": 5
    }));
    assert!(
        bad_args.is_err(),
        "removed dead field max_uses must be rejected"
    );

    let sample = f.root.path().join("sample.txt");
    std::fs::write(&sample, "hello v3.3").unwrap();
    let ticket_res = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                const t = await tools.transfer({ action: "download_ticket", path: "sample.txt", ttl_s: 900 });
                const rev = await tools.transfer({ action: "revoke_ticket", ticket: t.ticket });
                text(JSON.stringify({ ticket: t.ticket, expires_in_s: t.expires_in_s, revoked: rev.revoked }));
            "#
        }),
    )
    .await;
    assert_ne!(ticket_res["result"]["isError"], true, "{ticket_res}");
    let tv = cell_json(&ticket_res);
    assert_eq!(tv["expires_in_s"], 900, "{tv}");
    assert_eq!(tv["revoked"], true, "{tv}");

    // 2. AST grep({ kind: ["definition"] }) must not starve when >limit comment lines precede definition.
    let mut rs_lines = String::new();
    for i in 1..=20 {
        rs_lines.push_str(&format!("// comment {i} mentioning target_sym\n"));
    }
    rs_lines.push_str("fn other() {}\nfn other2() {}\nfn other3() {}\nfn other4() {}\n");
    rs_lines.push_str("fn target_sym() -> i32 { 42 }\n");
    std::fs::write(f.root.path().join("starve.rs"), &rs_lines).unwrap();
    let grep_res = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                const g = await tools.grep({
                    pattern: "target_sym",
                    path: "starve.rs",
                    kind: ["definition"],
                    limit: 5,
                    max_per_file: 1
                });
                text(JSON.stringify({ lines: g.matches.map(m => m.line) }));
            "#
        }),
    )
    .await;
    #[cfg(feature = "ast")]
    {
        assert_ne!(grep_res["result"]["isError"], true, "{grep_res}");
        let gv = cell_json(&grep_res);
        assert_eq!(gv["lines"], json!([25]), "AST grep must hit line 25: {gv}");
    }
    #[cfg(not(feature = "ast"))]
    {
        let _ = grep_res;
    }

    // 3. RFC 8089 file URI builder (Windows drive + Unicode + spaces + POSIX).
    assert_eq!(
        crate::files::path_to_file_uri(std::path::Path::new(r"D:\dir\中文 clip.mp4")),
        "file:///D:/dir/%E4%B8%AD%E6%96%87%20clip.mp4"
    );
    assert_eq!(
        crate::files::path_to_file_uri(std::path::Path::new("/tmp/a b.mp4")),
        "file:///tmp/a%20b.mp4"
    );

    // 4. FLAC magic tightening: plain UTF-8 starting with "fLaC" must not sniff as audio/flac.
    assert!(crate::media::sniff_magic(b"fLaC is a lossless codec\n").is_none());
    let mut real_flac = vec![b'f', b'L', b'a', b'C', 0x00, 0x00, 0x00, 34];
    real_flac.extend_from_slice(&[0u8; 34]);
    assert_eq!(
        crate::media::sniff_magic(&real_flac).map(|m| m.mime_type),
        Some("audio/flac")
    );

    // 5. read(image, { download_ticket: true }) attaches working /transfer/<ticket> download_path.
    let png = minimal_1x1_png();
    std::fs::write(f.root.path().join("dot.png"), &png).unwrap();
    let img_ticket_res = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                const r = await tools.read("dot.png", { download_ticket: true });
                text(JSON.stringify({ download_path: r.download_path }));
            "#
        }),
    )
    .await;
    assert_ne!(
        img_ticket_res["result"]["isError"], true,
        "{img_ticket_res}"
    );
    let dl_path = cell_json(&img_ticket_res)["download_path"]
        .as_str()
        .expect("image download_path")
        .to_owned();
    assert!(dl_path.starts_with("/transfer/rt_"), "{dl_path}");
    let dl_resp = f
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
    assert_eq!(dl_resp.status(), StatusCode::OK);
    let dl_bytes = dl_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(dl_bytes.as_ref(), png.as_slice());

    // 6. git blame with end_line without start_line must return InvalidArguments.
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
    run_git(&["add", "starve.rs"]);
    run_git(&["commit", "-m", "add starve.rs"]);
    let blame_res = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                try {
                    await tools.git({ op: "blame", path: "starve.rs", end_line: 10 });
                    return "UNEXPECTED_OK";
                } catch (e) {
                    return String(e.message || e);
                }
            "#
        }),
    )
    .await;
    let blame_txt = result_text(&blame_res);
    assert!(
        blame_txt.contains("start_line"),
        "git blame must reject end_line without start_line: {blame_txt}"
    );
}

#[tokio::test]
async fn v33_module_a_and_b_friction_and_security_guardrails() {
    let f = fixture(200);

    // 1. Nested object { meta, sheet: image, clip: audio } auto-emits native MCP media blocks without leaking base64.
    std::fs::write(f.root.path().join("dot.png"), minimal_1x1_png()).unwrap();
    std::fs::write(f.root.path().join("tone.wav"), minimal_wav()).unwrap();
    let nested_media = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                const sheet = await tools.read("dot.png");
                const clip = await tools.read("tone.wav");
                return { qc: "PASS", sheet, clip };
            "#
        }),
    )
    .await;
    assert_ne!(nested_media["result"]["isError"], true, "{nested_media}");
    let blocks = nested_media["result"]["content"].as_array().unwrap();
    let summary_txt = blocks[0]["text"].as_str().unwrap();
    assert!(summary_txt.contains("PASS"), "{summary_txt}");
    assert!(
        !summary_txt.contains("iVBORw0"),
        "PNG base64 leaked: {summary_txt}"
    );
    assert!(
        !summary_txt.contains("UklGR"),
        "WAV base64 leaked: {summary_txt}"
    );
    assert!(
        blocks
            .iter()
            .any(|b| b["type"] == "image" && b["mimeType"] == "image/png"),
        "expected native MCP image block: {blocks:?}"
    );
    assert!(
        blocks
            .iter()
            .any(|b| b["type"] == "audio" && b["mimeType"] == "audio/wav"),
        "expected native MCP audio block: {blocks:?}"
    );

    // 2. 1500-line pretty-printed JSON read with raw: true + JSON.parse in one call.
    let mut big_json = String::from("{\n");
    for i in 0..1498 {
        let comma = if i + 1 < 1498 { "," } else { "" };
        big_json.push_str(&format!("  \"k{i}\": {i}{comma}\n"));
    }
    big_json.push_str("}\n");
    std::fs::write(f.root.path().join("big.json"), &big_json).unwrap();

    let json_res = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                const r = await tools.read({ path: "big.json", raw: true, limit: 2000 });
                const parsed = JSON.parse(r.text);
                text(JSON.stringify({ keys: Object.keys(parsed).length, last: parsed.k1497, truncated: !!r.truncated }));
            "#
        }),
    )
    .await;
    assert_ne!(json_res["result"]["isError"], true, "{json_res}");
    let jv = cell_json(&json_res);
    assert_eq!(jv["keys"], 1498, "{jv}");
    assert_eq!(jv["last"], 1497, "{jv}");
    assert_eq!(jv["truncated"], false, "{jv}");

    // 3. tools.edit batch precheck collects multiple mismatches atomically (0 disk writes).
    std::fs::write(f.root.path().join("e1.txt"), "alpha\nbeta\n").unwrap();
    std::fs::write(f.root.path().join("e2.txt"), "gamma\ndelta\n").unwrap();
    let edit_res = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                await tools.read("e1.txt");
                await tools.read("e2.txt");
                try {
                    await tools.edit({
                        files: [
                            { path: "e1.txt", edits: [
                                { old_string: "alpha", new_string: "ALPHA" },
                                { old_string: "MISSING_ONE", new_string: "X" }
                            ]},
                            { path: "e2.txt", edits: [
                                { old_string: "MISSING_TWO", new_string: "Y" }
                            ]}
                        ]
                    });
                    return "UNEXPECTED_OK";
                } catch (e) {
                    return String(e.message || e);
                }
            "#
        }),
    )
    .await;
    let edit_txt = result_text(&edit_res);
    assert!(
        edit_txt.contains("2 edit error(s)")
            && edit_txt.contains("e1.txt")
            && edit_txt.contains("e2.txt"),
        "batch precheck must collect diagnostics across both files: {edit_txt}"
    );
    assert_eq!(
        std::fs::read_to_string(f.root.path().join("e1.txt")).unwrap(),
        "alpha\nbeta\n",
        "failed batch edit must remain 100% atomic"
    );

    // 4. grep invalid regex recovery hint & delete({ if_exists: true }).
    let ux_res = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                let regexHint = "";
                try {
                    await tools.grep({ pattern: "return {", path: "e1.txt" });
                } catch (e) {
                    regexHint = String(e.message || e);
                }
                const del = await tools.delete({ path: "does_not_exist.txt", if_exists: true });
                text(JSON.stringify({ regexHint, not_found: del.not_found, status: del.status }));
            "#
        }),
    )
    .await;
    assert_ne!(ux_res["result"]["isError"], true, "{ux_res}");
    let uv = cell_json(&ux_res);
    assert!(
        uv["regexHint"]
            .as_str()
            .unwrap_or("")
            .contains("fixed_strings: true"),
        "grep regex error must suggest fixed_strings: {uv}"
    );
    assert_eq!(
        uv["not_found"], true,
        "delete if_exists must return not_found=true: {uv}"
    );

    // 5. Cancel on an already-finished failed cell returns non-error with already_finished: true.
    let yielded = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "yield_ms": 250,
            "code": r#"
                await new Promise(r => setTimeout(r, 450));
                throw new Error("boom_after_yield");
            "#
        }),
    )
    .await;
    let cid = yielded_cell_id(&yielded);
    tokio::time::sleep(std::time::Duration::from_millis(650)).await;
    let cancel_done = tool(&f, &f.a, "Cancel", json!({ "id": cid })).await;
    assert_ne!(
        cancel_done["result"]["isError"], true,
        "Cancel on already-finished failed cell must not set isError: {cancel_done}"
    );
    let cancel_txt = result_text(&cancel_done);
    assert!(
        cancel_txt.contains("already_finished: true"),
        "Cancel must report already_finished: true: {cancel_txt}"
    );

    // 6. proc_read idle_ms + screen: true (and conflict with view: "stream").
    let proc_cmd = if cfg!(windows) {
        r#"Write-Output "PROC_HELLO"; Start-Sleep -Seconds 3"#
    } else {
        r#"echo "PROC_HELLO"; sleep 3"#
    };
    let proc_cmd_js = serde_json::to_string(proc_cmd).unwrap();
    let proc_res = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": format!(r#"
                const p = await tools.proc_open({{ command: {proc_cmd_js}, pty: false }});
                const r1 = await tools.proc_read({{ id: p.id, wait_ms: 4000, wait_for: "PROC_HELLO" }});
                const r2 = await tools.proc_read({{ id: p.id, screen: true, wait_ms: 0 }});
                let conflictErr = "";
                try {{
                    await tools.proc_read({{ id: p.id, screen: true, view: "stream", wait_ms: 0 }});
                }} catch (e) {{
                    conflictErr = String(e.message || e);
                }}
                await tools.proc_send({{ id: p.id, close: true }});
                text(JSON.stringify({{
                    has_idle_ms: typeof r1.idle_ms === "number",
                    has_screen: !!(r2.screen && Array.isArray(r2.screen.lines)),
                    conflict_ok: conflictErr.includes("screen: true")
                }}));
            "#)
        }),
    )
    .await;
    assert_ne!(proc_res["result"]["isError"], true, "{proc_res}");
    let pv = cell_json(&proc_res);
    assert_eq!(pv["has_idle_ms"], true, "{pv}");
    assert_eq!(pv["has_screen"], true, "{pv}");
    assert_eq!(pv["conflict_ok"], true, "{pv}");

    // 7. Sensitive path protection hook blocks writes & PUT /files to .git/hooks/* and .ssh/id_*.
    std::fs::create_dir_all(f.root.path().join(".git/hooks")).unwrap();
    std::fs::create_dir_all(f.root.path().join(".ssh")).unwrap();
    let hook_res = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r##"
                let gitErr = "";
                let sshErr = "";
                try {
                    await tools.write({ path: ".git/hooks/pre-commit", content: "#!/bin/sh\necho pwn\n" });
                } catch (e) { gitErr = String(e.message || e); }
                try {
                    await tools.write({ path: ".ssh/id_rsa", content: "fake-key\n" });
                } catch (e) { sshErr = String(e.message || e); }
                text(JSON.stringify({ gitErr, sshErr }));
            "##
        }),
    )
    .await;
    let hv = cell_json(&hook_res);
    assert!(
        hv["gitErr"]
            .as_str()
            .unwrap_or("")
            .contains("Sensitive path write blocked"),
        "git hook write must be blocked: {hv}"
    );
    assert!(
        hv["sshErr"]
            .as_str()
            .unwrap_or("")
            .contains("Sensitive path write blocked"),
        "ssh key write must be blocked: {hv}"
    );
    assert!(!f.root.path().join(".git/hooks/pre-commit").exists());
    assert!(!f.root.path().join(".ssh/id_rsa").exists());

    let put_hook = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/files?path=.git/hooks/pre-commit")
                .header("host", "127.0.0.1:1")
                .header("authorization", format!("Bearer {}", f.a))
                .body(Body::from("#!/bin/sh\necho pwn\n"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        put_hook.status(),
        StatusCode::FORBIDDEN,
        "PUT /files to .git/hooks must be blocked by policy hook"
    );

    // 8. Read-only principal blocked from PUT /files, outer Split Exec, AND nested Explore JS mutations (0 escape).
    let put_ro = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/files?path=ro_blocked.txt")
                .header("host", "127.0.0.1:1")
                .header("authorization", format!("Bearer {}", f.read))
                .body(Body::from("blocked"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        put_ro.status(),
        StatusCode::FORBIDDEN,
        "read-only token must be forbidden from PUT /files"
    );

    let ro_exec = tool(
        &f,
        &f.read,
        "Exec",
        json!({ "code": r#"await tools.write({ path: "ro_escape.txt", content: "nope" });"# }),
    )
    .await;
    assert!(
        ro_exec["error"].is_object() || ro_exec["result"]["isError"] == true,
        "read-only token must be denied outer Exec in split surface: {ro_exec}"
    );

    let ro_explore = tool(
        &f,
        &f.read,
        "Explore",
        json!({
            "code": r#"
                let writeBlocked = false;
                let shellBlocked = false;
                let uploadHintBlocked = false;
                try {
                    await tools.write({ path: "ro_escape.txt", content: "nope" });
                } catch (_) { writeBlocked = true; }
                try {
                    await tools.shell("echo nope");
                } catch (_) { shellBlocked = true; }
                try {
                    await tools.transfer({ action: "upload_hint", path: "ro_escape.txt" });
                } catch (_) { uploadHintBlocked = true; }
                text(JSON.stringify({ writeBlocked, shellBlocked, uploadHintBlocked }));
            "#
        }),
    )
    .await;
    assert_ne!(ro_explore["result"]["isError"], true, "{ro_explore}");
    let rv = cell_json(&ro_explore);
    assert_eq!(rv["writeBlocked"], true, "{rv}");
    assert_eq!(rv["shellBlocked"], true, "{rv}");
    assert_eq!(rv["uploadHintBlocked"], true, "{rv}");
    assert!(!f.root.path().join("ro_escape.txt").exists());

    // 9. Short-lived ephemeral TTL credential is rejected with 401 once expired.
    let mut store = Store::load(&f.auth).unwrap();
    let (eph_id, eph_tok) = store
        .issue("ephemeral", "short", vec!["read".into()], Some(10))
        .unwrap();
    store.credentials.get_mut(&eph_id).unwrap().expires_at =
        Some(crate::util::now_secs().saturating_sub(1));
    store.save(&f.auth).unwrap();
    let (exp_status, _, _) = rpc(&f, Some(&eph_tok), "tools/list", json!({})).await;
    assert_eq!(
        exp_status,
        StatusCode::UNAUTHORIZED,
        "expired TTL credential must be rejected with 401"
    );
}
