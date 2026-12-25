use super::super::*;
use super::harness::TestEnv;
use crate::auth::Store;
use base64::Engine;
use serde_json::Value as JsonValue;

#[tokio::test]
async fn limits_termination_shell_cancel_revocation_and_image_validation() {
    let env = TestEnv::new();
    let p = env.issue("dev", &["read", "exec", "tasks"]);

    // Infinite loop yields and terminates cleanly.
    let yielded = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: "while (true) {}".into(),
                yield_ms: Some(60),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(yielded.status, CellStatus::Yielded);
    let stopped = env
        .hand
        .code_mode
        .cancel_cell(&p, &yielded.cell_id)
        .await
        .unwrap();
    assert_eq!(stopped.status, CellStatus::Terminated);

    // ArrayBuffer 64 MiB cap rejects oversized allocation cleanly with RangeError.
    let ab = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    try { new Uint8Array(100 * 1024 * 1024); text("AB_OK"); }
                    catch (e) { text("AB_ERR:" + e.name); }
                "#
                .into(),
                yield_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(ab.render().0.contains("AB_ERR:RangeError"), "{ab:?}");

    // setTimeout pending cap at 256.
    let timers = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    let n = 0;
                    try { for (let i = 0; i < 300; i++) { setTimeout(() => {}, 60000); n++; } }
                    catch (e) { text("timers=" + n); }
                "#
                .into(),
                yield_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(timers.render().0.contains("timers=256"), "{timers:?}");

    // store() enforces 64-key cap and 256-byte key cap in-cell.
    let st = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    try { store("k".repeat(300), 1); text("LONG_OK"); } catch (e) { text("long_key_err"); }
                    let n = 0;
                    try { for (let i = 0; i < 70; i++) { store("k" + i, i); n++; } } catch (e) { text("keys=" + n); }
                "#
                .into(),
                yield_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let st_txt = st.render().0;
    assert!(
        st_txt.contains("long_key_err") && st_txt.contains("keys=64"),
        "{st_txt}"
    );

    // image() validates MIME allowlist & base64, and does NOT serialize `data` into JSON.
    let b64 = base64::engine::general_purpose::STANDARD.encode(b"pngbytes");
    let img_ok = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: format!(r#"image("data:image/png;base64,{b64}"); text("ok");"#),
                yield_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(img_ok.status, CellStatus::Completed, "{img_ok:?}");
    assert_eq!(img_ok.render().1.len(), 1);
    let serialized = serde_json::to_string(&img_ok).unwrap();
    assert!(
        !serialized.contains(&b64),
        "image data must not be duplicated in JSON"
    );

    for bad in [
        r#"image("https://example.com/a.png");"#,
        r#"image("data:image/svg+xml;base64,PHN2Zz4=");"#,
        r#"image("data:image/png;base64,!!!not-base64!!!");"#,
    ] {
        let r = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: bad.into(),
                    yield_ms: None,
                    max_output_tokens: None,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r.status, CellStatus::Failed, "{bad}");
    }

    // Live revocation stops subsequent nested tools.* inside an already-running cell.
    let rev_p = env.issue("rev", &["read"]);
    let running = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            rev_p.clone(),
            true,
            ExecArgs {
                code: r#"
                    await new Promise(r => setTimeout(r, 150));
                    try { await tools.info(); text("STILL_ALLOWED"); }
                    catch (e) { text("REVOKED_OK:" + e.message); }
                "#
                .into(),
                yield_ms: Some(30),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(running.status, CellStatus::Yielded);
    let mut store = Store::load(&env.auth_file).unwrap();
    store
        .credentials
        .get_mut(&rev_p.credential_id)
        .unwrap()
        .revoked = true;
    store.save(&env.auth_file).unwrap();
    let after_rev = env
        .hand
        .code_mode
        .wait(
            &rev_p,
            WaitArgs {
                id: Some(running.cell_id),
                wait_ms: Some(3000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        after_rev.render().0.contains("REVOKED_OK:"),
        "{after_rev:?}"
    );

    // Terminating a cell with an active Shell task cancels the child Shell task too.
    #[cfg(windows)]
    let sleep_cmd = "Start-Sleep -Seconds 30";
    #[cfg(not(windows))]
    let sleep_cmd = "sleep 30";
    let sh_cell = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                code: format!(r#"await tools.sh({{ command: {sleep_cmd:?}, timeout_s: 30 }});"#),
                yield_ms: Some(300),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(sh_cell.status, CellStatus::Yielded);
    let _ = env
        .hand
        .code_mode
        .cancel_cell(&p, &sh_cell.cell_id)
        .await
        .unwrap();
    for _ in 0..120 {
        if env.hand.code_mode.inflight_tool_calls() == 0 && env.hand.jobs.active_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        env.hand.code_mode.inflight_tool_calls(),
        0,
        "terminating cell must cancel its in-flight Shell task"
    );
    assert_eq!(
        env.hand.jobs.active_count(),
        0,
        "terminating cell must drain active durable jobs"
    );
}

#[tokio::test]
async fn review_fixes_rab_budgets_deadline_audit_cancel_and_piggyback() {
    let env = TestEnv::new();
    let p = env.issue("dev", &["read", "write", "exec", "tasks"]);

    #[cfg(windows)]
    let sleep_cmd = "Start-Sleep -Seconds 30";
    #[cfg(not(windows))]
    let sleep_cmd = "sleep 30";

    // F9: Resizable ArrayBuffers are rejected (including constructor alias & getter TOCTOU),
    // while fixed ArrayBuffers and TypedArray .buffer continue working.
    // F12: Forbidden globals deleted, dynamic import rejected, as_settled Map, stream_settled,
    // content iterable, and clearTimeout.
    let sandbox = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    const checks = [];
                    const expectRange = (name, fn) => {
                        try { fn(); checks.push(name + ":FAIL"); }
                        catch (e) { checks.push(name + ":" + (e instanceof RangeError ? "OK" : e.name)); }
                    };
                    expectRange("rab_ctor", () => new ArrayBuffer(0, { maxByteLength: 1024 }));
                    const Ctor = new Uint8Array(0).buffer.constructor;
                    expectRange("rab_alias", () => new Ctor(0, { maxByteLength: 1024 }));
                    expectRange("rab_reflect", () => Reflect.construct(ArrayBuffer, [0, { maxByteLength: 1024 }]));
                    const fixed = new ArrayBuffer(16);
                    checks.push("fixed_inst:" + (fixed instanceof ArrayBuffer));
                    checks.push("fixed_slice:" + fixed.slice(0, 4).byteLength);
                    checks.push("u8_inst:" + (new Uint8Array(4).buffer instanceof ArrayBuffer));
                    if (typeof fixed.resize === "function") {
                        expectRange("rab_resize", () => fixed.resize(8));
                    }
                    let reads = 0;
                    const toctou = new ArrayBuffer(16, { get maxByteLength() { return reads++ ? 1024 : undefined; } });
                    checks.push("toctou_fixed:" + (!toctou.resizable && toctou.byteLength === 16));

                    checks.push("globals:" + [typeof Atomics, typeof SharedArrayBuffer, typeof WebAssembly].join(","));
                    try { await import("./x.js"); checks.push("dyn_import:FAIL"); }
                    catch { checks.push("dyn_import:OK"); }

                    const map = new Map([["a", Promise.resolve(1)], ["b", Promise.reject(new Error("no"))]]);
                    const seen = {};
                    await stream_settled(map, (r) => { seen[r.index] = r.status; });
                    checks.push("map:" + seen.a + "," + seen.b);

                    let fired = false;
                    const tid = setTimeout(() => { fired = true; }, 10);
                    clearTimeout(tid);
                    await new Promise((r) => setTimeout(r, 40));
                    checks.push("clearTimeout:" + (!fired));

                    text(checks.join(" "));
                    content([{ type: "text", text: "c1" }, { type: "text", text: "c2" }]);
                "#
                .into(),
                yield_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(sandbox.status, CellStatus::Completed, "{sandbox:?}");
    let txt = sandbox.render().0;
    for needle in [
        "rab_ctor:OK",
        "rab_alias:OK",
        "rab_reflect:OK",
        "fixed_inst:true",
        "fixed_slice:4",
        "u8_inst:true",
        "toctou_fixed:true",
        "globals:undefined,undefined,undefined",
        "dyn_import:OK",
        "map:fulfilled,rejected",
        "clearTimeout:true",
        "c1",
        "c2",
    ] {
        assert!(txt.contains(needle), "missing {needle} in:\n{txt}");
    }

    // F12: Static import is rejected at compile/link time.
    let static_imp = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"import x from "fs"; text(x);"#.into(),
                yield_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(static_imp.status, CellStatus::Failed);

    // F8: Exhausting 64 MiB ArrayBuffer budget and accessing Uint8Array.buffer fails cleanly (no abort).
    let f8 = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"globalThis.keep = new ArrayBuffer(64 * 1024 * 1024); new Uint8Array(16).buffer; text("NO");"#
                    .into(),
                yield_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(f8.status, CellStatus::Failed, "{f8:?}");

    // F11: Pending nested tool input bytes are capped at 16 MiB per cell.
    let f11 = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    const big = "x".repeat(3_500_000);
                    let rejected = false;
                    for (let i = 0; i < 6; i++) {
                        try { tools.info({ pad: big }).catch(() => {}); }
                        catch (e) { if (String(e).includes("input buffer exceeded")) { rejected = true; break; } }
                    }
                    text("rejected=" + rejected);
                "#
                .into(),
                yield_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(f11.status, CellStatus::Completed, "{f11:?}");
    assert!(f11.render().0.contains("rejected=true"), "{f11:?}");

    // F6: inject_reply_images enforces aggregate 16 MiB base64 budget per nested reply.
    let make_img = |len: usize| crate::image::Image {
        path: PathBuf::from("pic.png"),
        mime_type: "image/png".into(),
        bytes: len,
        sha256: "0".repeat(64),
        width: Some(1),
        height: Some(1),
        original_width: None,
        original_height: None,
        resized: false,
        download_path: None,
        data: "A".repeat(len),
    };
    let ok_reply =
        crate::results::Reply::Read(crate::files::ReadEntry::Image(make_img(6 * 1024 * 1024)));
    let mut ok_val = serde_json::to_value(&ok_reply).unwrap();
    inject_reply_images(&ok_reply, &mut ok_val);
    assert!(ok_val.get("data").is_some());

    let huge_reply =
        crate::results::Reply::Read(crate::files::ReadEntry::Image(make_img(17 * 1024 * 1024)));
    let mut huge_val = serde_json::to_value(&huge_reply).unwrap();
    inject_reply_images(&huge_reply, &mut huge_val);
    assert!(huge_val.get("data").is_none());
    assert_eq!(huge_val["data_omitted"], JsonValue::Bool(true));

    // F3: Single cell launching 32 slow shells cannot starve global_tool_slots (32) for another cell.
    let hog = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                code: format!(
                    r#"
                        for (let i = 0; i < 32; i++) {{
                            tools.sh({{ command: {sleep_cmd:?}, timeout_s: 30 }}).catch(() => {{}});
                        }}
                        yield_control();
                        await new Promise(r => setTimeout(r, 30000));
                    "#
                ),
                yield_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(hog.status, CellStatus::Yielded);
    let hog_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while env.hand.code_mode.inflight_tool_calls() == 0
        && tokio::time::Instant::now() < hog_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        env.hand.code_mode.inflight_tool_calls() > 0,
        "hog cell did not start any in-flight tool call within 5s"
    );
    let fast_other = tokio::time::timeout(
        Duration::from_secs(5),
        env.hand.code_mode.execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"const info = await tools.info(); text("ok:" + !!info);"#.into(),
                yield_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        ),
    )
    .await
    .expect("second cell must not be starved by 32 pending calls in first cell")
    .unwrap();
    assert!(fast_other.render().0.contains("ok:true"));
    let _ = env
        .hand
        .code_mode
        .cancel_cell(&p, &hog.cell_id)
        .await
        .unwrap();
    for _ in 0..100 {
        if env.hand.code_mode.inflight_tool_calls() == 0 && env.hand.jobs.active_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        env.hand.code_mode.inflight_tool_calls(),
        0,
        "hog cell in-flight Shell calls did not drain within 5s after cancel_cell"
    );
    assert_eq!(
        env.hand.jobs.active_count(),
        0,
        "hog cell jobs did not drain within 5s after cancel_cell"
    );

    // F16: Queued non-Shell file mutation is cancelled when cell terminates before it starts.
    let target_file = env.dir.path().join("queued_never_written.txt");
    let queued = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                code: format!(
                    r#"
                        for (let i = 0; i < 8; i++) {{
                            tools.sh({{ command: {sleep_cmd:?}, timeout_s: 30 }}).catch(() => {{}});
                        }}
                        await new Promise(r => setTimeout(r, 250));
                        tools.write({{ path: "queued_never_written.txt", content: "nope" }}).catch((e) => {{
                            if (String(e).includes("invalid_arguments")) text("BAD_WRITE_ARGS");
                        }});
                        await new Promise(r => setTimeout(r, 100));
                        yield_control();
                        await new Promise(r => setTimeout(r, 30000));
                    "#
                ),
                yield_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!queued.render().0.contains("BAD_WRITE_ARGS"));
    assert_eq!(queued.status, CellStatus::Yielded);
    let _ = env
        .hand
        .code_mode
        .cancel_cell(&p, &queued.cell_id)
        .await
        .unwrap();
    for _ in 0..100 {
        if env.hand.code_mode.inflight_tool_calls() == 0 && env.hand.jobs.active_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !target_file.exists(),
        "queued Write should have been cancelled when cell terminated"
    );

    // F19: Pre-cancelled TerminalOpen fails without creating a terminal session.
    let term_p = env.issue("term_dev", &["terminal"]);
    let Err(term_err) = env
        .hand
        .execute_for_cancellable(
            &term_p,
            "ProcOpen",
            serde_json::json!({ "pty": true }),
            Arc::new(AtomicBool::new(true)),
            None,
            None,
        )
        .await
    else {
        panic!("expected pre-cancelled TerminalOpen to fail");
    };
    assert_eq!(term_err.code, Code::Interrupted);
    assert!(env.hand.terminals.list("term_dev").is_empty());

    // F4: Denied (revoked) nested tool calls write audit rows with ok=false.
    let rev = env.issue("audit_rev", &["read"]);
    let rev_cell = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            rev.clone(),
            true,
            ExecArgs {
                code: r#"
                    yield_control();
                    await new Promise(r => setTimeout(r, 150));
                    try { await tools.info(); } catch {}
                "#
                .into(),
                yield_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let mut store = Store::load(&env.auth_file).unwrap();
    store
        .credentials
        .get_mut(&rev.credential_id)
        .unwrap()
        .revoked = true;
    store.save(&env.auth_file).unwrap();
    let _ = env
        .hand
        .code_mode
        .wait(
            &rev,
            WaitArgs {
                id: Some(rev_cell.cell_id),
                wait_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let audit_path = env.hand.config.state_dir.join("audit.jsonl");
    let audit_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let audit_log = loop {
        let content = std::fs::read_to_string(&audit_path).unwrap_or_default();
        let has_info = content.lines().any(|l| {
            l.contains("\"audit_rev\"") && l.contains("\"code:Info\"") && l.contains("\"ok\":false")
        });
        let has_shell = content
            .lines()
            .any(|l| l.contains("\"code:Shell\"") && l.contains("\"ok\":false"));
        if (has_info && has_shell) || tokio::time::Instant::now() >= audit_deadline {
            break content;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    };
    assert!(
        audit_log.lines().any(|l| l.contains("\"audit_rev\"")
            && l.contains("\"code:Info\"")
            && l.contains("\"ok\":false")),
        "expected denied code:Info audit entry in:\n{audit_log}"
    );
    assert!(
        audit_log
            .lines()
            .any(|l| l.contains("\"code:Shell\"") && l.contains("\"ok\":false")),
        "expected cancelled code:Shell audit entry in:\n{audit_log}"
    );

    // F2 + F5: Hard deadline firing before yield_time_ms returns Terminated + is_error() == true.
    let short_env = TestEnv::new();
    short_env
        .hand
        .code_mode
        .set_cell_lifetime_for_test(Duration::from_millis(150));
    let sp = short_env.issue("short", &["read"]);
    let expired = short_env
        .hand
        .code_mode
        .execute(
            Arc::new(short_env.hand.clone()),
            sp,
            true,
            ExecArgs {
                code: "while (true) {}".into(),
                yield_ms: Some(5_000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(expired.status, CellStatus::Terminated, "{expired:?}");
    assert!(expired.error.is_some(), "{expired:?}");
    assert!(expired.is_error(), "{expired:?}");

    // F20 + F21: Grep retains file_hashes when hitting limit mid-file, and files_only prints (v=hash).
    std::fs::write(env.dir.path().join("multi.txt"), "hit1\nhit2\nhit3\nhit4\n").unwrap();
    let grep_lim = env
        .hand
        .execute_for(
            &p,
            "Grep",
            serde_json::json!({ "pattern": "hit", "limit": 2 }),
        )
        .await
        .unwrap();
    let grep_json = serde_json::to_value(&grep_lim).unwrap();
    assert_eq!(grep_json["matches"].as_array().unwrap().len(), 2);
    assert!(
        grep_json["file_hashes"].get("multi.txt").is_some(),
        "file_hashes missing multi.txt on limit cutoff: {grep_json}"
    );
    let grep_fo = env
        .hand
        .execute_for(
            &p,
            "Grep",
            serde_json::json!({ "pattern": "hit", "files_only": true }),
        )
        .await
        .unwrap();
    let fo_rendered = crate::format::reply(&grep_fo);
    assert!(
        fo_rendered.contains("multi.txt (v="),
        "files_only render missing (v=hash): {fo_rendered}"
    );

    // F18: Delayed Shell failure (wait_seconds: 0) still exposes error_context on Tasks and Poll.
    std::fs::write(env.dir.path().join("err.rs"), "fn main() { oops }\n").unwrap();
    #[cfg(windows)]
    let fail_cmd =
        "Start-Sleep -Milliseconds 200; [Console]::Error.WriteLine(' --> err.rs:1:13'); exit 1";
    #[cfg(not(windows))]
    let fail_cmd = "sleep 0.2; echo ' --> err.rs:1:13' >&2; exit 1";
    let sh_reply = env
        .hand
        .execute_for(&p, "Sh", serde_json::json!({ "command": fail_cmd }))
        .await
        .unwrap();
    let sh_json = serde_json::to_value(&sh_reply).unwrap();
    assert_eq!(sh_json["exit_code"], 1, "{sh_json}");
    assert!(
        sh_json.get("submitted_ms").is_none()
            && sh_json.get("stdout_stored").is_none()
            && sh_json.get("stderr_stored").is_none(),
        "Sh wire projection must omit internal telemetry: {sh_json}"
    );
    let ctx = sh_json["error_context"].as_array();
    assert!(
        ctx.is_some_and(|a| !a.is_empty()),
        "Sh report missing error_context after non-zero exit: {sh_json}"
    );

    // Code Mode durable tasks without explicit operation_id (or with null) remain ephemeral
    // (`caller_id = false`), while explicit operation_id preserves `caller_id = true`.
    let explicit_id = Uuid::new_v4();
    let eph = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                code: format!(
                    r#"
                        const w1 = await tools.write({{ path: "e1.txt", content: "1" }});
                        const w2 = await tools.write({{ path: "e2.txt", content: "2", operation_id: null }});
                        const w3 = await tools.write({{ path: "e3.txt", content: "3", operation_id: {id:?} }});
                        text(JSON.stringify([w1.id, w2.id, w3.id]));
                    "#,
                    id = explicit_id.to_string(),
                ),
                yield_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(eph.status, CellStatus::Completed, "{eph:?}");
    let out_text = match &eph.items[0] {
        OutputItem::Text { text } => text,
        other => panic!("expected text output, got {other:?}"),
    };
    let ids: Vec<String> = serde_json::from_str(out_text).unwrap();
    let is_caller_id = |id_str: &str| {
        let tid = Uuid::parse_str(id_str).unwrap();
        let t = env.hand.jobs.get_owned(&p.id, tid).unwrap();
        t.record.lock().unwrap().caller_id
    };
    assert!(
        !is_caller_id(&ids[0]),
        "omitted operation_id must be ephemeral"
    );
    assert!(
        !is_caller_id(&ids[1]),
        "null operation_id must be ephemeral"
    );
    assert!(
        is_caller_id(&ids[2]),
        "explicit operation_id must retain caller_id"
    );
}
