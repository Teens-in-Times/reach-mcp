use super::super::*;
use super::harness::TestEnv;
use crate::ShellKind;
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
                yield_time_ms: Some(60),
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
                yield_time_ms: None,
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
                yield_time_ms: None,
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
                yield_time_ms: None,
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
                yield_time_ms: None,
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
                    yield_time_ms: None,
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
                yield_time_ms: Some(30),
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
                cell_id: running.cell_id,
                yield_time_ms: Some(3000),
                max_output_tokens: None,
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
                code: format!(
                    r#"await tools.shell({{ command: {sleep_cmd:?}, wait_seconds: 30 }});"#
                ),
                yield_time_ms: Some(300),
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
        if env.hand.jobs.active_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let active = env.hand.jobs.active_count();
    assert_eq!(
        active, 0,
        "terminating cell must cancel its in-flight Shell task"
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
                yield_time_ms: Some(5000),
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
                yield_time_ms: None,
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
                yield_time_ms: None,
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
                yield_time_ms: Some(5000),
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
        data: "A".repeat(len),
    };
    let batch_reply = crate::results::Reply::ReadMany(crate::files::ReadBatch {
        files: vec![
            crate::files::ReadEntry::Image(make_img(6 * 1024 * 1024)),
            crate::files::ReadEntry::Image(make_img(6 * 1024 * 1024)),
            crate::files::ReadEntry::Image(make_img(6 * 1024 * 1024)),
        ],
    });
    let mut val = serde_json::to_value(&batch_reply).unwrap();
    inject_reply_images(&batch_reply, &mut val);
    let arr = val["files"].as_array().unwrap();
    assert!(arr[0].get("data").is_some());
    assert!(arr[1].get("data").is_some());
    assert!(arr[2].get("data").is_none());
    assert_eq!(arr[2]["data_omitted"], JsonValue::Bool(true));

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
                            tools.shell({{ command: {sleep_cmd:?}, wait_seconds: 30 }}).catch(() => {{}});
                        }}
                        yield_control();
                        await new Promise(r => setTimeout(r, 30000));
                    "#
                ),
                yield_time_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(hog.status, CellStatus::Yielded);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let fast_other = tokio::time::timeout(
        Duration::from_secs(5),
        env.hand.code_mode.execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"const info = await tools.info(); text("ok:" + !!info);"#.into(),
                yield_time_ms: Some(5000),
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
    for _ in 0..40 {
        if env.hand.jobs.active_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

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
                        for (let i = 0; i < 4; i++) {{
                            tools.shell({{ command: {sleep_cmd:?}, wait_seconds: 30 }}).catch(() => {{}});
                        }}
                        await new Promise(r => setTimeout(r, 250));
                        tools.write({{ path: "queued_never_written.txt", mode: "create", content: "nope" }}).catch((e) => {{
                            if (String(e).includes("invalid_arguments")) text("BAD_WRITE_ARGS");
                        }});
                        await new Promise(r => setTimeout(r, 100));
                        yield_control();
                        await new Promise(r => setTimeout(r, 30000));
                    "#
                ),
                yield_time_ms: Some(5000),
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
    for _ in 0..40 {
        if env.hand.jobs.active_count() == 0 {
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
            "TerminalOpen",
            serde_json::json!({}),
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
                yield_time_ms: Some(5000),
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
                cell_id: rev_cell.cell_id,
                yield_time_ms: Some(5000),
                max_output_tokens: None,
            },
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let audit_log = std::fs::read_to_string(env.dir.path().join("state/audit.jsonl")).unwrap();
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
                yield_time_ms: Some(5_000),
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
    let started_sh = env
        .hand
        .execute_for(
            &p,
            "Shell",
            serde_json::json!({ "command": fail_cmd, "wait_seconds": 0 }),
        )
        .await
        .unwrap();
    let task_id = serde_json::to_value(&started_sh).unwrap()["task_id"]
        .as_str()
        .unwrap()
        .to_string();
    let waited = env
        .hand
        .inspect_task(&p, uuid::Uuid::parse_str(&task_id).unwrap(), 10)
        .await
        .unwrap();
    let waited_json = serde_json::to_value(&waited).unwrap();
    assert_eq!(waited_json["status"], "exited", "{waited_json}");
    assert!(
        waited_json.get("submitted_ms").is_none()
            && waited_json.get("stdout_stored").is_none()
            && waited_json.get("stderr_stored").is_none(),
        "Tasks wire projection must omit internal telemetry: {waited_json}"
    );
    let ctx = waited_json["error_context"].as_array();
    assert!(
        ctx.is_some_and(|a| !a.is_empty()),
        "Tasks report missing error_context after delayed completion: {waited_json}"
    );
    let polled = env
        .hand
        .execute_for(&p, "Poll", serde_json::json!({ "task_id": task_id }))
        .await
        .unwrap();
    let polled_json = serde_json::to_value(&polled).unwrap();
    assert!(
        polled_json["error_context"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "Poll report missing error_context: {polled_json}"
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
                        const w1 = await tools.write({{ path: "e1.txt", mode: "create", content: "1" }});
                        const w2 = await tools.write({{ path: "e2.txt", mode: "create", content: "2", operation_id: null }});
                        const w3 = await tools.write({{ path: "e3.txt", mode: "create", content: "3", operation_id: {id:?} }});
                        text(JSON.stringify([w1.task_id, w2.task_id, w3.task_id]));
                    "#,
                    id = explicit_id.to_string(),
                ),
                yield_time_ms: Some(5000),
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

#[tokio::test]
async fn recursion_exception_store_yield_and_dual_engine_security_regressions() {
    let engines = [
        #[cfg(feature = "js-quickjs")]
        crate::JsEngine::QuickJs,
        #[cfg(feature = "js-v8")]
        crate::JsEngine::V8,
    ];
    assert!(!engines.is_empty());

    // Schema & catalog updates: engine-neutral runtime guide + new fields.
    let env0 = TestEnv::with_engine(engines[0]);
    let rw0 = env0.issue("schema-v072", &["*"]);
    let rw0_guide = crate::catalog::guide(&rw0, env0.dir.path(), ShellKind::Auto);
    assert!(
        !rw0_guide.contains("V8 worker") && !rw0_guide.contains("QuickJS"),
        "guide should be engine-neutral: {rw0_guide}"
    );
    let mut specs_with_term = env0.hand.code_mode.enabled_specs(&rw0, false);
    if !specs_with_term.iter().any(|s| s.op_name == "Terminals") {
        specs_with_term.push(crate::code_mode::ToolSpecEntry {
            js_name: "terminals".into(),
            op_name: "Terminals".into(),
            description: "List owned terminal sessions.".into(),
            read_only: true,
            cold: false,
            ts_signature: "terminals(): Promise<{ terminals: TermRec[] }>".into(),
            full_ts_signature: "terminals(): Promise<{ terminals: TermRec[] }>".into(),
            params: vec![],
        });
    }
    let exec_desc = render_tool_description("Exec", &specs_with_term, false);
    assert!(!exec_desc.contains("rel_path"), "{exec_desc}");
    assert!(!exec_desc.contains("mimeType"), "{exec_desc}");
    assert!(exec_desc.contains("type ShellRes="), "{exec_desc}");
    assert!(exec_desc.contains("type MutRes="), "{exec_desc}");
    assert!(exec_desc.contains("type FileEntry="), "{exec_desc}");
    assert!(exec_desc.contains("type TermRec="), "{exec_desc}");

    // 1. Infinite recursion fails cleanly without crashing the host, and next cell still runs.
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let p = env.issue("rec", &["read", "write"]);
        let rec = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: "function f() { return f(); } f();".into(),
                    yield_time_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(rec.status, CellStatus::Failed, "engine={engine:?} {rec:?}");

        let ok = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"text("after_recursion_ok");"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(ok.status, CellStatus::Completed, "engine={engine:?} {ok:?}");
        assert!(ok.render().0.contains("after_recursion_ok"));
    }

    // 2. QuickJS exception formatting must never mutually recurse on adversarial error objects.
    #[cfg(feature = "js-quickjs")]
    {
        let env = TestEnv::with_engine(crate::JsEngine::QuickJs);
        let p = env.issue("qjs-exc", &["read"]);
        let cases = [
            "const o = { toString() { throw o; } }; throw o;",
            "globalThis.String = 42; throw { toString() { return 'x'; } };",
            "globalThis.String = () => { throw new Error('str_boom'); }; throw { a: 1 };",
            "const e = new Error('msg'); Object.defineProperty(e, 'name', { get() { throw new Error('name_boom'); } }); Object.defineProperty(e, 'stack', { get() { throw new Error('stack_boom'); } }); throw e;",
        ];
        for (idx, code) in cases.iter().enumerate() {
            let res = env
                .hand
                .code_mode
                .execute(
                    Arc::new(env.hand.clone()),
                    p.clone(),
                    true,
                    ExecArgs {
                        code: (*code).into(),
                        yield_time_ms: Some(10_000),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(res.status, CellStatus::Failed, "case {idx}: {res:?}");
            assert!(res.error.is_some(), "case {idx}: {res:?}");
        }
        let alive = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: r#"text("qjs_exc_survived");"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(alive.status, CellStatus::Completed, "{alive:?}");
        assert!(alive.render().0.contains("qjs_exc_survived"));
    }

    // 3. store(k, undefined) OOM/tombstone fix, 64 deletes + fresh write, and yield_control() coalescing.
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let p = env.issue("store-yield", &["read", "write"]);

        // 3a. Delete 1000 non-existent keys then write "keep" -> "keep" persists.
        let c1 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        for (let i = 0; i < 1000; i++) store("ghost_" + i, undefined);
                        store("keep", "yes");
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c1.status, CellStatus::Completed, "engine={engine:?} {c1:?}");

        // 3b. Verify "keep" persisted, then populate 64 existing keys.
        let c2 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        text("keep=" + load("keep"));
                        store("keep", undefined);
                        for (let i = 0; i < 64; i++) store("k" + i, i);
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c2.status, CellStatus::Completed, "engine={engine:?} {c2:?}");
        assert!(
            c2.render().0.contains("keep=yes"),
            "engine={engine:?} {c2:?}"
        );

        // 3c. Delete all 64 existing keys then write "fresh" -> deletes applied before upserts.
        let c3 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        for (let i = 0; i < 64; i++) store("k" + i, undefined);
                        store("fresh", 99);
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c3.status, CellStatus::Completed, "engine={engine:?} {c3:?}");

        let c4 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"text(JSON.stringify({ fresh: load("fresh"), keys: store_keys() }));"#
                        .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c4.status, CellStatus::Completed, "engine={engine:?} {c4:?}");
        let v4: JsonValue = match &c4.items[0] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        assert_eq!(v4["fresh"], 99, "engine={engine:?} {v4}");
        assert_eq!(
            v4["keys"],
            serde_json::json!(["fresh"]),
            "engine={engine:?} {v4}"
        );

        // 3d. High-frequency yield_control() loop does not OOM and finishes cleanly.
        let cy = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        for (let i = 0; i < 50000; i++) yield_control();
                        text("yield_flood_ok");
                    "#
                    .into(),
                    yield_time_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let mut final_cy = cy;
        let mut yield_rounds = 0usize;
        while final_cy.status == CellStatus::Yielded && yield_rounds < 32 {
            yield_rounds += 1;
            final_cy = env
                .hand
                .code_mode
                .wait(
                    &p,
                    WaitArgs {
                        cell_id: final_cy.cell_id,
                        yield_time_ms: Some(10_000),
                        max_output_tokens: None,
                    },
                )
                .await
                .unwrap();
        }
        assert_eq!(
            final_cy.status,
            CellStatus::Completed,
            "engine={engine:?} {final_cy:?}"
        );
        assert!(final_cy.render().0.contains("yield_flood_ok"));
    }

    // 4. Multi-credential isolation (same principal.id, distinct credential_id) + revoked store write.
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let cred_a = env.issue("shared-user", &["read", "write"]);
        let cred_b = env.issue("shared-user", &["read", "write"]);
        assert_eq!(cred_a.id, cred_b.id);
        assert_ne!(cred_a.credential_id, cred_b.credential_id);

        // cred_a writes to store(); cred_b must NOT see it.
        let sa = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                cred_a.clone(),
                false,
                ExecArgs {
                    code: r#"store("secret", "from_a");"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(sa.status, CellStatus::Completed, "engine={engine:?} {sa:?}");

        let sb = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                cred_b.clone(),
                false,
                ExecArgs {
                    code: r#"text("seen=" + String(load("secret")));"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(sb.status, CellStatus::Completed, "engine={engine:?} {sb:?}");
        assert!(
            sb.render().0.contains("seen=undefined"),
            "engine={engine:?} {sb:?}"
        );

        // cred_a starts a yielded cell; cred_b must NOT be allowed to Wait on it.
        let yielded_a = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                cred_a.clone(),
                false,
                ExecArgs {
                    code: r#"await new Promise(r => setTimeout(r, 300)); text("a_done");"#.into(),
                    yield_time_ms: Some(50),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            yielded_a.status,
            CellStatus::Yielded,
            "engine={engine:?} {yielded_a:?}"
        );
        let cross_wait = env
            .hand
            .code_mode
            .cancel_cell(&cred_b, &yielded_a.cell_id)
            .await;
        assert!(
            cross_wait.is_err(),
            "engine={engine:?} cross-credential Wait must fail"
        );
        let _ = env
            .hand
            .code_mode
            .cancel_cell(&cred_a, &yielded_a.cell_id)
            .await;

        // Revoking credential mid-cell prevents store() writes from persisting via merge_store.
        let rev_cell = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                cred_a.clone(),
                false,
                ExecArgs {
                    code: r#"
                        await new Promise(r => setTimeout(r, 250));
                        store("secret", "mutated_after_revoke");
                        text("done");
                    "#
                    .into(),
                    yield_time_ms: Some(50),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(rev_cell.status, CellStatus::Yielded);
        {
            let mut st = Store::load(&env.auth_file).unwrap();
            st.credentials
                .get_mut(&cred_a.credential_id)
                .unwrap()
                .revoked = true;
            st.save(&env.auth_file).unwrap();
            env.hand.auth_cache.invalidate();
        }
        let _ = env
            .hand
            .code_mode
            .wait(
                &cred_a,
                WaitArgs {
                    cell_id: rev_cell.cell_id,
                    yield_time_ms: Some(2_000),
                    max_output_tokens: None,
                },
            )
            .await;
        // Re-enable credential to inspect its store bucket: "mutated_after_revoke" must NOT have persisted.
        {
            let mut st = Store::load(&env.auth_file).unwrap();
            st.credentials
                .get_mut(&cred_a.credential_id)
                .unwrap()
                .revoked = false;
            st.save(&env.auth_file).unwrap();
            env.hand.auth_cache.invalidate();
        }
        let check_rev = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                cred_a.clone(),
                false,
                ExecArgs {
                    code: r#"text("val=" + load("secret"));"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(check_rev.status, CellStatus::Completed);
        assert!(
            check_rev.render().0.contains("val=from_a"),
            "engine={engine:?} revoked cell should not persist store writes: {check_rev:?}"
        );
    }

    // 5. Hanging await fails immediately + dual-engine parity (helpers.js, numeric delay, Symbol keys,
    //    uncatchable exit(), resolve_tool prototype pollution, text()/console.log() alignment).
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let p = env.issue("parity2", &["read", "write"]);

        // 5a. Hanging top-level await fails immediately instead of waiting for the 10-minute cap.
        let t0 = std::time::Instant::now();
        let hung = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: "await new Promise(() => {});".into(),
                    yield_time_ms: Some(15_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            hung.status,
            CellStatus::Failed,
            "engine={engine:?} {hung:?}"
        );
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(5),
            "engine={engine:?} hanging await took too long: {:?}",
            t0.elapsed()
        );

        // 5b. helpers.js guards, numeric-string setTimeout, Symbol store/load errors, text/console parity.
        let parity = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        let n = 0;
                        const abToctou = new ArrayBuffer({ valueOf() { return ++n === 1 ? 8 : 65 * 1024 * 1024; } });
                        const toctou = n === 1 && abToctou.byteLength === 8;

                        let strBypass = false;
                        try { new Uint8Array("67108865"); }
                        catch (e) { strBypass = e.name === "RangeError"; }

                        // Frozen array-like / iterable targets must not violate ES Proxy invariants.
                        const frozenLenArr = new Uint8Array(Object.freeze({ length: "2", 0: 10, 1: 20 }));
                        const frozenNullIter = new Uint8Array(Object.freeze({ [Symbol.iterator]: null, length: 1, 0: 7 }));
                        const frozenIter = new Uint8Array(Object.freeze({ [Symbol.iterator]() { return [3, 4].values(); } }));
                        const frozenTaOk =
                            frozenLenArr.length === 2 && frozenLenArr[0] === 10 && frozenLenArr[1] === 20 &&
                            frozenNullIter.length === 1 && frozenNullIter[0] === 7 &&
                            frozenIter.length === 2 && frozenIter[0] === 3 && frozenIter[1] === 4;

                        let badIterTypeErr = false;
                        try { new Uint8Array(Object.freeze({ [Symbol.iterator]: 123 })); }
                        catch (e) { badIterTypeErr = e.name === "TypeError"; }

                        let transferBlocked = true;
                        if (typeof ArrayBuffer.prototype.transfer === "function") {
                            transferBlocked = false;
                            try { new ArrayBuffer(8).transfer(65 * 1024 * 1024); }
                            catch (e) { transferBlocked = e.name === "RangeError"; }
                        }

                        let symStoreErr = false;
                        try { store(Symbol("k"), 1); } catch (_) { symStoreErr = true; }
                        let symLoadErr = false;
                        try { load(Symbol("k")); } catch (_) { symLoadErr = true; }

                        let numericDelayOk = false;
                        await new Promise(r => setTimeout(() => { numericDelayOk = true; r(); }, "15"));

                        const circ = { a: 1 };
                        circ.self = circ;
                        const undJson = { toJSON() { return undefined; } };
                        text(circ, Symbol("s"), undJson);
                        console.log(circ, Symbol("s"), undJson);

                        // Prototype pollution on Object.prototype must not break resolve_tool.
                        Object.defineProperty(Object.prototype, "code", {
                            configurable: true,
                            get() { throw new Error("proto_polluted"); }
                        });
                        let protoSafe = false;
                        try {
                            await tools.delete({ path: "missing-proto-test.txt" });
                        } catch (e) {
                            protoSafe = e.code === "not_found";
                        } finally {
                            delete Object.prototype.code;
                        }

                        text(JSON.stringify({
                            toctou,
                            strBypass,
                            frozenTaOk,
                            badIterTypeErr,
                            transferBlocked,
                            symStoreErr,
                            symLoadErr,
                            numericDelayOk,
                            protoSafe,
                        }));
                    "#
                    .into(),
                    yield_time_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            parity.status,
            CellStatus::Completed,
            "engine={engine:?} {parity:?}"
        );
        // text() and console.log() must format circular/Symbol/toJSON->undefined identically.
        assert_eq!(
            parity.items[0], parity.items[1],
            "engine={engine:?} {:?}",
            parity.items
        );
        let pv: JsonValue = match &parity.items[2] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        assert_eq!(pv["toctou"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["strBypass"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["frozenTaOk"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["badIterTypeErr"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["transferBlocked"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["symStoreErr"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["symLoadErr"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["numericDelayOk"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["protoSafe"], true, "engine={engine:?} {pv}");

        // 5c. exit() is uncatchable even inside try/catch.
        let exited = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        text("before_exit");
                        try { exit(); } catch (e) { text("CAUGHT_EXIT"); }
                        text("after_exit");
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            exited.status,
            CellStatus::Completed,
            "engine={engine:?} {exited:?}"
        );
        let rendered = exited.render().0;
        assert!(
            rendered.contains("before_exit"),
            "engine={engine:?} {rendered}"
        );
        assert!(
            !rendered.contains("CAUGHT_EXIT"),
            "engine={engine:?} {rendered}"
        );
        assert!(
            !rendered.contains("after_exit"),
            "engine={engine:?} {rendered}"
        );
    }
}

#[tokio::test]
async fn unhandled_promise_rejections_fail_cell_unless_handled_or_exited() {
    let engines = [
        #[cfg(feature = "js-quickjs")]
        JsEngine::QuickJs,
        #[cfg(feature = "js-v8")]
        JsEngine::V8,
    ];

    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let p = Principal::full("unhandled_rej");

        // 1. Single unhandled rejection fails the cell with formatted error text.
        let r1 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"Promise.reject(new Error("boom_unhandled")); text("ok");"#.to_string(),
                    yield_time_ms: Some(5000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r1.status, CellStatus::Failed);
        let err1 = r1.error.as_deref().unwrap_or("");
        assert!(
            err1.contains("Unhandled promise rejection") && err1.contains("boom_unhandled"),
            "engine={engine:?} unexpected error: {err1}"
        );

        // 2. Multiple unhandled rejections report the first plus remaining count.
        let r2 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"Promise.reject(new Error("first_rej")); Promise.reject(new Error("second_rej"));"#
                        .to_string(),
                    yield_time_ms: Some(5000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r2.status, CellStatus::Failed);
        let err2 = r2.error.as_deref().unwrap_or("");
        assert!(
            err2.contains("first_rej") && err2.contains("(+1 more unhandled rejection(s))"),
            "engine={engine:?} unexpected error: {err2}"
        );

        // 3. Rejection handled later on a subsequent microtask clears tracking and succeeds.
        let r3 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"const p = Promise.reject(new Error("handled_later")); await Promise.resolve(); p.catch(() => {}); text("caught");"#
                        .to_string(),
                    yield_time_ms: Some(5000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r3.status, CellStatus::Completed, "error: {:?}", r3.error);
        assert!(r3.error.is_none());

        // 4. Explicit exit() after an unhandled rejection still succeeds cleanly.
        let r4 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p,
                false,
                ExecArgs {
                    code: r#"Promise.reject(new Error("ignored_on_exit")); exit();"#.to_string(),
                    yield_time_ms: Some(5000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r4.status, CellStatus::Completed, "error: {:?}", r4.error);
        assert!(r4.error.is_none());
    }

    // 5. Overflowed rejections still report failure even if all tracked entries are later handled.
    let mut ur = common::UnhandledRejections::default();
    for i in 0..(common::MAX_TRACKED_UNHANDLED_REJECTIONS + 2) {
        ur.record(i as u64, format!("err_{i}"));
    }
    for i in 0..common::MAX_TRACKED_UNHANDLED_REJECTIONS {
        ur.mark_handled(i as u64);
    }
    let overflow_err = ur.take_error().expect("overflow error");
    assert!(
        overflow_err.contains("2 unhandled rejection(s)"),
        "{overflow_err}"
    );
    assert!(ur.take_error().is_none());
}

#[tokio::test]
async fn p1_15_unhandled_rejections_overflow_and_reentrant_handling() {
    // 1. Unit tests on UnhandledRejections overflow tracking & miss safety.
    let mut ur = common::UnhandledRejections::default();
    let total = common::MAX_TRACKED_UNHANDLED_REJECTIONS + 40;
    for i in 0..total {
        ur.record(i as u64, format!("err_{i}"));
    }
    // Bogus misses must never decrement tracked overflow keys.
    for bogus in 10_000..10_200 {
        ur.mark_handled(bogus);
    }
    // Handle all except the last one, plus duplicate mark_handled on an already-handled key.
    for i in 0..(total - 1) {
        ur.mark_handled(i as u64);
    }
    ur.mark_handled(0);
    ur.mark_handled(1);
    let err = ur
        .take_error()
        .expect("1 remaining unhandled overflow rejection must still report error");
    assert!(err.contains("1 unhandled rejection(s)"), "{err}");

    // When all >64 rejections are handled, take_error() must return None.
    for i in 0..total {
        ur.record(i as u64, format!("err_{i}"));
    }
    for i in 0..total {
        ur.mark_handled(i as u64);
    }
    assert!(ur.take_error().is_none());

    // 2. End-to-end JS tests on enabled engines: >64 parallel rejections all handled later succeed;
    // leaving 1 unhandled still fails.
    let engines = [
        #[cfg(feature = "js-quickjs")]
        JsEngine::QuickJs,
        #[cfg(feature = "js-v8")]
        JsEngine::V8,
    ];
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let p = env.issue("p1-15", &["read"]);

        let ok = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: r#"
                        const ps = [];
                        for (let i = 0; i < 80; i++) {
                            ps.push(Promise.reject(new Error("boom_" + i)));
                        }
                        await new Promise(r => setTimeout(r, 15));
                        for (const pr of ps) {
                            pr.catch(() => {});
                        }
                        await new Promise(r => setTimeout(r, 15));
                        text("all_handled");
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            ok.status,
            CellStatus::Completed,
            "engine={engine:?} error={:?}",
            ok.error
        );
        assert!(ok.error.is_none(), "engine={engine:?} error={:?}", ok.error);

        let fail = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p,
                true,
                ExecArgs {
                    code: r#"
                        const ps = [];
                        for (let i = 0; i < 80; i++) {
                            ps.push(Promise.reject(new Error("leak_" + i)));
                        }
                        await new Promise(r => setTimeout(r, 15));
                        for (let i = 0; i < 79; i++) {
                            ps[i].catch(() => {});
                        }
                        await new Promise(r => setTimeout(r, 15));
                        text("one_leaked");
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            fail.status,
            CellStatus::Failed,
            "engine={engine:?} expected failure on 1 unhandled overflow rejection"
        );
    }
}

#[tokio::test]
async fn wave3_fixer1_sandbox_and_wrapper_regressions() {
    let env = TestEnv::new();
    let p = env.issue("wave3-fixer1", &["read"]);

    std::fs::create_dir_all(env.dir.path().join("sub/nested")).unwrap();
    std::fs::write(env.dir.path().join("a.txt"), "root-alpha\n").unwrap();
    std::fs::write(env.dir.path().join("sub/a.txt"), "sub-alpha\n").unwrap();
    std::fs::write(
        env.dir.path().join("sub/nested/hit.txt"),
        "needle-inside-nested\n",
    )
    .unwrap();

    // 1. inDir("sub").info() must NOT inject `cwd` (no unknown-field error);
    //    inDir("sub").glob({ pattern, dir }) and grep({ pattern, dir }) join `dir` into `cwd`
    //    without mutating caller object, while simultaneous `cwd` + `dir` preserves backend conflict;
    //    whitespace-only `cwd` falls back to `scopedDir`.
    let out_indir = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    const info = await inDir("sub").info();
                    const globArg = { pattern: "*.txt", dir: "nested" };
                    const globRes = await inDir("sub").glob(globArg);
                    const grepRes = await inDir("sub").grep({ pattern: "needle-inside-nested", dir: "nested" });
                    const blankCwdRead = await inDir("sub").read({ path: "a.txt", cwd: "   " });

                    let conflictErr = "";
                    try {
                        await inDir("sub").glob({ pattern: "*.txt", dir: "nested", cwd: "other" });
                    } catch (e) {
                        conflictErr = String(e.code || e.message);
                    }

                    return {
                        infoOk: Boolean(info && typeof info === "object"),
                        globPaths: globRes.matches.map((m) => m.path || m),
                        globArgDirUnchanged: globArg.dir === "nested" && !("cwd" in globArg),
                        grepMatchCount: grepRes.matches.length,
                        blankCwdText: blankCwdRead.text,
                        conflictErr,
                    };
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out_indir.status, CellStatus::Completed, "{out_indir:?}");
    let (rendered_indir, _) = out_indir.render();
    let (_, body_indir) = rendered_indir
        .split_once("Output:\n")
        .expect("Output section");
    let v: serde_json::Value = serde_json::from_str(body_indir.trim()).expect("valid JSON output");
    assert_eq!(v["infoOk"], true, "{v}");
    assert_eq!(v["globArgDirUnchanged"], true, "{v}");
    let glob_paths = v["globPaths"].as_array().expect("globPaths array");
    assert!(
        glob_paths
            .iter()
            .any(|p| p.as_str().unwrap_or("").ends_with("hit.txt")),
        "expected hit.txt in {v}"
    );
    assert!(
        v["grepMatchCount"].as_u64().unwrap_or(0) >= 1,
        "expected grep match in sub/nested: {v}"
    );
    assert!(
        v["blankCwdText"]
            .as_str()
            .unwrap_or("")
            .contains("sub-alpha"),
        "whitespace-only cwd should fall back to scopedDir: {v}"
    );
    assert!(
        !v["conflictErr"].as_str().unwrap_or("").is_empty(),
        "simultaneous cwd + dir must be rejected by backend: {v}"
    );

    // 2. Trailing comment after semicolon still wraps as expression and captures return value.
    let out_trailing = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"await tools.read("a.txt"); // trailing comment"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        out_trailing.status,
        CellStatus::Completed,
        "{out_trailing:?}"
    );
    let (rendered_trailing, _) = out_trailing.render();
    assert!(
        rendered_trailing.contains("root-alpha"),
        "expected trailing-comment expression to capture return value: {rendered_trailing}"
    );

    // 3. Leading comment before function declaration must NOT wrap as expression or output function source.
    let out_fn_decl = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: "// comment\nfunction f() { return 1; }".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out_fn_decl.status, CellStatus::Completed, "{out_fn_decl:?}");
    let (rendered_fn, _) = out_fn_decl.render();
    assert!(
        !rendered_fn.contains("function f"),
        "leading-comment function declaration must not leak function source: {rendered_fn}"
    );

    // 4. Failed image() or content() inside try/catch must NOT suppress return-value auto-capture.
    let out_img_recover = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"try { image("not-valid"); } catch { return "recovered"; }"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        out_img_recover.status,
        CellStatus::Completed,
        "{out_img_recover:?}"
    );
    let (rendered_img_recover, _) = out_img_recover.render();
    assert!(
        rendered_img_recover.contains("recovered"),
        "caught image() error must not swallow return value: {rendered_img_recover}"
    );

    let out_content_recover = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p,
            true,
            ExecArgs {
                code: r#"try { content({ [Symbol.iterator]() { throw new Error("bad"); } }); } catch { return "iter_recovered"; }"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        out_content_recover.status,
        CellStatus::Completed,
        "{out_content_recover:?}"
    );
    let (rendered_content_recover, _) = out_content_recover.render();
    assert!(
        rendered_content_recover.contains("iter_recovered"),
        "caught content() iterator error must not swallow return value: {rendered_content_recover}"
    );
}
