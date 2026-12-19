use super::super::*;
use super::harness::TestEnv;
use crate::catalog;
use serde_json::Value as JsonValue;

#[tokio::test]
async fn concurrent_tools_as_settled_readonly_and_failed_mutation_rejects() {
    let env = TestEnv::new();
    std::fs::write(env.dir.path().join("a.txt"), "alpha\n").unwrap();
    std::fs::write(env.dir.path().join("b.txt"), "beta\n").unwrap();
    let p = env.issue("dev", &["*"]);

    let out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    text("has_edit=" + ("edit" in tools));
                    text("has_shell=" + ("shell" in tools));
                    text("has_read=" + (typeof tools.read === "function"));
                    const [ra, rb] = await Promise.all([
                        tools.read({ path: "a.txt" }),
                        tools.read({ path: "b.txt" }),
                    ]);
                    text(ra.text.trim() + "+" + rb.text.trim());
                    const settled = [];
                    for await (const r of as_settled([
                        tools.glob({ pattern: "*.txt" }),
                        tools.read({ path: "missing.txt" }),
                    ])) {
                        settled.push(r.status);
                    }
                    text("settled=" + settled.sort().join(","));
                "#
                .into(),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let (txt, _) = out.render();
    assert!(
        txt.contains("has_edit=false") && txt.contains("has_shell=false"),
        "{txt}"
    );
    assert!(txt.contains("1: alpha+1: beta"), "{txt}");
    assert!(txt.contains("settled=fulfilled,rejected"), "{txt}");

    // Failed edit (wrong sha256) MUST reject the Promise instead of silently resolving.
    let bad_edit = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                code: r#"
                    try {
                        await tools.edit({ path: "a.txt", old_string: "alpha", new_string: "x", expected_sha256: "000000000000" });
                        text("SILENT_SUCCESS");
                    } catch (e) {
                        text("REJECTED:" + e.message.slice(0, 60));
                    }
                "#
                .into(),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(bad_edit.status, CellStatus::Completed, "{bad_edit:?}");
    assert!(
        bad_edit.render().0.contains("REJECTED:"),
        "{}",
        bad_edit.render().0
    );

    // Valid read -> edit -> read succeeds in one round-trip.
    let out_rw = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p,
            false,
            ExecArgs {
                code: r#"
                    const r = await tools.read({ path: "a.txt" });
                    const sha = r.sha256;
                    await tools.edit({ path: "a.txt", old_string: "alpha", new_string: "omega", expected_sha256: sha.slice(0, 12) });
                "#
                .into(),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out_rw.status, CellStatus::Completed, "{out_rw:?}");
    assert_eq!(
        std::fs::read_to_string(env.dir.path().join("a.txt")).unwrap(),
        "omega\n"
    );
}

#[tokio::test]
async fn v070_cell_cwd_metadata_only_delete_rename_and_error_dedup() {
    let env = TestEnv::new();
    let p = env.issue("dev", &["read", "write", "exec", "tasks"]);
    let ro = env.issue("ro", &["read"]);

    // 1. Error prefix deduplication.
    let err1 = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            ro.clone(),
            true,
            ExecArgs {
                code: r#"throw new Error("boom");"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let r1 = err1.render().0;
    assert!(r1.contains("Error: boom"), "{r1}");
    assert!(!r1.contains("Error: Error:"), "{r1}");

    let err2 = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            ro.clone(),
            true,
            ExecArgs {
                code: r#"throw new ReferenceError("nope");"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let r2 = err2.render().0;
    assert!(r2.contains("ReferenceError: nope"), "{r2}");
    assert!(!r2.contains("Error: ReferenceError:"), "{r2}");

    let err3 = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            ro.clone(),
            true,
            ExecArgs {
                code: r#"await Promise.any([]);"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let r3 = err3.render().0;
    assert!(r3.contains("AggregateError:"), "{r3}");
    assert!(!r3.contains("Error: AggregateError:"), "{r3}");

    // 2. Invalid top-level `cwd` fails upfront without leaking an active cell.
    let bad_cwd = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: "text(1)".into(),
                cwd: Some(PathBuf::from("does-not-exist-dir")),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(bad_cwd.code, Code::InvalidArguments);
    assert_eq!(env.hand.code_mode.active_count(), 0);

    // 3. Batch `metadata_only: true` reads 20 x 4 KiB files (80 KiB > 48 KiB budget) without failing;
    //    normal read hits CapacityExceeded with a recovery hint pointing to `metadata_only: true`.
    let sub = env.dir.path().join("batch");
    std::fs::create_dir_all(&sub).unwrap();
    let mut names = Vec::new();
    for i in 0..20 {
        let name = format!("f{i:02}.txt");
        let chunk = format!("{}\n", "b".repeat(500)).repeat(10); // 10 lines x 500 chars (~5 KiB/file)
        let body = if i == 0 {
            format!("\u{feff}line1\r\nline2\r\n{chunk}")
        } else {
            chunk
        };
        std::fs::write(sub.join(&name), body).unwrap();
        names.push(name);
    }
    std::fs::write(sub.join("pic.png"), b"\x89PNG\r\n\x1a\n\x00\x00").unwrap();
    let names_json = serde_json::to_string(&names).unwrap();
    let meta_out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            ro.clone(),
            true,
            ExecArgs {
                cwd: Some(PathBuf::from("batch")),
                code: format!(
                    r#"
                    const paths = {names_json};
                    const meta = await tools.read_many({{ paths, metadata_only: true }});
                    const full = await tools.read_many({{ paths }});
                    let pngCode = null;
                    try {{
                        const png = await tools.read({{ path: "pic.png", metadata_only: true }});
                        pngCode = png.error ? png.error.code : "ok";
                    }} catch (e) {{
                        pngCode = e.code;
                    }}
                    text(JSON.stringify({{
                        metaCount: meta.files.length,
                        metaAllOk: meta.files.every(f => f.metadata_only === true && typeof f.sha256 === "string" && f.sha256.length === 16 && f.text === undefined),
                        f0: {{ bytes: meta.files[0].bytes, lines: meta.files[0].total_lines, enc: meta.files[0].encoding, line_endings: meta.files[0].line_endings }},
                        fullErrors: full.files.filter(f => f.error).map(f => ({{ code: f.error.code, rec: f.error.recovery }})),
                        pngCode,
                    }}));
                    "#
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(meta_out.status, CellStatus::Completed, "{meta_out:?}");
    let mv: JsonValue = match &meta_out.items[0] {
        OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
        other => panic!("expected text, got {other:?}"),
    };
    assert_eq!(mv["metaCount"], 20);
    assert_eq!(mv["metaAllOk"], true, "{mv}");
    assert_eq!(mv["f0"]["enc"], "utf8_bom");
    assert_eq!(mv["f0"]["line_endings"], "mixed");
    assert_eq!(mv["f0"]["lines"], 12);
    assert!(mv["f0"]["bytes"].as_u64().unwrap() > 5000);
    let full_errs = mv["fullErrors"].as_array().unwrap();
    assert!(!full_errs.is_empty(), "expected 48 KiB budget cap: {mv}");
    assert_eq!(full_errs[0]["code"], "capacity_exceeded");
    assert!(
        full_errs[0]["rec"]
            .as_str()
            .unwrap()
            .contains("metadata_only: true")
    );
    assert_eq!(mv["pngCode"], "unsupported_encoding");

    // 4. `cwd` inheritance + `Delete` & `Rename` (guards, dir refusal, Recover restore).
    let proj = env.dir.path().join("proj");
    std::fs::create_dir_all(proj.join("adir")).unwrap();
    std::fs::write(proj.join("existing.txt"), "keep\n").unwrap();
    let dr_out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                cwd: Some(PathBuf::from("proj")),
                inputs: vec![InputEntry {
                    key: "orig.txt".into(),
                    value: "hello-v070\r\n".into(),
                }],
                code: r#"
                    const w = await tools.write({ path: "orig.txt", mode: "create", content: INPUTS["orig.txt"] });
                    const sha = w.sha256;

                    // Per-call cwd override reaches sibling directory.
                    const sib = await tools.read({ cwd: "../batch", path: "f00.txt", metadata_only: true });

                    // Rename refuses directory, existing target, same file, and wrong sha.
                    const errs = [];
                    for (const fn of [
                        () => tools.delete({ path: "adir" }),
                        () => tools.rename({ from: "adir", to: "adir2" }),
                        () => tools.rename({ from: "orig.txt", to: "existing.txt" }),
                        () => tools.rename({ from: "orig.txt", to: "./orig.txt" }),
                        () => tools.delete({ path: "orig.txt", expected_sha256: "000000000000" }),
                    ]) {
                        try { await fn(); errs.push("UNEXPECTED_OK"); } catch (e) { errs.push(String(e)); }
                    }

                    // Rename across new nested dir with short sha prefix.
                    const rn = await tools.rename({ from: "orig.txt", to: "nested/moved.txt", expected_sha256: sha.slice(0, 12) });
                    const movedSha = rn.files[0].sha256;

                    // Delete moved file, then inspect & restore via Recover.
                    const del = await tools.delete({ path: "nested/moved.txt", expected_sha256: movedSha });
                    const insp = await tools.recover({ source_task_id: del.task_id });
                    const movedAbs = insp.files[0].path;
                    await tools.recover({
                        source_task_id: del.task_id,
                        recovery: { action: "restore", versions: { [movedAbs]: { state: "absent" } } },
                    });
                    const restored = await tools.read({ path: "nested/moved.txt" });

                    text(JSON.stringify({
                        sibOk: sib.metadata_only === true,
                        errCount: errs.length,
                        noUnexpected: !errs.includes("UNEXPECTED_OK"),
                        shaMatch: sha === movedSha,
                        delRecoverable: del.recovery_available === true,
                        restoredSha: restored.sha256 === sha,
                    }));
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(dr_out.status, CellStatus::Completed, "{dr_out:?}");
    let dv: JsonValue = match &dr_out.items[0] {
        OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
        other => panic!("expected text, got {other:?}"),
    };
    assert_eq!(dv["sibOk"], true, "{dv}");
    assert_eq!(dv["errCount"], 5, "{dv}");
    assert_eq!(dv["noUnexpected"], true, "{dv}");
    assert_eq!(dv["shaMatch"], true, "{dv}");
    assert_eq!(dv["delRecoverable"], true, "{dv}");
    assert_eq!(dv["restoredSha"], true, "{dv}");
    assert!(!proj.join("orig.txt").exists());
    assert!(proj.join("nested/moved.txt").exists());
}

#[tokio::test]
async fn dual_engine_parity_and_v072_ergonomics() {
    let engines = [
        #[cfg(feature = "js-quickjs")]
        crate::JsEngine::QuickJs,
        #[cfg(feature = "js-v8")]
        crate::JsEngine::V8,
    ];
    assert!(!engines.is_empty());

    // Schema declarations include array bounds and `js_engine` in Info.
    let env0 = TestEnv::with_engine(engines[0]);
    let rw0 = env0.issue("schema", &["read", "write"]);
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
    assert!(
        exec_desc.contains("/*1..=50*/") && exec_desc.contains("type EditOp="),
        "expected EditOp alias and small bounds in TS declaration: {exec_desc}"
    );
    let info_spec = specs_with_term
        .iter()
        .find(|s| s.op_name == "Info")
        .unwrap();
    assert!(
        info_spec.cold && info_spec.full_ts_signature.contains("js_engine:string"),
        "expected cold Info spec with js_engine: {:?}",
        info_spec
    );

    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let p = env.issue("parity", &["read", "write"]);

        // Cell 1: variadic text(), performance.now(), store/store_keys, structured err.code/recovery, info().js_engine.
        let c1 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        const info = await tools.info();
                        const t0 = performance.now();
                        await new Promise(r => setTimeout(r, 15));
                        const t1 = performance.now();
                        store("a", 1);
                        store("b", 2);
                        let errCode = null;
                        let errRecovery = null;
                        try {
                            await tools.delete({ path: "does-not-exist-xyz.txt" });
                        } catch (e) {
                            errCode = e.code;
                            errRecovery = e.recovery;
                        }
                        text("multi", 42, { ok: true });
                        text(JSON.stringify({
                            engine: info.js_engine,
                            perfOk: typeof t0 === "number" && Number.isFinite(t0) && t1 >= t0,
                            keys: store_keys().sort(),
                            errCode,
                            hasRecovery: typeof errRecovery === "string" && errRecovery.length > 0,
                        }));
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c1.status, CellStatus::Completed, "engine={engine:?} {c1:?}");
        assert_eq!(
            c1.items[0],
            OutputItem::Text {
                text: r#"multi 42 {"ok":true}"#.into()
            },
            "engine={engine:?}"
        );
        let v1: JsonValue = match &c1.items[1] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        assert_eq!(v1["engine"], engine.as_str(), "{v1}");
        assert_eq!(v1["perfOk"], true, "{v1}");
        assert_eq!(v1["keys"], serde_json::json!(["a", "b"]), "{v1}");
        assert_eq!(v1["errCode"], "not_found", "{v1}");
        assert_eq!(v1["hasRecovery"], true, "{v1}");

        // Cell 2: `store(k, undefined)` deletes key in current cell AND persists deletion to Cell 3.
        let c2 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        store("a", undefined);
                        text(JSON.stringify({
                            aGone: load("a") === undefined,
                            keys: store_keys(),
                        }));
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c2.status, CellStatus::Completed, "engine={engine:?} {c2:?}");
        let v2: JsonValue = match &c2.items[0] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        assert_eq!(v2["aGone"], true, "{v2}");
        assert_eq!(v2["keys"], serde_json::json!(["b"]), "{v2}");

        let c3 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"text(JSON.stringify({ aGone: load("a") === undefined, b: load("b"), keys: store_keys() }));"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c3.status, CellStatus::Completed, "engine={engine:?} {c3:?}");
        let v3: JsonValue = match &c3.items[0] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        assert_eq!(v3["aGone"], true, "{v3}");
        assert_eq!(v3["b"], 2, "{v3}");
        assert_eq!(v3["keys"], serde_json::json!(["b"]), "{v3}");
    }

    // QuickJS-NG 64 MiB catchable OOM isolation: host stays healthy and serves next cell.
    #[cfg(feature = "js-quickjs")]
    {
        let env = TestEnv::with_engine(crate::JsEngine::QuickJs);
        let p = env.issue("oom", &["read"]);
        let oom = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: r#"
                        const chunks = [];
                        while (true) {
                            chunks.push(new Uint8Array(8 * 1024 * 1024));
                        }
                    "#
                    .into(),
                    yield_time_ms: Some(15_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(oom.status, CellStatus::Failed, "{oom:?}");
        assert!(
            oom.error
                .as_deref()
                .is_some_and(|e| e.to_ascii_lowercase().contains("memory")),
            "expected memory error on QuickJS 64 MiB limit, got: {oom:?}"
        );

        let alive = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: r#"text("host_survived_qjs_oom");"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(alive.status, CellStatus::Completed, "{alive:?}");
        assert!(alive.render().0.contains("host_survived_qjs_oom"));
    }
}

#[tokio::test]
async fn stage2_help_invalid_args_signature_print_empty_hint_and_yield_message() {
    let env = TestEnv::new();
    let p = env.issue("s2", &["*"]);

    // 1. Synchronous help() listing + exact & prefix lookup (cold & hot tools).
    let help_out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                code: r#"
                    const all = help();
                    const rec = help("recover");
                    const inf = help("info");
                    const inp = help("input");
                    const term = help("terminal");
                    const sh = help("shell");
                    text(JSON.stringify({ all, rec, inf, inp, term, sh }));
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(help_out.status, CellStatus::Completed, "{help_out:?}");
    let hv: JsonValue = match &help_out.items[0] {
        OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
        other => panic!("expected text, got {other:?}"),
    };
    let all = hv["all"].as_str().unwrap();
    assert!(
        all.contains("Tools:") && all.contains("Additional (cold):"),
        "{all}"
    );
    assert!(
        all.contains("recover") && all.contains("info") && all.contains("input"),
        "{all}"
    );
    let rec = hv["rec"].as_str().unwrap();
    assert!(
        rec.contains("tools.recover(")
            && rec.contains("source_task_id:string")
            && rec.contains("preview?:boolean"),
        "{rec}"
    );
    let sh = hv["sh"].as_str().unwrap();
    assert!(
        sh.contains("tools.shell(") && sh.contains("Params:"),
        "{sh}"
    );
    let inf = hv["inf"].as_str().unwrap();
    assert!(
        inf.contains("tools.info(") && inf.contains("js_engine"),
        "{inf}"
    );
    let inp = hv["inp"].as_str().unwrap();
    assert!(
        inp.contains("tools.input(") && inp.contains("task_id"),
        "{inp}"
    );
    let term = hv["term"].as_str().unwrap();
    assert!(
        term.contains("tools.terminal_open(") && term.contains("tools.terminals("),
        "{term}"
    );

    // 2. InvalidArguments from nested tools.<op> auto-attaches `Signature: tools.<sig>` to err.recovery.
    let inv_out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                code: r#"
                    try {
                        await tools.write({ path: "bad.txt", bogus_field: 123 });
                        text("UNEXPECTED_OK");
                    } catch (e) {
                        text(JSON.stringify({ code: e.code, recovery: e.recovery }));
                    }
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(inv_out.status, CellStatus::Completed, "{inv_out:?}");
    let iv: JsonValue = match &inv_out.items[0] {
        OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
        other => panic!("expected text, got {other:?}"),
    };
    assert_eq!(iv["code"], "invalid_arguments", "{iv}");
    let rec_str = iv["recovery"].as_str().unwrap();
    assert!(
        rec_str.contains("Signature: tools.write("),
        "expected auto-attached signature in recovery: {rec_str}"
    );

    // 3. Silent `print(...)` alias works; empty-output cell appends explicit hint without mentioning `print`.
    let print_out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"print("hello_via_print", 42);"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(print_out.status, CellStatus::Completed, "{print_out:?}");
    assert!(print_out.render().0.contains("hello_via_print 42"));

    let empty_out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"const x = 1 + 1;"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(empty_out.status, CellStatus::Completed, "{empty_out:?}");
    let (empty_rendered, _) = empty_out.render();
    assert!(
        empty_rendered.contains("[no output; call text(...) or console.log(...) to emit results]"),
        "expected empty-output hint: {empty_rendered}"
    );
    assert!(
        !empty_rendered.contains("print"),
        "empty-output hint must NOT mention print: {empty_rendered}"
    );

    // 4. Self-explaining yield message + WaitArgs.max_output_tokens (rejecting legacy max_tokens).
    let yielded = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"await new Promise(r => setTimeout(r, 300)); text("A".repeat(4000));"#
                    .into(),
                yield_time_ms: Some(50),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(yielded.status, CellStatus::Yielded, "{yielded:?}");
    let (yield_rendered, _) = yielded.render();
    assert!(
        yield_rendered.contains(&format!(
            "Script running with cell ID {}. Call Wait({{ cell_id }}) or Cancel({{ cell_id }}).",
            yielded.cell_id
        )),
        "expected self-explaining yield header: {yield_rendered}"
    );

    let legacy_wait: std::result::Result<WaitArgs, _> = serde_json::from_value(serde_json::json!({
        "cell_id": yielded.cell_id,
        "max_tokens": 256
    }));
    assert!(
        legacy_wait.is_err(),
        "legacy WaitArgs.max_tokens must be rejected"
    );

    let waited = env
        .hand
        .code_mode
        .wait(
            &p,
            WaitArgs {
                cell_id: yielded.cell_id,
                yield_time_ms: Some(5000),
                max_output_tokens: Some(128),
            },
        )
        .await
        .unwrap();
    assert_eq!(waited.status, CellStatus::Completed, "{waited:?}");
    assert!(
        waited.truncated,
        "expected WaitArgs.max_output_tokens=128 to truncate output"
    );
}

#[tokio::test]
async fn hot_tool_invalid_args_returns_full_signature_with_hoisted_params() {
    let env = TestEnv::new();
    let p = env.issue("hot-sig", &["*"]);
    let res = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p,
            true,
            ExecArgs {
                code: r#"
                    try {
                        await tools.read({ path: "a.txt", cwd: 123 });
                        text("unexpected_ok");
                    } catch (e) {
                        text(JSON.stringify({ code: e.code, recovery: e.recovery }));
                    }
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res.status, CellStatus::Completed, "{res:?}");
    let v: JsonValue = match &res.items[0] {
        OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
        other => panic!("expected text, got {other:?}"),
    };
    assert_eq!(v["code"], "invalid_arguments", "{v}");
    let rec = v["recovery"].as_str().unwrap_or("");
    assert!(
        rec.contains("cwd?:string"),
        "expected full_ts_signature with hoisted cwd param in recovery, got: {rec}"
    );
}

#[tokio::test]
async fn wave2_a1_auto_capture_return_value_and_explicit_output_precedence() {
    let env = TestEnv::new();
    let p = env.issue("wave2-a1", &["read"]);

    // 1. Top-level return string, object, Promise, and bare single expression are auto-captured.
    let cases = [
        (r#"return "hello";"#, "hello"),
        (r#"return { a: 1 };"#, r#"{"a":1}"#),
        (r#"return Promise.resolve(42);"#, "42"),
        (r#"1 + 2"#, "3"),
    ];
    for (code, expected) in cases {
        let out = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: code.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(out.status, CellStatus::Completed, "code={code}: {out:?}");
        let (rendered, _) = out.render();
        assert!(
            rendered.contains(expected),
            "code={code}: expected `{expected}` in `{rendered}`"
        );
    }

    // 2. Explicit empty text("") suppresses return-value capture.
    let empty_explicit = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"text(""); return "MUST_NOT_APPEAR";"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(empty_explicit.status, CellStatus::Completed);
    let (r_empty, _) = empty_explicit.render();
    assert!(
        !r_empty.contains("MUST_NOT_APPEAR"),
        "explicit empty text(\"\") must suppress auto-capture: {r_empty}"
    );

    // 3. Explicit console.log("x") suppresses return-value capture.
    let log_explicit = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p,
            true,
            ExecArgs {
                code: r#"console.log("x"); return "MUST_NOT_OVERRIDE";"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(log_explicit.status, CellStatus::Completed);
    let (r_log, _) = log_explicit.render();
    assert!(r_log.contains("x"), "{r_log}");
    assert!(
        !r_log.contains("MUST_NOT_OVERRIDE"),
        "explicit console.log must suppress auto-capture: {r_log}"
    );
}

#[tokio::test]
async fn wave2_a2_single_arg_shortcuts_and_read_many_guard() {
    let env = TestEnv::new();
    let p = env.issue("wave2-a2", &["*"]);
    std::fs::write(env.dir.path().join("a.txt"), "alpha\n").unwrap();
    std::fs::write(env.dir.path().join("b.txt"), "beta\n").unwrap();
    std::fs::write(env.dir.path().join("tmp.txt"), "temp\n").unwrap();

    let out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p,
            false,
            ExecArgs {
                code: r#"
                    const r1 = await tools.read("a.txt");
                    const rm = await tools.read(["a.txt", "b.txt"]);
                    let emptyErr = "";
                    try {
                        await tools.read([]);
                    } catch (e) {
                        emptyErr = e.code || e.message;
                    }
                    const gl = await tools.glob("*.txt");
                    const sh = await tools.shell("echo shortcut_ok");
                    await tools.delete("tmp.txt");
                    await tools.rename("a.txt", "renamed.txt");
                    return {
                        r1: r1.text,
                        rmCount: rm.files.length,
                        rm0: rm.files[0].text,
                        rm1: rm.files[1].text,
                        emptyErr,
                        globCount: gl.matches.length,
                        shellOut: sh.stdout.trim(),
                    };
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let (rendered, _) = out.render();
    assert!(rendered.contains("alpha"), "{rendered}");
    assert!(rendered.contains("beta"), "{rendered}");
    assert!(rendered.contains("\"rmCount\":2"), "{rendered}");
    assert!(
        rendered.contains("\"emptyErr\":\"invalid_arguments\""),
        "{rendered}"
    );
    assert!(rendered.contains("\"globCount\":3"), "{rendered}");
    assert!(rendered.contains("shortcut_ok"), "{rendered}");
    assert!(!env.dir.path().join("tmp.txt").exists());
    assert!(!env.dir.path().join("a.txt").exists());
    assert!(env.dir.path().join("renamed.txt").exists());

    // When `read_many` is absent from enabled_tools, `tools.read(["a.txt", "b.txt"])` throws TypeError.
    let only_read: Vec<schema::ToolSpecEntry> = schema::build_specs(&catalog::tools())
        .into_iter()
        .filter(|s| s.js_name == "read")
        .collect();
    assert_eq!(only_read.len(), 1);
    let enabled_raw =
        serde_json::value::RawValue::from_string(serde_json::to_string(&only_read).unwrap())
            .unwrap();
    let backend = RuntimeBackend::for_engine(JsEngine::default());
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let _sender = backend
        .spawn(
            "wave2-a2-no-read-many".into(),
            common::RuntimeSpec {
                source: r#"await tools.read(["a.txt", "b.txt"]);"#.into(),
                enabled_tools: Arc::new(only_read),
                stored_values: std::collections::HashMap::new(),
                inputs: vec![],
                tool_surface: crate::types::ToolSurface::Split,
            },
            &enabled_raw,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            event_tx,
        )
        .await
        .unwrap();

    let mut result_err = None;
    while let Some(ev) = event_rx.recv().await {
        if let common::RuntimeEvent::Result { error_text, .. } = ev {
            result_err = error_text;
            break;
        }
    }
    backend.shutdown();
    let err_msg = result_err.expect("tools.read(string[]) without read_many must fail");
    assert!(
        err_msg.contains("TypeError") && err_msg.contains("requires tools.read_many"),
        "unexpected error message: {err_msg}"
    );
}

#[tokio::test]
async fn wave2_a3_tools_proxy_unknown_tool_guidance() {
    let env = TestEnv::new();
    let p = env.issue("wave2-a3", &["*"]);

    let out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p,
            false,
            ExecArgs {
                code: r#"
                    const probes = ["cat", "rg", "bash", "rm", "mv", "ls", "unknown_xyz"];
                    const results = {};
                    for (const name of probes) {
                        try {
                            const _ = tools[name];
                            results[name] = { ok: true };
                        } catch (e) {
                            results[name] = {
                                isTypeError: e instanceof TypeError,
                                message: String(e.message),
                            };
                        }
                    }
                    return results;
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let (rendered, _) = out.render();
    let (_, body) = rendered.split_once("Output:\n").expect("Output section");
    let v: serde_json::Value = serde_json::from_str(body.trim()).expect("valid JSON output");

    for (alias, expected_hint) in [
        ("cat", "tools.read"),
        ("rg", "tools.grep"),
        ("bash", "tools.shell"),
        ("rm", "tools.delete"),
        ("mv", "tools.rename"),
        ("unknown_xyz", "Available tools:"),
    ] {
        assert_eq!(v[alias]["isTypeError"], true, "{alias}: {}", v[alias]);
        let msg = v[alias]["message"].as_str().unwrap_or("");
        assert!(
            msg.contains(expected_hint),
            "tools.{alias} expected hint `{expected_hint}`, got `{msg}`"
        );
    }
    let ls_msg = v["ls"]["message"].as_str().unwrap_or("");
    assert_eq!(v["ls"]["isTypeError"], true);
    assert!(
        ls_msg.contains("tools.read") && ls_msg.contains("tools.glob"),
        "tools.ls expected read + glob hints, got `{ls_msg}`"
    );
}

#[tokio::test]
async fn wave2_a4_in_dir_nesting_cwd_concurrency_and_immutability() {
    let env = TestEnv::new();
    let p = env.issue("wave2-a4", &["read"]);

    std::fs::create_dir_all(env.dir.path().join("sub")).unwrap();
    std::fs::create_dir_all(env.dir.path().join("a/b")).unwrap();
    std::fs::create_dir_all(env.dir.path().join("b")).unwrap();
    let abs_other = env.dir.path().join("abs_other");
    std::fs::create_dir_all(&abs_other).unwrap();

    std::fs::write(env.dir.path().join("sub/f.txt"), "sub-content\n").unwrap();
    std::fs::write(env.dir.path().join("a/who.txt"), "from-a\n").unwrap();
    std::fs::write(env.dir.path().join("a/b/deep.txt"), "deep-content\n").unwrap();
    std::fs::write(env.dir.path().join("b/who.txt"), "from-b\n").unwrap();
    std::fs::write(abs_other.join("other.txt"), "abs-content\n").unwrap();

    let code = format!(
        r#"
            const single = await inDir("sub").read("f.txt");
            const nested = await inDir("a").inDir("b").read("deep.txt");

            const relArg = {{ path: "deep.txt", cwd: "b" }};
            const joined = await inDir("a").read(relArg);

            const plainArg = {{ path: "f.txt" }};
            await inDir("sub").read(plainArg);

            const absDir = {abs_dir};
            const overridden = await inDir("a").read({{ path: "other.txt", cwd: absDir }});

            const [ca, cb] = await Promise.all([
                inDir("a").read("who.txt"),
                inDir("b").read("who.txt"),
            ]);

            return {{
                single: single.text,
                nested: nested.text,
                joined: joined.text,
                overridden: overridden.text,
                ca: ca.text,
                cb: cb.text,
                relArgCwdUnchanged: relArg.cwd === "b",
                plainArgHasNoCwd: !("cwd" in plainArg),
            }};
        "#,
        abs_dir = serde_json::to_string(&abs_other).unwrap(),
    );

    let out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p,
            true,
            ExecArgs {
                code,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let (rendered, _) = out.render();
    let (_, body) = rendered.split_once("Output:\n").expect("Output section");
    let v: serde_json::Value = serde_json::from_str(body.trim()).expect("valid JSON output");

    assert!(v["single"].as_str().unwrap().contains("sub-content"), "{v}");
    assert!(
        v["nested"].as_str().unwrap().contains("deep-content"),
        "{v}"
    );
    assert!(
        v["joined"].as_str().unwrap().contains("deep-content"),
        "{v}"
    );
    assert!(
        v["overridden"].as_str().unwrap().contains("abs-content"),
        "{v}"
    );
    assert!(v["ca"].as_str().unwrap().contains("from-a"), "{v}");
    assert!(v["cb"].as_str().unwrap().contains("from-b"), "{v}");
    assert_eq!(v["relArgCwdUnchanged"], true, "{v}");
    assert_eq!(v["plainArgHasNoCwd"], true, "{v}");
}

#[tokio::test]
async fn explore_glob_subdir_pipes_directly_into_read_many() {
    let env = TestEnv::new();
    std::fs::create_dir_all(env.dir.path().join("src/sub")).unwrap();
    std::fs::write(
        env.dir.path().join("src/admin.rs"),
        "pub fn export_marker_a() {}\n",
    )
    .unwrap();
    std::fs::write(
        env.dir.path().join("src/sub/deep.rs"),
        "pub fn export_marker_b() {}\n",
    )
    .unwrap();
    std::fs::write(
        env.dir.path().join("other.rs"),
        "pub fn export_marker_other() {}\n",
    )
    .unwrap();

    let p = env.issue("explore-glob-pipe", &["read"]);
    let out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p,
            true,
            ExecArgs {
                code: r#"
const rsGlob = await tools.glob({ pattern: "**/*.rs", path: "src", limit: 2000, include_ignored: true });
const rsPaths = rsGlob.matches.map(m => m.path);
const res = await tools.read_many({ paths: rsPaths, metadata_only: true });
const grepRes = await tools.grep({ pattern: "export_marker_", path: "src" });
return {
  rsPaths,
  okCount: res.files.filter(f => !f.error).length,
  errCount: res.files.filter(f => f.error).length,
  readPaths: res.files.map(f => f.path),
  grepPaths: grepRes.matches.map(m => m.path),
  grepHashKeys: Object.keys(grepRes.file_hashes || {}).sort(),
};
"#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let (rendered, _) = out.render();
    let json_payload = rendered
        .split_once("Output:\n")
        .map(|(_, body)| body.trim())
        .unwrap_or_else(|| panic!("missing Output section: {rendered}"));
    let parsed: serde_json::Value =
        serde_json::from_str(json_payload).unwrap_or_else(|e| panic!("{e}: {rendered}"));
    assert_eq!(
        parsed["rsPaths"],
        serde_json::json!(["src/admin.rs", "src/sub/deep.rs"])
    );
    assert_eq!(parsed["okCount"], 2);
    assert_eq!(parsed["errCount"], 0);
    assert_eq!(
        parsed["readPaths"],
        serde_json::json!(["src/admin.rs", "src/sub/deep.rs"])
    );
    assert_eq!(
        parsed["grepPaths"],
        serde_json::json!(["src/admin.rs", "src/sub/deep.rs"])
    );
    assert_eq!(
        parsed["grepHashKeys"],
        serde_json::json!(["src/admin.rs", "src/sub/deep.rs"])
    );
}

#[tokio::test]
async fn dual_engine_v102_explore_exec_guidance_and_wire_ergonomics() {
    let engines = [
        #[cfg(feature = "js-quickjs")]
        crate::JsEngine::QuickJs,
        #[cfg(feature = "js-v8")]
        crate::JsEngine::V8,
    ];
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let full = env.issue("v102-full", &["*"]);
        let write_only = env.issue("v102-wo", &["write"]);

        // 1. Explore cell calling tools.shell / tools.write / tools.bash directs caller to Exec.
        let explore_res = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                full.clone(),
                true,
                ExecArgs {
                    code: r#"
                        const msgs = {};
                        for (const k of ["shell", "write", "bash", "rm"]) {
                            try { tools[k]; } catch (e) { msgs[k] = e.message; }
                        }
                        const info = await tools.info();
                        let infoErr = null;
                        try {
                            await tools.info({ tool: "write" });
                        } catch (e) {
                            infoErr = { code: e.code, recovery: e.recovery };
                        }
                        text(JSON.stringify({
                            msgs,
                            hasBackendErrorKey: Object.prototype.hasOwnProperty.call(info.terminal_backend, "error"),
                            infoErr,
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
            explore_res.status,
            CellStatus::Completed,
            "{engine:?}: {explore_res:?}"
        );
        let v: serde_json::Value = match &explore_res.items[0] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        for k in ["shell", "write", "bash", "rm"] {
            let m = v["msgs"][k].as_str().unwrap();
            assert!(
                m.contains("read-only Explore") && m.contains("Exec"),
                "{engine:?} {k}: expected Explore->Exec guidance, got: {m}"
            );
        }
        assert_eq!(v["hasBackendErrorKey"], false, "{engine:?}: {v}");
        assert_eq!(v["infoErr"]["code"], "invalid_arguments", "{engine:?}: {v}");
        assert!(
            v["infoErr"]["recovery"]
                .as_str()
                .unwrap()
                .contains("help(\"write\")"),
            "{engine:?}: {v}"
        );

        // 2. Write-only Exec cell calling tools.shell says "not available under current scopes" (never blames Explore).
        let wo_res = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                write_only.clone(),
                false,
                ExecArgs {
                    code: r#"
                        let msg = "";
                        try { tools.shell; } catch (e) { msg = e.message; }
                        text(msg);
                    "#
                    .into(),
                    yield_time_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            wo_res.status,
            CellStatus::Completed,
            "{engine:?}: {wo_res:?}"
        );
        let wo_msg = wo_res.render().0;
        assert!(
            wo_msg.contains("not available under current scopes") && !wo_msg.contains("Explore"),
            "{engine:?}: unexpected write-only Exec error: {wo_msg}"
        );

        // 3. Exec cell: ShellRes.stdout/stderr always strings (no "undefined" concat, .slice() safe),
        //    and single-file write hoists outcome + implicit OCC rewrite on omitted mode works.
        let exec_res = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                full.clone(),
                false,
                ExecArgs {
                    code: r#"
                        const sh = await tools.shell({ command: "echo ok_v102" });
                        const combined = sh.stdout + sh.stderr;
                        const w1 = await tools.write({ path: "demo.txt", content: "one\n" });
                        const w2 = await tools.write({ path: "demo.txt", content: "two\n" });
                        text(JSON.stringify({
                            stdoutType: typeof sh.stdout,
                            stderrType: typeof sh.stderr,
                            stderrSlice: sh.stderr.slice(-10),
                            hasUndefined: combined.includes("undefined"),
                            w1Outcome: w1.outcome,
                            w2Outcome: w2.outcome,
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
            exec_res.status,
            CellStatus::Completed,
            "{engine:?}: {exec_res:?}"
        );
        let ev: serde_json::Value = match &exec_res.items[0] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        assert_eq!(ev["stdoutType"], "string", "{engine:?}: {ev}");
        assert_eq!(ev["stderrType"], "string", "{engine:?}: {ev}");
        assert_eq!(ev["stderrSlice"], "", "{engine:?}: {ev}");
        assert_eq!(ev["hasUndefined"], false, "{engine:?}: {ev}");
        assert_eq!(ev["w1Outcome"], "applied", "{engine:?}: {ev}");
        assert_eq!(ev["w2Outcome"], "applied", "{engine:?}: {ev}");
    }
}
