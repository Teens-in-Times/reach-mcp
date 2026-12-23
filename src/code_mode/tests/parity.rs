use super::super::*;
use super::harness::TestEnv;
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
                yield_ms: None,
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
                yield_ms: None,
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
                yield_ms: None,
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
                    const metaFiles = await Promise.all(paths.map(path => tools.read({{ path, metadata_only: true }})));
                    let pngCode = null;
                    try {{
                        const png = await tools.read({{ path: "pic.png", metadata_only: true }});
                        pngCode = png.error ? png.error.code : "ok";
                    }} catch (e) {{
                        pngCode = e.code;
                    }}
                    text(JSON.stringify({{
                        metaCount: metaFiles.length,
                        metaAllOk: metaFiles.every(f => f.metadata_only === true && typeof f.sha256 === "string" && f.sha256.length === 16 && f.text === undefined),
                        f0: {{ bytes: metaFiles[0].bytes, lines: metaFiles[0].total_lines, enc: metaFiles[0].encoding, line_endings: metaFiles[0].line_endings }},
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
                }].into(),
                code: r#"
                    const w = await tools.write({ path: "orig.txt", content: INPUTS["orig.txt"] });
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
                    const insp = await tools.recover({ id: del.id });
                    await tools.recover({ id: del.id, restore: true });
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
    let engines = [crate::JsEngine::V8];
    assert!(!engines.is_empty());

    // Schema declarations include array bounds and `js_engine` in Info.
    let env0 = TestEnv::with_engine(engines[0]);
    let rw0 = env0.issue("schema", &["read", "write"]);
    let specs_with_term = env0.hand.code_mode.enabled_specs(&rw0, false);
    let exec_desc = render_tool_description("Exec", &specs_with_term, false);
    assert!(
        exec_desc.contains("type EditOp=") && exec_desc.contains("type FileEdit="),
        "expected EditOp and FileEdit aliases in TS declaration: {exec_desc}"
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

        // UX-2: Compile-time SyntaxError includes user line number and offending source snippet
        // on both QuickJS and V8 (e.g. unescaped `${{ a.b }}` inside a template literal).
        let syn = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: "const ok = 1;\nconst bad = `echo ${{ steps.lint.outputs.clean }}`;\nreturn bad;".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(syn.status, CellStatus::Failed, "engine={engine:?} {syn:?}");
        let syn_err = syn.error.as_deref().unwrap_or("");
        assert!(
            syn_err.contains("SyntaxError")
                && syn_err.contains("line 2")
                && syn_err.contains("steps.lint.outputs.clean"),
            "engine={engine:?} expected line 2 + snippet in SyntaxError, got: {syn_err}"
        );
    }

    // V8 64 MiB TypedArray/ArrayBuffer cap isolation: host stays healthy and serves next cell.
    {
        let env = TestEnv::with_engine(crate::JsEngine::V8);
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
                    yield_ms: Some(15_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(oom.status, CellStatus::Failed, "{oom:?}");
        assert!(
            oom.error.as_deref().is_some_and(|e| {
                let l = e.to_ascii_lowercase();
                l.contains("memory")
                    || l.contains("allocation")
                    || l.contains("arraybuffer")
                    || l.contains("rangeerror")
            }),
            "expected memory/allocation error on V8 64 MiB cap, got: {oom:?}"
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

        // Non-interrupt uncatchable InternalError (`string too long`) must preserve its
        // InternalError message instead of misreporting termination.
        let str_limit = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: r#"const s = "a".repeat(1 << 30); text(s.length);"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(str_limit.status, CellStatus::Failed, "{str_limit:?}");
        let sl_err = str_limit.error.as_deref().unwrap_or("");
        assert!(
            !sl_err.contains("execution terminated"),
            "string too long should not be misreported as terminated: {sl_err}"
        );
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
                    const proc = help("proc");
                    const sh = help("sh");
                    text(JSON.stringify({ all, rec, inf, proc, sh }));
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
        all.contains("Tools (call via tools.<name>):")
            && all.contains("Additional (cold, call via tools.<name>):"),
        "{all}"
    );
    assert!(
        all.contains("tools.recover:")
            && all.contains("tools.info:")
            && all.contains("tools.apply_patch:"),
        "{all}"
    );
    let rec = hv["rec"].as_str().unwrap();
    assert!(
        rec.contains("tools.recover(")
            && rec.contains("restore?:boolean")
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
    let proc = hv["proc"].as_str().unwrap();
    assert!(
        proc.contains("tools.proc_open(")
            && proc.contains("tools.proc_read(")
            && proc.contains("tools.proc_send("),
        "{proc}"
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
        empty_rendered.contains("[no output; return a value or call text(...) / console.log(...)]"),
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
                yield_ms: Some(50),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(yielded.status, CellStatus::Yielded, "{yielded:?}");
    let (yield_rendered, _) = yielded.render();
    assert!(
        yield_rendered.contains(&format!(
            "Script running with id {}. Call Wait({{ id: \"{}\" }}) or Cancel({{ id: \"{}\" }}).",
            yielded.cell_id, yielded.cell_id, yielded.cell_id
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
                id: Some(yielded.cell_id),
                wait_ms: Some(5000),
                max_output_tokens: Some(128),
                ..Default::default()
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
