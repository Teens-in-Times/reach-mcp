use super::super::*;
use super::harness::TestEnv;
use crate::catalog;
use serde_json::Value as JsonValue;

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
                    const rm = await Promise.all(["a.txt", "b.txt"].map(p => tools.read(p)));
                    let arrErr = "";
                    try {
                        await tools.read(["a.txt"]);
                    } catch (e) {
                        arrErr = e.message;
                    }
                    const gl = await tools.glob("*.txt");
                    const sh = await tools.sh("echo shortcut_ok");
                    await tools.delete("tmp.txt");
                    return {
                        r1: r1.text,
                        rmCount: rm.length,
                        rm0: rm[0].text,
                        rm1: rm[1].text,
                        arrErr,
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
    assert!(rendered.contains("Promise.all"), "{rendered}");
    assert!(rendered.contains("\"globCount\":3"), "{rendered}");
    assert!(rendered.contains("shortcut_ok"), "{rendered}");
    assert!(!env.dir.path().join("tmp.txt").exists());
    assert!(env.dir.path().join("a.txt").exists());

    // When `read_many` is absent from enabled_tools, `tools.read(["a.txt", "b.txt"])` throws TypeError.
    let only_read: Vec<schema::ToolSpecEntry> = schema::build_specs(&catalog::tools())
        .into_iter()
        .filter(|s| s.js_name == "read")
        .collect();
    assert_eq!(only_read.len(), 1);
    let enabled_raw =
        serde_json::value::RawValue::from_string(serde_json::to_string(&only_read).unwrap())
            .unwrap();
    let backend = RuntimeBackend::for_v8_default();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let _sender = backend
        .spawn(
            "wave2-a2-no-read-many".into(),
            common::RuntimeSpec {
                source: r#"await tools.read(["a.txt", "b.txt"]);"#.into(),
                enabled_tools: Arc::new(only_read),
                stored_values: std::collections::HashMap::new(),
                store_revs: std::collections::HashMap::new(),
                spill_caches: std::collections::HashMap::new(),
                inputs: Default::default(),
                tool_surface: crate::types::ToolSurface::Split,
            },
            &enabled_raw,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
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
        err_msg.contains("TypeError") && err_msg.contains("Promise.all"),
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
                    const probes = ["cat", "rg", "bash", "rm", "ls", "mv", "move", "patch", "applyPatch", "unknown_xyz"];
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

    // Signature-compatible 1:1 aliases and dir-list aliases transparently forward when target tool is available.
    for alias in ["cat", "rg", "bash", "rm", "ls"] {
        assert_eq!(v[alias]["ok"], true, "{alias}: {}", v[alias]);
    }
    // Removed tool aliases (`mv`, `move`, `patch`, `applyPatch`) must throw migration TypeError
    // instead of forwarding incompatible arguments into `shell` or `edit`.
    for (removed, expected_target) in [
        ("mv", "tools.shell"),
        ("move", "tools.shell"),
        ("patch", "tools.edit"),
        ("applyPatch", "tools.edit"),
    ] {
        assert_eq!(v[removed]["isTypeError"], true, "{removed}: {}", v[removed]);
        let msg = v[removed]["message"].as_str().unwrap_or("");
        assert!(
            msg.contains("removed") && msg.contains(expected_target),
            "tools.{removed} expected migration hint mentioning `{expected_target}`, got `{msg}`"
        );
    }
    assert_eq!(
        v["unknown_xyz"]["isTypeError"], true,
        "{}",
        v["unknown_xyz"]
    );
    let unk_msg = v["unknown_xyz"]["message"].as_str().unwrap_or("");
    assert!(
        unk_msg.contains("Available tools:"),
        "tools.unknown_xyz expected hint `Available tools:`, got `{unk_msg}`"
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
            if (typeof globalThis.inDir !== "undefined") {{
                throw new Error("inDir should be removed");
            }}
            const [ca, cb] = await Promise.all([
                tools.read({{ path: "who.txt", cwd: "a" }}),
                tools.read({{ path: "who.txt", cwd: "b" }}),
            ]);

            cd("sub");
            const single = await tools.read("f.txt");
            const plainArg = {{ path: "f.txt" }};
            await tools.read(plainArg);

            cd({root_dir});
            cd("a");
            const relArg = {{ path: "deep.txt", cwd: "b" }};
            const joined = await tools.read(relArg);
            const absDir = {abs_dir};
            const overridden = await tools.read({{ path: "other.txt", cwd: absDir }});
            cd("b");
            const nested = await tools.read("deep.txt");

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
        root_dir = serde_json::to_string(env.dir.path()).unwrap(),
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
const resFiles = await Promise.all(rsPaths.map(path => tools.read({ path, metadata_only: true })));
const grepRes = await tools.grep({ pattern: "export_marker_", path: "src" });
return {
  rsPaths,
  okCount: resFiles.filter(f => !f.error).length,
  errCount: resFiles.filter(f => f.error).length,
  readPaths: resFiles.map(f => f.path),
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
    {
        let engine = "v8";
        let env = TestEnv::new();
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
                        for (const k of ["sh", "write", "bash", "rm"]) {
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
                    yield_ms: Some(10_000),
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
        for k in ["sh", "write", "bash", "rm"] {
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
                        try { tools.sh; } catch (e) { msg = e.message; }
                        text(msg);
                    "#
                    .into(),
                    yield_ms: Some(10_000),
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
                        const sh = await tools.sh({ command: "echo ok_v102" });
                        const combined = (sh.stdout || "") + (sh.stderr || "");
                        const w1 = await tools.write({ path: "demo.txt", content: "one\n" });
                        const w2 = await tools.write({ path: "demo.txt", content: "two\n" });
                        text(JSON.stringify({
                            stdoutType: typeof sh.stdout,
                            stderrType: typeof (sh.stderr || ""),
                            stderrSlice: (sh.stderr || "").slice(-10),
                            hasUndefined: combined.includes("undefined"),
                            w1Outcome: w1.outcome,
                            w2Outcome: w2.outcome,
                        }));
                    "#
                    .into(),
                    yield_ms: Some(10_000),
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

#[tokio::test]
async fn top_level_return_auto_emits_single_and_batch_images() {
    let engines = ["v8"];

    for engine in engines {
        let env = TestEnv::new();
        let p = env.issue("img-auto", &["read"]);
        let img_a = env.dir.path().join("a.png");
        let img_b = env.dir.path().join("b.png");
        image::RgbImage::from_pixel(2, 2, image::Rgb([255, 0, 0]))
            .save_with_format(&img_a, image::ImageFormat::Png)
            .unwrap();
        image::RgbImage::from_pixel(2, 2, image::Rgb([0, 255, 0]))
            .save_with_format(&img_b, image::ImageFormat::Png)
            .unwrap();

        // Single image return
        let r1 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: r#"return await tools.read("a.png");"#.into(),
                    yield_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r1.status, CellStatus::Completed, "{engine:?}: {r1:?}");
        let img_count_1 = r1
            .items
            .iter()
            .filter(
                |it| matches!(it, OutputItem::Image { mime_type, .. } if mime_type == "image/png"),
            )
            .count();
        let text_count_1 = r1
            .items
            .iter()
            .filter(|it| matches!(it, OutputItem::Text { text } if text.contains("a.png") && text.contains("image/png")))
            .count();
        assert_eq!(
            img_count_1, 1,
            "{engine:?}: expected 1 auto-emitted image in {:?}",
            r1.items
        );
        assert_eq!(
            text_count_1, 1,
            "{engine:?}: expected lean text metadata in {:?}",
            r1.items
        );

        // Promise.all multi-image return
        let r2 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p,
                true,
                ExecArgs {
                    code:
                        r#"return await Promise.all([tools.read("a.png"), tools.read("b.png")]);"#
                            .into(),
                    yield_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r2.status, CellStatus::Completed, "{engine:?}: {r2:?}");
        let img_count_2 = r2
            .items
            .iter()
            .filter(
                |it| matches!(it, OutputItem::Image { mime_type, .. } if mime_type == "image/png"),
            )
            .count();
        let text_count_2 = r2
            .items
            .iter()
            .filter(|it| matches!(it, OutputItem::Text { text } if text.contains("a.png") && text.contains("b.png")))
            .count();
        assert_eq!(
            img_count_2, 2,
            "{engine:?}: expected 2 auto-emitted images in {:?}",
            r2.items
        );
        assert_eq!(
            text_count_2, 1,
            "{engine:?}: expected combined lean text metadata in {:?}",
            r2.items
        );
    }
}

#[tokio::test]
async fn top_level_return_lean_formats_mixed_and_multiline_arrays() {
    let env = TestEnv::new();
    let p = env.issue("lean-arr", &["read"]);
    std::fs::write(env.dir.path().join("a.txt"), "hello\nworld\n").unwrap();

    // 1. Mixed [toolResult, string] -> Lean \n\n-joined, no JSON array escaping
    let r_mixed = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"return [await tools.read("a.txt"), "extra output\nline2"];"#.into(),
                yield_ms: Some(10_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(r_mixed.status, CellStatus::Completed, "{r_mixed:?}");
    let mixed_txt = match &r_mixed.items[0] {
        OutputItem::Text { text } => text.as_str(),
        other => panic!("expected text, got {other:?}"),
    };
    assert!(
        mixed_txt.contains("a.txt") && mixed_txt.contains("\n\nextra output\nline2"),
        "expected Lean \n\n-joined output, got: {mixed_txt}"
    );
    assert!(
        !mixed_txt.trim_start().starts_with("[{"),
        "must not fall back to JSON array: {mixed_txt}"
    );

    // 2. Long multiline strings (>160B with \n) -> \n\n-joined without JSON escaping
    let r_multi = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    const a = "alpha\n" + "x".repeat(170);
                    const b = "beta\n" + "y".repeat(170);
                    return [a, b];
                "#
                .into(),
                yield_ms: Some(10_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(r_multi.status, CellStatus::Completed, "{r_multi:?}");
    let multi_txt = match &r_multi.items[0] {
        OutputItem::Text { text } => text.as_str(),
        other => panic!("expected text, got {other:?}"),
    };
    assert!(
        multi_txt.starts_with("alpha\n") && multi_txt.contains("\n\nbeta\n"),
        "expected raw \n\n-joined multiline strings, got: {multi_txt}"
    );
    assert!(
        !multi_txt.starts_with('['),
        "must not JSON-escape long multiline array: {multi_txt}"
    );

    // 3. Short/plain scalar & plain-object arrays remain valid JSON arrays
    for (code, expected) in [
        (r#"return ["a", "b"];"#, serde_json::json!(["a", "b"])),
        (
            r#"return ["short\na", "short\nb"];"#,
            serde_json::json!(["short\na", "short\nb"]),
        ),
        (r#"return [1, 2, 3];"#, serde_json::json!([1, 2, 3])),
        (r#"return [{ a: 1 }];"#, serde_json::json!([{ "a": 1 }])),
    ] {
        let r = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: code.into(),
                    yield_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r.status, CellStatus::Completed, "{code}: {r:?}");
        let txt = match &r.items[0] {
            OutputItem::Text { text } => text.as_str(),
            other => panic!("expected text for {code}, got {other:?}"),
        };
        let parsed: serde_json::Value =
            serde_json::from_str(txt).unwrap_or_else(|e| panic!("not JSON for {code}: {e}: {txt}"));
        assert_eq!(parsed, expected, "{code}");
    }
}
