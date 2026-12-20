use super::super::*;
use super::harness::TestEnv;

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
