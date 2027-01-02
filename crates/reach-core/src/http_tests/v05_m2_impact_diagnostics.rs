use super::*;

#[cfg(feature = "ast")]
#[tokio::test]
async fn http_write_only_edit_never_leaks_impact_hint_and_policy_blocks_side_channels() {
    let root = tempfile::tempdir().unwrap();
    let ws = root.path().join("workspace");
    let src_dir = ws.join("src");
    let denied_dir = ws.join("denied_secret");
    let protected_dir = ws.join("protected_vault");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&denied_dir).unwrap();
    std::fs::create_dir_all(&protected_dir).unwrap();

    let home = crate::ReachHome::new(root.path().join(".reach_home"));
    std::fs::create_dir_all(home.root()).unwrap();
    let auth = home.credentials_file();

    let mut store = Store::default();
    let (_, admin_tok) = store
        .issue("admin", "Admin", vec!["*".into()], Some(600))
        .unwrap();
    let (_, write_only_tok) = store
        .issue("writer", "WriteOnly", vec!["write".into()], Some(600))
        .unwrap();
    let (restricted_id, restricted_tok) = store
        .issue("scoped", "ScopedDev", vec!["*".into()], Some(600))
        .unwrap();
    {
        let cred = store.credentials.get_mut(&restricted_id).unwrap();
        cred.path_mode = Some(crate::types::PathMode::Deny);
        cred.denied_paths = vec![denied_dir.clone()];
    }
    store.save(&auth).unwrap();

    let mut config = Config::for_home(&home, ws.clone());
    config.listen = "127.0.0.1:1".parse().unwrap();
    config.admin_listen = None;
    config.protected_paths.push(protected_dir.clone());
    config.advanced.requests_per_minute = 240;

    let hand = Hand::open(config).unwrap();
    let f = Fixture {
        app: crate::http::router(hand, CancellationToken::new()),
        root,
        a: admin_tok,
        b: restricted_tok,
        read: write_only_tok,
        auth,
    };

    let v1 = "pub fn verify_session_lease(token: &str) -> bool {\n    !token.is_empty()\n}\n";
    let v1_sha = crate::files::hash(v1.as_bytes());
    std::fs::write(src_dir.join("lib.rs"), v1).unwrap();
    std::fs::write(
        src_dir.join("caller.rs"),
        "pub fn handle_req() -> bool {\n    verify_session_lease(\"tok\")\n}\n",
    )
    .unwrap();

    // Seed 15 callsites each in `denied_dir` and `protected_dir` so any pre-filter leak would
    // either expose secret paths OR trigger the `> 12` fanout short-circuit side-channel!
    let mut denied_body = String::new();
    for i in 0..15 {
        denied_body.push_str(&format!(
            "pub fn sec_{i}() {{ let _ = verify_session_lease(\"s\"); }}\n"
        ));
    }
    std::fs::write(denied_dir.join("secret_callers.rs"), &denied_body).unwrap();
    std::fs::write(protected_dir.join("vault_callers.rs"), &denied_body).unwrap();

    // Pre-warm the shared `Hand` WorkspaceCache (`TreeRecord` + `ContentShard`s) as `admin` (`f.a`)
    // so `denied_secret/secret_callers.rs` IS resident in memory before `write_only` & `scoped` edit!
    let warm_resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                const g = await tools.grep({ pattern: "verify_session_lease", fixed_strings: true });
                text(JSON.stringify({ count: g.matches.length }));
            "#
        }),
    )
    .await;
    assert_ne!(warm_resp["result"]["isError"], true, "{warm_resp}");

    // 1. Write-only (`!can_read`) credential modifies `verify_session_lease` signature over HTTP:
    // MUST succeed while returning zero `impact_hint`, zero `seam_preview`, zero `caller.rs` mention!
    let wo_resp = tool(
        &f,
        &f.read,
        "Exec",
        json!({
            "code": format!(
                r#"const r = await tools.edit({{
                    path: "src/lib.rs",
                    old_string: "pub fn verify_session_lease(token: &str) -> bool {{\n    !token.is_empty()",
                    new_string: "pub fn verify_session_lease(token: &str, strict: bool) -> bool {{\n    strict && !token.is_empty()",
                    expected_sha256: {}
                }});
                return {{ raw: r, lean: String(r) }};"#,
                serde_json::to_string(&v1_sha).unwrap()
            )
        }),
    )
    .await;
    assert_ne!(wo_resp["result"]["isError"], true, "{wo_resp}");
    let wo_serialized = wo_resp.to_string();
    assert!(
        !wo_serialized.contains("impact_hint")
            && !wo_serialized.contains("[impact]")
            && !wo_serialized.contains("caller.rs")
            && !wo_serialized.contains("secret_callers")
            && !wo_serialized.contains("vault_callers"),
        "write-only edit leaked impact radar over HTTP: {wo_serialized}"
    );

    // 2. Scoped (`can_read = true`, `denied_paths = [denied_dir]`, `protected_paths = [protected_dir]`)
    // credential edits `verify_session_lease` signature again (with shared cache already warm!):
    // MUST surface `src/caller.rs:2` (`callers(1)`) in both wire JSON and V8 Lean `[impact] ...`
    // while completely ignoring the 30 callsites in `denied_dir` + `protected_dir`!
    let scoped_resp = tool(
        &f,
        &f.b,
        "Exec",
        json!({
            "code": r#"
                await tools.read("src/lib.rs");
                const r = await tools.edit({
                    path: "src/lib.rs",
                    old_string: "pub fn verify_session_lease(token: &str, strict: bool) -> bool {",
                    new_string: "pub fn verify_session_lease(token: &str, strict: bool, epoch: u64) -> bool {"
                });
                text(JSON.stringify({ file: r.files[0] }));
            "#
        }),
    )
    .await;
    assert_ne!(scoped_resp["result"]["isError"], true, "{scoped_resp}");
    let parsed = cell_json(&scoped_resp);
    let hint = parsed["file"]["impact_hint"]
        .as_str()
        .expect("readable edit must carry impact_hint");
    assert_eq!(
        hint,
        "impact: fn verify_session_lease sig changed; callers(1): src/caller.rs:2"
    );
    assert!(!scoped_resp.to_string().contains("secret_callers"));
    assert!(!scoped_resp.to_string().contains("vault_callers"));

    // Also verify V8 Lean formatter renders `[impact] ...` when returning `tools.edit(...)` directly!
    let lean_resp = tool(
        &f,
        &f.b,
        "Exec",
        json!({
            "code": r#"
                return await tools.edit({
                    path: "src/lib.rs",
                    old_string: "pub fn verify_session_lease(token: &str, strict: bool, epoch: u64) -> bool {",
                    new_string: "pub fn verify_session_lease(token: &str, strict: bool, epoch: u64, skew: u64) -> bool {"
                });
            "#
        }),
    )
    .await;
    assert_ne!(lean_resp["result"]["isError"], true, "{lean_resp}");
    let lean_txt = result_text(&lean_resp);
    assert!(
        lean_txt.contains(
            "[impact] impact: fn verify_session_lease sig changed; callers(1): src/caller.rs:2"
        ),
        "expected [impact] line in V8 formatted receipt:\n{lean_txt}"
    );

    // 3. Batch edit updating both `src/lib.rs` and `src/caller.rs` simultaneously -> 0 remaining callers -> no `impact_hint`.
    let batch_resp = tool(
        &f,
        &f.b,
        "Exec",
        json!({
            "code": r#"
                await tools.read("src/caller.rs");
                const r = await tools.edit({
                    files: [
                        {
                            path: "src/lib.rs",
                            old_string: "pub fn verify_session_lease(token: &str, strict: bool, epoch: u64, skew: u64) -> bool {",
                            new_string: "pub fn verify_session_lease(token: &str) -> bool {"
                        },
                        {
                            path: "src/caller.rs",
                            old_string: "verify_session_lease(\"tok\")",
                            new_string: "verify_session_lease(\"updated_tok\")"
                        }
                    ]
                });
                text(JSON.stringify(r.files));
            "#
        }),
    )
    .await;
    assert_ne!(batch_resp["result"]["isError"], true, "{batch_resp}");
    let batch_files = cell_json(&batch_resp);
    assert!(
        batch_files[0]["impact_hint"].is_null(),
        "co-edited caller in batch must be excluded: {batch_files}"
    );
}

#[tokio::test]
async fn http_compact_rustc_atomic_blocks_and_worktree_test_delta_e2e() {
    let f = fixture(240);
    let root = f.root.path();

    // Set up a Git worktree `.git` file + `commondir` inside the test workspace.
    let main_git = root.join(".backing_git");
    let wt_git = main_git.join("worktrees").join("wt1");
    let refs_heads = main_git.join("refs").join("heads");
    let app_dir = root.join("app");
    let app_src = app_dir.join("src");
    std::fs::create_dir_all(&wt_git).unwrap();
    std::fs::create_dir_all(&refs_heads).unwrap();
    std::fs::create_dir_all(&app_src).unwrap();

    std::fs::write(
        app_dir.join(".git"),
        format!("gitdir: {}\n", wt_git.display()),
    )
    .unwrap();
    std::fs::write(wt_git.join("commondir"), "../..\n").unwrap();
    std::fs::write(wt_git.join("HEAD"), "ref: refs/heads/feat_m2\n").unwrap();
    std::fs::write(
        refs_heads.join("feat_m2"),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
    )
    .unwrap();
    std::fs::write(
        refs_heads.join("other_branch"),
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
    )
    .unwrap();

    // Part A: Cascading `rustc` atomic diagnostic block folding + live `spill_key` rewrite + auto-OCC!
    std::fs::write(
        app_src.join("broken.rs"),
        "pub fn broken() {\n    let a = 1;\n    let b = 2;\n    let c = 3;\n    let d = 4;\n    let e = 5;\n}\n",
    )
    .unwrap();
    let mut rustc_log = String::new();
    for i in 1..=35 {
        rustc_log.push_str(&format!("   Compiling dep_crate_{i} v0.1.0\n"));
    }
    for idx in 1..=5 {
        rustc_log.push_str(&format!("error[E0308]: mismatched types #{idx}\n"));
        rustc_log.push_str(&format!("  --> src/broken.rs:{idx}:5\n"));
        rustc_log.push_str("   |\n");
        rustc_log.push_str(&format!("{idx} |     let x: u32 = \"bad_{idx}\";\n"));
        rustc_log.push_str("   |                  ^^^^^ expected `u32`, found `&str`\n");
        rustc_log.push_str(&format!("help: convert #{idx} to u32\n"));
        rustc_log.push_str(&format!("   = note: detail note #{idx} padding to exceed stream compaction min threshold cleanly\n\n"));
    }
    rustc_log.push_str("error: aborting due to 5 previous errors\n");
    rustc_log.push_str("error: could not compile `app` (lib) due to 5 previous errors\n");
    std::fs::write(app_dir.join("rustc_diag.log"), &rustc_log).unwrap();
    std::fs::write(
        app_dir.join("emit_diag.mjs"),
        "import fs from 'node:fs'; fs.writeSync(2, fs.readFileSync('rustc_diag.log')); process.exit(101);\n",
    )
    .unwrap();

    let diag_resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "cwd": "app",
            "code": r#"
                const r = await tools.shell(["node", "emit_diag.mjs"]);
                text(JSON.stringify({
                    stderr: r.stderr,
                    spill_key: r.spill_key || null,
                    ctx_len: (r.error_context || []).length
                }));
            "#
        }),
    )
    .await;
    assert_ne!(diag_resp["result"]["isError"], true, "{diag_resp}");
    let dj = cell_json(&diag_resp);
    let stderr_txt = dj["stderr"].as_str().expect("compacted stderr");
    let sk = dj["spill_key"].as_str().expect("spill_key allocated");
    assert!(stderr_txt.contains("mismatched types #3"), "{stderr_txt}");
    assert!(stderr_txt.contains("detail note #3"), "{stderr_txt}");
    assert!(!stderr_txt.contains("mismatched types #4"), "{stderr_txt}");
    assert!(!stderr_txt.contains("detail note #4"), "{stderr_txt}");
    assert!(
        stderr_txt.contains(&format!(
            "[compact: omitted 2 cascading error(s) in src/broken.rs; full output in load(\"{sk}\")]"
        )),
        "omission notice must rewrite _out_N to live spill_key {sk}:\n{stderr_txt}"
    );
    assert!(stderr_txt.contains("error: aborting due to 5 previous errors"));
    assert!(
        dj["ctx_len"].as_u64().unwrap_or(0) >= 1,
        "auto-OCC error_context must still extract src/broken.rs"
    );

    // Part B: Real `node --test suite.mjs` Worktree-aware Test Delta evolution!
    let suite_mjs = app_dir.join("suite.mjs");
    std::fs::write(
        &suite_mjs,
        concat!(
            "import test from 'node:test';\n",
            "import assert from 'node:assert/strict';\n",
            "test('passes_health', () => assert.equal(1, 1));\n",
            "test('auth_expired', () => assert.equal(1, 2));\n",
            "test('auth_revoked', () => assert.equal(2, 3));\n",
        ),
    )
    .unwrap();

    // Run 1: 2 failures -> establishes baseline (`hint` has no `test delta:`).
    let r1 = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "cwd": "app",
            "code": r#"const r = await tools.shell(["node", "--test", "suite.mjs"]); text(JSON.stringify({ exit: r.exit_code, hint: r.hint || null }));"#
        }),
    )
    .await;
    assert_ne!(r1["result"]["isError"], true, "{r1}");
    let j1 = cell_json(&r1);
    assert_ne!(j1["exit"], 0);
    assert!(
        j1["hint"]
            .as_str()
            .is_none_or(|h| !h.contains("test delta:")),
        "{j1}"
    );

    // Run 2: fix `auth_revoked`, `auth_expired` still failing -> `2 failed -> 1 failed (1 fixed; remaining: auth_expired)`!
    std::fs::write(
        &suite_mjs,
        concat!(
            "import test from 'node:test';\n",
            "import assert from 'node:assert/strict';\n",
            "test('passes_health', () => assert.equal(1, 1));\n",
            "test('auth_expired', () => assert.equal(1, 2));\n",
            "test('auth_revoked', () => assert.equal(3, 3));\n",
        ),
    )
    .unwrap();
    let r2 = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "cwd": "app",
            "code": r#"const r = await tools.shell(["node", "--test", "suite.mjs"]); text(JSON.stringify({ exit: r.exit_code, hint: r.hint || null }));"#
        }),
    )
    .await;
    assert_ne!(r2["result"]["isError"], true, "{r2}");
    let j2 = cell_json(&r2);
    let h2 = j2["hint"].as_str().expect("delta hint on partial fix");
    assert!(
        h2.contains("test delta: 2 failed -> 1 failed (1 fixed; remaining: auth_expired)"),
        "unexpected partial-fix hint: {h2}"
    );

    // Run 3: fix remaining failure -> `exit_code == 0` -> `test delta: 1 failed -> 0 failed (all fixed, 3 passed)`!
    std::fs::write(
        &suite_mjs,
        concat!(
            "import test from 'node:test';\n",
            "import assert from 'node:assert/strict';\n",
            "test('passes_health', () => assert.equal(1, 1));\n",
            "test('auth_expired', () => assert.equal(2, 2));\n",
            "test('auth_revoked', () => assert.equal(3, 3));\n",
        ),
    )
    .unwrap();
    let r3 = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "cwd": "app",
            "code": r#"const r = await tools.shell(["node", "--test", "suite.mjs"]); text(JSON.stringify({ exit: r.exit_code, hint: r.hint || null }));"#
        }),
    )
    .await;
    assert_ne!(r3["result"]["isError"], true, "{r3}");
    let j3 = cell_json(&r3);
    assert_eq!(j3["exit"], 0);
    let h3 = j3["hint"].as_str().expect("hint present on all-fixed run");
    assert!(
        h3.contains("test delta: 1 failed -> 0 failed (all fixed, 3 passed)"),
        "unexpected all-fixed hint: {h3}"
    );

    // Run 4: re-introduce failure, then switch worktree HEAD branch -> stale baseline invalidated!
    std::fs::write(
        &suite_mjs,
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('auth_expired', () => assert.equal(1, 2));\n",
    )
    .unwrap();
    let _ = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "cwd": "app",
            "code": r#"return await tools.shell(["node", "--test", "suite.mjs"]);"#
        }),
    )
    .await;
    std::fs::write(wt_git.join("HEAD"), "ref: refs/heads/other_branch\n").unwrap();
    std::fs::write(
        &suite_mjs,
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('auth_expired', () => assert.equal(1, 1));\n",
    )
    .unwrap();
    let r4 = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "cwd": "app",
            "code": r#"const r = await tools.shell(["node", "--test", "suite.mjs"]); text(JSON.stringify({ exit: r.exit_code, hint: r.hint || null }));"#
        }),
    )
    .await;
    let j4 = cell_json(&r4);
    assert_eq!(j4["exit"], 0);
    assert!(
        j4["hint"]
            .as_str()
            .is_none_or(|h| !h.contains("test delta:")),
        "worktree branch switch must invalidate baseline over HTTP: {j4}"
    );
}
