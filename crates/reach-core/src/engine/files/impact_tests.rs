use super::*;
use crate::{
    Config, ReachHome,
    auth::Principal,
    changes::{FileReceipt, Outcome},
    types::PathMode,
};

fn make_receipt_for_changes(changes: &[Change]) -> Receipt {
    Receipt {
        preview: false,
        success: true,
        crash_atomic: true,
        files: changes
            .iter()
            .map(|c| FileReceipt {
                path: c.path.clone(),
                before_sha256: None,
                sha256: None,
                outcome: Outcome::Applied,
                error: None,
                diff: String::new(),
                diff_truncated: false,
                added_lines: 0,
                removed_lines: 0,
                matched_by: Some("exact".into()),
                total_lines: Some(5),
                line_delta: Some(0),
                edit_spans: None,
                seam_preview: None,
                impact_hint: None,
            })
            .collect(),
        error: None,
        not_found: false,
        cwd: None,
    }
}

#[test]
fn lock2_denylist_short_names_comments_strings_and_fanout_over_12_short_circuit() {
    assert!(!is_trackable_symbol("fn"));
    assert!(!is_trackable_symbol("get"));
    assert!(!is_trackable_symbol("parse"));
    assert!(!is_trackable_symbol("DEFAULT"));
    assert!(!is_trackable_symbol("Execute"));
    assert!(is_trackable_symbol("parse_frame_header"));

    let tmp = tempfile::tempdir().unwrap();
    let ws = fs::canonicalize(tmp.path()).unwrap();
    let lib_rs = ws.join("lib.rs");
    let before = b"pub fn parse_frame_header(buf: &[u8]) -> usize { buf.len() }\n".to_vec();
    let after =
        b"pub fn parse_frame_header(buf: &[u8], strict: bool) -> usize { let _ = strict; buf.len() }\n"
            .to_vec();
    fs::write(&lib_rs, &after).unwrap();

    // Block comments (multiline + nested), inline comments, strings, and Rust raw strings -> 0 callers!
    fs::write(
        ws.join("comments_only.rs"),
        concat!(
            "// parse_frame_header(x)\n",
            "/*\n * multiline comment mentioning parse_frame_header(buf)\n /* nested parse_frame_header(y) */\n */\n",
            "pub fn parse_frame_header_ext() {\n",
            "    let _ = /* parse_frame_header(inline) */ 1;\n",
            "    let _s = \"parse_frame_header(in_str)\";\n",
            "    let _raw = r#\"parse_frame_header\\\"#; // still comment parse_frame_header(z)\n",
            "}\n",
        ),
    )
    .unwrap();

    let policy = Policy::unrestricted_for_test(&ws);
    let snaps = SnapshotCache::default();
    snaps.bind_workspace_cache(SnapshotCache::new_workspace_cache());
    let changes = vec![Change {
        path: lib_rs.clone(),
        before: Some(before.clone()),
        after: Some(after.clone()),
        matched_by: Some("exact".into()),
    }];
    let mut rec = make_receipt_for_changes(&changes);
    populate_edit_impact_hints(&mut rec, &changes, &ws, &policy, "u1", &snaps);
    assert!(
        rec.files[0].impact_hint.is_none(),
        "comments/strings/raw-strings/substrings must produce zero impact_hint: {:?}",
        rec.files[0].impact_hint
    );

    // Add 2 real callers (including one after a raw string with trailing backslash) -> impact_hint lists both!
    fs::write(
        ws.join("caller_a.rs"),
        "fn a<'a>(x: &'a [u8]) { let _ = r#\"\\\"#; let _ = parse_frame_header(x); }\n",
    )
    .unwrap();
    fs::write(
        ws.join("caller_b.rs"),
        "\nfn b() {\n    parse_frame_header(b\"ok\");\n}\n",
    )
    .unwrap();
    let mut rec2 = make_receipt_for_changes(&changes);
    populate_edit_impact_hints(&mut rec2, &changes, &ws, &policy, "u1", &snaps);
    let hint = rec2.files[0]
        .impact_hint
        .as_deref()
        .expect("impact_hint present");
    assert!(
        hint.contains("fn parse_frame_header sig changed; callers(2):"),
        "{hint}"
    );
    assert!(hint.contains("caller_a.rs:1"), "{hint}");
    assert!(hint.contains("caller_b.rs:3"), "{hint}");

    // Add 11 more callsite lines (total = 13 > 12) -> Lock 2 short-circuits to `None`!
    let mut many = String::new();
    for i in 0..11 {
        many.push_str(&format!(
            "fn extra_{i}() {{ parse_frame_header(b\"x\"); }}\n"
        ));
    }
    fs::write(ws.join("many_callers.rs"), many).unwrap();
    let mut rec3 = make_receipt_for_changes(&changes);
    populate_edit_impact_hints(&mut rec3, &changes, &ws, &policy, "u1", &snaps);
    assert!(
        rec3.files[0].impact_hint.is_none(),
        ">12 callsites must short-circuit silently: {:?}",
        rec3.files[0].impact_hint
    );
}

#[test]
fn python_docstrings_skipped_and_js_template_interpolations_detected() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = fs::canonicalize(tmp.path()).unwrap();
    let policy = Policy::unrestricted_for_test(&ws);
    let snaps = SnapshotCache::default();

    // Python docstring vs real call
    let py_mod = ws.join("auth.py");
    let py_b = b"def verify_bearer_claim(tok: str) -> bool:\n    return True\n".to_vec();
    let py_a = b"def verify_bearer_claim(tok: str, aud: str) -> bool:\n    return True\n".to_vec();
    fs::write(&py_mod, &py_a).unwrap();
    fs::write(
        ws.join("views.py"),
        "\"\"\"\nDocstring mentioning verify_bearer_claim(tok)\n\"\"\"\ndef view():\n    s = 'verify_bearer_claim(tok)'\n    return verify_bearer_claim('t')\n",
    )
    .unwrap();
    let py_changes = vec![Change {
        path: py_mod,
        before: Some(py_b),
        after: Some(py_a),
        matched_by: Some("exact".into()),
    }];
    let mut py_rec = make_receipt_for_changes(&py_changes);
    populate_edit_impact_hints(&mut py_rec, &py_changes, &ws, &policy, "u1", &snaps);
    assert_eq!(
        py_rec.files[0].impact_hint.as_deref(),
        Some("impact: def verify_bearer_claim sig changed; callers(1): views.py:6")
    );

    // TS template literal `${renderToastBanner(x)}` vs plain template text
    let ts_mod = ws.join("toast.ts");
    let ts_b = b"export function renderToastBanner(msg: string): string { return msg; }\n".to_vec();
    let ts_a =
        b"export function renderToastBanner(msg: string, level: number): string { return msg; }\n"
            .to_vec();
    fs::write(&ts_mod, &ts_a).unwrap();
    fs::write(
        ws.join("page.ts"),
        "const literalOnly = `renderToastBanner(fake)`;\nconst live = `prefix ${renderToastBanner('hi')} suffix`;\n",
    )
    .unwrap();
    let ts_changes = vec![Change {
        path: ts_mod,
        before: Some(ts_b),
        after: Some(ts_a),
        matched_by: Some("exact".into()),
    }];
    let mut ts_rec = make_receipt_for_changes(&ts_changes);
    populate_edit_impact_hints(&mut ts_rec, &ts_changes, &ws, &policy, "u1", &snaps);
    assert_eq!(
        ts_rec.files[0].impact_hint.as_deref(),
        Some("impact: fn renderToastBanner sig changed; callers(1): page.ts:2")
    );
}

#[test]
fn impact_radar_filters_policy_before_counting_even_when_workspace_cache_prewarmed() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = fs::canonicalize(tmp.path()).unwrap();
    let allowed_dir = ws.join("src");
    let denied_dir = ws.join("denied_secret");
    let protected_dir = ws.join("protected_keys");
    let sensitive_dir = ws.join(".ssh");
    fs::create_dir_all(&allowed_dir).unwrap();
    fs::create_dir_all(&denied_dir).unwrap();
    fs::create_dir_all(&protected_dir).unwrap();
    fs::create_dir_all(&sensitive_dir).unwrap();

    let api_rs = allowed_dir.join("api.rs");
    let before = b"pub fn validate_jwt_token(tok: &str) -> bool { !tok.is_empty() }\n".to_vec();
    let after =
        b"pub fn validate_jwt_token(tok: &str, aud: &str) -> bool { !tok.is_empty() && !aud.is_empty() }\n"
            .to_vec();
    fs::write(&api_rs, &after).unwrap();
    fs::write(
        allowed_dir.join("handler.rs"),
        "pub fn check() -> bool {\n    validate_jwt_token(\"abc\")\n}\n",
    )
    .unwrap();

    // Write 15 callsites each inside `denied_dir`, `protected_dir`, and `.ssh` (45 hidden hits!).
    let mut secret_calls = String::new();
    for i in 0..15 {
        secret_calls.push_str(&format!(
            "fn s_{i}() {{ let _ = validate_jwt_token(\"k\"); }}\n"
        ));
    }
    let secret_file = denied_dir.join("secret.rs");
    let vault_file = protected_dir.join("vault.rs");
    let ssh_file = sensitive_dir.join("id_hook.rs");
    fs::write(&secret_file, &secret_calls).unwrap();
    fs::write(&vault_file, &secret_calls).unwrap();
    fs::write(&ssh_file, &secret_calls).unwrap();

    // Pre-warm shared `WorkspaceCache` with BOTH tree entries and file bodies for `denied_dir` & `protected_dir`
    // (simulating an earlier admin grep warming the shared Hand cache before a scoped principal edits).
    let ws_cache = SnapshotCache::new_workspace_cache();
    let trust = ws_cache.prepare_search_root(&ws);
    let _ = ws_cache.read_for_search(&secret_file, None, 512 * 1024, 8192, &trust);
    let _ = ws_cache.read_for_search(&vault_file, None, 512 * 1024, 8192, &trust);
    let _ = ws_cache.read_for_search(
        &allowed_dir.join("handler.rs"),
        None,
        512 * 1024,
        8192,
        &trust,
    );

    let home = ReachHome::new(ws.join(".reach_home_test"));
    fs::create_dir_all(home.root()).unwrap();
    let mut cfg = Config::for_home(&home, ws.clone());
    cfg.protected_paths.push(protected_dir.clone());
    cfg.advanced.protect_sensitive_reads = true;
    let principal = Principal {
        id: "u1".into(),
        credential_id: "cred-1".into(),
        scopes: vec!["*".into()],
        path_mode: PathMode::Deny,
        denied_paths: vec![denied_dir.clone()],
        ..Principal::default()
    };
    let policy = Policy::new(&cfg, &principal).unwrap();

    let snaps = SnapshotCache::default();
    snaps.bind_workspace_cache(ws_cache);

    let changes = vec![Change {
        path: api_rs,
        before: Some(before),
        after: Some(after),
        matched_by: Some("exact".into()),
    }];
    let mut rec = make_receipt_for_changes(&changes);
    populate_edit_impact_hints(&mut rec, &changes, &ws, &policy, "u1", &snaps);

    let hint = rec.files[0]
        .impact_hint
        .as_deref()
        .expect("allowed callsite must NOT be suppressed by >12 hits in denied/protected dirs");
    assert_eq!(
        hint,
        "impact: fn validate_jwt_token sig changed; callers(1): src/handler.rs:2"
    );
    assert!(!hint.contains("denied_secret"));
    assert!(!hint.contains("protected_keys"));
    assert!(!hint.contains(".ssh"));
}

#[test]
fn sig_diff_bails_on_syntax_error_and_respects_20ms_cap_and_16_open_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = fs::canonicalize(tmp.path()).unwrap();
    let target_rs = ws.join("core_api.rs");
    let before = concat!(
        "pub fn alpha_dispatch(x: u32) -> u32 { x }\n",
        "pub fn beta_transform(y: &str) -> usize { y.len() }\n",
        "pub fn gamma_finalize(z: bool) -> i32 { i32::from(z) }\n",
    );
    let after = concat!(
        "pub fn alpha_dispatch(x: u32, flag: bool) -> u32 { let _ = flag; x }\n",
        "pub fn beta_transform(y: &str, max: usize) -> usize { y.len().min(max) }\n",
        "pub fn gamma_finalize(z: bool, code: i32) -> i32 { if z { code } else { 0 } }\n",
    );
    fs::write(&target_rs, after).unwrap();

    // Create 50 uncached sibling `.rs` files on disk so cold Pass 2 hits the 16-file cap.
    for idx in 0..50 {
        fs::write(
            ws.join(format!("mod_{idx:03}.rs")),
            format!(
                "pub fn caller_{idx}() {{\n    let _ = alpha_dispatch(1);\n    let _ = beta_transform(\"s\");\n    let _ = gamma_finalize(true);\n}}\n"
            ),
        )
        .unwrap();
    }

    let policy = Policy::unrestricted_for_test(&ws);
    let snaps = SnapshotCache::default();

    // 1. Broken syntax edit -> immediate circuit breaker, 0 disk opens, None hint.
    let broken_changes = vec![Change {
        path: target_rs.clone(),
        before: Some(before.as_bytes().to_vec()),
        after: Some(b"pub fn alpha_dispatch(x: u32, -> {".to_vec()),
        matched_by: Some("exact".into()),
    }];
    let mut broken_rec = make_receipt_for_changes(&broken_changes);
    let broken_stats =
        populate_edit_impact_hints(&mut broken_rec, &broken_changes, &ws, &policy, "u1", &snaps);
    assert!(broken_rec.files[0].impact_hint.is_none());
    assert_eq!(broken_stats.uncached_opens, 0);

    // 2. Cold cache 3-symbol scan -> uncached_opens <= 16, wall time <= 35ms (20ms budget + OS slack), hint <= 250 B.
    let changes = vec![Change {
        path: target_rs,
        before: Some(before.as_bytes().to_vec()),
        after: Some(after.as_bytes().to_vec()),
        matched_by: Some("exact".into()),
    }];
    let mut rec = make_receipt_for_changes(&changes);
    let t0 = Instant::now();
    let stats = populate_edit_impact_hints(&mut rec, &changes, &ws, &policy, "u1", &snaps);
    let elapsed = t0.elapsed();

    assert!(
        stats.uncached_opens <= MAX_UNCACHED_DISK_READS,
        "uncached disk opens {} exceeded cap {}",
        stats.uncached_opens,
        MAX_UNCACHED_DISK_READS
    );
    assert!(
        elapsed <= Duration::from_millis(35),
        "cold 3-symbol scan took {elapsed:?} (expected ~<= 20ms)"
    );
    if let Some(ref hint) = rec.files[0].impact_hint {
        assert!(
            hint.len() <= MAX_IMPACT_HINT_BYTES,
            "hint len {} > 250 B: {hint}",
            hint.len()
        );
        assert!(!hint.contains('\n'));
    }
}

#[test]
fn wave2_regressions_build_ancestor_dir_ts_regex_py_backslash_and_single_pass_multi_target() {
    let tmp = tempfile::tempdir().unwrap();
    // Place the project workspace INSIDE a parent directory named `build` + `vendor`!
    // Pass 1A (`SnapshotCache`) and Pass 1B (`WorkspaceCache`) MUST NOT falsely exclude the workspace!
    let ws = tmp.path().join("build").join("vendor").join("my_app");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("dist")).unwrap();
    let ws = fs::canonicalize(&ws).unwrap();

    // 1. TS regex literal `/don't/` before real callsite + multi-symbol single-pass scan + excluded child `dist/`
    let ts_api = ws.join("src").join("api.ts");
    let ts_before = concat!(
        "export function parseAuthHeader(raw: string): boolean { return raw.length > 0; }\n",
        "export function encodeSessionCookie(id: string): string { return id; }\n",
    );
    let ts_after = concat!(
        "export function parseAuthHeader(raw: string, strict: boolean): boolean { return strict && raw.length > 0; }\n",
        "export function encodeSessionCookie(id: string, ttl: number): string { return id + ttl; }\n",
    );
    fs::write(&ts_api, ts_after).unwrap();
    let ts_caller = ws.join("src").join("middleware.ts");
    let ts_caller_body = "export function run(s: string) {\n  const ok = /don't/.test(s) && parseAuthHeader(s);\n  return ok ? encodeSessionCookie(s) : '';\n}\n";
    fs::write(&ts_caller, ts_caller_body).unwrap();
    fs::write(
        ws.join("dist").join("bundle.js"),
        "parseAuthHeader('bundled'); encodeSessionCookie('bundled');\n",
    )
    .unwrap();

    let policy = Policy::unrestricted_for_test(&ws);
    let snaps = SnapshotCache::default();
    let ws_cache = SnapshotCache::new_workspace_cache();
    let trust = ws_cache.prepare_search_root(&ws);
    let _ = ws_cache.read_for_search(&ts_caller, None, 512 * 1024, 8192, &trust);
    let _ = ws_cache.read_for_search(
        &ws.join("dist").join("bundle.js"),
        None,
        512 * 1024,
        8192,
        &trust,
    );
    snaps.bind_workspace_cache(ws_cache);

    let ts_changes = vec![Change {
        path: ts_api,
        before: Some(ts_before.as_bytes().to_vec()),
        after: Some(ts_after.as_bytes().to_vec()),
        matched_by: Some("exact".into()),
    }];
    let mut ts_rec = make_receipt_for_changes(&ts_changes);
    populate_edit_impact_hints(&mut ts_rec, &ts_changes, &ws, &policy, "u1", &snaps);
    let hint = ts_rec.files[0]
        .impact_hint
        .as_deref()
        .expect("Pass 1B must scan inside build/vendor ancestor");
    assert!(
        hint.contains("fn parseAuthHeader sig changed; callers(1): src/middleware.ts:2"),
        "{hint}"
    );
    assert!(
        hint.contains("fn encodeSessionCookie sig changed; callers(1): src/middleware.ts:3"),
        "{hint}"
    );
    assert!(!hint.contains("dist/bundle.js"), "{hint}");

    // 2. Python backslash-continued single-line string `"hello \\\nverify_bearer_claim(tok)"` skipped!
    let py_mod = ws.join("src").join("token.py");
    let py_b = b"def verify_bearer_claim(tok: str) -> bool:\n    return True\n".to_vec();
    let py_a = b"def verify_bearer_claim(tok: str, aud: str) -> bool:\n    return True\n".to_vec();
    fs::write(&py_mod, &py_a).unwrap();
    fs::write(
        ws.join("src").join("handler.py"),
        "MSG = \"continued \\\nverify_bearer_claim(fake_in_string)\"\ndef h():\n    return verify_bearer_claim('real')\n",
    )
    .unwrap();
    let py_changes = vec![Change {
        path: py_mod,
        before: Some(py_b),
        after: Some(py_a),
        matched_by: Some("exact".into()),
    }];
    let mut py_rec = make_receipt_for_changes(&py_changes);
    populate_edit_impact_hints(&mut py_rec, &py_changes, &ws, &policy, "u1", &snaps);
    assert_eq!(
        py_rec.files[0].impact_hint.as_deref(),
        Some("impact: def verify_bearer_claim sig changed; callers(1): src/handler.py:4")
    );
}

#[test]
fn wave3_regressions_rust_escaped_quote_tsx_closing_tag_snapshot_freshness_and_multi_root() {
    let tmp = tempfile::tempdir().unwrap();
    let ws_a = tmp.path().join("repo_a");
    let ws_b = tmp.path().join("repo_b");
    fs::create_dir_all(ws_a.join("src")).unwrap();
    fs::create_dir_all(ws_b.join("src")).unwrap();
    let ws_a = fs::canonicalize(&ws_a).unwrap();
    let ws_b = fs::canonicalize(&ws_b).unwrap();
    let root_canon = fs::canonicalize(tmp.path()).unwrap();

    // 1. Rust escaped single-quote char literal `['\'', '"']` / `'\''|'"'` must NOT desync into RustString!
    let rs_api = ws_a.join("src").join("lexer_api.rs");
    let rs_b = b"pub fn decode_escape_token(ch: char) -> bool { ch == 'a' }\n".to_vec();
    let rs_a =
        b"pub fn decode_escape_token(ch: char, strict: bool) -> bool { strict && ch == 'a' }\n"
            .to_vec();
    fs::write(&rs_api, &rs_a).unwrap();
    fs::write(
        ws_a.join("src").join("consumer.rs"),
        concat!(
            "pub fn run(c: char) -> bool {\n",
            "    let pair = ['\\'','\"'];\n",
            "    let _ = match c { '\\''|'\"' => pair[0], _ => c };\n",
            "    decode_escape_token(c)\n",
            "}\n",
        ),
    )
    .unwrap();

    let policy = Policy::unrestricted_for_test(&root_canon);
    let snaps = SnapshotCache::default();
    let rs_changes = vec![Change {
        path: rs_api,
        before: Some(rs_b),
        after: Some(rs_a),
        matched_by: Some("exact".into()),
    }];
    let mut rs_rec = make_receipt_for_changes(&rs_changes);
    populate_edit_impact_hints(&mut rs_rec, &rs_changes, &ws_a, &policy, "u1", &snaps);
    assert_eq!(
        rs_rec.files[0].impact_hint.as_deref(),
        Some("impact: fn decode_escape_token sig changed; callers(1): src/consumer.rs:4")
    );

    // 2. TSX closing tags `</div>` and fragments `</>` must NOT enter `JsRegex` and swallow callsites!
    let tsx_api = ws_a.join("src").join("badge.tsx");
    let tsx_b =
        b"export function renderBadgeLabel(text: string): string { return text; }\n".to_vec();
    let tsx_a =
        b"export function renderBadgeLabel(text: string, tone: string): string { return text + tone; }\n"
            .to_vec();
    fs::write(&tsx_api, &tsx_a).unwrap();
    fs::write(
        ws_a.join("src").join("panel.tsx"),
        concat!(
            "export function Panel() {\n",
            "  return <div>hi</div><span>{renderBadgeLabel('a')}</span>;\n",
            "}\n",
            "export function Frag() {\n",
            "  return <>x</><Tag label={renderBadgeLabel('b')} />;\n",
            "}\n",
        ),
    )
    .unwrap();
    let tsx_changes = vec![Change {
        path: tsx_api,
        before: Some(tsx_b),
        after: Some(tsx_a),
        matched_by: Some("exact".into()),
    }];
    let mut tsx_rec = make_receipt_for_changes(&tsx_changes);
    populate_edit_impact_hints(&mut tsx_rec, &tsx_changes, &ws_a, &policy, "u1", &snaps);
    assert_eq!(
        tsx_rec.files[0].impact_hint.as_deref(),
        Some(
            "impact: fn renderBadgeLabel sig changed; callers(2): src/panel.tsx:2, src/panel.tsx:5"
        )
    );

    // 3. SnapshotCache stale `has_stamp` overridden by `record_observed_sha256_canonical` must NOT
    //    scan stale v1 bytes or mask v2 on disk!
    let fresh_api = ws_a.join("src").join("fresh_api.rs");
    let fa_b = b"pub fn validate_fresh_claim(id: u64) -> bool { id > 0 }\n".to_vec();
    let fa_a =
        b"pub fn validate_fresh_claim(id: u64, force: bool) -> bool { force && id > 0 }\n".to_vec();
    fs::write(&fresh_api, &fa_a).unwrap();
    let stale_caller = ws_a.join("src").join("stale_caller.rs");
    let v1_bytes = b"pub fn old_only() { let _ = validate_fresh_claim(1); }\n";
    let v2_bytes = b"pub fn removed_call() { let _ = 42; }\n";
    fs::write(&stale_caller, v2_bytes).unwrap();
    let v1_sha = file_ops::hash(v1_bytes);
    let v2_sha = file_ops::hash(v2_bytes);
    let mut stamp =
        file_ops::FileStamp::from_metadata(&fs::metadata(&stale_caller).unwrap()).unwrap();
    // Ensure stamp is outside the 2s racy-mtime window so `insert_with_stamp` retains `entry.stamp = Some(...)`.
    stamp.modified = std::time::SystemTime::now() - Duration::from_secs(10);
    let snaps_fresh = SnapshotCache::default();
    snaps_fresh.insert_with_stamp("u1", &stale_caller, &v1_sha, v1_bytes.to_vec(), Some(stamp));
    // Simulate grep/auto-OCC observing v2 on disk without clearing the old entry's stamp.
    snaps_fresh.record_observed_sha256_canonical("u1", &stale_caller, &v2_sha);
    let fa_changes = vec![Change {
        path: fresh_api,
        before: Some(fa_b),
        after: Some(fa_a),
        matched_by: Some("exact".into()),
    }];
    let mut fa_rec = make_receipt_for_changes(&fa_changes);
    populate_edit_impact_hints(&mut fa_rec, &fa_changes, &ws_a, &policy, "u1", &snaps_fresh);
    assert!(
        fa_rec.files[0].impact_hint.is_none(),
        "stale SnapshotCache entry superseded by latest sha256 must not emit ghost caller: {:?}",
        fa_rec.files[0].impact_hint
    );

    // 4. Multi-root partial TreeRecord coverage: ws_a has a warm TreeRecord while ws_b does not;
    //    Pass 2 must still cold-BFS ws_b instead of skipping it!
    let ws_cache = SnapshotCache::new_workspace_cache();
    let glob_args: crate::operation::GlobArgs =
        serde_json::from_value(serde_json::json!({ "pattern": "**/*.rs" })).unwrap();
    let _ = file_ops::Search::Glob(&glob_args)
        .execute_with_cache(&ws_a, &policy, Some(&ws_cache), None)
        .unwrap();
    assert!(
        ws_cache.peek_cached_tree_entries(&ws_a).is_some(),
        "ws_a TreeRecord must be warmed for partial-coverage test"
    );
    assert!(ws_cache.peek_cached_tree_entries(&ws_b).is_none());
    let snaps_multi = SnapshotCache::default();
    snaps_multi.bind_workspace_cache(ws_cache);

    let b_api = ws_b.join("src").join("cross_root.rs");
    let b_b = b"pub fn dispatch_remote_job(id: u32) -> u32 { id }\n".to_vec();
    let b_a =
        b"pub fn dispatch_remote_job(id: u32, retry: bool) -> u32 { if retry { id } else { 0 } }\n"
            .to_vec();
    fs::write(&b_api, &b_a).unwrap();
    fs::write(
        ws_b.join("src").join("worker.rs"),
        "pub fn exec() -> u32 {\n    dispatch_remote_job(7)\n}\n",
    )
    .unwrap();
    let multi_changes = vec![Change {
        path: b_api,
        before: Some(b_b),
        after: Some(b_a),
        matched_by: Some("exact".into()),
    }];
    let mut multi_rec = make_receipt_for_changes(&multi_changes);
    populate_edit_impact_hints(
        &mut multi_rec,
        &multi_changes,
        &ws_a,
        &policy,
        "u1",
        &snaps_multi,
    );
    let multi_hint = multi_rec.files[0]
        .impact_hint
        .as_deref()
        .expect("uncovered root ws_b must still be cold-scanned in Pass 2");
    assert!(
        multi_hint.contains("fn dispatch_remote_job sig changed; callers(1): worker.rs:2"),
        "{multi_hint}"
    );
}
