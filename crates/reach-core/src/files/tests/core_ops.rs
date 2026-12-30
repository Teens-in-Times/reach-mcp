use super::*;

#[test]
fn parallel_grep_returns_deterministic_sorted_and_bounded_results() {
    let d = tempfile::tempdir().unwrap();
    for (dir, name) in [("a", "one"), ("b", "two"), ("a", "three")] {
        let dir = d.path().join(dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(name), format!("{name} needle\nplain\n")).unwrap();
    }
    let policy = Policy::unrestricted_for_test(d.path());
    let args: GrepArgs = serde_json::from_value(serde_json::json!({"pattern":"needle"})).unwrap();
    let found = search(d.path(), Search::Grep(&args), &policy).unwrap();
    let paths: Vec<String> = found
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().replace('\\', "/"))
        .collect();
    assert_eq!(paths, ["a/one", "a/three", "b/two"]);
    assert!(!found.truncated);
    let limited: GrepArgs =
        serde_json::from_value(serde_json::json!({"pattern":"needle","limit":2})).unwrap();
    let capped = search(d.path(), Search::Grep(&limited), &policy).unwrap();
    assert_eq!(capped.matches.len(), 2);
    assert!(capped.truncated);
    let files: GrepArgs =
        serde_json::from_value(serde_json::json!({"pattern":"needle","files_only":true})).unwrap();
    let names = search(d.path(), Search::Grep(&files), &policy).unwrap();
    assert_eq!(names.matches.len(), 3);
    assert!(
        names
            .matches
            .iter()
            .all(|m| m.line.is_none() && m.text.is_none())
    );
}
#[test]
fn read_reports_encoding_partial_failures_and_search_respects_ignores() {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("a.txt"), "\u{feff}one\r\ntwo\nthree").unwrap();
    fs::write(d.path().join(".gitignore"), "ignored.txt\n").unwrap();
    fs::write(d.path().join("ignored.txt"), "two").unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let read_args: ReadArgs =
        serde_json::from_value(serde_json::json!({"path":"a.txt","limit":2})).unwrap();
    let r = read_one(d.path(), &read_args, &policy).unwrap();
    let ReadEntry::Text(first) = &r else {
        panic!("expected text")
    };
    assert!(matches!(first.encoding, Encoding::Utf8Bom));
    assert_eq!(first.line_endings, Some(LineEndingKind::Mixed));
    assert_eq!(first.next_offset, Some(3));
    assert_eq!(first.text, "1: one\n2: two");
    let missing_args: ReadArgs =
        serde_json::from_value(serde_json::json!({"path":"missing","limit":2})).unwrap();
    let err = read_one(d.path(), &missing_args, &policy).unwrap_err();
    assert_eq!(err.code, Code::NotFound);
    let a = serde_json::from_value(serde_json::json!({"pattern":"two","glob":"*.txt"})).unwrap();
    let found = search(d.path(), Search::Grep(&a), &policy).unwrap();
    assert_eq!(found.matches.len(), 1);
    assert_eq!(found.matches[0].path, PathBuf::from("a.txt"));
}
#[test]
fn create_append_replace_and_exact_edit_have_distinct_versioned_semantics() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let mut a: crate::operation::WriteArgs =
        serde_json::from_value(serde_json::json!({"path":"a","content":"one\r\n"})).unwrap();
    assert!(
        changes::execute(&plan_write(d.path(), &a, &policy).unwrap(), false)
            .unwrap()
            .success
    );
    assert!(plan_write(d.path(), &a, &policy).is_err());
    a.append = true;
    a.content = "two\r\n".into();
    a.expected_sha256 = Some(hash(b"stale"));
    assert_eq!(
        plan_write(d.path(), &a, &policy).err().unwrap().code,
        Code::Conflict
    );
    a.expected_sha256 = Some(hash(b"one\r\n"));
    changes::execute(&plan_write(d.path(), &a, &policy).unwrap(), false).unwrap();
    assert_eq!(fs::read(d.path().join("a")).unwrap(), b"one\r\ntwo\r\n");
    let edit_args=serde_json::from_value(serde_json::json!({"path":"a","old_string":"one","new_string":"ONE","expected_sha256":hash(b"one\r\ntwo\r\n")})).unwrap();
    changes::execute(&plan_edit(d.path(), &edit_args, &policy).unwrap(), false).unwrap();
    assert_eq!(fs::read(d.path().join("a")).unwrap(), b"ONE\r\ntwo\r\n");
    fs::write(d.path().join("utf16"), [0xff, 0xfe, 65, 0]).unwrap();
    a.path = "utf16".into();
    a.append = false;
    a.content = "bad".into();
    a.expected_sha256 = Some(hash(&[0xff, 0xfe, 65, 0]));
    assert_eq!(
        plan_write(d.path(), &a, &policy).err().unwrap().code,
        Code::UnsupportedEncoding
    );
    assert_eq!(
        fs::read(d.path().join("utf16")).unwrap(),
        [0xff, 0xfe, 65, 0]
    );
}
#[test]
fn edit_adapts_lf_input_on_crlf_files_preserving_crlf() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let initial = b"alpha\r\nbeta\r\ngamma\r\n";
    fs::write(d.path().join("win.txt"), initial).unwrap();
    let edit_args = serde_json::from_value(serde_json::json!({
        "path": "win.txt",
        "old_string": "alpha\nbeta",
        "new_string": "ALPHA\nBETA",
        "expected_sha256": hash(initial)
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &edit_args, &policy).unwrap(), false).unwrap();
    assert_eq!(
        fs::read(d.path().join("win.txt")).unwrap(),
        b"ALPHA\r\nBETA\r\ngamma\r\n"
    );
}
#[test]
fn parallel_glob_returns_deterministic_sorted_results() {
    let d = tempfile::tempdir().unwrap();
    for rel in ["z/last.rs", "a/two.rs", "a/one.rs", "target/skip.rs"] {
        let p = d.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, "fn x() {}\n").unwrap();
    }
    let policy = Policy::unrestricted_for_test(d.path());
    let args: GlobArgs = serde_json::from_value(serde_json::json!({"pattern":"**/*.rs"})).unwrap();
    let found = search(d.path(), Search::Glob(&args), &policy).unwrap();
    let paths: Vec<String> = found
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().replace('\\', "/"))
        .collect();
    assert_eq!(paths, ["a/one.rs", "a/two.rs", "z/last.rs"]);
    assert!(!found.truncated);
    let with_ignored: GlobArgs =
        serde_json::from_value(serde_json::json!({"pattern":"**/*.rs","include_ignored":true}))
            .unwrap();
    let all_found = search(d.path(), Search::Glob(&with_ignored), &policy).unwrap();
    assert_eq!(all_found.matches.len(), 4);
}
#[test]
fn read_inline_ranges_batch_edit_and_grep_context_work() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    fs::write(d.path().join(".gitignore"), "secret.log\n").unwrap();
    fs::write(d.path().join("secret.log"), "needle in ignored\n").unwrap();
    let body = "line1\r\nline2\r\nneedle_a\r\nline4\r\nneedle_b\r\nline6\r\n";
    fs::write(d.path().join("src.txt"), body).unwrap();
    let r_args: ReadArgs =
        serde_json::from_value(serde_json::json!({"path":"src.txt:2-4"})).unwrap();
    let entry = read_one(d.path(), &r_args, &policy).unwrap();
    let ReadEntry::Text(tf) = &entry else {
        panic!("expected text")
    };
    assert_eq!(tf.text, "2: line2\n3: needle_a\n4: line4");
    assert_eq!(tf.next_offset, Some(5));
    // Batch edits on CRLF file using LF strings
    let edit_args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "src.txt",
        "expected_sha256": tf.sha256,
        "edits": [
            {"old_string": "line1\nline2", "new_string": "L1\nL2"},
            {"old_string": "needle_b", "new_string": "NEEDLE_B"}
        ]
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &edit_args, &policy).unwrap(), false).unwrap();
    assert_eq!(
        fs::read(d.path().join("src.txt")).unwrap(),
        b"L1\r\nL2\r\nneedle_a\r\nline4\r\nNEEDLE_B\r\nline6\r\n"
    );
    // Grep with context, max_per_file, and include_ignored
    let g_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "needle",
        "case_insensitive": true,
        "context": 1,
        "max_per_file": 1,
        "include_ignored": true
    }))
    .unwrap();
    let found = search(d.path(), Search::Grep(&g_args), &policy).unwrap();
    assert!(found.truncated);
    assert_eq!(found.matches.len(), 2);
    let src_hit = found
        .matches
        .iter()
        .find(|m| m.path == Path::new("src.txt"))
        .unwrap();
    assert_eq!(src_hit.line, Some(3));
    let src_snip = src_hit.snippet.as_deref().expect("snippet with context=1");
    assert!(src_snip.contains(" 2: L2"), "{src_snip}");
    assert!(src_snip.contains(">3: needle_a"), "{src_snip}");
    assert!(src_snip.contains(" 4: line4"), "{src_snip}");
    // Read tail mode + short 12-char SHA-256 OCC
    let tail_args: ReadArgs =
        serde_json::from_value(serde_json::json!({"path":"src.txt","tail":true,"limit":2}))
            .unwrap();
    let tail_entry = read_one(d.path(), &tail_args, &policy).unwrap();
    let ReadEntry::Text(tail_tf) = &tail_entry else {
        panic!("expected text")
    };
    assert_eq!(tail_tf.text, "5: NEEDLE_B\n6: line6");
    assert_eq!(tail_tf.next_offset, None);
    let short_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "src.txt",
        "old_string": "line6",
        "new_string": "LINE6",
        "expected_sha256": &tail_tf.sha256[..12]
    }))
    .unwrap();
    let receipt =
        changes::execute(&plan_edit(d.path(), &short_edit, &policy).unwrap(), false).unwrap();
    assert!(receipt.success);
    assert!(
        receipt.crash_atomic,
        "single-file update should use crash-atomic replace"
    );
    assert!(
        fs::read_to_string(d.path().join("src.txt"))
            .unwrap()
            .ends_with("LINE6\r\n")
    );
}
#[test]
fn v041_read_singular_path_dir_tree_depth_and_edit_tolerance_and_diagnostics() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    fs::create_dir_all(d.path().join("src/nested")).unwrap();
    fs::create_dir_all(d.path().join("node_modules/pkg")).unwrap();
    fs::write(
        d.path().join("src/app.rs"),
        "fn alpha() {  \r\n    let x = 1;  \r\n    let y = 2;\r\n}\r\n",
    )
    .unwrap();
    fs::write(d.path().join("src/nested/deep.txt"), "deep\n").unwrap();
    fs::write(d.path().join("node_modules/pkg/skip.js"), "ignored").unwrap();

    // Singular `path` shorthand + clean wire path (no verbatim \\?\ prefix)
    let single: ReadArgs =
        serde_json::from_value(serde_json::json!({"path": "src/app.rs"})).unwrap();
    let entry = read_one(d.path(), &single, &policy).unwrap();
    let ReadEntry::Text(tf) = &entry else {
        panic!("expected text");
    };
    assert!(!tf.path.to_string_lossy().starts_with(r"\\?\"));
    let sha = tf.sha256[..12].to_owned();

    // Recursive directory tree (`depth: 3`) skips node_modules and returns sorted slash paths
    let tree_args: ReadArgs =
        serde_json::from_value(serde_json::json!({"path": ".", "depth": 3})).unwrap();
    let tree_entry = read_one(d.path(), &tree_args, &policy).unwrap();
    let ReadEntry::Directory(dir) = &tree_entry else {
        panic!("expected dir");
    };
    let names: Vec<&str> = dir.entries.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"src"), "{names:?}");
    assert!(names.contains(&"src/app.rs"), "{names:?}");
    assert!(names.contains(&"src/nested/deep.txt"), "{names:?}");
    assert!(
        !names.iter().any(|n| n.contains("node_modules")),
        "{names:?}"
    );

    // Edit trailing-whitespace-tolerant unique fallback preserves CRLF
    let ws_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "src/app.rs",
        "old_string": "fn alpha() {\n    let x = 1;",
        "new_string": "fn alpha() {\n    let x = 42;",
        "expected_sha256": sha
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &ws_edit, &policy).unwrap(), false).unwrap();
    let after = fs::read_to_string(d.path().join("src/app.rs")).unwrap();
    assert_eq!(
        after,
        "fn alpha() {\r\n    let x = 42;\r\n    let y = 2;\r\n}\r\n"
    );

    // Edit mismatch includes closest-match numbered diagnostic snippet
    let sha2 = &hash(after.as_bytes())[..12];
    let miss: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "src/app.rs",
        "old_string": "fn alpha() {\n    let x = 999;",
        "new_string": "fn alpha() {\n    let x = 0;",
        "expected_sha256": sha2
    }))
    .unwrap();
    let Err(err) = plan_edit(d.path(), &miss, &policy) else {
        panic!("expected conflict");
    };
    assert_eq!(err.code, Code::Conflict);
    assert!(
        err.message.contains("closest lines near L1:"),
        "{}",
        err.message
    );
    assert!(err.recovery.contains("let x = 42;"), "{}", err.recovery);
}

#[test]
fn read_auto_full_json_up_to_256k_and_double_prefix_not_found_hint_respects_policy() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());

    // 1. Pretty-printed `.json` with 1,200 lines (~45 KiB, > 800 lines & > 16 KiB) MUST auto-read
    // completely without requiring `raw: true`, preventing the `tools.read().json()` truncation spiral.
    let mut entries = Vec::with_capacity(400);
    for i in 0..400 {
        entries.push(serde_json::json!({
            "id": format!("scene_{i:04}"),
            "start": i as f64 * 1.5,
            "end": (i + 1) as f64 * 1.5
        }));
    }
    let pretty_json =
        serde_json::to_string_pretty(&serde_json::json!({ "scenes": entries })).unwrap();
    assert!(pretty_json.lines().count() > 1_000);
    assert!(pretty_json.len() > 20_000 && pretty_json.len() < 256 * 1024);
    fs::write(d.path().join("timeline.json"), &pretty_json).unwrap();

    let r_json: ReadArgs =
        serde_json::from_value(serde_json::json!({ "path": "timeline.json" })).unwrap();
    let ReadEntry::Text(tf) = read_one(d.path(), &r_json, &policy).unwrap() else {
        panic!("expected TextFile for timeline.json");
    };
    assert!(
        !tf.truncated,
        "pretty JSON <= 256 KiB should not be truncated"
    );
    assert!(tf.next_offset.is_none());
    // Strip "N: " line numbers and confirm valid JSON parses cleanly.
    let unnumbered: String = tf
        .text
        .lines()
        .map(|l| l.split_once(": ").map_or(l, |(_, rest)| rest))
        .collect::<Vec<_>>()
        .join("\n");
    let parsed: serde_json::Value = serde_json::from_str(&unnumbered).expect("complete JSON");
    assert_eq!(parsed["scenes"].as_array().unwrap().len(), 400);

    // 2. `.json` > 256 KiB still falls back to normal paginated truncation (bounded memory).
    let huge_json = format!(
        "{{\n{}\n\"tail\": true\n}}\n",
        (0..9_000)
            .map(|i| format!("  \"k_{i:05}\": \"value_payload_0123456789abcdef\","))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(huge_json.len() > 256 * 1024);
    fs::write(d.path().join("huge.json"), &huge_json).unwrap();
    let r_huge: ReadArgs =
        serde_json::from_value(serde_json::json!({ "path": "huge.json" })).unwrap();
    let ReadEntry::Text(tf_huge) = read_one(d.path(), &r_huge, &policy).unwrap() else {
        panic!("expected TextFile for huge.json");
    };
    assert!(tf_huge.truncated, "JSON > 256 KiB must still paginate");

    // 3. Double-prefixed path `crates/reach-connect/crates/reach-connect/Cargo.toml` suggests the
    // existing deduplicated path.
    fs::create_dir_all(d.path().join("crates/reach-connect")).unwrap();
    fs::write(
        d.path().join("crates/reach-connect/Cargo.toml"),
        "[package]\n",
    )
    .unwrap();
    let r_dup: ReadArgs = serde_json::from_value(serde_json::json!({
        "path": "crates/reach-connect/crates/reach-connect/Cargo.toml"
    }))
    .unwrap();
    let err = read_one(d.path(), &r_dup, &policy).unwrap_err();
    assert_eq!(err.code, Code::NotFound);
    assert!(
        err.recovery
            .contains("Existing path: crates/reach-connect/Cargo.toml"),
        "expected double-prefix hint, got: {}",
        err.recovery
    );

    // 4. Security: if the deduplicated path lies inside a denied directory, do NOT leak existence!
    fs::create_dir_all(d.path().join("secret/sub")).unwrap();
    fs::write(d.path().join("secret/sub/token.txt"), "top-secret").unwrap();
    let mut cfg = crate::Config::for_home(
        &crate::ReachHome::new(d.path().join(".home")),
        d.path().to_path_buf(),
    );
    cfg.protected_paths.push(d.path().join("secret"));
    let base = crate::policy::BasePolicy::new(&cfg).unwrap();
    let p = crate::auth::Principal {
        credential_id: "c1".into(),
        id: "u1".into(),
        scopes: vec!["*".into()],
        path_mode: crate::types::PathMode::All,
        roots: Vec::new(),
        denied_paths: Vec::new(),
        default_cwd: None,
        prompt_mode: None,
        tool_surface: None,
        max_output_tokens: None,
        request_prompt_mode: None,
        request_tool_surface: None,
        request_default_cwd: None,
        request_max_output_tokens: None,
        client_default_max_output_tokens: None,
    };
    let restricted = Policy::with_base(&base, &cfg, &p).unwrap();
    let r_denied_dup: ReadArgs = serde_json::from_value(serde_json::json!({
        "path": "public/secret/sub/secret/sub/token.txt"
    }))
    .unwrap();
    let denied_err = read_one(d.path(), &r_denied_dup, &restricted).unwrap_err();
    assert!(
        !denied_err.recovery.contains("Did you double-prefix"),
        "must not leak protected path existence: {}",
        denied_err.recovery
    );
}

#[test]
fn v050_line_range_edits_batch_bottom_to_top_diff_read_and_outline() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let cache = SnapshotCache::default();
    let mut initial = String::new();
    for i in 1..=40 {
        initial.push_str(&format!("pub fn func_{i}() -> i32 {{ {i} }}\r\n"));
    }
    fs::write(d.path().join("mod.rs"), &initial).unwrap();

    // First read populates snapshot cache
    let r1: ReadArgs = serde_json::from_value(serde_json::json!({"path": "mod.rs"})).unwrap();
    let b1 = read_one_with_cache(d.path(), &r1, &policy, "test", Some(&cache)).unwrap();
    let ReadEntry::Text(tf1) = &b1 else {
        panic!("expected text");
    };
    let sha1 = tf1.sha256[..12].to_owned();

    // Conditional diff-read when unchanged -> ReadEntry::Unchanged
    let r_same: ReadArgs =
        serde_json::from_value(serde_json::json!({"path": "mod.rs", "since_sha256": sha1}))
            .unwrap();
    let b_same = read_one_with_cache(d.path(), &r_same, &policy, "test", Some(&cache)).unwrap();
    assert!(matches!(&b_same, ReadEntry::Unchanged(u) if u.unchanged && u.total_lines == 40));

    // Batch non-overlapping line-range edits using ORIGINAL line numbers (applied bottom-to-top)
    let batch_range: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "mod.rs",
        "expected_sha256": sha1,
        "edits": [
            {"start_line": 2, "end_line": 3, "new_string": "pub fn func_2_merged() -> i32 { 23 }"},
            {"start_line": 38, "end_line": 38, "new_string": "pub fn func_38() -> i32 { 380 }"}
        ]
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &batch_range, &policy).unwrap(), false).unwrap();
    let after = fs::read_to_string(d.path().join("mod.rs")).unwrap();
    assert!(after.contains("func_2_merged() -> i32 { 23 }\r\n"));
    assert!(after.contains("func_38() -> i32 { 380 }\r\n"));
    assert!(!after.contains("func_3()"));

    // Conditional diff-read after small edit -> compact unified ReadEntry::Diff
    let b_diff = read_one_with_cache(d.path(), &r_same, &policy, "test", Some(&cache)).unwrap();
    let ReadEntry::Diff(df) = &b_diff else {
        panic!("expected diff entry, got {:?}", b_diff);
    };
    assert_eq!(df.added_lines, 2);
    assert_eq!(df.removed_lines, 3);
    assert!(df.diff.contains("func_2_merged"));

    // Overlapping batch line ranges are rejected cleanly
    let sha2 = &df.sha256[..12];
    let overlap: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "mod.rs",
        "expected_sha256": sha2,
        "edits": [
            {"start_line": 5, "end_line": 10, "new_string": "a"},
            {"start_line": 10, "end_line": 12, "new_string": "b"}
        ]
    }))
    .unwrap();
    assert!(plan_edit(d.path(), &overlap, &policy).is_err());

    // AST outline + inline #Symbol jump
    #[cfg(feature = "ast")]
    {
        let ro: ReadArgs =
            serde_json::from_value(serde_json::json!({"path": "mod.rs", "outline": true})).unwrap();
        let bo = read_one_with_cache(d.path(), &ro, &policy, "test", Some(&cache)).unwrap();
        let ReadEntry::Outline(ol) = &bo else {
            panic!("expected outline");
        };
        assert_eq!(ol.language, "rust");
        assert_eq!(ol.symbols.len(), 39);

        let rsym: ReadArgs =
            serde_json::from_value(serde_json::json!({"path": "mod.rs#func_38"})).unwrap();
        let bsym = read_one_with_cache(d.path(), &rsym, &policy, "test", Some(&cache)).unwrap();
        let ReadEntry::Text(sym_tf) = &bsym else {
            panic!("expected text for symbol");
        };
        assert!(sym_tf.text.contains("func_38() -> i32 { 380 }"));
        assert_eq!(sym_tf.text.lines().count(), 1);
    }
}

#[test]
fn v072_search_read_edit_cache_and_batch_fixes() {
    use std::time::{Duration, SystemTime};

    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let cache = SnapshotCache::default();

    // 1. Grep `^`/`$` on LF & CRLF + cross-line regex (`\s+`, `[^x]+`, `\D+`), NUL binary early-bail,
    //    and POSIX path normalization matching `file_hashes` keys.
    fs::create_dir_all(d.path().join("sub/dir")).unwrap();
    fs::write(
        d.path().join("sub/dir/crlf.txt"),
        "alpha\r\nbeta\r\nalpha   beta\r\n",
    )
    .unwrap();
    fs::write(
        d.path().join("sub/dir/lf.txt"),
        "alpha\nbeta\nalpha   beta\n",
    )
    .unwrap();
    fs::write(d.path().join("sub/dir/bin.dat"), b"header\0binary\nbeta\n").unwrap();

    let anchor_args: GrepArgs =
        serde_json::from_value(serde_json::json!({"pattern": "^beta$"})).unwrap();
    let anchored = search(d.path(), Search::Grep(&anchor_args), &policy).unwrap();
    let matched_paths: Vec<&str> = anchored
        .matches
        .iter()
        .map(|m| m.path.to_str().unwrap())
        .collect();
    assert_eq!(matched_paths, vec!["sub/dir/crlf.txt", "sub/dir/lf.txt"]);
    assert!(anchored.matches.iter().all(|m| m.line == Some(2)));
    let hashes = &anchored.file_hashes;
    assert!(hashes.contains_key("sub/dir/crlf.txt"));
    assert!(hashes.contains_key("sub/dir/lf.txt"));
    assert!(!hashes.contains_key("sub/dir/bin.dat"));

    // Cross-line-capable regex classes (\s, [^...], \D) must not false-match across line 1->2
    // and must still find the real same-line match on line 3 in both LF and CRLF files.
    for pat in [r"alpha\s+beta", r"alpha[^x]+beta", r"alpha\D+beta"] {
        let args: GrepArgs = serde_json::from_value(serde_json::json!({"pattern": pat})).unwrap();
        let found = search(d.path(), Search::Grep(&args), &policy).unwrap();
        assert_eq!(
            found.matches.len(),
            2,
            "line-scoped regex {pat:?} must match line 3 only in LF & CRLF files: {:?}",
            found.matches
        );
        assert!(
            found.matches.iter().all(|m| m.line == Some(3)),
            "expected only line 3 for {pat:?}, got {:?}",
            found.matches
        );
    }

    // 2. Glob with limit > 250 must not truncate early at 247.
    let many = d.path().join("many");
    fs::create_dir_all(&many).unwrap();
    for i in 0..260 {
        fs::write(many.join(format!("f{i:03}.txt")), "x\n").unwrap();
    }
    let glob_args: GlobArgs =
        serde_json::from_value(serde_json::json!({"pattern": "many/*.txt", "limit": 300})).unwrap();
    let globbed = search(d.path(), Search::Glob(&glob_args), &policy).unwrap();
    assert_eq!(globbed.matches.len(), 260);
    assert!(!globbed.truncated);

    // 3. AST `#Symbol` prioritizes struct/fn definition over `impl` and labels `impl Trait for Type`.
    #[cfg(feature = "ast")]
    {
        fs::write(
            d.path().join("widget.rs"),
            "impl Widget {\n    pub fn new() -> Self { Self { id: 1 } }\n}\n\npub struct Widget {\n    pub id: u32,\n}\n\nimpl std::fmt::Display for Widget {\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, \"{}\", self.id) }\n}\n",
        )
        .unwrap();
        let ro: ReadArgs =
            serde_json::from_value(serde_json::json!({"path": "widget.rs", "outline": true}))
                .unwrap();
        let bo = read_one_with_cache(d.path(), &ro, &policy, "test", Some(&cache)).unwrap();
        let ReadEntry::Outline(ol) = &bo else {
            panic!("expected outline");
        };
        assert!(
            ol.symbols
                .iter()
                .any(|s| s.name.contains("Display for Widget")),
            "expected labeled trait impl in {:?}",
            ol.symbols
        );

        let rsym: ReadArgs =
            serde_json::from_value(serde_json::json!({"path": "widget.rs#Widget"})).unwrap();
        let bsym = read_one_with_cache(d.path(), &rsym, &policy, "test", Some(&cache)).unwrap();
        let ReadEntry::Text(tf) = &bsym else {
            panic!("expected struct text");
        };
        assert!(
            tf.text.contains("pub struct Widget"),
            "bare #Widget should resolve struct over impl: {}",
            tf.text
        );
    }

    // 4. `depth=1` directory read with a policy-denied child must NOT falsely set `truncated: true`.
    let guarded_dir = d.path().join("guarded");
    fs::create_dir_all(&guarded_dir).unwrap();
    fs::write(guarded_dir.join("ok.txt"), "ok\n").unwrap();
    fs::write(guarded_dir.join("secret.env"), "SECRET=1\n").unwrap();
    let cfg = crate::Config {
        listen: "127.0.0.1:42373".parse().unwrap(),
        default_cwd: d.path().to_path_buf(),
        shell: crate::ShellKind::Auto,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec![],
        protected_paths: vec![guarded_dir.join("secret.env")],
        admin_listen: None,
        advanced: crate::config::AdvancedConfig {
            requests_per_minute: 240,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..crate::config::AdvancedConfig::default()
        },
        home_dir: (d.path().join("state")).clone(),
        config_file: Default::default(),
        auth_file: d.path().join("auth.json"),
        state_dir: d.path().join("state"),
        tickets_file: (d.path().join("state")).join("login-tickets.json"),
    };
    let principal = crate::auth::Principal {
        credential_id: "c1".into(),
        id: "alice".into(),
        scopes: vec!["read".into()],
        path_mode: crate::auth::PathMode::Allow,
        roots: vec![d.path().to_path_buf()],
        denied_paths: vec![],
        prompt_mode: None,
        request_prompt_mode: None,
        tool_surface: None,
        request_tool_surface: None,
        max_output_tokens: None,
        request_max_output_tokens: None,
        client_default_max_output_tokens: None,
        default_cwd: None,
        request_default_cwd: None,
    };
    let restricted = Policy::new(&cfg, &principal).unwrap();
    let dir_args: ReadArgs =
        serde_json::from_value(serde_json::json!({"path": "guarded", "depth": 1})).unwrap();
    let dir_res =
        read_one_with_cache(d.path(), &dir_args, &restricted, "alice", Some(&cache)).unwrap();
    let ReadEntry::Directory(listing) = &dir_res else {
        panic!("expected dir listing");
    };
    assert_eq!(listing.entries.len(), 1);
    assert_eq!(listing.entries[0].name, "ok.txt");
    assert!(
        !listing.truncated,
        "policy-denied sibling must not mark depth=1 listing truncated"
    );

    // 5. BOM-only 3-byte file returns identical 1-empty-line result for `tail: false` and `tail: true`.
    fs::write(d.path().join("bom_only.txt"), [0xEF, 0xBB, 0xBF]).unwrap();
    let mut bom_results = Vec::new();
    for tail in [false, true] {
        let args: ReadArgs =
            serde_json::from_value(serde_json::json!({"path": "bom_only.txt", "tail": tail}))
                .unwrap();
        let res = read_one_with_cache(d.path(), &args, &policy, "test", Some(&cache)).unwrap();
        let ReadEntry::Text(tf) = &res else {
            panic!("expected text entry for BOM-only file");
        };
        assert_eq!(tf.total_lines, 1, "tail={tail}");
        assert_eq!(tf.text, "1: ", "tail={tail}");
        bom_results.push((tf.total_lines, tf.text.clone()));
    }
    assert_eq!(bom_results[0], bom_results[1]);

    // 6. SnapshotCache warm hit (with aged mtime > 2s) + paginated slicing + metadata_only > 20 cap.
    let aged = d.path().join("aged.txt");
    fs::write(&aged, "l1\nl2\nl3\nl4\nl5\n").unwrap();
    let past = SystemTime::now() - Duration::from_secs(5);
    fs::OpenOptions::new()
        .write(true)
        .open(&aged)
        .unwrap()
        .set_modified(past)
        .unwrap();
    let r_full: ReadArgs = serde_json::from_value(serde_json::json!({"path": "aged.txt"})).unwrap();
    let _ = read_one_with_cache(d.path(), &r_full, &policy, "test", Some(&cache)).unwrap();
    let r_page: ReadArgs = serde_json::from_value(
        serde_json::json!({"path": "aged.txt", "offset": 2, "limit": 2, "raw": true}),
    )
    .unwrap();
    let page = read_one_with_cache(d.path(), &r_page, &policy, "test", Some(&cache)).unwrap();
    let ReadEntry::Text(page_tf) = &page else {
        panic!("expected text");
    };
    assert_eq!(page_tf.text, "l2\nl3");
    assert_eq!(page_tf.next_offset, Some(4));

    let meta_one: ReadArgs =
        serde_json::from_value(serde_json::json!({"path": "aged.txt", "metadata_only": true}))
            .unwrap();
    let meta_res = read_one_with_cache(d.path(), &meta_one, &policy, "test", Some(&cache)).unwrap();
    assert!(matches!(meta_res, ReadEntry::Metadata(m) if m.metadata_only));

    // 7. Edit single-line `old_string` with multi-line LF `new_string` on CRLF file preserves CRLF.
    let crlf_path = d.path().join("crlf_multi.txt");
    let orig_crlf = "line1\r\nTARGET\r\nline3\r\n";
    fs::write(&crlf_path, orig_crlf).unwrap();
    let edit_args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "crlf_multi.txt",
        "expected_sha256": &hash(orig_crlf.as_bytes())[..12],
        "old_string": "TARGET",
        "new_string": "NEW_A\nNEW_B"
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &edit_args, &policy).unwrap(), false).unwrap();
    let edited = fs::read_to_string(&crlf_path).unwrap();
    assert_eq!(edited, "line1\r\nNEW_A\r\nNEW_B\r\nline3\r\n");
}

#[test]
fn edit_replace_all_oom_bomb_returns_invalid_arguments() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let content = "a".repeat(100 * 1024);
    fs::write(d.path().join("bomb.txt"), &content).unwrap();
    let args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "bomb.txt",
        "expected_sha256": hash(content.as_bytes()),
        "old_string": "a",
        "new_string": "b".repeat(512),
        "replace_all": true
    }))
    .unwrap();
    let err = plan_edit(d.path(), &args, &policy).err().unwrap();
    assert_eq!(err.code, Code::InvalidArguments);
}

#[test]
fn edit_bom_overlap_crlf_and_rename_order() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());

    // BOM is stripped for matching line 1 and restored in output
    let bom_file = d.path().join("bom.txt");
    let bom_orig = "\u{feff}hello\nworld\n";
    fs::write(&bom_file, bom_orig).unwrap();
    let edit_bom: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "bom.txt",
        "expected_sha256": hash(bom_orig.as_bytes()),
        "start_line": 1,
        "end_line": 1,
        "new_string": "HELLO"
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &edit_bom, &policy).unwrap(), false).unwrap();
    assert_eq!(
        fs::read(&bom_file).unwrap(),
        "\u{feff}HELLO\nworld\n".as_bytes()
    );

    // Overlapping matches are detected as AmbiguousMatch when !replace_all
    let ov_file = d.path().join("overlap.txt");
    fs::write(&ov_file, "aaa\n").unwrap();
    let edit_ov: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "overlap.txt",
        "expected_sha256": hash(b"aaa\n"),
        "old_string": "aa",
        "new_string": "bb"
    }))
    .unwrap();
    let err = plan_edit(d.path(), &edit_ov, &policy).err().unwrap();
    assert_eq!(err.code, Code::AmbiguousMatch);

    // CRLF file with LF old_string starting with \n does not leave orphan \r
    let crlf_file = d.path().join("crlf.txt");
    let crlf_orig = b"one\r\ntwo\r\nthree\r\n";
    fs::write(&crlf_file, crlf_orig).unwrap();
    let edit_crlf: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "crlf.txt",
        "expected_sha256": hash(crlf_orig),
        "old_string": "\ntwo\n",
        "new_string": "\nTWO\n"
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &edit_crlf, &policy).unwrap(), false).unwrap();
    assert_eq!(fs::read(&crlf_file).unwrap(), b"one\r\nTWO\r\nthree\r\n");

    // plan_rename orders changes as [Create(to), Delete(from)]
    let rename_args: crate::operation::RenameArgs = serde_json::from_value(serde_json::json!({
        "from": "overlap.txt",
        "to": "renamed.txt",
        "expected_sha256": hash(b"aaa\n")
    }))
    .unwrap();
    let planned = plan_rename(d.path(), &rename_args, &policy).unwrap();
    assert_eq!(planned.len(), 2);
    assert!(planned[0].before.is_none() && planned[0].after.is_some());
    assert!(planned[1].before.is_some() && planned[1].after.is_none());
}

#[test]
fn read_gif_text_since_sha_validation_cache_cross_owner_and_grep_empty() {
    use std::time::{Duration, SystemTime};

    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let cache = SnapshotCache::default();

    // Plain UTF-8 text starting with GIF89a must stay ReadEntry::Text
    fs::write(d.path().join("note.txt"), "GIF89a is a header string\n").unwrap();
    let r_gif: ReadArgs = serde_json::from_value(serde_json::json!({"path": "note.txt"})).unwrap();
    let b_gif = read_one(d.path(), &r_gif, &policy).unwrap();
    assert!(matches!(&b_gif, ReadEntry::Text(_)));

    // Invalid since_sha256 rejected at read_one_with_cache entry
    fs::write(d.path().join("p0.txt"), "line 0\n").unwrap();
    let bad_since: ReadArgs = serde_json::from_value(serde_json::json!({
        "path": "p0.txt",
        "since_sha256": "short"
    }))
    .unwrap();
    let err = read_one_with_cache(d.path(), &bad_since, &policy, "u1", Some(&cache)).unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);

    // Cross-owner invalidation clears stamps for other owners
    let shared = d.path().join("shared.txt");
    fs::write(&shared, "v1\n").unwrap();
    let past = SystemTime::now() - Duration::from_secs(5);
    fs::OpenOptions::new()
        .write(true)
        .open(&shared)
        .unwrap()
        .set_modified(past)
        .unwrap();
    let canon = fs::canonicalize(&shared).unwrap();
    let meta = fs::metadata(&canon).unwrap();
    let st = FileStamp::from_metadata(&meta).unwrap();
    cache.insert_with_stamp("alice", &canon, &hash(b"v1\n"), b"v1\n".to_vec(), Some(st));
    assert!(cache.get_fresh_canonical("alice", &canon, st).is_some());
    cache.invalidate_fresh("bob", &canon);
    assert!(cache.get_fresh_canonical("alice", &canon, st).is_none());

    // Grep skips empty files even with empty-matching regex
    let empty_dir = d.path().join("empty_only");
    fs::create_dir_all(&empty_dir).unwrap();
    fs::write(empty_dir.join("zero.txt"), "").unwrap();
    let g_empty: GrepArgs = serde_json::from_value(serde_json::json!({
        "path": "empty_only",
        "pattern": "^$"
    }))
    .unwrap();
    let found = search(d.path(), Search::Grep(&g_empty), &policy).unwrap();
    assert!(found.matches.is_empty());
}

#[test]
fn unsupported_media_large_and_small_files_rejected_early() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());

    // >16 MiB sparse file with MP4 ftyp header returns clear media format error (not generic "exceeds 16 MiB").
    let big_mp4 = d.path().join("clip.mp4");
    {
        let mut f = fs::File::create(&big_mp4).unwrap();
        use std::io::Write;
        f.write_all(&[
            0, 0, 0, 0x18, b'f', b't', b'y', b'p', b'i', b's', b'o', b'm', 0, 0, 0, 0,
        ])
        .unwrap();
        f.set_len(17 * 1024 * 1024).unwrap();
    }
    let mp4_args: ReadArgs =
        serde_json::from_value(serde_json::json!({ "path": "clip.mp4" })).unwrap();
    let mp4_entry = read_one(d.path(), &mp4_args, &policy).unwrap();
    assert!(
        matches!(
            mp4_entry,
            ReadEntry::MediaMeta(ref m)
                if m.kind == "video"
                    && m.mime_type == "video/mp4"
                    && m.total_bytes == 17 * 1024 * 1024
        ),
        "unexpected mp4 entry: {mp4_entry:?}"
    );

    // >16 MiB plain text file still reports "File exceeds 16 MiB".
    let big_txt = d.path().join("big.log");
    {
        let mut f = fs::File::create(&big_txt).unwrap();
        use std::io::Write;
        f.write_all(&[b'a'; 512]).unwrap();
        f.set_len(17 * 1024 * 1024).unwrap();
    }
    let txt_args: ReadArgs =
        serde_json::from_value(serde_json::json!({ "path": "big.log" })).unwrap();
    let err = read_one(d.path(), &txt_args, &policy).unwrap_err();
    assert!(
        err.message.contains("File exceeds 16 MiB"),
        "unexpected error: {}",
        err.message
    );

    // <=16 MiB ZIP/PDF/WebM/MP3 headers with non-UTF-8/NUL bytes give clear media format error.
    let small_zip = d.path().join("archive.zip");
    fs::write(&small_zip, b"PK\x03\x04\x14\x00\x00\x00\x08\x00").unwrap();
    let zip_args: ReadArgs =
        serde_json::from_value(serde_json::json!({ "path": "archive.zip" })).unwrap();
    let zip_entry = read_one(d.path(), &zip_args, &policy).unwrap();
    assert!(
        matches!(
            zip_entry,
            ReadEntry::MediaMeta(ref m)
                if m.kind == "binary" && m.mime_type == "application/zip"
        ),
        "unexpected zip entry: {zip_entry:?}"
    );

    // Valid PNG still reads normally.
    let tiny_png = d.path().join("ok.png");
    let img = image::RgbImage::from_pixel(1, 1, image::Rgb([255, 0, 0]));
    img.save_with_format(&tiny_png, image::ImageFormat::Png)
        .unwrap();
    let png_args: ReadArgs =
        serde_json::from_value(serde_json::json!({ "path": "ok.png" })).unwrap();
    let entry = read_one(d.path(), &png_args, &policy).unwrap();
    assert!(matches!(entry, ReadEntry::Image(i) if i.mime_type == "image/png"));
}

#[test]
fn v212_read_out_of_bounds_returns_eof_and_caches_real_sha256() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let cache = SnapshotCache::default();
    let file = d.path().join("short.txt");
    let body = "alpha\nbeta\n";
    fs::write(&file, body).unwrap();
    let expected_full_sha = hash(body.as_bytes());
    let expected_wire_sha = changes::wire_hash(&expected_full_sha).to_owned();

    // offset == 0 is still rejected by ReadArgs deserialization.
    let zero_err = serde_json::from_value::<ReadArgs>(serde_json::json!({
        "path": "short.txt",
        "offset": 0
    }));
    assert!(zero_err.is_err(), "offset=0 must still be rejected");

    // Out-of-bounds offset returns eof=true, text="", real total_lines & sha256, next_offset=None.
    let args: ReadArgs = serde_json::from_value(serde_json::json!({
        "path": "short.txt",
        "offset": 99
    }))
    .unwrap();
    let entry = read_one_with_cache(d.path(), &args, &policy, "u1", Some(&cache)).unwrap();
    let ReadEntry::Text(tf) = &entry else {
        panic!("expected ReadEntry::Text, got {entry:?}");
    };
    assert!(tf.eof);
    assert_eq!(tf.text, "");
    assert_eq!(tf.total_lines, 2);
    assert_eq!(tf.next_offset, None);
    assert_eq!(tf.sha256, expected_wire_sha);

    // SnapshotCache must store the real file SHA-256 even when returning eof=true.
    let canon = fs::canonicalize(&file).unwrap();
    assert_eq!(
        cache.latest_sha256_canonical("u1", &canon).as_deref(),
        Some(expected_full_sha.as_str())
    );
}

#[test]
fn v212_path_tail_shorthand_and_conflict_validation() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let log = d.path().join("app.log");
    fs::write(&log, "l1\nl2\nl3\nl4\nl5\n").unwrap();

    // Normal path:-2 reads the last 2 lines.
    let tail_args: ReadArgs =
        serde_json::from_value(serde_json::json!({"path": "app.log:-2"})).unwrap();
    let entry = read_one(d.path(), &tail_args, &policy).unwrap();
    let ReadEntry::Text(tf) = &entry else {
        panic!("expected Text, got {entry:?}");
    };
    assert_eq!(tf.text, "4: l4\n5: l5");
    assert_eq!(tf.next_offset, None);
    assert!(!tf.eof);

    // Oversized :-99999 clamps to 2000 without error.
    let big_tail: ReadArgs =
        serde_json::from_value(serde_json::json!({"path": "app.log:-99999"})).unwrap();
    let big_entry = read_one(d.path(), &big_tail, &policy).unwrap();
    let ReadEntry::Text(big_tf) = &big_entry else {
        panic!("expected Text, got {big_entry:?}");
    };
    assert_eq!(big_tf.total_lines, 5);
    assert_eq!(big_tf.text, "1: l1\n2: l2\n3: l3\n4: l4\n5: l5");

    // Literal file on disk named `app.log:-2` wins over tail shorthand parsing on Unix
    // (on Windows NTFS, `app.log:-2` is an Alternate Data Stream blocked by Policy).
    #[cfg(unix)]
    {
        let literal = d.path().join("app.log:-2");
        fs::write(&literal, "literal content\n").unwrap();
        let lit_entry = read_one(d.path(), &tail_args, &policy).unwrap();
        let ReadEntry::Text(lit_tf) = &lit_entry else {
            panic!("expected Text for literal file, got {lit_entry:?}");
        };
        assert_eq!(lit_tf.text, "1: literal content");
        fs::remove_file(&literal).unwrap();
    }

    // Explicit offset, tail:false, or limit with path:-N returns InvalidArguments.
    for bad in [
        serde_json::json!({"path": "app.log:-2", "offset": 1}),
        serde_json::json!({"path": "app.log:-2", "tail": false}),
        serde_json::json!({"path": "app.log:-2", "limit": 3}),
    ] {
        let args: ReadArgs = serde_json::from_value(bad.clone()).unwrap();
        let err = read_one(d.path(), &args, &policy).unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments, "payload={bad}");
    }
}

#[test]
fn v212_occ_error_hints_guide_cached_and_explicit_sha256() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let f = d.path().join("occ.txt");
    fs::write(&f, "hello\n").unwrap();

    let edit_args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "occ.txt",
        "old_string": "hello",
        "new_string": "world"
    }))
    .unwrap();
    let missing_err = plan_edit(d.path(), &edit_args, &policy).err().unwrap();
    assert_eq!(
        missing_err.message,
        "Read the file first in this session (then omit expected_sha256 to use the cached SHA-256; writes/edits auto-cache it too), or pass expected_sha256 explicitly."
    );

    let conflict_err = changes::verify("00000000", b"hello\n").unwrap_err();
    assert_eq!(conflict_err.code, Code::Conflict);
    assert_eq!(
        conflict_err.recovery,
        "Read the current file to refresh the cached SHA-256 (then omit expected_sha256), or pass its current SHA-256 explicitly."
    );
}

#[test]
fn v212_r1_valid_utf8_text_with_media_prefixes_not_misclassified_and_tail_conflicts() {
    use std::io::Write;
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());

    // >1 MiB valid UTF-8 text starting with ID3 / RIFF must NOT be rejected as binary/media.
    let id3_txt = d.path().join("id3_large.csv");
    {
        let mut f = fs::File::create(&id3_txt).unwrap();
        f.write_all(b"ID3001,name,value\n").unwrap();
        let line = b"RIFF format notes and normal utf8 text line\n";
        for _ in 0..30_000 {
            f.write_all(line).unwrap();
        }
    }
    let args: ReadArgs =
        serde_json::from_value(serde_json::json!({ "path": "id3_large.csv", "limit": 2 })).unwrap();
    let entry = read_one(d.path(), &args, &policy).unwrap();
    match entry {
        ReadEntry::Text(t) => assert!(t.text.contains("ID3001,name,value"), "{}", t.text),
        other => panic!("expected Text entry, got {other:?}"),
    }

    // >16 MiB valid UTF-8 text starting with ID3 must return "File exceeds 16 MiB", not UnsupportedEncoding.
    let big_id3 = d.path().join("big_id3.txt");
    {
        let mut f = fs::File::create(&big_id3).unwrap();
        let chunk = b"ID3001,name,value\n".repeat(4096);
        let mut written = 0usize;
        while written <= 16 * 1024 * 1024 + 64 {
            f.write_all(&chunk).unwrap();
            written += chunk.len();
        }
    }
    let big_args: ReadArgs =
        serde_json::from_value(serde_json::json!({ "path": "big_id3.txt" })).unwrap();
    let err = read_one(d.path(), &big_args, &policy).unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments, "{err:?}");
    assert!(err.message.contains("16 MiB"), "{err:?}");

    // path:-+5 must not be parsed as Tail(5), and path:-2 with outline/symbol/metadata_only/diff must fail.
    let sample = d.path().join("sample.txt");
    fs::write(&sample, "a\nb\nc\n").unwrap();
    let plus_args: ReadArgs =
        serde_json::from_value(serde_json::json!({ "path": "sample.txt:-+2" })).unwrap();
    assert!(read_one(d.path(), &plus_args, &policy).is_err());

    for combo in [
        serde_json::json!({ "path": "sample.txt:-2", "outline": true }),
        serde_json::json!({ "path": "sample.txt:-2", "symbol": "foo" }),
        serde_json::json!({ "path": "sample.txt:-2", "metadata_only": true }),
        serde_json::json!({ "path": "sample.txt:-2", "diff": true }),
    ] {
        let a: ReadArgs = serde_json::from_value(combo.clone()).unwrap();
        let err = read_one(d.path(), &a, &policy).unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments, "combo={combo}: {err:?}");
    }
}
