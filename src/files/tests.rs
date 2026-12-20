use super::*;
use crate::{
    changes,
    error::Code,
    operation::{GlobArgs, GrepArgs, ReadArgs, ReadManyArgs},
    policy::Policy,
};
use std::{fs, path::Path};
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
    let read_args =
        serde_json::from_value(serde_json::json!({"paths":["a.txt","missing"],"limit":2})).unwrap();
    let r = read_many(d.path(), &read_args, &policy).unwrap();
    let ReadEntry::Text(first) = &r.files[0] else {
        panic!("expected text")
    };
    assert!(matches!(first.encoding, Encoding::Utf8Bom));
    assert_eq!(first.line_endings, Some(LineEndingKind::Mixed));
    assert_eq!(first.next_offset, Some(3));
    assert_eq!(first.text, "1: one\n2: two");
    assert!(matches!(&r.files[1],ReadEntry::Error(e)if e.error.code==Code::NotFound));
    let a = serde_json::from_value(serde_json::json!({"pattern":"two","glob":"*.txt"})).unwrap();
    let found = search(d.path(), Search::Grep(&a), &policy).unwrap();
    assert_eq!(found.matches.len(), 1);
    assert_eq!(found.matches[0].path, PathBuf::from("a.txt"));
}
#[test]
fn create_append_replace_and_exact_edit_have_distinct_versioned_semantics() {
    use crate::operation::WriteMode;
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let mut a: crate::operation::WriteArgs =
        serde_json::from_value(serde_json::json!({"path":"a","mode":"create","content":"one\r\n"}))
            .unwrap();
    assert!(
        changes::execute(&plan_write(d.path(), &a, &policy).unwrap(), false)
            .unwrap()
            .success
    );
    assert!(plan_write(d.path(), &a, &policy).is_err());
    a.mode = Some(WriteMode::Append);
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
    a.mode = Some(WriteMode::Replace);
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
    let r_args: ReadManyArgs =
        serde_json::from_value(serde_json::json!({"paths":["src.txt:2-4"]})).unwrap();
    let batch = read_many(d.path(), &r_args, &policy).unwrap();
    let ReadEntry::Text(tf) = &batch.files[0] else {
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
    let tail_args: ReadManyArgs =
        serde_json::from_value(serde_json::json!({"paths":["src.txt"],"tail":true,"limit":2}))
            .unwrap();
    let tail_batch = read_many(d.path(), &tail_args, &policy).unwrap();
    let ReadEntry::Text(tail_tf) = &tail_batch.files[0] else {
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
    let single: ReadManyArgs =
        serde_json::from_value(serde_json::json!({"paths": ["src/app.rs"]})).unwrap();
    let batch = read_many(d.path(), &single, &policy).unwrap();
    let ReadEntry::Text(tf) = &batch.files[0] else {
        panic!("expected text");
    };
    assert!(!tf.path.to_string_lossy().starts_with(r"\\?\"));
    let sha = tf.sha256[..12].to_owned();

    // Recursive directory tree (`depth: 3`) skips node_modules and returns sorted slash paths
    let tree_args: ReadManyArgs =
        serde_json::from_value(serde_json::json!({"paths": ["."], "depth": 3})).unwrap();
    let tree_batch = read_many(d.path(), &tree_args, &policy).unwrap();
    let ReadEntry::Directory(dir) = &tree_batch.files[0] else {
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
    let r1: ReadManyArgs =
        serde_json::from_value(serde_json::json!({"paths": ["mod.rs"]})).unwrap();
    let b1 = read_many_with_cache(d.path(), &r1, &policy, "test", Some(&cache)).unwrap();
    let ReadEntry::Text(tf1) = &b1.files[0] else {
        panic!("expected text");
    };
    let sha1 = tf1.sha256[..12].to_owned();

    // Conditional diff-read when unchanged -> ReadEntry::Unchanged
    let r_same: ReadManyArgs =
        serde_json::from_value(serde_json::json!({"paths": ["mod.rs"], "since_sha256": sha1}))
            .unwrap();
    let b_same = read_many_with_cache(d.path(), &r_same, &policy, "test", Some(&cache)).unwrap();
    assert!(
        matches!(&b_same.files[0], ReadEntry::Unchanged(u) if u.unchanged && u.total_lines == 40)
    );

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
    let b_diff = read_many_with_cache(d.path(), &r_same, &policy, "test", Some(&cache)).unwrap();
    let ReadEntry::Diff(df) = &b_diff.files[0] else {
        panic!("expected diff entry, got {:?}", b_diff.files[0]);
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
        let ro: ReadManyArgs =
            serde_json::from_value(serde_json::json!({"paths": ["mod.rs"], "outline": true}))
                .unwrap();
        let bo = read_many_with_cache(d.path(), &ro, &policy, "test", Some(&cache)).unwrap();
        let ReadEntry::Outline(ol) = &bo.files[0] else {
            panic!("expected outline");
        };
        assert_eq!(ol.language, "rust");
        assert_eq!(ol.symbols.len(), 39);

        let rsym: ReadManyArgs =
            serde_json::from_value(serde_json::json!({"paths": ["mod.rs#func_38"]})).unwrap();
        let bsym = read_many_with_cache(d.path(), &rsym, &policy, "test", Some(&cache)).unwrap();
        let ReadEntry::Text(sym_tf) = &bsym.files[0] else {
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
        let ro: ReadManyArgs =
            serde_json::from_value(serde_json::json!({"paths": ["widget.rs"], "outline": true}))
                .unwrap();
        let bo = read_many_with_cache(d.path(), &ro, &policy, "test", Some(&cache)).unwrap();
        let ReadEntry::Outline(ol) = &bo.files[0] else {
            panic!("expected outline");
        };
        assert!(
            ol.symbols
                .iter()
                .any(|s| s.name.contains("Display for Widget")),
            "expected labeled trait impl in {:?}",
            ol.symbols
        );

        let rsym: ReadManyArgs =
            serde_json::from_value(serde_json::json!({"paths": ["widget.rs#Widget"]})).unwrap();
        let bsym = read_many_with_cache(d.path(), &rsym, &policy, "test", Some(&cache)).unwrap();
        let ReadEntry::Text(tf) = &bsym.files[0] else {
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
        auth_file: d.path().join("auth.json"),
        default_cwd: d.path().to_path_buf(),
        state_dir: d.path().join("state"),
        ssh: None,
        requests_per_minute: 240,
        admin: None,
        protected_paths: vec![guarded_dir.join("secret.env")],
        shell: crate::ShellKind::Auto,
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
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
        default_cwd: None,
        request_default_cwd: None,
    };
    let restricted = Policy::new(&cfg, &principal).unwrap();
    let dir_args: ReadManyArgs =
        serde_json::from_value(serde_json::json!({"paths": ["guarded"], "depth": 1})).unwrap();
    let dir_res =
        read_many_with_cache(d.path(), &dir_args, &restricted, "alice", Some(&cache)).unwrap();
    let ReadEntry::Directory(listing) = &dir_res.files[0] else {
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
        let args: ReadManyArgs =
            serde_json::from_value(serde_json::json!({"paths": ["bom_only.txt"], "tail": tail}))
                .unwrap();
        let res = read_many_with_cache(d.path(), &args, &policy, "test", Some(&cache)).unwrap();
        let ReadEntry::Text(tf) = &res.files[0] else {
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
    let r_full: ReadManyArgs =
        serde_json::from_value(serde_json::json!({"paths": ["aged.txt"]})).unwrap();
    let _ = read_many_with_cache(d.path(), &r_full, &policy, "test", Some(&cache)).unwrap();
    let r_page: ReadManyArgs = serde_json::from_value(
        serde_json::json!({"paths": ["aged.txt"], "offset": 2, "limit": 2, "raw": true}),
    )
    .unwrap();
    let page = read_many_with_cache(d.path(), &r_page, &policy, "test", Some(&cache)).unwrap();
    let ReadEntry::Text(page_tf) = &page.files[0] else {
        panic!("expected text");
    };
    assert_eq!(page_tf.text, "l2\nl3");
    assert_eq!(page_tf.next_offset, Some(4));

    let batch25: Vec<String> = (0..25).map(|i| format!("many/f{i:03}.txt")).collect();
    let meta25: ReadManyArgs =
        serde_json::from_value(serde_json::json!({"paths": batch25, "metadata_only": true}))
            .unwrap();
    let meta_res = read_many_with_cache(d.path(), &meta25, &policy, "test", Some(&cache)).unwrap();
    assert_eq!(meta_res.files.len(), 25);
    assert!(
        meta_res
            .files
            .iter()
            .all(|e| matches!(e, ReadEntry::Metadata(m) if m.metadata_only))
    );

    let full25: ReadManyArgs =
        serde_json::from_value(serde_json::json!({"paths": batch25})).unwrap();
    let err25 = read_many_with_cache(d.path(), &full25, &policy, "test", Some(&cache)).unwrap_err();
    assert_eq!(err25.code, Code::InvalidArguments);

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
    let r_gif: ReadManyArgs =
        serde_json::from_value(serde_json::json!({"paths": ["note.txt"]})).unwrap();
    let b_gif = read_many(d.path(), &r_gif, &policy).unwrap();
    assert!(matches!(&b_gif.files[0], ReadEntry::Text(_)));

    // Invalid since_sha256 rejected at read_with_cache entry even for >=4 paths
    for i in 0..4 {
        fs::write(d.path().join(format!("p{i}.txt")), format!("line {i}\n")).unwrap();
    }
    let bad_since: ReadManyArgs = serde_json::from_value(serde_json::json!({
        "paths": ["p0.txt", "p1.txt", "p2.txt", "p3.txt"],
        "since_sha256": "short"
    }))
    .unwrap();
    let err = read_many_with_cache(d.path(), &bad_since, &policy, "u1", Some(&cache)).unwrap_err();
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
fn grep_text_anchors_match_non_first_lines_and_metadata_only_rejects_conflicts() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    fs::write(
        d.path().join("sample.rs"),
        "first line\nfn target() {}\nlast_token\n",
    )
    .unwrap();

    // `\A` and `\z` / `\Z` must skip whole-file prefilter and match per-line on non-first lines.
    for pat in [r"\Afn target", r"target\(\) \{\}\z"] {
        let g: GrepArgs = serde_json::from_value(serde_json::json!({
            "path": ".",
            "pattern": pat
        }))
        .unwrap();
        let res = search(d.path(), Search::Grep(&g), &policy).unwrap();
        assert_eq!(
            res.matches.len(),
            1,
            "pattern {pat} matches: {:?}",
            res.matches
        );
        assert_eq!(res.matches[0].line, Some(2));
    }

    // `metadata_only: true` must reject `since_sha256`, `outline`, `symbol`, and inline `#Symbol`.
    let sha = "0123456789ab";
    for bad in [
        serde_json::json!({"paths": ["sample.rs"], "metadata_only": true, "since_sha256": sha}),
        serde_json::json!({"paths": ["sample.rs"], "metadata_only": true, "outline": true}),
        serde_json::json!({"paths": ["sample.rs"], "metadata_only": true, "symbol": "target"}),
        serde_json::json!({"paths": ["sample.rs#target"], "metadata_only": true}),
    ] {
        let args: ReadManyArgs = serde_json::from_value(bad.clone()).unwrap();
        let err = read_many_with_cache(d.path(), &args, &policy, "u1", None).unwrap_err();
        assert_eq!(
            err.code,
            Code::InvalidArguments,
            "expected InvalidArguments for {bad}"
        );
    }
}

#[test]
fn short_hash_8_char_prefix_and_full_64_char_semantics() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let fpath = d.path().join("ver.txt");
    std::fs::write(&fpath, "hello world\n").unwrap();

    // #Symbol read also accepts 8-char since_sha256 prefix.
    let rs_path = d.path().join("lib.rs");
    std::fs::write(&rs_path, "fn alpha() -> i32 { 1 }\n").unwrap();
    let rs_read: ReadManyArgs =
        serde_json::from_value(serde_json::json!({"paths": ["lib.rs"]})).unwrap();
    let ReadEntry::Text(rs_tf) = &read_many(d.path(), &rs_read, &policy).unwrap().files[0] else {
        panic!("expected text");
    };
    let sym_since: ReadManyArgs = serde_json::from_value(serde_json::json!({
        "paths": ["lib.rs#alpha"],
        "since_sha256": &rs_tf.sha256[..8]
    }))
    .unwrap();
    let sym_res = read_many(d.path(), &sym_since, &policy).unwrap();
    assert!(matches!(sym_res.files[0], ReadEntry::Unchanged(_)));

    // Read returns full 64-char sha256; Grep.file_hashes returns 8-char short hash.
    let r_args: ReadManyArgs =
        serde_json::from_value(serde_json::json!({"paths": ["ver.txt"]})).unwrap();
    let r_batch = read_many(d.path(), &r_args, &policy).unwrap();
    let ReadEntry::Text(tf) = &r_batch.files[0] else {
        panic!("expected text");
    };
    assert_eq!(tf.sha256.len(), 16);
    let full_ver_sha = hash(b"hello world\n");
    assert_eq!(tf.sha256, full_ver_sha[..16]);

    let g_args: GrepArgs = serde_json::from_value(serde_json::json!({"pattern": "hello"})).unwrap();
    let g_res = search(d.path(), Search::Grep(&g_args), &policy).unwrap();
    let gh = g_res.file_hashes.get("ver.txt").expect("file_hashes entry");
    assert_eq!(gh.len(), 8);
    assert_eq!(gh.as_str(), &tf.sha256[..8]);

    // 7-char prefix is rejected by Edit, Write, ApplyPatch, and since_sha256.
    let bad7 = &tf.sha256[..7];
    let bad_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "ver.txt",
        "old_string": "hello",
        "new_string": "hi",
        "expected_sha256": bad7
    }))
    .unwrap();
    let err = plan_edit(d.path(), &bad_edit, &policy)
        .err()
        .expect("expected conflict");
    assert!(
        err.message.contains(&format!("v={}", &tf.sha256[..8])),
        "conflict error must include 8-char v=...: {}",
        err.message
    );

    let bad_since: ReadManyArgs = serde_json::from_value(serde_json::json!({
        "paths": ["ver.txt"],
        "since_sha256": bad7
    }))
    .unwrap();
    let err_since = read_many(d.path(), &bad_since, &policy).unwrap_err();
    assert!(
        err_since.message.contains("8-64"),
        "expected 8-64 error: {}",
        err_since.message
    );

    // 8-char, 12-char, and 64-char prefixes are all accepted by since_sha256, Edit, Write, ApplyPatch.
    for len in [8usize, 12, 16, 64] {
        let prefix = &full_ver_sha[..len];
        let ok_since: ReadManyArgs = serde_json::from_value(serde_json::json!({
            "paths": ["ver.txt"],
            "since_sha256": prefix
        }))
        .unwrap();
        let rb = read_many(d.path(), &ok_since, &policy).unwrap();
        assert!(matches!(rb.files[0], ReadEntry::Unchanged(_)));

        let ok_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
            "path": "ver.txt",
            "old_string": "hello",
            "new_string": "hi",
            "expected_sha256": prefix
        }))
        .unwrap();
        let planned = plan_edit(d.path(), &ok_edit, &policy).unwrap();
        let preview = crate::changes::execute(&planned, true).unwrap();
        assert_eq!(
            preview.files[0].before_sha256.as_deref().map(str::len),
            Some(64)
        );
        assert_eq!(preview.files[0].sha256.as_deref().map(str::len), Some(64));

        let ok_write: crate::operation::WriteArgs = serde_json::from_value(serde_json::json!({
            "path": "ver.txt",
            "mode": "replace", "content": "replaced\n", "expected_sha256": prefix
        }))
        .unwrap();
        assert!(plan_write(d.path(), &ok_write, &policy).is_ok());

        let ok_patch: crate::operation::PatchArgs = serde_json::from_value(serde_json::json!({
            "patch": format!(
                "*** Begin Patch\n*** Update File: ver.txt @{prefix}\n@@\n-hello world\n+hello reach\n*** End Patch"
            )
        }))
        .unwrap();
        assert!(crate::patch::plan(d.path(), &ok_patch, &policy).is_ok());
    }

    // ApplyPatch rejects inline 7-char hash (not recognized as valid @<8+hex>) and 7-char expected_sha256.
    let bad_inline_patch: crate::operation::PatchArgs = serde_json::from_value(serde_json::json!({
        "patch": format!(
            "*** Begin Patch\n*** Update File: ver.txt @{bad7}\n@@\n-hello world\n+hello reach\n*** End Patch"
        )
    }))
    .unwrap();
    assert!(crate::patch::plan(d.path(), &bad_inline_patch, &policy).is_err());

    let bad_map_patch: crate::operation::PatchArgs = serde_json::from_value(serde_json::json!({
        "patch": "*** Begin Patch\n*** Update File: ver.txt\n@@\n-hello world\n+hello reach\n*** End Patch",
        "expected_sha256": { "ver.txt": bad7 }
    }))
    .unwrap();
    assert!(crate::patch::plan(d.path(), &bad_map_patch, &policy).is_err());

    let missing_hash_patch: crate::operation::PatchArgs = serde_json::from_value(serde_json::json!({
        "patch": "*** Begin Patch\n*** Update File: ver.txt\n@@\n-hello world\n+hello reach\n*** End Patch"
    }))
    .unwrap();
    let patch_err = crate::patch::plan(d.path(), &missing_hash_patch, &policy)
        .err()
        .expect("expected error");
    assert!(
        patch_err.message.contains("@<8+hex>"),
        "expected @<8+hex> hint: {}",
        patch_err.message
    );
}

#[test]
fn stage1_read_one_rejects_missing_and_projects_wire_fields() {
    let d = tempfile::tempdir().unwrap();
    fs::create_dir_all(d.path().join("sub")).unwrap();
    fs::write(d.path().join("sub/lf.txt"), "hello\nworld\n").unwrap();
    fs::write(d.path().join("sub/bom_crlf.txt"), "\u{feff}a\r\nb\r\n").unwrap();
    let policy = Policy::unrestricted_for_test(d.path());

    let args: ReadArgs = serde_json::from_value(serde_json::json!({"path": "sub/lf.txt"})).unwrap();
    let entry = read_one(d.path(), &args, &policy).unwrap();
    let val = serde_json::to_value(&entry).unwrap();
    assert_eq!(val["path"], "sub/lf.txt");
    assert!(val.get("rel_path").is_none());
    assert_eq!(val["sha256"].as_str().unwrap().len(), 16);
    assert!(val.get("encoding").is_none(), "utf8 must be omitted: {val}");
    assert!(
        val.get("line_endings").is_none(),
        "pure lf must be omitted: {val}"
    );

    let bom_args: ReadArgs =
        serde_json::from_value(serde_json::json!({"path": "sub/bom_crlf.txt"})).unwrap();
    let bom_entry = read_one(d.path(), &bom_args, &policy).unwrap();
    let bom_val = serde_json::to_value(&bom_entry).unwrap();
    assert_eq!(bom_val["encoding"], "utf8_bom");
    assert_eq!(bom_val["line_endings"], "crlf");

    let missing: ReadArgs =
        serde_json::from_value(serde_json::json!({"path": "sub/does_not_exist.txt"})).unwrap();
    let err = read_one(d.path(), &missing, &policy).err().unwrap();
    assert_eq!(err.code, Code::NotFound);
}

#[test]
fn stage1_write_args_mode_inference_and_validation() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());

    // mode: None + expected_sha256: None => Create
    let create: crate::operation::WriteArgs =
        serde_json::from_value(serde_json::json!({"path": "w.txt", "content": "v1\n"})).unwrap();
    changes::execute(&plan_write(d.path(), &create, &policy).unwrap(), false).unwrap();
    assert_eq!(
        plan_write(d.path(), &create, &policy).err().unwrap().code,
        Code::Conflict
    );

    let full_h = hash(b"v1\n");
    // mode: None + expected_sha256: Some => Replace
    let replace: crate::operation::WriteArgs = serde_json::from_value(serde_json::json!({
        "path": "w.txt",
        "content": "v2\n",
        "expected_sha256": &full_h[..16]
    }))
    .unwrap();
    changes::execute(&plan_write(d.path(), &replace, &policy).unwrap(), false).unwrap();
    assert_eq!(fs::read_to_string(d.path().join("w.txt")).unwrap(), "v2\n");

    // Some(Create) + Some(hash) => InvalidArguments
    let bad_create: crate::operation::WriteArgs = serde_json::from_value(serde_json::json!({
        "path": "w2.txt",
        "content": "x",
        "mode": "create",
        "expected_sha256": &full_h[..16]
    }))
    .unwrap();
    assert_eq!(
        plan_write(d.path(), &bad_create, &policy)
            .err()
            .unwrap()
            .code,
        Code::InvalidArguments
    );

    // Some(Replace | Append) + None => InvalidArguments
    for mode in ["replace", "append"] {
        let bad: crate::operation::WriteArgs = serde_json::from_value(serde_json::json!({
            "path": "w.txt",
            "content": "x",
            "mode": mode
        }))
        .unwrap();
        assert_eq!(
            plan_write(d.path(), &bad, &policy).err().unwrap().code,
            Code::InvalidArguments
        );
    }
}

#[test]
fn stage1_edit_line_number_prefix_recovery_hint() {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("hint.txt"), "hello world\nsecond line\n").unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let edit_args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "hint.txt",
        "old_string": "1: hello world\n2: second line",
        "new_string": "goodbye",
        "expected_sha256": &hash(b"hello world\nsecond line\n")[..16]
    }))
    .unwrap();
    let err = plan_edit(d.path(), &edit_args, &policy).err().unwrap();
    assert_eq!(err.code, Code::Conflict);
    assert_eq!(
        err.recovery,
        "old_string appears to include \"N: \" line-number prefixes from read(); strip them or pass raw: true."
    );
}

#[cfg(windows)]
#[test]
fn windows_ntfs_junction_does_not_escape_root_or_protected_in_glob_grep_and_read() {
    let d = tempfile::tempdir().unwrap();
    let workspace = d.path().join("workspace");
    let outside = d.path().join("outside");
    let protected = workspace.join("protected");
    let state_dir = d.path().join("state");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&protected).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    fs::write(workspace.join("ok.txt"), "needle_ok\n").unwrap();
    fs::write(outside.join("escape.txt"), "needle_escape\n").unwrap();
    fs::write(protected.join("secret.txt"), "needle_secret\n").unwrap();

    let j_outside = workspace.join("j_outside");
    let j_protected = workspace.join("j_protected");
    for (link, target) in [(&j_outside, &outside), (&j_protected, &protected)] {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .status()
            .expect("spawn cmd mklink /J");
        assert!(status.success(), "mklink /J failed for {}", link.display());
    }

    let cfg = crate::Config {
        listen: "127.0.0.1:42373".parse().unwrap(),
        auth_file: state_dir.join("credentials.json"),
        default_cwd: workspace.clone(),
        state_dir,
        ssh: None,
        requests_per_minute: 240,
        admin: None,
        protected_paths: vec![protected.clone()],
        shell: crate::ShellKind::Auto,
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
    };
    let principal = crate::auth::Principal {
        credential_id: "c1".into(),
        id: "alice".into(),
        scopes: vec!["read".into()],
        path_mode: crate::auth::PathMode::Allow,
        roots: vec![workspace.clone()],
        denied_paths: vec![],
        prompt_mode: None,
        request_prompt_mode: None,
        tool_surface: None,
        request_tool_surface: None,
        default_cwd: None,
        request_default_cwd: None,
    };
    let policy = Policy::new(&cfg, &principal).unwrap();

    // Glob must not traverse either junction.
    let glob_args: GlobArgs =
        serde_json::from_value(serde_json::json!({"pattern": "**/*"})).unwrap();
    let globbed = search(&workspace, Search::Glob(&glob_args), &policy).unwrap();
    let glob_paths: Vec<String> = globbed
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().replace('\\', "/"))
        .collect();
    assert_eq!(glob_paths, ["ok.txt"]);

    // Grep must not traverse either junction.
    let grep_args: GrepArgs =
        serde_json::from_value(serde_json::json!({"pattern": "needle"})).unwrap();
    let grepped = search(&workspace, Search::Grep(&grep_args), &policy).unwrap();
    let grep_paths: Vec<String> = grepped
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().replace('\\', "/"))
        .collect();
    assert_eq!(grep_paths, ["ok.txt"]);

    // Directory Read at depth=1 and depth>1 must not traverse into outside/protected targets.
    for depth in [1u32, 3u32] {
        let dir_args: ReadManyArgs =
            serde_json::from_value(serde_json::json!({"paths": ["."], "depth": depth})).unwrap();
        let batch = read_many(&workspace, &dir_args, &policy).unwrap();
        let ReadEntry::Directory(listing) = &batch.files[0] else {
            panic!("expected directory listing at depth={depth}");
        };
        let names: Vec<&str> = listing.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"ok.txt"), "depth={depth} names={names:?}");
        assert!(
            !names
                .iter()
                .any(|n| n.contains("escape.txt") || n.contains("secret.txt")),
            "junction target leaked at depth={depth}: {names:?}"
        );
    }

    // Direct Read through either junction is denied by Policy.
    for rel in ["j_outside/escape.txt", "j_protected/secret.txt"] {
        let args: ReadArgs = serde_json::from_value(serde_json::json!({"path": rel})).unwrap();
        let err = read_one(&workspace, &args, &policy).err().unwrap();
        assert_eq!(err.code, Code::PermissionDenied, "rel={rel}");
    }

    // Also verify default config with no protected_paths (no_denied == true) still blocks
    // traversal through j_outside in Glob, Grep, and Read(depth=1 and depth>1).
    let cfg_no_denied = crate::Config {
        protected_paths: vec![],
        ..cfg
    };
    let policy_no_denied = Policy::new(&cfg_no_denied, &principal).unwrap();
    let globbed_nd = search(&workspace, Search::Glob(&glob_args), &policy_no_denied).unwrap();
    let glob_paths_nd: Vec<String> = globbed_nd
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().replace('\\', "/"))
        .collect();
    assert!(
        !glob_paths_nd.iter().any(|p| p.contains("escape.txt")),
        "no_denied glob leaked junction target: {glob_paths_nd:?}"
    );
    let grepped_nd = search(&workspace, Search::Grep(&grep_args), &policy_no_denied).unwrap();
    let grep_paths_nd: Vec<String> = grepped_nd
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().replace('\\', "/"))
        .collect();
    assert!(
        !grep_paths_nd.iter().any(|p| p.contains("escape.txt")),
        "no_denied grep leaked junction target: {grep_paths_nd:?}"
    );
    for depth in [1u32, 3u32] {
        let dir_args: ReadManyArgs =
            serde_json::from_value(serde_json::json!({"paths": ["."], "depth": depth})).unwrap();
        let batch = read_many(&workspace, &dir_args, &policy_no_denied).unwrap();
        let ReadEntry::Directory(listing) = &batch.files[0] else {
            panic!("expected directory listing at depth={depth}");
        };
        let names: Vec<&str> = listing.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(
            !names.iter().any(|n| n.contains("escape.txt")),
            "no_denied junction target leaked at depth={depth}: {names:?}"
        );
    }

    let _ = fs::remove_dir(&j_outside);
    let _ = fs::remove_dir(&j_protected);
}

#[test]
fn grep_enforces_byte_budget_and_preserves_at_least_one_oversized_match() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());

    // 1. Single match whose context snippet exceeds the 24 KiB base budget must still be returned.
    let single_dir = d.path().join("single_big");
    fs::create_dir_all(&single_dir).unwrap();
    let pad = "x".repeat(480);
    let mut big_content = String::new();
    for i in 0..30 {
        big_content.push_str(&format!("before_{i:02}_{pad}\n"));
    }
    big_content.push_str(&format!("NEEDLE_OVERSIZED_{pad}\n"));
    for i in 0..30 {
        big_content.push_str(&format!("after_{i:02}_{pad}\n"));
    }
    fs::write(single_dir.join("big.txt"), &big_content).unwrap();

    let g_one: GrepArgs = serde_json::from_value(serde_json::json!({
        "path": "single_big",
        "pattern": "NEEDLE_OVERSIZED",
        "context": 25,
        "limit": 10
    }))
    .unwrap();
    let res_one = search(d.path(), Search::Grep(&g_one), &policy).unwrap();
    assert_eq!(res_one.matches.len(), 1);
    assert!(
        res_one.matches[0].snippet.as_ref().unwrap().len() > 24_000,
        "expected single match snippet > 24 KiB"
    );

    // 2. Many files with dense matches hit the bounded byte budget and truncate early.
    let multi_dir = d.path().join("many_matches");
    fs::create_dir_all(&multi_dir).unwrap();
    let line = format!("MATCH_BUDGET_TOKEN {}\n", "a".repeat(800));
    let file_body = line.repeat(40);
    for i in 0..40 {
        fs::write(multi_dir.join(format!("f{i:02}.txt")), &file_body).unwrap();
    }
    let g_many: GrepArgs = serde_json::from_value(serde_json::json!({
        "path": "many_matches",
        "pattern": "MATCH_BUDGET_TOKEN",
        "limit": 500
    }))
    .unwrap();
    let res_many = search(d.path(), Search::Grep(&g_many), &policy).unwrap();
    assert!(res_many.truncated);
    assert!(!res_many.matches.is_empty());
    assert!(res_many.matches.len() < 40 * 40);
}

#[cfg(unix)]
#[test]
fn snapshot_cache_stamp_detects_unix_inode_or_ctime_change() {
    let d = tempfile::tempdir().unwrap();
    let cache = SnapshotCache::default();
    let file = d.path().join("swap.txt");
    fs::write(&file, b"v1_same_len\n").unwrap();
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
    fs::OpenOptions::new()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(past)
        .unwrap();
    let canon = fs::canonicalize(&file).unwrap();
    let st1 = FileStamp::from_metadata(&fs::metadata(&canon).unwrap()).unwrap();
    cache.insert_with_stamp(
        "alice",
        &canon,
        &hash(b"v1_same_len\n"),
        b"v1_same_len\n".to_vec(),
        Some(st1),
    );
    assert!(cache.get_fresh_canonical("alice", &canon, st1).is_some());

    // Atomically swap with a new inode that has the exact same length and mtime.
    let tmp = d.path().join("swap.tmp");
    fs::write(&tmp, b"v2_same_len\n").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&tmp)
        .unwrap()
        .set_modified(past)
        .unwrap();
    fs::rename(&tmp, &file).unwrap();

    let st2 = FileStamp::from_metadata(&fs::metadata(&canon).unwrap()).unwrap();
    assert_eq!(st1.len, st2.len);
    assert_eq!(st1.modified, st2.modified);
    assert_ne!(st1, st2);
    assert!(cache.get_fresh_canonical("alice", &canon, st2).is_none());
}

#[test]
fn read_many_short_circuits_large_image_when_image_budget_is_zero() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());

    // Encode a valid 1x1 PNG and pad trailing bytes after IEND so img1 consumes the full 8 MiB
    // batch budget with `original_image: true`, leaving `*image_budget == 0` for img2.
    let tiny = image::RgbImage::from_pixel(1, 1, image::Rgb([10, 20, 30]));
    let mut base_png = Vec::new();
    tiny.write_to(
        &mut std::io::Cursor::new(&mut base_png),
        image::ImageFormat::Png,
    )
    .unwrap();

    let mut img1 = base_png.clone();
    img1.resize(8 * 1024 * 1024, 0);
    fs::write(d.path().join("img1.png"), &img1).unwrap();

    // Second image > 1 MiB so it enters `read_file_streaming` and hits the zero-budget short-circuit.
    let mut img2 = base_png;
    img2.resize(2 * 1024 * 1024, 0);
    fs::write(d.path().join("img2.png"), &img2).unwrap();

    let args: ReadManyArgs = serde_json::from_value(serde_json::json!({
        "paths": ["img1.png", "img2.png"],
        "original_image": true
    }))
    .unwrap();
    let batch = read_many(d.path(), &args, &policy).unwrap();
    assert_eq!(batch.files.len(), 2);
    assert!(matches!(&batch.files[0], ReadEntry::Image(im) if im.bytes == 8 * 1024 * 1024));
    match &batch.files[1] {
        ReadEntry::Error(pf) => {
            assert_eq!(pf.error.code, Code::CapacityExceeded);
            assert!(pf.error.message.contains("reached"));
        }
        other => panic!("expected CapacityExceeded error for img2, got {other:?}"),
    }
}

#[test]
fn edit_trailing_whitespace_unique_match_preserves_lf_and_crlf() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());

    // LF file with trailing spaces and tabs on matched lines.
    let lf_initial = b"alpha  \nbeta\t \ngamma\n";
    fs::write(d.path().join("lf.txt"), lf_initial).unwrap();
    let lf_args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "lf.txt",
        "old_string": "alpha\nbeta",
        "new_string": "ALPHA\nBETA",
        "expected_sha256": hash(lf_initial)
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &lf_args, &policy).unwrap(), false).unwrap();
    assert_eq!(
        fs::read(d.path().join("lf.txt")).unwrap(),
        b"ALPHA\nBETA\ngamma\n"
    );

    // CRLF file with trailing spaces and tabs on matched lines.
    let crlf_initial = b"alpha  \r\nbeta\t\r\ngamma\r\n";
    fs::write(d.path().join("crlf.txt"), crlf_initial).unwrap();
    let crlf_args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "crlf.txt",
        "old_string": "alpha\nbeta",
        "new_string": "ALPHA\nBETA",
        "expected_sha256": hash(crlf_initial)
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &crlf_args, &policy).unwrap(), false).unwrap();
    assert_eq!(
        fs::read(d.path().join("crlf.txt")).unwrap(),
        b"ALPHA\r\nBETA\r\ngamma\r\n"
    );
}

#[test]
fn edit_trailing_whitespace_multiple_matches_rejected_even_with_replace_all() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let body = (1..=7)
        .map(|_| "    let dup = 1;  ")
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(d.path().join("dups.rs"), &body).unwrap();
    let sha = hash(body.as_bytes());

    for replace_all in [false, true] {
        let args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
            "path": "dups.rs",
            "old_string": "    let dup = 1;\n",
            "new_string": "    let dup = 2;\n",
            "replace_all": replace_all,
            "expected_sha256": sha
        }))
        .unwrap();
        let err = plan_edit(d.path(), &args, &policy)
            .err()
            .expect("multi-hit trailing-whitespace match must be rejected");
        assert_eq!(
            err.code,
            Code::AmbiguousMatch,
            "replace_all={replace_all}: {err:?}"
        );
        assert!(
            err.message.contains("7 times (lines 1, 2, 3, 4, 5, ...)"),
            "expected first 5 1-based lines for replace_all={replace_all}: {}",
            err.message
        );
        assert!(
            err.message.contains("ignoring trailing whitespace"),
            "{}",
            err.message
        );
    }
}

#[test]
fn edit_not_found_recovery_snippet_bounded_with_sha_and_line_prefix_guard() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let long_line = format!(
        "fn handle_request() {{ let payload = \"{}\"; }}",
        "中".repeat(120)
    );
    let mut content = String::new();
    for i in 1..=25 {
        if i == 15 {
            content.push_str(&long_line);
        } else {
            content.push_str(&format!("fn filler_{i:02}() {{ let v = {i}; }}"));
        }
        content.push('\n');
    }
    fs::write(d.path().join("target.rs"), &content).unwrap();
    let full_sha = hash(content.as_bytes());
    let wire_sha = changes::wire_hash(&full_sha);
    assert_eq!(wire_sha.len(), 16);

    // 1. Non-prefixed miss includes closest 1-based line range, bounded <= 1500 B snippet, and 16-hex sha256.
    let miss_args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "target.rs",
        "old_string": "fn handle_request() { let payload = \"wrong\"; }",
        "new_string": "fn handle_request() {}",
        "expected_sha256": full_sha
    }))
    .unwrap();
    let err = plan_edit(d.path(), &miss_args, &policy)
        .err()
        .expect("missing old_string must fail");
    assert_eq!(err.code, Code::Conflict);
    assert!(
        err.recovery.contains(&format!("sha256: {wire_sha}")),
        "recovery missing 16-hex sha256: {}",
        err.recovery
    );
    assert!(
        err.recovery.contains("lines 11-"),
        "recovery missing 1-based line range: {}",
        err.recovery
    );
    assert!(
        err.recovery.contains("15: fn handle_request()"),
        "recovery missing closest line excerpt: {}",
        err.recovery
    );
    assert!(
        err.recovery.len() <= 1500,
        "recovery exceeded 1500-byte cap: {}",
        err.recovery.len()
    );

    // 2. Line-number-prefixed miss still triggers the dedicated prefix warning.
    let prefixed_args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "target.rs",
        "old_string": "14: fn filler_14() { let v = 14; }\n15: fn handle_request() {}",
        "new_string": "fn handle_request() {}",
        "expected_sha256": full_sha
    }))
    .unwrap();
    let pref_err = plan_edit(d.path(), &prefixed_args, &policy)
        .err()
        .expect("line-number-prefixed old_string must fail");
    assert_eq!(pref_err.code, Code::Conflict);
    assert!(
        pref_err.recovery.contains("line-number prefixes")
            && pref_err.recovery.contains("raw: true"),
        "expected line-number prefix guidance: {}",
        pref_err.recovery
    );
}

#[test]
fn glob_subdir_paths_relative_to_cwd_and_feed_read_many() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    fs::create_dir_all(d.path().join("src/sub")).unwrap();
    fs::write(d.path().join("src/admin.rs"), "pub fn admin() {}\n").unwrap();
    fs::write(d.path().join("src/sub/deep.rs"), "pub fn deep() {}\n").unwrap();
    fs::write(d.path().join("src/notes.txt"), "notes\n").unwrap();
    fs::write(d.path().join("other.rs"), "pub fn other() {}\n").unwrap();

    // 1. Recursive glob under subdir returns cwd-relative POSIX paths.
    let glob_args: GlobArgs = serde_json::from_value(serde_json::json!({
        "pattern": "**/*.rs",
        "path": "src",
        "limit": 2000,
        "include_ignored": true
    }))
    .unwrap();
    let res = search(d.path(), Search::Glob(&glob_args), &policy).unwrap();
    let paths: Vec<String> = res
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();
    assert_eq!(paths, vec!["src/admin.rs", "src/sub/deep.rs"]);

    // Feeding glob matches directly to read_many and read_one hits 100% without prefixing.
    let rm_args: ReadManyArgs = serde_json::from_value(serde_json::json!({
        "paths": paths,
        "metadata_only": true
    }))
    .unwrap();
    let batch = read_many(d.path(), &rm_args, &policy).unwrap();
    assert_eq!(batch.files.len(), 2);
    for (entry, expected) in batch.files.iter().zip(["src/admin.rs", "src/sub/deep.rs"]) {
        match entry {
            ReadEntry::Metadata(m) => {
                assert_eq!(m.path.to_string_lossy(), expected);
            }
            other => panic!("expected metadata entry for {expected}, got {other:?}"),
        }
    }
    for p in ["src/admin.rs", "src/sub/deep.rs"] {
        let r_args: crate::operation::ReadArgs =
            serde_json::from_value(serde_json::json!({ "path": p })).unwrap();
        let entry = read_one(d.path(), &r_args, &policy).unwrap();
        assert!(matches!(entry, ReadEntry::Text(_)), "expected text for {p}");
    }

    // 2. Glob pattern matching itself remains relative to `root` (`src`), not `cwd`.
    let sub_args: GlobArgs = serde_json::from_value(serde_json::json!({
        "pattern": "sub/*.rs",
        "path": "src"
    }))
    .unwrap();
    let sub = search(d.path(), Search::Glob(&sub_args), &policy).unwrap();
    let sub_paths: Vec<String> = sub
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();
    assert_eq!(sub_paths, vec!["src/sub/deep.rs"]);

    // 3. Formatted output does not duplicate the `src/` prefix.
    let rendered = crate::format::reply(&crate::results::Reply::Glob(res));
    assert!(rendered.contains("\nsrc/admin.rs\n"), "{rendered}");
    assert!(!rendered.contains("src/src/"), "{rendered}");
}

#[test]
fn grep_subdir_paths_and_file_hashes_feed_edit_directly() {
    let d = tempfile::tempdir().unwrap();
    let canon_cwd = fs::canonicalize(d.path()).unwrap();
    let policy = Policy::unrestricted_for_test(&canon_cwd);
    fs::create_dir_all(canon_cwd.join("src/sub")).unwrap();
    fs::write(
        canon_cwd.join("src/admin.rs"),
        "const TAG: &str = \"needle_a\";\n",
    )
    .unwrap();
    fs::write(
        canon_cwd.join("src/sub/foo.rs"),
        "const TAG: &str = \"needle_b\";\n",
    )
    .unwrap();
    fs::write(
        canon_cwd.join("root_only.rs"),
        "const TAG: &str = \"needle_root\";\n",
    )
    .unwrap();

    // Pass canonicalized cwd (which carries `\\?\` on Windows) to exercise verbatim-cwd joins.
    let grep_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "needle_",
        "path": "src"
    }))
    .unwrap();
    let res = search(&canon_cwd, Search::Grep(&grep_args), &policy).unwrap();
    let rendered = crate::format::reply(&crate::results::Reply::Grep(res.clone()));
    assert!(rendered.contains("=== src/admin.rs (v="), "{rendered}");
    assert!(!rendered.contains("src/src/"), "{rendered}");
    let paths: Vec<String> = res
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();
    assert_eq!(paths, vec!["src/admin.rs", "src/sub/foo.rs"]);

    for p in &paths {
        let h = res
            .file_hashes
            .get(p)
            .unwrap_or_else(|| panic!("missing file_hashes entry for {p}: {:?}", res.file_hashes));
        assert_eq!(h.len(), changes::SHORT_HASH_LEN);

        let r_args: crate::operation::ReadArgs =
            serde_json::from_value(serde_json::json!({ "path": p })).unwrap();
        let ReadEntry::Text(tf) = read_one(d.path(), &r_args, &policy).unwrap() else {
            panic!("expected text for {p}");
        };
        assert_eq!(tf.sha256.len(), changes::WIRE_HASH_LEN);
        assert!(
            tf.sha256.starts_with(h.as_str()),
            "grep short hash {h} must be prefix of read wire hash {}",
            tf.sha256
        );

        let edit_args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
            "path": p,
            "old_string": "needle_",
            "new_string": "patched_",
            "expected_sha256": h
        }))
        .unwrap();
        let planned = plan_edit(d.path(), &edit_args, &policy).unwrap();
        let receipt = changes::execute(&planned, false).unwrap();
        assert_eq!(receipt.files.len(), 1);
    }

    // Grep's `glob` filter stays relative to `root` (`src`), while output paths stay relative to `cwd`.
    let sub_grep: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "patched_",
        "glob": "sub/*.rs",
        "path": "src"
    }))
    .unwrap();
    let sub = search(d.path(), Search::Grep(&sub_grep), &policy).unwrap();
    let sub_paths: Vec<String> = sub
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();
    assert_eq!(sub_paths, vec!["src/sub/foo.rs"]);
    assert!(sub.file_hashes.contains_key("src/sub/foo.rs"));

    // files_only and context modes both preserve cwd-relative paths and matching file_hashes.
    let fo_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "patched_",
        "path": "src",
        "files_only": true
    }))
    .unwrap();
    let fo = search(&canon_cwd, Search::Grep(&fo_args), &policy).unwrap();
    let fo_paths: Vec<String> = fo
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();
    assert_eq!(fo_paths, vec!["src/admin.rs", "src/sub/foo.rs"]);
    assert!(fo.file_hashes.contains_key("src/admin.rs"));
    assert!(fo.file_hashes.contains_key("src/sub/foo.rs"));

    let ctx_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "patched_",
        "path": "src",
        "context": 1
    }))
    .unwrap();
    let ctx = search(&canon_cwd, Search::Grep(&ctx_args), &policy).unwrap();
    assert_eq!(ctx.matches.len(), 2);
    assert!(ctx.matches.iter().all(|m| m.snippet.is_some()));
    assert!(ctx.file_hashes.contains_key("src/admin.rs"));
}

#[test]
fn grep_single_file_path_relative_to_cwd_and_hashes() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    fs::create_dir_all(d.path().join("src/sub")).unwrap();
    fs::write(d.path().join("src/sub/foo.rs"), "fn target_fn() {}\n").unwrap();

    let grep_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "target_fn",
        "path": "src/sub/foo.rs"
    }))
    .unwrap();
    let res = search(d.path(), Search::Grep(&grep_args), &policy).unwrap();
    assert_eq!(res.matches.len(), 1);
    assert_eq!(res.matches[0].path.to_string_lossy(), "src/sub/foo.rs");
    let h = res
        .file_hashes
        .get("src/sub/foo.rs")
        .expect("file_hashes entry for single-file grep");
    let full = hash(b"fn target_fn() {}\n");
    assert_eq!(h.as_str(), changes::short_hash(&full));

    // Single-file grep with `glob: "*.rs"` still matches against filename relative to `root`.
    let glob_filtered: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "target_fn",
        "glob": "*.rs",
        "path": "src/sub/foo.rs"
    }))
    .unwrap();
    let res2 = search(d.path(), Search::Grep(&glob_filtered), &policy).unwrap();
    assert_eq!(res2.matches.len(), 1);
    assert_eq!(res2.matches[0].path.to_string_lossy(), "src/sub/foo.rs");
}

#[test]
fn search_outside_cwd_sibling_dir_and_file_feed_read_and_hashes() {
    let parent = tempfile::tempdir().unwrap();
    let cwd = parent.path().join("ws");
    let sibling = parent.path().join("sibling");
    fs::create_dir_all(&cwd).unwrap();
    fs::create_dir_all(sibling.join("nested")).unwrap();
    fs::write(sibling.join("a.rs"), "const S: &str = \"sibling_hit_a\";\n").unwrap();
    fs::write(
        sibling.join("nested/b.rs"),
        "const S: &str = \"sibling_hit_b\";\n",
    )
    .unwrap();

    let policy = Policy::unrestricted_for_test(parent.path());

    // 1. Glob in sibling dir outside cwd returns usable paths for read_many.
    let glob_args: GlobArgs = serde_json::from_value(serde_json::json!({
        "pattern": "**/*.rs",
        "path": "../sibling"
    }))
    .unwrap();
    let g_res = search(&cwd, Search::Glob(&glob_args), &policy).unwrap();
    assert_eq!(g_res.matches.len(), 2);
    let glob_paths: Vec<String> = g_res
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();
    for p in &glob_paths {
        assert!(
            !p.starts_with(r"\\?\"),
            "must not leak verbatim prefix: {p}"
        );
        assert!(
            Path::new(p).is_absolute(),
            "outside-cwd path must be absolute: {p}"
        );
    }
    let rm_args: ReadManyArgs = serde_json::from_value(serde_json::json!({
        "paths": glob_paths,
        "metadata_only": true
    }))
    .unwrap();
    let batch = read_many(&cwd, &rm_args, &policy).unwrap();
    assert_eq!(batch.files.len(), 2);
    assert!(
        batch
            .files
            .iter()
            .all(|e| matches!(e, ReadEntry::Metadata(_))),
        "all sibling glob paths must be readable: {:?}",
        batch.files
    );

    // 2. Grep in sibling dir populates file_hashes and feeds read_one + plan_edit.
    let grep_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "sibling_hit_",
        "path": "../sibling"
    }))
    .unwrap();
    let gr = search(&cwd, Search::Grep(&grep_args), &policy).unwrap();
    assert_eq!(gr.matches.len(), 2);
    assert_eq!(gr.file_hashes.len(), 2);
    for m in &gr.matches {
        let key = m.path.to_string_lossy();
        assert!(
            !key.contains('\\') || key.starts_with(r"\\?\"),
            "m.path must be normalized consistently: {key}"
        );
        let h = gr
            .file_hashes
            .get(key.as_ref())
            .unwrap_or_else(|| panic!("missing sibling file_hash for {key}: {:?}", gr.file_hashes));
        let r_args: crate::operation::ReadArgs =
            serde_json::from_value(serde_json::json!({ "path": key.as_ref() })).unwrap();
        let ReadEntry::Text(tf) = read_one(&cwd, &r_args, &policy).unwrap() else {
            panic!("expected text for {key}");
        };
        assert!(tf.sha256.starts_with(h.as_str()));

        let edit_args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
            "path": key.as_ref(),
            "old_string": "sibling_hit_",
            "new_string": "sibling_ok_",
            "expected_sha256": h
        }))
        .unwrap();
        let planned = plan_edit(&cwd, &edit_args, &policy).unwrap();
        let preview = changes::execute(&planned, true).unwrap();
        assert_eq!(preview.files.len(), 1);
    }

    // 3. Single-file grep outside cwd also populates file_hashes.
    let single_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "sibling_hit_b",
        "path": "../sibling/nested/b.rs"
    }))
    .unwrap();
    let sr = search(&cwd, Search::Grep(&single_args), &policy).unwrap();
    assert_eq!(sr.matches.len(), 1);
    let skey = sr.matches[0].path.to_string_lossy();
    assert!(Path::new(skey.as_ref()).is_absolute(), "{skey}");
    assert!(!skey.contains('\\') || skey.starts_with(r"\\?\"), "{skey}");
    assert!(
        sr.file_hashes.contains_key(skey.as_ref()),
        "{:?}",
        sr.file_hashes
    );
}

#[test]
fn search_default_path_omitted_preserves_cwd_relative_behavior() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    fs::create_dir_all(d.path().join("src")).unwrap();
    fs::write(d.path().join("top.rs"), "fn mark() {}\n").unwrap();
    fs::write(d.path().join("src/inner.rs"), "fn mark() {}\n").unwrap();

    let glob_args: GlobArgs =
        serde_json::from_value(serde_json::json!({ "pattern": "**/*.rs" })).unwrap();
    let g_res = search(d.path(), Search::Glob(&glob_args), &policy).unwrap();
    let g_paths: Vec<String> = g_res
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();
    assert_eq!(g_paths, vec!["src/inner.rs", "top.rs"]);

    let grep_args: GrepArgs =
        serde_json::from_value(serde_json::json!({ "pattern": "mark" })).unwrap();
    let gr = search(d.path(), Search::Grep(&grep_args), &policy).unwrap();
    let gr_paths: Vec<String> = gr
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();
    assert_eq!(gr_paths, vec!["src/inner.rs", "top.rs"]);
    assert!(gr.file_hashes.contains_key("src/inner.rs"));
    assert!(gr.file_hashes.contains_key("top.rs"));
}

#[cfg(unix)]
#[test]
fn search_symlinked_cwd_returns_cwd_relative_paths_and_hashes() {
    let parent = tempfile::tempdir().unwrap();
    let real_ws = parent.path().join("real_ws");
    fs::create_dir_all(real_ws.join("src")).unwrap();
    fs::write(real_ws.join("src/mod.rs"), "pub fn sym_hit() {}\n").unwrap();

    let sym_ws = parent.path().join("sym_ws");
    std::os::unix::fs::symlink(&real_ws, &sym_ws).unwrap();
    let policy = Policy::unrestricted_for_test(parent.path());

    let glob_args: GlobArgs = serde_json::from_value(serde_json::json!({
        "pattern": "**/*.rs",
        "path": "src"
    }))
    .unwrap();
    let g_res = search(&sym_ws, Search::Glob(&glob_args), &policy).unwrap();
    assert_eq!(g_res.matches.len(), 1);
    assert_eq!(g_res.matches[0].path.to_string_lossy(), "src/mod.rs");

    let grep_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "sym_hit",
        "path": "src"
    }))
    .unwrap();
    let gr = search(&sym_ws, Search::Grep(&grep_args), &policy).unwrap();
    assert_eq!(gr.matches.len(), 1);
    assert_eq!(gr.matches[0].path.to_string_lossy(), "src/mod.rs");
    assert!(gr.file_hashes.contains_key("src/mod.rs"));
}

#[test]
fn edit_symbol_rust_single_qualified_batch_and_leading_doc_comments() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let src = "\
/// Leading doc line 1
/// Leading doc line 2
pub fn helper() -> i32 {
    0
}

pub struct Foo;

impl Foo {
    pub fn bar(&self) -> i32 {
        1
    }

    pub fn baz(&self) -> i32 {
        2
    }
}
";
    let p = d.path().join("lib.rs");
    fs::write(&p, src).unwrap();

    // Single symbol replacement including contiguous leading `///` doc comments.
    let doc_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "lib.rs",
        "symbol": "helper",
        "new_string": "/// Updated doc\npub fn helper() -> i32 {\n    42\n}",
        "expected_sha256": hash(src.as_bytes())
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &doc_edit, &policy).unwrap(), false).unwrap();
    let after_doc = fs::read_to_string(&p).unwrap();
    assert!(!after_doc.contains("Leading doc line 1"), "{after_doc}");
    assert!(!after_doc.contains("Leading doc line 2"), "{after_doc}");
    assert!(
        after_doc.contains("/// Updated doc\npub fn helper() -> i32 {\n    42\n}"),
        "{after_doc}"
    );
    assert!(after_doc.contains("pub fn bar(&self) -> i32 {\n        1\n    }"));

    // Qualified impl method replacement (`Foo::bar`).
    let qual_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "lib.rs",
        "symbol": "Foo::bar",
        "new_string": "    pub fn bar(&self) -> i32 {\n        10\n    }",
        "expected_sha256": hash(after_doc.as_bytes())
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &qual_edit, &policy).unwrap(), false).unwrap();
    let after_qual = fs::read_to_string(&p).unwrap();
    assert!(
        after_qual.contains("pub fn bar(&self) -> i32 {\n        10\n    }"),
        "{after_qual}"
    );
    assert!(
        after_qual.contains("pub fn baz(&self) -> i32 {\n        2\n    }"),
        "{after_qual}"
    );

    // Multi-symbol batch edit in one atomic edit call.
    let batch_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "lib.rs",
        "expected_sha256": hash(after_qual.as_bytes()),
        "edits": [
            {
                "symbol": "Foo::bar",
                "new_string": "    pub fn bar(&self) -> i32 {\n        100\n    }"
            },
            {
                "symbol": "Foo::baz",
                "new_string": "    pub fn baz(&self) -> i32 {\n        200\n    }"
            }
        ]
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &batch_edit, &policy).unwrap(), false).unwrap();
    let after_batch = fs::read_to_string(&p).unwrap();
    assert!(after_batch.contains("100"), "{after_batch}");
    assert!(after_batch.contains("200"), "{after_batch}");
    assert!(after_batch.contains("/// Updated doc"), "{after_batch}");
}

#[test]
fn edit_symbol_python_ts_js_markdown_and_toml() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());

    // Python class method `MyClass.render`
    let py = "class MyClass:\n    def render(self):\n        return 'old'\n\n    def other(self):\n        return 'keep'\n";
    fs::write(d.path().join("view.py"), py).unwrap();
    let py_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "view.py",
        "symbol": "MyClass.render",
        "new_string": "    def render(self):\n        return 'new'",
        "expected_sha256": hash(py.as_bytes())
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &py_edit, &policy).unwrap(), false).unwrap();
    let py_after = fs::read_to_string(d.path().join("view.py")).unwrap();
    assert!(py_after.contains("return 'new'"), "{py_after}");
    assert!(py_after.contains("return 'keep'"), "{py_after}");

    // TypeScript class method + function
    let ts = "export function greet(): string {\n    return 'hi';\n}\n\nexport class Panel {\n    show(): string {\n        return 'old';\n    }\n}\n";
    fs::write(d.path().join("panel.ts"), ts).unwrap();
    let ts_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "panel.ts",
        "symbol": "Panel.show",
        "new_string": "    show(): string {\n        return 'shown';\n    }",
        "expected_sha256": hash(ts.as_bytes())
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &ts_edit, &policy).unwrap(), false).unwrap();
    let ts_after = fs::read_to_string(d.path().join("panel.ts")).unwrap();
    assert!(ts_after.contains("return 'shown';"), "{ts_after}");
    assert!(ts_after.contains("return 'hi';"), "{ts_after}");

    // JavaScript function
    let js = "function compute(x) {\n    return x + 1;\n}\nfunction keep() {\n    return 0;\n}\n";
    fs::write(d.path().join("calc.js"), js).unwrap();
    let js_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "calc.js",
        "symbol": "compute",
        "new_string": "function compute(x) {\n    return x * 2;\n}",
        "expected_sha256": hash(js.as_bytes())
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &js_edit, &policy).unwrap(), false).unwrap();
    let js_after = fs::read_to_string(d.path().join("calc.js")).unwrap();
    assert!(js_after.contains("return x * 2;"), "{js_after}");
    assert!(js_after.contains("return 0;"), "{js_after}");

    // Markdown heading section (`## Section` -> outline symbol name `Section`)
    let md = "# Title\n\n## Section\nold body\n\n## Next\nkeep body\n";
    fs::write(d.path().join("notes.md"), md).unwrap();
    let md_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "notes.md",
        "symbol": "Section",
        "new_string": "## Section\nnew body\n",
        "expected_sha256": hash(md.as_bytes())
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &md_edit, &policy).unwrap(), false).unwrap();
    let md_after = fs::read_to_string(d.path().join("notes.md")).unwrap();
    assert!(md_after.contains("new body"), "{md_after}");
    assert!(!md_after.contains("old body"), "{md_after}");
    assert!(md_after.contains("## Next\nkeep body"), "{md_after}");

    // TOML table section (`[section]` -> outline symbol name `section`)
    let toml = "[package]\nname = \"demo\"\n\n[section]\nvalue = 1\n\n[other]\nkeep = true\n";
    fs::write(d.path().join("config.toml"), toml).unwrap();
    let toml_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "config.toml",
        "symbol": "section",
        "new_string": "[section]\nvalue = 99\n",
        "expected_sha256": hash(toml.as_bytes())
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &toml_edit, &policy).unwrap(), false).unwrap();
    let toml_after = fs::read_to_string(d.path().join("config.toml")).unwrap();
    assert!(toml_after.contains("value = 99"), "{toml_after}");
    assert!(toml_after.contains("[other]\nkeep = true"), "{toml_after}");
}

#[test]
fn edit_symbol_errors_and_mutual_exclusion() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let src = "\
pub struct Alpha;
impl Alpha {
    pub fn render(&self) -> i32 { 1 }
}
pub struct Beta;
impl Beta {
    pub fn render(&self) -> i32 { 2 }
}
";
    fs::write(d.path().join("dup.rs"), src).unwrap();
    let sha = hash(src.as_bytes());

    // Ambiguous symbol name -> Code::AmbiguousMatch
    let ambig: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "dup.rs",
        "symbol": "render",
        "new_string": "    pub fn render(&self) -> i32 { 9 }",
        "expected_sha256": sha
    }))
    .unwrap();
    let err = plan_edit(d.path(), &ambig, &policy).err().unwrap();
    assert_eq!(err.code, Code::AmbiguousMatch, "{err:?}");

    // Missing symbol -> Code::NotFound
    let missing: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "dup.rs",
        "symbol": "does_not_exist",
        "new_string": "fn x() {}",
        "expected_sha256": sha
    }))
    .unwrap();
    let err = plan_edit(d.path(), &missing, &policy).err().unwrap();
    assert_eq!(err.code, Code::NotFound, "{err:?}");

    // Nested/overlapping symbol ranges in batch edit -> Code::InvalidArguments
    let overlap: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "dup.rs",
        "expected_sha256": sha,
        "edits": [
            { "symbol": "impl:Alpha", "new_string": "impl Alpha {}" },
            { "symbol": "Alpha::render", "new_string": "pub fn render(&self) -> i32 { 3 }" }
        ]
    }))
    .unwrap();
    let err = plan_edit(d.path(), &overlap, &policy).err().unwrap();
    assert_eq!(err.code, Code::InvalidArguments, "{err:?}");
    assert!(
        err.message.to_ascii_lowercase().contains("overlap"),
        "{}",
        err.message
    );

    // Mutual exclusion & empty/whitespace symbol -> Code::InvalidArguments
    let invalid_cases = [
        serde_json::json!({
            "path": "dup.rs", "symbol": "Alpha::render", "old_string": "render", "new_string": "x"
        }),
        serde_json::json!({
            "path": "dup.rs", "symbol": "Alpha::render", "start_line": 1, "new_string": "x"
        }),
        serde_json::json!({
            "path": "dup.rs", "symbol": "Alpha::render", "end_line": 3, "new_string": "x"
        }),
        serde_json::json!({
            "path": "dup.rs", "symbol": "Alpha::render", "replace_all": true, "new_string": "x"
        }),
        serde_json::json!({
            "path": "dup.rs", "symbol": "", "new_string": "x"
        }),
        serde_json::json!({
            "path": "dup.rs", "symbol": "   \t  ", "new_string": "x"
        }),
    ];
    for (i, payload) in invalid_cases.iter().enumerate() {
        let args: crate::operation::EditArgs = serde_json::from_value(payload.clone()).unwrap();
        let err = plan_edit(d.path(), &args, &policy).err().unwrap();
        assert_eq!(
            err.code,
            Code::InvalidArguments,
            "case {i} payload={payload}: {err:?}"
        );
    }
}

#[test]
fn grep_include_symbols_multilang_default_and_unsupported() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    fs::write(
        d.path().join("hand.rs"),
        "pub struct Hand;\nimpl Hand {\n    pub fn open(&self) {\n        let k = \"SYM_NEEDLE\";\n    }\n}\n",
    )
    .unwrap();
    fs::write(
        d.path().join("view.py"),
        "class MyClass:\n    def render(self):\n        return \"SYM_NEEDLE\"\n",
    )
    .unwrap();
    fs::write(
        d.path().join("panel.ts"),
        "class Panel {\n    show() {\n        return \"SYM_NEEDLE\";\n    }\n}\n",
    )
    .unwrap();
    fs::write(
        d.path().join("readme.md"),
        "# Top\n\n## Section\nContains SYM_NEEDLE here.\n",
    )
    .unwrap();
    fs::write(d.path().join("plain.txt"), "just SYM_NEEDLE text\n").unwrap();
    fs::write(d.path().join("blob.unknown"), "raw SYM_NEEDLE data\n").unwrap();

    // include_symbols: true
    let with_sym: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "SYM_NEEDLE",
        "include_symbols": true
    }))
    .unwrap();
    let found = search(d.path(), Search::Grep(&with_sym), &policy).unwrap();
    assert_eq!(found.matches.len(), 6, "{:?}", found.matches);

    let sym_for = |name: &str| {
        found
            .matches
            .iter()
            .find(|m| m.path.to_string_lossy() == name)
            .unwrap_or_else(|| panic!("missing match for {name}"))
            .enclosing_symbol
            .as_deref()
    };
    assert_eq!(sym_for("hand.rs"), Some("Hand::open"));
    assert_eq!(sym_for("view.py"), Some("MyClass.render"));
    assert_eq!(sym_for("panel.ts"), Some("Panel.show"));
    assert_eq!(sym_for("readme.md"), Some("Section"));
    assert_eq!(sym_for("plain.txt"), None);
    assert_eq!(sym_for("blob.unknown"), None);

    // Default (include_symbols omitted / false): enclosing_symbol is None and omitted from JSON.
    let default_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "SYM_NEEDLE"
    }))
    .unwrap();
    let default_found = search(d.path(), Search::Grep(&default_args), &policy).unwrap();
    assert_eq!(default_found.matches.len(), 6);
    assert!(
        default_found
            .matches
            .iter()
            .all(|m| m.enclosing_symbol.is_none())
    );
    let serialized = serde_json::to_value(&default_found).unwrap();
    for m in serialized["matches"].as_array().unwrap() {
        assert!(
            m.get("enclosing_symbol").is_none(),
            "enclosing_symbol must not be serialized when None: {m}"
        );
    }
}
