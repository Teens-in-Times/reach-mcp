use super::*;
use crate::{
    changes,
    error::Code,
    operation::{GlobArgs, GrepArgs, ReadArgs},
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
    let r = read(d.path(), &read_args, &policy).unwrap();
    let ReadEntry::Text(first) = &r.files[0] else {
        panic!("expected text")
    };
    assert!(matches!(first.encoding, Encoding::Utf8Bom));
    assert_eq!(first.line_endings.crlf, 1);
    assert_eq!(first.line_endings.lf, 1);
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
    use crate::operation::WriteContent;
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let mut a: crate::operation::WriteArgs = serde_json::from_value(
        serde_json::json!({"path":"a","update":{"mode":"create","content":"one\r\n"}}),
    )
    .unwrap();
    assert!(
        changes::execute(&plan_write(d.path(), &a, &policy).unwrap(), false)
            .unwrap()
            .success
    );
    assert!(plan_write(d.path(), &a, &policy).is_err());
    a.update = WriteContent::Append {
        content: "two\r\n".into(),
        expected_sha256: hash(b"stale"),
    };
    assert_eq!(
        plan_write(d.path(), &a, &policy).err().unwrap().code,
        Code::Conflict
    );
    a.update = WriteContent::Append {
        content: "two\r\n".into(),
        expected_sha256: hash(b"one\r\n"),
    };
    changes::execute(&plan_write(d.path(), &a, &policy).unwrap(), false).unwrap();
    assert_eq!(fs::read(d.path().join("a")).unwrap(), b"one\r\ntwo\r\n");
    let edit_args=serde_json::from_value(serde_json::json!({"path":"a","old_string":"one","new_string":"ONE","expected_sha256":hash(b"one\r\ntwo\r\n")})).unwrap();
    changes::execute(&plan_edit(d.path(), &edit_args, &policy).unwrap(), false).unwrap();
    assert_eq!(fs::read(d.path().join("a")).unwrap(), b"ONE\r\ntwo\r\n");
    fs::write(d.path().join("utf16"), [0xff, 0xfe, 65, 0]).unwrap();
    a.path = "utf16".into();
    a.update = WriteContent::Replace {
        content: "bad".into(),
        expected_sha256: hash(&[0xff, 0xfe, 65, 0]),
    };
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
        serde_json::from_value(serde_json::json!({"paths":["src.txt:2-4"]})).unwrap();
    let batch = read(d.path(), &r_args, &policy).unwrap();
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
    assert_eq!(src_hit.before, vec!["L2"]);
    assert_eq!(src_hit.after, vec!["line4"]);
    // Read tail mode + short 12-char SHA-256 OCC
    let tail_args: ReadArgs =
        serde_json::from_value(serde_json::json!({"paths":["src.txt"],"tail":true,"limit":2}))
            .unwrap();
    let tail_batch = read(d.path(), &tail_args, &policy).unwrap();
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
    let single: ReadArgs =
        serde_json::from_value(serde_json::json!({"path": "src/app.rs"})).unwrap();
    let batch = read(d.path(), &single, &policy).unwrap();
    let ReadEntry::Text(tf) = &batch.files[0] else {
        panic!("expected text");
    };
    assert!(!tf.path.to_string_lossy().starts_with(r"\\?\"));
    let sha = tf.sha256[..12].to_owned();

    // Recursive directory tree (`depth: 3`) skips node_modules and returns sorted slash paths
    let tree_args: ReadArgs =
        serde_json::from_value(serde_json::json!({"path": ".", "depth": 3})).unwrap();
    let tree_batch = read(d.path(), &tree_args, &policy).unwrap();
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
        err.message.contains("Closest lines near L1:"),
        "{}",
        err.message
    );
    assert!(err.message.contains("let x = 42;"), "{}", err.message);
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
    let b1 = read_with_cache(d.path(), &r1, &policy, "test", Some(&cache)).unwrap();
    let ReadEntry::Text(tf1) = &b1.files[0] else {
        panic!("expected text");
    };
    let sha1 = tf1.sha256[..12].to_owned();

    // Conditional diff-read when unchanged -> ReadEntry::Unchanged
    let r_same: ReadArgs =
        serde_json::from_value(serde_json::json!({"path": "mod.rs", "since_sha256": sha1}))
            .unwrap();
    let b_same = read_with_cache(d.path(), &r_same, &policy, "test", Some(&cache)).unwrap();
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
    let b_diff = read_with_cache(d.path(), &r_same, &policy, "test", Some(&cache)).unwrap();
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
        let ro: ReadArgs =
            serde_json::from_value(serde_json::json!({"path": "mod.rs", "outline": true})).unwrap();
        let bo = read_with_cache(d.path(), &ro, &policy, "test", Some(&cache)).unwrap();
        let ReadEntry::Outline(ol) = &bo.files[0] else {
            panic!("expected outline");
        };
        assert_eq!(ol.language, "rust");
        assert_eq!(ol.symbols.len(), 39);

        let rsym: ReadArgs =
            serde_json::from_value(serde_json::json!({"path": "mod.rs#func_38"})).unwrap();
        let bsym = read_with_cache(d.path(), &rsym, &policy, "test", Some(&cache)).unwrap();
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
        let ro: ReadArgs =
            serde_json::from_value(serde_json::json!({"path": "widget.rs", "outline": true}))
                .unwrap();
        let bo = read_with_cache(d.path(), &ro, &policy, "test", Some(&cache)).unwrap();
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

        let rsym: ReadArgs =
            serde_json::from_value(serde_json::json!({"path": "widget.rs#Widget"})).unwrap();
        let bsym = read_with_cache(d.path(), &rsym, &policy, "test", Some(&cache)).unwrap();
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
    };
    let principal = crate::auth::Principal {
        credential_id: "c1".into(),
        id: "alice".into(),
        scopes: vec!["read".into()],
        roots: vec![d.path().to_path_buf()],
        profile: crate::auth::Profile::Code,
    };
    let restricted = Policy::new(&cfg, &principal).unwrap();
    let dir_args: ReadArgs =
        serde_json::from_value(serde_json::json!({"path": "guarded", "depth": 1})).unwrap();
    let dir_res = read_with_cache(d.path(), &dir_args, &restricted, "alice", Some(&cache)).unwrap();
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
        let args: ReadArgs =
            serde_json::from_value(serde_json::json!({"path": "bom_only.txt", "tail": tail}))
                .unwrap();
        let res = read_with_cache(d.path(), &args, &policy, "test", Some(&cache)).unwrap();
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
    let r_full: ReadArgs = serde_json::from_value(serde_json::json!({"path": "aged.txt"})).unwrap();
    let _ = read_with_cache(d.path(), &r_full, &policy, "test", Some(&cache)).unwrap();
    let r_page: ReadArgs = serde_json::from_value(
        serde_json::json!({"path": "aged.txt", "offset": 2, "limit": 2, "raw": true}),
    )
    .unwrap();
    let page = read_with_cache(d.path(), &r_page, &policy, "test", Some(&cache)).unwrap();
    let ReadEntry::Text(page_tf) = &page.files[0] else {
        panic!("expected text");
    };
    assert_eq!(page_tf.text, "l2\nl3");
    assert_eq!(page_tf.next_offset, Some(4));

    let batch25: Vec<String> = (0..25).map(|i| format!("many/f{i:03}.txt")).collect();
    let meta25: ReadArgs =
        serde_json::from_value(serde_json::json!({"paths": batch25, "metadata_only": true}))
            .unwrap();
    let meta_res = read_with_cache(d.path(), &meta25, &policy, "test", Some(&cache)).unwrap();
    assert_eq!(meta_res.files.len(), 25);
    assert!(
        meta_res
            .files
            .iter()
            .all(|e| matches!(e, ReadEntry::Metadata(m) if m.metadata_only))
    );

    let full25: ReadArgs = serde_json::from_value(serde_json::json!({"paths": batch25})).unwrap();
    let err25 = read_with_cache(d.path(), &full25, &policy, "test", Some(&cache)).unwrap_err();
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
