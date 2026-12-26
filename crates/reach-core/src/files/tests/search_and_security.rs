use super::*;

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
        serde_json::json!({"path": "sample.rs", "metadata_only": true, "since_sha256": sha}),
        serde_json::json!({"path": "sample.rs", "metadata_only": true, "outline": true}),
        serde_json::json!({"path": "sample.rs", "metadata_only": true, "symbol": "target"}),
        serde_json::json!({"path": "sample.rs#target", "metadata_only": true}),
    ] {
        let args: ReadArgs = serde_json::from_value(bad.clone()).unwrap();
        let err = read_one_with_cache(d.path(), &args, &policy, "u1", None).unwrap_err();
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
    #[cfg(feature = "ast")]
    {
        let rs_path = d.path().join("lib.rs");
        std::fs::write(&rs_path, "fn alpha() -> i32 { 1 }\n").unwrap();
        let rs_read: ReadArgs =
            serde_json::from_value(serde_json::json!({"path": "lib.rs"})).unwrap();
        let ReadEntry::Text(rs_tf) = &read_one(d.path(), &rs_read, &policy).unwrap() else {
            panic!("expected text");
        };
        let sym_since: ReadArgs = serde_json::from_value(serde_json::json!({
            "path": "lib.rs#alpha",
            "since_sha256": &rs_tf.sha256[..8]
        }))
        .unwrap();
        let sym_res = read_one(d.path(), &sym_since, &policy).unwrap();
        assert!(matches!(sym_res, ReadEntry::Unchanged(_)));
    }

    // Read returns 16-char short sha256; Grep.file_hashes returns 8-char short hash.
    let r_args: ReadArgs = serde_json::from_value(serde_json::json!({"path": "ver.txt"})).unwrap();
    let r_entry = read_one(d.path(), &r_args, &policy).unwrap();
    let ReadEntry::Text(tf) = &r_entry else {
        panic!("expected text");
    };
    assert_eq!(tf.sha256.len(), 16);
    let full_ver_sha = hash(b"hello world\n");
    assert_eq!(tf.sha256, full_ver_sha[..16]);

    let g_args: GrepArgs = serde_json::from_value(serde_json::json!({"pattern": "hello"})).unwrap();
    let g_res = search(d.path(), Search::Grep(&g_args), &policy).unwrap();
    let gh = g_res.file_hashes.get("ver.txt").expect("file_hashes entry");
    assert_eq!(gh.len(), 16);
    assert_eq!(gh.as_str(), tf.sha256.as_str());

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

    let bad_since: ReadArgs = serde_json::from_value(serde_json::json!({
        "path": "ver.txt",
        "since_sha256": bad7
    }))
    .unwrap();
    let err_since = read_one(d.path(), &bad_since, &policy).unwrap_err();
    assert!(
        err_since.message.contains("8-64"),
        "expected 8-64 error: {}",
        err_since.message
    );

    // 8-char, 12-char, and 64-char prefixes are all accepted by since_sha256, Edit, Write, ApplyPatch.
    for len in [8usize, 12, 16, 64] {
        let prefix = &full_ver_sha[..len];
        let ok_since: ReadArgs = serde_json::from_value(serde_json::json!({
            "path": "ver.txt",
            "since_sha256": prefix
        }))
        .unwrap();
        let rb = read_one(d.path(), &ok_since, &policy).unwrap();
        assert!(matches!(rb, ReadEntry::Unchanged(_)));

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
            "content": "replaced\n", "expected_sha256": prefix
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

    // Absent target + expected_sha256 => Conflict (cannot overwrite non-existent file with SHA)
    let bad_create: crate::operation::WriteArgs = serde_json::from_value(serde_json::json!({
        "path": "w2.txt",
        "content": "x",
        "expected_sha256": &full_h[..16]
    }))
    .unwrap();
    assert_eq!(
        plan_write(d.path(), &bad_create, &policy)
            .err()
            .unwrap()
            .code,
        Code::Conflict
    );

    // Existing target + append: true without expected_sha256 => Conflict (never blind-overwrite)
    let bad_append: crate::operation::WriteArgs = serde_json::from_value(serde_json::json!({
        "path": "w.txt",
        "content": "x",
        "append": true
    }))
    .unwrap();
    assert_eq!(
        plan_write(d.path(), &bad_append, &policy)
            .err()
            .unwrap()
            .code,
        Code::Conflict
    );
}

#[test]
fn stage1_edit_line_number_prefix_recovery_hint() {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("hint.txt"), "hello world\nsecond line\n").unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    // v0.4.4: clean new_string + consecutive line-number-prefixed old_string self-heals!
    let heal_args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "hint.txt",
        "old_string": "1: hello world\n2: second line",
        "new_string": "goodbye",
        "expected_sha256": &hash(b"hello world\nsecond line\n")[..16]
    }))
    .unwrap();
    let healed = plan_edit(d.path(), &heal_args, &policy).expect("should self-heal");
    assert_eq!(
        healed[0].matched_by.as_deref(),
        Some("line_number_stripped")
    );

    // When new_string ALSO has line-number prefixes, refuse auto-strip and emit recovery hint.
    let err_args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "hint.txt",
        "old_string": "1: hello world\n2: second line",
        "new_string": "1: goodbye\n2: world",
        "expected_sha256": &hash(b"hello world\nsecond line\n")[..16]
    }))
    .unwrap();
    let err = plan_edit(d.path(), &err_args, &policy).err().unwrap();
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

    let mut cfg = crate::Config::for_home(&crate::ReachHome::new(state_dir), workspace.clone());
    cfg.admin_listen = None;
    cfg.protected_paths = vec![protected.clone()];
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
        max_output_tokens: None,
        request_max_output_tokens: None,
        client_default_max_output_tokens: None,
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
        let dir_args: ReadArgs =
            serde_json::from_value(serde_json::json!({"path": ".", "depth": depth})).unwrap();
        let entry = read_one(&workspace, &dir_args, &policy).unwrap();
        let ReadEntry::Directory(listing) = &entry else {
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
        let dir_args: ReadArgs =
            serde_json::from_value(serde_json::json!({"path": ".", "depth": depth})).unwrap();
        let entry = read_one(&workspace, &dir_args, &policy_no_denied).unwrap();
        let ReadEntry::Directory(listing) = &entry else {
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

    // Second image > 8 MiB exceeds the per-read image budget.
    let mut img2 = base_png;
    img2.resize(9 * 1024 * 1024, 0);
    fs::write(d.path().join("img2.png"), &img2).unwrap();

    let args1: ReadArgs = serde_json::from_value(serde_json::json!({
        "path": "img1.png",
        "original_image": true
    }))
    .unwrap();
    let res1 = read_one(d.path(), &args1, &policy).unwrap();
    assert!(matches!(&res1, ReadEntry::Image(im) if im.bytes == 8 * 1024 * 1024));

    let args2: ReadArgs = serde_json::from_value(serde_json::json!({
        "path": "img2.png",
        "original_image": true
    }))
    .unwrap();
    let err2 = read_one(d.path(), &args2, &policy).unwrap_err();
    assert_eq!(err2.code, Code::InvalidArguments);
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
        err.recovery.contains("lines 12-"),
        "recovery missing 1-based line range: {}",
        err.recovery
    );
    assert!(
        err.recovery.contains("15: fn handle_request()"),
        "recovery missing closest line excerpt: {}",
        err.recovery
    );
    assert!(
        err.recovery.len() <= 2400,
        "recovery exceeded 2400-byte cap: {}",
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
