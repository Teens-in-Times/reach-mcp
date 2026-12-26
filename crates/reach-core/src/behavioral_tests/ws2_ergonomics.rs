use super::*;

fn make_config(dir: &Path, root: &Path, auth_file: &Path) -> Config {
    Config {
        listen: "127.0.0.1:42373".parse().unwrap(),
        default_cwd: root.to_path_buf(),
        shell: ShellKind::Auto,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec![],
        protected_paths: vec![],
        admin_listen: None,
        advanced: crate::config::AdvancedConfig {
            requests_per_minute: 240,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..crate::config::AdvancedConfig::default()
        },
        home_dir: dir.join("state"),
        config_file: Default::default(),
        auth_file: auth_file.to_path_buf(),
        state_dir: dir.join("state"),
        tickets_file: dir.join("state").join("login-tickets.json"),
    }
}

fn extract_draft_id(msg: &str) -> String {
    let marker = "draft_id=\"";
    let start = msg.find(marker).expect("draft_id marker in error") + marker.len();
    let rest = &msg[start..];
    let end = rest.find('"').expect("closing quote for draft_id");
    rest[..end].to_owned()
}

fn expect_error(res: crate::error::Result<crate::results::Reply>) -> (Code, String) {
    match res {
        Err(e) => (e.code, e.message),
        Ok(reply) => {
            let v = reply_json(&reply);
            let err = v
                .get("error")
                .unwrap_or_else(|| panic!("expected error in reply: {v}"));
            let code_str = err["code"].as_str().unwrap_or("");
            let code = match code_str {
                "not_found" => Code::NotFound,
                "conflict" => Code::Conflict,
                "invalid_arguments" | "invalid_argument" => Code::InvalidArguments,
                "permission_denied" => Code::PermissionDenied,
                other => panic!("unexpected error code {other:?} in {v}"),
            };
            let msg = err["message"].as_str().unwrap_or("").to_owned();
            (code, msg)
        }
    }
}

#[tokio::test]
async fn persistent_occ_survives_hand_restart_and_detects_external_mutation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("workspace");
    std::fs::create_dir_all(&root).expect("create workspace");
    let auth_file = dir.path().join("auth.json");
    Store::default().save(&auth_file).expect("save empty auth");
    let file_path = root.join("persist.txt");
    std::fs::write(&file_path, "line1\nline2\nline3\n").expect("write file");

    let cfg = make_config(dir.path(), &root, &auth_file);
    let hand1 = Hand::open(cfg.clone()).expect("open hand1");
    let principal = Principal {
        credential_id: "cred-occ".into(),
        id: "alice".into(),
        scopes: vec!["read".into(), "write".into()],
        path_mode: crate::auth::PathMode::Allow,
        roots: vec![root.clone()],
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

    // 1. Read file via hand1 -> records principal-scoped sha256.
    hand1
        .execute_for(&principal, "Read", json!({ "path": "persist.txt" }))
        .await
        .expect("initial read failed");
    // Drop hand1 -> Drop flushes read-cache.json to disk.
    drop(hand1);
    assert!(
        dir.path().join("state").join("read-cache.json").exists(),
        "read-cache.json must be persisted on drop"
    );

    // 2. Reopen Hand -> edit without expected_sha256 succeeds seamlessly!
    let hand2 = Hand::open(cfg.clone()).expect("open hand2");
    let r1 = reply_json(
        &hand2
            .execute_for(
                &principal,
                "Edit",
                json!({
                    "path": "persist.txt",
                    "old_string": "line2",
                    "new_string": "line2_edited"
                }),
            )
            .await
            .expect("edit after restart should succeed"),
    );
    assert_eq!(r1["status"], "completed", "{r1}");
    drop(hand2);

    // 3. Externally mutate disk file, reopen Hand -> edit without expected_sha256 MUST fail Conflict.
    std::fs::write(&file_path, "line1\nEXTERNAL_CHANGE\nline3\n").expect("external write");
    let hand3 = Hand::open(cfg).expect("open hand3");
    let (code, msg) = expect_error(
        hand3
            .execute_for(
                &principal,
                "Edit",
                json!({
                    "path": "persist.txt",
                    "old_string": "line3",
                    "new_string": "line3_edited"
                }),
            )
            .await,
    );
    assert_eq!(code, Code::Conflict, "expected OCC Conflict, got: {msg}");
}

#[tokio::test]
async fn multi_hunk_edit_stages_draft_resumes_map_and_array_enforces_owner_and_disk_occ() {
    let h = Harness::new();
    let alice = h.issue("alice", &["read", "write"], vec![h.root.clone()]);
    let bob = h.issue("bob", &["read", "write"], vec![h.root.clone()]);
    let path = h.root.join("multi.py");
    std::fs::write(
        &path,
        "def a():\n    return 1\n\ndef b():\n    return 2\n\ndef c():\n    return 3\n",
    )
    .unwrap();

    // Prime OCC for alice.
    h.hand
        .execute_for(&alice, "Read", json!({ "path": "multi.py" }))
        .await
        .unwrap();

    // 2 valid hunks + 1 invalid hunk -> stages draft.
    let (code, msg) = expect_error(
        h.hand
            .execute_for(
                &alice,
                "Edit",
                json!({
                    "path": "multi.py",
                    "edits": [
                        { "old_string": "return 1", "new_string": "return 10" },
                        { "old_string": "return 2", "new_string": "return 20" },
                        { "old_string": "return 999", "new_string": "return 30" }
                    ]
                }),
            )
            .await,
    );
    assert_eq!(code, Code::Conflict);
    assert!(msg.contains("Staged (2/3)"), "msg={msg}");
    assert!(msg.contains("Failed (1/3)"), "msg={msg}");
    let draft_id = extract_draft_id(&msg);
    assert!(draft_id.starts_with("ed_"), "draft_id={draft_id}");

    // Cross-principal resume MUST be denied.
    let (b_code, _) = expect_error(
        h.hand
            .execute_for(
                &bob,
                "Edit",
                json!({
                    "draft_id": draft_id,
                    "patch": { "2": { "old_string": "return 3", "new_string": "return 30" } }
                }),
            )
            .await,
    );
    assert_eq!(b_code, Code::NotFound);

    // Partial retry with still-wrong hunk refreshes draft instead of dropping it.
    let (r_code, r_msg) = expect_error(
        h.hand
            .execute_for(
                &alice,
                "Edit",
                json!({
                    "draft_id": draft_id,
                    "patch": { "2": { "old_string": "return 888", "new_string": "return 30" } }
                }),
            )
            .await,
    );
    assert_eq!(r_code, Code::Conflict);
    assert!(r_msg.contains(&draft_id), "should keep same draft_id");

    // Resume with object map patch succeeds atomically and includes line-delta calibration!
    let res_reply = h
        .hand
        .execute_for(
            &alice,
            "Edit",
            json!({
                "draft_id": draft_id,
                "patch": { "2": { "old_string": "return 3", "new_string": "return 30\n    # extra line" } }
            }),
        )
        .await
        .unwrap();
    let v = reply_json(&res_reply);
    assert_eq!(v["status"], "completed", "{v}");
    let file_rec = &v["files"][0];
    assert_eq!(file_rec["total_lines"], 9, "expected total_lines=9: {v}");
    assert_eq!(file_rec["line_delta"], 1, "expected line_delta=+1: {v}");
    assert!(
        file_rec["edit_spans"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "expected edit_spans in wire receipt: {v}"
    );
    let rendered = format::reply(&res_reply);
    assert!(
        rendered.contains("total 9 lines") && rendered.contains("+1"),
        "expected coordinate drift calibration in formatted output, got:\n{rendered}"
    );
    let after = std::fs::read_to_string(&path).unwrap();
    assert!(after.contains("return 10"));
    assert!(after.contains("return 20"));
    assert!(after.contains("return 30\n    # extra line"));

    // Stage a second draft, test array patch form.
    let (_, msg2) = expect_error(
        h.hand
            .execute_for(
                &alice,
                "Edit",
                json!({
                    "path": "multi.py",
                    "edits": [
                        { "old_string": "return 10", "new_string": "return 100" },
                        { "old_string": "NONEXISTENT", "new_string": "return 200" }
                    ]
                }),
            )
            .await,
    );
    let draft_id2 = extract_draft_id(&msg2);
    let res2 = reply_json(
        &h.hand
            .execute_for(
                &alice,
                "Edit",
                json!({
                    "draft_id": draft_id2,
                    "patch": [{ "index": 1, "old_string": "return 20", "new_string": "return 200" }]
                }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(res2["status"], "completed", "{res2}");

    // Stage a third draft, externally modify disk, resume MUST fail closed with Conflict.
    let (_, msg3) = expect_error(
        h.hand
            .execute_for(
                &alice,
                "Edit",
                json!({
                    "path": "multi.py",
                    "edits": [
                        { "old_string": "return 100", "new_string": "return 1000" },
                        { "old_string": "MISSING_AGAIN", "new_string": "x" }
                    ]
                }),
            )
            .await,
    );
    let draft_id3 = extract_draft_id(&msg3);
    std::fs::write(&path, "# modified externally\n").unwrap();

    let (c_code, c_msg) = expect_error(
        h.hand
            .execute_for(
                &alice,
                "Edit",
                json!({
                    "draft_id": draft_id3,
                    "patch": { "1": { "old_string": "return 200", "new_string": "return 2000" } }
                }),
            )
            .await,
    );
    assert_eq!(c_code, Code::Conflict, "expected Conflict, got: {c_msg}");
}

#[tokio::test]
async fn partial_multi_hunk_edit_never_stages_draft_without_valid_occ() {
    let h = Harness::new();
    let alice = h.issue("alice", &["read", "write"], vec![h.root.clone()]);
    let path = h.root.join("unread.py");
    std::fs::write(&path, "def a():\n    return 1\n\ndef b():\n    return 2\n").unwrap();

    // Unread file with no expected_sha256 MUST NOT stage a draft or bypass OCC.
    let (code1, msg1) = expect_error(
        h.hand
            .execute_for(
                &alice,
                "Edit",
                json!({
                    "path": "unread.py",
                    "edits": [
                        { "old_string": "return 1", "new_string": "return 10" },
                        { "old_string": "return 999", "new_string": "return 20" }
                    ]
                }),
            )
            .await,
    );
    assert_eq!(code1, Code::InvalidArguments, "msg1={msg1}");
    assert!(
        !msg1.contains("draft_id="),
        "unread file must never stage a draft: {msg1}"
    );

    // Too-short expected_sha256 prefix (< SHORT_HASH_LEN) MUST NOT stage a draft either.
    let sha = crate::util::hash(b"def a():\n    return 1\n\ndef b():\n    return 2\n");
    let short1 = &sha[..1];
    let (code2, msg2) = expect_error(
        h.hand
            .execute_for(
                &alice,
                "Edit",
                json!({
                    "path": "unread.py",
                    "expected_sha256": short1,
                    "edits": [
                        { "old_string": "return 1", "new_string": "return 10" },
                        { "old_string": "return 999", "new_string": "return 20" }
                    ]
                }),
            )
            .await,
    );
    assert_eq!(code2, Code::Conflict, "msg2={msg2}");
    assert!(
        !msg2.contains("draft_id="),
        "short sha prefix must never stage a draft: {msg2}"
    );
}

#[tokio::test]
async fn binary_file_delete_and_recover_round_trip() {
    let h = Harness::new();
    let alice = h.issue("alice", &["read", "write"], vec![h.root.clone()]);
    let png_path = h.root.join("sample.png");
    let png_bytes: Vec<u8> = vec![
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0xFF, 0xFE, 0xAA,
        0x55,
    ];
    std::fs::write(&png_path, &png_bytes).unwrap();

    let sha = crate::util::hash(&png_bytes);
    let del = reply_json(
        &h.hand
            .execute_for(
                &alice,
                "Delete",
                json!({
                    "path": "sample.png",
                    "expected_sha256": sha
                }),
            )
            .await
            .expect("binary delete should succeed"),
    );
    assert_eq!(del["status"], "completed", "{del}");
    assert!(!png_path.exists(), "sample.png must be deleted");

    // Recover latest journaled commit and verify byte-for-byte restoration!
    let rec = reply_json(
        &h.hand
            .execute_for(&alice, "Recover", json!({ "last": true, "restore": true }))
            .await
            .expect("recover should succeed"),
    );
    assert_eq!(rec["status"], "completed", "{rec}");
    let restored = std::fs::read(&png_path).expect("restored sample.png");
    assert_eq!(restored, png_bytes, "binary bytes must round-trip exactly");
}
