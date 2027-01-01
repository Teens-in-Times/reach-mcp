use super::*;

#[tokio::test]
async fn phase2_grep_snippet_context_bounds_and_edit_diagnostics() {
    let h = Harness::new();
    let full = h.issue("p2", &["*"], vec![]);
    let write_only = h.issue("wo", &["write"], vec![]);

    // 1. Grep snippet & context 0..=25 & out-of-range got N
    let lines: Vec<String> = (1..=30).map(|i| format!("line_{i:02}_content")).collect();
    std::fs::write(h.root.join("sample.txt"), lines.join("\n") + "\n").unwrap();

    let g2 = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Grep",
                json!({ "pattern": "line_15_content", "path": "sample.txt", "context": 2 }),
            )
            .await
            .unwrap(),
    );
    let m2 = &g2["matches"][0];
    let snippet = m2["snippet"].as_str().expect("snippet when context > 0");
    assert!(snippet.contains(" 13: line_13_content"), "{snippet}");
    assert!(snippet.contains(" 14: line_14_content"), "{snippet}");
    assert!(snippet.contains(">15: line_15_content"), "{snippet}");
    assert!(snippet.contains(" 16: line_16_content"), "{snippet}");
    assert!(snippet.contains(" 17: line_17_content"), "{snippet}");
    assert!(m2.get("before").is_none(), "before must be omitted: {m2}");
    assert!(m2.get("after").is_none(), "after must be omitted: {m2}");

    // Single-line file with context > 0 still populates snippet without before/after.
    std::fs::write(h.root.join("single.txt"), "only_single_line_hit").unwrap();
    let g_single = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Grep",
                json!({ "pattern": "only_single_line_hit", "path": "single.txt", "context": 2 }),
            )
            .await
            .unwrap(),
    );
    let ms = &g_single["matches"][0];
    assert_eq!(ms["snippet"].as_str(), Some(">1: only_single_line_hit"));
    assert!(ms.get("before").is_none(), "{ms}");
    assert!(ms.get("after").is_none(), "{ms}");

    let g0 = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Grep",
                json!({ "pattern": "line_15_content", "path": "sample.txt", "context": 0 }),
            )
            .await
            .unwrap(),
    );
    assert!(
        g0["matches"][0].get("snippet").is_none(),
        "context=0 must omit snippet: {}",
        g0["matches"][0]
    );
    assert!(g0["matches"][0].get("before").is_none());
    assert!(g0["matches"][0].get("after").is_none());

    let g25 = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Grep",
                json!({ "pattern": "line_15_content", "path": "sample.txt", "context": 25 }),
            )
            .await
            .expect("context=25 should be accepted"),
    );

    // Upper bound > 25 is deterministically clamped to 25 (matching context=25 output).
    let g26 = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Grep",
                json!({ "pattern": "line_15_content", "path": "sample.txt", "context": 26 }),
            )
            .await
            .expect("context=26 should clamp to 25 and succeed"),
    );
    assert_eq!(
        g26["matches"][0]["snippet"], g25["matches"][0]["snippet"],
        "context=26 must execute clamped to 25"
    );

    // Negative and non-integer context values are still rejected.
    let g_neg = h
        .hand
        .execute_for(
            &full,
            "Grep",
            json!({ "pattern": "line_15_content", "path": "sample.txt", "context": -1 }),
        )
        .await
        .err()
        .expect("context=-1 must fail");
    assert_eq!(g_neg.code, crate::error::Code::InvalidArguments);

    let g_float = h
        .hand
        .execute_for(
            &full,
            "Grep",
            json!({ "pattern": "line_15_content", "path": "sample.txt", "context": 2.5 }),
        )
        .await
        .err()
        .expect("non-integer context must fail");
    assert_eq!(g_float.code, crate::error::Code::InvalidArguments);

    // Sequence out-of-range includes `got N`
    let empty_paths = h
        .hand
        .execute_for(&full, "Edit", json!({ "files": [] }))
        .await
        .err()
        .expect("empty files must fail");
    assert_eq!(empty_paths.code, crate::error::Code::InvalidArguments);
    assert!(
        empty_paths.message.contains("got 0"),
        "{}",
        empty_paths.message
    );

    // 2. Batch Edit failing on edits[1] includes filename, edits[1], up to 11 lines, and SHA-256 matched recovery
    let body = (1..=20)
        .map(|i| format!("fn item_{i:02}() {{ value_{i:02}(); }}"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let target = h.root.join("batch.rs");
    std::fs::write(&target, &body).unwrap();
    let sha = crate::files::hash(body.as_bytes());

    let edit_reply = h
        .hand
        .execute_for(
            &full,
            "Edit",
            json!({
                "path": "batch.rs",
                "expected_sha256": &sha[..12],
                "edits": [
                    { "old_string": "fn item_02() { value_02(); }", "new_string": "fn item_02() { updated_02(); }" },
                    { "old_string": "fn item_10() { value_10_TYPO(); }", "new_string": "fn item_10() { updated_10(); }" }
                ]
            }),
        )
        .await
        .unwrap();
    let ej = reply_json(&edit_reply);
    assert_eq!(ej["status"], "failed", "{ej}");
    let err_msg = ej["error"]["message"].as_str().unwrap();
    let err_rec = ej["error"]["recovery"].as_str().unwrap();
    assert!(err_msg.contains("batch.rs"), "{err_msg}");
    assert!(err_msg.contains("edits[1]"), "{err_msg}");
    assert!(
        err_msg.contains("7: fn item_07()") && err_msg.contains("14: fn item_14()"),
        "expected adaptive diagnostic window around line 10 in message: {err_msg}"
    );
    assert!(
        err_msg.contains("SHA-256 matched"),
        "expected SHA-256 matched in message (deduplicated from recovery): {err_msg}"
    );
    assert!(
        err_rec.contains("Resume without resending matched hunks"),
        "expected concise draft resume hint in recovery: {err_rec}"
    );

    // 3. write-only credential (no read scope) must NOT leak file source lines in Edit failure
    let wo_reply = h
        .hand
        .execute_for(
            &write_only,
            "Edit",
            json!({
                "path": "batch.rs",
                "expected_sha256": &sha[..12],
                "old_string": "fn item_10() { value_10_TYPO(); }",
                "new_string": "fn item_10() { updated_10(); }"
            }),
        )
        .await
        .unwrap();
    let wj = reply_json(&wo_reply);
    assert_eq!(wj["status"], "failed", "{wj}");
    let wo_msg = wj["error"]["message"].as_str().unwrap();
    let wo_rec = wj["error"]["recovery"].as_str().unwrap();
    assert!(
        !wo_msg.contains("fn item_10()")
            && !wo_msg.contains("value_06")
            && !wo_rec.contains("fn item_10()")
            && !wo_rec.contains("value_06"),
        "write-only credential must not leak file lines: msg={wo_msg} rec={wo_rec}"
    );

    // 4. AmbiguousMatch lists up to 8 1-based line numbers (+ `, ...` when > 8)
    let dup_lines = (1..=10)
        .map(|i| format!("DUP_TOKEN // row {i}"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(h.root.join("dup.txt"), &dup_lines).unwrap();
    let dup_sha = crate::files::hash(dup_lines.as_bytes());
    let amb_reply = h
        .hand
        .execute_for(
            &full,
            "Edit",
            json!({
                "path": "dup.txt",
                "expected_sha256": &dup_sha[..12],
                "old_string": "DUP_TOKEN",
                "new_string": "REPLACED"
            }),
        )
        .await
        .unwrap();
    let aj = reply_json(&amb_reply);
    assert_eq!(aj["error"]["code"], "ambiguous_match", "{aj}");
    let amb_msg = aj["error"]["message"].as_str().unwrap();
    assert!(
        amb_msg.contains("10 times (lines 1, 2, 3, 4, 5, 6, 7, 8, ...)"),
        "{amb_msg}"
    );

    // 5. Adversarial write-only side-channel checks:
    // (a) write-only AmbiguousMatch must not leak count or line numbers
    let wo_amb = reply_json(
        &h.hand
            .execute_for(
                &write_only,
                "Edit",
                json!({
                    "path": "dup.txt",
                    "expected_sha256": &dup_sha[..12],
                    "old_string": "DUP_TOKEN",
                    "new_string": "REPLACED"
                }),
            )
            .await
            .unwrap(),
    );
    let wo_amb_msg = wo_amb["error"]["message"].as_str().unwrap();
    assert!(
        !wo_amb_msg.contains("10 times") && !wo_amb_msg.contains("lines 1"),
        "write-only AmbiguousMatch leaked count/lines: {wo_amb_msg}"
    );

    // (b) write-only Edit out-of-bounds start_line must not leak total line count
    let wo_oob = reply_json(
        &h.hand
            .execute_for(
                &write_only,
                "Edit",
                json!({
                    "path": "dup.txt",
                    "expected_sha256": &dup_sha[..12],
                    "start_line": 9999,
                    "new_string": "x"
                }),
            )
            .await
            .unwrap(),
    );
    let wo_oob_msg = wo_oob["error"]["message"].as_str().unwrap();
    assert!(
        !wo_oob_msg.contains("10 lines"),
        "write-only Edit OOB leaked line count: {wo_oob_msg}"
    );

    // (c) write-only Edit Conflict must not leak SHA-256 oracle in recovery
    let wo_rec = wj["error"]["recovery"].as_str().unwrap();
    assert!(
        !wo_rec.contains("SHA-256 matched") && !wo_rec.contains("closest lines"),
        "write-only Edit Conflict leaked recovery oracle: {wo_rec}"
    );

    // (d) write-only Delete(preview: true) must not leak before_sha256 or removed_lines
    let wo_del_prev = reply_json(
        &h.hand
            .execute_for(
                &write_only,
                "Delete",
                json!({ "path": "dup.txt", "preview": true }),
            )
            .await
            .unwrap(),
    );
    let f0 = &wo_del_prev["files"][0];
    assert!(
        f0.get("before_sha256").is_none() || f0["before_sha256"].is_null(),
        "write-only Delete(preview) leaked before_sha256: {f0}"
    );
    assert_eq!(f0["removed_lines"].as_u64().unwrap_or(0), 0, "{f0}");

    // (e) write-only Write(Create) conflict must keep its create message (not mislabeled as Edit)
    let wo_create_err = h
        .hand
        .execute_for(
            &write_only,
            "Write",
            json!({
                "path": "dup.txt",
                "preview": true,
                "content": "new"
            }),
        )
        .await
        .err()
        .expect("Write(Create) on existing file must fail");
    assert!(
        (wo_create_err.message.contains("existing file")
            || wo_create_err.message.contains("already exists")),
        "Write(Create) conflict should not be overwritten as Edit: {}",
        wo_create_err.message
    );

    // Shared SecretCanary gate across all write-only responses & errors in this suite.
    let batch_canary = crate::tests::support::SecretCanary::new("value_10();", body.as_bytes());
    let dup_canary = crate::tests::support::SecretCanary::new("row 7", dup_lines.as_bytes());
    crate::tests::support::assert_write_only_receipt_scrubbed(&wo_reply, &[&batch_canary]);
    for val in [&wo_amb, &wo_oob, &wo_del_prev] {
        crate::tests::support::assert_write_only_json_scrubbed(val, &[&dup_canary]);
    }
    crate::tests::support::assert_write_only_json_scrubbed(
        &serde_json::to_value(&wo_create_err).unwrap(),
        &[&dup_canary],
    );
}

#[tokio::test]
async fn wave2_b_normalization_aliases_conflicts_clamps_and_did_you_mean() {
    let h = Harness::new();
    let full = h.issue("wave2-b", &["*"], vec![]);

    std::fs::create_dir_all(h.root.join("sub")).unwrap();
    let body_70 = (1..=70)
        .map(|i| format!("row_{i:02}_body"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(h.root.join("sub/lines.txt"), &body_70).unwrap();
    std::fs::write(h.root.join("sub/other.txt"), "hello world\n").unwrap();
    std::fs::write(h.root.join("sub/del.txt"), "bye\n").unwrap();
    std::fs::write(h.root.join("sub/old.txt"), "move me\n").unwrap();

    // 1. High-frequency aliases across Read, ReadMany, Glob, Grep, Shell, Edit (single & edits[]), Write, Delete, Rename.
    let r = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Read",
                json!({ "file_path": "  sub/lines.txt  ", "start_line": 3, "max_lines": 2 }),
            )
            .await
            .unwrap(),
    );
    assert!(
        r["text"].as_str().unwrap().contains("3: row_03_body"),
        "{r}"
    );
    assert!(
        r["text"].as_str().unwrap().contains("4: row_04_body"),
        "{r}"
    );

    let rd = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Read",
                json!({ "file": "sub/lines.txt", "lines": 5000, "depth": 10 }),
            )
            .await
            .unwrap(),
    );
    assert!(rd["text"].as_str().is_some(), "{rd}");

    let gl = reply_json(
        &h.hand
            .execute_for(&full, "Glob", json!({ "glob": "*.txt", "dir": "sub" }))
            .await
            .unwrap(),
    );
    assert!(gl["matches"].as_array().unwrap().len() >= 4, "{gl}");

    let gr = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Grep",
                json!({ "query": "row_35_body", "dir": "sub", "include": "*.txt", "context": 99 }),
            )
            .await
            .unwrap(),
    );
    let snip = gr["matches"][0]["snippet"].as_str().unwrap();
    assert!(
        snip.contains(" 10: row_10_body"),
        "clamped 25 lines before 35 should include L10: {snip}"
    );
    assert!(
        snip.contains(" 60: row_60_body"),
        "clamped 25 lines after 35 should include L60: {snip}"
    );
    assert!(
        !snip.contains("  9: row_09_body"),
        "context=99 must clamp to 25 (no L9): {snip}"
    );
    assert!(
        !snip.contains(" 61: row_61_body"),
        "context=99 must clamp to 25 (no L61): {snip}"
    );

    let sh = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Sh",
                json!({ "cmd": "echo alias_shell_ok", "timeout": 10_000 }),
            )
            .await
            .unwrap(),
    );
    assert!(
        sh["stdout"].as_str().unwrap().contains("alias_shell_ok"),
        "{sh}"
    );

    let other_sha = crate::files::hash(b"hello world\n");
    let ed_batch = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Edit",
                json!({
                    "file": "sub/other.txt",
                    "sha256": &other_sha[..16],
                    "edits": [{ "old_text": "hello", "new_text": "HELLO" }]
                }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(ed_batch["status"], "completed", "{ed_batch}");
    assert_eq!(
        std::fs::read_to_string(h.root.join("sub/other.txt")).unwrap(),
        "HELLO world\n"
    );

    let wr = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Write",
                json!({ "file_path": "sub/created.txt", "text": "created_via_alias\n" }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(wr["status"], "completed", "{wr}");
    assert_eq!(
        std::fs::read_to_string(h.root.join("sub/created.txt")).unwrap(),
        "created_via_alias\n"
    );

    let del_sha = crate::files::hash(b"bye\n");
    let del = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Delete",
                json!({ "file": "sub/del.txt", "sha256": &del_sha[..16] }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(del["status"], "completed", "{del}");
    assert!(!h.root.join("sub/del.txt").exists());

    // 2. Conflict rejection when canonical and alias (or two aliases) are passed together.
    for (op, args) in [
        (
            "Read",
            json!({ "path": "sub/lines.txt", "file_path": "sub/other.txt" }),
        ),
        ("Sh", json!({ "command": "echo a", "cmd": "echo b" })),
        (
            "Edit",
            json!({ "path": "sub/other.txt", "old_string": "a", "old_text": "b", "new_string": "c" }),
        ),
        (
            "Edit",
            json!({ "path": "sub/other.txt", "edits": [{ "old": "a", "old_text": "b", "new": "c" }] }),
        ),
    ] {
        let err = h.call_err(&full, op, args).await;
        assert_eq!(err.code, Code::InvalidArguments, "{op}: {err:?}");
        assert!(
            err.message.contains("Conflicting arguments"),
            "{op}: {}",
            err.message
        );
    }

    // 3. Shell `timeout` millisecond semantics + `< 100 ms` unit-disambiguation guard & upper-bound checks.
    let ambig_timeout_err = h
        .call_err(&full, "Sh", json!({ "cmd": "echo hi", "timeout": 10 }))
        .await;
    assert_eq!(ambig_timeout_err.code, Code::InvalidArguments);
    assert!(
        ambig_timeout_err.message.contains("timeout_ms")
            && ambig_timeout_err.message.contains("timeout_s"),
        "{}",
        ambig_timeout_err.message
    );

    let timeout_err = h
        .call_err(
            &full,
            "Sh",
            json!({ "cmd": "echo hi", "timeout": 90_000_000 }),
        )
        .await;
    assert_eq!(timeout_err.code, Code::InvalidArguments);
    assert!(
        timeout_err.message.contains("86400000") || timeout_err.message.contains("timeout"),
        "{}",
        timeout_err.message
    );

    let timeout_s_err = h
        .call_err(
            &full,
            "Sh",
            json!({ "cmd": "echo hi", "timeout_s": 90_000 }),
        )
        .await;
    assert_eq!(timeout_s_err.code, Code::InvalidArguments);
    assert!(
        timeout_s_err.message.contains("86400"),
        "{}",
        timeout_s_err.message
    );

    let decoded_sh = crate::operation::Operation::decode(
        "Sh",
        json!({ "cmd": "echo clamped_wait", "timeout_seconds": 30 }),
    )
    .unwrap();
    let crate::operation::Operation::Shell(sh_args) = decoded_sh else {
        panic!("expected Sh");
    };
    assert_eq!(sh_args.timeout_ms.unwrap().get(), 30_000);

    let sh_out = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Sh",
                json!({ "command": "echo clamped_wait", "timeout_s": 30 }),
            )
            .await
            .unwrap(),
    );
    assert!(
        sh_out["stdout"].as_str().unwrap().contains("clamped_wait"),
        "{sh_out}"
    );

    // 4. Unknown field `Did you mean` + full TS signature in Failure.recovery.
    let pat_err = h
        .call_err(&full, "Read", json!({ "pat": "sub/lines.txt" }))
        .await;
    assert_eq!(pat_err.code, Code::InvalidArguments);
    assert!(
        pat_err.recovery.contains("Did you mean 'path'?") && pat_err.recovery.contains("read("),
        "unexpected recovery for `pat`: {}",
        pat_err.recovery
    );

    let old_err = h
        .call_err(
            &full,
            "Edit",
            json!({ "path": "sub/other.txt", "old_strng": "HELLO", "new_string": "hi" }),
        )
        .await;
    assert_eq!(old_err.code, Code::InvalidArguments);
    assert!(
        old_err.recovery.contains("Did you mean 'old_string'?")
            && old_err.recovery.contains("edit("),
        "unexpected recovery for `old_strng`: {}",
        old_err.recovery
    );

    // `overwrite: true` (or `Overwrite: true`) is silently accepted as harmless intent while
    // strictly enforcing OCC on unread existing files (`Conflict`, never bypassing OCC).
    std::fs::write(h.root.join("sub/unread_for_overwrite.txt"), "initial\n").unwrap();
    let overwrite_occ_err = h
        .call_err(
            &full,
            "Write",
            json!({ "path": "sub/unread_for_overwrite.txt", "content": "x", "overwrite": true }),
        )
        .await;
    assert_eq!(overwrite_occ_err.code, Code::Conflict);

    // After reading `sub/unread_for_overwrite.txt`, `Write` with `Overwrite: true` succeeds.
    let _ = h
        .hand
        .execute_for(
            &full,
            "Read",
            json!({ "path": "sub/unread_for_overwrite.txt" }),
        )
        .await
        .expect("read before overwrite");
    let overwrite_ok = h
        .hand
        .execute_for(
            &full,
            "Write",
            json!({ "path": "sub/unread_for_overwrite.txt", "content": "updated_via_overwrite\n", "Overwrite": true }),
        )
        .await
        .expect("write with Overwrite: true after read");
    assert!(!overwrite_ok.execution_failed());

    // `overwrite: false` fails closed with InvalidArguments (never silently overwrites).
    let overwrite_false_err = h
        .call_err(
            &full,
            "Write",
            json!({ "path": "sub/unread_for_overwrite.txt", "content": "nope", "overwrite": false }),
        )
        .await;
    assert_eq!(overwrite_false_err.code, Code::InvalidArguments);
    assert!(
        overwrite_false_err.message.contains("overwrite: false"),
        "unexpected error for `overwrite: false`: {}",
        overwrite_false_err.message
    );

    // 5. Upper-bound clamps succeed (`limit=5000`, `depth=10`) while lower-bound illegals fail (`limit=0`, `depth=0`, `context=-1`).
    let clamped_read = h
        .hand
        .execute_for(
            &full,
            "Read",
            json!({ "path": "sub", "limit": 5000, "depth": 10 }),
        )
        .await;
    assert!(
        clamped_read.is_ok(),
        "limit=5000/depth=10 must clamp and succeed"
    );

    for (op, args) in [
        ("Read", json!({ "path": "sub/lines.txt", "limit": 0 })),
        ("Read", json!({ "path": "sub", "depth": 0 })),
        (
            "Grep",
            json!({ "pattern": "row", "path": "sub/lines.txt", "context": -1 }),
        ),
    ] {
        let err = h.call_err(&full, op, args).await;
        assert_eq!(err.code, Code::InvalidArguments, "{op}: {err:?}");
    }
}
