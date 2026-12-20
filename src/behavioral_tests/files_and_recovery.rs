use super::*;

#[tokio::test]
async fn read_raw_rel_path_and_metadata_only_contracts() {
    let h = Harness::new();
    let work = h.root.join("proj");
    std::fs::create_dir_all(work.join("sub/nested")).unwrap();
    let json_body = "{\"name\":\"reach\",\"items\":[1,2,3]}\n{\"second\":true}\n";
    std::fs::write(work.join("sub/nested/data.json"), json_body).unwrap();
    std::fs::write(work.join("lines.txt"), "l1\nl2\nl3\nl4\nl5\n").unwrap();
    std::fs::write(work.join("long.txt"), format!("{}\n", "x".repeat(2500))).unwrap();
    std::fs::write(h.root.join("sibling.txt"), "outside-cwd\n").unwrap();

    // 20 x ~5 KiB files exceed the 48 KiB single-batch text budget.
    let batch_dir = work.join("batch");
    std::fs::create_dir_all(&batch_dir).unwrap();
    let mut batch_paths = Vec::new();
    for i in 0..20 {
        let rel = format!("batch/f{i:02}.txt");
        let body = format!("{}\n", "a".repeat(500)).repeat(10);
        std::fs::write(work.join(&rel), body).unwrap();
        batch_paths.push(rel);
    }

    let p = h.issue("reader", &["read"], vec![h.root.clone()]);

    // 1. Default numbered vs raw: true (forward, JSON.parse, offset/limit, tail, >2000-char line).
    let numbered = reply_json(
        &h.hand
            .execute_for(&p, "Read", json!({ "cwd": work, "path": "lines.txt" }))
            .await
            .unwrap(),
    );
    let nf = &numbered;
    assert_eq!(nf["path"], "lines.txt");
    assert!(nf.get("rel_path").is_none());
    assert!(nf["text"].as_str().unwrap().starts_with("1: l1\n2: l2"));

    let raw_slice = reply_json(
        &h.hand
            .execute_for(
                &p,
                "Read",
                json!({ "cwd": work, "path": "lines.txt", "raw": true, "offset": 2, "limit": 2 }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(raw_slice["text"].as_str().unwrap().trim_end(), "l2\nl3");

    let raw_tail = reply_json(
        &h.hand
            .execute_for(
                &p,
                "Read",
                json!({ "cwd": work, "path": "lines.txt", "raw": true, "tail": true, "limit": 2 }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(raw_tail["text"].as_str().unwrap().trim_end(), "l4\nl5");

    let raw_json = reply_json(
        &h.hand
            .execute_for(
                &p,
                "Read",
                json!({ "cwd": work, "path": if cfg!(windows) { "sub\\nested\\data.json" } else { "sub/nested/data.json" }, "raw": true, "limit": 1 }),
            )
            .await
            .unwrap(),
    );
    let jf = &raw_json;
    assert_eq!(jf["path"], "sub/nested/data.json");
    let parsed: Value = serde_json::from_str(jf["text"].as_str().unwrap().trim()).unwrap();
    assert_eq!(parsed["name"], "reach");
    assert_eq!(parsed["items"], json!([1, 2, 3]));
    let sha1 = jf["sha256"].as_str().unwrap().to_owned();

    let raw_long = reply_json(
        &h.hand
            .execute_for(
                &p,
                "Read",
                json!({ "cwd": work, "path": "long.txt", "raw": true }),
            )
            .await
            .unwrap(),
    );
    let lf = &raw_long;
    assert_eq!(lf["long_lines_truncated"], true);
    assert!(!lf["text"].as_str().unwrap().starts_with("1: "));
    assert!(lf["text"].as_str().unwrap().chars().count() < 2500);

    // 2. rel_path on Directory ("." for cwd), Metadata, Unchanged, Diff, Error, and omitted outside cwd.
    let dir_res = reply_json(
        &h.hand
            .execute_for(&p, "Read", json!({ "cwd": work, "path": "." }))
            .await
            .unwrap(),
    );
    assert_eq!(dir_res["path"], ".");

    let meta_res = reply_json(
        &h.hand
            .execute_for(
                &p,
                "Read",
                json!({ "cwd": work, "path": "sub/nested/data.json", "metadata_only": true }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(meta_res["metadata_only"], true);
    assert_eq!(meta_res["path"], "sub/nested/data.json");

    let unch_res = reply_json(
        &h.hand
            .execute_for(
                &p,
                "Read",
                json!({ "cwd": work, "path": "sub/nested/data.json", "since_sha256": sha1 }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(unch_res["unchanged"], true);
    assert_eq!(unch_res["path"], "sub/nested/data.json");

    // Mutate a 20-line cached file so unified diff is shorter than full text -> Diff carries rel_path.
    let mut notes_lines: Vec<String> = (1..=20)
        .map(|i| format!("note-line-{i:02}: steady content for diff check"))
        .collect();
    std::fs::write(
        work.join("sub/nested/notes.txt"),
        format!("{}\n", notes_lines.join("\n")),
    )
    .unwrap();
    let notes_init = reply_json(
        &h.hand
            .execute_for(
                &p,
                "Read",
                json!({ "cwd": work, "path": "sub/nested/notes.txt" }),
            )
            .await
            .unwrap(),
    );
    let notes_sha = notes_init["sha256"].as_str().unwrap().to_owned();
    notes_lines[0] = "note-line-01: UPDATED content".into();
    std::fs::write(
        work.join("sub/nested/notes.txt"),
        format!("{}\n", notes_lines.join("\n")),
    )
    .unwrap();
    let diff_res = reply_json(
        &h.hand
            .execute_for(
                &p,
                "Read",
                json!({ "cwd": work, "path": "sub/nested/notes.txt", "since_sha256": notes_sha }),
            )
            .await
            .unwrap(),
    );
    assert!(diff_res["diff"].is_string(), "{diff_res}");
    assert_eq!(diff_res["path"], "sub/nested/notes.txt");

    let err_res = h
        .call_err(
            &p,
            "Read",
            json!({ "cwd": work, "path": "sub/missing.txt" }),
        )
        .await;
    assert_eq!(err_res.code, Code::NotFound);

    let sib_res = reply_json(
        &h.hand
            .execute_for(&p, "Read", json!({ "cwd": work, "path": "../sibling.txt" }))
            .await
            .unwrap(),
    );
    assert!(
        sib_res.get("rel_path").is_none(),
        "rel_path must be omitted: {sib_res}"
    );

    // 3. Batch metadata_only bypasses the 48 KiB text cap; normal read reports capacity_exceeded.
    let meta_batch = reply_json(
        &h.hand
            .execute_for(
                &p,
                "ReadMany",
                json!({ "cwd": work, "paths": batch_paths, "metadata_only": true }),
            )
            .await
            .unwrap(),
    );
    let mfiles = meta_batch["files"].as_array().unwrap();
    assert_eq!(mfiles.len(), 20);
    for (i, entry) in mfiles.iter().enumerate() {
        assert_eq!(entry["metadata_only"], true);
        assert_eq!(entry["sha256"].as_str().unwrap().len(), 16);
        assert!(entry.get("text").is_none());
        assert_eq!(entry["path"], format!("batch/f{i:02}.txt"));
    }

    let full_batch = reply_json(
        &h.hand
            .execute_for(&p, "ReadMany", json!({ "cwd": work, "paths": batch_paths }))
            .await
            .unwrap(),
    );
    let cap_err = full_batch["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f.get("error").is_some())
        .expect("expected budget overflow entry");
    assert_eq!(cap_err["error"]["code"], "capacity_exceeded");
    assert!(
        cap_err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("sha256="),
        "expected cached sha256 in overflow error: {cap_err}"
    );
    assert!(
        cap_err["error"]["recovery"]
            .as_str()
            .unwrap()
            .contains("metadata_only: true")
    );
    // Overflow entry cached its lightweight SHA-256 so a follow-up Edit without expected_sha256 succeeds.
    let rw = h.issue("batch-editor", &["read", "write"], vec![h.root.clone()]);
    let rw_batch = reply_json(
        &h.hand
            .execute_for(
                &rw,
                "ReadMany",
                json!({ "cwd": work, "paths": batch_paths }),
            )
            .await
            .unwrap(),
    );
    let rw_overflow = rw_batch["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f.get("error").is_some())
        .expect("expected budget overflow entry for rw");
    let overflow_path = rw_overflow["path"].as_str().unwrap();
    let edit_after_overflow = reply_json(
        &h.hand
            .execute_for(
                &rw,
                "Edit",
                json!({
                    "cwd": work,
                    "path": overflow_path,
                    "start_line": 1,
                    "end_line": 1,
                    "new_string": "edited"
                }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(edit_after_overflow["outcome"], "applied");

    // 4. NotFound includes resolved path and cwd for quick diagnosis.
    let nf = h
        .call_err(
            &p,
            "Read",
            json!({ "cwd": work, "path": "no/such/file.rs" }),
        )
        .await;
    assert_eq!(nf.code, Code::NotFound);
    let nf_norm = nf.message.replace('\\', "/");
    assert!(
        nf_norm.contains("no/such/file.rs") && nf_norm.contains("cwd="),
        "expected resolved path and cwd in NotFound: {}",
        nf.message
    );
}

#[tokio::test]
async fn delete_rename_empty_dir_and_recover_contracts() {
    let h = Harness::new();
    let p = h.issue("writer", &["read", "write", "tasks"], vec![h.root.clone()]);

    let bom_crlf = b"\xEF\xBB\xBFalpha\r\nbeta\r\n";
    let target = h.root.join("doc.txt");
    std::fs::write(&target, bom_crlf).unwrap();
    std::fs::write(h.root.join("bin.dat"), b"abc\x00def").unwrap();
    std::fs::write(h.root.join("taken.txt"), "occupied\n").unwrap();
    std::fs::create_dir_all(h.root.join("nonempty")).unwrap();
    std::fs::write(h.root.join("nonempty/keep.txt"), "stay\n").unwrap();
    std::fs::create_dir_all(h.root.join("empty_sub")).unwrap();
    std::fs::create_dir_all(h.root.join("taken_dir")).unwrap();

    let read_doc = reply_json(
        &h.hand
            .execute_for(
                &p,
                "Read",
                json!({ "path": "doc.txt", "metadata_only": true }),
            )
            .await
            .unwrap(),
    );
    let sha = read_doc["sha256"].as_str().unwrap().to_owned();

    // 1. File Delete guards & preview.
    let del_prev = h
        .hand
        .execute_for(&p, "Delete", json!({ "path": "doc.txt", "preview": true }))
        .await
        .unwrap();
    assert!(format::reply(&del_prev).starts_with("[Preview ok]"));
    assert!(target.exists());

    assert_eq!(
        h.call_err(
            &p,
            "Delete",
            json!({ "path": "doc.txt", "expected_sha256": "000000000000" })
        )
        .await
        .code,
        Code::Conflict
    );
    assert_eq!(
        h.call_err(&p, "Delete", json!({ "path": "missing.txt" }))
            .await
            .code,
        Code::NotFound
    );
    assert_eq!(
        h.call_err(&p, "Delete", json!({ "path": "empty_sub" }))
            .await
            .code,
        Code::InvalidArguments
    );
    assert_eq!(
        h.call_err(&p, "Delete", json!({ "path": "bin.dat" }))
            .await
            .code,
        Code::UnsupportedEncoding
    );

    // Delete with 12-char SHA-256 prefix, then Recover inspect + restore exact CRLF+BOM bytes.
    let del_ok = reply_json(
        &h.hand
            .execute_for(
                &p,
                "Delete",
                json!({ "path": "doc.txt", "expected_sha256": &sha[..12] }),
            )
            .await
            .unwrap(),
    );
    assert!(!target.exists());
    assert_eq!(del_ok["recovery_available"], true);
    let del_task_id = del_ok["task_id"].as_str().unwrap().to_owned();

    let insp = reply_json(
        &h.hand
            .execute_for(&p, "Recover", json!({ "source_task_id": del_task_id }))
            .await
            .unwrap(),
    );
    let abs_doc = insp["files"][0]["path"].as_str().unwrap().to_owned();
    h.hand
        .execute_for(
            &p,
            "Recover",
            json!({
                "source_task_id": del_task_id,
                "recovery": { "action": "restore", "versions": { abs_doc: { "state": "absent" } } }
            }),
        )
        .await
        .unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), bom_crlf);

    // 2. Delete(empty_dir: true) guards, formatting, and removal.
    assert_eq!(
        h.call_err(
            &p,
            "Delete",
            json!({ "path": "empty_sub", "empty_dir": true, "expected_sha256": &sha }),
        )
        .await
        .code,
        Code::InvalidArguments
    );
    assert_eq!(
        h.call_err(
            &p,
            "Delete",
            json!({ "path": "doc.txt", "empty_dir": true })
        )
        .await
        .code,
        Code::InvalidArguments
    );
    assert_eq!(
        h.call_err(
            &p,
            "Delete",
            json!({ "path": "nonempty", "empty_dir": true })
        )
        .await
        .code,
        Code::Conflict
    );
    assert_eq!(
        h.call_err(&p, "Delete", json!({ "path": ".", "empty_dir": true }))
            .await
            .code,
        Code::PermissionDenied
    );
    assert_eq!(
        h.call_err(
            &p,
            "Delete",
            json!({ "path": "no_such_dir", "empty_dir": true })
        )
        .await
        .code,
        Code::NotFound
    );

    let ed_prev = h
        .hand
        .execute_for(
            &p,
            "Delete",
            json!({ "path": "empty_sub", "empty_dir": true, "preview": true }),
        )
        .await
        .unwrap();
    assert!(
        format::reply(&ed_prev).starts_with("[Preview ok]"),
        "{}",
        format::reply(&ed_prev)
    );
    assert!(h.root.join("empty_sub").is_dir());

    let ed_ok = h
        .hand
        .execute_for(
            &p,
            "Delete",
            json!({ "path": "empty_sub", "empty_dir": true, "preview": false }),
        )
        .await
        .unwrap();
    let ed_text = format::reply(&ed_ok);
    assert!(ed_text.starts_with("[ok]"), "{ed_text}");
    assert!(!ed_text.starts_with("[Preview"), "{ed_text}");
    assert!(!h.root.join("empty_sub").exists());

    assert_eq!(
        h.call_err(
            &p,
            "Delete",
            json!({ "path": "empty_sub", "empty_dir": true })
        )
        .await
        .code,
        Code::NotFound
    );

    // 3. Symlink & (on Windows) directory junction refusal.
    let link_file = h.root.join("doc-link.txt");
    if try_create_symlink_file(&target, &link_file) {
        let e1 = h
            .call_err(&p, "Delete", json!({ "path": "doc-link.txt" }))
            .await;
        assert!(
            matches!(e1.code, Code::PermissionDenied | Code::InvalidArguments),
            "{e1:?}"
        );
        let e2 = h
            .call_err(
                &p,
                "Rename",
                json!({ "from": "doc-link.txt", "to": "moved-link.txt" }),
            )
            .await;
        assert!(
            matches!(e2.code, Code::PermissionDenied | Code::InvalidArguments),
            "{e2:?}"
        );
        assert!(target.exists());
    }
    let real_empty = h.root.join("real_empty");
    std::fs::create_dir_all(&real_empty).unwrap();
    let link_dir = h.root.join("dir-link");
    if try_create_symlink_dir(&real_empty, &link_dir) {
        let link_candidates: &[&str] = if cfg!(windows) {
            &["dir-link", "dir-link/", "dir-link\\", "dir-link/."]
        } else {
            &["dir-link", "dir-link/", "dir-link/."]
        };
        for candidate in link_candidates {
            assert_eq!(
                h.call_err(
                    &p,
                    "Delete",
                    json!({ "path": candidate, "empty_dir": true })
                )
                .await
                .code,
                Code::PermissionDenied,
                "symlink candidate {candidate:?} must be refused"
            );
        }
        assert!(real_empty.is_dir());
        assert!(std::fs::symlink_metadata(&link_dir).is_ok());
    }
    #[cfg(windows)]
    {
        let junction = h.root.join("dir-junction");
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                junction.to_str().unwrap(),
                real_empty.to_str().unwrap(),
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if matches!(status, Ok(s) if s.success()) {
            for candidate in [
                "dir-junction",
                "dir-junction/",
                "dir-junction\\",
                "dir-junction\\.",
                "dir-junction/./",
            ] {
                assert_eq!(
                    h.call_err(
                        &p,
                        "Delete",
                        json!({ "path": candidate, "empty_dir": true })
                    )
                    .await
                    .code,
                    Code::PermissionDenied,
                    "junction candidate {candidate:?} must be refused"
                );
            }
            assert!(real_empty.is_dir());
            assert!(junction.exists());
        }
    }

    // 4. Rename guards, preview, auto-mkdir, CRLF+BOM preservation, and Recover back.
    for (bad, expected) in [
        (
            json!({ "from": "doc.txt", "to": "taken.txt" }),
            Code::Conflict,
        ),
        (
            json!({ "from": "doc.txt", "to": "taken_dir" }),
            Code::Conflict,
        ),
        (
            json!({ "from": "doc.txt", "to": "./doc.txt" }),
            Code::InvalidArguments,
        ),
        (
            json!({ "from": "doc.txt", "to": "new.txt", "expected_sha256": "000000000000" }),
            Code::Conflict,
        ),
        (
            json!({ "from": "nonempty", "to": "nonempty2" }),
            Code::InvalidArguments,
        ),
    ] {
        let err = h.call_err(&p, "Rename", bad.clone()).await;
        assert_eq!(err.code, expected, "Rename {bad}: {err:?}");
    }

    let rn_prev = h
        .hand
        .execute_for(
            &p,
            "Rename",
            json!({ "from": "doc.txt", "to": "deep/nested/moved.txt", "preview": true }),
        )
        .await
        .unwrap();
    assert!(format::reply(&rn_prev).starts_with("[Preview ok]"));
    assert!(target.exists());
    assert!(!h.root.join("deep/nested/moved.txt").exists());

    let rn_ok = reply_json(
        &h.hand
            .execute_for(
                &p,
                "Rename",
                json!({
                    "from": "doc.txt",
                    "to": "deep/nested/moved.txt",
                    "expected_sha256": &sha[..12]
                }),
            )
            .await
            .unwrap(),
    );
    let moved = h.root.join("deep/nested/moved.txt");
    assert!(!target.exists());
    assert_eq!(std::fs::read(&moved).unwrap(), bom_crlf);
    assert_eq!(rn_ok["files"][0]["sha256"], sha);

    let rn_task_id = rn_ok["task_id"].as_str().unwrap().to_owned();
    let rn_insp = reply_json(
        &h.hand
            .execute_for(&p, "Recover", json!({ "source_task_id": rn_task_id }))
            .await
            .unwrap(),
    );
    let mut versions = serde_json::Map::new();
    for f in rn_insp["files"].as_array().unwrap() {
        let fpath = f["path"].as_str().unwrap().to_owned();
        versions.insert(fpath, f["current"].clone());
    }
    let rn_restored = reply_json(
        &h.hand
            .execute_for(
                &p,
                "Recover",
                json!({
                    "source_task_id": rn_task_id,
                    "recovery": { "action": "restore", "versions": versions }
                }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(rn_restored["status"], "completed", "{rn_restored}");
    assert_eq!(std::fs::read(&target).unwrap(), bom_crlf);
    assert!(!moved.exists());
}
