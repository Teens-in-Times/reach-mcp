//! Black-box behavioral / characterization tests locking down Reach's public contracts
//! across `Read`, `Delete`/`Rename`/`Recover`, Code Mode (`cwd`, `inputs`, `INPUTS` Proxy,
//! live root revocation, `Tasks.limit`), authorization/root boundaries, and schema invariants.
//!
//! Lives in `src/` (rather than `tests/`) purely to avoid linking an extra multi-hundred-MB
//! `rusty_v8` integration-test binary; every test exercises only public APIs.

use crate::{
    Config, ShellKind,
    auth::{Principal, Store},
    catalog,
    code_mode::{CellStatus, ExecArgs, InputEntry, OutputItem, WaitArgs, schema},
    engine::Hand,
    error::Code,
    format,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

struct Harness {
    dir: TempDir,
    root: PathBuf,
    auth_file: PathBuf,
    hand: Hand,
}

impl Harness {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("workspace");
        std::fs::create_dir_all(&root).expect("create workspace");
        let auth_file = dir.path().join("auth.json");
        Store::default().save(&auth_file).expect("save empty auth");
        let cfg = Config {
            listen: "127.0.0.1:42373".parse().unwrap(),
            auth_file: auth_file.clone(),
            default_cwd: root.clone(),
            state_dir: dir.path().join("state"),
            ssh: None,
            requests_per_minute: 240,
            admin: None,
            protected_paths: vec![],
            shell: ShellKind::Auto,
            exec_limits: Default::default(),
            durability: Default::default(),
            js_engine: Default::default(),
            default_max_output_tokens: None,
            mode: Default::default(),
            host_label: None,
        };
        let hand = Hand::open(cfg).expect("open hand");
        Self {
            dir,
            root,
            auth_file,
            hand,
        }
    }

    fn issue(&self, id: &str, scopes: &[&str], roots: Vec<PathBuf>) -> Principal {
        let mut store = Store::load(&self.auth_file).expect("load auth");
        let (cred_id, _) = store
            .issue(
                id,
                id,
                scopes.iter().map(|s| (*s).into()).collect(),
                Some(3600),
            )
            .expect("issue credential");
        let path_mode = if roots.is_empty() {
            crate::auth::PathMode::All
        } else {
            crate::auth::PathMode::Allow
        };
        if let Some(cred) = store.credentials.get_mut(&cred_id) {
            cred.path_mode = Some(path_mode);
            cred.roots = roots.clone();
        }
        store.save(&self.auth_file).expect("save auth");
        Principal {
            credential_id: cred_id,
            id: id.into(),
            scopes: scopes.iter().map(|s| (*s).into()).collect(),
            path_mode,
            roots,
            denied_paths: vec![],
            prompt_mode: None,
            request_prompt_mode: None,
        }
    }

    fn set_roots(&self, cred_id: &str, roots: Vec<PathBuf>) {
        let mut store = Store::load(&self.auth_file).expect("load auth");
        let cred = store
            .credentials
            .get_mut(cred_id)
            .expect("credential exists");
        cred.path_mode = Some(if roots.is_empty() {
            crate::auth::PathMode::All
        } else {
            crate::auth::PathMode::Allow
        });
        cred.roots = roots;
        store.save(&self.auth_file).expect("save auth");
    }

    async fn call_err(&self, p: &Principal, op: &str, args: Value) -> crate::error::Failure {
        match self.hand.execute_for(p, op, args).await {
            Err(e) => e,
            Ok(r) => {
                let v = reply_json(&r);
                if v.get("status").and_then(Value::as_str) == Some("failed")
                    && let Some(err) = v.get("error")
                {
                    return serde_json::from_value(err.clone()).expect("deserialize task failure");
                }
                panic!("expected {op} to fail, got: {}", format::reply(&r));
            }
        }
    }

    async fn exec_json(&self, p: &Principal, read_only: bool, args: ExecArgs) -> Value {
        let out = self
            .hand
            .code_mode
            .execute(self.hand.clone(), p.clone(), read_only, args)
            .await
            .expect("execute succeeded");
        assert_eq!(out.status, CellStatus::Completed, "cell output: {out:?}");
        let text = out
            .items
            .iter()
            .filter_map(|item| match item {
                OutputItem::Text { text } => Some(text.as_str()),
                OutputItem::Image { .. } => None,
            })
            .collect::<String>();
        serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("expected JSON text, err={e}, raw={text:?}"))
    }
}

fn reply_json(reply: &crate::operation::Reply) -> Value {
    serde_json::to_value(reply).expect("serialize reply")
}

fn try_create_symlink_file(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    let res = std::os::windows::fs::symlink_file(target, link);
    #[cfg(unix)]
    let res = std::os::unix::fs::symlink(target, link);
    match res {
        Ok(()) => true,
        Err(e)
            if e.kind() == std::io::ErrorKind::PermissionDenied
                || e.raw_os_error() == Some(1314) =>
        {
            false
        }
        Err(e) => panic!("unexpected symlink_file error: {e}"),
    }
}

fn try_create_symlink_dir(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    let res = std::os::windows::fs::symlink_dir(target, link);
    #[cfg(unix)]
    let res = std::os::unix::fs::symlink(target, link);
    match res {
        Ok(()) => true,
        Err(e)
            if e.kind() == std::io::ErrorKind::PermissionDenied
                || e.raw_os_error() == Some(1314) =>
        {
            false
        }
        Err(e) => panic!("unexpected symlink_dir error: {e}"),
    }
}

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
        cap_err["error"]["recovery"]
            .as_str()
            .unwrap()
            .contains("metadata_only: true")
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

#[tokio::test]
async fn code_mode_cwd_isolation_inputs_proxy_and_tasks_limit_contracts() {
    let h = Harness::new();
    let dir_a = h.root.join("a");
    let dir_b = h.root.join("b");
    let dir_keep = h.root.join("keep_root_longer");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::create_dir_all(&dir_keep).unwrap();
    std::fs::write(dir_a.join("who.txt"), "from-a\n").unwrap();
    std::fs::write(dir_b.join("who.txt"), "from-b\n").unwrap();

    let p = h.issue("coder", &["read", "tasks"], vec![h.root.clone()]);

    // 1. Concurrent Exec cells with different cwds stay isolated; per-call cwd override works.
    let (res_a, res_b) = tokio::join!(
        h.exec_json(
            &p,
            true,
            ExecArgs {
                cwd: Some(PathBuf::from("a")),
                code: r#"
                    await new Promise(r => setTimeout(r, 30));
                    const own = await tools.read({ path: "who.txt", raw: true });
                    const over = await tools.read({ cwd: "../b", path: "who.txt", raw: true });
                    text(JSON.stringify({ own: own.text.trim(), over: over.text.trim() }));
                "#
                .into(),
                ..Default::default()
            }
        ),
        h.exec_json(
            &p,
            true,
            ExecArgs {
                cwd: Some(PathBuf::from("b")),
                code: r#"
                    const own = await tools.read({ path: "who.txt", raw: true });
                    text(JSON.stringify({ own: own.text.trim() }));
                "#
                .into(),
                ..Default::default()
            }
        ),
    );
    assert_eq!(res_a["own"], "from-a");
    assert_eq!(res_a["over"], "from-b");
    assert_eq!(res_b["own"], "from-b");

    // 2. Nonexistent cwd fails upfront without leaking active_count().
    let bad_cwd = h
        .hand
        .code_mode
        .execute(
            h.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                cwd: Some(PathBuf::from("missing-dir")),
                code: "text(1);".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(bad_cwd.code, Code::InvalidArguments);
    assert_eq!(h.hand.code_mode.active_count(), 0);

    // 3. Live principal.roots revocation blocks subsequent nested calls inside cell cwd.
    let p_live = h.issue("live", &["read"], vec![dir_a.clone(), dir_keep.clone()]);
    let keep_json = serde_json::to_string(dir_keep.to_str().unwrap()).unwrap();
    let yielded = h
        .hand
        .code_mode
        .execute(
            h.hand.clone(),
            p_live.clone(),
            true,
            ExecArgs {
                cwd: Some(dir_a.clone()),
                code: format!(
                    r#"
                    const keep = {keep_json};
                    const before = await tools.read({{ path: "who.txt", raw: true }});
                    yield_control();
                    let flagSeen = false;
                    for (let i = 0; i < 300; i++) {{
                        try {{
                            await tools.read({{ cwd: keep, path: "go.flag", raw: true }});
                            flagSeen = true; break;
                        }} catch (_) {{}}
                        await new Promise(r => setTimeout(r, 20));
                    }}
                    let afterReadCode = null;
                    let afterReadHasText = false;
                    try {{
                        const after = await tools.read({{ path: "who.txt", raw: true }});
                        afterReadCode = after.error && after.error.code;
                        afterReadHasText = after.text !== undefined;
                    }} catch (e) {{
                        afterReadCode = (e && e.code) ? e.code : ("threw:" + String(e));
                    }}
                    let afterGlobErr = null;
                    try {{
                        await tools.glob({{ pattern: "*.txt" }});
                    }} catch (e) {{
                        afterGlobErr = String(e);
                    }}
                    text(JSON.stringify({{ before: before.text.trim(), flagSeen, afterReadCode, afterReadHasText, afterGlobErr }}));
                    "#
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(yielded.status, CellStatus::Yielded, "{yielded:?}");
    // Revoke dir_a (also changes auth.json byte length so CachedStore immediately reloads).
    h.set_roots(&p_live.credential_id, vec![dir_keep.clone()]);
    std::fs::write(dir_keep.join("go.flag"), "1").unwrap();
    let waited = h
        .hand
        .code_mode
        .wait(
            &p_live,
            WaitArgs {
                cell_id: yielded.cell_id,
                yield_time_ms: Some(5000),
                max_output_tokens: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(waited.status, CellStatus::Completed, "{waited:?}");
    let live_text = match &waited.items[0] {
        OutputItem::Text { text } => text.as_str(),
        other => panic!("unexpected item: {other:?}"),
    };
    let live_val: Value = serde_json::from_str(live_text).unwrap();
    assert_eq!(live_val["before"], "from-a");
    assert_eq!(
        live_val["flagSeen"], true,
        "timed out waiting for go.flag: {live_val}"
    );
    assert_eq!(live_val["afterReadCode"], "permission_denied", "{live_val}");
    assert_eq!(live_val["afterReadHasText"], false, "{live_val}");
    assert!(
        live_val["afterGlobErr"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "expected glob after root revocation to fail: {live_val}"
    );

    // 4. inputs array keys, null-prototype Proxy handler, ReferenceError, JSON.stringify, await.
    let entries = vec![
        (".env.local", "K=V"),
        ("v1.compat.js", "export default 1;"),
        ("src/app.py", "print('hi')"),
        ("guides/01-快速开始.md", "# 你好"),
        ("__proto__", "safe-proto"),
        ("then", "not-a-thenable"),
    ]
    .into_iter()
    .map(|(k, v)| InputEntry {
        key: k.into(),
        value: v.into(),
    })
    .collect();
    let proxy_res = h
        .exec_json(
            &p,
            true,
            ExecArgs {
                inputs: entries,
                code: r#"
                    const origHas = Object.prototype.has;
                    Object.prototype.has = () => true;
                    try {
                        const spoofed = "nonexistent_key" in INPUTS;
                        const hasEnv = ".env.local" in INPUTS;
                        let missMsg = "";
                        try { void INPUTS["does_not_exist"]; } catch (e) { missMsg = `${e.name}: ${e.message}`; }
                        const awaited = await Promise.resolve(INPUTS);
                        const jsonRoundtrip = JSON.parse(JSON.stringify(INPUTS));
                        text(JSON.stringify({
                            spoofed,
                            hasEnv,
                            proto: INPUTS["__proto__"],
                            zh: INPUTS["guides/01-快速开始.md"],
                            thenVal: INPUTS["then"],
                            awaitedSame: awaited === INPUTS,
                            jsonKeys: Object.keys(jsonRoundtrip).sort(),
                            missMsg,
                        }));
                    } finally {
                        if (origHas === undefined) delete Object.prototype.has;
                        else Object.prototype.has = origHas;
                    }
                "#
                .into(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(proxy_res["spoofed"], false, "{proxy_res}");
    assert_eq!(proxy_res["hasEnv"], true);
    assert_eq!(proxy_res["proto"], "safe-proto");
    assert_eq!(proxy_res["zh"], "# 你好");
    assert_eq!(proxy_res["thenVal"], "not-a-thenable");
    assert_eq!(proxy_res["awaitedSame"], true);
    let miss_msg = proxy_res["missMsg"].as_str().unwrap();
    assert!(miss_msg.starts_with("ReferenceError:"), "{miss_msg}");
    assert!(miss_msg.contains(".env.local"), "{miss_msg}");
    assert!(miss_msg.contains("src/app.py"), "{miss_msg}");
    assert_eq!(proxy_res["jsonKeys"].as_array().unwrap().len(), 6);

    // Empty inputs missing key lists `(none)`.
    let empty_miss = h
        .exec_json(
            &p,
            true,
            ExecArgs {
                code: r#"
                    try { void INPUTS.nope; } catch (e) { text(JSON.stringify({ msg: `${e.name}: ${e.message}` })); }
                "#
                .into(),
                ..Default::default()
            },
        )
        .await;
    assert!(
        empty_miss["msg"].as_str().unwrap().contains("(none)"),
        "{empty_miss}"
    );

    // Duplicate input keys rejected upfront with InvalidArguments.
    let dup = h
        .hand
        .code_mode
        .execute(
            h.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                inputs: vec![
                    InputEntry {
                        key: "a.txt".into(),
                        value: "1".into(),
                    },
                    InputEntry {
                        key: "a.txt".into(),
                        value: "2".into(),
                    },
                ],
                code: "text(1);".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(dup.code, Code::InvalidArguments);

    // 5. Tasks.limit accepts 1 and 200, rejects 0 and 201.
    assert!(
        h.hand
            .execute_for(&p, "Tasks", json!({ "limit": 1 }))
            .await
            .is_ok()
    );
    assert!(
        h.hand
            .execute_for(&p, "Tasks", json!({ "limit": 200 }))
            .await
            .is_ok()
    );
    assert_eq!(
        h.call_err(&p, "Tasks", json!({ "limit": 0 })).await.code,
        Code::InvalidArguments
    );
    assert_eq!(
        h.call_err(&p, "Tasks", json!({ "limit": 201 })).await.code,
        Code::InvalidArguments
    );
}

#[tokio::test]
async fn authorization_roots_and_recovery_ownership_contracts() {
    let h = Harness::new();
    let secret = h.dir.path().join("secret.txt");
    std::fs::write(&secret, "top-secret\n").unwrap();
    let outside_dir = h.dir.path().join("outside_empty");
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::write(h.root.join("inside.txt"), "hello\n").unwrap();

    let ro = h.issue("ro", &["read"], vec![h.root.clone()]);
    let alice = h.issue("alice", &["read", "write", "tasks"], vec![h.root.clone()]);
    let bob = h.issue("bob", &["read", "write", "tasks"], vec![h.root.clone()]);

    // 1. Read-only principal denied on all mutating/exec operations.
    let denied_calls = [
        (
            "Write",
            json!({ "path": "x.txt", "mode": "create", "content": "x" }),
        ),
        (
            "Edit",
            json!({ "path": "inside.txt", "old_string": "hello", "new_string": "bye", "expected_sha256": "000000000000" }),
        ),
        (
            "ApplyPatch",
            json!({ "patch": "*** Begin Patch\n*** End Patch\n" }),
        ),
        ("Delete", json!({ "path": "inside.txt" })),
        ("Delete", json!({ "path": "sub", "empty_dir": true })),
        ("Rename", json!({ "from": "inside.txt", "to": "other.txt" })),
        (
            "Recover",
            json!({ "source_task_id": "00000000-0000-0000-0000-000000000000" }),
        ),
        ("Shell", json!({ "command": "echo hi" })),
    ];
    for (op, args) in denied_calls {
        let err = h.call_err(&ro, op, args).await;
        assert_eq!(err.code, Code::PermissionDenied, "{op}: {err:?}");
    }

    // 2. Principal A cannot inspect or restore Principal B's Write/Delete task.
    let bob_write = reply_json(
        &h.hand
            .execute_for(
                &bob,
                "Write",
                json!({ "path": "bob.txt", "mode": "create", "content": "bob\n" }),
            )
            .await
            .unwrap(),
    );
    let bob_w_id = bob_write["task_id"].as_str().unwrap().to_owned();
    let bob_del = reply_json(
        &h.hand
            .execute_for(&bob, "Delete", json!({ "path": "bob.txt" }))
            .await
            .unwrap(),
    );
    let bob_d_id = bob_del["task_id"].as_str().unwrap().to_owned();

    for tid in [&bob_w_id, &bob_d_id] {
        assert_eq!(
            h.call_err(&alice, "Recover", json!({ "source_task_id": tid }))
                .await
                .code,
            Code::NotFound
        );
        assert_eq!(
            h.call_err(
                &alice,
                "Recover",
                json!({
                    "source_task_id": tid,
                    "recovery": { "action": "restore", "versions": {} }
                }),
            )
            .await
            .code,
            Code::NotFound
        );
    }

    // 3. Traversal outside granted root denied across Read, Write, Delete, Delete(empty_dir), Rename, Glob, Grep.
    let read_sec = h
        .call_err(&alice, "Read", json!({ "path": "../secret.txt" }))
        .await;
    assert_eq!(read_sec.code, Code::PermissionDenied);

    for (op, args) in [
        (
            "Write",
            json!({ "path": "../escape.txt", "mode": "create", "content": "x" }),
        ),
        ("Delete", json!({ "path": "../secret.txt" })),
        (
            "Delete",
            json!({ "path": "../outside_empty", "empty_dir": true }),
        ),
        (
            "Rename",
            json!({ "from": "../secret.txt", "to": "stolen.txt" }),
        ),
        (
            "Rename",
            json!({ "from": "inside.txt", "to": "../escaped.txt" }),
        ),
        ("Glob", json!({ "cwd": "..", "pattern": "*.txt" })),
        ("Grep", json!({ "cwd": "..", "pattern": "top-secret" })),
    ] {
        let err = h.call_err(&alice, op, args).await;
        assert_eq!(err.code, Code::PermissionDenied, "{op}: {err:?}");
    }
    assert!(secret.exists());
    assert!(outside_dir.exists());
    assert!(h.root.join("inside.txt").exists());
}

#[tokio::test]
async fn schema_and_chained_sha_invariants() {
    let h = Harness::new();
    let full = h.issue(
        "full",
        &["read", "write", "exec", "tasks"],
        vec![h.root.clone()],
    );

    // 1. All primitive operations have typed (non-Promise<any>) TS return signatures.
    let specs = schema::build_specs(&catalog::tools());
    assert!(!specs.is_empty());
    for s in &specs {
        assert!(
            !s.ts_signature.contains("Promise<any>"),
            "op {} regressed to Promise<any>: {}",
            s.op_name,
            s.ts_signature
        );
    }
    let read_spec = specs.iter().find(|s| s.op_name == "Read").unwrap();
    assert!(
        read_spec.ts_signature.contains("ReadOpts")
            && read_spec.ts_signature.contains("Promise<FileEntry>"),
        "{}",
        read_spec.ts_signature
    );
    assert!(
        read_spec.full_ts_signature.contains("1..=4"),
        "{}",
        read_spec.full_ts_signature
    );
    assert!(
        !read_spec.ts_signature.contains("rel_path"),
        "{}",
        read_spec.ts_signature
    );

    // 2. Exposed Exec & Explore tool schemas/descriptions.
    let exposed = catalog::exposed(&full);
    let exec_tool = exposed.iter().find(|t| t.name == "Exec").unwrap();
    let explore_tool = exposed.iter().find(|t| t.name == "Explore").unwrap();

    let props = exec_tool
        .input_schema
        .get("properties")
        .and_then(Value::as_object)
        .unwrap();
    let inputs_schema = props.get("inputs").unwrap();
    assert_eq!(inputs_schema["type"], "array", "{inputs_schema}");
    assert!(inputs_schema.get("additionalProperties").is_none());
    let cwd_desc = props.get("cwd").unwrap()["description"].as_str().unwrap();
    assert!(cwd_desc.contains("existing"), "{cwd_desc}");

    let exec_desc = exec_tool.description.as_deref().unwrap();
    assert!(exec_desc.contains("r.exit_code!==0"), "{exec_desc}");
    assert!(exec_desc.contains("r.sha256"), "{exec_desc}");
    assert!(exec_desc.contains("type EditOp"), "{exec_desc}");
    assert!(exec_desc.contains("type ShellRes"), "{exec_desc}");
    assert!(exec_desc.contains("type MutRes"), "{exec_desc}");

    let explore_desc = explore_tool.description.as_deref().unwrap();
    assert!(explore_desc.contains("1..=4"), "{explore_desc}");
    assert!(explore_desc.contains("type FileEntry"), "{explore_desc}");
    assert!(!explore_desc.contains("rel_path"));
    assert!(!explore_desc.contains("type MutRes"));
    assert!(!explore_desc.contains("type ShellRes"));
    assert!(!explore_desc.contains("delete("));
    assert!(!explore_desc.contains("rename("));

    // 3. Chained 16-hex sha256: Write(create) -> Edit -> Rename -> Delete -> Recover, zero Reads.
    let w = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Write",
                json!({ "path": "chain.txt", "mode": "create", "content": "v1\r\n" }),
            )
            .await
            .unwrap(),
    );
    let sha1 = w["sha256"].as_str().unwrap().to_owned();
    assert_eq!(sha1.len(), 16);

    let e = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Edit",
                json!({
                    "path": "chain.txt",
                    "old_string": "v1",
                    "new_string": "v2",
                    "expected_sha256": sha1
                }),
            )
            .await
            .unwrap(),
    );
    let sha2 = e["sha256"].as_str().unwrap().to_owned();
    assert_eq!(sha2.len(), 16);
    assert_ne!(sha1, sha2);

    let r = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Rename",
                json!({ "from": "chain.txt", "to": "chain-moved.txt", "expected_sha256": sha2 }),
            )
            .await
            .unwrap(),
    );
    let sha3 = r["files"][0]["sha256"].as_str().unwrap().to_owned();
    assert_eq!(sha2, sha3);

    let d = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Delete",
                json!({ "path": "chain-moved.txt", "expected_sha256": sha3 }),
            )
            .await
            .unwrap(),
    );
    let del_id = d["task_id"].as_str().unwrap().to_owned();
    assert!(!h.root.join("chain-moved.txt").exists());

    let insp = reply_json(
        &h.hand
            .execute_for(&full, "Recover", json!({ "source_task_id": del_id }))
            .await
            .unwrap(),
    );
    let abs_moved = insp["files"][0]["path"].as_str().unwrap().to_owned();
    h.hand
        .execute_for(
            &full,
            "Recover",
            json!({
                "source_task_id": del_id,
                "recovery": { "action": "restore", "versions": { abs_moved: { "state": "absent" } } }
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(h.root.join("chain-moved.txt")).unwrap(),
        b"v2\r\n"
    );
}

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

    let g25 = h
        .hand
        .execute_for(
            &full,
            "Grep",
            json!({ "pattern": "line_15_content", "path": "sample.txt", "context": 25 }),
        )
        .await;
    assert!(g25.is_ok(), "context=25 should be accepted");

    let g26 = h
        .hand
        .execute_for(
            &full,
            "Grep",
            json!({ "pattern": "line_15_content", "path": "sample.txt", "context": 26 }),
        )
        .await
        .err()
        .expect("context=26 must fail");
    assert_eq!(g26.code, crate::error::Code::InvalidArguments);
    assert!(g26.message.contains("got 26"), "{}", g26.message);

    // Sequence out-of-range includes `got N`
    let empty_paths = h
        .hand
        .execute_for(&full, "ReadMany", json!({ "paths": [] }))
        .await
        .err()
        .expect("empty paths must fail");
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
        err_msg.contains("6: fn item_06()") && err_msg.contains("16: fn item_16()"),
        "expected 11-line diagnostic window (lines 6..=16): {err_msg}"
    );
    assert!(
        err_rec.contains("SHA-256 matched"),
        "expected SHA-256 matched recovery: {err_rec}"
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
    assert!(
        !wo_msg.contains("fn item_10()") && !wo_msg.contains("value_06"),
        "write-only credential must not leak file lines: {wo_msg}"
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
                "mode": "create",
                "content": "new"
            }),
        )
        .await
        .err()
        .expect("Write(Create) on existing file must fail");
    assert!(
        wo_create_err.message.contains("existing file"),
        "Write(Create) conflict should not be overwritten as Edit: {}",
        wo_create_err.message
    );
}
