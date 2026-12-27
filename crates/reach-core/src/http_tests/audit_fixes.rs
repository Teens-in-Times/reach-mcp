use super::*;

async fn put_file(
    f: &Fixture,
    token: &str,
    path: &str,
    if_match: Option<&str>,
    body: &'static str,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("PUT")
        .uri(format!("/files?path={path}"))
        .header("host", "127.0.0.1:1")
        .header("authorization", format!("Bearer {token}"));
    if let Some(value) = if_match {
        builder = builder.header("if-match", value);
    }
    let resp = f
        .app
        .clone()
        .oneshot(builder.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn if_match_put_requires_read_scope_over_http() {
    let f = fixture(240);
    let mut store = Store::load(&f.auth).unwrap();
    let (_, writer) = store
        .issue("wo-put", "WriteOnlyPut", vec!["write".into()], Some(600))
        .unwrap();
    store.save(&f.auth).unwrap();

    let target = f.root.path().join("guarded.bin");
    std::fs::write(&target, "original").unwrap();

    // A write-only credential cannot use If-Match (it would be an existence/hash oracle over
    // Read-scoped state), whether wildcard or strong tag.
    for cond in ["*", "\"00112233445566778899aabbccddeeff\""] {
        let (status, body) = put_file(&f, &writer, "guarded.bin", Some(cond), "overwrite").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(
            body["error"].as_str(),
            Some("Read scope is required to use If-Match on PUT /files"),
            "{body}"
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "original");
    }

    // Without If-Match the same write-only credential is allowed to upload.
    let (status, body) = put_file(&f, &writer, "guarded.bin", None, "writer-ok").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "writer-ok");

    // Full-scope credentials keep working with If-Match.
    let (status, body) = put_file(&f, &f.a, "guarded.bin", Some("*"), "full-ok").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "full-ok");
}

#[tokio::test]
async fn write_only_delete_dir_errors_are_scrubbed_over_http() {
    let f = fixture(240);
    let mut store = Store::load(&f.auth).unwrap();
    let (_, writer) = store
        .issue(
            "wo-delete",
            "WriteOnlyDelete",
            vec!["write".into()],
            Some(600),
        )
        .unwrap();
    store.save(&f.auth).unwrap();

    std::fs::create_dir(f.root.path().join("nonempty")).unwrap();
    std::fs::write(f.root.path().join("nonempty/secret.txt"), "secret").unwrap();
    std::fs::write(f.root.path().join("file.txt"), "just a file").unwrap();
    std::fs::create_dir(f.root.path().join("empty")).unwrap();

    let res = tool(
        &f,
        &writer,
        "Exec",
        json!({
            "code": r#"
                const attempt = async (args) => {
                    try { await tools.delete(args); return { ok: true }; }
                    catch (e) { return { ok: false, code: e.code, msg: e.message, recovery: e.recovery || "" }; }
                };
                const out = {
                    nonempty: await attempt({ path: "nonempty", empty_dir: true }),
                    missing: await attempt({ path: "missing", empty_dir: true }),
                    file: await attempt({ path: "file.txt", empty_dir: true }),
                    empty: await attempt({ path: "empty", empty_dir: true }),
                };
                text(JSON.stringify(out));
            "#
        }),
    )
    .await;
    let payload = cell_json(&res);

    for key in ["nonempty", "missing", "file"] {
        let entry = &payload[key];
        assert_eq!(entry["ok"], false, "{key}: {entry}");
        assert_eq!(entry["code"], "conflict", "{key}: {entry}");
        let msg = entry["msg"].as_str().unwrap_or("");
        assert!(
            msg.contains("Delete operation could not be completed"),
            "{key}: {entry}"
        );
        let hint = entry["recovery"].as_str().unwrap_or("");
        assert!(
            hint.contains("Read permission is required to inspect target directory state."),
            "{key}: {entry}"
        );
        let serialized = entry.to_string();
        for leaked in [
            "Directory is not empty",
            "Directory not found",
            "requires a directory",
            "secret.txt",
        ] {
            assert!(
                !serialized.contains(leaked),
                "{key} leaked {leaked:?}: {entry}"
            );
        }
    }
    assert_eq!(payload["empty"]["ok"], true, "{}", payload["empty"]);
    assert!(!f.root.path().join("empty").exists());
    assert!(f.root.path().join("nonempty/secret.txt").exists());

    // Read-capable credentials still get the actionable message.
    let res = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                try { await tools.delete({ path: "nonempty", empty_dir: true }); text(JSON.stringify({ ok: true })); }
                catch (e) { text(JSON.stringify({ ok: false, code: e.code, msg: e.message })); }
            "#
        }),
    )
    .await;
    let payload = cell_json(&res);
    assert_eq!(payload["ok"], false, "{payload}");
    let msg = payload["msg"].as_str().unwrap_or("");
    assert!(msg.contains("Directory is not empty"), "{payload}");
}

#[tokio::test]
async fn write_only_delete_if_exists_and_symlink_do_not_leak_state_over_http() {
    let f = fixture(240);
    let mut store = Store::load(&f.auth).unwrap();
    let (_, writer) = store
        .issue(
            "wo-del-if-exists",
            "WriteOnlyDelIfExists",
            vec!["write".into()],
            Some(600),
        )
        .unwrap();
    store.save(&f.auth).unwrap();

    std::fs::create_dir(f.root.path().join("empty_present")).unwrap();
    std::fs::create_dir(f.root.path().join("target_dir")).unwrap();
    std::fs::write(f.root.path().join("present.txt"), "line1\nline2\nline3\n").unwrap();
    std::fs::write(f.root.path().join("preview_present.txt"), "a\nb\n").unwrap();

    // Create a directory link (symlink on Unix; unprivileged NTFS junction on Windows).
    #[cfg(unix)]
    let has_link = std::os::unix::fs::symlink(
        f.root.path().join("target_dir"),
        f.root.path().join("link_dir"),
    )
    .is_ok();
    #[cfg(windows)]
    let has_link = std::process::Command::new("cmd.exe")
        .args([
            "/C",
            "mklink",
            "/J",
            &f.root.path().join("link_dir").to_string_lossy(),
            &f.root.path().join("target_dir").to_string_lossy(),
        ])
        .output()
        .is_ok_and(|o| o.status.success());

    let res = tool(
        &f,
        &writer,
        "Exec",
        json!({
            "code": r#"
                const attempt = async (args) => {
                    try { return { ok: true, res: await tools.delete(args) }; }
                    catch (e) { return { ok: false, code: e.code, msg: e.message, recovery: e.recovery || "" }; }
                };
                const out = {
                    dirPresent: await attempt({ path: "empty_present", empty_dir: true, if_exists: true }),
                    dirMissing: await attempt({ path: "empty_missing", empty_dir: true, if_exists: true }),
                    filePresent: await attempt({ path: "present.txt", if_exists: true }),
                    fileMissing: await attempt({ path: "missing.txt", if_exists: true }),
                    previewPresent: await attempt({ path: "preview_present.txt", if_exists: true, preview: true }),
                    previewMissing: await attempt({ path: "preview_missing.txt", if_exists: true, preview: true }),
                    linkDir: await attempt({ path: "link_dir", empty_dir: true }),
                };
                text(JSON.stringify(out));
            "#
        }),
    )
    .await;
    let payload = cell_json(&res);

    // empty_dir + if_exists: present vs missing must have indistinguishable shape.
    for key in ["dirPresent", "dirMissing"] {
        let r = &payload[key]["res"];
        assert_eq!(payload[key]["ok"], true, "{key}: {}", payload[key]);
        assert_eq!(r["status"], "completed", "{key}: {r}");
        assert_eq!(r["outcome"], "applied", "{key}: {r}");
        assert!(r.get("not_found").is_none(), "{key} leaked not_found: {r}");
        assert_eq!(
            r["files"].as_array().map(Vec::len),
            Some(1),
            "{key} files len leaked existence: {r}"
        );
    }

    // Regular file + if_exists (live & preview): present vs missing must have indistinguishable shape.
    for (key, exp_status, exp_outcome) in [
        ("filePresent", "completed", "applied"),
        ("fileMissing", "completed", "applied"),
        ("previewPresent", "preview", "planned"),
        ("previewMissing", "preview", "planned"),
    ] {
        let r = &payload[key]["res"];
        assert_eq!(payload[key]["ok"], true, "{key}: {}", payload[key]);
        assert_eq!(r["status"], exp_status, "{key}: {r}");
        assert_eq!(r["outcome"], exp_outcome, "{key}: {r}");
        assert!(r.get("not_found").is_none(), "{key} leaked not_found: {r}");
        assert!(
            r.get("recovery_available").is_none(),
            "{key} leaked recovery_available: {r}"
        );
        assert_eq!(
            r["files"].as_array().map(Vec::len),
            Some(1),
            "{key} files len leaked existence: {r}"
        );
    }

    if has_link {
        let link = &payload["linkDir"];
        assert_eq!(link["ok"], false, "linkDir must fail: {link}");
        assert_eq!(link["code"], "conflict", "linkDir must scrub code: {link}");
        assert!(
            link["msg"]
                .as_str()
                .unwrap_or("")
                .contains("Delete operation could not be completed"),
            "linkDir leaked symlink/junction error: {link}"
        );
        assert!(f.root.path().join("link_dir").exists());
    }

    // Read-capable credential retains not_found: true and files: [] for missing if_exists targets.
    let reader_res = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                const d = await tools.delete({ path: "still_missing_dir", empty_dir: true, if_exists: true });
                const f = await tools.delete({ path: "still_missing.txt", if_exists: true });
                text(JSON.stringify({ d, f }));
            "#
        }),
    )
    .await;
    let rp = cell_json(&reader_res);
    assert_eq!(rp["d"]["not_found"], true, "{}", rp["d"]);
    assert_eq!(rp["d"]["files"].as_array().map(Vec::len), Some(0));
    assert_eq!(rp["f"]["not_found"], true, "{}", rp["f"]);
    assert_eq!(rp["f"]["files"].as_array().map(Vec::len), Some(0));
}
