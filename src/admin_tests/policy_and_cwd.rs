use super::*;

#[tokio::test]
async fn admin_default_yolo_path_modes_prompt_mode_hot_update_and_rotate() {
    let f = fixture();
    let outside = f._root.path().join("outside-dir");
    let blocked = outside.join("blocked-sub");
    std::fs::create_dir_all(&blocked).unwrap();
    let outside_ok = outside.join("ok.txt");
    let blocked_file = blocked.join("nope.txt");
    std::fs::write(&outside_ok, "OUTSIDE_OK").unwrap();
    std::fs::write(&blocked_file, "BLOCKED_NOPE").unwrap();

    let (cookie, session, csrf) = login(&f).await;

    // 1. Minimal issue payload defaults to YOLO (`*`) + `path_mode: "all"` + `mode: None`.
    let (s, created, _) = request(
        &f,
        "/api/credentials",
        Some(json!({"label": "Default YOLO", "ttl_hours": 24})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{created}");
    let id = created["id"].as_str().unwrap();
    let token = created["token"].as_str().unwrap();

    let p = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(token)
        .unwrap();
    assert_eq!(p.scopes, vec!["*"]);
    assert_eq!(p.path_mode, auth::PathMode::All);
    assert!(p.prompt_mode.is_none());

    // Can read outside default_cwd under PathMode::All, still blocked on auth_file.
    let ok_read = f
        .hand
        .execute_for(&p, "Read", json!({"path": &outside_ok}))
        .await
        .unwrap();
    assert!(matches!(
        ok_read,
        crate::results::Reply::Read(crate::files::ReadEntry::Text(t)) if t.text.contains("OUTSIDE_OK")
    ));
    let auth_err = f
        .hand
        .execute_for(&p, "Read", json!({"path": &f.config.auth_file}))
        .await
        .err()
        .unwrap();
    assert_eq!(auth_err.code, crate::error::Code::PermissionDenied);

    // /api/state exposes server_mode, effective_mode, host_label, and per-client path_mode/denied_paths/mode.
    let (s, state, _) = request(
        &f,
        "/api/state",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(state["server_mode"], "auto");
    assert_eq!(state["effective_mode"], "code");
    assert_eq!(state["js_engine"], "v8");
    assert!(state["host_label"].as_str().is_some_and(|s| !s.is_empty()));
    let client_row = state["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap();
    assert_eq!(client_row["path_mode"], "all");

    // 2. Reject invalid policy combinations.
    for bad_payload in [
        json!({"path_mode": "all", "roots": [&f.config.default_cwd]}),
        json!({"path_mode": "deny", "denied_paths": ["relative/nope"]}),
        json!({"roots": [&f.config.default_cwd], "denied_paths": [&blocked]}),
        json!({"mode": "invalid-mode"}),
    ] {
        let (s, _, _) = request(
            &f,
            &format!("/api/credentials/{id}/roots"),
            Some(bad_payload),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(s, 400);
    }

    // 3. Hot-switch to `deny` + `remote` prompt mode.
    let (s, upd, _) = request(
        &f,
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"path_mode": "deny", "denied_paths": [&blocked], "mode": "remote"})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{upd}");
    assert_eq!(upd["path_mode"], "deny");
    assert_eq!(upd["mode"], "remote");

    let p_deny = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(token)
        .unwrap();
    assert_eq!(p_deny.path_mode, auth::PathMode::Deny);
    assert_eq!(p_deny.prompt_mode, Some(crate::PromptMode::Remote));
    assert!(
        f.hand
            .execute_for(&p_deny, "Read", json!({"path": &outside_ok}))
            .await
            .is_ok()
    );
    assert_eq!(
        f.hand
            .execute_for(&p_deny, "Read", json!({"path": &blocked_file}))
            .await
            .err()
            .unwrap()
            .code,
        crate::error::Code::PermissionDenied
    );
    let crate::results::Reply::Info(info) = f
        .hand
        .execute_for(&p_deny, "Info", json!({}))
        .await
        .unwrap()
    else {
        panic!("expected Info");
    };
    assert_eq!(info.path_mode, auth::PathMode::Deny);
    assert_eq!(info.prompt_mode, crate::PromptMode::Remote);
    assert_eq!(info.denied_paths.len(), 1);

    // 4. Rotate preserves `path_mode`, `denied_paths`, and `mode`.
    let (s, rot, _) = request(
        &f,
        &format!("/api/credentials/{id}/rotate"),
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{rot}");
    let rot_id = rot["id"].as_str().unwrap();
    let rot_tok = rot["token"].as_str().unwrap();
    let p_rot = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(rot_tok)
        .unwrap();
    assert_eq!(p_rot.path_mode, auth::PathMode::Deny);
    assert_eq!(p_rot.denied_paths, p_deny.denied_paths);
    assert_eq!(p_rot.prompt_mode, Some(crate::PromptMode::Remote));

    // 5. Hot-switch rotated credential back to `all` + `auto` prompt mode.
    let (s, upd_all, _) = request(
        &f,
        &format!("/api/credentials/{rot_id}/roots"),
        Some(json!({"path_mode": "all", "mode": "auto"})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{upd_all}");
    assert_eq!(upd_all["path_mode"], "all");
    assert!(upd_all["mode"].is_null());
    let p_all = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(rot_tok)
        .unwrap();
    assert_eq!(p_all.path_mode, auth::PathMode::All);
    assert!(p_all.denied_paths.is_empty());
    assert!(p_all.prompt_mode.is_none());
    assert!(
        f.hand
            .execute_for(&p_all, "Read", json!({"path": &blocked_file}))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn admin_tool_surface_issue_hot_update_and_rotate() {
    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;

    // 1. /api/state exposes server tool_surface and effective_surface.
    let (s, state, _) = request(
        &f,
        "/api/state",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(state["tool_surface"], "split");
    assert_eq!(state["effective_surface"], "split");

    // 2. Issue a client with surface: "unified".
    let (s, issued, _) = request(
        &f,
        "/api/credentials",
        Some(json!({
            "label": "YOLO Unified",
            "surface": "unified",
            "ttl_hours": 24
        })),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{issued}");
    assert_eq!(issued["surface"], "unified");
    let id = issued["id"].as_str().unwrap();
    let token = issued["token"].as_str().unwrap();

    let p = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(token)
        .unwrap();
    assert_eq!(p.tool_surface, Some(crate::ToolSurface::Unified));
    let crate::results::Reply::Info(info) =
        f.hand.execute_for(&p, "Info", json!({})).await.unwrap()
    else {
        panic!("expected Info");
    };
    assert_eq!(info.tool_surface, crate::ToolSurface::Unified);

    // 3. Reject invalid surface values.
    let (s, _, _) = request(
        &f,
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"surface": "bogus"})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 400);

    // 4. Hot-update surface to "split" without restart.
    let (s, upd_split, _) = request(
        &f,
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"surface": "split"})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{upd_split}");
    assert_eq!(upd_split["surface"], "split");
    let p_split = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(token)
        .unwrap();
    assert_eq!(p_split.tool_surface, Some(crate::ToolSurface::Split));

    // 5. Hot-update back to "unified", then rotate and verify preservation.
    let (s, _, _) = request(
        &f,
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"surface": "unified"})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200);

    let (s, rot, _) = request(
        &f,
        &format!("/api/credentials/{id}/rotate"),
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{rot}");
    assert_eq!(rot["surface"], "unified");
    let rot_id = rot["id"].as_str().unwrap();
    let rot_tok = rot["token"].as_str().unwrap();
    let p_rot = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(rot_tok)
        .unwrap();
    assert_eq!(p_rot.tool_surface, Some(crate::ToolSurface::Unified));

    // 6. Updating unrelated fields with `surface` omitted preserves existing `surface`.
    let (s, upd_omit, _) = request(
        &f,
        &format!("/api/credentials/{rot_id}/roots"),
        Some(json!({"path_mode": "all"})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{upd_omit}");
    assert_eq!(upd_omit["surface"], "unified");

    // 7. Reject empty/whitespace `surface` on both issue and roots update.
    let (s, _, _) = request(
        &f,
        "/api/credentials",
        Some(json!({
            "label": "empty-surface",
            "surface": "   ",
            "ttl_hours": 24,
        })),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 400);
    let (s, _, _) = request(
        &f,
        &format!("/api/credentials/{rot_id}/roots"),
        Some(json!({"surface": ""})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 400);

    // 8. Hot-update rotated credential back to "auto", "inherit", and null (all clear override -> None).
    for clear_val in [json!("auto"), json!("inherit"), json!(null)] {
        let (s, _, _) = request(
            &f,
            &format!("/api/credentials/{rot_id}/roots"),
            Some(json!({"surface": "unified"})),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(s, 200);

        let (s, upd_clear, _) = request(
            &f,
            &format!("/api/credentials/{rot_id}/roots"),
            Some(json!({"surface": clear_val})),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(s, 200, "{upd_clear}");
        assert!(upd_clear["surface"].is_null(), "{upd_clear}");
        let p_clear = Store::load(&f.config.auth_file)
            .unwrap()
            .authenticate(rot_tok)
            .unwrap();
        assert!(p_clear.tool_surface.is_none());
    }
}

#[tokio::test]
async fn admin_default_cwd_lifecycle_validation_hot_update_and_rotate() {
    let f = fixture();
    let dir_a = f._root.path().join("workspace-a");
    let dir_b = f._root.path().join("workspace-b");
    let blocked = dir_a.join("blocked-sub");
    let outside = f._root.path().join("outside-ws");
    std::fs::create_dir_all(&blocked).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let regular_file = dir_a.join("not-a-dir.txt");
    std::fs::write(&regular_file, "file").unwrap();

    let clean_a = crate::policy::clean_path(&dir_a.canonicalize().unwrap())
        .to_string_lossy()
        .into_owned();
    let clean_b = crate::policy::clean_path(&dir_b.canonicalize().unwrap())
        .to_string_lossy()
        .into_owned();

    let (cookie, session, csrf) = login(&f).await;

    // 1. Validation failures on POST /api/credentials (all 400).
    for bad_issue in [
        // Relative path
        json!({"label": "bad-rel", "ttl_hours": 24, "default_cwd": "relative/dir"}),
        // Nonexistent directory
        json!({"label": "bad-missing", "ttl_hours": 24, "default_cwd": f._root.path().join("no-such-dir")}),
        // Regular file, not directory
        json!({"label": "bad-file", "ttl_hours": 24, "default_cwd": &regular_file}),
        // Outside allowed roots
        json!({
            "label": "bad-outside",
            "ttl_hours": 24,
            "path_mode": "allow",
            "roots": [&dir_a],
            "default_cwd": &outside
        }),
        // Inside denied_paths
        json!({
            "label": "bad-denied",
            "ttl_hours": 24,
            "path_mode": "deny",
            "denied_paths": [&blocked],
            "default_cwd": &blocked
        }),
    ] {
        let (s, body, _) = request(
            &f,
            "/api/credentials",
            Some(bad_issue),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(s, 400, "expected 400, got {s}: {body}");
    }

    // 2. Create credential with valid default_cwd and verify visibility in GET /api/state.
    let (s, created, _) = request(
        &f,
        "/api/credentials",
        Some(json!({
            "label": "CWD Client",
            "scopes": ["*"],
            "path_mode": "allow",
            "roots": [&dir_a, &dir_b],
            "default_cwd": &dir_a,
            "ttl_hours": 24
        })),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{created}");
    assert_eq!(created["default_cwd"], clean_a);
    let id = created["id"].as_str().unwrap().to_string();

    let (s, state, _) = request(
        &f,
        "/api/state",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    let row = state["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap();
    assert_eq!(row["default_cwd"], clean_a);

    // 3. Hot-update default_cwd via PUT /api/credentials/{id}/roots.
    let (s, upd_raw, _) = request_with_method(
        &f,
        "PUT",
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"default_cwd": &dir_b})),
        RequestHeaders {
            cookie: Some(&cookie),
            session: Some(&session),
            csrf: Some(&csrf),
            origin: None,
        },
    )
    .await;
    assert_eq!(s, 200, "{upd_raw}");
    let upd: Value = serde_json::from_str(&upd_raw).unwrap();
    assert_eq!(upd["default_cwd"], clean_b);

    // 4. Narrowing roots without updating/clearing now-invalid default_cwd -> 400.
    let (s, narrow_err, _) = request(
        &f,
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"roots": [&dir_a]})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 400, "{narrow_err}");
    assert_eq!(
        Store::load(&f.config.auth_file).unwrap().credentials[&id]
            .default_cwd
            .as_deref()
            .map(|p| crate::policy::clean_path(p).to_string_lossy().into_owned()),
        Some(clean_b.clone())
    );

    // Narrowing roots while simultaneously updating default_cwd -> 200.
    let (s, narrow_ok, _) = request(
        &f,
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"roots": [&dir_a], "default_cwd": &dir_a})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{narrow_ok}");
    assert_eq!(narrow_ok["default_cwd"], clean_a);

    // 5. Clearing default_cwd with null, "", and "auto" via PUT/POST.
    for (method, clear_val) in [
        ("PUT", json!(null)),
        ("POST", json!("")),
        ("PUT", json!("auto")),
    ] {
        // Ensure it is set before clearing.
        let (s, _, _) = request(
            &f,
            &format!("/api/credentials/{id}/roots"),
            Some(json!({"default_cwd": &dir_a})),
            Some(&cookie),
            Some(&session),
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(s, 200);

        let (s, cleared_raw, _) = request_with_method(
            &f,
            method,
            &format!("/api/credentials/{id}/roots"),
            Some(json!({"default_cwd": clear_val})),
            RequestHeaders {
                cookie: Some(&cookie),
                session: Some(&session),
                csrf: Some(&csrf),
                origin: None,
            },
        )
        .await;
        assert_eq!(s, 200, "{cleared_raw}");
        let cleared: Value = serde_json::from_str(&cleared_raw).unwrap();
        assert!(cleared["default_cwd"].is_null(), "{cleared}");
        assert!(
            Store::load(&f.config.auth_file).unwrap().credentials[&id]
                .default_cwd
                .is_none()
        );
    }

    // 6. Re-set default_cwd, then rotate credential and confirm default_cwd is preserved.
    let (s, _, _) = request(
        &f,
        &format!("/api/credentials/{id}/roots"),
        Some(json!({"default_cwd": &dir_a})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200);

    let (s, rotated, _) = request(
        &f,
        &format!("/api/credentials/{id}/rotate"),
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{rotated}");
    assert_eq!(rotated["default_cwd"], clean_a);
    let new_id = rotated["id"].as_str().unwrap();
    let new_tok = rotated["token"].as_str().unwrap();
    let p_rot = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(new_tok)
        .unwrap();
    assert_eq!(
        p_rot
            .default_cwd
            .as_deref()
            .map(|p| crate::policy::clean_path(p).to_string_lossy().into_owned()),
        Some(clean_a.clone())
    );
    assert_eq!(
        Store::load(&f.config.auth_file).unwrap().credentials[new_id]
            .default_cwd
            .as_deref()
            .map(|p| crate::policy::clean_path(p).to_string_lossy().into_owned()),
        Some(clean_a)
    );
}
