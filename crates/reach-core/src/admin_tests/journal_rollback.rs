use super::*;
use crate::code_mode::CancellableRawCall;

async fn exec_in_cell(
    f: &Fixture,
    principal: &auth::Principal,
    cell_id: &str,
    op: &str,
    args: Value,
) {
    let raw = args.to_string();
    let reply = f
        .hand
        .execute_for_cancellable_raw(CancellableRawCall {
            principal,
            name: op,
            args_json: &raw,
            cancel: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            internal_task_id: None,
            default_cwd: None,
            live_tail: None,
            cell_id: Some(cell_id),
        })
        .await
        .unwrap();
    assert!(
        !reply.execution_failed(),
        "op {op} failed: {}",
        serde_json::to_value(&reply).unwrap()
    );
}

#[tokio::test]
async fn journal_routes_enforce_auth_csrf_and_sequential_cell_rollback() {
    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;
    let origin = format!("http://{}", f.admin_listen);

    // 1. Unauthenticated requests must be rejected with 401 + security headers.
    let (st_unauth_get, _, hdrs_get) =
        request(&f, "/api/journal/recent", None, None, None, None, None).await;
    assert_eq!(st_unauth_get, StatusCode::UNAUTHORIZED);
    assert_security_headers(&hdrs_get);

    let (st_unauth_post, _, hdrs_post) = request(
        &f,
        "/api/journal/rollback",
        Some(json!({"last": true})),
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st_unauth_post, StatusCode::UNAUTHORIZED);
    assert_security_headers(&hdrs_post);

    // 2. Missing CSRF on POST /api/journal/rollback must be rejected with 403.
    let (st_no_csrf, _, _) = request(
        &f,
        "/api/journal/rollback",
        Some(json!({"last": true})),
        Some(&cookie),
        Some(&session),
        None,
        Some(&origin),
    )
    .await;
    assert_eq!(st_no_csrf, StatusCode::FORBIDDEN);

    // 3. Issue RW principal and execute two sequential multi-mutation cells on overlapping files.
    let (st_issue, issued, _) = request(
        &f,
        "/api/credentials",
        Some(json!({"label": "Writer", "scopes": ["*"], "ttl_hours": 24})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        Some(&origin),
    )
    .await;
    assert_eq!(st_issue, StatusCode::OK, "{issued}");
    let rw_token = issued["token"].as_str().unwrap();
    let store = auth::Store::load(&f.config.auth_file).unwrap();
    let writer = store.authenticate(rw_token).unwrap();

    let cell1_id = "c_111111";
    exec_in_cell(&f, &writer, cell1_id, "Read", json!({"path": "hello.txt"})).await;
    exec_in_cell(
        &f,
        &writer,
        cell1_id,
        "Edit",
        json!({"path": "hello.txt", "old_string": "hello", "new_string": "hello_v1"}),
    )
    .await;
    exec_in_cell(
        &f,
        &writer,
        cell1_id,
        "Write",
        json!({"path": "created.txt", "content": "from_cell_1\n"}),
    )
    .await;

    let cell2_id = "c_222222";
    exec_in_cell(&f, &writer, cell2_id, "Read", json!({"path": "hello.txt"})).await;
    exec_in_cell(
        &f,
        &writer,
        cell2_id,
        "Edit",
        json!({"path": "hello.txt", "old_string": "hello_v1", "new_string": "hello_v2"}),
    )
    .await;
    assert_eq!(
        std::fs::read_to_string(f.config.default_cwd.join("hello.txt")).unwrap(),
        "hello_v2"
    );
    assert!(f.config.default_cwd.join("created.txt").exists());

    // 4. GET /api/journal/recent lists cell2 newest-first, then cell1.
    let (st_list, listed, _) = request(
        &f,
        "/api/journal/recent",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(st_list, StatusCode::OK, "{listed}");
    let groups = listed["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 2, "{listed}");
    assert_eq!(groups[0]["group_id"].as_str(), Some(cell2_id));
    assert_eq!(groups[1]["group_id"].as_str(), Some(cell1_id));

    // 5. First POST /api/journal/rollback { last: true } reverts cell2 (`hello_v2` -> `hello_v1`).
    let (st_rb1, rb1, _) = request(
        &f,
        "/api/journal/rollback",
        Some(json!({"last": true})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        Some(&origin),
    )
    .await;
    assert_eq!(st_rb1, StatusCode::OK, "{rb1}");
    assert_eq!(rb1["group_id"].as_str(), Some(cell2_id));
    assert_eq!(
        std::fs::read_to_string(f.config.default_cwd.join("hello.txt")).unwrap(),
        "hello_v1"
    );

    // Re-rolling the already-reverted group_id explicitly returns 409 Conflict.
    let (st_dup, dup_body, _) = request(
        &f,
        "/api/journal/rollback",
        Some(json!({"group_id": cell2_id})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        Some(&origin),
    )
    .await;
    assert_eq!(st_dup, StatusCode::CONFLICT, "{dup_body}");

    // GET /api/journal/recent now hides reverted cell2 and shows only cell1.
    let (_, listed_after_1, _) = request(
        &f,
        "/api/journal/recent",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    let groups_after_1 = listed_after_1["groups"].as_array().unwrap();
    assert_eq!(groups_after_1.len(), 1, "{listed_after_1}");
    assert_eq!(groups_after_1[0]["group_id"].as_str(), Some(cell1_id));

    // 6. Second POST /api/journal/rollback { last: true } advances to cell1 (`hello_v1` -> `hello`, removes `created.txt`).
    let (st_rb2, rb2, _) = request(
        &f,
        "/api/journal/rollback",
        Some(json!({"last": true})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        Some(&origin),
    )
    .await;
    assert_eq!(st_rb2, StatusCode::OK, "{rb2}");
    assert_eq!(rb2["group_id"].as_str(), Some(cell1_id));
    assert_eq!(
        std::fs::read_to_string(f.config.default_cwd.join("hello.txt")).unwrap(),
        "hello"
    );
    assert!(!f.config.default_cwd.join("created.txt").exists());

    // Recent list is now empty, and another { last: true } returns 404.
    let (_, listed_empty, _) = request(
        &f,
        "/api/journal/recent",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(listed_empty["groups"].as_array().unwrap().len(), 0);
    let (st_rb3, _, _) = request(
        &f,
        "/api/journal/rollback",
        Some(json!({"last": true})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        Some(&origin),
    )
    .await;
    assert_eq!(st_rb3, StatusCode::NOT_FOUND);
}
