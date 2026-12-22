//! Deterministic chaos and property-based tests for the HTTP layer:
//! adversarial headers/queries, percent-decoding, surface override,
//! credential revocation/rotation, and principal isolation.

use super::policy_isolation_tests::make_config;
use super::prng_tests::Rng;
use crate::types::PathMode;
use crate::{
    auth::Store,
    engine::Hand,
    http::{percent_decode_utf8, router},
};
use axum::{
    Router,
    body::Body,
    http::{HeaderMap, HeaderValue, Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

pub(super) struct HttpFixture {
    pub(super) root: tempfile::TempDir,
    pub(super) hand: Hand,
    pub(super) app: Router,
    pub(super) auth_file: PathBuf,
    pub(super) token_a: String,
    pub(super) token_read: String,
}

pub(super) fn make_http_fixture(requests_per_minute: u32) -> HttpFixture {
    let root = tempfile::tempdir().expect("tempdir");
    let state_dir = root.path().join("state");
    std::fs::create_dir_all(&state_dir).expect("create state_dir");
    let auth_file = state_dir.join("credentials.json");
    let tickets_file = state_dir.join("login-tickets.json");
    std::fs::write(&tickets_file, b"{}").expect("seed tickets_file");

    let mut store = Store::default();
    let (_, token_a) = store
        .issue("alice", "Alice", vec!["*".into()], Some(600))
        .expect("issue alice");
    let (_, token_read) = store
        .issue("reader", "Reader", vec!["read".into()], Some(600))
        .expect("issue reader");
    store.save(&auth_file).expect("save store");

    let cfg = make_config(
        1,
        root.path().to_path_buf(),
        state_dir,
        auth_file.clone(),
        Some(tickets_file),
        vec![],
        requests_per_minute,
    );
    let hand = Hand::open(cfg).expect("open hand");
    let app = router(hand.clone(), CancellationToken::new());
    HttpFixture {
        root,
        hand,
        app,
        auth_file,
        token_a,
        token_read,
    }
}

pub(super) async fn send_rpc_with_headers(
    app: &Router,
    uri: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    method: &str,
    params: Value,
) -> (StatusCode, Value, HeaderMap) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25");
    if let Some(t) = token {
        builder = builder.header("authorization", format!("Bearer {t}"));
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let body_bytes = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    })
    .to_string();
    let req = builder.body(Body::from(body_bytes)).expect("build request");
    let resp = app.clone().oneshot(req).await.expect("oneshot response");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    let json_body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json_body, headers)
}

#[tokio::test]
async fn http_adversarial_headers_queries_and_percent_decoding() {
    let seed = 0x4854_5450_4655_5A5Au64;
    let mut rng = Rng::new(seed);
    let f = make_http_fixture(10_000);

    // 1. Direct unit fuzz of percent_decode_utf8.
    let bad_escapes = [
        "%ff%fe",
        "%zz",
        "%",
        "%2",
        "%G0",
        "%0G",
        "prefix%c0%afsuffix",
        "bad%f0%90",
    ];
    for (iter, raw) in bad_escapes.iter().enumerate() {
        assert!(
            percent_decode_utf8(raw).is_err(),
            "seed={seed:#x} iter={iter}: expected percent_decode_utf8({raw:?}) to fail"
        );
    }

    // 2. Randomized adversarial header/query matrix against actual axum router.
    let canary_cwd = f.root.path().join("CANARY_FORBIDDEN_DIR_42");
    let overlong = "a".repeat(4096);
    let bad_cwds = [
        "%ff%fe",
        "%zz",
        "%00",
        "%2Fetc%2Fpasswd",
        "%252e%252e%252fsecret",
        "../../escape",
        "",
        "   ",
        overlong.as_str(),
    ];
    let bad_modes = ["", "   ", "bogus", "%ff%fe", overlong.as_str()];
    let bad_surfaces = ["", "   ", "all_tools", "%zz", overlong.as_str()];

    for iter in 0..120 {
        let roll = rng.next_usize(8);
        let (uri, headers): (String, Vec<(&str, &str)>) = match roll {
            0 => {
                let frag = rng
                    .adversarial_path_fragment()
                    .replace(' ', "%20")
                    .replace('\\', "%5C");
                (format!("/mcp?cwd={frag}"), vec![])
            }
            1 => {
                let cwd = *rng.choose(&bad_cwds);
                let enc = cwd.replace(' ', "%20").replace('\\', "%5C");
                (format!("/mcp?cwd={enc}"), vec![])
            }
            2 => {
                let cwd = *rng.choose(&bad_cwds);
                ("/mcp".to_owned(), vec![("x-reach-cwd", cwd)])
            }
            3 => {
                let m = *rng.choose(&bad_modes);
                let enc = m.replace(' ', "%20");
                (format!("/mcp?mode={enc}"), vec![])
            }
            4 => {
                let s = *rng.choose(&bad_surfaces);
                let enc = s.replace(' ', "%20");
                (format!("/mcp?surface={enc}"), vec![])
            }
            5 => {
                // Duplicate headers must fail closed with 400.
                (
                    "/mcp".to_owned(),
                    vec![("x-reach-mode", "code"), ("x-reach-mode", "remote")],
                )
            }
            6 => {
                // Duplicate query params must fail closed with 400.
                ("/mcp?surface=split&surface=unified".to_owned(), vec![])
            }
            _ => {
                // Unknown query params must not panic.
                let frag = rng
                    .adversarial_path_fragment()
                    .replace(' ', "%20")
                    .replace('\\', "%5C");
                (format!("/mcp?unknown_param={frag}&extra=1"), vec![])
            }
        };

        let (status, _, _) = send_rpc_with_headers(
            &f.app,
            &uri,
            Some(&f.token_a),
            &headers,
            "tools/list",
            json!({}),
        )
        .await;
        assert!(
            !status.is_server_error(),
            "seed={seed:#x} iter={iter}: server error {status} for uri={uri:?} headers={headers:?}"
        );
        if matches!(roll, 3..=6) {
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "seed={seed:#x} iter={iter}: invalid/duplicate mode/surface/header must fail closed with 400 (uri={uri:?})"
            );
        }
    }

    // 3. Raw non-UTF-8 header bytes for X-Reach-Cwd must return 400 (never 500).
    let non_utf8_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("authorization", format!("Bearer {}", f.token_a))
        .header(
            "x-reach-cwd",
            HeaderValue::from_bytes(b"invalid/\xff\xfe").expect("header bytes"),
        )
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}).to_string(),
        ))
        .expect("build request");
    let non_utf8_resp = f.app.clone().oneshot(non_utf8_req).await.expect("oneshot");
    assert_eq!(
        non_utf8_resp.status(),
        StatusCode::BAD_REQUEST,
        "seed={seed:#x}: non-UTF-8 X-Reach-Cwd must return 400"
    );

    // 4. Forged Host / Origin / malformed Bearer token fail closed.
    for (host, origin, expected) in [
        ("evil.example", None, StatusCode::FORBIDDEN),
        ("user@127.0.0.1", None, StatusCode::FORBIDDEN),
        (
            "127.0.0.1",
            Some("https://evil.example"),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let mut req = Request::builder()
            .uri("/health")
            .header("host", host)
            .header("authorization", format!("Bearer {}", f.token_a));
        if let Some(o) = origin {
            req = req.header("origin", o);
        }
        let resp = f
            .app
            .clone()
            .oneshot(req.body(Body::empty()).expect("body"))
            .await
            .expect("oneshot");
        assert_eq!(
            resp.status(),
            expected,
            "seed={seed:#x}: host={host:?} origin={origin:?}"
        );
    }
    for bad_tok in [
        "",
        "short",
        "reach_nothex.nothex",
        &format!("reach_{}.{}", "0".repeat(32), "g".repeat(64)),
    ] {
        let (status, _, headers) =
            send_rpc_with_headers(&f.app, "/mcp", Some(bad_tok), &[], "tools/list", json!({}))
                .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "seed={seed:#x}: malformed token must return 401"
        );
        assert!(
            headers.contains_key("www-authenticate"),
            "seed={seed:#x}: 401 must include www-authenticate"
        );
    }

    // 5. Rejected X-Reach-Cwd canary path must never leak into initialize instructions.
    let canary_header: String = canary_cwd
        .to_string_lossy()
        .as_bytes()
        .iter()
        .map(|&b| {
            if b.is_ascii_graphic() && b != b'%' {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    let (status, init_body, _) = send_rpc_with_headers(
        &f.app,
        "/mcp",
        Some(&f.token_a),
        &[("x-reach-cwd", canary_header.as_str())],
        "initialize",
        json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"chaos","version":"1"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "seed={seed:#x}: initialize status");
    let instr = init_body["result"]["instructions"].as_str().unwrap_or("");
    assert!(
        !instr.contains("CANARY_FORBIDDEN_DIR_42"),
        "seed={seed:#x}: initialize instructions leaked rejected X-Reach-Cwd: {instr}"
    );
}

#[tokio::test]
async fn http_surface_override_revocation_rotation_and_principal_isolation() {
    let seed = 0x4953_4F4C_4154_4501u64;
    let f = make_http_fixture(10_000);

    // 1. Unified surface hides Explore and keeps Exec/Wait/Tasks/Cancel for full scope.
    let (status, listed, _) = send_rpc_with_headers(
        &f.app,
        "/mcp",
        Some(&f.token_a),
        &[("x-reach-surface", "unified")],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "seed={seed:#x}: unified tools/list");
    let names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        names,
        vec!["Exec", "Wait", "Cancel"],
        "seed={seed:#x}: unified full scope tool list mismatch"
    );

    // Calling Explore under Unified surface must be rejected (-32602).
    let (status, rej, _) = send_rpc_with_headers(
        &f.app,
        "/mcp?surface=unified",
        Some(&f.token_a),
        &[],
        "tools/call",
        json!({"name": "Explore", "arguments": {"code": "text(1)"}}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "seed={seed:#x}: json-rpc wrapper ok"
    );
    assert_eq!(
        rej["error"]["code"], -32602,
        "seed={seed:#x}: Explore must be rejected under Unified surface: {rej}"
    );

    // Read-only credential under Unified exposes Exec, Wait, Cancel (omits Tasks & Explore).
    let (_, ro_listed, _) = send_rpc_with_headers(
        &f.app,
        "/mcp?surface=unified",
        Some(&f.token_read),
        &[],
        "tools/list",
        json!({}),
    )
    .await;
    let ro_names: Vec<&str> = ro_listed["result"]["tools"]
        .as_array()
        .expect("ro tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        ro_names,
        vec!["Exec", "Wait", "Cancel"],
        "seed={seed:#x}: unified read-only tool list mismatch"
    );

    // 2. Principal isolation: Alice writes a file and creates a task; Bob cannot see or cancel it.
    let root_a = f.root.path().join("alice_root");
    let root_b = f.root.path().join("bob_root");
    std::fs::create_dir_all(&root_a).expect("root_a");
    std::fs::create_dir_all(&root_b).expect("root_b");
    let secret_b = root_b.join("bob_secret.txt");
    std::fs::write(&secret_b, b"BOB_ONLY_CANARY_9911").expect("write secret_b");

    let mut store = Store::load(&f.auth_file).expect("load store");
    let (id_a, tok_a_scoped) = store
        .issue("alice2", "Alice2", vec!["*".into()], Some(600))
        .expect("issue alice2");
    let (_, tok_b_scoped) = store
        .issue("bob2", "Bob2", vec!["*".into()], Some(600))
        .expect("issue bob2");
    let ca = store.credentials.get_mut(&id_a).expect("cred alice2");
    ca.path_mode = Some(PathMode::Allow);
    ca.roots = vec![root_a.clone()];
    let cb = store
        .credentials
        .values_mut()
        .find(|c| c.principal == "bob2")
        .expect("cred bob2");
    cb.path_mode = Some(PathMode::Allow);
    cb.roots = vec![root_b.clone()];
    store.save(&f.auth_file).expect("save store");

    let (_, created, _) = send_rpc_with_headers(
        &f.app,
        "/mcp",
        Some(&tok_a_scoped),
        &[],
        "tools/call",
        json!({
            "name": "Exec",
            "arguments": {
                "code": r#"const r = await tools.write({ path: "a.txt", content: "hi" }); text(JSON.stringify({ task_id: r.id }));"#
            }
        }),
    )
    .await;
    assert_eq!(
        created["result"]["isError"], false,
        "seed={seed:#x}: alice2 write failed: {created}"
    );
    let txt = created["result"]["content"][0]["text"]
        .as_str()
        .expect("content text");
    let (_, out_part) = txt.split_once("Output:\n").expect("Output section");
    let tid: Value =
        serde_json::from_str(out_part.lines().next().unwrap_or("")).expect("task json");
    let task_id = tid["task_id"].as_str().expect("task_id str");

    // Alice2 cannot read Bob2's secret file, and error does not leak its content.
    let (_, read_cross, _) = send_rpc_with_headers(
        &f.app,
        "/mcp",
        Some(&tok_a_scoped),
        &[],
        "tools/call",
        json!({
            "name": "Explore",
            "arguments": {
                "code": format!(
                    "await tools.read({{ path: {} }});",
                    serde_json::to_string(&secret_b.to_string_lossy()).expect("json path")
                )
            }
        }),
    )
    .await;
    assert_eq!(
        read_cross["result"]["isError"], true,
        "seed={seed:#x}: cross-root read must fail"
    );
    let cross_txt = read_cross["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        !cross_txt.contains("BOB_ONLY_CANARY_9911"),
        "seed={seed:#x}: cross-root error leaked secret content"
    );

    // Bob2 cannot inspect Alice2's recovery task.
    let (_, b_rec, _) = send_rpc_with_headers(
        &f.app,
        "/mcp",
        Some(&tok_b_scoped),
        &[],
        "tools/call",
        json!({"name": "Exec", "arguments": {"code": format!("await tools.recover({{ id: {:?} }});", task_id)}}),
    )
    .await;
    assert_eq!(
        b_rec["result"]["isError"], true,
        "seed={seed:#x}: cross-principal Recover must fail: {b_rec}"
    );

    // 3. Revocation & rotation take effect immediately via CachedStore.
    let mut store = Store::load(&f.auth_file).expect("reload store");
    let (rot_id, tok_rot) = store
        .issue("alice2", "Alice2-rot", vec!["write".into()], Some(600))
        .expect("issue rotated");
    store.credentials.get_mut(&id_a).expect("old cred").revoked = true;
    store.save(&f.auth_file).expect("save revoked");

    let (status_old, _, _) = send_rpc_with_headers(
        &f.app,
        "/mcp",
        Some(&tok_a_scoped),
        &[],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(
        status_old,
        StatusCode::UNAUTHORIZED,
        "seed={seed:#x}: revoked token must return 401"
    );

    let (status_rot, rot_task, _) = send_rpc_with_headers(
        &f.app,
        "/mcp",
        Some(&tok_rot),
        &[],
        "tools/call",
        json!({"name": "Exec", "arguments": {"code": format!("const r = await tools.recover({{ id: {:?} }}); text(r.source_task_id);", task_id)}}),
    )
    .await;
    assert_eq!(
        status_rot,
        StatusCode::OK,
        "seed={seed:#x}: rotated token ok"
    );
    assert_eq!(
        rot_task["result"]["isError"], false,
        "seed={seed:#x}: rotated credential should still see same principal's task: {rot_task}"
    );

    // Expire rotated credential -> 401.
    store
        .credentials
        .get_mut(&rot_id)
        .expect("rot cred")
        .expires_at = Some(crate::auth::now());
    store.save(&f.auth_file).expect("save expired");
    let (status_exp, _, _) =
        send_rpc_with_headers(&f.app, "/mcp", Some(&tok_rot), &[], "tools/list", json!({})).await;
    assert_eq!(
        status_exp,
        StatusCode::UNAUTHORIZED,
        "seed={seed:#x}: expired token must return 401"
    );
}
