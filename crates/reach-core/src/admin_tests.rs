use crate::{
    Config,
    auth::{self, Store},
    config::AdminConfig,
    engine::Hand,
};
use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

struct Fixture {
    _root: tempfile::TempDir,
    config: Config,
    admin: AdminConfig,
    hand: Hand,
    app: Router,
    mcp_token: String,
}
fn fixture() -> Fixture {
    fixture_with_login_limit(None)
}
fn fixture_with_login_limit(login_limit: Option<usize>) -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("project");
    let private = project.join(".private");
    std::fs::create_dir_all(&private).unwrap();
    let auth = private.join("credentials.json");
    let mut store = Store::default();
    let (_, token) = store
        .issue("agent", "Agent", vec!["read".into()], Some(600))
        .unwrap();
    store.save(&auth).unwrap();
    std::fs::write(private.join("secret.txt"), "NEVER_LEAK_PRIVATE_MARKER").unwrap();
    std::fs::write(project.join("hello.txt"), "hello").unwrap();
    let admin = AdminConfig {
        listen: "127.0.0.1:42374".parse().unwrap(),
        tickets_file: private.join("login-tickets.json"),
    };
    let config = Config {
        listen: "127.0.0.1:42373".parse().unwrap(),
        auth_file: auth,
        default_cwd: project,
        state_dir: private.join("state"),
        ssh: None,
        allowed_hosts: vec![],
        requests_per_minute: 240,
        admin: Some(admin.clone()),
        protected_paths: vec![private],
        protect_sensitive_paths: true,
        shell: Default::default(),
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        connect_status_file: None,
    };
    let hand = Hand::open(config.clone()).unwrap();
    let app = match login_limit {
        Some(limit) => {
            crate::admin::router_for_test_with_login_limit(hand.clone(), admin.clone(), limit)
        }
        None => crate::admin::router(hand.clone(), admin.clone()),
    };
    Fixture {
        _root: root,
        config,
        admin,
        hand,
        app,
        mcp_token: token,
    }
}
async fn request(
    f: &Fixture,
    path: &str,
    body: Option<Value>,
    cookie: Option<&str>,
    session: Option<&str>,
    csrf: Option<&str>,
    origin: Option<&str>,
) -> (StatusCode, Value, HeaderMap) {
    let mut req = Request::builder()
        .uri(path)
        .header("host", f.admin.listen.to_string());
    if let Some(c) = cookie {
        req = req.header("cookie", c);
    }
    if let Some(s) = session {
        req = req.header("x-reach-session", s);
    }
    if let Some(c) = csrf {
        req = req.header("x-reach-csrf", c);
    }
    if let Some(o) = origin {
        req = req.header("origin", o);
    }
    let body = if let Some(body) = body {
        req = req
            .method("POST")
            .header("content-type", "application/json");
        Body::from(body.to_string())
    } else {
        Body::empty()
    };
    let response = f
        .app
        .clone()
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or_default(),
        headers,
    )
}
async fn login(f: &Fixture) -> (String, String, String) {
    let url = crate::admin::login_url(&f.admin).unwrap();
    let ticket = url.split("#ticket=").nth(1).unwrap();
    let (s, b, h) = request(
        f,
        "/api/login",
        Some(json!({"ticket":ticket})),
        None,
        None,
        None,
        Some("http://127.0.0.1:42374"),
    )
    .await;
    assert_eq!(s, 200);
    let set = h.get("set-cookie").unwrap().to_str().unwrap();
    assert!(set.starts_with("reach_admin_42374="));
    assert!(set.contains("HttpOnly") && set.contains("SameSite=Strict"));
    (
        set.split(';').next().unwrap().to_string(),
        b["session"].as_str().unwrap().to_string(),
        b["csrf"].as_str().unwrap().to_string(),
    )
}
fn assert_security_headers(headers: &HeaderMap) {
    assert!(headers.contains_key("content-security-policy"));
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}

#[derive(Default)]
struct RequestHeaders<'a> {
    cookie: Option<&'a str>,
    session: Option<&'a str>,
    csrf: Option<&'a str>,
    origin: Option<&'a str>,
}

async fn request_with_method(
    f: &Fixture,
    method: &str,
    path: &str,
    body: Option<Value>,
    headers: RequestHeaders<'_>,
) -> (StatusCode, String, HeaderMap) {
    let RequestHeaders {
        cookie,
        session,
        csrf,
        origin,
    } = headers;
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", f.admin.listen.to_string());
    if let Some(c) = cookie {
        req = req.header("cookie", c);
    }
    if let Some(s) = session {
        req = req.header("x-reach-session", s);
    }
    if let Some(c) = csrf {
        req = req.header("x-reach-csrf", c);
    }
    if let Some(o) = origin {
        req = req.header("origin", o);
    }
    let body = if let Some(body) = body {
        req = req.header("content-type", "application/json");
        Body::from(body.to_string())
    } else {
        Body::empty()
    };
    let response = f
        .app
        .clone()
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        String::from_utf8_lossy(&bytes).into_owned(),
        headers,
    )
}

async fn mcp_call_tool(
    mcp_app: &Router,
    token: &str,
    name: &str,
    args: Value,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": args
                }
            })
            .to_string(),
        ))
        .unwrap();
    let resp = mcp_app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val: Value = serde_json::from_slice(&bytes).unwrap_or_default();
    (status, val)
}

mod auth_and_sessions;
mod policy_and_cwd;
mod telemetry;
