use crate::{Config, auth::Store, engine::Hand};
use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

struct Fixture {
    root: tempfile::TempDir,
    app: Router,
    a: String,
    b: String,
    read: String,
    auth: std::path::PathBuf,
}
fn fixture(rate: u32) -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let auth = root.path().join("credentials.json");
    let mut store = Store::default();
    let (_, a) = store.issue("a", "A", vec!["*".into()], Some(600)).unwrap();
    let (_, b) = store.issue("b", "B", vec!["*".into()], Some(600)).unwrap();
    let (_, read) = store
        .issue("reader", "read", vec!["read".into()], Some(600))
        .unwrap();
    store.save(&auth).unwrap();
    let config = Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        auth_file: auth.clone(),
        default_cwd: root.path().to_path_buf(),
        state_dir: root.path().join("state"),
        ssh: None,
        allowed_hosts: vec![],
        requests_per_minute: rate,
        admin: None,
        protected_paths: vec![],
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
    let hand = Hand::open(config).unwrap();
    Fixture {
        app: crate::http::router(hand, CancellationToken::new()),
        root,
        a,
        b,
        read,
        auth,
    }
}
async fn rpc(
    f: &Fixture,
    token: Option<&str>,
    method: &str,
    params: Value,
) -> (StatusCode, Value, HeaderMap) {
    let mut req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25");
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let response = f
        .app
        .clone()
        .oneshot(
            req.body(Body::from(
                json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string(),
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body, headers)
}
async fn tool(f: &Fixture, token: &str, name: &str, args: Value) -> Value {
    let (status, body, _) = rpc(
        f,
        Some(token),
        "tools/call",
        json!({"name":name,"arguments":args}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    body
}
/// Helper: extract `result.content[0].text` from a `tools/call` JSON-RPC response.
fn result_text(resp: &Value) -> &str {
    resp["result"]["content"][0]["text"]
        .as_str()
        .expect("content[0].text")
}

/// Helper: extract `cell_id` from a yielded Code Mode cell response text.
fn yielded_cell_id(resp: &Value) -> String {
    let txt = result_text(resp);
    let rest = txt
        .strip_prefix("Script running with id ")
        .unwrap_or_else(|| panic!("expected yielded cell header, got: {txt}"));
    rest.split('.')
        .next()
        .expect("cell_id before period")
        .to_string()
}

/// Helper: extract the JSON value emitted via `text(JSON.stringify(...))` from a completed cell.
fn cell_json(resp: &Value) -> Value {
    let txt = result_text(resp);
    let (_, body) = txt.split_once("Output:\n").expect("Output: section");
    let first = body.lines().next().unwrap_or("").trim();
    serde_json::from_str(first).unwrap_or_else(|e| panic!("invalid cell json ({e}): {body}"))
}

mod auth_and_lifecycle;
mod core_mcp;
mod default_cwd;
mod policy_and_isolation;
mod surface_and_prompt;
mod v32_transfer_media_git;
mod v33_ergonomics_security;
