//! Shared Axum `/mcp` JSON-RPC and `/files` HTTP client helpers for integration tests.

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

/// Send a JSON-RPC 2.0 `POST` request to `uri` (e.g. `"/mcp"`) with `Bearer {token}` and optional extra headers.
pub async fn mcp_rpc_with_headers(
    app: &Router,
    uri: &str,
    token: &str,
    method: &str,
    params: Value,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("host", "127.0.0.1:42373")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("authorization", format!("Bearer {token}"));
    for &(k, v) in extra_headers {
        builder = builder.header(k, v);
    }
    let req = builder
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params,
            })
            .to_string(),
        ))
        .expect("build MCP JSON-RPC request");
    let resp = app.clone().oneshot(req).await.expect("oneshot MCP router");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

/// Send a standard JSON-RPC 2.0 `POST` request to `uri` with `Bearer {token}`.
pub async fn mcp_rpc(
    app: &Router,
    uri: &str,
    token: &str,
    method: &str,
    params: Value,
) -> (StatusCode, Value) {
    mcp_rpc_with_headers(app, uri, token, method, params, &[]).await
}

/// Call an outer MCP tool (`tools/call`) on `/mcp` and assert `HTTP 200 OK`.
pub async fn mcp_call_tool(app: &Router, token: &str, name: &str, arguments: Value) -> Value {
    let (status, body) = mcp_rpc(
        app,
        "/mcp",
        token,
        "tools/call",
        json!({ "name": name, "arguments": arguments }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "MCP tools/call `{name}` HTTP error: {body}"
    );
    body
}

/// Extract `result.content[0].text` from a JSON-RPC `tools/call` response.
pub fn extract_tool_text(resp: &Value) -> &str {
    resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
}
