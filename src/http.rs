use crate::{
    auth::{CachedStore, Principal},
    catalog,
    engine::Hand,
    operation::{Operation, OuterCancelArgs, OuterTasksArgs, TaskId},
};
use axum::{
    Router,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::*,
    service::RequestContext,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug)]
struct RequestPromptMode(Option<crate::config::PromptMode>);

fn principal(ctx: &RequestContext<RoleServer>) -> Result<Principal, ErrorData> {
    let mut p = ctx
        .extensions
        .get::<axum::http::request::Parts>()
        .and_then(|p| p.extensions.get::<Principal>())
        .cloned()
        .ok_or_else(|| ErrorData::internal_error("Missing authenticated request identity", None))?;
    if let Some(req_mode) = request_prompt_mode(ctx) {
        p.request_prompt_mode = Some(req_mode);
        p.prompt_mode = Some(req_mode);
    }
    Ok(p)
}

fn request_prompt_mode(ctx: &RequestContext<RoleServer>) -> Option<crate::config::PromptMode> {
    ctx.extensions
        .get::<axum::http::request::Parts>()
        .and_then(|p| p.extensions.get::<RequestPromptMode>())
        .and_then(|m| m.0)
}

fn parse_request_prompt_mode(
    raw: &str,
    err_msg: &'static str,
) -> std::result::Result<Option<crate::config::PromptMode>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(err_msg);
    }
    if trimmed.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    crate::config::PromptMode::parse(trimmed)
        .map(Some)
        .ok_or(err_msg)
}

fn extract_request_prompt_mode(
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
) -> std::result::Result<Option<crate::config::PromptMode>, &'static str> {
    const HEADER_ERR: &str =
        "Invalid X-Reach-Mode header; expected 'auto', 'code' (or 'local'), or 'remote'";
    const QUERY_ERR: &str =
        "Invalid mode query parameter; expected 'auto', 'code' (or 'local'), or 'remote'";

    let mut header_values = headers.get_all("x-reach-mode").iter();
    if let Some(first) = header_values.next() {
        if header_values.next().is_some() {
            return Err("Duplicate X-Reach-Mode header; provide at most one value");
        }
        let s = first.to_str().map_err(|_| HEADER_ERR)?;
        return parse_request_prompt_mode(s, HEADER_ERR);
    }
    if let Some(query) = uri.query() {
        let mut mode_value: Option<&str> = None;
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if k == "mode" {
                if mode_value.is_some() {
                    return Err("Duplicate mode query parameter; provide at most one value");
                }
                mode_value = Some(v);
            }
        }
        if let Some(v) = mode_value {
            return parse_request_prompt_mode(v, QUERY_ERR);
        }
    }
    Ok(None)
}
/// RFC 7235 authentication schemes are case-insensitive.
fn bearer_token(value: &str) -> Option<&str> {
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then_some(token.trim_start())
}
async fn resolve_effective_default_cwd(
    hand: &Hand,
    p: &Principal,
) -> Result<Option<std::path::PathBuf>, ErrorData> {
    let base_policy = hand.base_policy.clone();
    let cfg = hand.config.clone();
    let p_for_cwd = p.clone();
    tokio::task::spawn_blocking(move || {
        let resolved = crate::policy::Policy::with_base(&base_policy, &cfg, &p_for_cwd)
            .ok()
            .and_then(|pol| pol.effective_default_cwd_if_allowed(&cfg, &p_for_cwd))
            .or_else(|| {
                (p_for_cwd.path_mode != crate::auth::PathMode::Deny)
                    .then(|| base_policy.effective_default_cwd(&cfg, &p_for_cwd))
            });
        resolved.map(|d| crate::policy::clean_path(&d))
    })
    .await
    .map_err(|_| ErrorData::internal_error("Failed to resolve default working directory", None))
}

enum OuterOp {
    Exec {
        read_only: bool,
        args: crate::code_mode::ExecArgs,
    },
    Wait(crate::code_mode::WaitArgs),
    CancelCell(String),
    InspectTask {
        task_id: uuid::Uuid,
        wait_seconds: u64,
    },
    Operation(Operation),
}

fn attach_signature(mut err: crate::error::Failure, name: &str) -> crate::error::Failure {
    if let Some(sig) = catalog::signature(name) {
        err.recovery = format!("Signature: {sig}");
    }
    err
}

/// Emit SSE progress keepalives ONLY when the client supplied a progressToken AND
/// the operation runs > 2s, preserving fast application/json for quick calls.
fn spawn_progress_keepalive(
    ctx: &RequestContext<RoleServer>,
    op_label: String,
) -> (CancellationToken, Option<tokio::task::JoinHandle<()>>) {
    let stop = CancellationToken::new();
    let handle = ctx.meta.get_progress_token().map(|token| {
        let stop_inner = stop.clone();
        let ct_inner = ctx.ct.clone();
        let peer_inner = ctx.peer.clone();
        tokio::spawn(async move {
            let started_at = Instant::now();
            tokio::select! {
                _ = stop_inner.cancelled() => return,
                _ = ct_inner.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
            let mut interval = tokio::time::interval(Duration::from_secs(3));
            loop {
                tokio::select! {
                    _ = stop_inner.cancelled() => break,
                    _ = ct_inner.cancelled() => break,
                    _ = interval.tick() => {
                        let elapsed = started_at.elapsed().as_secs();
                        let param =
                            ProgressNotificationParam::new(token.clone(), elapsed as f64)
                                .with_message(format!("{op_label} running ({elapsed}s)"));
                        if peer_inner.notify_progress(param).await.is_err() {
                            break;
                        }
                    }
                }
            }
        })
    });
    (stop, handle)
}

fn render_cell_outcome(
    cell: crate::code_mode::CellOutput,
) -> (String, Value, bool, Vec<ContentBlock>) {
    let (text, raw_images) = cell.render();
    let images: Vec<ContentBlock> = raw_images
        .into_iter()
        .map(|(data, mime_type)| ContentBlock::image(data, mime_type))
        .collect();
    let is_err = cell.is_error();
    let value = serde_json::to_value(cell.structured_meta()).expect("cell meta");
    (text, value, is_err, images)
}

fn render_reply_outcome(
    reply: crate::operation::Reply,
) -> (String, Value, bool, Vec<ContentBlock>) {
    let images: Vec<ContentBlock> = reply
        .images()
        .into_iter()
        .map(|i| ContentBlock::image(i.data.clone(), i.mime_type.clone()))
        .collect();
    let text = crate::format::reply(&reply);
    let value = operation_structured_meta(&reply);
    (text, value, reply.execution_failed(), images)
}

impl Hand {
    fn decode_outer_op(
        &self,
        p: &Principal,
        name: &str,
        arguments: Value,
    ) -> crate::error::Result<OuterOp> {
        let decode_outer = |err: serde_json::Error| {
            attach_signature(crate::error::Failure::invalid(err.to_string()), name)
        };
        match name {
            "Explore" | "Exec" => {
                let args: crate::code_mode::ExecArgs =
                    serde_json::from_value(arguments).map_err(decode_outer)?;
                Ok(OuterOp::Exec {
                    read_only: name == "Explore",
                    args,
                })
            }
            "Wait" => {
                let args: crate::code_mode::WaitArgs =
                    serde_json::from_value(arguments).map_err(decode_outer)?;
                Ok(OuterOp::Wait(args))
            }
            "Tasks" => {
                let args: OuterTasksArgs =
                    serde_json::from_value(arguments).map_err(decode_outer)?;
                let is_non_shell_inspect = args.task_id.is_some_and(|tid| {
                    args.stdout_offset.is_none()
                        && args.stderr_offset.is_none()
                        && !args.tail
                        && args.encoding.is_none()
                        && args.limit.is_none()
                        && args.cwd.is_none()
                        && self
                            .jobs
                            .owned_tool(&p.id, tid)
                            .is_some_and(|k| k != crate::operation::Kind::Shell)
                });
                if is_non_shell_inspect {
                    Ok(OuterOp::InspectTask {
                        task_id: args.task_id.expect("checked is_some_and"),
                        wait_seconds: args.wait_seconds.map(|n| n.get()).unwrap_or(0),
                    })
                } else {
                    let op = args
                        .into_operation()
                        .map_err(|err| attach_signature(err, name))?;
                    Ok(OuterOp::Operation(op))
                }
            }
            "Cancel" => {
                let args: OuterCancelArgs =
                    serde_json::from_value(arguments).map_err(decode_outer)?;
                match (args.cell_id, args.task_id) {
                    (Some(cell_id), None) if !cell_id.trim().is_empty() => {
                        Ok(OuterOp::CancelCell(cell_id))
                    }
                    (None, Some(task_id)) => {
                        Ok(OuterOp::Operation(Operation::Cancel(TaskId { task_id })))
                    }
                    _ => Err(attach_signature(
                        crate::error::Failure::invalid(
                            "Provide exactly one of `cell_id` or `task_id`",
                        ),
                        name,
                    )),
                }
            }
            _ => Err(crate::error::Failure::invalid("Unknown tool")),
        }
    }
}

impl ServerHandler for Hand {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("reach", env!("CARGO_PKG_VERSION")));
        info.protocol_version = ProtocolVersion::V_2025_11_25;
        info
    }
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(&[
            ProtocolVersion::V_2025_03_26,
            ProtocolVersion::V_2025_06_18,
            ProtocolVersion::V_2025_11_25,
        ])
    }
    async fn initialize(
        &self,
        request: InitializeRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<InitializeResult, ErrorData> {
        let p = principal(&ctx)?;
        ctx.peer.set_peer_info(request.clone());
        let mut info = self.negotiate_initialize(&request)?;
        let default_cwd = resolve_effective_default_cwd(self, &p).await?;
        let mode = self
            .config
            .resolve_prompt_mode(request_prompt_mode(&ctx), p.prompt_mode);
        let host_label =
            (mode == crate::config::PromptMode::Remote).then(|| self.config.effective_host_label());
        info.instructions = Some(catalog::guide_with_mode(
            &p,
            default_cwd.as_deref().unwrap_or(std::path::Path::new("")),
            self.config.shell,
            mode,
            host_label.as_deref(),
        ));
        Ok(info)
    }
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let p = principal(&ctx)?;
        let default_cwd = resolve_effective_default_cwd(self, &p).await?;
        let mode = self
            .config
            .resolve_prompt_mode(request_prompt_mode(&ctx), p.prompt_mode);
        let host_label =
            (mode == crate::config::PromptMode::Remote).then(|| self.config.effective_host_label());
        Ok(ListToolsResult {
            tools: catalog::exposed_with_env_and_mode(
                &p,
                default_cwd.as_deref(),
                self.config.shell,
                mode,
                host_label.as_deref(),
            ),
            ..Default::default()
        })
    }
    fn get_tool(&self, name: &str) -> Option<Tool> {
        catalog::code_mode_placeholders()
            .into_iter()
            .find(|t| t.name == name)
    }
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let p = principal(&ctx)?;
        let started = Instant::now();
        let name = request.name.to_string();
        let arguments = Value::Object(request.arguments.unwrap_or_default());
        if !catalog::exposes(&p, &name) {
            return Err(ErrorData::invalid_params(
                "Tool is not exposed for this credential",
                None,
            ));
        }
        let audit_operation = name.clone();
        let request_ct = ctx.ct.clone();
        let outcome: crate::error::Result<(String, Value, bool, Vec<ContentBlock>)> = async {
            let outer_op = self.decode_outer_op(&p, &name, arguments)?;
            let (progress_stop, progress_task) =
                spawn_progress_keepalive(&ctx, audit_operation.clone());
            let _progress_guard = progress_stop.clone().drop_guard();
            let exec_outcome = match outer_op {
                OuterOp::Exec { read_only, args } => tokio::select! {
                    res = self.code_mode.execute(self.clone(), p.clone(), read_only, args) => res.map(render_cell_outcome),
                    _ = request_ct.cancelled() => Err(crate::error::Failure::new(
                        crate::error::Code::Interrupted,
                        "Request cancelled by client",
                        "Use Wait or Tasks if the started operation is still running.",
                    )),
                },
                OuterOp::Wait(args) => tokio::select! {
                    res = self.code_mode.wait(&p, args) => res.map(render_cell_outcome),
                    _ = request_ct.cancelled() => Err(crate::error::Failure::new(
                        crate::error::Code::Interrupted,
                        "Request cancelled by client",
                        "Retry Wait if you still need the cell output.",
                    )),
                },
                OuterOp::CancelCell(cell_id) => self
                    .code_mode
                    .cancel_cell(&p, &cell_id)
                    .await
                    .map(render_cell_outcome),
                OuterOp::InspectTask {
                    task_id,
                    wait_seconds,
                } => self
                    .inspect_task_with_ct(&p, task_id, wait_seconds, Some(request_ct.clone()))
                    .await
                    .map(render_reply_outcome),
                OuterOp::Operation(op) => self
                    .execute_operation_with_ct(&p, op, Some(request_ct.clone()))
                    .await
                    .map(render_reply_outcome),
            };
            progress_stop.cancel();
            if let Some(handle) = progress_task {
                let _ = handle.await;
            }
            exec_outcome
        }
        .await;
        let (text, value, error, images) = match outcome {
            Ok(r) => r,
            Err(error) => (
                crate::format::failure(&error),
                json!({"kind":"rejected","code":error.code}),
                true,
                Vec::new(),
            ),
        };
        self.audit.try_record(&p, &audit_operation, started, !error);
        let mut blocks: Vec<ContentBlock> = Vec::with_capacity(1 + images.len());
        blocks.push(ContentBlock::text(text));
        blocks.extend(images);
        let mut result = CallToolResult::success(blocks);
        result.structured_content = Some(value);
        result.is_error = Some(error);
        Ok(result.into())
    }
}
fn phase_error(phase: &crate::jobs::Phase) -> Option<&crate::error::Failure> {
    match phase {
        crate::jobs::Phase::Failed { error, .. }
        | crate::jobs::Phase::Interrupted { error }
        | crate::jobs::Phase::Unknown { error, .. } => Some(error),
        _ => None,
    }
}

fn insert_report_base(obj: &mut serde_json::Map<String, Value>, r: &crate::jobs::Report) {
    obj.insert("task_id".into(), json!(r.task_id));
    obj.insert("tool".into(), json!(r.tool));
    obj.insert(
        "status".into(),
        json!(crate::jobs::wire_status(r.tool, r.phase.status())),
    );
    if let Some(code) = r.phase.command().and_then(|c| c.exit_code) {
        obj.insert("exit_code".into(), json!(code));
    }
}

fn report_structured_meta(r: &crate::jobs::Report) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    insert_report_base(&mut obj, r);
    if r.recovery_available {
        obj.insert("recovery_available".into(), json!(true));
    }
    if matches!(
        r.phase,
        crate::jobs::Phase::Cancelled {
            not_started: true,
            ..
        }
    ) {
        obj.insert("not_started".into(), json!(true));
    }
    if let Some(error) = phase_error(&r.phase) {
        obj.insert("error".into(), json!(error));
    }
    serde_json::Value::Object(obj)
}

fn operation_structured_meta(reply: &crate::operation::Reply) -> serde_json::Value {
    match reply {
        crate::operation::Reply::Tasks(crate::results::TasksReply::List(l)) => {
            let mut obj = serde_json::Map::new();
            obj.insert("total".into(), json!(l.total));
            obj.insert("shown".into(), json!(l.tasks.len()));
            if let Some(cwd) = &l.cwd {
                obj.insert("cwd".into(), json!(cwd));
            }
            serde_json::Value::Object(obj)
        }
        crate::operation::Reply::Tasks(crate::results::TasksReply::Task(r)) => {
            report_structured_meta(r)
        }
        crate::operation::Reply::Cancel(r) => report_structured_meta(&r.0),
        crate::operation::Reply::Poll(p) => {
            let mut obj = serde_json::Map::new();
            insert_report_base(&mut obj, &p.task);
            obj.insert(
                "stdout_next_offset".into(),
                json!(p.output.stdout.next_offset),
            );
            obj.insert(
                "stderr_next_offset".into(),
                json!(p.output.stderr.next_offset),
            );
            obj.insert("stdout_has_more".into(), json!(p.output.stdout.has_more));
            obj.insert("stderr_has_more".into(), json!(p.output.stderr.has_more));
            obj.insert(
                "error_context_count".into(),
                json!(p.task.phase.command().map_or(0, |c| c.error_context.len())),
            );
            if let Some(error) = phase_error(&p.task.phase) {
                obj.insert("error".into(), json!(error));
            }
            serde_json::Value::Object(obj)
        }
        other => serde_json::to_value(other).expect("typed reply"),
    }
}

#[derive(Clone)]
struct Guard {
    config: Arc<crate::Config>,
    auth: Arc<CachedStore>,
    limits: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    unauth_limits: Arc<Mutex<VecDeque<Instant>>>,
}

fn prune_window(bucket: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while bucket
        .front()
        .is_some_and(|t| now.saturating_duration_since(*t) >= window)
    {
        bucket.pop_front();
    }
}

fn check_window_slot(bucket: &mut VecDeque<Instant>, now: Instant, limit: usize) -> Option<u64> {
    if bucket.len() >= limit {
        let retry_after = bucket
            .front()
            .map(|oldest| 60u64.saturating_sub(now.saturating_duration_since(*oldest).as_secs()))
            .unwrap_or(1)
            .max(1);
        return Some(retry_after);
    }
    bucket.push_back(now);
    None
}

fn check_unauth_rate_limit(guard: &Guard) -> Option<u64> {
    let now = Instant::now();
    let window = Duration::from_secs(60);
    let limit = guard.config.requests_per_minute.clamp(1, 60) as usize;
    let mut bucket = guard.unauth_limits.lock().expect("unauth rate lock");
    prune_window(&mut bucket, now, window);
    check_window_slot(&mut bucket, now, limit)
}

fn check_auth_rate_limit(guard: &Guard, credential_id: &str) -> Option<u64> {
    let now = Instant::now();
    let window = Duration::from_secs(60);
    let mut limits = guard.limits.lock().expect("rate lock");
    limits.retain(|_, q| {
        prune_window(q, now, window);
        !q.is_empty()
    });
    let bucket = limits.entry(credential_id.to_owned()).or_default();
    check_window_slot(bucket, now, guard.config.requests_per_minute as usize)
}

fn reject(status: StatusCode, message: &str, retry_after: Option<u64>) -> Response {
    let mut response = (status, axum::Json(json!({"error":message}))).into_response();
    if status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static("Bearer realm=\"reach\""),
        );
    }
    if let Some(secs) = retry_after
        && let Ok(val) = header::HeaderValue::from_str(&secs.max(1).to_string())
    {
        response.headers_mut().insert(header::RETRY_AFTER, val);
    }
    response
}

fn reject_unauthorized(guard: &Guard) -> Response {
    if let Some(retry_after) = check_unauth_rate_limit(guard) {
        return reject(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many unauthorized requests",
            Some(retry_after),
        );
    }
    reject(StatusCode::UNAUTHORIZED, "Unauthorized", None)
}

async fn authenticate(State(guard): State<Guard>, mut request: Request, next: Next) -> Response {
    if request.headers().contains_key(header::ORIGIN) {
        return reject(
            StatusCode::FORBIDDEN,
            "Browser origins are not allowed",
            None,
        );
    }
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.contains('@'))
        .and_then(|v| v.parse::<axum::http::uri::Authority>().ok());
    if !host.as_ref().is_some_and(|h| {
        let bare = h.host().trim_matches(['[', ']']);
        bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1" || bare == "::1"
    }) {
        return reject(StatusCode::FORBIDDEN, "Invalid local host", None);
    }
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(bearer_token)
        .filter(|t| crate::auth::is_valid_token_format(t));
    let Some(token) = token else {
        return reject_unauthorized(&guard);
    };
    let store = match guard.auth.load().await {
        Ok(s) => s,
        Err(_) => {
            return reject(
                StatusCode::SERVICE_UNAVAILABLE,
                "Credential store unavailable",
                None,
            );
        }
    };
    let Some(p) = store.authenticate(token) else {
        return reject_unauthorized(&guard);
    };
    if let Some(retry_after) = check_auth_rate_limit(&guard, &p.credential_id) {
        return reject(
            StatusCode::TOO_MANY_REQUESTS,
            "Request rate exceeded",
            Some(retry_after),
        );
    }
    let req_mode = match extract_request_prompt_mode(request.headers(), request.uri()) {
        Ok(mode) => mode,
        Err(msg) => return reject(StatusCode::BAD_REQUEST, msg, None),
    };
    request.extensions_mut().insert(RequestPromptMode(req_mode));
    request.extensions_mut().insert(p);
    next.run(request).await
}
fn accepts_gzip(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|part| {
            let mut segs = part.split(';');
            let enc = segs.next().unwrap_or("").trim();
            if !enc.eq_ignore_ascii_case("gzip") {
                return false;
            }
            !segs.any(|p| {
                let p = p.trim();
                p.starts_with("q=0") && !p.starts_with("q=0.")
                    || p == "q=0.0"
                    || p == "q=0.00"
                    || p == "q=0.000"
            })
        })
}

fn gzip_bytes(raw: &[u8]) -> Option<Vec<u8>> {
    let mut encoder = flate2::write::GzEncoder::new(
        Vec::with_capacity((raw.len() / 2).max(256)),
        flate2::Compression::fast(),
    );
    std::io::Write::write_all(&mut encoder, raw).ok()?;
    encoder.finish().ok()
}

/// Transparently gzip-compress JSON responses > 1 KiB when the client sends `Accept-Encoding: gzip`.
/// Never buffers or touches `text/event-stream` SSE responses so progress notifications flush live.
async fn compress_json_response(request: Request, next: Next) -> Response {
    let want_gzip = accepts_gzip(request.headers());
    let response = next.run(request).await;
    if !want_gzip || response.headers().contains_key(header::CONTENT_ENCODING) {
        return response;
    }
    let is_json = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.get(..16)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("application/json"))
        });
    if !is_json {
        return response;
    }
    const MAX_COMPRESS_BYTES: usize = 32 * 1024 * 1024;
    if let Some(cl) = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        && cl > MAX_COMPRESS_BYTES
    {
        return response;
    }
    if axum::body::HttpBody::size_hint(response.body()).lower() > MAX_COMPRESS_BYTES as u64 {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_COMPRESS_BYTES).await else {
        return reject(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Response body error",
            None,
        );
    };
    let compressed = if bytes.len() <= 1024 {
        None
    } else if bytes.len() > 64 * 1024 {
        let raw = bytes.clone();
        tokio::task::spawn_blocking(move || gzip_bytes(&raw))
            .await
            .ok()
            .flatten()
    } else {
        gzip_bytes(&bytes)
    };
    let Some(compressed) = compressed.filter(|c| c.len() < bytes.len()) else {
        return Response::from_parts(parts, axum::body::Body::from(bytes));
    };
    parts.headers.insert(
        header::CONTENT_ENCODING,
        header::HeaderValue::from_static("gzip"),
    );
    parts.headers.append(
        header::VARY,
        header::HeaderValue::from_static("accept-encoding"),
    );
    if let Ok(len) = header::HeaderValue::from_str(&compressed.len().to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, len);
    } else {
        parts.headers.remove(header::CONTENT_LENGTH);
    }
    Response::from_parts(parts, axum::body::Body::from(compressed))
}

pub fn router(hand: Hand, stop: CancellationToken) -> Router {
    let guard = Guard {
        auth: hand.auth_cache.clone(),
        config: hand.config.clone(),
        limits: Arc::new(Mutex::new(HashMap::new())),
        unauth_limits: Arc::new(Mutex::new(VecDeque::new())),
    };
    let service: StreamableHttpService<Hand, LocalSessionManager> = StreamableHttpService::new(
        move || Ok(hand.clone()),
        Default::default(),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_sse_keep_alive(Some(Duration::from_secs(15)))
            .with_max_request_body_bytes(16 * 1024 * 1024)
            .with_cancellation_token(stop)
            .with_allowed_hosts(["localhost", "127.0.0.1", "::1"]),
    );
    Router::new()
        .nest_service("/mcp", service)
        .route(
            "/health",
            get(|| async {
                axum::Json(json!({"status":"ok","server":"reach","version":env!("CARGO_PKG_VERSION"),"stateless":true}))
            }),
        )
        .layer(middleware::from_fn_with_state(guard, authenticate))
        .layer(middleware::from_fn(compress_json_response))
}
