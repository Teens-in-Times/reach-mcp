mod middleware;

#[cfg(test)]
pub(crate) use middleware::percent_decode_utf8;
use middleware::{
    Guard, RequestDefaultCwd, RequestPromptMode, RequestToolSurface, authenticate,
    compress_json_response,
};

use crate::{auth::Principal, catalog, engine::Hand, operation::CancelArgs};
use axum::{Router, middleware as axum_middleware, routing::get};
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
    if let Some(req_surface) = request_tool_surface(ctx) {
        p.request_tool_surface = Some(req_surface);
    }
    if let Some(req_cwd) = request_default_cwd(ctx) {
        p.request_default_cwd = Some(req_cwd);
    }
    Ok(p)
}

fn request_prompt_mode(ctx: &RequestContext<RoleServer>) -> Option<crate::config::PromptMode> {
    ctx.extensions
        .get::<axum::http::request::Parts>()
        .and_then(|p| p.extensions.get::<RequestPromptMode>())
        .and_then(|m| m.0)
}

fn request_tool_surface(ctx: &RequestContext<RoleServer>) -> Option<crate::types::ToolSurface> {
    ctx.extensions
        .get::<axum::http::request::Parts>()
        .and_then(|p| p.extensions.get::<RequestToolSurface>())
        .and_then(|s| s.0)
}

fn request_default_cwd(ctx: &RequestContext<RoleServer>) -> Option<std::path::PathBuf> {
    ctx.extensions
        .get::<axum::http::request::Parts>()
        .and_then(|p| p.extensions.get::<RequestDefaultCwd>())
        .and_then(|c| c.0.clone())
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
                (p_for_cwd.request_default_cwd.is_none()
                    && p_for_cwd.path_mode != crate::auth::PathMode::Deny)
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
    WaitList {
        include_closed: bool,
    },
    WaitCell {
        id: String,
        wait_ms: Option<u64>,
        max_output_tokens: Option<usize>,
    },
    WaitProc {
        id: String,
        wait_ms: Option<u64>,
        max_output_tokens: Option<usize>,
    },
    CancelCell(String),
    CancelProc(uuid::Uuid),
}

fn attach_signature(mut err: crate::error::Failure, name: &str) -> crate::error::Failure {
    if let Some(sig) = catalog::signature(name) {
        err.recovery = format!("Signature: {sig}");
    }
    err
}

fn reject_duplicate_aliases(
    arguments: &Value,
    pairs: &[(&str, &str)],
    tool_name: &str,
) -> crate::error::Result<()> {
    if let Some(obj) = arguments.as_object() {
        for &(canonical, alias) in pairs {
            if obj.contains_key(canonical) && obj.contains_key(alias) {
                return Err(attach_signature(
                    crate::error::Failure::invalid(format!(
                        "Conflicting duplicate arguments: provide `{canonical}` or `{alias}`, not both"
                    )),
                    tool_name,
                ));
            }
        }
    }
    Ok(())
}

async fn progress_keepalive_loop<F, Fut>(
    stop: CancellationToken,
    ct: CancellationToken,
    initial_delay: Duration,
    period: Duration,
    mut on_tick: F,
) where
    F: FnMut(u64) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let started_at = Instant::now();
    tokio::select! {
        _ = stop.cancelled() => return,
        _ = ct.cancelled() => return,
        _ = tokio::time::sleep(initial_delay) => {}
    }
    let mut interval = tokio::time::interval(period);
    loop {
        tokio::select! {
            _ = stop.cancelled() => break,
            _ = ct.cancelled() => break,
            _ = interval.tick() => {
                if !on_tick(started_at.elapsed().as_secs()).await {
                    break;
                }
            }
        }
    }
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
            progress_keepalive_loop(
                stop_inner,
                ct_inner,
                Duration::from_secs(2),
                Duration::from_secs(3),
                |elapsed| {
                    let param = ProgressNotificationParam::new(token.clone(), elapsed as f64)
                        .with_message(format!("{op_label} running ({elapsed}s)"));
                    let peer = peer_inner.clone();
                    async move { peer.notify_progress(param).await.is_ok() }
                },
            )
            .await;
        })
    });
    (stop, handle)
}

fn render_cell_outcome(cell: crate::code_mode::CellOutput) -> (String, bool, Vec<ContentBlock>) {
    let (text, raw_images) = cell.render();
    let images: Vec<ContentBlock> = raw_images
        .into_iter()
        .map(|(data, mime_type)| ContentBlock::image(data, mime_type))
        .collect();
    let is_err = cell.is_error();
    (text, is_err, images)
}

fn render_reply_outcome(reply: crate::results::Reply) -> (String, bool, Vec<ContentBlock>) {
    let images: Vec<ContentBlock> = reply
        .images()
        .into_iter()
        .map(|i| ContentBlock::image(i.data.clone(), i.mime_type.clone()))
        .collect();
    let text = crate::format::reply(&reply);
    (text, reply.execution_failed(), images)
}

impl Hand {
    fn decode_outer_op(
        &self,
        p: &Principal,
        surface: crate::types::ToolSurface,
        name: &str,
        arguments: Value,
    ) -> crate::error::Result<OuterOp> {
        let decode_outer = |err: serde_json::Error| {
            attach_signature(crate::error::Failure::invalid(err.to_string()), name)
        };
        match name {
            "Explore" | "Exec" => {
                reject_duplicate_aliases(&arguments, &[("yield_ms", "yield_time_ms")], name)?;
                let args: crate::code_mode::ExecArgs =
                    serde_json::from_value(arguments).map_err(decode_outer)?;
                let read_only = if name == "Explore" {
                    true
                } else if surface == crate::types::ToolSurface::Unified {
                    !catalog::has_mutating_scope(p)
                } else {
                    false
                };
                Ok(OuterOp::Exec { read_only, args })
            }
            "Wait" => {
                reject_duplicate_aliases(
                    &arguments,
                    &[("id", "cell_id"), ("wait_ms", "yield_time_ms")],
                    name,
                )?;
                let args: crate::code_mode::WaitArgs =
                    serde_json::from_value(arguments).map_err(decode_outer)?;
                match args.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    None => Ok(OuterOp::WaitList {
                        include_closed: args.include_closed,
                    }),
                    Some(id) if crate::types::is_cell_id(id) => Ok(OuterOp::WaitCell {
                        id: id.to_owned(),
                        wait_ms: args.wait_ms,
                        max_output_tokens: args.max_output_tokens,
                    }),
                    Some(id) if id.starts_with("p_") => {
                        let _ = crate::types::parse_proc_or_uuid(id).ok_or_else(|| {
                            attach_signature(
                                crate::error::Failure::invalid(format!(
                                    "Invalid process id '{id}'"
                                )),
                                name,
                            )
                        })?;
                        Ok(OuterOp::WaitProc {
                            id: id.to_owned(),
                            wait_ms: args.wait_ms,
                            max_output_tokens: args.max_output_tokens,
                        })
                    }
                    Some(id) => Err(attach_signature(
                        crate::error::Failure::invalid(format!(
                            "Invalid id `{id}`; expected `c_<hex>` (cell) or `p_<uuid>` (proc)"
                        )),
                        name,
                    )),
                }
            }
            "Cancel" => {
                let args: CancelArgs = serde_json::from_value(arguments).map_err(decode_outer)?;
                let id = args.id.trim();
                if crate::types::is_cell_id(id) {
                    Ok(OuterOp::CancelCell(id.to_owned()))
                } else if id.starts_with("p_") {
                    let uuid = crate::types::parse_proc_or_uuid(id).ok_or_else(|| {
                        attach_signature(
                            crate::error::Failure::invalid(format!("Invalid process id '{id}'")),
                            name,
                        )
                    })?;
                    Ok(OuterOp::CancelProc(uuid))
                } else {
                    Err(attach_signature(
                        crate::error::Failure::invalid(format!(
                            "Invalid id `{id}`; expected `c_<hex>` (cell) or `p_<uuid>` (proc)"
                        )),
                        name,
                    ))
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
        let surface = self
            .config
            .resolve_tool_surface(request_tool_surface(&ctx), p.tool_surface);
        let host_label =
            (mode == crate::config::PromptMode::Remote).then(|| self.config.effective_host_label());
        info.instructions = Some(catalog::guide_with_mode_and_surface(
            &p,
            default_cwd.as_deref().unwrap_or(std::path::Path::new("")),
            self.config.shell,
            mode,
            host_label.as_deref(),
            surface,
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
        let surface = self
            .config
            .resolve_tool_surface(request_tool_surface(&ctx), p.tool_surface);
        let host_label =
            (mode == crate::config::PromptMode::Remote).then(|| self.config.effective_host_label());
        Ok(ListToolsResult {
            tools: catalog::exposed_with_env_mode_and_surface(
                &p,
                default_cwd.as_deref(),
                self.config.shell,
                mode,
                host_label.as_deref(),
                surface,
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
        let surface = self
            .config
            .resolve_tool_surface(request_tool_surface(&ctx), p.tool_surface);
        if !catalog::exposes_with_surface(&p, surface, &name) {
            return Err(ErrorData::invalid_params(
                "Tool is not exposed for this credential",
                None,
            ));
        }
        let audit_operation = name.clone();
        let request_ct = ctx.ct.clone();
        let mut outer_err_code: Option<&'static str> = None;
        let outcome: crate::error::Result<(String, bool, Vec<ContentBlock>)> = async {
            if p.request_default_cwd.is_some() {
                let base_policy = self.base_policy.clone();
                let cfg = self.config.clone();
                let p_check = p.clone();
                tokio::task::spawn_blocking(move || {
                    base_policy.resolve_default_cwd(&cfg, &p_check)
                })
                .await
                .map_err(|_| {
                    crate::error::Failure::new(
                        crate::error::Code::Internal,
                        "Failed to validate requested default working directory",
                        "Retry the request or omit X-Reach-Cwd.",
                    )
                })??;
            }
            let outer_op = self.decode_outer_op(&p, surface, &name, arguments)?;
            let (progress_stop, progress_task) =
                spawn_progress_keepalive(&ctx, audit_operation.clone());
            let _progress_guard = progress_stop.clone().drop_guard();
            let exec_outcome = match outer_op {
                OuterOp::Exec { read_only, args } => tokio::select! {
                    res = self.code_mode.execute(Arc::new(self.clone()), p.clone(), read_only, args) => res.map(render_cell_outcome),
                    _ = request_ct.cancelled() => Err(crate::error::Failure::new(
                        crate::error::Code::Interrupted,
                        "Request cancelled by client",
                        "Use Wait({ id }) if the started cell is still running.",
                    )),
                },
                OuterOp::WaitList { include_closed } => {
                    let cells = self.code_mode.list_cells(&p.credential_id, include_closed);
                    let procs = if p.allows("ProcRead") {
                        let terms = self.terminals.clone();
                        let owner = p.id.clone();
                        tokio::task::spawn_blocking(move || {
                            terms.list_filtered(&owner, include_closed)
                        })
                        .await
                        .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    Ok((crate::format::wait_list(&cells, &procs), false, Vec::new()))
                }
                OuterOp::WaitCell {
                    id,
                    wait_ms,
                    max_output_tokens,
                } => tokio::select! {
                    res = self.code_mode.wait_cell(&p, &id, wait_ms, max_output_tokens) => res.map(render_cell_outcome),
                    _ = request_ct.cancelled() => Err(crate::error::Failure::new(
                        crate::error::Code::Interrupted,
                        "Request cancelled by client",
                        "Retry Wait if you still need the cell output.",
                    )),
                },
                OuterOp::WaitProc {
                    id,
                    wait_ms,
                    max_output_tokens,
                } => {
                    if !p.allows("ProcRead") {
                        Err(crate::error::Failure::new(
                            crate::error::Code::PermissionDenied,
                            "Operation `ProcRead` is not permitted",
                            "Inspect your token scopes.",
                        ))
                    } else {
                        self.terminals
                            .wait_proc_cancellable(&p.id, &id, wait_ms, Some(&request_ct))
                            .await
                            .map(|r| {
                                let (mut text, is_error, images) =
                                    render_reply_outcome(crate::results::Reply::ProcRead(Box::new(r)));
                                if let Some(toks) = max_output_tokens {
                                    let clamped = toks.clamp(
                                        crate::types::MIN_MAX_OUTPUT_TOKENS,
                                        crate::types::MAX_MAX_OUTPUT_TOKENS,
                                    );
                                    let max_bytes = clamped.saturating_mul(4);
                                    if text.len() > max_bytes {
                                        let mut end = max_bytes;
                                        while end > 0 && !text.is_char_boundary(end) {
                                            end -= 1;
                                        }
                                        text.truncate(end);
                                        text.push_str("\n[truncated to max_output_tokens]");
                                    }
                                }
                                (text, is_error, images)
                            })
                    }
                }
                OuterOp::CancelCell(cell_id) => self
                    .code_mode
                    .cancel_cell(&p, &cell_id)
                    .await
                    .map(render_cell_outcome),
                OuterOp::CancelProc(uuid) => {
                    let scope_err = if !p.allows("ProcSend") {
                        Some("Closing a persistent process requires `exec` or `terminal` scope")
                    } else if let Some(is_pty) = self.terminals.is_pty_owned(&p.id, uuid) {
                        let has_star = p.scopes.iter().any(|s| s == "*");
                        let req = if is_pty { "terminal" } else { "exec" };
                        if !has_star && !p.scopes.iter().any(|s| s == req) {
                            Some(if is_pty {
                                "Closing a PTY process requires `terminal` scope"
                            } else {
                                "Closing a piped process requires `exec` scope"
                            })
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(msg) = scope_err {
                        Err(crate::error::Failure::new(
                            crate::error::Code::PermissionDenied,
                            msg,
                            "Inspect your token scopes.",
                        ))
                    } else {
                        let terms = self.terminals.clone();
                        let owner = p.id.clone();
                        tokio::task::spawn_blocking(move || terms.close(&owner, uuid))
                            .await
                            .map_err(|e| {
                                crate::error::Failure::new(
                                    crate::error::Code::Internal,
                                    e.to_string(),
                                    "Retry Cancel.",
                                )
                            })?
                            .map(|rec| render_reply_outcome(crate::results::Reply::ProcOpen(rec)))
                    }
                }
            };
            progress_stop.cancel();
            if let Some(handle) = progress_task {
                let _ = handle.await;
            }
            exec_outcome
        }
        .await;
        let (text, error, images) = match outcome {
            Ok((text, is_err, images)) => {
                if is_err {
                    outer_err_code = Some(crate::error::Code::ExecutionFailed.as_str());
                }
                (text, is_err, images)
            }
            Err(error) => {
                outer_err_code = Some(error.code.as_str());
                (crate::format::failure(&error), true, Vec::new())
            }
        };
        self.audit.try_record(&p, &audit_operation, started, !error);
        self.audit.telemetry().record_outer_tool(
            &p.id,
            &audit_operation,
            !error,
            started.elapsed().as_millis() as u64,
            outer_err_code,
        );
        let mut blocks: Vec<ContentBlock> = Vec::with_capacity(1 + images.len());
        blocks.push(ContentBlock::text(text));
        blocks.extend(images);
        let mut result = CallToolResult::success(blocks);
        result.is_error = Some(error);
        Ok(result.into())
    }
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
        .layer(axum_middleware::from_fn_with_state(guard, authenticate))
        .layer(axum_middleware::from_fn(compress_json_response))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn progress_keepalive_stops_on_disconnect_and_notify_error() {
        // 1. Cancelling client token (`ct`) stops keepalive promptly even after ticks start.
        let stop = CancellationToken::new();
        let ct = CancellationToken::new();
        let ticks = Arc::new(AtomicUsize::new(0));
        let ticks_bg = ticks.clone();
        let first_tick = Arc::new(tokio::sync::Notify::new());
        let first_tick_bg = first_tick.clone();
        let handle = tokio::spawn(progress_keepalive_loop(
            stop,
            ct.clone(),
            Duration::from_millis(10),
            Duration::from_millis(20),
            move |_| {
                let ticks_inner = ticks_bg.clone();
                let notify = first_tick_bg.clone();
                async move {
                    if ticks_inner.fetch_add(1, Ordering::AcqRel) == 0 {
                        notify.notify_one();
                    }
                    true
                }
            },
        ));
        tokio::time::timeout(Duration::from_secs(2), first_tick.notified())
            .await
            .unwrap();
        ct.cancel();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();
        let after_cancel = ticks.load(Ordering::Acquire);
        assert!(after_cancel >= 1);

        // 2. When `notify_progress` returns Err (false), keepalive exits immediately.
        let stop2 = CancellationToken::new();
        let ct2 = CancellationToken::new();
        let ticks2 = Arc::new(AtomicUsize::new(0));
        let ticks2_bg = ticks2.clone();
        let handle2 = tokio::spawn(progress_keepalive_loop(
            stop2,
            ct2,
            Duration::from_millis(5),
            Duration::from_millis(20),
            move |_| {
                let t = ticks2_bg.clone();
                async move {
                    t.fetch_add(1, Ordering::AcqRel);
                    false
                }
            },
        ));
        tokio::time::timeout(Duration::from_secs(2), handle2)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ticks2.load(Ordering::Acquire), 1);

        // 3. Server-side `stop.cancel()` exits promptly before the first tick fires.
        let stop3 = CancellationToken::new();
        let ct3 = CancellationToken::new();
        let ticks3 = Arc::new(AtomicUsize::new(0));
        let ticks3_bg = ticks3.clone();
        let handle3 = tokio::spawn(progress_keepalive_loop(
            stop3.clone(),
            ct3,
            Duration::from_secs(30),
            Duration::from_secs(30),
            move |_| {
                let t = ticks3_bg.clone();
                async move {
                    t.fetch_add(1, Ordering::AcqRel);
                    true
                }
            },
        ));
        stop3.cancel();
        tokio::time::timeout(Duration::from_secs(2), handle3)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ticks3.load(Ordering::Acquire), 0);
    }

    #[test]
    fn config_example_json_deserializes_strictly() {
        let raw = include_str!("../../config.example.json");
        let cfg: crate::config::Config = serde_json::from_str(raw).unwrap();
        assert_eq!(cfg.durability, crate::types::Durability::Balanced);
        assert_eq!(cfg.js_engine, crate::types::JsEngine::QuickJs);
        assert_eq!(cfg.default_max_output_tokens, Some(4000));
        assert_eq!(cfg.host_label.as_deref(), Some("workstation"));
    }
}
