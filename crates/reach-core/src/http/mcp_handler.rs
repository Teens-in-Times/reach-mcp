use super::client_profiles::{ClientProfile, ClientProfileStore, SessionDialectMap};
use super::deadline::HostDeadlinePolicy;
use super::overrides::{
    CodingAgentKind, RequestCallLimitMs, RequestDefaultCwd, RequestDialect, RequestMaxOutputTokens,
    RequestMcpSessionId, RequestPromptMode, RequestPromptStyle, RequestToolSurface,
    detect_agent_profile,
};
use super::progress::{ProgressStageSlot, spawn_progress_keepalive};
use crate::{auth::Principal, catalog, engine::Hand};
use rmcp::{ErrorData, RoleServer, ServerHandler, model::*, service::RequestContext};
use serde_json::Value;
use std::{borrow::Cow, sync::Arc, time::Instant};

#[derive(Clone)]
pub(super) struct McpServer {
    hand: Hand,
    client_profiles: ClientProfileStore,
    session_dialects: SessionDialectMap,
}

impl McpServer {
    pub(super) fn new(
        hand: Hand,
        client_profiles: ClientProfileStore,
        session_dialects: SessionDialectMap,
    ) -> Self {
        Self {
            hand,
            client_profiles,
            session_dialects,
        }
    }

    fn apply_resolved_dialect_and_style(
        &self,
        p: &mut Principal,
        auto_dialect: crate::operation::DialectKind,
    ) {
        let setting = self
            .hand
            .config
            .resolve_dialect_setting(p.request_dialect, p.configured_dialect);
        p.dialect = setting.as_explicit_kind().unwrap_or(auto_dialect);
        p.prompt_style = self
            .hand
            .config
            .resolve_prompt_style(p.request_prompt_style, p.configured_prompt_style);
    }

    fn hydrate_request_context(&self, p: &mut Principal, ctx: &RequestContext<RoleServer>) -> bool {
        if let Some(sid) = request_mcp_session_id(ctx) {
            if let Some(locked) = self.session_dialects.get_and_touch(&p.credential_id, sid) {
                let is_antigravity = if let Some(agent) = locked.agent {
                    p.client_kind = agent.kind;
                    p.client_default_max_output_tokens = agent.default_max_output_tokens;
                    p.client_max_output_tokens_cap = agent.per_call_cap_tokens;
                    agent.is_antigravity
                } else {
                    self.hydrate_client_profile(p, ctx)
                };
                self.apply_resolved_dialect_and_style(p, locked.dialect);
                return is_antigravity;
            }
            let is_antigravity = self.hydrate_client_profile(p, ctx);
            let auto_dialect = crate::operation::DialectKind::from_agent(p.client_kind);
            let resolved_agent = super::overrides::AgentTruncProfile {
                kind: p.client_kind,
                default_max_output_tokens: p.client_default_max_output_tokens,
                per_call_cap_tokens: p.client_max_output_tokens_cap,
                is_antigravity,
            };
            let locked = self.session_dialects.insert_if_absent(
                &p.credential_id,
                sid,
                auto_dialect,
                Some(resolved_agent),
            );
            if let Some(agent) = locked.agent {
                p.client_kind = agent.kind;
                p.client_default_max_output_tokens = agent.default_max_output_tokens;
                p.client_max_output_tokens_cap = agent.per_call_cap_tokens;
                self.apply_resolved_dialect_and_style(p, locked.dialect);
                return agent.is_antigravity;
            }
            self.apply_resolved_dialect_and_style(p, locked.dialect);
            return is_antigravity;
        }
        let is_antigravity = self.hydrate_client_profile(p, ctx);
        let auto_dialect = crate::operation::DialectKind::from_agent(p.client_kind);
        self.apply_resolved_dialect_and_style(p, auto_dialect);
        is_antigravity
    }

    /// Hydrate `p`'s coding-agent truncation profile for a request and return whether the
    /// Antigravity host-deadline clamp applies. In stateless HTTP mode (`peer_is_default`),
    /// preserves a `User-Agent`-detected coding-agent profile when the shared credential's
    /// cached profile is merely `Generic`.
    fn hydrate_client_profile(&self, p: &mut Principal, ctx: &RequestContext<RoleServer>) -> bool {
        let ua = request_user_agent(ctx);
        let peer_is_default = ctx
            .peer
            .peer_info()
            .is_none_or(|pi| pi.client_info == Implementation::default());
        if !peer_is_default {
            let _ = self.client_profiles.get_and_touch(&p.credential_id);
            if let Some(pi) = ctx.peer.peer_info() {
                let agent =
                    detect_agent_profile(&pi.client_info.name, pi.client_info.title.as_deref(), ua);
                p.client_kind = agent.kind;
                p.client_default_max_output_tokens = agent.default_max_output_tokens;
                p.client_max_output_tokens_cap = agent.per_call_cap_tokens;
                return agent.is_antigravity;
            }
            return false;
        }
        let ua_agent = detect_agent_profile("", None, ua);
        // When a stateless HTTP call carries an explicit coding-agent User-Agent (e.g. Claude Code
        // or Antigravity sharing one credential), honor the live request's UA profile directly
        // without clobbering or being clobbered by another client's persisted initialize profile.
        if ua_agent.kind != CodingAgentKind::Generic {
            let _ = self.client_profiles.get_and_touch(&p.credential_id);
            p.client_kind = ua_agent.kind;
            p.client_default_max_output_tokens = ua_agent.default_max_output_tokens;
            p.client_max_output_tokens_cap = ua_agent.per_call_cap_tokens;
            return ua_agent.is_antigravity;
        }
        if let Some(profile) = self.client_profiles.get_and_touch(&p.credential_id) {
            if let Some(kind) = profile
                .client_kind
                .filter(|k| *k != CodingAgentKind::Generic)
            {
                p.client_kind = kind;
            } else if profile.is_antigravity {
                p.client_kind = CodingAgentKind::Antigravity;
            }
            let cached_is_specific = profile.client_kind != Some(CodingAgentKind::Generic)
                || profile.max_output_tokens.is_some()
                || profile.is_antigravity;
            if cached_is_specific {
                p.client_default_max_output_tokens = profile.max_output_tokens;
                p.client_max_output_tokens_cap = profile.max_output_tokens_cap;
                return profile.is_antigravity;
            }
        }
        false
    }
}

fn request_user_agent(ctx: &RequestContext<RoleServer>) -> Option<&str> {
    ctx.extensions
        .get::<axum::http::request::Parts>()
        .and_then(|p| p.headers.get(axum::http::header::USER_AGENT))
        .and_then(|v| v.to_str().ok())
}

fn request_mcp_session_id(ctx: &RequestContext<RoleServer>) -> Option<&str> {
    let parts = ctx.extensions.get::<axum::http::request::Parts>()?;
    if let Some(ext) = parts.extensions.get::<RequestMcpSessionId>() {
        return ext.0.as_deref();
    }
    parts
        .headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| {
            !v.is_empty() && v.len() <= 256 && v.bytes().all(|b| (0x21..=0x7e).contains(&b))
        })
}

fn principal(ctx: &RequestContext<RoleServer>) -> Result<Principal, ErrorData> {
    let parts = ctx
        .extensions
        .get::<axum::http::request::Parts>()
        .ok_or_else(|| ErrorData::internal_error("Missing authenticated request identity", None))?;
    let mut p = parts
        .extensions
        .get::<Principal>()
        .cloned()
        .ok_or_else(|| ErrorData::internal_error("Missing authenticated request identity", None))?;
    if let Some(req_mode) = parts
        .extensions
        .get::<RequestPromptMode>()
        .and_then(|m| m.0)
    {
        p.request_prompt_mode = Some(req_mode);
        p.prompt_mode = Some(req_mode);
    }
    if let Some(req_surface) = parts
        .extensions
        .get::<RequestToolSurface>()
        .and_then(|s| s.0)
    {
        p.request_tool_surface = Some(req_surface);
    }
    if let Some(req_cwd) = parts
        .extensions
        .get::<RequestDefaultCwd>()
        .and_then(|c| c.0.clone())
    {
        p.request_default_cwd = Some(req_cwd);
    }
    if let Some(req_tokens) = parts
        .extensions
        .get::<RequestMaxOutputTokens>()
        .and_then(|t| t.0)
    {
        p.request_max_output_tokens = Some(req_tokens);
    }
    if let Some(req_dialect) = parts.extensions.get::<RequestDialect>().and_then(|d| d.0) {
        p.request_dialect = Some(req_dialect);
    }
    if let Some(req_style) = parts
        .extensions
        .get::<RequestPromptStyle>()
        .and_then(|s| s.0)
    {
        p.request_prompt_style = Some(req_style);
    }
    let ua = request_user_agent(ctx);
    if let Some(peer_info) = ctx.peer.peer_info() {
        let agent = detect_agent_profile(
            &peer_info.client_info.name,
            peer_info.client_info.title.as_deref(),
            ua,
        );
        p.client_kind = agent.kind;
        p.client_default_max_output_tokens = agent.default_max_output_tokens;
        p.client_max_output_tokens_cap = agent.per_call_cap_tokens;
    } else if let Some(ua_str) = ua {
        let agent = detect_agent_profile("", None, Some(ua_str));
        if agent.kind != CodingAgentKind::Generic {
            p.client_kind = agent.kind;
            p.client_default_max_output_tokens = agent.default_max_output_tokens;
            p.client_max_output_tokens_cap = agent.per_call_cap_tokens;
        }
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
            .and_then(|pol| pol.effective_default_cwd_if_allowed(&cfg, &p_for_cwd));
        resolved.map(|d| crate::policy::clean_path(&d))
    })
    .await
    .map_err(|_| ErrorData::internal_error("Failed to resolve default working directory", None))
}

impl ServerHandler for McpServer {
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
        let mut p = principal(&ctx)?;
        ctx.peer.set_peer_info(request.clone());
        let agent = detect_agent_profile(
            &request.client_info.name,
            request.client_info.title.as_deref(),
            request_user_agent(&ctx),
        );
        p.client_kind = agent.kind;
        p.client_default_max_output_tokens = agent.default_max_output_tokens;
        p.client_max_output_tokens_cap = agent.per_call_cap_tokens;
        let auto_dialect = crate::operation::DialectKind::from_agent(agent.kind);
        let session_id = request_mcp_session_id(&ctx);
        if let Some(sid) = session_id {
            self.session_dialects
                .lock_session(&p.credential_id, sid, auto_dialect, Some(agent));
        }
        self.apply_resolved_dialect_and_style(&mut p, auto_dialect);
        let should_persist_profile = match self.client_profiles.get_and_touch(&p.credential_id) {
            None => true,
            Some(existing) => {
                let existing_specific = existing
                    .client_kind
                    .filter(|k| *k != CodingAgentKind::Generic)
                    .or_else(|| {
                        existing
                            .is_antigravity
                            .then_some(CodingAgentKind::Antigravity)
                    });
                let incoming_is_generic =
                    agent.kind == CodingAgentKind::Generic && !agent.is_antigravity;
                if incoming_is_generic && existing_specific.is_some() {
                    false
                } else if session_id.is_some()
                    && existing_specific.is_some_and(|ek| ek != agent.kind)
                {
                    // Multi-client shared token with distinct `Mcp-Session-Id`s: this session is
                    // already isolated in `SessionDialectMap`, so preserve the primary persisted
                    // fallback profile instead of clobbering stateless siblings sharing the token.
                    false
                } else {
                    true
                }
            }
        };
        if should_persist_profile {
            self.client_profiles
                .upsert_and_persist(p.credential_id.clone(), ClientProfile::from_agent(agent))
                .await;
        }
        let mut info = self.negotiate_initialize(&request)?;
        let default_cwd = resolve_effective_default_cwd(&self.hand, &p).await?;
        let mode = self
            .hand
            .config
            .resolve_prompt_mode(request_prompt_mode(&ctx), p.prompt_mode);
        let surface = self
            .hand
            .config
            .resolve_tool_surface(request_tool_surface(&ctx), p.tool_surface);
        let host_label = (mode == crate::config::PromptMode::Remote)
            .then(|| self.hand.config.effective_host_label());
        info.instructions = Some(catalog::guide_with_mode_and_surface(
            &p,
            default_cwd.as_deref().unwrap_or(std::path::Path::new("")),
            self.hand.config.shell,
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
        let mut p = principal(&ctx)?;
        let _ = self.hydrate_request_context(&mut p, &ctx);
        let default_cwd = resolve_effective_default_cwd(&self.hand, &p).await?;
        let mode = self
            .hand
            .config
            .resolve_prompt_mode(request_prompt_mode(&ctx), p.prompt_mode);
        let surface = self
            .hand
            .config
            .resolve_tool_surface(request_tool_surface(&ctx), p.tool_surface);
        let host_label = (mode == crate::config::PromptMode::Remote)
            .then(|| self.hand.config.effective_host_label());
        let rendered = catalog::exposed_catalog(
            &p,
            default_cwd.as_deref(),
            self.hand.config.shell,
            mode,
            host_label.as_deref(),
            surface,
            self.hand.config.advanced.default_max_output_tokens,
        );
        if rendered.downgraded_to_lean {
            self.hand.audit.telemetry().record_bound_clamps(1);
        }
        // `rmcp` already defines `ListToolsResult.ttl_ms`, `cache_scope`, and
        // `ProtocolVersion::V_2026_07_28`, but we intentionally leave `ttl_ms` / `cache_scope`
        // as `None` until Reach advertises `ProtocolVersion::V_2026_07_28`.
        Ok(ListToolsResult {
            tools: rendered.tools,
            ..Default::default()
        })
    }
    fn get_tool(&self, name: &str) -> Option<Tool> {
        // `rmcp::ServerHandler::get_tool` has no `RequestContext`, so per-request dialect
        // projection happens in `list_tools` and `call_tool` (which both receive `ctx`).
        catalog::code_mode_placeholders()
            .into_iter()
            .find(|t| t.name == name)
    }
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let mut p = principal(&ctx)?;
        let is_antigravity = self.hydrate_request_context(&mut p, &ctx);
        let explicit_call_limit = ctx
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|pt| pt.extensions.get::<RequestCallLimitMs>())
            .and_then(|r| r.0);
        let host_deadline = if let Some(explicit_policy) = explicit_call_limit {
            explicit_policy
        } else if is_antigravity {
            #[cfg(test)]
            {
                ctx.extensions
                    .get::<axum::http::request::Parts>()
                    .and_then(|pt| pt.extensions.get::<super::deadline::HostDeadlineOverride>())
                    .map(|ov| ov.0)
                    .unwrap_or_else(HostDeadlinePolicy::from_env)
            }
            #[cfg(not(test))]
            {
                HostDeadlinePolicy::from_env()
            }
        } else {
            HostDeadlinePolicy::from_generic_env()
        };
        let started = Instant::now();
        let name = request.name.to_string();
        let arguments = Value::Object(request.arguments.unwrap_or_default());
        let surface = self
            .hand
            .config
            .resolve_tool_surface(request_tool_surface(&ctx), p.tool_surface);
        if !catalog::exposes_with_surface(&p, surface, &name) {
            return Err(ErrorData::invalid_params(
                "Tool is not exposed for this credential",
                None,
            ));
        }
        let request_ct = ctx.ct.clone();
        let keepalive_safe = ctx.meta.get_progress_token().is_some()
            || ctx
                .extensions
                .get::<axum::http::request::Parts>()
                .and_then(|pt| {
                    pt.extensions
                        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                })
                .is_some_and(|ci| ci.0.ip().to_canonical().is_loopback());
        let mut outer_err_code: Option<&'static str> = None;
        let outcome: crate::error::Result<(String, bool, Vec<ContentBlock>)> = async {
            if p.request_default_cwd.is_some() {
                let base_policy = self.hand.base_policy.clone();
                let cfg = self.hand.config.clone();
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
            let outer_op = self.hand.decode_outer_op(&p, surface, &name, arguments)?;
            let (progress_slot, progress_stop, progress_task): (
                Option<Arc<ProgressStageSlot>>,
                _,
                _,
            ) = spawn_progress_keepalive(
                &ctx,
                name.clone(),
                self.hand.audit.telemetry_arc(),
                &p.id,
                &self.hand.terminals,
            );
            let _progress_guard = progress_stop.as_ref().map(|s| s.clone().drop_guard());
            let exec_outcome = self
                .hand
                .dispatch_outer_op(
                    &p,
                    outer_op,
                    keepalive_safe,
                    &request_ct,
                    host_deadline,
                    started,
                    progress_slot.as_ref(),
                )
                .await;
            if let Some(stop) = progress_stop {
                stop.cancel();
            }
            if let Some(mut handle) = progress_task
                && tokio::time::timeout(std::time::Duration::from_millis(50), &mut handle)
                    .await
                    .is_err()
            {
                handle.abort();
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
        self.hand.audit.try_record(&p, &name, started, !error);
        self.hand.audit.telemetry().record_outer_tool(
            &p.id,
            &name,
            !error,
            started.elapsed().as_millis() as u64,
            outer_err_code,
        );
        let text = if self.hand.config.advanced.redact_secrets {
            crate::util::redact::redact_secrets(&text).into_owned()
        } else {
            text
        };
        let mut blocks: Vec<ContentBlock> = Vec::with_capacity(1 + images.len());
        blocks.push(ContentBlock::text(text));
        blocks.extend(images);
        let mut result = CallToolResult::success(blocks);
        result.is_error = Some(error);
        Ok(result.into())
    }
}
