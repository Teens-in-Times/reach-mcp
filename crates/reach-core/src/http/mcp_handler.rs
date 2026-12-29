use super::deadline::HostDeadlinePolicy;
use super::overrides::{
    RequestDefaultCwd, RequestMaxOutputTokens, RequestPromptMode, RequestToolSurface,
    client_default_max_output_tokens, is_antigravity_client,
};
use super::progress::spawn_progress_keepalive;
use crate::{auth::Principal, catalog, engine::Hand};
use rmcp::{ErrorData, RoleServer, ServerHandler, model::*, service::RequestContext};
use serde_json::Value;
use std::{
    borrow::Cow,
    sync::{Arc, Mutex},
    time::Instant,
};

pub(super) const MAX_CLIENT_PROFILES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ClientProfile {
    pub(super) max_output_tokens: Option<usize>,
    pub(super) is_antigravity: bool,
}

/// Bounded per-credential LRU cache (`capacity = 256`) unifying `client_output_defaults`
/// and `client_antigravity_flags`. Evicts only the least-recently-used `credential_id` when full
/// instead of `map.clear()`, preserving active Antigravity host-deadline and token-cap profiles.
pub(super) struct BoundedClientProfiles(hashlink::LruCache<String, ClientProfile>);

impl BoundedClientProfiles {
    pub(super) fn new() -> Self {
        Self::with_capacity(MAX_CLIENT_PROFILES)
    }

    pub(super) fn with_capacity(capacity: usize) -> Self {
        Self(hashlink::LruCache::new(capacity.max(1)))
    }

    pub(super) fn upsert(&mut self, credential_id: String, profile: ClientProfile) {
        self.0.insert(credential_id, profile);
    }

    pub(super) fn get_and_touch(&mut self, credential_id: &str) -> Option<ClientProfile> {
        self.0.get(credential_id).copied()
    }
}

#[derive(Clone)]
pub(super) struct McpServer {
    hand: Hand,
    client_profiles: Arc<Mutex<BoundedClientProfiles>>,
}

impl McpServer {
    pub(super) fn new(hand: Hand, client_profiles: Arc<Mutex<BoundedClientProfiles>>) -> Self {
        Self {
            hand,
            client_profiles,
        }
    }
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
    if let Some(peer_info) = ctx.peer.peer_info() {
        p.client_default_max_output_tokens = client_default_max_output_tokens(
            &peer_info.client_info.name,
            peer_info.client_info.title.as_deref(),
        );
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
        let p = principal(&ctx)?;
        ctx.peer.set_peer_info(request.clone());
        let client_cap = client_default_max_output_tokens(
            &request.client_info.name,
            request.client_info.title.as_deref(),
        );
        let is_agy = is_antigravity_client(
            &request.client_info.name,
            request.client_info.title.as_deref(),
        );
        {
            let mut profiles = self
                .client_profiles
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            profiles.upsert(
                p.credential_id.clone(),
                ClientProfile {
                    max_output_tokens: client_cap,
                    is_antigravity: is_agy,
                },
            );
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
        let p = principal(&ctx)?;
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
        // `rmcp` already defines `ListToolsResult.ttl_ms`, `cache_scope`, and
        // `ProtocolVersion::V_2026_07_28`, but we intentionally leave `ttl_ms` / `cache_scope`
        // as `None` until Reach advertises `ProtocolVersion::V_2026_07_28`.
        Ok(ListToolsResult {
            tools: catalog::exposed_with_env_mode_and_surface(
                &p,
                default_cwd.as_deref(),
                self.hand.config.shell,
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
        let mut p = principal(&ctx)?;
        let peer_is_default = ctx
            .peer
            .peer_info()
            .is_none_or(|pi| pi.client_info == Implementation::default());
        let is_antigravity = if !peer_is_default {
            // Touch LRU entry for active stateful session so new credential churn cannot evict it.
            let _ = self
                .client_profiles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_and_touch(&p.credential_id);
            ctx.peer.peer_info().is_some_and(|pi| {
                is_antigravity_client(&pi.client_info.name, pi.client_info.title.as_deref())
            })
        } else {
            let cached = self
                .client_profiles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_and_touch(&p.credential_id);
            if let Some(profile) = cached {
                p.client_default_max_output_tokens = profile.max_output_tokens;
                profile.is_antigravity
            } else {
                false
            }
        };
        let host_deadline = if is_antigravity {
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
            None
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
            let terms_for_hint = self.hand.terminals.clone();
            let status_hint: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>> =
                Some(Arc::new(move || {
                    let active = terms_for_hint.active_count();
                    (active > 0).then(|| format!("active_procs={active}"))
                }));
            let (progress_stop, progress_task) = spawn_progress_keepalive(
                &ctx,
                name.clone(),
                self.hand.audit.telemetry_arc(),
                status_hint,
            );
            let _progress_guard = progress_stop.clone().drop_guard();
            let exec_outcome = self
                .hand
                .dispatch_outer_op(
                    &p,
                    outer_op,
                    keepalive_safe,
                    &request_ct,
                    host_deadline,
                    started,
                )
                .await;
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
        self.hand.audit.try_record(&p, &name, started, !error);
        self.hand.audit.telemetry().record_outer_tool(
            &p.id,
            &name,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_client_profiles_evicts_only_lru_and_preserves_touched_entries() {
        let mut lru = BoundedClientProfiles::with_capacity(3);
        let agy = ClientProfile {
            max_output_tokens: Some(2_200),
            is_antigravity: true,
        };
        let other = ClientProfile {
            max_output_tokens: None,
            is_antigravity: false,
        };
        lru.upsert("cred-agy".into(), agy);
        lru.upsert("cred-1".into(), other);
        lru.upsert("cred-2".into(), other);

        // Touch `cred-agy` so `cred-1` becomes the oldest entry.
        assert_eq!(lru.get_and_touch("cred-agy"), Some(agy));

        // Inserting `cred-3` evicts `cred-1` ONLY (never clears the whole map).
        lru.upsert("cred-3".into(), other);
        assert_eq!(lru.get_and_touch("cred-1"), None);
        assert_eq!(lru.get_and_touch("cred-agy"), Some(agy));
        assert_eq!(lru.get_and_touch("cred-2"), Some(other));
        assert_eq!(lru.get_and_touch("cred-3"), Some(other));
    }
}
