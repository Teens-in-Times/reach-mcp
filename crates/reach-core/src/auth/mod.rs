//! Private-transport credentials. This is deliberately not an OAuth authorization server.
mod file_stamp;
mod owner_file;

pub use file_stamp::CachedStore;
pub(crate) use owner_file::open_append_private_file;
pub use owner_file::{
    acquire_file_lock, acquire_file_lock_with_timeout, acquire_in_process_lock_gate,
    create_owner_only_file, create_owner_only_temp_file, ensure_private_dir, is_lock_file_held,
    lock_path_for, try_acquire_lock_file,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub fn now() -> u64 {
    crate::util::now_secs()
}

pub fn secret() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("OS randomness failed: {e}"))?;
    Ok(hex::encode(bytes))
}

/// Validate exact bearer token syntax (`len == 103`, `reach_<32hex>.<64hex>`) without touching disk.
pub(crate) fn is_valid_token_format(token: &str) -> bool {
    if token.len() != 103 {
        return false;
    }
    let Some((id, secret)) = token.strip_prefix("reach_").and_then(|s| s.split_once('.')) else {
        return false;
    };
    id.len() == 32
        && secret.len() == 64
        && id
            .bytes()
            .chain(secret.bytes())
            .all(|b| b.is_ascii_hexdigit())
}

pub use crate::types::PathMode;

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub principal: String,
    pub label: String,
    pub sha256: String,
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_mode: Option<PathMode>,
    #[serde(default)]
    pub roots: Vec<std::path::PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_paths: Vec<std::path::PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_cwd: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<crate::types::PromptMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface: Option<crate::types::ToolSurface>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialect: Option<crate::operation::dialect::DialectSetting>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_style: Option<crate::types::PromptStyle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<usize>,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub revoked: bool,
}

impl Credential {
    pub fn effective_path_mode(&self) -> PathMode {
        if let Some(mode) = self.path_mode {
            return mode;
        }
        if !self.roots.is_empty() {
            PathMode::Allow
        } else if !self.denied_paths.is_empty() {
            PathMode::Deny
        } else {
            PathMode::Allow
        }
    }
    fn is_active(&self) -> bool {
        !self.revoked && !self.expires_at.is_some_and(|t| t <= now())
    }
    fn to_principal(&self, credential_id: &str) -> Principal {
        Principal {
            credential_id: credential_id.into(),
            id: self.principal.clone(),
            scopes: self.scopes.clone(),
            path_mode: self.effective_path_mode(),
            roots: self.roots.clone(),
            denied_paths: self.denied_paths.clone(),
            default_cwd: self.default_cwd.clone(),
            request_default_cwd: None,
            prompt_mode: self.mode,
            request_prompt_mode: None,
            tool_surface: self.surface,
            request_tool_surface: None,
            configured_dialect: self.dialect,
            request_dialect: None,
            dialect: self
                .dialect
                .and_then(|d| d.as_explicit_kind())
                .unwrap_or_default(),
            configured_prompt_style: self.prompt_style,
            request_prompt_style: None,
            prompt_style: self.prompt_style.unwrap_or_default(),
            max_output_tokens: self.max_output_tokens,
            request_max_output_tokens: None,
            client_default_max_output_tokens: None,
            client_max_output_tokens_cap: None,
            client_kind: crate::types::CodingAgentKind::Generic,
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Store {
    pub credentials: BTreeMap<String, Credential>,
}

#[derive(Clone, Debug, Default)]
pub struct Principal {
    pub credential_id: String,
    pub id: String,
    pub scopes: Vec<String>,
    pub path_mode: PathMode,
    pub roots: Vec<std::path::PathBuf>,
    pub denied_paths: Vec<std::path::PathBuf>,
    pub default_cwd: Option<PathBuf>,
    pub request_default_cwd: Option<PathBuf>,
    pub prompt_mode: Option<crate::types::PromptMode>,
    pub request_prompt_mode: Option<crate::types::PromptMode>,
    pub tool_surface: Option<crate::types::ToolSurface>,
    pub request_tool_surface: Option<crate::types::ToolSurface>,
    pub configured_dialect: Option<crate::operation::dialect::DialectSetting>,
    pub request_dialect: Option<crate::operation::dialect::DialectSetting>,
    pub dialect: crate::operation::dialect::DialectKind,
    pub configured_prompt_style: Option<crate::types::PromptStyle>,
    pub request_prompt_style: Option<crate::types::PromptStyle>,
    pub prompt_style: crate::types::PromptStyle,
    pub max_output_tokens: Option<usize>,
    pub request_max_output_tokens: Option<usize>,
    pub client_default_max_output_tokens: Option<usize>,
    pub client_max_output_tokens_cap: Option<usize>,
    pub client_kind: crate::types::CodingAgentKind,
}

impl Principal {
    pub fn has_scope(&self, scope: &str) -> bool {
        scope.is_empty() || self.scopes.iter().any(|s| s == scope || s == "*")
    }
    pub fn allows(&self, tool: &str) -> bool {
        let Some(kind) = crate::operation::OperationKind::from_name(tool) else {
            return false;
        };
        kind.allows_scopes(&self.scopes)
    }

    /// Resolve effective default `max_output_tokens` across the 4-layer override chain,
    /// clamped to `MIN_MAX_OUTPUT_TOKENS..=MAX_MAX_OUTPUT_TOKENS`:
    /// 1. Per-request override (`request_max_output_tokens`), capped by credential cap if set.
    /// 2. Credential cap (`max_output_tokens`).
    /// 3. Explicit server default (`server_default != DEFAULT_MAX_OUTPUT_TOKENS`).
    /// 4. Host-profile default (`client_default_max_output_tokens`), applied only when
    ///    `server_default == DEFAULT_MAX_OUTPUT_TOKENS` and no credential/request override is set,
    ///    otherwise falling back to `server_default`.
    pub fn effective_max_output_tokens(&self, server_default: usize) -> usize {
        use crate::types::{
            DEFAULT_MAX_OUTPUT_TOKENS, MAX_MAX_OUTPUT_TOKENS, MIN_MAX_OUTPUT_TOKENS,
        };
        let raw = match (self.request_max_output_tokens, self.max_output_tokens) {
            (Some(req), Some(cap)) => req.min(cap),
            (Some(req), None) => req,
            (None, Some(cap)) => cap,
            (None, None) => {
                if server_default != DEFAULT_MAX_OUTPUT_TOKENS {
                    server_default
                } else {
                    self.client_default_max_output_tokens
                        .unwrap_or(server_default)
                }
            }
        };
        raw.clamp(MIN_MAX_OUTPUT_TOKENS, MAX_MAX_OUTPUT_TOKENS)
    }

    /// Cap an explicit per-call `max_output_tokens` at the credential cap (when configured)
    /// and, when no operator override raises the budget, at the detected coding-agent host
    /// ceiling (`client_max_output_tokens_cap`) so LLMs cannot blow past their client's hard
    /// truncation cliff (e.g., Antigravity/Codex 10 KiB, Gemini CLI 40k chars, Claude 50k chars).
    pub fn cap_explicit_max_output_tokens(&self, explicit: Option<usize>) -> Option<usize> {
        self.cap_explicit_max_output_tokens_with_default(
            explicit,
            crate::types::DEFAULT_MAX_OUTPUT_TOKENS,
        )
    }

    /// Returns the effective per-call `max_output_tokens` ceiling for this session when bounded
    /// by a credential cap or detected coding-agent harness ceiling (monotonically preserving
    /// operator overrides via `request_max_output_tokens` or non-default `server_default`).
    pub fn effective_max_output_tokens_cap(&self, server_default: usize) -> Option<usize> {
        if let Some(cap) = self.max_output_tokens {
            return Some(cap);
        }
        self.client_max_output_tokens_cap
            .map(|host_cap| host_cap.max(self.effective_max_output_tokens(server_default)))
    }

    /// Like [`Self::cap_explicit_max_output_tokens`], while monotonically respecting an explicit
    /// non-default server `advanced.default_max_output_tokens`.
    pub fn cap_explicit_max_output_tokens_with_default(
        &self,
        explicit: Option<usize>,
        server_default: usize,
    ) -> Option<usize> {
        let mut val = explicit?;
        if let Some(cap) = self.effective_max_output_tokens_cap(server_default) {
            val = val.min(cap);
        }
        Some(val)
    }

    pub fn is_read_only(&self) -> bool {
        !self.has_scope("*")
            && !self.has_scope("write")
            && !self.has_scope("exec")
            && !self.has_scope("shell")
            && !self.has_scope("terminal")
            && !self.has_scope("recover")
    }
    pub(crate) fn admin_for_owner(id: &str) -> Self {
        Self {
            credential_id: id.into(),
            id: id.into(),
            scopes: vec!["*".into()],
            path_mode: PathMode::All,
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub fn full(id: &str) -> Self {
        Self {
            credential_id: id.into(),
            id: id.into(),
            scopes: vec!["*".into()],
            path_mode: PathMode::All,
            ..Self::default()
        }
    }
}

impl Store {
    pub fn load(path: &Path) -> Result<Self> {
        let store: Self = serde_json::from_slice(&fs::read(path)?)?;
        store.validate()?;
        Ok(store)
    }
    pub fn validate(&self) -> Result<()> {
        for (id, cred) in &self.credentials {
            if cred.revoked {
                continue;
            }
            for p in &cred.roots {
                ensure!(
                    p.is_absolute(),
                    "Credential '{id}' roots entry must be absolute: {}",
                    p.display()
                );
            }
            for p in &cred.denied_paths {
                ensure!(
                    p.is_absolute(),
                    "Credential '{id}' denied_paths entry must be absolute: {}",
                    p.display()
                );
            }
            if let Some(cwd) = &cred.default_cwd {
                ensure!(
                    cwd.is_absolute(),
                    "Credential '{id}' default_cwd must be absolute: {}",
                    cwd.display()
                );
            }
            if let Some(tokens) = cred.max_output_tokens {
                ensure!(
                    (crate::types::MIN_MAX_OUTPUT_TOKENS..=crate::types::MAX_MAX_OUTPUT_TOKENS)
                        .contains(&tokens),
                    "Credential '{id}' max_output_tokens {tokens} out of range ({}..={})",
                    crate::types::MIN_MAX_OUTPUT_TOKENS,
                    crate::types::MAX_MAX_OUTPUT_TOKENS,
                );
            }
            match cred.path_mode {
                Some(PathMode::All) => {
                    ensure!(
                        cred.roots.is_empty() && cred.denied_paths.is_empty(),
                        "Credential '{id}' with path_mode 'all' must have empty roots and denied_paths"
                    );
                }
                Some(PathMode::Deny) => {
                    ensure!(
                        cred.roots.is_empty() && !cred.denied_paths.is_empty(),
                        "Credential '{id}' with path_mode 'deny' must have empty roots and non-empty denied_paths"
                    );
                }
                Some(PathMode::Allow) => {
                    ensure!(
                        cred.denied_paths.is_empty(),
                        "Credential '{id}' with path_mode 'allow' must have empty denied_paths"
                    );
                }
                None => {
                    anyhow::ensure!(
                        cred.roots.is_empty() || cred.denied_paths.is_empty(),
                        "Credential {id} omits path_mode but sets both roots and denied_paths"
                    );
                }
            }
        }
        Ok(())
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .context("Credential file needs a parent directory")?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        fs::create_dir_all(parent)?;
        let mut file = create_owner_only_temp_file(parent)?;
        file.write_all(&serde_json::to_vec_pretty(self)?)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|e| e.error)?;
        #[cfg(unix)]
        {
            let _ = fs::File::open(parent).and_then(|dir| dir.sync_all());
        }
        Ok(())
    }
    pub fn set_default_cwd(
        &mut self,
        credential_id: &str,
        default_cwd: Option<PathBuf>,
    ) -> Result<()> {
        if let Some(ref cwd) = default_cwd {
            ensure!(
                cwd.is_absolute(),
                "Credential '{credential_id}' default_cwd must be absolute: {}",
                cwd.display()
            );
        }
        let cred = self
            .credentials
            .get_mut(credential_id)
            .with_context(|| format!("Credential '{credential_id}' not found"))?;
        cred.default_cwd = default_cwd;
        Ok(())
    }
    pub fn issue(
        &mut self,
        principal: &str,
        label: &str,
        scopes: Vec<String>,
        ttl: Option<u64>,
    ) -> Result<(String, String)> {
        ensure!(
            !principal.is_empty()
                && principal.len() <= 64
                && principal
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
            "principal must be 1-64 ASCII letters, digits, -, _ or ."
        );
        ensure!(
            !scopes.is_empty()
                && scopes
                    .iter()
                    .all(|s| ["*", "read", "write", "exec", "terminal", "tasks"]
                        .contains(&s.as_str())),
            "Unknown or empty scopes"
        );
        ensure!(ttl != Some(0), "TTL must be positive");
        let id = Uuid::new_v4().simple().to_string();
        let token = format!("reach_{id}.{}", secret()?);
        let expires_at = ttl
            .map(|t| now().checked_add(t).context("TTL overflow"))
            .transpose()?;
        self.credentials.insert(
            id.clone(),
            Credential {
                principal: principal.into(),
                label: label.into(),
                sha256: crate::util::hash(token.as_bytes()),
                scopes,
                path_mode: Some(PathMode::Allow),
                roots: vec![],
                denied_paths: vec![],
                default_cwd: None,
                mode: None,
                surface: None,
                dialect: None,
                prompt_style: None,
                max_output_tokens: None,
                created_at: now(),
                expires_at,
                revoked: false,
            },
        );
        Ok((id, token))
    }
    pub fn authenticate(&self, token: &str) -> Option<Principal> {
        if !is_valid_token_format(token) {
            return None;
        }
        let (id, _) = token.strip_prefix("reach_")?.split_once('.')?;
        // Unconditionally compute SHA-256, read the clock, and run constant-time comparison
        // even when `id` is absent so timing does not leak whether a credential ID exists.
        const DUMMY_SHA256: [u8; 64] = [b'0'; 64];
        let current_ts = now();
        let digest = std::hint::black_box(crate::util::hash_hex_stack(token.as_bytes()));
        let (expected_sha256, active, cred) = match self.credentials.get(id) {
            Some(c) => (
                c.sha256.as_bytes(),
                !c.revoked && c.expires_at.is_none_or(|e| current_ts < e),
                Some(c),
            ),
            None => (DUMMY_SHA256.as_slice(), false, None),
        };
        let hash_ok = bool::from(
            std::hint::black_box(digest.as_slice()).ct_eq(std::hint::black_box(expected_sha256)),
        );
        if !(std::hint::black_box(hash_ok) & std::hint::black_box(active)) {
            return None;
        }
        cred.map(|c| c.to_principal(id))
    }
    /// Re-validate an existing credential ID (for long-running Code Mode cells) without needing the raw token.
    pub fn refresh_principal(&self, credential_id: &str) -> Option<Principal> {
        let c = self.credentials.get(credential_id)?;
        if !c.is_active() {
            return None;
        }
        Some(c.to_principal(credential_id))
    }
}

#[cfg(test)]
mod tests;
