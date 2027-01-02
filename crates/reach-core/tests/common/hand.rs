//! Per-test isolated `HandFixture`, `PrincipalSpec`, contextual execution helpers, and `Drop`
//! post-condition invariant verification.
//!
//! **Concurrency Contract**: Never store a `Hand` or `HandFixture` inside a process-wide static
//! (`OnceLock` / `LazyLock`) across `#[tokio::test]` functions—each `#[tokio::test]` spins up and
//! tears down its own Tokio `Runtime`, so background tasks/handles bound to an earlier runtime
//! would hang or panic. Always instantiate a fresh `HandFixture` per test (<5ms).

use super::workspace::{TestWorkspace, TestWorkspaceBuilder};
use reach_core::{
    Config,
    auth::{Credential, PathMode, Principal, Store},
    code_mode::{CellOutput, CellStatus, CodeMode, CodeModeHost, ExecArgs, OutputItem},
    engine::{Hand, WorkspaceCache},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    future::Future,
    panic::Location,
    path::{Path, PathBuf},
    sync::Arc,
};
use tempfile::TempDir;

/// Compute lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Concatenate all `OutputItem::Text` segments of a Code Mode cell reply.
pub fn cell_text(items: &[OutputItem]) -> String {
    items
        .iter()
        .filter_map(|item| match item {
            OutputItem::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Extract `_out_N` spill key from a rendered Code Mode truncation footer (`saved in load("_out_1")`).
#[track_caller]
pub fn extract_spill_key(rendered: &str) -> String {
    let caller = Location::caller();
    let marker = "saved in load(\"";
    let start = rendered.find(marker).unwrap_or_else(|| {
        panic!("expected spill marker `saved in load(\"...` at {caller} in:\n{rendered}")
    }) + marker.len();
    let end = rendered[start..]
        .find("\")")
        .unwrap_or_else(|| panic!("missing closing quote in spill marker at {caller}"));
    rendered[start..start + end].to_owned()
}

/// Structured error returned by [`HandFixture::exec_err`], normalizing both outer `Err(Failure)`
/// and inner failed `Reply` (`reply.execution_failed() == true`).
#[derive(Debug, Clone)]
pub struct ExecFailure {
    pub code: String,
    pub message: String,
    pub recovery: String,
    pub raw: Value,
}

impl ExecFailure {
    pub fn into_tuple(self) -> (String, String, String) {
        (self.code, self.message, self.recovery)
    }

    pub fn combined_text(&self) -> String {
        format!("{}\n{}", self.message, self.recovery)
    }

    /// Verify that a `!can_read` write-only failure never leaks secret file snippets, SHA prefixes,
    /// line counts, or `Match L` context blocks.
    #[track_caller]
    pub fn assert_write_only_scrubbed(&self, secret_canaries: &[&str], known_sha_hexes: &[&str]) {
        let caller = Location::caller();
        let serialized = serde_json::to_string(&self.raw).expect("serialize ExecFailure");
        for &canary in secret_canaries {
            if !canary.is_empty() {
                assert!(
                    !self.message.contains(canary)
                        && !self.recovery.contains(canary)
                        && !serialized.contains(canary),
                    "write-only error leaked secret canary {canary:?} at {caller}: {serialized}"
                );
            }
        }
        let msg_lower = self.message.to_ascii_lowercase();
        let rec_lower = self.recovery.to_ascii_lowercase();
        let ser_lower = serialized.to_ascii_lowercase();
        for &sha in known_sha_hexes {
            if sha.len() >= 8 {
                let sha8 = sha[..8].to_ascii_lowercase();
                assert!(
                    !msg_lower.contains(&sha8)
                        && !rec_lower.contains(&sha8)
                        && !ser_lower.contains(&sha8),
                    "write-only error leaked SHA prefix {sha8:?} at {caller}: {serialized}"
                );
            }
        }
        for forbidden in [
            "current v=",
            "Match L",
            "Closest context",
            "symbols indexed",
            "Multiple symbols matched",
            "Ambiguous symbol",
            "Available symbols",
            "available symbols:",
            "Matches:",
        ] {
            assert!(
                !self.message.contains(forbidden)
                    && !self.recovery.contains(forbidden)
                    && !serialized.contains(forbidden),
                "write-only error leaked metadata marker {forbidden:?} at {caller}: msg={:?} rec={:?}",
                self.message,
                self.recovery
            );
        }
    }
}

/// Declarative specification for test principals (`alice`, `bob`, `readonly`, `write_only`).
#[derive(Debug, Clone)]
pub struct PrincipalSpec {
    pub id: String,
    pub credential_id: String,
    pub scopes: Vec<String>,
    pub path_mode: PathMode,
    pub roots: Option<Vec<PathBuf>>,
    pub denied_paths: Vec<PathBuf>,
    pub default_cwd: Option<PathBuf>,
}

impl PrincipalSpec {
    pub fn custom(id: &str, scopes: &[&str]) -> Self {
        Self {
            id: id.to_owned(),
            credential_id: format!("cred-{id}"),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            path_mode: PathMode::Allow,
            roots: None,
            denied_paths: Vec::new(),
            default_cwd: None,
        }
    }

    /// Full-access primary principal (`*`).
    pub fn alice() -> Self {
        Self::custom("alice", &["*"])
    }

    /// Full-access secondary principal (`*`) for cross-tenant isolation tests.
    pub fn bob() -> Self {
        Self::custom("bob", &["*"])
    }

    /// Read-only principal (`read`).
    pub fn readonly() -> Self {
        Self::custom("readonly", &["read"])
    }

    /// Write-only `!can_read` principal (`write`, `edit`) for secret-scrubbing verification.
    pub fn write_only() -> Self {
        Self::custom("write-only", &["write", "edit"])
    }

    pub fn with_id(mut self, id: &str) -> Self {
        self.id = id.to_owned();
        self
    }

    pub fn with_cred_id(mut self, cred_id: &str) -> Self {
        self.credential_id = cred_id.to_owned();
        self
    }

    pub fn with_scopes(mut self, scopes: &[&str]) -> Self {
        self.scopes = scopes.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    pub fn with_path_mode(mut self, mode: PathMode) -> Self {
        self.path_mode = mode;
        self
    }

    pub fn with_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.roots = Some(roots);
        self
    }

    pub fn with_denied_paths(mut self, denied: Vec<PathBuf>) -> Self {
        self.denied_paths = denied;
        self
    }

    pub fn build(&self, workspace_root: &Path) -> Principal {
        let roots = self
            .roots
            .clone()
            .unwrap_or_else(|| vec![workspace_root.to_path_buf()]);
        let default_cwd = self
            .default_cwd
            .clone()
            .or_else(|| Some(workspace_root.to_path_buf()));
        Principal {
            credential_id: self.credential_id.clone(),
            id: self.id.clone(),
            scopes: self.scopes.clone(),
            path_mode: self.path_mode,
            roots,
            denied_paths: self.denied_paths.clone(),
            default_cwd,
            request_default_cwd: None,
            prompt_mode: None,
            request_prompt_mode: None,
            tool_surface: None,
            request_tool_surface: None,
            max_output_tokens: None,
            request_max_output_tokens: None,
            client_default_max_output_tokens: None,
            client_max_output_tokens_cap: None,
            client_kind: reach_core::types::CodingAgentKind::Generic,
            ..Default::default()
        }
    }

    fn to_credential(&self, workspace_root: &Path) -> Credential {
        let roots = match self.path_mode {
            PathMode::Allow => self
                .roots
                .clone()
                .unwrap_or_else(|| vec![workspace_root.to_path_buf()]),
            PathMode::All | PathMode::Deny => Vec::new(),
        };
        let default_cwd = self
            .default_cwd
            .clone()
            .or_else(|| Some(workspace_root.to_path_buf()));
        Credential {
            principal: self.id.clone(),
            label: self.id.clone(),
            sha256: "0".repeat(64),
            scopes: self.scopes.clone(),
            path_mode: Some(self.path_mode),
            roots,
            denied_paths: self.denied_paths.clone(),
            default_cwd,
            mode: None,
            surface: None,
            dialect: None,
            prompt_style: None,
            max_output_tokens: None,
            created_at: reach_core::auth::now(),
            expires_at: None,
            revoked: false,
        }
    }
}

/// Per-test isolated `TempDir` + `Hand` fixture with post-test `Drop` invariant verification.
pub struct HandFixture {
    pub workspace: TestWorkspace,
    state_tempdir: TempDir,
    pub hand: Arc<Hand>,
    check_drop_invariants: bool,
}

impl HandFixture {
    /// Open an isolated `HandFixture` over a fresh empty workspace (<5ms; worker exe pre-configured).
    #[track_caller]
    pub fn new() -> Self {
        Self::with_workspace(TestWorkspaceBuilder::new().build())
    }

    /// Open an isolated `HandFixture` from a pre-built [`TestWorkspace`].
    /// Pre-seeds standard credentials (`alice`, `bob`, `readonly`, `write-only`) in `state_dir/auth.json`
    /// so both direct `Hand::execute_for` calls and V8 Code Mode `tools.*` host-bridge calls work immediately.
    #[track_caller]
    pub fn with_workspace(workspace: TestWorkspace) -> Self {
        let state_tempdir = tempfile::tempdir().expect("create HandFixture state tempdir");
        let cfg = Self::build_config(workspace.path(), state_tempdir.path());
        Self::seed_default_auth_store(&cfg.auth_file, workspace.path());
        let hand = Hand::open_with_worker(cfg, PathBuf::from(env!("CARGO_BIN_EXE_reach")))
            .expect("open Hand with worker");
        Self {
            workspace,
            state_tempdir,
            hand: Arc::new(hand),
            check_drop_invariants: true,
        }
    }

    fn seed_default_auth_store(auth_file: &Path, workspace_root: &Path) {
        let mut store = Store::default();
        for spec in [
            PrincipalSpec::alice(),
            PrincipalSpec::bob(),
            PrincipalSpec::readonly(),
            PrincipalSpec::write_only(),
        ] {
            store.credentials.insert(
                spec.credential_id.clone(),
                spec.to_credential(workspace_root),
            );
        }
        store.save(auth_file).expect("seed default auth.json");
    }

    /// Open a second `Hand` sharing this fixture's workspace root on a separate `state_dir`
    /// (for multi-`Hand` isolation and cache-enabled vs cache-disabled equivalence tests).
    #[track_caller]
    pub fn open_sibling_hand(&self) -> (TempDir, Hand) {
        let sibling_state = tempfile::tempdir().expect("create sibling state tempdir");
        let cfg = Self::build_config(self.root(), sibling_state.path());
        Self::seed_default_auth_store(&cfg.auth_file, self.root());
        let hand = Hand::open_with_worker(cfg, PathBuf::from(env!("CARGO_BIN_EXE_reach")))
            .expect("open sibling Hand");
        (sibling_state, hand)
    }

    /// Drop and reopen the underlying `Hand` against the same `workspace` and `state_dir`
    /// (flushing `SnapshotCache`'s `read-cache.json` and reloading persistent state).
    #[track_caller]
    pub fn reopen(&mut self) {
        assert_eq!(
            Arc::strong_count(&self.hand),
            1,
            "HandFixture::reopen requires sole ownership of Arc<Hand> so SnapshotCache::drop flushes read-cache.json"
        );
        self.verify_invariants();
        self.shutdown_subsystems();
        let cfg = Self::build_config(self.workspace.path(), self.state_tempdir.path());
        let placeholder_state = tempfile::tempdir().expect("placeholder");
        let placeholder_cfg = Self::build_config(self.workspace.path(), placeholder_state.path());
        let placeholder = Arc::new(Hand::open(placeholder_cfg).expect("placeholder hand"));
        let old = std::mem::replace(&mut self.hand, placeholder);
        drop(old);
        let reopened = Hand::open_with_worker(cfg, PathBuf::from(env!("CARGO_BIN_EXE_reach")))
            .expect("reopen Hand");
        let prev_placeholder = std::mem::replace(&mut self.hand, Arc::new(reopened));
        prev_placeholder.code_mode.shutdown();
        prev_placeholder.terminals.shutdown();
        prev_placeholder.jobs.shutdown();
        prev_placeholder.shutdown_shell_pool();
        drop(prev_placeholder);
    }

    pub fn build_config(workspace_root: &Path, state_dir: &Path) -> Config {
        let mut cfg: Config = serde_json::from_value(json!({
            "listen": "127.0.0.1:0",
            "default_cwd": workspace_root,
        }))
        .expect("deserialize test Config");
        cfg.home_dir = state_dir.to_path_buf();
        cfg.auth_file = state_dir.join("auth.json");
        cfg.state_dir = state_dir.to_path_buf();
        cfg.tickets_file = state_dir.join("login-tickets.json");
        cfg.default_cwd = workspace_root.to_path_buf();
        cfg
    }

    pub fn root(&self) -> &Path {
        self.workspace.path()
    }

    pub fn state_dir(&self) -> &Path {
        self.state_tempdir.path()
    }

    /// Build a `Principal` for `spec`, automatically registering its `credential_id` in
    /// `state_dir/auth.json` when compatible with `Store::validate` so Code Mode `tools.*`
    /// live credential refresh works out-of-the-box.
    pub fn principal(&self, spec: PrincipalSpec) -> Principal {
        let can_persist = match spec.path_mode {
            PathMode::Allow => spec.denied_paths.is_empty(),
            PathMode::All => {
                spec.roots.as_ref().is_none_or(Vec::is_empty) && spec.denied_paths.is_empty()
            }
            PathMode::Deny => {
                spec.roots.as_ref().is_none_or(Vec::is_empty) && !spec.denied_paths.is_empty()
            }
        };
        if can_persist {
            let auth_path = &self.hand.config.auth_file;
            let mut store = if auth_path.exists() {
                Store::load(auth_path).expect("load existing auth.json in HandFixture::principal")
            } else {
                Store::default()
            };
            if !store.credentials.contains_key(&spec.credential_id) {
                store
                    .credentials
                    .insert(spec.credential_id.clone(), spec.to_credential(self.root()));
                store
                    .save(auth_path)
                    .expect("save principal credential to auth.json");
            }
        }
        spec.build(self.root())
    }

    pub fn alice(&self) -> Principal {
        self.principal(PrincipalSpec::alice())
    }

    pub fn bob(&self) -> Principal {
        self.principal(PrincipalSpec::bob())
    }

    pub fn readonly(&self) -> Principal {
        self.principal(PrincipalSpec::readonly())
    }

    pub fn write_only(&self) -> Principal {
        self.principal(PrincipalSpec::write_only())
    }

    /// Issue persisted bearer-token credentials into `state_dir/auth.json` and return
    /// `(Principal, bearer_token)` for tests exercising HTTP router authentication or `Store` tokens.
    #[track_caller]
    pub fn issue_persisted(&self, specs: &[PrincipalSpec]) -> Vec<(Principal, String)> {
        let auth_path = &self.hand.config.auth_file;
        if let Some(parent) = auth_path.parent() {
            fs::create_dir_all(parent).expect("mkdir auth_file parent");
        }
        let mut store = if auth_path.exists() {
            Store::load(auth_path).expect("load existing auth.json in issue_persisted")
        } else {
            Store::default()
        };
        let mut issued = Vec::with_capacity(specs.len());
        for spec in specs {
            let (cred_id, tok) = store
                .issue(&spec.id, &spec.id, spec.scopes.clone(), Some(3600))
                .expect("issue persisted test credential");
            if let Some(cred) = store.credentials.get_mut(&cred_id) {
                cred.path_mode = Some(spec.path_mode);
                cred.roots = match spec.path_mode {
                    PathMode::Allow => spec
                        .roots
                        .clone()
                        .unwrap_or_else(|| vec![self.root().to_path_buf()]),
                    PathMode::All | PathMode::Deny => Vec::new(),
                };
                cred.denied_paths = spec.denied_paths.clone();
                cred.default_cwd = Some(
                    spec.default_cwd
                        .clone()
                        .unwrap_or_else(|| self.root().to_path_buf()),
                );
            }
            issued.push(tok);
        }
        store.save(auth_path).expect("save persisted auth store");
        issued
            .into_iter()
            .map(|tok| {
                let p = store.authenticate(&tok).expect("authenticate issued token");
                (p, tok)
            })
            .collect()
    }

    /// Execute `tool` expecting success (`!reply.execution_failed()`), returning serialized JSON
    /// with full caller file/line/tool/args diagnostics on unexpected failure.
    #[track_caller]
    pub fn exec_ok<'a>(
        &'a self,
        principal: &'a Principal,
        tool: &'a str,
        args: Value,
    ) -> impl Future<Output = Value> + 'a {
        self.exec_ok_ctx(principal, tool, args, "")
    }

    /// Execute `tool` expecting success with an extra custom context label (e.g. seed/step).
    #[track_caller]
    pub fn exec_ok_ctx<'a>(
        &'a self,
        principal: &'a Principal,
        tool: &'a str,
        args: Value,
        ctx: &'a str,
    ) -> impl Future<Output = Value> + 'a {
        let caller = Location::caller();
        let ctx_owned = ctx.to_owned();
        async move {
            let args_dbg = args.to_string();
            match Box::pin(self.hand.execute_for(principal, tool, args)).await {
                Ok(reply) => {
                    let v = serde_json::to_value(&reply).expect("serialize Reply");
                    assert!(
                        !reply.execution_failed(),
                        "exec_ok({tool}) reported execution_failed at {caller}{}: args={args_dbg}, reply={v}",
                        if ctx_owned.is_empty() {
                            String::new()
                        } else {
                            format!(" [{ctx_owned}]")
                        }
                    );
                    v
                }
                Err(err) => panic!(
                    "exec_ok({tool}) returned Err at {caller}{}: args={args_dbg}, err={err:?}",
                    if ctx_owned.is_empty() {
                        String::new()
                    } else {
                        format!(" [{ctx_owned}]")
                    }
                ),
            }
        }
    }

    /// Execute `tool` expecting failure (either outer `Err(Failure)` or inner `execution_failed()`).
    #[track_caller]
    pub fn exec_err<'a>(
        &'a self,
        principal: &'a Principal,
        tool: &'a str,
        args: Value,
    ) -> impl Future<Output = ExecFailure> + 'a {
        self.exec_err_ctx(principal, tool, args, "")
    }

    /// Execute `tool` expecting failure with an extra custom context label.
    #[track_caller]
    pub fn exec_err_ctx<'a>(
        &'a self,
        principal: &'a Principal,
        tool: &'a str,
        args: Value,
        ctx: &'a str,
    ) -> impl Future<Output = ExecFailure> + 'a {
        let caller = Location::caller();
        let ctx_owned = ctx.to_owned();
        async move {
            let args_dbg = args.to_string();
            match Box::pin(self.hand.execute_for(principal, tool, args)).await {
                Err(failure) => {
                    let code = serde_json::to_value(failure.code)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_else(|| "unknown".to_owned());
                    let raw = serde_json::to_value(&failure).unwrap_or(Value::Null);
                    ExecFailure {
                        code,
                        message: failure.message,
                        recovery: failure.recovery,
                        raw,
                    }
                }
                Ok(reply) => {
                    let v = serde_json::to_value(&reply).expect("serialize Reply");
                    assert!(
                        reply.execution_failed(),
                        "exec_err({tool}) expected failure but succeeded at {caller}{}: args={args_dbg}, reply={v}",
                        if ctx_owned.is_empty() {
                            String::new()
                        } else {
                            format!(" [{ctx_owned}]")
                        }
                    );
                    let err = &v["error"];
                    ExecFailure {
                        code: err["code"].as_str().unwrap_or("unknown").to_owned(),
                        message: err["message"].as_str().unwrap_or_default().to_owned(),
                        recovery: err["recovery"].as_str().unwrap_or_default().to_owned(),
                        raw: v,
                    }
                }
            }
        }
    }

    /// Run a Code Mode JS cell with default 15s `yield_ms`, returning `(CellStatus, joined_text)`.
    /// If the cell fails with an error message and empty text items, `joined_text` includes `error`
    /// so callers inspecting `(status, text)` always see the diagnostic cause.
    #[track_caller]
    pub fn run_cell<'a>(
        &'a self,
        principal: &'a Principal,
        code: &'a str,
        max_output_tokens: Option<usize>,
    ) -> impl Future<Output = (CellStatus, String)> + 'a {
        let caller = Location::caller();
        async move {
            let out = self
                .run_cell_raw(
                    principal,
                    false,
                    ExecArgs {
                        code: code.to_owned(),
                        cwd: Some(self.root().to_path_buf()),
                        yield_ms: Some(15_000),
                        max_output_tokens,
                        ..Default::default()
                    },
                )
                .await
                .unwrap_or_else(|e| panic!("run_cell failed at {caller}: {e:?}"));
            let mut txt = cell_text(&out.items);
            if txt.is_empty()
                && let Some(err) = &out.error
            {
                txt = err.clone();
            }
            (out.status, txt)
        }
    }

    /// Run a Code Mode JS cell with full `ExecArgs` control.
    pub fn run_cell_raw<'a>(
        &'a self,
        principal: &'a Principal,
        read_only: bool,
        args: ExecArgs,
    ) -> impl Future<Output = reach_core::error::Result<CellOutput>> + 'a {
        let host: Arc<dyn CodeModeHost> = Arc::clone(&self.hand) as Arc<dyn CodeModeHost>;
        let p = principal.clone();
        async move { self.hand.code_mode.execute(host, p, read_only, args).await }
    }

    fn shutdown_subsystems(&self) {
        self.hand.code_mode.shutdown();
        self.hand.terminals.shutdown();
        self.hand.jobs.shutdown();
        self.hand.shutdown_shell_pool();
    }

    /// Verify post-test invariants:
    /// 1. `WorkspaceCache` accounting (`content_budget_bytes == content_body_bytes + binary_sentinels * 256`,
    ///    within global ceiling, `binary_sentinels <= content_entries`, tree/watcher bounds).
    /// 2. Zero leaked internal atomic staging files (`.reach-tmp-*` in workspace or state dir,
    ///    or `*.tmp` inside `state_dir`).
    pub fn verify_invariants(&self) {
        let stats = self.hand.workspace_cache.stats();
        let expected_budget = stats.content_body_bytes
            + stats.binary_sentinels * WorkspaceCache::BINARY_SENTINEL_BYTES;
        assert_eq!(
            stats.content_budget_bytes, expected_budget,
            "WorkspaceCache budget accounting drift: stats={stats:?}"
        );
        assert!(
            stats.content_budget_bytes <= WorkspaceCache::MAX_CONTENT_BYTES,
            "WorkspaceCache exceeded MAX_CONTENT_BYTES: stats={stats:?}"
        );
        assert!(
            stats.binary_sentinels <= stats.content_entries,
            "WorkspaceCache binary_sentinels > content_entries: stats={stats:?}"
        );
        assert!(
            stats.cached_trees <= WorkspaceCache::MAX_TREES,
            "WorkspaceCache cached_trees exceeded MAX_TREES: stats={stats:?}"
        );
        assert!(
            stats.watched_roots <= WorkspaceCache::MAX_ROOT_WATCHERS,
            "WorkspaceCache watched_roots exceeded MAX_ROOT_WATCHERS: stats={stats:?}"
        );

        let mut leaked = Vec::new();
        scan_orphan_staging_files(self.root(), false, &mut leaked);
        scan_orphan_staging_files(self.state_dir(), true, &mut leaked);
        assert!(
            leaked.is_empty(),
            "orphaned internal temporary staging files remained on disk: {leaked:?}"
        );
    }
}

impl Default for HandFixture {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for HandFixture {
    fn drop(&mut self) {
        self.shutdown_subsystems();
        if self.check_drop_invariants && !std::thread::panicking() {
            self.verify_invariants();
        }
    }
}

fn scan_orphan_staging_files(dir: &Path, check_dot_tmp_suffix: bool, out: &mut Vec<PathBuf>) {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(emeta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if emeta.file_type().is_symlink() {
            continue;
        }
        if emeta.is_dir() {
            scan_orphan_staging_files(&path, check_dot_tmp_suffix, out);
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && (name.starts_with(".reach-tmp-") || (check_dot_tmp_suffix && name.ends_with(".tmp")))
        {
            out.push(path);
        }
    }
}
