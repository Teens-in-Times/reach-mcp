//! Shared crate-internal test support for `chaos_tests`, `behavioral_tests`, `integration_tests`,
//! and `terminal_tests` (`src/tests/support/`).
//!
//! Unifies `Hand`, `Config`, `Policy`, `Principal`, cross-platform symlink/mtime utilities, and
//! `!can_read` write-only secret-canary scrubbing assertions without sharing any `Hand` singleton
//! across Tokio runtimes.
#![allow(dead_code, unused_imports)]

pub(crate) mod canary;

pub(crate) use canary::{
    SecretCanary, assert_write_only_failure_scrubbed, assert_write_only_json_scrubbed,
    assert_write_only_receipt_scrubbed, assert_write_only_str_scrubbed,
};

use crate::{
    Config, ShellKind,
    auth::{PathMode, Principal, Store},
    config::AdvancedConfig,
    engine::Hand,
    policy::Policy,
};
use std::{
    fs::{self, OpenOptions},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use tempfile::TempDir;

/// Build a canonicalized temporary directory cleaned via `policy::clean_path` (strips Windows `\\?\`).
pub(crate) fn canonical_tempdir() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("create tempdir");
    let canon = fs::canonicalize(dir.path()).expect("canonicalize tempdir");
    (dir, crate::policy::clean_path(&canon))
}

/// Build an isolated test `Config` rooted at `default_cwd` and storing state in `state_dir`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn make_test_config(
    listen_port: u16,
    default_cwd: PathBuf,
    state_dir: PathBuf,
    auth_file: PathBuf,
    tickets_file: Option<PathBuf>,
    protected_paths: Vec<PathBuf>,
    requests_per_minute: u32,
    shell: ShellKind,
) -> Config {
    let admin_listen = tickets_file.as_ref().map(|_| {
        format!("127.0.0.1:{}", listen_port.saturating_add(1))
            .parse()
            .expect("valid admin listen addr")
    });
    let resolved_tickets = tickets_file.unwrap_or_else(|| state_dir.join("login-tickets.json"));
    Config {
        listen: format!("127.0.0.1:{listen_port}")
            .parse()
            .expect("valid listen addr"),
        default_cwd,
        shell,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec![],
        protected_paths,
        admin_listen,
        advanced: AdvancedConfig {
            requests_per_minute,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..AdvancedConfig::default()
        },
        home_dir: state_dir.clone(),
        config_file: Default::default(),
        auth_file,
        state_dir,
        tickets_file: resolved_tickets,
    }
}

/// Open a standalone per-test `(TempDir, Hand)` with default `ShellKind`.
pub(crate) fn open_test_hand() -> (TempDir, Hand) {
    open_test_hand_with_shell(ShellKind::default())
}

/// Open a standalone per-test `(TempDir, Hand)` configured with an explicit `ShellKind`.
pub(crate) fn open_test_hand_with_shell(shell: ShellKind) -> (TempDir, Hand) {
    let root = tempfile::tempdir().expect("create test tempdir");
    let state_dir = root.path().join("state");
    let auth_file = root.path().join("credentials.json");
    let cfg = make_test_config(
        0,
        root.path().to_path_buf(),
        state_dir,
        auth_file,
        None,
        vec![],
        240,
        shell,
    );
    let hand = Hand::open(cfg).expect("open test Hand");
    (root, hand)
}

/// Open a `Hand` directly inside an existing workspace `dir` (putting state under `dir/.reach-data`).
pub(crate) fn open_hand_in_dir(dir: &Path) -> Hand {
    let home = crate::ReachHome::new(dir.join(".reach-data"));
    let mut cfg: Config = serde_json::from_value(serde_json::json!({
        "listen": "127.0.0.1:0",
        "default_cwd": dir,
    }))
    .expect("deserialize Config");
    cfg.bind_home(&home);
    cfg.default_cwd = dir.to_path_buf();
    Hand::open(cfg).expect("open Hand in dir")
}

/// Construct a standalone `(TempDir, Policy)` allowing access strictly under `root`.
pub(crate) fn test_policy(root: &Path) -> (TempDir, Policy) {
    let state = tempfile::tempdir().expect("policy state tempdir");
    let auth = state.path().join("credentials.json");
    fs::write(&auth, "{}").expect("seed empty credentials.json");
    let cfg = make_test_config(
        1,
        root.to_path_buf(),
        state.path().to_path_buf(),
        auth,
        None,
        vec![],
        240,
        ShellKind::Auto,
    );
    let p = PrincipalBuilder::full("policy-tester", root).build();
    let policy = Policy::new(&cfg, &p).expect("build test Policy");
    (state, policy)
}

/// Fluent builder for crate-internal `Principal` test identities.
#[derive(Clone, Debug)]
pub(crate) struct PrincipalBuilder {
    principal: Principal,
}

impl PrincipalBuilder {
    pub(crate) fn new(id: &str, scopes: &[&str]) -> Self {
        Self {
            principal: Principal {
                credential_id: format!("cred-{id}"),
                id: id.to_owned(),
                scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                path_mode: PathMode::Allow,
                roots: Vec::new(),
                denied_paths: Vec::new(),
                default_cwd: None,
                request_default_cwd: None,
                prompt_mode: None,
                request_prompt_mode: None,
                tool_surface: None,
                request_tool_surface: None,
                max_output_tokens: None,
                request_max_output_tokens: None,
                client_default_max_output_tokens: None,
                client_max_output_tokens_cap: None,
                client_kind: crate::types::CodingAgentKind::Generic,
                ..Default::default()
            },
        }
    }

    pub(crate) fn full(id: &str, root: &Path) -> Self {
        Self::new(id, &["*"]).root_and_cwd(root)
    }

    pub(crate) fn readonly(id: &str, root: &Path) -> Self {
        Self::new(id, &["read"]).root_and_cwd(root)
    }

    pub(crate) fn write_only(id: &str, root: &Path) -> Self {
        Self::new(id, &["write", "edit"]).root_and_cwd(root)
    }

    pub(crate) fn cred_id(mut self, cred_id: &str) -> Self {
        self.principal.credential_id = cred_id.to_owned();
        self
    }

    pub(crate) fn path_mode(mut self, mode: PathMode) -> Self {
        self.principal.path_mode = mode;
        self
    }

    pub(crate) fn root_and_cwd(mut self, root: &Path) -> Self {
        self.principal.path_mode = PathMode::Allow;
        self.principal.roots = vec![root.to_path_buf()];
        self.principal.default_cwd = Some(root.to_path_buf());
        self
    }

    pub(crate) fn roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.principal.roots = roots;
        self
    }

    pub(crate) fn denied_paths(mut self, denied: Vec<PathBuf>) -> Self {
        self.principal.denied_paths = denied;
        self
    }

    pub(crate) fn default_cwd(mut self, cwd: Option<PathBuf>) -> Self {
        self.principal.default_cwd = cwd;
        self
    }

    pub(crate) fn request_default_cwd(mut self, cwd: Option<PathBuf>) -> Self {
        self.principal.request_default_cwd = cwd;
        self
    }

    pub(crate) fn build(self) -> Principal {
        self.principal
    }
}

/// Self-contained per-test environment owning `TempDir`, `workspace` root, `auth.json`, and `Hand`.
pub(crate) struct InternalTestEnv {
    pub(crate) dir: TempDir,
    pub(crate) root: PathBuf,
    pub(crate) auth_file: PathBuf,
    pub(crate) hand: Hand,
}

impl InternalTestEnv {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("workspace");
        fs::create_dir_all(&root).expect("create workspace");
        let auth_file = dir.path().join("auth.json");
        Store::default().save(&auth_file).expect("save empty auth");
        let state_dir = dir.path().join("state");
        let cfg = make_test_config(
            0,
            root.clone(),
            state_dir,
            auth_file.clone(),
            None,
            vec![],
            240,
            ShellKind::Auto,
        );
        let hand = Hand::open(cfg).expect("open Hand");
        Self {
            dir,
            root,
            auth_file,
            hand,
        }
    }

    /// Issue a credential in `auth.json` and construct its matching `Principal`.
    pub(crate) fn issue(&self, id: &str, scopes: &[&str], roots: Vec<PathBuf>) -> Principal {
        let mut store = Store::load(&self.auth_file).expect("load auth");
        let (cred_id, _) = store
            .issue(
                id,
                id,
                scopes.iter().map(|s| (*s).into()).collect(),
                Some(3600),
            )
            .expect("issue credential");
        let path_mode = if roots.is_empty() {
            PathMode::All
        } else {
            PathMode::Allow
        };
        if let Some(cred) = store.credentials.get_mut(&cred_id) {
            cred.path_mode = Some(path_mode);
            cred.roots = roots.clone();
        }
        store.save(&self.auth_file).expect("save auth");
        PrincipalBuilder::new(id, scopes)
            .cred_id(&cred_id)
            .path_mode(path_mode)
            .roots(roots)
            .build()
    }

    /// Update `roots` dynamically in `auth.json` for live revocation tests.
    pub(crate) fn set_roots(&self, cred_id: &str, roots: Vec<PathBuf>) {
        let mut store = Store::load(&self.auth_file).expect("load auth");
        let cred = store
            .credentials
            .get_mut(cred_id)
            .expect("credential exists");
        cred.path_mode = Some(if roots.is_empty() {
            PathMode::All
        } else {
            PathMode::Allow
        });
        cred.roots = roots;
        store.save(&self.auth_file).expect("save auth");
    }
}

impl Drop for InternalTestEnv {
    fn drop(&mut self) {
        self.hand.code_mode.shutdown();
        self.hand.terminals.shutdown();
        self.hand.jobs.shutdown();
        self.hand.shutdown_shell_pool();
    }
}

/// Deterministically shift `path`'s `mtime` by `age_offset_secs` via `File::set_modified` (zero `sleep`).
#[track_caller]
pub(crate) fn set_file_age(path: &Path, age_offset_secs: i64) {
    let now = SystemTime::now();
    let target = if age_offset_secs >= 0 {
        now + Duration::from_secs(age_offset_secs as u64)
    } else {
        now.checked_sub(Duration::from_secs(age_offset_secs.unsigned_abs()))
            .expect("SystemTime underflow")
    };
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap_or_else(|e| panic!("open {} for set_modified: {e}", path.display()));
    file.set_modified(target)
        .unwrap_or_else(|e| panic!("set_modified({}): {e}", path.display()));
}

/// Best-effort file symlink creation (returns `false` on Windows without `SeCreateSymbolicLinkPrivilege`).
#[track_caller]
pub(crate) fn try_symlink_file(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    let res = std::os::windows::fs::symlink_file(target, link);
    #[cfg(unix)]
    let res = std::os::unix::fs::symlink(target, link);
    match res {
        Ok(()) => true,
        Err(e)
            if e.kind() == std::io::ErrorKind::PermissionDenied
                || e.raw_os_error() == Some(1314) =>
        {
            false
        }
        Err(e) => panic!("unexpected symlink_file error: {e}"),
    }
}

/// Best-effort directory symlink creation (returns `false` on Windows without `SeCreateSymbolicLinkPrivilege`).
#[track_caller]
pub(crate) fn try_symlink_dir(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    let res = std::os::windows::fs::symlink_dir(target, link);
    #[cfg(unix)]
    let res = std::os::unix::fs::symlink(target, link);
    match res {
        Ok(()) => true,
        Err(e)
            if e.kind() == std::io::ErrorKind::PermissionDenied
                || e.raw_os_error() == Some(1314) =>
        {
            false
        }
        Err(e) => panic!("unexpected symlink_dir error: {e}"),
    }
}
