//! Black-box behavioral / characterization tests locking down Reach's public contracts
//! across `Read`, `Delete`/`Rename`/`Recover`, Code Mode (`cwd`, `inputs`, `INPUTS` Proxy,
//! live root revocation, `Tasks.limit`), authorization/root boundaries, and schema invariants.
//!
//! Lives in `src/` (rather than `tests/`) purely to avoid linking an extra multi-hundred-MB
//! `rusty_v8` integration-test binary; every test exercises only public APIs.

use crate::{
    Config, ShellKind,
    auth::{Principal, Store},
    catalog,
    code_mode::{CellStatus, ExecArgs, InputEntry, OutputItem, WaitArgs, schema},
    engine::Hand,
    error::Code,
    format,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

struct Harness {
    dir: TempDir,
    root: PathBuf,
    auth_file: PathBuf,
    hand: Hand,
}

impl Harness {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("workspace");
        std::fs::create_dir_all(&root).expect("create workspace");
        let auth_file = dir.path().join("auth.json");
        Store::default().save(&auth_file).expect("save empty auth");
        let cfg = Config {
            listen: "127.0.0.1:42373".parse().unwrap(),
            default_cwd: root.clone(),
            shell: ShellKind::Auto,
            mode: Default::default(),
            tool_surface: Default::default(),
            host_label: None,
            allowed_hosts: vec![],
            protected_paths: vec![],
            admin_listen: None,
            advanced: crate::config::AdvancedConfig {
                requests_per_minute: 240,
                durability: Default::default(),
                protect_sensitive_paths: true,
                ..crate::config::AdvancedConfig::default()
            },
            home_dir: (dir.path().join("state")).clone(),
            config_file: Default::default(),
            auth_file: auth_file.clone(),
            state_dir: dir.path().join("state"),
            tickets_file: (dir.path().join("state")).join("login-tickets.json"),
        };
        let hand = Hand::open(cfg).expect("open hand");
        Self {
            dir,
            root,
            auth_file,
            hand,
        }
    }

    fn issue(&self, id: &str, scopes: &[&str], roots: Vec<PathBuf>) -> Principal {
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
            crate::auth::PathMode::All
        } else {
            crate::auth::PathMode::Allow
        };
        if let Some(cred) = store.credentials.get_mut(&cred_id) {
            cred.path_mode = Some(path_mode);
            cred.roots = roots.clone();
        }
        store.save(&self.auth_file).expect("save auth");
        Principal {
            credential_id: cred_id,
            id: id.into(),
            scopes: scopes.iter().map(|s| (*s).into()).collect(),
            path_mode,
            roots,
            denied_paths: vec![],
            prompt_mode: None,
            request_prompt_mode: None,
            tool_surface: None,
            request_tool_surface: None,
            max_output_tokens: None,
            request_max_output_tokens: None,
            client_default_max_output_tokens: None,
            client_max_output_tokens_cap: None,
            default_cwd: None,
            request_default_cwd: None,
            client_kind: crate::types::CodingAgentKind::Generic,
            ..Default::default()
        }
    }

    fn set_roots(&self, cred_id: &str, roots: Vec<PathBuf>) {
        let mut store = Store::load(&self.auth_file).expect("load auth");
        let cred = store
            .credentials
            .get_mut(cred_id)
            .expect("credential exists");
        cred.path_mode = Some(if roots.is_empty() {
            crate::auth::PathMode::All
        } else {
            crate::auth::PathMode::Allow
        });
        cred.roots = roots;
        store.save(&self.auth_file).expect("save auth");
    }

    async fn call_err(&self, p: &Principal, op: &str, args: Value) -> crate::error::Failure {
        match self.hand.execute_for(p, op, args).await {
            Err(e) => e,
            Ok(r) => {
                let v = reply_json(&r);
                if v.get("status").and_then(Value::as_str) == Some("failed")
                    && let Some(err) = v.get("error")
                {
                    return serde_json::from_value(err.clone()).expect("deserialize task failure");
                }
                panic!("expected {op} to fail, got: {}", format::reply(&r));
            }
        }
    }

    async fn exec_json(&self, p: &Principal, read_only: bool, args: ExecArgs) -> Value {
        let out = self
            .hand
            .code_mode
            .execute(
                std::sync::Arc::new(self.hand.clone()),
                p.clone(),
                read_only,
                args,
            )
            .await
            .expect("execute succeeded");
        assert_eq!(out.status, CellStatus::Completed, "cell output: {out:?}");
        let text = out
            .items
            .iter()
            .filter_map(|item| match item {
                OutputItem::Text { text } => Some(text.as_str()),
                OutputItem::Image { .. }
                | OutputItem::Audio { .. }
                | OutputItem::ResourceBlob { .. } => None,
            })
            .collect::<String>();
        serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("expected JSON text, err={e}, raw={text:?}"))
    }
}

fn reply_json(reply: &crate::results::Reply) -> Value {
    serde_json::to_value(reply).expect("serialize reply")
}

fn try_create_symlink_file(target: &Path, link: &Path) -> bool {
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

fn try_create_symlink_dir(target: &Path, link: &Path) -> bool {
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

mod code_mode_and_auth;
mod files_and_recovery;
mod occ_and_shell;
mod search_and_normalize;

mod ws2_ergonomics;
mod ws3_ergonomics;
