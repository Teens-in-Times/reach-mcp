use super::super::*;
use crate::{Config, ShellKind, auth::Store, engine::Hand};

pub(super) struct TestEnv {
    pub(super) dir: tempfile::TempDir,
    pub(super) hand: Hand,
    pub(super) auth_file: std::path::PathBuf,
}

impl TestEnv {
    pub(super) fn new() -> Self {
        Self::with_engine(Default::default())
    }

    pub(super) fn with_engine(js_engine: crate::JsEngine) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let auth_file = dir.path().join("auth.json");
        Store::default().save(&auth_file).unwrap();
        let cfg = Config {
            listen: "127.0.0.1:42373".parse().unwrap(),
            auth_file: auth_file.clone(),
            default_cwd: dir.path().to_path_buf(),
            state_dir: dir.path().join("state"),
            ssh: None,
            allowed_hosts: vec![],
            requests_per_minute: 240,
            admin: None,
            protected_paths: vec![],
            protect_sensitive_paths: true,
            shell: ShellKind::Auto,
            exec_limits: Default::default(),
            durability: Default::default(),
            js_engine,
            default_max_output_tokens: None,
            mode: Default::default(),
            tool_surface: Default::default(),
            host_label: None,
            connect_status_file: None,
        };
        let hand = Hand::open(cfg).unwrap();
        Self {
            dir,
            hand,
            auth_file,
        }
    }

    pub(super) fn issue(&self, id: &str, scopes: &[&str]) -> Principal {
        let mut store = Store::load(&self.auth_file).unwrap();
        let (cred_id, _) = store
            .issue(
                id,
                id,
                scopes.iter().map(|s| (*s).into()).collect(),
                Some(3600),
            )
            .unwrap();
        store.credentials.get_mut(&cred_id).unwrap().path_mode = Some(crate::auth::PathMode::All);
        store.save(&self.auth_file).unwrap();
        Principal {
            credential_id: cred_id,
            id: id.into(),
            scopes: scopes.iter().map(|s| (*s).into()).collect(),
            path_mode: crate::auth::PathMode::All,
            roots: vec![],
            denied_paths: vec![],
            prompt_mode: None,
            request_prompt_mode: None,
            tool_surface: None,
            request_tool_surface: None,
            default_cwd: None,
            request_default_cwd: None,
        }
    }
}
