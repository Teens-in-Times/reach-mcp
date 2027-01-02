use super::super::*;
use crate::{Config, ShellKind, auth::Store, engine::Hand};

pub(super) struct TestEnv {
    pub(super) dir: tempfile::TempDir,
    pub(super) hand: Hand,
    pub(super) auth_file: std::path::PathBuf,
}

impl TestEnv {
    pub(super) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = crate::ReachHome::new(dir.path().join(".reach_home"));
        std::fs::create_dir_all(home.root()).unwrap();
        let auth_file = home.credentials_file();
        Store::default().save(&auth_file).unwrap();
        let mut cfg = Config::for_home(&home, dir.path().to_path_buf());
        cfg.admin_listen = None;
        cfg.shell = ShellKind::Auto;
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
}

pub(super) const POLL_STEP: Duration = Duration::from_millis(5);

/// Poll a synchronous condition every `5ms` until it returns `true` or `timeout` elapses.
/// Returns `true` if the condition was met before the deadline.
pub(super) async fn poll_until<F>(timeout: Duration, mut cond: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if cond() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(POLL_STEP).await;
    }
}
