use super::windows::{
    is_windows_device_namespace, is_windows_reserved_device, reject_windows_device_namespace,
    validate_windows_component,
};
use super::*;
use crate::types::PathMode;

fn test_config(project: &Path, state: &Path, auth: &Path) -> crate::Config {
    crate::Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        default_cwd: project.to_path_buf(),
        shell: Default::default(),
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
        home_dir: (state.to_path_buf()).clone(),
        config_file: Default::default(),
        auth_file: auth.to_path_buf(),
        state_dir: state.to_path_buf(),
        tickets_file: (state.to_path_buf()).join("login-tickets.json"),
    }
}

fn test_policy(project: &Path, state: &Path, auth: &Path) -> Policy {
    let mut p = crate::auth::Principal::full("a");
    p.path_mode = PathMode::Allow;
    p.roots = vec![project.to_path_buf()];
    Policy::new(&test_config(project, state, auth), &p).unwrap()
}

#[test]
fn workspace_and_secret_paths_cannot_be_reached_by_parent_components() {
    let d = tempfile::tempdir().unwrap();
    let project = d.path().join("project");
    std::fs::create_dir(&project).unwrap();
    let state = d.path().join("private");
    std::fs::create_dir(&state).unwrap();
    let auth = state.join("credentials.json");
    std::fs::write(&auth, b"{}").unwrap();
    let p = test_policy(&project, &state, &auth);
    assert!(p.check(&project.join("new/file")).is_ok());
    assert!(
        p.check(&project.join("../private/credentials.json"))
            .is_err()
    );
    assert!(p.check(&auth).is_err());
    // `..` in non-existent suffix is rejected immediately.
    assert!(p.check(&project.join("missing/../ok.txt")).is_err());
}

#[cfg(unix)]
#[test]
fn symlink_parent_traversal_and_dangling_symlinks_are_rejected() {
    use std::os::unix::fs::symlink;

    let d = tempfile::tempdir().unwrap();
    let project = d.path().join("project");
    let outside = d.path().join("outside");
    let outside_sub = outside.join("sub");
    let state = d.path().join("private");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&outside_sub).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    let auth = state.join("credentials.json");
    std::fs::write(&auth, b"{}").unwrap();
    std::fs::write(outside.join("secret.txt"), b"secret").unwrap();

    // Symlink inside project pointing to outside/sub; traversing `..` must resolve
    // through the symlink target to `outside`, NOT lexically back to `project`.
    let link = project.join("escape_link");
    symlink(&outside_sub, &link).unwrap();

    let p = test_policy(&project, &state, &auth);
    let err = p
        .check_canonical(&link.join("..").join("secret.txt"))
        .unwrap_err();
    assert_eq!(err.code, Code::PermissionDenied);

    // Even `link/..` alone resolves to `outside`, which is outside `project`.
    let err = p.check_canonical(&link.join("..")).unwrap_err();
    assert_eq!(err.code, Code::PermissionDenied);

    // Dangling symlink must be rejected with PermissionDenied.
    let dangling = project.join("dangling");
    symlink(outside.join("nonexistent_target"), &dangling).unwrap();
    let err = p.check_canonical(&dangling).unwrap_err();
    assert_eq!(err.code, Code::PermissionDenied);
    let err = p.check_canonical(&dangling.join("child.txt")).unwrap_err();
    assert_eq!(err.code, Code::PermissionDenied);
}

#[cfg(unix)]
#[test]
fn check_canonical_no_follow_leaf_refuses_leaf_symlink_and_allows_regular_or_missing() {
    use std::os::unix::fs::symlink;

    let d = tempfile::tempdir().unwrap();
    let project = d.path().join("project");
    let state = d.path().join("private");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    let auth = state.join("credentials.json");
    std::fs::write(&auth, b"{}").unwrap();
    let regular = project.join("real.txt");
    std::fs::write(&regular, b"ok").unwrap();
    let leaf_link = project.join("link.txt");
    symlink(&regular, &leaf_link).unwrap();

    let p = test_policy(&project, &state, &auth);
    // Existing regular file passes and returns canonicalized leaf path.
    assert_eq!(
        p.check_canonical_no_follow_leaf(&regular).unwrap(),
        std::fs::canonicalize(&regular).unwrap()
    );
    // Non-existent leaf inside valid parent passes and returns canonical parent joined with leaf.
    assert_eq!(
        p.check_canonical_no_follow_leaf(&project.join("brand_new.txt"))
            .unwrap(),
        std::fs::canonicalize(&project)
            .unwrap()
            .join("brand_new.txt")
    );
    // Leaf symlink (even pointing inside the same workspace) is refused.
    let err = p.check_canonical_no_follow_leaf(&leaf_link).unwrap_err();
    assert_eq!(err.code, Code::PermissionDenied);
    // Denied leaf is refused.
    let denied_dir = project.join("denied_sub");
    std::fs::create_dir_all(&denied_dir).unwrap();
    let mut c = test_config(&project, &state, &auth);
    c.protected_paths.push(denied_dir.clone());
    let p2 = Policy::new(&c, &crate::auth::Principal::full("a")).unwrap();
    let err = p2.check_canonical_no_follow_leaf(&denied_dir).unwrap_err();
    assert_eq!(err.code, Code::PermissionDenied);
}

#[test]
fn windows_component_validation_blocks_ads_trailing_dot_space_and_devices() {
    // Normal names pass.
    assert!(validate_windows_component("readme.md", false).is_ok());
    assert!(validate_windows_component("console.txt", false).is_ok());
    assert!(validate_windows_component("com10.log", false).is_ok());

    // NTFS Alternate Data Streams (`:`) and accidental double-joined drive letters.
    assert!(validate_windows_component("file.txt:stream", false).is_err());
    assert!(validate_windows_component("file.txt::$DATA", false).is_err());
    assert!(validate_windows_component("file.txt:stream", true).is_err());
    let drive_err = validate_windows_component("D:", false).unwrap_err();
    assert_eq!(drive_err.code, Code::InvalidArguments);
    assert!(
        drive_err.message.contains("'D:'") && drive_err.message.contains("double-joined"),
        "expected actionable double-join hint, got: {}",
        drive_err.message
    );

    // Trailing dot or space (non-verbatim rejected, verbatim allowed).
    assert!(validate_windows_component("file.", false).is_err());
    assert!(validate_windows_component("file ", false).is_err());
    assert!(validate_windows_component("file.", true).is_ok());
    assert!(validate_windows_component("file ", true).is_ok());

    // Reserved Windows device names (with or without extensions, case-insensitive).
    for bad in [
        "CON",
        "con",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "conin$.txt",
        "CONOUT$",
        "CONOUT$.log",
        "COM0",
        "com0",
        "COM1",
        "com9",
        "LPT0",
        "lpt0",
        "LPT1",
        "lpt9",
        "COM¹",
        "com²",
        "lpt³.log",
        "CON.txt",
        "nul.tar.gz",
        "LPT3.log",
        "CON .txt",
    ] {
        assert!(
            validate_windows_component(bad, false).is_err(),
            "expected {bad:?} to be rejected"
        );
    }
}

#[test]
fn effective_default_cwd_prefers_config_default_when_permitted_by_roots() {
    let base_dir = tempfile::tempdir().unwrap();
    let root_a = base_dir.path().join("a");
    let root_b = base_dir.path().join("b");
    let sub_b = root_b.join("work");
    let protected_b = root_b.join("secret");
    let outside = base_dir.path().join("out");
    let state_dir = base_dir.path().join("state");
    std::fs::create_dir_all(&root_a).unwrap();
    std::fs::create_dir_all(&sub_b).unwrap();
    std::fs::create_dir_all(&protected_b).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&state_dir).unwrap();

    let auth_file = state_dir.join("credentials.json");
    let make_cfg = |default_cwd: PathBuf| {
        let mut c = test_config(&default_cwd, &state_dir, &auth_file);
        c.protected_paths = vec![protected_b.clone()];
        c
    };
    let make_principal = |roots: Vec<PathBuf>| crate::auth::Principal {
        credential_id: "cred1".into(),
        id: "agent".into(),
        scopes: vec!["read".into()],
        path_mode: if roots.is_empty() {
            PathMode::All
        } else {
            PathMode::Allow
        },
        roots,
        denied_paths: vec![],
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
    };

    let p = make_principal(vec![root_a.clone(), root_b.clone()]);

    // config.default_cwd matches second root -> prefer config.default_cwd over roots[0].
    let cfg = make_cfg(root_b.clone());
    let base = BasePolicy::new(&cfg).unwrap();
    assert_eq!(base.effective_default_cwd(&cfg, &p), root_b);

    // config.default_cwd is a subdirectory of second root -> still preferred.
    let cfg = make_cfg(sub_b.clone());
    assert_eq!(base.effective_default_cwd(&cfg, &p), sub_b);

    // config.default_cwd is inside a root but denied by protected_paths -> fall back to roots[0].
    let cfg = make_cfg(protected_b.clone());
    assert_eq!(base.effective_default_cwd(&cfg, &p), root_a);

    // config.default_cwd inside root_b but nonexistent -> fall back to roots[0].
    let missing_b = root_b.join("does-not-exist");
    let cfg = make_cfg(missing_b);
    assert_eq!(base.effective_default_cwd(&cfg, &p), root_a);

    // config.default_cwd outside all roots -> fall back to roots[0].
    let cfg = make_cfg(outside.clone());
    assert_eq!(base.effective_default_cwd(&cfg, &p), root_a);

    // Empty roots -> use config.default_cwd directly.
    let p_empty = make_principal(vec![]);
    assert_eq!(base.effective_default_cwd(&cfg, &p_empty), outside);
}

#[test]
fn base_policy_denies_auth_and_admin_ticket_lock_files() {
    let d = tempfile::tempdir().unwrap();
    let workspace = d.path().join("ws");
    std::fs::create_dir_all(&workspace).unwrap();
    let auth_file = workspace.join("credentials.json");
    let tickets_file = workspace.join("login-tickets.json");
    let state_dir = d.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::write(&auth_file, b"{}").unwrap();
    std::fs::write(&tickets_file, b"{}").unwrap();

    let mut cfg = test_config(&workspace, &state_dir, &auth_file);
    cfg.admin_listen = Some("127.0.0.1:2".parse().unwrap());
    cfg.tickets_file = tickets_file.clone();
    let pol = Policy::new(&cfg, &crate::auth::Principal::full("a")).unwrap();
    assert_eq!(
        pol.check(&crate::auth::lock_path_for(&auth_file))
            .unwrap_err()
            .code,
        Code::PermissionDenied
    );
    assert_eq!(
        pol.check(&crate::auth::lock_path_for(&tickets_file))
            .unwrap_err()
            .code,
        Code::PermissionDenied
    );
}

#[test]
fn effective_default_cwd_scans_roots_skipping_denied_missing_and_invalid_first_root() {
    let d = tempfile::tempdir().unwrap();
    let denied_root = d.path().join("denied_root");
    let missing_root = d.path().join("missing_root");
    let good_root = d.path().join("good_root");
    let outside = d.path().join("outside");
    let state_dir = d.path().join("state");
    std::fs::create_dir_all(&denied_root).unwrap();
    std::fs::create_dir_all(&good_root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&state_dir).unwrap();

    let auth_file = state_dir.join("credentials.json");
    let mut cfg = test_config(&outside, &state_dir, &auth_file);
    cfg.protected_paths = vec![denied_root.clone()];
    let base = BasePolicy::new(&cfg).unwrap();

    // roots[0] is denied, roots[1] is missing, roots[2] is a valid permitted directory.
    let p1 = crate::auth::Principal {
        credential_id: "c1".into(),
        id: "agent".into(),
        scopes: vec!["read".into()],
        path_mode: PathMode::Allow,
        roots: vec![denied_root.clone(), missing_root.clone(), good_root.clone()],
        denied_paths: vec![],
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
    };
    assert_eq!(base.effective_default_cwd(&cfg, &p1), good_root);

    // Policy::with_base fails when roots[0] is relative; BasePolicy fallback still scans
    // and skips denied/missing roots to pick good_root.
    let p2 = crate::auth::Principal {
        credential_id: "c2".into(),
        id: "agent".into(),
        scopes: vec!["read".into()],
        path_mode: PathMode::Allow,
        roots: vec![
            PathBuf::from("relative/not_allowed"),
            denied_root.clone(),
            missing_root.clone(),
            good_root.clone(),
        ],
        denied_paths: vec![],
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
    };
    assert!(Policy::with_base(&base, &cfg, &p2).is_err());
    assert_eq!(base.effective_default_cwd(&cfg, &p2), good_root);

    // If every root is invalid/missing, still falls back infallibly to roots[0].
    let p3 = crate::auth::Principal {
        credential_id: "c3".into(),
        id: "agent".into(),
        scopes: vec!["read".into()],
        path_mode: PathMode::Allow,
        roots: vec![missing_root.clone(), denied_root],
        denied_paths: vec![],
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
    };
    assert_eq!(base.effective_default_cwd(&cfg, &p3), missing_root);
}

#[test]
fn path_mode_all_allow_deny_self_protection_and_root_guard() {
    let d = tempfile::tempdir().unwrap();
    let workspace = d.path().join("ws");
    let sibling = d.path().join("sibling");
    let blocked = sibling.join("blocked");
    let state_dir = d.path().join("state");
    let protected = d.path().join("server-protected");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&blocked).unwrap();
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&protected).unwrap();
    let auth_file = state_dir.join("credentials.json");
    crate::auth::Store::default().save(&auth_file).unwrap();
    let sibling_ok = sibling.join("ok.txt");
    let blocked_file = blocked.join("nope.txt");
    let protected_file = protected.join("secret.txt");
    std::fs::write(&sibling_ok, b"ok").unwrap();
    std::fs::write(&blocked_file, b"nope").unwrap();
    std::fs::write(&protected_file, b"sec").unwrap();

    let mut cfg = test_config(&workspace, &state_dir, &auth_file);
    cfg.protected_paths = vec![protected.clone()];
    let base = BasePolicy::new(&cfg).unwrap();

    // 1. PathMode::All permits sibling outside default_cwd, still blocks Reach self/protected files & root delete.
    let p_all = crate::auth::Principal::full("all");
    let pol_all = Policy::with_base(&base, &cfg, &p_all).unwrap();
    assert!(pol_all.check(&sibling_ok).is_ok());
    assert!(pol_all.check(&blocked_file).is_ok());
    assert_eq!(
        pol_all.check(&auth_file).unwrap_err().code,
        Code::PermissionDenied
    );
    assert_eq!(
        pol_all.check(&protected_file).unwrap_err().code,
        Code::PermissionDenied
    );
    assert_eq!(
        pol_all.check(&state_dir.join("tasks")).unwrap_err().code,
        Code::PermissionDenied
    );
    // Filesystem root guard must always trigger is_root even under PathMode::All.
    let fs_root = workspace
        .ancestors()
        .last()
        .expect("filesystem root")
        .to_path_buf();
    assert!(
        pol_all.is_root(&fs_root).unwrap(),
        "filesystem root {} must be protected by is_root",
        fs_root.display()
    );

    // 2. PathMode::Deny permits sibling outside default_cwd, blocks denied subtree & walk, still blocks protected.
    let mut p_deny = crate::auth::Principal::full("deny");
    p_deny.path_mode = PathMode::Deny;
    p_deny.denied_paths = vec![blocked.clone()];
    let pol_deny = Policy::with_base(&base, &cfg, &p_deny).unwrap();
    assert!(pol_deny.check(&sibling_ok).is_ok());
    assert_eq!(
        pol_deny.check(&blocked_file).unwrap_err().code,
        Code::PermissionDenied
    );
    assert_eq!(
        pol_deny.check(&protected_file).unwrap_err().code,
        Code::PermissionDenied
    );
    let canon_sibling = std::fs::canonicalize(&sibling).unwrap();
    let canon_blocked = std::fs::canonicalize(&blocked).unwrap();
    assert!(pol_deny.allows_walk(&canon_sibling));
    assert!(!pol_deny.allows_walk(&canon_blocked));
    assert!(pol_deny.has_denied_descendant(&canon_sibling));

    // 3. PathMode::Allow blocks sibling outside roots.
    let mut p_allow = crate::auth::Principal::full("allow");
    p_allow.path_mode = PathMode::Allow;
    p_allow.roots = vec![workspace.clone()];
    let pol_allow = Policy::with_base(&base, &cfg, &p_allow).unwrap();
    assert!(pol_allow.check(&workspace.join("ok.txt")).is_ok());
    assert_eq!(
        pol_allow.check(&sibling_ok).unwrap_err().code,
        Code::PermissionDenied
    );

    // 4. Config prompt mode precedence and host_label validation.
    assert_eq!(
        cfg.resolve_prompt_mode(None, None),
        crate::types::PromptMode::Code
    );
    assert_eq!(
        cfg.resolve_prompt_mode(None, Some(crate::types::PromptMode::Remote)),
        crate::types::PromptMode::Remote
    );
    assert_eq!(
        cfg.resolve_prompt_mode(
            Some(crate::types::PromptMode::Code),
            Some(crate::types::PromptMode::Remote)
        ),
        crate::types::PromptMode::Code
    );
    let mut bad_cfg = cfg.clone();
    bad_cfg.host_label = Some("bad`label".into());
    assert!(bad_cfg.validate().is_err());
    bad_cfg.host_label = Some("line1\nline2".into());
    assert!(bad_cfg.validate().is_err());
    bad_cfg.host_label = Some("gpu-box_01.local".into());
    assert!(bad_cfg.validate().is_ok());
}

#[test]
fn three_tier_default_cwd_resolution_is_fail_closed_and_safe() {
    let d = tempfile::tempdir().unwrap();
    let root_a = d.path().join("root_a");
    let root_b = d.path().join("root_b");
    let cred_dir = root_a.join("cred");
    let req_dir = root_b.join("req");
    let outside = d.path().join("outside");
    let protected = root_a.join("protected");
    let state_dir = d.path().join("state");
    std::fs::create_dir_all(&cred_dir).unwrap();
    std::fs::create_dir_all(&req_dir).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&protected).unwrap();
    std::fs::create_dir_all(&state_dir).unwrap();
    let a_file = root_a.join("file.txt");
    std::fs::write(&a_file, b"hello").unwrap();

    let auth_file = state_dir.join("credentials.json");
    let mut cfg = test_config(&root_a, &state_dir, &auth_file);
    cfg.protected_paths = vec![protected.clone()];
    let base = BasePolicy::new(&cfg).unwrap();

    let mut p = crate::auth::Principal::full("tiered");
    p.path_mode = PathMode::Allow;
    p.roots = vec![root_a.clone(), root_b.clone()];
    p.default_cwd = Some(cred_dir.clone());
    p.request_default_cwd = Some(req_dir.clone());

    // Tier 1 beats Tier 2 and Tier 3.
    assert_eq!(base.resolve_default_cwd(&cfg, &p).unwrap(), req_dir);
    assert_eq!(
        base.effective_default_cwd_if_allowed(&cfg, &p),
        Some(req_dir.clone())
    );
    assert_eq!(base.effective_default_cwd(&cfg, &p), req_dir);

    // Request outside roots -> fail-closed Err, safe display None, never leaks or falls back.
    p.request_default_cwd = Some(outside.clone());
    assert_eq!(
        base.resolve_default_cwd(&cfg, &p).unwrap_err().code,
        Code::PermissionDenied
    );
    assert!(base.effective_default_cwd_if_allowed(&cfg, &p).is_none());
    assert_ne!(base.effective_default_cwd(&cfg, &p), outside);

    // Request inside protected_paths -> fail-closed Err, safe display None.
    p.request_default_cwd = Some(protected.clone());
    assert_eq!(
        base.resolve_default_cwd(&cfg, &p).unwrap_err().code,
        Code::PermissionDenied
    );
    assert!(base.effective_default_cwd_if_allowed(&cfg, &p).is_none());
    assert_ne!(base.effective_default_cwd(&cfg, &p), protected);

    // Request missing or regular file -> fail-closed InvalidArguments, safe display None.
    p.request_default_cwd = Some(root_a.join("missing"));
    assert_eq!(
        base.resolve_default_cwd(&cfg, &p).unwrap_err().code,
        Code::InvalidArguments
    );
    assert!(base.effective_default_cwd_if_allowed(&cfg, &p).is_none());
    p.request_default_cwd = Some(a_file);
    assert_eq!(
        base.resolve_default_cwd(&cfg, &p).unwrap_err().code,
        Code::InvalidArguments
    );
    assert!(base.effective_default_cwd_if_allowed(&cfg, &p).is_none());

    // Request None -> Tier 2 (cred_dir) beats Tier 3 (config.default_cwd = root_a).
    p.request_default_cwd = None;
    assert_eq!(base.resolve_default_cwd(&cfg, &p).unwrap(), cred_dir);
    assert_eq!(
        base.effective_default_cwd_if_allowed(&cfg, &p),
        Some(cred_dir)
    );

    // Tier 2 denied -> falls back to Tier 3 (config.default_cwd = root_a).
    p.default_cwd = Some(protected);
    assert_eq!(base.resolve_default_cwd(&cfg, &p).unwrap(), root_a);
    assert_eq!(
        base.effective_default_cwd_if_allowed(&cfg, &p),
        Some(root_a.clone())
    );

    // Deny mode with protected config.default_cwd and no valid higher tier -> Err / None.
    let mut cfg_denied = test_config(&outside, &state_dir, &auth_file);
    cfg_denied.protected_paths = vec![outside.clone()];
    let base_denied = BasePolicy::new(&cfg_denied).unwrap();
    let mut p_deny = crate::auth::Principal::full("deny-cwd");
    p_deny.path_mode = PathMode::Deny;
    p_deny.denied_paths = vec![root_b.clone()];
    assert_eq!(
        base_denied
            .resolve_default_cwd(&cfg_denied, &p_deny)
            .unwrap_err()
            .code,
        Code::PermissionDenied
    );
    assert!(
        base_denied
            .effective_default_cwd_if_allowed(&cfg_denied, &p_deny)
            .is_none()
    );
}

#[test]
fn default_cwd_deny_all_modes_spaces_and_fallback_matrix() {
    let d = tempfile::tempdir().unwrap();
    let cfg_dir = d.path().join("cfg_default");
    let cred_dir = d.path().join("cred default");
    let req_space_dir = d.path().join("my app");
    let sibling_ok = d.path().join("sibling_ok");
    let denied_dir = d.path().join("denied_sub");
    let protected_dir = d.path().join("protected_sub");
    let state_dir = d.path().join("state");
    for dir in [
        &cfg_dir,
        &cred_dir,
        &req_space_dir,
        &sibling_ok,
        &denied_dir,
        &protected_dir,
        &state_dir,
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let regular_file = cfg_dir.join("not_a_dir.txt");
    std::fs::write(&regular_file, b"content").unwrap();
    let auth_file = state_dir.join("credentials.json");
    std::fs::write(&auth_file, b"{}").unwrap();

    let mut cfg = test_config(&cfg_dir, &state_dir, &auth_file);
    cfg.protected_paths = vec![protected_dir.clone()];
    let base = BasePolicy::new(&cfg).unwrap();

    // 1. Deny mode: valid sibling request_default_cwd succeeds.
    let mut p_deny = crate::auth::Principal::full("deny-req");
    p_deny.path_mode = PathMode::Deny;
    p_deny.denied_paths = vec![denied_dir.clone()];
    p_deny.default_cwd = Some(cred_dir.clone());
    p_deny.request_default_cwd = Some(sibling_ok.clone());
    assert_eq!(base.resolve_default_cwd(&cfg, &p_deny).unwrap(), sibling_ok);
    assert_eq!(
        base.effective_default_cwd_if_allowed(&cfg, &p_deny),
        Some(sibling_ok.clone())
    );

    // 2. Deny mode: request_default_cwd inside denied_paths fails closed and never leaks or falls back.
    p_deny.request_default_cwd = Some(denied_dir.clone());
    assert_eq!(
        base.resolve_default_cwd(&cfg, &p_deny).unwrap_err().code,
        Code::PermissionDenied
    );
    assert!(
        base.effective_default_cwd_if_allowed(&cfg, &p_deny)
            .is_none()
    );
    assert_ne!(base.effective_default_cwd(&cfg, &p_deny), denied_dir);

    // 3. Deny mode: Credential.default_cwd in denied_paths gracefully falls back to config.default_cwd.
    p_deny.request_default_cwd = None;
    p_deny.default_cwd = Some(denied_dir.clone());
    assert_eq!(base.resolve_default_cwd(&cfg, &p_deny).unwrap(), cfg_dir);
    assert_eq!(
        base.effective_default_cwd_if_allowed(&cfg, &p_deny),
        Some(cfg_dir.clone())
    );

    // 4. All mode: space-containing request_default_cwd succeeds; protected/state/auth fail closed.
    let mut p_all = crate::auth::Principal::full("all-req");
    p_all.path_mode = PathMode::All;
    p_all.default_cwd = Some(cred_dir.clone());
    p_all.request_default_cwd = Some(req_space_dir.clone());
    assert_eq!(
        base.resolve_default_cwd(&cfg, &p_all).unwrap(),
        req_space_dir
    );
    for blocked in [protected_dir.clone(), state_dir.clone(), auth_file.clone()] {
        p_all.request_default_cwd = Some(blocked.clone());
        assert_eq!(
            base.resolve_default_cwd(&cfg, &p_all).unwrap_err().code,
            Code::PermissionDenied,
            "All mode must block {}",
            blocked.display()
        );
        assert!(
            base.effective_default_cwd_if_allowed(&cfg, &p_all)
                .is_none()
        );
        assert_ne!(base.effective_default_cwd(&cfg, &p_all), blocked);
    }

    // 5. Credential.default_cwd pointing to a missing path or regular file falls back to config.default_cwd.
    p_all.request_default_cwd = None;
    p_all.default_cwd = Some(d.path().join("does_not_exist"));
    assert_eq!(base.resolve_default_cwd(&cfg, &p_all).unwrap(), cfg_dir);
    p_all.default_cwd = Some(regular_file.clone());
    assert_eq!(base.resolve_default_cwd(&cfg, &p_all).unwrap(), cfg_dir);

    // 6. Explicit request_default_cwd pointing to a regular file fails closed with InvalidArguments.
    p_all.request_default_cwd = Some(regular_file);
    assert_eq!(
        base.resolve_default_cwd(&cfg, &p_all).unwrap_err().code,
        Code::InvalidArguments
    );
    assert!(
        base.effective_default_cwd_if_allowed(&cfg, &p_all)
            .is_none()
    );
}

#[test]
fn windows_reserved_device_handles_4byte_non_ascii_without_panic() {
    for safe in [
        "a中.txt", "😀.png", "abé.txt", "中a", "😀", "COM10", "COMa", "COM中", "LPT",
    ] {
        assert!(
            !is_windows_reserved_device(safe),
            "safe filename must not be treated as reserved device: {safe}"
        );
        assert!(
            validate_windows_component(safe, false).is_ok(),
            "safe filename must pass Windows component validation: {safe}"
        );
    }
    for reserved in [
        "CON",
        "con.txt",
        "PRN ",
        "AUX.log",
        "nul",
        "CONIN$",
        "conin$.txt",
        "CONOUT$",
        "CONOUT$ .log",
        "COM0",
        "com9.txt",
        "LPT1 ",
        "lpt3.log",
        "COM¹",
        "com².txt",
        "LPT³",
        "lpt².log",
    ] {
        assert!(
            is_windows_reserved_device(reserved),
            "reserved device must be detected: {reserved}"
        );
        assert_eq!(
            validate_windows_component(reserved, false)
                .unwrap_err()
                .code,
            Code::InvalidArguments,
            "reserved device must be rejected: {reserved}"
        );
    }

    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    for name in ["a中.txt", "😀.png"] {
        let p = d.path().join(name);
        std::fs::write(&p, b"ok").unwrap();
        assert!(
            policy.check(&p).is_ok(),
            "Policy::check must accept non-ASCII 4-byte stem file: {name}"
        );
    }
}

#[test]
fn windows_device_namespace_prefix_is_rejected() {
    for bad in [
        r"\\.\PhysicalDrive0",
        r"\\.\NUL",
        r"\\.\nul",
        r"\\.\pipe\foo",
        r"\\.\COM1",
        r"\\.\C:\Windows\System32",
        r"\\.\Volume{12345678-1234-1234-1234-1234567890ab}\",
        r"\\.\GLOBALROOT\Device\Harddisk0\DR0",
        "//./PhysicalDrive0",
        "//./NUL",
        "//./pipe/foo",
        r"\/./PhysicalDrive0",
        r"/\.\pipe\foo",
        r"\??\C:\Windows\System32",
        r"\\\.\PhysicalDrive0",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1",
        r"\\?\pipe\foo",
        r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\",
        r"\\\?\C:\workspace\file.txt",
        r"\\?\PhysicalDrive0",
        r"\\?\NUL",
        r"\\?\COM1",
        r"\\?\HarddiskVolume1",
        r"\\?\C:",
        r"\\?\UNC\.\PhysicalDrive0",
        r"\\?\UNC\localhost\pipe\foo",
        r"\\?\UNC\?\C:\Windows",
        r"\\?\UNC\\share\file",
    ] {
        assert!(
            is_windows_device_namespace(bad),
            "expected device namespace to be detected: {bad}"
        );
        let err = reject_windows_device_namespace(Path::new(bad)).unwrap_err();
        assert_eq!(
            err.code,
            Code::InvalidArguments,
            "expected InvalidArguments for {bad}"
        );
    }

    for safe in [
        r"\\?\C:\workspace\file.txt",
        r"\\?\UNC\server\share\file.txt",
        r"\\server\share\file.txt",
        r"C:\workspace\file.txt",
        r"C:/workspace/file.txt",
        r"\\..hidden\share",
        "/tmp/workspace/file.txt",
        "relative/path",
    ] {
        assert!(
            !is_windows_device_namespace(safe),
            "expected non-device path to pass: {safe}"
        );
        assert!(
            reject_windows_device_namespace(Path::new(safe)).is_ok(),
            "expected Ok for {safe}"
        );
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn non_utf8_unix_paths_do_not_collide_in_path_key_or_prefix() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let p1 = PathBuf::from(OsStr::from_bytes(b"/tmp/dir-\x80"));
    let p2 = PathBuf::from(OsStr::from_bytes(b"/tmp/dir-\x81"));
    let p_fffd = PathBuf::from("/tmp/dir-\u{FFFD}");

    let k1 = path_key(&p1);
    let k2 = path_key(&p2);
    let k_fffd = path_key(&p_fffd);

    assert_ne!(k1, k2);
    assert_ne!(k1, k_fffd);
    assert_ne!(k2, k_fffd);
    assert_ne!(root_key(&p1), root_key(&p2));

    let prefix1 = Prefix::from_path(&p1);
    assert!(prefix1.contains(&k1));
    assert!(!prefix1.contains(&k2));
    assert!(!prefix1.contains(&k_fffd));
}

#[cfg(unix)]
#[test]
fn denied_paths_symlink_retarget_not_stale_in_cache() {
    let d = tempfile::tempdir().unwrap();
    let dir_a = d.path().join("dir_a");
    let dir_b = d.path().join("dir_b");
    let state = d.path().join("state");
    let auth = state.join("creds.json");
    let link = d.path().join("secret_link");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(&auth, "{}").unwrap();
    std::os::unix::fs::symlink(&dir_a, &link).unwrap();

    let cfg = test_config(d.path(), &state, &auth);
    let base = BasePolicy::new(&cfg).unwrap();
    let mut p = crate::auth::Principal::full("p1");
    p.path_mode = PathMode::Deny;
    p.denied_paths = vec![link.clone()];
    let pol1 = Policy::with_base(&base, &cfg, &p).unwrap();
    assert!(pol1.check_canonical(&dir_a).is_err());

    // Retarget symlink from dir_a to dir_b without invalidating root_cache.
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&dir_b, &link).unwrap();

    let pol2 = Policy::with_base(&base, &cfg, &p).unwrap();
    let err = pol2.check_canonical(&dir_b).unwrap_err();
    assert_eq!(err.code, Code::PermissionDenied);
}

#[test]
fn check_canonical_masks_out_of_root_not_a_directory_as_permission_denied() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("workspace");
    let state = d.path().join("state");
    let auth = state.join("creds.json");
    let outside_file = d.path().join("outside.txt");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(&auth, "{}").unwrap();
    std::fs::write(&outside_file, b"hello").unwrap();

    let pol = test_policy(&root, &state, &auth);
    let err = pol
        .check_canonical(&outside_file.join("child"))
        .unwrap_err();
    assert_eq!(
        err.code,
        Code::PermissionDenied,
        "out-of-root NotADirectory must not leak as Code::Io"
    );
}

#[test]
fn sensitive_mutation_rule_covers_git_and_ssh_configs() {
    for (p, expected) in [
        ("/repo/.git/hooks/pre-commit", Some(".git/hooks/*")),
        ("/repo/.git/config", Some(".git/config")),
        ("/repo/.git/info/attributes", Some(".git/info/attributes")),
        ("/home/u/.ssh/id_ed25519", Some(".ssh/id_*")),
        ("/home/u/.ssh/authorized_keys", Some(".ssh/authorized_keys")),
        ("/home/u/.ssh/config", Some(".ssh/config")),
        ("/repo/.git/HEAD", None),
        ("/repo/config", None),
        ("/home/u/.ssh/known_hosts", None),
    ] {
        assert_eq!(
            sensitive_mutation_rule(Path::new(p)),
            expected,
            "unexpected rule for {p}"
        );
    }

    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("ws");
    let state = d.path().join("state");
    let auth = state.join("creds.json");
    std::fs::create_dir_all(root.join(".git/info")).unwrap();
    std::fs::create_dir_all(root.join(".ssh")).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(&auth, "{}").unwrap();
    let pol = test_policy(&root, &state, &auth);
    for rel in [
        ".git/config",
        ".git/info/attributes",
        ".ssh/authorized_keys",
        ".ssh/config",
    ] {
        let err = pol.check_canonical_mutation(&root.join(rel)).unwrap_err();
        assert_eq!(err.code, Code::PermissionDenied);
        assert!(err.message.starts_with(POLICY_HOOK_DENIED_PREFIX));
    }
}

#[test]
fn check_canonical_parent_dir_and_leaf_oracles_return_identical_permission_denied() {
    let dir = tempfile::tempdir().unwrap();
    let allowed = dir.path().join("allowed");
    let sub = allowed.join("sub");
    let denied = allowed.join("secret");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::create_dir_all(&denied).unwrap();
    std::fs::write(denied.join("file.txt"), b"x").unwrap();
    std::fs::create_dir_all(denied.join("subdir")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(denied.join("file.txt"), denied.join("link.txt")).unwrap();

    let state = dir.path().join("state");
    let auth = dir.path().join("auth");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(&auth).unwrap();
    let cfg = test_config(&allowed, &state, &auth);
    let mut pr = crate::auth::Principal::full("a");
    pr.path_mode = PathMode::Deny;
    pr.denied_paths = vec![denied.clone()];
    let pol = Policy::new(&cfg, &pr).unwrap();

    let e_file = pol
        .check_canonical(&denied.join("file.txt").join("..").join("x"))
        .unwrap_err();
    let e_dir = pol
        .check_canonical(&denied.join("subdir").join("..").join("x"))
        .unwrap_err();
    let e_miss = pol
        .check_canonical(&denied.join("missing").join("..").join("x"))
        .unwrap_err();
    let e_folded = pol
        .check_canonical(
            &sub.join("..")
                .join("secret")
                .join("missing")
                .join("..")
                .join("x"),
        )
        .unwrap_err();
    for e in [&e_file, &e_dir, &e_miss, &e_folded] {
        assert_eq!(e.code, Code::PermissionDenied);
        assert_eq!(e.message, e_file.message);
    }

    let l_file = pol
        .check_canonical_no_follow_leaf(&denied.join("file.txt"))
        .unwrap_err();
    let l_miss = pol
        .check_canonical_no_follow_leaf(&denied.join("nope.txt"))
        .unwrap_err();
    assert_eq!(l_file.code, Code::PermissionDenied);
    assert_eq!(l_miss.code, Code::PermissionDenied);
    assert_eq!(l_file.message, l_miss.message);
    #[cfg(unix)]
    {
        let l_sym = pol
            .check_canonical_no_follow_leaf(&denied.join("link.txt"))
            .unwrap_err();
        assert_eq!(l_sym.code, Code::PermissionDenied);
        assert_eq!(l_sym.message, l_file.message);

        // Symlinked ancestor prefix (similar to macOS `/var` -> `/private/var` or Windows 8.3 short paths).
        let alias = dir.path().join("alias_allowed");
        std::os::unix::fs::symlink(&allowed, &alias).unwrap();
        let alias_denied = alias.join("secret");
        let a_file = pol
            .check_canonical(&alias_denied.join("file.txt").join("..").join("x"))
            .unwrap_err();
        let a_miss = pol
            .check_canonical(&alias_denied.join("missing").join("..").join("x"))
            .unwrap_err();
        assert_eq!(a_file.code, Code::PermissionDenied);
        assert_eq!(a_miss.code, Code::PermissionDenied);
        assert_eq!(a_file.message, e_file.message);
        assert_eq!(a_miss.message, e_file.message);
    }
}

#[test]
fn policy_with_base_caches_non_symlink_denied_paths_and_uses_base_protect_sensitive_paths() {
    let d = tempfile::tempdir().unwrap();
    let canon_tmp = std::fs::canonicalize(d.path()).unwrap();
    let root = canon_tmp.join("workspace");
    let denied_sub = root.join("blocked_dir");
    let git_hooks = root.join(".git").join("hooks");
    let state = canon_tmp.join("state");
    let auth = state.join("creds.json");
    std::fs::create_dir_all(&denied_sub).unwrap();
    std::fs::create_dir_all(&git_hooks).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(&auth, "{}").unwrap();

    // 1. Non-symlink `PathMode::Deny` populates and hits `BasePolicy::root_cache` (PERF-10).
    let cfg_strict = test_config(&root, &state, &auth);
    let base_strict = BasePolicy::new(&cfg_strict).unwrap();
    assert_eq!(base_strict.cached_entry_count(), 0);

    let mut p_deny = crate::auth::Principal::full("deny-user");
    p_deny.path_mode = PathMode::Deny;
    p_deny.denied_paths = vec![denied_sub.clone()];

    let pol_miss = Policy::with_base(&base_strict, &cfg_strict, &p_deny).unwrap();
    assert_eq!(base_strict.cached_entry_count(), 1);
    assert!(pol_miss.check_canonical(&denied_sub.join("a.txt")).is_err());
    assert!(pol_miss.check_canonical(&root.join("ok.txt")).is_ok());

    // Passing a mismatched `config.advanced.protect_sensitive_paths = false` alongside `base_strict`
    // MUST still honor `base_strict.protect_sensitive_paths == true` on both cache hit and miss.
    let mut cfg_relaxed = cfg_strict.clone();
    cfg_relaxed.advanced.protect_sensitive_paths = false;
    let pol_hit = Policy::with_base(&base_strict, &cfg_relaxed, &p_deny).unwrap();
    assert_eq!(base_strict.cached_entry_count(), 1);
    let hook_err = pol_hit
        .check_canonical_mutation(&git_hooks.join("pre-commit"))
        .unwrap_err();
    assert_eq!(hook_err.code, Code::PermissionDenied);
    assert!(
        hook_err.message.contains("POLICY_HOOK_DENIED")
            || hook_err.message.contains(".git/hooks/*")
    );

    // 2. A `BasePolicy` built with `protect_sensitive_paths = false` caches separately and permits hook mutation.
    let base_relaxed = BasePolicy::new(&cfg_relaxed).unwrap();
    let pol_relaxed_1 = Policy::with_base(&base_relaxed, &cfg_strict, &p_deny).unwrap();
    let pol_relaxed_2 = Policy::with_base(&base_relaxed, &cfg_strict, &p_deny).unwrap();
    assert_eq!(base_relaxed.cached_entry_count(), 1);
    assert!(
        pol_relaxed_1
            .check_canonical_mutation(&git_hooks.join("pre-commit"))
            .is_ok()
    );
    assert!(
        pol_relaxed_2
            .check_canonical_mutation(&git_hooks.join("pre-commit"))
            .is_ok()
    );
}

#[cfg(unix)]
#[test]
fn policy_root_cache_does_not_stale_cache_missing_denied_later_symlinked_or_retargeted_root() {
    let d = tempfile::tempdir().unwrap();
    let base_dir = std::fs::canonicalize(d.path()).unwrap();
    let ws_a = base_dir.join("ws_a");
    let ws_b = base_dir.join("ws_b");
    let real_secret = ws_a.join("real_secret");
    let state = base_dir.join("state");
    let auth = state.join("creds.json");
    std::fs::create_dir_all(&real_secret).unwrap();
    std::fs::create_dir_all(&ws_b).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(&auth, "{}").unwrap();

    let cfg = test_config(&ws_a, &state, &auth);
    let base = BasePolicy::new(&cfg).unwrap();

    // Case 1: `denied_paths` points to a not-yet-created path; once created as a symlink to
    // `real_secret`, subsequent `Policy::with_base` MUST block `real_secret` without `invalidate_roots()`.
    let late_link = base_dir.join("late_denied_link");
    let mut p_deny = crate::auth::Principal::full("p-late");
    p_deny.path_mode = PathMode::Deny;
    p_deny.denied_paths = vec![late_link.clone()];

    let pol_before = Policy::with_base(&base, &cfg, &p_deny).unwrap();
    assert_eq!(base.cached_entry_count(), 0);
    assert!(
        pol_before
            .check_canonical(&real_secret.join("x.txt"))
            .is_ok()
    );

    std::os::unix::fs::symlink(&real_secret, &late_link).unwrap();
    let pol_after = Policy::with_base(&base, &cfg, &p_deny).unwrap();
    assert_eq!(
        pol_after
            .check_canonical(&real_secret.join("x.txt"))
            .unwrap_err()
            .code,
        Code::PermissionDenied
    );

    // Case 2: `roots` contains a symlink retargeted from `ws_a` to `ws_b`.
    let root_link = base_dir.join("active_ws_link");
    std::os::unix::fs::symlink(&ws_a, &root_link).unwrap();
    let mut p_allow = crate::auth::Principal::full("p-root-link");
    p_allow.path_mode = PathMode::Allow;
    p_allow.roots = vec![root_link.clone()];

    let pol_r1 = Policy::with_base(&base, &cfg, &p_allow).unwrap();
    assert!(pol_r1.check_canonical(&ws_a.join("f.txt")).is_ok());
    assert!(pol_r1.check_canonical(&ws_b.join("f.txt")).is_err());

    std::fs::remove_file(&root_link).unwrap();
    std::os::unix::fs::symlink(&ws_b, &root_link).unwrap();

    let pol_r2 = Policy::with_base(&base, &cfg, &p_allow).unwrap();
    assert!(pol_r2.check_canonical(&ws_a.join("f.txt")).is_err());
    assert!(pol_r2.check_canonical(&ws_b.join("f.txt")).is_ok());
}

#[test]
fn protect_sensitive_reads_enforces_env_allowlist_ssh_pub_and_git_config_token_check() {
    let d = tempfile::tempdir().unwrap();
    let ws = d.path().join("ws");
    let state_dir = d.path().join("state");
    let git_dir = ws.join(".git");
    let ssh_dir = ws.join(".ssh");
    std::fs::create_dir_all(&git_dir).unwrap();
    std::fs::create_dir_all(&ssh_dir).unwrap();
    std::fs::create_dir_all(&state_dir).unwrap();
    let auth_file = state_dir.join("credentials.json");
    crate::auth::Store::default().save(&auth_file).unwrap();

    let env_real = ws.join(".env");
    let env_prod = ws.join(".env.production");
    let env_example = ws.join(".env.example");
    let key_priv = ssh_dir.join("id_ed25519");
    let key_pub = ssh_dir.join("id_ed25519.pub");
    let pem_file = ws.join("tls.pem");
    let git_cfg = git_dir.join("config");
    std::fs::write(&env_real, b"SECRET=1").unwrap();
    std::fs::write(&env_prod, b"SECRET=2").unwrap();
    std::fs::write(&env_example, b"SECRET=placeholder").unwrap();
    std::fs::write(&key_priv, b"priv").unwrap();
    std::fs::write(&key_pub, b"ssh-ed25519 AAAA").unwrap();
    std::fs::write(&pem_file, b"pem").unwrap();
    std::fs::write(
        &git_cfg,
        b"[remote \"origin\"]\nurl = https://github.com/org/repo.git\n",
    )
    .unwrap();

    let mut cfg = test_config(&ws, &state_dir, &auth_file);
    cfg.advanced.protect_sensitive_reads = true;
    let base = BasePolicy::new(&cfg).unwrap();
    let mut p = crate::auth::Principal::full("reader");
    p.path_mode = PathMode::Allow;
    p.roots = vec![ws.clone()];
    let pol = Policy::with_base(&base, &cfg, &p).unwrap();

    assert_eq!(
        pol.check(&env_real).unwrap_err().code,
        Code::PermissionDenied
    );
    assert_eq!(
        pol.check(&env_prod).unwrap_err().code,
        Code::PermissionDenied
    );
    assert!(
        pol.check(&env_example).is_ok(),
        ".env.example must be allowed"
    );
    assert_eq!(
        pol.check(&key_priv).unwrap_err().code,
        Code::PermissionDenied
    );
    assert!(
        pol.check(&key_pub).is_ok(),
        "id_ed25519.pub must be allowed"
    );
    assert_eq!(
        pol.check(&pem_file).unwrap_err().code,
        Code::PermissionDenied
    );
    assert!(
        pol.check(&git_cfg).is_ok(),
        "clean .git/config must be allowed"
    );

    // Walk policy (`has_denied_descendant` + `allows_walk`) operates on canonicalized walk entries
    // (critical on Windows CI where `%TEMP%` may contain 8.3 short names like `RUNNER~1`).
    let ws_canon = std::fs::canonicalize(&ws).unwrap();
    let env_real_canon = std::fs::canonicalize(&env_real).unwrap();
    let pem_file_canon = std::fs::canonicalize(&pem_file).unwrap();
    let key_priv_canon = std::fs::canonicalize(&key_priv).unwrap();
    let env_example_canon = std::fs::canonicalize(&env_example).unwrap();
    let key_pub_canon = std::fs::canonicalize(&key_pub).unwrap();
    assert!(pol.has_denied_descendant(&ws_canon));
    assert!(pol.allows_walk(&ws_canon));
    assert!(!pol.allows_walk(&env_real_canon));
    assert!(!pol.allows_walk(&pem_file_canon));
    assert!(!pol.allows_walk(&key_priv_canon));
    assert!(pol.allows_walk(&env_example_canon));
    assert!(pol.allows_walk(&key_pub_canon));

    // Any `.ssh/id_*` private key (e.g. hardware-backed `id_ed25519_sk`) is blocked, while `.pub` is allowed.
    let key_sk = ssh_dir.join("id_ed25519_sk");
    let key_sk_pub = ssh_dir.join("id_ed25519_sk.pub");
    std::fs::write(&key_sk, b"sk-priv").unwrap();
    std::fs::write(&key_sk_pub, b"sk-ssh-ed25519 AAAA").unwrap();
    assert_eq!(pol.check(&key_sk).unwrap_err().code, Code::PermissionDenied);
    assert!(pol.check(&key_sk_pub).is_ok());

    // Embedding a token (with or without `user:`) into .git/config immediately triggers content-aware denial.
    std::fs::write(
        &git_cfg,
        b"[remote \"origin\"]\nurl = https://my_oauth_token@github.com/org/repo.git\n",
    )
    .unwrap();
    assert_eq!(
        pol.check(&git_cfg).unwrap_err().code,
        Code::PermissionDenied
    );
}

#[test]
fn normalize_windows_path_key_handles_ascii_unicode_and_verbatim_prefixes() {
    use super::windows::normalize_windows_path_key;

    assert_eq!(
        normalize_windows_path_key(r"C:/Users/Alice/Repo\SRC/Main.RS"),
        r"c:\users\alice\repo\src\main.rs"
    );
    assert_eq!(
        normalize_windows_path_key(r"\\?\D:/Temp/Build\Out.BIN"),
        r"d:\temp\build\out.bin"
    );
    assert_eq!(
        normalize_windows_path_key(r"\\?\UNC\FileServer/Share\SubDir"),
        r"\\fileserver\share\subdir"
    );
    assert_eq!(
        normalize_windows_path_key("C:/用户/Αλφα/Проект/File.TXT"),
        r"c:\用户\αλφα\проект\file.txt"
    );
    assert_eq!(
        normalize_windows_path_key("//?/uNc/FileServer/Share/ trailing/"),
        r"\\fileserver\share\ trailing\"
    );
    assert_eq!(normalize_windows_path_key(""), "");
    assert_eq!(normalize_windows_path_key("C:/İ/ß"), "c:\\i\u{307}\\ß");
}
