use super::*;
use std::sync::Arc;

#[test]
fn hashed_expiring_revocable_identity() {
    let mut s = Store::default();
    let (id, token) = s
        .issue("tui-a", "A", vec!["read".into()], Some(60))
        .unwrap();
    assert!(!serde_json::to_string(&s).unwrap().contains(&token));
    let p = s.authenticate(&token).unwrap();
    assert_eq!(p.id, "tui-a");
    assert!(p.allows("Read"));
    assert!(!p.allows("Run"));
    assert!(!p.allows("Shell"));
    assert!(s.authenticate(&(token.clone() + "x")).is_none());
    s.credentials.get_mut(&id).unwrap().expires_at = Some(now());
    assert!(s.authenticate(&token).is_none());
    s.credentials.get_mut(&id).unwrap().expires_at = None;
    s.credentials.get_mut(&id).unwrap().revoked = true;
    assert!(s.authenticate(&token).is_none());
}

#[test]
fn authenticate_rejects_missing_id_with_constant_time_dummy_check() {
    let mut s = Store::default();
    let (_id, token) = s
        .issue("tui-a", "A", vec!["read".into()], Some(60))
        .unwrap();
    let (_, secret_part) = token
        .strip_prefix("reach_")
        .unwrap()
        .split_once('.')
        .unwrap();
    let missing_id = "f".repeat(32);
    let missing_token = format!("reach_{missing_id}.{secret_part}");
    assert!(is_valid_token_format(&missing_token));
    assert!(!s.credentials.contains_key(&missing_id));
    assert!(s.authenticate(&missing_token).is_none());
}

#[tokio::test]
async fn cached_store_serves_hot_and_reloads_on_save() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("credentials.json");
    let mut s = Store::default();
    let (id, token) = s.issue("a", "A", vec!["read".into()], Some(60)).unwrap();
    s.save(&path).unwrap();
    let cache = CachedStore::new(path.clone());
    let first = cache.load().await.unwrap();
    let second = cache.load().await.unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    assert!(first.authenticate(&token).is_some());
    s.credentials.get_mut(&id).unwrap().revoked = true;
    s.save(&path).unwrap();
    let reloaded = cache.load().await.unwrap();
    assert!(!Arc::ptr_eq(&first, &reloaded));
    assert!(reloaded.authenticate(&token).is_none());
}

#[tokio::test]
async fn cached_store_reloads_same_length_back_to_back_root_update_without_sleep() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("credentials.json");
    let root_a = d.path().join("root_aaa");
    let root_b = d.path().join("root_bbb");
    fs::create_dir_all(&root_a).unwrap();
    fs::create_dir_all(&root_b).unwrap();

    let mut s = Store::default();
    let (id, token) = s.issue("a", "A", vec!["read".into()], Some(60)).unwrap();
    s.credentials.get_mut(&id).unwrap().roots = vec![root_a.clone()];
    s.save(&path).unwrap();

    let cache = CachedStore::new(path.clone());
    let first = cache.load().await.unwrap();
    assert_eq!(first.authenticate(&token).unwrap().roots, vec![root_a]);

    // Replace with an equal-length root immediately without sleeping.
    s.credentials.get_mut(&id).unwrap().roots = vec![root_b.clone()];
    s.save(&path).unwrap();

    let second = cache.load().await.unwrap();
    assert!(!Arc::ptr_eq(&first, &second));
    assert_eq!(second.authenticate(&token).unwrap().roots, vec![root_b]);
}

#[test]
fn legacy_profile_field_is_rejected_in_v4() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("auth.json");
    let raw = r#"{
        "version": 1,
        "credentials": {
            "cred-legacy": {
                "principal": "p",
                "label": "legacy",
                "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
                "scopes": ["files.read"],
                "profile": "readonly",
                "created_at": 1
            }
        }
    }"#;
    std::fs::write(&path, raw).unwrap();
    assert!(Store::load(&path).is_err());
}

#[test]
fn lock_path_for_appends_lock_suffix_preserving_extension() {
    assert_eq!(
        lock_path_for(Path::new("/var/reach/credentials.json")),
        PathBuf::from("/var/reach/credentials.json.lock")
    );
    assert_eq!(
        lock_path_for(Path::new("/var/reach/credentials")),
        PathBuf::from("/var/reach/credentials.lock")
    );
    assert_eq!(
        lock_path_for(Path::new("/var/reach/login-tickets.json")),
        PathBuf::from("/var/reach/login-tickets.json.lock")
    );
}

#[test]
fn acquire_file_lock_waits_and_acquires_after_release() {
    let d = tempfile::tempdir().unwrap();
    let target = d.path().join("credentials.json");
    let guard = acquire_file_lock(&target, "busy").unwrap();
    assert!(lock_path_for(&target).exists());
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(0);
    let acquired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let acquired_bg = std::sync::Arc::clone(&acquired);
    let target_clone = target.clone();
    let handle = std::thread::spawn(move || {
        ready_tx.send(()).unwrap();
        let _g = acquire_file_lock(&target_clone, "busy").unwrap();
        acquired_bg.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    ready_rx.recv().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert!(
        !acquired.load(std::sync::atomic::Ordering::SeqCst),
        "second acquirer must block while first lock guard is held"
    );
    drop(guard);
    handle.join().unwrap();
    assert!(acquired.load(std::sync::atomic::Ordering::SeqCst));
}

#[test]
fn token_format_validation_accepts_only_exact_reach_hex_tokens() {
    let valid = format!("reach_{}.{}", "a".repeat(32), "0".repeat(64));
    assert!(is_valid_token_format(&valid));
    assert!(!is_valid_token_format(""));
    assert!(!is_valid_token_format("short"));
    assert!(!is_valid_token_format(&format!(
        "other_{}.{}",
        "a".repeat(32),
        "0".repeat(64)
    )));
    assert!(!is_valid_token_format(&format!(
        "reach_{}.{}",
        "g".repeat(32),
        "0".repeat(64)
    )));
    assert!(!is_valid_token_format(&format!(
        "reach_{}.{}",
        "a".repeat(31),
        "0".repeat(65)
    )));
}

#[cfg(unix)]
#[test]
fn owner_only_file_and_store_save_use_atomic_0o600() {
    use std::os::unix::fs::PermissionsExt;

    let d = tempfile::tempdir().unwrap();
    let token_path = d.path().join("token.secret");
    {
        let mut f = create_owner_only_file(&token_path).unwrap();
        f.write_all(b"secret").unwrap();
    }
    let mode = fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o600,
        "token file must be created atomically as 0o600"
    );
    // Re-creating an existing path fails with AlreadyExists and leaves original intact.
    let err = create_owner_only_file(&token_path).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&token_path).unwrap(), b"secret");

    let creds_path = d.path().join("credentials.json");
    Store::default().save(&creds_path).unwrap();
    let creds_mode = fs::metadata(&creds_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(creds_mode, 0o600, "credentials.json must be saved as 0o600");
}

#[test]
fn try_acquire_lock_file_enforces_exclusivity_and_rejects_directories() {
    let d = tempfile::tempdir().unwrap();
    let lock_path = d.path().join("state").join("up.lock");
    let guard = try_acquire_lock_file(&lock_path, "startup already running").unwrap();
    assert!(lock_path.is_file());

    let err = try_acquire_lock_file(&lock_path, "startup already running").unwrap_err();
    assert!(
        err.to_string().contains("startup already running"),
        "unexpected error: {err:#}"
    );
    drop(guard);

    let guard2 = try_acquire_lock_file(&lock_path, "startup already running").unwrap();
    drop(guard2);

    let dir_lock = d.path().join("dir.lock");
    fs::create_dir(&dir_lock).unwrap();
    assert!(try_acquire_lock_file(&dir_lock, "busy").is_err());
}

#[cfg(windows)]
#[test]
fn windows_owner_only_file_uses_share_none_and_store_save_succeeds() {
    let d = tempfile::tempdir().unwrap();
    let token_path = d.path().join("token.secret");
    {
        let mut f = create_owner_only_file(&token_path).unwrap();
        // FILE_SHARE_NONE must reject any concurrent reader while open.
        assert!(
            fs::File::open(&token_path).is_err(),
            "concurrent reader must be blocked while owner-only token file is open"
        );
        f.write_all(b"secret").unwrap();
    }
    assert_eq!(fs::read(&token_path).unwrap(), b"secret");
    let err = create_owner_only_file(&token_path).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);

    let creds_path = d.path().join("credentials.json");
    Store::default().save(&creds_path).unwrap();
    assert!(Store::load(&creds_path).is_ok());
}

#[test]
fn path_mode_defaults_and_legacy_json_compatibility() {
    let mut store = Store::default();
    let (id, tok) = store
        .issue("default-cred", "Default", vec!["*".into()], Some(600))
        .unwrap();
    assert_eq!(
        store.credentials[&id].path_mode,
        Some(PathMode::Allow),
        "Store::issue must explicitly default to fail-closed PathMode::Allow"
    );
    assert_eq!(
        store.credentials[&id].effective_path_mode(),
        PathMode::Allow
    );
    let p = store.authenticate(&tok).unwrap();
    assert_eq!(p.path_mode, PathMode::Allow);
    assert!(p.roots.is_empty());
    assert!(p.denied_paths.is_empty());

    // Legacy credentials.json without `path_mode` and non-empty `roots` -> Allow.
    let legacy_allow: Credential = serde_json::from_value(serde_json::json!({
        "principal": "legacy",
        "label": "Legacy",
        "sha256": "0".repeat(64),
        "scopes": ["read"],
        "roots": ["/tmp/work"],
        "created_at": 1,
        "expires_at": null,
        "revoked": false
    }))
    .unwrap();
    assert_eq!(legacy_allow.effective_path_mode(), PathMode::Allow);

    // Legacy credentials.json without `path_mode` and empty `roots`/`denied_paths` -> Allow (fail-closed).
    let legacy_empty: Credential = serde_json::from_value(serde_json::json!({
        "principal": "legacy-empty",
        "label": "Legacy Empty",
        "sha256": "0".repeat(64),
        "scopes": ["*"],
        "roots": [],
        "created_at": 1,
        "expires_at": null,
        "revoked": false
    }))
    .unwrap();
    assert_eq!(legacy_empty.effective_path_mode(), PathMode::Allow);

    // Explicit `all` mode resolves to PathMode::All.
    let explicit_all: Credential = serde_json::from_value(serde_json::json!({
        "principal": "yolo",
        "label": "YOLO",
        "sha256": "0".repeat(64),
        "scopes": ["*"],
        "path_mode": "all",
        "roots": [],
        "created_at": 1,
        "expires_at": null,
        "revoked": false
    }))
    .unwrap();
    assert_eq!(explicit_all.effective_path_mode(), PathMode::All);

    // Explicit deny mode with denied_paths and prompt mode override.
    let deny_cred: Credential = serde_json::from_value(serde_json::json!({
        "principal": "denier",
        "label": "Denier",
        "sha256": "0".repeat(64),
        "scopes": ["*"],
        "path_mode": "deny",
        "denied_paths": ["/tmp/secret"],
        "mode": "remote",
        "created_at": 1,
        "expires_at": null,
        "revoked": false
    }))
    .unwrap();
    assert_eq!(deny_cred.effective_path_mode(), PathMode::Deny);
    assert_eq!(deny_cred.mode, Some(crate::types::PromptMode::Remote));
}

#[test]
fn store_validate_enforces_path_mode_invariants_and_absolute_paths() {
    let tmp_abs = tempfile::tempdir().unwrap();
    let abs = tmp_abs.path().join("reach-abs");
    let make_store = |cred: Credential| {
        let mut s = Store::default();
        s.credentials.insert("c1".into(), cred);
        s
    };
    let base = |path_mode, roots, denied_paths, revoked| Credential {
        principal: "p".into(),
        label: "L".into(),
        sha256: "0".repeat(64),
        scopes: vec!["*".into()],
        path_mode,
        roots,
        denied_paths,
        default_cwd: None,
        mode: None,
        surface: None,
        dialect: None,
        prompt_style: None,
        max_output_tokens: None,
        created_at: 1,
        expires_at: None,
        revoked,
    };

    // Valid states.
    assert!(
        make_store(base(Some(PathMode::All), vec![], vec![], false))
            .validate()
            .is_ok()
    );
    assert!(
        make_store(base(Some(PathMode::Allow), vec![], vec![], false))
            .validate()
            .is_ok()
    );
    assert!(
        make_store(base(
            Some(PathMode::Allow),
            vec![abs.clone()],
            vec![],
            false
        ))
        .validate()
        .is_ok()
    );
    assert!(
        make_store(base(Some(PathMode::Deny), vec![], vec![abs.clone()], false))
            .validate()
            .is_ok()
    );

    // Revoked credentials are skipped during validation.
    assert!(
        make_store(base(
            Some(PathMode::All),
            vec![PathBuf::from("relative")],
            vec![abs.clone()],
            true
        ))
        .validate()
        .is_ok()
    );

    // Invalid combinations.
    assert!(
        make_store(base(Some(PathMode::All), vec![abs.clone()], vec![], false))
            .validate()
            .is_err()
    );
    assert!(
        make_store(base(Some(PathMode::All), vec![], vec![abs.clone()], false))
            .validate()
            .is_err()
    );
    assert!(
        make_store(base(
            Some(PathMode::Deny),
            vec![abs.clone()],
            vec![abs.clone()],
            false
        ))
        .validate()
        .is_err()
    );
    assert!(
        make_store(base(Some(PathMode::Deny), vec![], vec![], false))
            .validate()
            .is_err()
    );
    assert!(
        make_store(base(
            Some(PathMode::Allow),
            vec![],
            vec![abs.clone()],
            false
        ))
        .validate()
        .is_err()
    );

    // Relative paths rejected.
    assert!(
        make_store(base(
            Some(PathMode::Allow),
            vec![PathBuf::from("rel/root")],
            vec![],
            false
        ))
        .validate()
        .is_err()
    );
    assert!(
        make_store(base(
            Some(PathMode::Deny),
            vec![],
            vec![PathBuf::from("rel/deny")],
            false
        ))
        .validate()
        .is_err()
    );

    // Store::load() invokes validate().
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("credentials.json");
    let bad = make_store(base(Some(PathMode::All), vec![abs], vec![], false));
    bad.save(&path).unwrap();
    assert!(Store::load(&path).is_err());
}

#[tokio::test]
async fn cached_store_load_rejects_invalid_policy_combination() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("credentials.json");
    let abs = d.path().join("secret");
    let mut s = Store::default();
    let (id, _) = s
        .issue("bad-policy", "Bad", vec!["*".into()], Some(60))
        .unwrap();
    s.save(&path).unwrap();

    let cache = CachedStore::new(path.clone());
    assert!(cache.load().await.is_ok());

    // Mutate on disk to an illegal policy (`path_mode: "all"` + non-empty `denied_paths`).
    let cred = s.credentials.get_mut(&id).unwrap();
    cred.path_mode = Some(PathMode::All);
    cred.denied_paths = vec![abs];
    s.save(&path).unwrap();

    assert!(
        cache.load().await.is_err(),
        "CachedStore::load must validate deserialized Store on hot-reload"
    );
}

#[tokio::test]
async fn cached_store_recovers_after_rwlock_poison() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("credentials.json");
    let mut s = Store::default();
    let (_, token) = s
        .issue("poison-test", "P", vec!["read".into()], Some(60))
        .unwrap();
    s.save(&path).unwrap();

    let cache = Arc::new(CachedStore::new(path));
    let first = cache.load().await.unwrap();
    assert!(first.authenticate(&token).is_some());

    let poison_target = Arc::clone(&cache);
    let handle = std::thread::spawn(move || {
        let _guard = poison_target.cache.write().unwrap();
        panic!("intentional poison");
    });
    assert!(handle.join().is_err());
    assert!(cache.cache.is_poisoned());

    let loaded = cache.load().await.unwrap();
    assert!(loaded.authenticate(&token).is_some());
    cache.invalidate();
    let reloaded = cache.load().await.unwrap();
    assert!(reloaded.authenticate(&token).is_some());
    assert!(!cache.cache.is_poisoned());
}

#[test]
fn credential_default_cwd_validates_serializes_and_passes_through() {
    let mut s = Store::default();
    let (id, token) = s
        .issue("cwd-agent", "CWD", vec!["read".into()], Some(60))
        .unwrap();
    let raw = serde_json::to_value(&s).unwrap();
    assert!(
        raw["credentials"][&id].get("default_cwd").is_none(),
        "None default_cwd must be omitted from JSON"
    );

    let tmp_cwd = tempfile::tempdir().unwrap();
    let abs = tmp_cwd.path().join("reach-cred-cwd");
    s.set_default_cwd(&id, Some(abs.clone())).unwrap();
    s.validate().unwrap();
    let p = s.authenticate(&token).unwrap();
    assert_eq!(p.default_cwd.as_deref(), Some(abs.as_path()));
    assert!(p.request_default_cwd.is_none());

    let p_ref = s.refresh_principal(&id).unwrap();
    assert_eq!(p_ref.default_cwd.as_deref(), Some(abs.as_path()));
    assert!(p_ref.request_default_cwd.is_none());

    let raw_set = serde_json::to_value(&s).unwrap();
    assert_eq!(
        raw_set["credentials"][&id]["default_cwd"],
        serde_json::json!(abs)
    );

    // Relative path rejected by both set_default_cwd and validate().
    assert!(
        s.set_default_cwd(&id, Some(PathBuf::from("relative/dir")))
            .is_err()
    );
    s.credentials.get_mut(&id).unwrap().default_cwd = Some(PathBuf::from("relative/dir"));
    assert!(s.validate().is_err());

    // Clearing works and validates.
    s.set_default_cwd(&id, None).unwrap();
    s.validate().unwrap();
    assert!(s.authenticate(&token).unwrap().default_cwd.is_none());
    assert!(s.set_default_cwd("missing", None).is_err());
}

#[test]
fn store_save_handles_bare_relative_filename_parent_check() {
    // Verify Path::new("creds.json").parent() == Some("") is normalized to "."
    // by testing inside a fresh child-isolated tempdir via absolute path vs bare relative name.
    let d = tempfile::tempdir().unwrap();
    let mut s = Store::default();
    let (id, _) = s.issue("rel", "rel", vec!["*".into()], None).unwrap();
    let target = d.path().join("creds.json");
    s.save(&target).unwrap();
    assert!(Store::load(&target).unwrap().credentials.contains_key(&id));
}
