use super::super::{Search, search};
use crate::auth::{PathMode, Principal};
use crate::operation::GrepArgs;
use crate::policy::Policy;

#[test]
fn grep_with_context_flushes_pending_matches_when_global_max_hit() {
    let dir = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let auth = state.path().join("credentials.json");
    std::fs::write(&auth, "{}").unwrap();
    let file = dir.path().join("hits.txt");
    std::fs::write(&file, "hit 1\nhit 2\nhit 3\ntail 4\ntail 5\n").unwrap();
    let cfg = crate::Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        default_cwd: dir.path().to_path_buf(),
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
        home_dir: (state.path().to_path_buf()).clone(),
        config_file: Default::default(),
        auth_file: auth,
        state_dir: state.path().to_path_buf(),
        tickets_file: (state.path().to_path_buf()).join("login-tickets.json"),
    };
    let mut principal = Principal::full("tester");
    principal.path_mode = PathMode::Allow;
    principal.roots = vec![dir.path().to_path_buf()];
    let policy = Policy::new(&cfg, &principal).unwrap();
    let args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "hit",
        "fixed_strings": true,
        "case_insensitive": false,
        "include_ignored": true,
        "context": 3,
        "limit": 2
    }))
    .unwrap();
    let res = search(dir.path(), Search::Grep(&args), &policy).unwrap();
    assert_eq!(
        res.matches.len(),
        2,
        "must not drop pending matches at global max"
    );
    assert_eq!(res.matches[0].line, Some(1));
    assert_eq!(res.matches[1].line, Some(2));
    assert!(res.truncated);
    let snip0 = res.matches[0].snippet.as_deref().unwrap_or("");
    assert!(
        snip0.contains("tail 4"),
        "expected after-context on line 1: {snip0}"
    );
}

#[test]
fn grep_char_class_range_spanning_newline_has_no_false_positive() {
    assert!(!super::spec::is_jump_safe(r"a[\t-\f]b", false));
    assert!(!super::spec::is_jump_safe(r"a[\x09-\x0c]b", false));
    assert!(!super::spec::is_jump_safe("a[\t- ]b", false));
    assert!(super::spec::is_jump_safe(r"a[0-9]b", false));
    assert!(super::spec::is_jump_safe(r"a[a-zA-Z0-9_-]b", false));
    assert!(super::spec::is_jump_safe(r"a\[0-9\]b", false));

    let dir = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let auth = state.path().join("credentials.json");
    std::fs::write(&auth, "{}").unwrap();
    let file = dir.path().join("nl.txt");
    std::fs::write(&file, "a\nb\n").unwrap();
    let cfg = crate::Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        default_cwd: dir.path().to_path_buf(),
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
        home_dir: (state.path().to_path_buf()).clone(),
        config_file: Default::default(),
        auth_file: auth,
        state_dir: state.path().to_path_buf(),
        tickets_file: (state.path().to_path_buf()).join("login-tickets.json"),
    };
    let mut principal = Principal::full("tester");
    principal.path_mode = PathMode::Allow;
    principal.roots = vec![dir.path().to_path_buf()];
    let policy = Policy::new(&cfg, &principal).unwrap();
    let args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": r"a[\t-\f]b",
        "fixed_strings": false,
        "case_insensitive": false,
        "include_ignored": true
    }))
    .unwrap();
    let res = search(dir.path(), Search::Grep(&args), &policy).unwrap();
    assert!(
        res.matches.is_empty(),
        "newline-spanning character-class range must not match across lines: {:?}",
        res.matches
    );
}

#[cfg(feature = "ast")]
#[test]
fn grep_include_symbols_respects_byte_budget() {
    let dir = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let auth = state.path().join("credentials.json");
    std::fs::write(&auth, "{}").unwrap();
    let mut src =
        String::from("fn very_long_enclosing_symbol_name_for_budget_accounting_check() {\n");
    for i in 0..400 {
        src.push_str(&format!("    let hit_{i} = \"needle\";\n"));
    }
    src.push_str("}\n");
    std::fs::write(dir.path().join("big.rs"), src).unwrap();

    let cfg = crate::Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        default_cwd: dir.path().to_path_buf(),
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
        home_dir: (state.path().to_path_buf()).clone(),
        config_file: Default::default(),
        auth_file: auth,
        state_dir: state.path().to_path_buf(),
        tickets_file: (state.path().to_path_buf()).join("login-tickets.json"),
    };
    let mut principal = Principal::full("tester");
    principal.path_mode = PathMode::Allow;
    principal.roots = vec![dir.path().to_path_buf()];
    let policy = Policy::new(&cfg, &principal).unwrap();
    let args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "needle",
        "fixed_strings": true,
        "include_ignored": true,
        "include_symbols": true,
        "limit": 400
    }))
    .unwrap();
    let res = search(dir.path(), Search::Grep(&args), &policy).unwrap();
    assert!(!res.matches.is_empty());
    assert!(
        res.matches[0]
            .enclosing_symbol
            .as_deref()
            .unwrap_or("")
            .contains("very_long_enclosing_symbol_name")
    );
}
