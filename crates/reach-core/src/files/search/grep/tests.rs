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

#[test]
fn grep_auto_attaches_2_line_context_when_omitted_and_matches_le_25_but_honors_context_0() {
    let dir = tempfile::tempdir().unwrap();
    let lines: Vec<String> = (1..=35).map(|i| format!("row_{i:02}_body")).collect();
    let focused = format!(
        "{}\ntarget_single_hit\n{}",
        lines[..5].join("\n"),
        lines[5..10].join("\n")
    );
    let many = (1..=30)
        .map(|i| format!("target_many_hit_{i:02}"))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(dir.path().join("focused.txt"), &focused).unwrap();
    std::fs::write(dir.path().join("many.txt"), &many).unwrap();

    let state = tempfile::tempdir().unwrap();
    let home = crate::config::ReachHome::new(state.path().to_path_buf());
    let cfg = crate::Config::for_home(&home, dir.path().to_path_buf());
    let mut principal = Principal::full("test");
    principal.path_mode = PathMode::Allow;
    principal.roots = vec![dir.path().to_path_buf()];
    let policy = Policy::new(&cfg, &principal).unwrap();

    // 1. Omitted context with <= 25 matches auto-attaches 2-line snippet.
    let focused_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "target_single_hit",
        "path": "focused.txt"
    }))
    .unwrap();
    let focused_res = search(dir.path(), Search::Grep(&focused_args), &policy).unwrap();
    assert_eq!(focused_res.matches.len(), 1);
    let snip = focused_res.matches[0]
        .snippet
        .as_deref()
        .expect("passive 2-line snippet expected when context omitted and <=25 hits");
    assert!(snip.contains("4: row_04_body"), "{snip}");
    assert!(snip.contains("5: row_05_body"), "{snip}");
    assert!(snip.contains(">6: target_single_hit"), "{snip}");
    assert!(snip.contains("7: row_06_body"), "{snip}");
    assert!(snip.contains("8: row_07_body"), "{snip}");

    // 2. Explicit `context: 0` strictly suppresses passive snippet.
    let zero_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "target_single_hit",
        "path": "focused.txt",
        "context": 0
    }))
    .unwrap();
    let zero_res = search(dir.path(), Search::Grep(&zero_args), &policy).unwrap();
    assert_eq!(zero_res.matches.len(), 1);
    assert!(
        zero_res.matches[0].snippet.is_none(),
        "context: 0 must omit snippet: {:?}",
        zero_res.matches[0].snippet
    );

    // 3. Omitted context with > 25 matches stays compact single-line (no snippet bloat).
    let many_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "target_many_hit_",
        "path": "many.txt"
    }))
    .unwrap();
    let many_res = search(dir.path(), Search::Grep(&many_args), &policy).unwrap();
    assert_eq!(many_res.matches.len(), 30);
    assert!(
        many_res.matches.iter().all(|m| m.snippet.is_none()),
        ">25 matches must skip passive snippet"
    );

    // 4. BOM-less ASCII UTF-16LE file passive 2-line snippet must decode UTF-16 (zero NUL pollution).
    let utf16_text = "alpha_one\r\nbeta_two\r\ngamma_target\r\ndelta_four\r\nepsilon_five\r\n";
    let utf16_bytes: Vec<u8> = utf16_text
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    std::fs::write(dir.path().join("utf16_nobom.txt"), &utf16_bytes).unwrap();
    let utf16_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "gamma_target",
        "path": "utf16_nobom.txt"
    }))
    .unwrap();
    let utf16_res = search(dir.path(), Search::Grep(&utf16_args), &policy).unwrap();
    assert_eq!(utf16_res.matches.len(), 1);
    let u_snip = utf16_res.matches[0]
        .snippet
        .as_deref()
        .expect("UTF-16LE passive snippet expected");
    assert!(
        !u_snip.contains('\0'),
        "UTF-16LE passive snippet must not contain raw NUL bytes: {u_snip:?}"
    );
    assert!(u_snip.contains("1: alpha_one"), "{u_snip:?}");
    assert!(u_snip.contains("2: beta_two"), "{u_snip:?}");
    assert!(u_snip.contains(">3: gamma_target"), "{u_snip:?}");
    assert!(u_snip.contains("4: delta_four"), "{u_snip:?}");
    assert!(u_snip.contains("5: epsilon_five"), "{u_snip:?}");
}
