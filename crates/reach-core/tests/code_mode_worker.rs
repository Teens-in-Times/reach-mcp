//! Integration test exercising the real `reach __v8-worker` subprocess backend.
use base64::Engine;
use reach_core::{
    Config, ShellKind,
    auth::{Principal, Store},
    catalog,
    code_mode::{CellStatus, ExecArgs, InputEntry, WaitArgs},
    engine::Hand,
};
use std::{path::PathBuf, time::Duration};

fn open_worker_hand() -> (tempfile::TempDir, Hand, Principal, Principal) {
    let dir = tempfile::tempdir().unwrap();
    let auth_file = dir.path().join("auth.json");
    let mut store = Store::default();
    let (rw_id, _) = store
        .issue(
            "dev",
            "dev",
            vec!["read".into(), "exec".into(), "tasks".into()],
            Some(3600),
        )
        .unwrap();
    let (ro_id, _) = store
        .issue("reader", "reader", vec!["read".into()], Some(3600))
        .unwrap();
    store.credentials.get_mut(&rw_id).unwrap().path_mode = Some(reach_core::auth::PathMode::All);
    store.credentials.get_mut(&ro_id).unwrap().path_mode = Some(reach_core::auth::PathMode::All);
    store.save(&auth_file).unwrap();

    let cfg = Config {
        listen: "127.0.0.1:42373".parse().unwrap(),
        default_cwd: dir.path().to_path_buf(),
        shell: ShellKind::Auto,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec![],
        protected_paths: vec![],
        admin_listen: None,
        advanced: reach_core::config::AdvancedConfig {
            requests_per_minute: 240,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..reach_core::config::AdvancedConfig::default()
        },
        home_dir: (dir.path().join("state")).clone(),
        config_file: Default::default(),
        auth_file,
        state_dir: dir.path().join("state"),
        tickets_file: (dir.path().join("state")).join("login-tickets.json"),
    };
    let worker_exe = PathBuf::from(env!("CARGO_BIN_EXE_reach"));
    let hand = Hand::open_with_worker(cfg, worker_exe).unwrap();
    let rw = Principal {
        credential_id: rw_id,
        id: "dev".into(),
        scopes: vec!["read".into(), "exec".into(), "tasks".into()],
        path_mode: reach_core::auth::PathMode::All,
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
        client_kind: reach_core::types::CodingAgentKind::Generic,
        ..Default::default()
    };
    let ro = Principal {
        credential_id: ro_id,
        id: "reader".into(),
        scopes: vec!["read".into()],
        path_mode: reach_core::auth::PathMode::All,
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
        client_kind: reach_core::types::CodingAgentKind::Generic,
        ..Default::default()
    };
    (dir, hand, rw, ro)
}

#[tokio::test]
async fn worker_isolates_f10_abort_blocks_rab_runs_tools_images_and_terminates() {
    let (dir, hand, rw, ro) = open_worker_hand();
    std::fs::write(dir.path().join("hello.txt"), "from_disk\n").unwrap();

    // A. Read-only guide omits `Exec` and marks shell/terminals scope-gated.
    let ro_guide = catalog::guide(&ro, dir.path(), ShellKind::Auto);
    assert!(ro_guide.contains("`Explore`"));
    assert!(!ro_guide.contains("`Exec`"), "{ro_guide}");
    assert!(ro_guide.contains("shell awaits exit"), "{ro_guide}");

    // A2. `inputs` bypass crosses the worker IPC boundary intact (including large backslash-heavy
    // payload that expands ~2x in JSON inside the 32 MiB Init frame).
    let raw_payload = "C:\\path\\to\\file\r\n`tick` ${x} \"q\" 's' 中文";
    let heavy_payload = "\\\"\n".repeat(2 * 1024 * 1024); // 6 MiB raw -> ~12 MiB JSON-escaped
    let inputs = vec![
        InputEntry {
            key: "dir/raw.txt".to_string(),
            value: raw_payload.to_string(),
        },
        InputEntry {
            key: "heavy".to_string(),
            value: heavy_payload.clone(),
        },
    ];
    let inp_res = hand
        .code_mode
        .execute(
            std::sync::Arc::new(hand.clone()),
            ro.clone(),
            true,
            ExecArgs {
                code: r#"text(INPUTS["dir/raw.txt"]); text("heavy_len=" + INPUTS.heavy.length);"#
                    .into(),
                inputs: inputs.into(),
                yield_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(inp_res.status, CellStatus::Completed, "{inp_res:?}");
    assert_eq!(
        inp_res.items,
        vec![
            reach_core::code_mode::OutputItem::Text {
                text: raw_payload.to_string()
            },
            reach_core::code_mode::OutputItem::Text {
                text: format!("heavy_len={}", heavy_payload.len())
            },
        ]
    );

    // A3. Pathological 6x control-char expansion exceeding 32 MiB Init frame returns InvalidArguments.
    let ctrl_inputs = vec![InputEntry {
        key: "nul".to_string(),
        value: "\0".repeat(6 * 1024 * 1024),
    }];
    let ctrl_err = hand
        .code_mode
        .execute(
            std::sync::Arc::new(hand.clone()),
            ro.clone(),
            true,
            ExecArgs {
                code: "text(1)".into(),
                inputs: ctrl_inputs.into(),
                yield_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(ctrl_err.code, reach_core::error::Code::InvalidArguments);

    // B. Full IPC round-trip: tools.read + setTimeout + image() base64 preservation + store().
    let png_b64 = base64::engine::general_purpose::STANDARD.encode(b"\x89PNG\r\n\x1a\nworker");
    let first = hand
        .code_mode
        .execute(
            std::sync::Arc::new(hand.clone()),
            rw.clone(),
            true,
            ExecArgs {
                code: format!(
                    r#"
                        const r = await tools.read({{ path: "hello.txt" }});
                        await new Promise((res) => setTimeout(res, 25));
                        store("saved", {{ line: r.text.trim() }});
                        image("data:image/png;base64,{png_b64}");
                        text("disk=" + r.text.trim());
                    "#
                ),
                yield_ms: Some(15_000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(first.status, CellStatus::Completed, "{first:?}");
    let (rendered, images) = first.render();
    assert!(rendered.contains("disk=1: from_disk"), "{rendered}");
    assert_eq!(images.len(), 1);
    assert_eq!(images[0].0, png_b64);
    assert_eq!(images[0].1, "image/png");

    // Second cell (reusing same-principal worker with a fresh Isolate) reads back store() and checks engine/isolation.
    let second = hand
        .code_mode
        .execute(
            std::sync::Arc::new(hand.clone()),
            rw.clone(),
            true,
            ExecArgs {
                code: r#"
                    const info = await tools.info();
                    text("loaded=" + load("saved").line + "|engine=" + info.js_engine);
                "#
                .into(),
                yield_ms: Some(15_000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(second.status, CellStatus::Completed, "{second:?}");
    let second_rendered = second.render().0;
    assert!(
        second_rendered.contains("loaded=1: from_disk|engine=v8"),
        "{second_rendered}"
    );

    // Cross-principal cell never reuses `rw`'s worker or sees its store().
    let other_p = hand
        .code_mode
        .execute(
            std::sync::Arc::new(hand.clone()),
            ro.clone(),
            true,
            ExecArgs {
                code: r#"text("other_saved=" + String(load("saved")));"#.into(),
                yield_ms: Some(15_000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(other_p.status, CellStatus::Completed, "{other_p:?}");
    assert!(other_p.render().0.contains("other_saved=undefined"));

    // C. F10: Single oversized JS allocation aborts ONLY the worker subprocess, NOT this process.
    let crashed = hand
        .code_mode
        .execute(
            std::sync::Arc::new(hand.clone()),
            ro.clone(),
            true,
            ExecArgs {
                code: r#"const a = new Array(33_000_000).fill(1.5); text(a.length);"#.into(),
                yield_ms: Some(20_000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(crashed.status, CellStatus::Failed, "{crashed:?}");
    assert!(crashed.is_error(), "{crashed:?}");
    assert!(
        crashed
            .error
            .as_deref()
            .is_some_and(|e| e.to_ascii_lowercase().contains("memory")),
        "expected sanitized memory-limit error, got: {crashed:?}"
    );
    for _ in 0..40 {
        if hand.code_mode.active_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(hand.code_mode.active_count(), 0);

    // Host remains healthy and immediately serves the next cell.
    let after = hand
        .code_mode
        .execute(
            std::sync::Arc::new(hand.clone()),
            ro.clone(),
            true,
            ExecArgs {
                code: r#"text("still_alive");"#.into(),
                yield_ms: Some(15_000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(after.status, CellStatus::Completed, "{after:?}");
    assert!(after.render().0.contains("still_alive"));

    // D. F9: Resizable ArrayBuffer is rejected cleanly inside the worker.
    let rab = hand
        .code_mode
        .execute(
            std::sync::Arc::new(hand.clone()),
            ro.clone(),
            true,
            ExecArgs {
                code: r#"
                    try { new ArrayBuffer(0, { maxByteLength: 64 * 1024 * 1024 }); text("BAD"); }
                    catch (e) { text("ERR:" + e.name); }
                "#
                .into(),
                yield_ms: Some(15_000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(rab.status, CellStatus::Completed, "{rab:?}");
    assert!(rab.render().0.contains("ERR:RangeError"), "{rab:?}");

    // E. Cancel(cell_id) kills a spinning worker AND cancels its in-flight Shell task.
    #[cfg(windows)]
    let sleep_cmd = "Start-Sleep -Seconds 30";
    #[cfg(not(windows))]
    let sleep_cmd = "sleep 30";
    let running = hand
        .code_mode
        .execute(
            std::sync::Arc::new(hand.clone()),
            rw.clone(),
            false,
            ExecArgs {
                code: format!(
                    r#"
                        tools.sh({{ command: {sleep_cmd:?} }}).catch(() => {{}});
                        yield_control();
                        while (true) {{}}
                    "#
                ),
                yield_ms: Some(15_000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(running.status, CellStatus::Yielded, "{running:?}");
    let start_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while hand.code_mode.inflight_tool_calls() == 0 && tokio::time::Instant::now() < start_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        hand.code_mode.inflight_tool_calls() > 0,
        "worker did not start in-flight Shell call within 5s"
    );
    let term = hand
        .code_mode
        .cancel_cell(&rw, &running.cell_id)
        .await
        .unwrap();
    assert_eq!(term.status, CellStatus::Terminated, "{term:?}");
    assert!(
        !term.is_error(),
        "explicit cancel_cell must not be an error"
    );
    for _ in 0..100 {
        if hand.code_mode.active_count() == 0
            && hand.code_mode.inflight_tool_calls() == 0
            && hand.jobs.active_count() == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(hand.code_mode.active_count(), 0);
    assert_eq!(hand.code_mode.inflight_tool_calls(), 0);
    assert_eq!(hand.jobs.active_count(), 0);

    // G. Same-cell load(r.spill_key) crosses V8 worker IPC via ParentMsg::InjectSpill.
    #[cfg(windows)]
    let seq_cmd = "1..20";
    #[cfg(not(windows))]
    let seq_cmd = "seq 1 20";
    let spill_cell = hand
        .code_mode
        .execute(
            std::sync::Arc::new(hand.clone()),
            rw,
            false,
            ExecArgs {
                code: format!(
                    r#"const r = await tools.shell({{ command: {seq_cmd:?}, quiet: true }}); const full = load(r.spill_key); text("v8_spill=" + (typeof full === "string" && full.includes("1") && full.includes("20")));"#
                ),
                yield_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(spill_cell.status, CellStatus::Completed, "{spill_cell:?}");
    assert!(
        spill_cell.render().0.contains("v8_spill=true"),
        "{spill_cell:?}"
    );
}

#[tokio::test]
async fn worker_preserves_inputs_order_flushes_before_yield_and_isolates_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let auth_file = dir.path().join("auth.json");
    let mut store = Store::default();
    let (cred1_id, _) = store
        .issue(
            "same-user",
            "same-user-1",
            vec!["read".into(), "write".into()],
            Some(3600),
        )
        .unwrap();
    let (cred2_id, _) = store
        .issue(
            "same-user",
            "same-user-2",
            vec!["read".into(), "write".into()],
            Some(3600),
        )
        .unwrap();
    store.save(&auth_file).unwrap();

    let cfg = Config {
        listen: "127.0.0.1:42373".parse().unwrap(),
        default_cwd: dir.path().to_path_buf(),
        shell: ShellKind::Auto,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec![],
        protected_paths: vec![],
        admin_listen: None,
        advanced: reach_core::config::AdvancedConfig {
            requests_per_minute: 240,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..reach_core::config::AdvancedConfig::default()
        },
        home_dir: (dir.path().join("state")).clone(),
        config_file: Default::default(),
        auth_file,
        state_dir: dir.path().join("state"),
        tickets_file: (dir.path().join("state")).join("login-tickets.json"),
    };
    let worker_exe = PathBuf::from(env!("CARGO_BIN_EXE_reach"));
    let hand = Hand::open_with_worker(cfg, worker_exe).unwrap();

    let p1 = Principal {
        credential_id: cred1_id,
        id: "same-user".into(),
        scopes: vec!["read".into(), "write".into()],
        path_mode: reach_core::auth::PathMode::All,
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
        client_kind: reach_core::types::CodingAgentKind::Generic,
        ..Default::default()
    };
    let p2 = Principal {
        credential_id: cred2_id,
        id: "same-user".into(),
        scopes: vec!["read".into(), "write".into()],
        path_mode: reach_core::auth::PathMode::All,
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
        client_kind: reach_core::types::CodingAgentKind::Generic,
        ..Default::default()
    };

    // 1. INPUTS preserves insertion order across worker IPC.
    let ordered = hand
        .code_mode
        .execute(
            std::sync::Arc::new(hand.clone()),
            p1.clone(),
            false,
            ExecArgs {
                code: r#"text(JSON.stringify(Object.keys(INPUTS)));"#.into(),
                inputs: vec![
                    InputEntry {
                        key: "z_first".into(),
                        value: "1".into(),
                    },
                    InputEntry {
                        key: "a_second".into(),
                        value: "2".into(),
                    },
                    InputEntry {
                        key: "m_third".into(),
                        value: "3".into(),
                    },
                ]
                .into(),
                yield_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(ordered.status, CellStatus::Completed, "{ordered:?}");
    assert_eq!(
        ordered.items,
        vec![reach_core::code_mode::OutputItem::Text {
            text: r#"["z_first","a_second","m_third"]"#.into()
        }]
    );

    // 2. Buffered text() output is flushed before blocking/yielding inside the worker.
    let yielded = hand
        .code_mode
        .execute(
            std::sync::Arc::new(hand.clone()),
            p1.clone(),
            false,
            ExecArgs {
                code: r#"
                    text("flushed_before_sleep");
                    await new Promise((r) => setTimeout(r, 400));
                    text("after_sleep");
                "#
                .into(),
                yield_ms: Some(100),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(yielded.status, CellStatus::Yielded, "{yielded:?}");
    assert!(
        yielded.render().0.contains("flushed_before_sleep"),
        "expected flushed output before yield: {yielded:?}"
    );
    let done = hand
        .code_mode
        .wait(
            &p1,
            WaitArgs {
                id: Some(yielded.cell_id),
                wait_ms: Some(15_000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(done.status, CellStatus::Completed, "{done:?}");
    assert!(done.render().0.contains("after_sleep"), "{done:?}");

    // 3. Distinct credentials sharing the same principal.id do not share store() or worker buckets.
    let w1 = hand
        .code_mode
        .execute(
            std::sync::Arc::new(hand.clone()),
            p1.clone(),
            false,
            ExecArgs {
                code: r#"store("token", "cred1_only");"#.into(),
                yield_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(w1.status, CellStatus::Completed, "{w1:?}");

    let r2 = hand
        .code_mode
        .execute(
            std::sync::Arc::new(hand.clone()),
            p2.clone(),
            false,
            ExecArgs {
                code: r#"text("p2_token=" + String(load("token")));"#.into(),
                yield_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(r2.status, CellStatus::Completed, "{r2:?}");
    assert!(r2.render().0.contains("p2_token=undefined"), "{r2:?}");
}
