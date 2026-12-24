#![cfg(windows)]
use crate::{
    terminal::{self, State, Terminals},
    types::format_proc_id,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

fn args<T: DeserializeOwned>(v: Value) -> T {
    serde_json::from_value(v).unwrap()
}

fn pid(id: Uuid) -> String {
    format_proc_id(id)
}

async fn screen(m: &Arc<Terminals>, owner: &str, id: Uuid, needle: &str) -> terminal::ReadReceipt {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        let r = m.read(owner, args(json!({"id": pid(id)}))).await.unwrap();
        if r.screen.as_ref().unwrap().lines.join("\n").contains(needle) {
            return r;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Missing {needle:?}: {r:?}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

async fn send(m: &Arc<Terminals>, owner: &str, id: Uuid, text: &str) {
    let r = m
        .send(owner, args(json!({"id": pid(id), "text": text})))
        .await
        .unwrap();
    assert!(
        matches!(r.delivery, Some(terminal::Delivery::Written)),
        "{r:?}"
    );
}

async fn closed(m: &Arc<Terminals>, id: Uuid) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        let rows = m.list("a");
        let r = rows.iter().find(|r| r.terminal_id == id).unwrap();
        if !matches!(r.state, State::Running | State::Starting | State::Closing) && r.output_closed
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Terminal did not close: {r:?}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

#[tokio::test]
async fn windows_real_pty_persistent_shell_resize_unicode_and_independent_agents() {
    let root = tempfile::tempdir().unwrap();
    let cwd = root.path().join("workspace");
    std::fs::create_dir(&cwd).unwrap();
    let m = Terminals::open(&root.path().join("state")).unwrap();
    let operation_id = Uuid::new_v4();
    let a: terminal::ProcOpenArgs = args(json!({
        "pty": true,
        "env": {"REACH_PTY_TEST": "isolated-a"},
        "operation_id": operation_id
    }));
    let first = m.create("a", &cwd, a.clone()).unwrap();
    assert_eq!(first.state, State::Running);
    assert_eq!(
        m.create("a", &cwd, a).unwrap().terminal_id,
        first.terminal_id
    );
    let second = m
        .create(
            "b",
            root.path(),
            args(json!({"pty": true, "env": {"REACH_PTY_TEST": "isolated-b"}})),
        )
        .unwrap();
    let id = first.terminal_id;
    // Construct markers at runtime so input echo cannot satisfy assertions.
    send(&m, "a", id, "$global:reachValue='PERSIST'; Set-Location ..; Write-Output ('PTY_' + [Console]::IsOutputRedirected); Write-Output ('ENV_' + $env:REACH_PTY_TEST)\r").await;
    screen(&m, "a", id, "PTY_False").await;
    screen(&m, "a", id, "ENV_isolated-a").await;
    send(&m, "a", id, "Write-Output ($global:reachValue + '_VALUE'); Write-Output ('TEXT_' + [char]0x4e1c + [char]0x4eac); Write-Output ('DIR_' + (Get-Location).Path)\r").await;
    screen(&m, "a", id, "PERSIST_VALUE").await;
    screen(&m, "a", id, "TEXT_东京").await;
    let r = screen(&m, "a", id, "DIR_").await;
    let expected_root = crate::policy::clean_path(&std::fs::canonicalize(root.path()).unwrap());
    assert!(
        r.screen
            .unwrap()
            .lines
            .join("\n")
            .contains(expected_root.to_str().unwrap())
    );
    send(
        &m,
        "b",
        second.terminal_id,
        "Write-Output ('ENV_' + $env:REACH_PTY_TEST)\r",
    )
    .await;
    screen(&m, "b", second.terminal_id, "ENV_isolated-b").await;
    assert!(m.read("b", args(json!({"id": pid(id)}))).await.is_err());
    let resized = m
        .send(
            "a",
            args(json!({"id": pid(id), "resize": {"rows": 32, "cols": 120}})),
        )
        .await
        .unwrap();
    assert!(resized.resized);
    send(
        &m,
        "a",
        id,
        "Write-Output ('SIZE_' + [Console]::WindowWidth + '_' + [Console]::WindowHeight)\r",
    )
    .await;
    let r = screen(&m, "a", id, "SIZE_120_32").await;
    assert_eq!(r.screen.unwrap().cols, 120);
    m.close("a", id).unwrap();
    closed(&m, id).await;
    assert!(
        m.send("a", args(json!({"id": pid(id), "key": "enter"})))
            .await
            .is_err()
    );
    m.close("b", second.terminal_id).unwrap();
}

#[tokio::test]
async fn windows_pty_interactive_keys_input_retry_gaps_idle_and_restart() {
    let root = tempfile::tempdir().unwrap();
    let limits = terminal::Limits {
        output_bytes: 256,
        idle: Duration::from_millis(100),
        retention: Duration::from_millis(50),
        ..Default::default()
    };
    let m = Terminals::with_limits(root.path(), limits).unwrap();
    let script = "[Console]::TreatControlCAsInput=$true; [Console]::WriteLine(('K'+'READY')); $key=[Console]::ReadKey($true); [Console]::WriteLine(('CODE_'+[int]$key.KeyChar)); Start-Sleep -Seconds 30";
    let r = m
        .create(
            "a",
            root.path(),
            args(json!({
                "pty": true,
                "program": "powershell.exe",
                "args": ["-NoLogo", "-NoProfile", "-Command", script]
            })),
        )
        .unwrap();
    let id = r.terminal_id;
    screen(&m, "a", id, "KREADY").await;
    let input_id = Uuid::new_v4();
    let input: terminal::ProcSendArgs =
        args(json!({"id": pid(id), "input_id": input_id, "key": "ctrl_c"}));
    let sent = m.send("a", input.clone()).await.unwrap();
    assert!(matches!(sent.delivery, Some(terminal::Delivery::Written)));
    // Idempotent retry with identical input_id succeeds without double-sending.
    let retry = m.send("a", input).await.unwrap();
    assert!(matches!(retry.delivery, Some(terminal::Delivery::Written)));
    screen(&m, "a", id, "CODE_3").await;
    let raw = m
        .read(
            "a",
            args(json!({"id": pid(id), "view": "both", "cursor": 0})),
        )
        .await
        .unwrap();
    let st = raw.stream.unwrap();
    assert!(st.end_cursor > 0);
    assert!(st.text.is_some());
    assert!(st.data_base64.is_none());
    let idle_deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        m.sweep();
        if matches!(
            m.list("a").first().map(|r| r.state),
            Some(State::IdleExpired | State::Exited | State::Closed)
        ) {
            break;
        }
        assert!(
            std::time::Instant::now() < idle_deadline,
            "terminal did not close after sweep"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    closed(&m, id).await;
    let expire_deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        m.sweep();
        if m.list("a")
            .first()
            .is_some_and(|r| r.state == State::IdleExpired && r.output_expired)
        {
            break;
        }
        assert!(
            std::time::Instant::now() < expire_deadline,
            "terminal did not transition to IdleExpired with output_expired"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(m.read("a", args(json!({"id": pid(id)}))).await.is_err());
    assert_eq!(m.list("a")[0].state, State::IdleExpired);
    m.shutdown();
    drop(m);
    let recovered = Terminals::open(root.path()).unwrap();
    assert_eq!(recovered.list("a")[0].state, State::IdleExpired);
    assert!(recovered.list("a")[0].output_expired);
}

#[tokio::test]
async fn windows_fullscreen_vt_and_output_overflow_are_readable_without_replaying_frames() {
    let root = tempfile::tempdir().unwrap();
    let m = Terminals::with_limits(
        root.path(),
        terminal::Limits {
            output_bytes: 512,
            ..Default::default()
        },
    )
    .unwrap();
    let script = "$e=[char]27; [Console]::Write(($e+'[?1049h'+$e+'[2J'+$e+'[H'+('FRAME_'+'READY'))); [Console]::ReadLine() | Out-Null; [Console]::Write(($e+'[?1049l')); [Console]::WriteLine(('x'*4096)); [Console]::WriteLine(('FINAL_'+'READY')); Start-Sleep -Seconds 30";
    let r = m
        .create(
            "a",
            root.path(),
            args(json!({
                "pty": true,
                "program": "powershell.exe",
                "args": ["-NoLogo", "-NoProfile", "-Command", script]
            })),
        )
        .unwrap();
    let id = r.terminal_id;
    let frame = screen(&m, "a", id, "FRAME_READY").await;
    assert!(frame.screen.as_ref().unwrap().alternate_screen, "{frame:?}");
    send(&m, "a", id, "\r").await;
    let final_frame = screen(&m, "a", id, "FINAL_READY").await;
    let snapshot = final_frame.screen.unwrap();
    assert!(!snapshot.alternate_screen);
    let same = m
        .read(
            "a",
            args(json!({"id": pid(id), "since_screen": snapshot.version})),
        )
        .await
        .unwrap();
    assert!(same.screen.is_none());
    let raw = m
        .read(
            "a",
            args(json!({"id": pid(id), "view": "stream", "cursor": 0, "limit": 100, "encoding": "base64"})),
        )
        .await
        .unwrap()
        .stream
        .unwrap();
    assert!(raw.gap.is_some());
    assert!(raw.has_more);
    assert!(raw.data_base64.is_some());
    assert!(raw.text.is_none());
    assert_eq!(raw.next_cursor, raw.oldest_cursor + 100);
    m.close("a", id).unwrap();
    closed(&m, id).await;
}

#[tokio::test]
async fn windows_pty_quota_bad_start_retention_and_descendants_are_bounded() {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };
    let root = tempfile::tempdir().unwrap();
    let m = Terminals::with_limits(
        root.path(),
        terminal::Limits {
            total: 1,
            per_owner: 1,
            retained: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let failed = m
        .create(
            "a",
            root.path(),
            args(json!({"pty": true, "program": "reach-does-not-exist.exe"})),
        )
        .unwrap();
    assert_eq!(failed.state, State::Interrupted);
    assert!(failed.error.is_some());
    assert!(
        m.create(
            "a",
            root.path(),
            args(json!({"pty": true, "env": {"bad=name": "x"}})),
        )
        .is_err()
    );
    let file = root.path().join("pid.txt");
    let script = format!(
        "$p=Start-Process -FilePath powershell.exe -ArgumentList '-NoLogo','-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 60' -WindowStyle Hidden -PassThru; Set-Content -LiteralPath '{}' -Value $p.Id; Write-Output ('CHILD_'+'READY'); Start-Sleep -Seconds 60",
        file.display()
    );
    let r = m
        .create(
            "a",
            root.path(),
            args(json!({
                "pty": true,
                "program": "powershell.exe",
                "args": ["-NoProfile", "-Command", script]
            })),
        )
        .unwrap();
    let id = r.terminal_id;
    assert_eq!(
        m.create("b", root.path(), args(json!({"pty": true})))
            .err()
            .unwrap()
            .code,
        crate::error::Code::CapacityExceeded
    );
    screen(&m, "a", id, "CHILD_READY").await;
    let pid_val: u32 = std::fs::read_to_string(&file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    m.close("a", id).unwrap();
    closed(&m, id).await;
    let alive = unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid_val);
        if h.is_null() {
            false
        } else {
            let mut code = 0;
            let ok = GetExitCodeProcess(h, &mut code);
            CloseHandle(h);
            ok != 0 && code == 259
        }
    };
    assert!(!alive, "PTY descendant survived close");
    m.sweep();
    assert!(
        m.list("a")
            .iter()
            .find(|r| r.terminal_id == failed.terminal_id)
            .unwrap()
            .output_expired
    );
    assert!(
        m.read("a", args(json!({"id": pid(failed.terminal_id)})))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn windows_pty_blocked_input_queue_reports_backpressure_and_close_releases_waiters() {
    let root = tempfile::tempdir().unwrap();
    let m = Terminals::open(root.path()).unwrap();
    let r = m
        .create(
            "a",
            root.path(),
            args(json!({
                "pty": true,
                "program": "powershell.exe",
                "args": ["-NoProfile", "-Command", "[Console]::WriteLine(('NO_'+'READ')); Start-Sleep -Seconds 60"]
            })),
        )
        .unwrap();
    let id = r.terminal_id;
    screen(&m, "a", id, "NO_READ").await;
    let mut calls = Vec::new();
    for _ in 0..64 {
        let m = m.clone();
        calls.push(tokio::spawn(async move {
            m.send(
                "a",
                args(json!({"id": pid(id), "input_id": Uuid::new_v4(), "text": "x".repeat(8000)})),
            )
            .await
        }));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let closer = m.clone();
    tokio::time::timeout(
        Duration::from_secs(8),
        tokio::task::spawn_blocking(move || closer.close("a", id)),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    closed(&m, id).await;
    let mut rejected = 0;
    for call in calls {
        let r = tokio::time::timeout(Duration::from_secs(8), call)
            .await
            .unwrap()
            .unwrap();
        match r {
            Err(e) => {
                assert!(matches!(
                    e.code,
                    crate::error::Code::CapacityExceeded | crate::error::Code::InvalidState
                ));
                rejected += 1;
            }
            Ok(r) => assert!(!matches!(r.delivery, Some(terminal::Delivery::Queued))),
        }
    }
    assert!(
        rejected > 0,
        "No backpressure was observed under a blocked PTY input flood"
    );
}

#[tokio::test]
async fn windows_pty_concurrent_open_close_never_resurrects_a_closed_session() {
    let root = tempfile::tempdir().unwrap();
    let m = Terminals::open(root.path()).unwrap();
    for _ in 0..3 {
        let id = Uuid::new_v4();
        let manager = m.clone();
        let cwd = root.path().to_owned();
        let opening = tokio::task::spawn_blocking(move || {
            manager.create("a", &cwd, args(json!({"pty": true, "operation_id": id})))
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        while !m.list("a").iter().any(|r| r.terminal_id == id) {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::task::yield_now().await;
        }
        let manager = m.clone();
        tokio::time::timeout(
            Duration::from_secs(8),
            tokio::task::spawn_blocking(move || manager.close("a", id)),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        opening.await.unwrap().unwrap();
        closed(&m, id).await;
        let retry = m
            .create(
                "a",
                root.path(),
                args(json!({"pty": true, "operation_id": id})),
            )
            .unwrap();
        assert!(!matches!(
            retry.state,
            State::Starting | State::Running | State::Closing
        ));
    }
}

#[tokio::test]
async fn windows_pty_screen_pagination_validates_version_even_when_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let m = Terminals::open(root.path()).unwrap();
    let r = m
        .create(
            "a",
            root.path(),
            args(json!({
                "pty": true,
                "program": "powershell.exe",
                "args": ["-NoProfile", "-Command", "[Console]::WriteLine(('PAGE_'+'READY')); Start-Sleep -Seconds 30"]
            })),
        )
        .unwrap();
    let id = r.terminal_id;
    let first = screen(&m, "a", id, "PAGE_READY").await.screen.unwrap();
    let next = m
        .read(
            "a",
            args(json!({"id": pid(id), "start_row": 1, "rows": 1, "since_screen": first.version, "expected_screen": first.version})),
        )
        .await
        .unwrap();
    assert_eq!(next.screen.unwrap().start_row, 1);
    let stale = m
        .read(
            "a",
            args(json!({"id": pid(id), "since_screen": first.version, "expected_screen": "incorrect"})),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(stale.code, crate::error::Code::Conflict);
    m.close("a", id).unwrap();
    closed(&m, id).await;
}

#[tokio::test]
async fn windows_pty_honors_configured_default_shell() {
    let root = tempfile::tempdir().unwrap();
    let m = Terminals::open_with_shell(root.path(), crate::ShellKind::Cmd).unwrap();
    let r = m
        .create("a", root.path(), args(json!({"pty": true})))
        .unwrap();
    assert_eq!(r.program, "cmd.exe");
    let id = r.terminal_id;
    send(&m, "a", id, "echo CMD_PTY_OK\r").await;
    screen(&m, "a", id, "CMD_PTY_OK").await;
    m.close("a", id).unwrap();
    closed(&m, id).await;
}

#[tokio::test]
async fn windows_pty_ctrl_combo_and_extended_keys_work() {
    let root = tempfile::tempdir().unwrap();
    let m = Terminals::open(root.path()).unwrap();
    let script = "[Console]::TreatControlCAsInput=$true; [Console]::WriteLine(('C'+'READY')); $key=[Console]::ReadKey($true); [Console]::WriteLine(('CTRL_'+[int]$key.KeyChar)); Start-Sleep -Seconds 30";
    let r = m
        .create(
            "a",
            root.path(),
            args(json!({
                "pty": true,
                "program": "powershell.exe",
                "args": ["-NoLogo", "-NoProfile", "-Command", script]
            })),
        )
        .unwrap();
    let id = r.terminal_id;
    screen(&m, "a", id, "CREADY").await;
    let sent = m
        .send("a", args(json!({"id": pid(id), "key": "ctrl+a"})))
        .await
        .unwrap();
    assert!(matches!(sent.delivery, Some(terminal::Delivery::Written)));
    screen(&m, "a", id, "CTRL_1").await;
    m.close("a", id).unwrap();
    closed(&m, id).await;
}

#[tokio::test]
async fn windows_pty_rejects_bracketed_paste_escape_and_runs_batch_safely() {
    let root = tempfile::tempdir().unwrap();
    let bat = root.path().join("echo_arg.cmd");
    std::fs::write(&bat, "@echo off\r\necho ARG=%1\r\n").unwrap();
    let m = Terminals::open(&root.path().join("state")).unwrap();

    // Batch file execution via ConPTY uses build_batch_command_line and prevents injection.
    let marker = root.path().join("injected.txt");
    let payload = format!("safe&echo pwned>{}", marker.display());
    let r = m
        .create(
            "a",
            root.path(),
            args(json!({"pty": true, "program": bat.to_str().unwrap(), "args": [payload]})),
        )
        .unwrap();
    closed(&m, r.terminal_id).await;
    assert!(!marker.exists(), "batch metacharacter injection executed");

    // Bracketed paste containing ESC[201~ must be rejected.
    let term = m
        .create(
            "a",
            root.path(),
            args(json!({
                "pty": true,
                "program": "powershell.exe",
                "args": ["-NoLogo", "-NoProfile", "-Command", "[Console]::WriteLine('PASTE_READY'); Start-Sleep -Seconds 30"]
            })),
        )
        .unwrap();
    screen(&m, "a", term.terminal_id, "PASTE_READY").await;
    let err = m
        .send(
            "a",
            args(json!({
                "id": pid(term.terminal_id),
                "text": "ok\u{001b}[201~injected",
                "paste": true
            })),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, crate::error::Code::InvalidArguments);
    m.close("a", term.terminal_id).unwrap();
    closed(&m, term.terminal_id).await;
}

#[tokio::test]
async fn windows_fast_exit_preserves_crash_output_for_piped_and_pty() {
    let root = tempfile::tempdir().unwrap();
    let m = Terminals::open(&root.path().join("state")).unwrap();

    // 1. Piped fast-exit (pty: false) with non-zero exit code preserves stderr/stdout immediately.
    let piped = m
        .create(
            "a",
            root.path(),
            args(json!({
                "pty": false,
                "argv": ["cmd.exe", "/d", "/s", "/c", "echo PIPED_CRASH_MSG 1>&2 & exit 1"]
            })),
        )
        .unwrap();
    let piped_initial_text = piped
        .stream
        .as_ref()
        .and_then(|s| s.text.as_deref())
        .unwrap_or("");
    closed(&m, piped.terminal_id).await;
    let piped_read = m
        .read(
            "a",
            args(json!({"id": pid(piped.terminal_id), "cursor": 0, "wait_ms": 2000})),
        )
        .await
        .unwrap();
    assert_eq!(piped_read.state, State::Exited);
    assert_eq!(piped_read.exit_code, Some(1));
    let piped_text = piped_read
        .stream
        .as_ref()
        .and_then(|s| s.text.as_deref())
        .unwrap_or("");
    assert!(
        piped_text.contains("PIPED_CRASH_MSG"),
        "expected piped crash error on proc_read (initial={piped_initial_text:?}, read={piped_text:?})"
    );
    if !piped.state.active() {
        assert!(
            piped_initial_text.contains("PIPED_CRASH_MSG"),
            "fast-exited proc_open must include drained crash output: {piped:?}"
        );
    }

    // 2. PTY fast-exit (pty: true) with non-zero exit code preserves screen/stream crash output.
    let pty = m
        .create(
            "a",
            root.path(),
            args(json!({
                "pty": true,
                "argv": ["cmd.exe", "/d", "/s", "/c", "echo PTY_CRASH_MSG 1>&2 & exit 1"]
            })),
        )
        .unwrap();
    closed(&m, pty.terminal_id).await;
    let pty_read = m
        .read(
            "a",
            args(json!({"id": pid(pty.terminal_id), "view": "both", "cursor": 0, "wait_ms": 2000})),
        )
        .await
        .unwrap();
    assert_eq!(pty_read.state, State::Exited);
    assert_eq!(pty_read.exit_code, Some(1));
    let screen_joined = pty_read
        .screen
        .as_ref()
        .map(|s| s.lines.join("\n"))
        .unwrap_or_default();
    let stream_text = pty_read
        .stream
        .as_ref()
        .and_then(|s| s.text.as_deref())
        .unwrap_or("");
    assert!(
        screen_joined.contains("PTY_CRASH_MSG") || stream_text.contains("PTY_CRASH_MSG"),
        "expected PTY crash error preserved on exit (screen={screen_joined:?}, stream={stream_text:?})"
    );
}

#[tokio::test]
async fn windows_conpty_newline_guardrail_live_and_telemetry() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg: crate::Config = serde_json::from_value(json!({
        "listen": "127.0.0.1:0",
        "auth_file": dir.path().join(".reach-state/auth.json"),
        "default_cwd": dir.path(),
        "state_dir": dir.path().join(".reach-state")
    }))
    .unwrap();
    cfg.state_dir = dir.path().join(".reach-state");
    cfg.default_cwd = dir.path().to_path_buf();
    let hand = crate::engine::Hand::open(cfg).unwrap();
    let p = crate::auth::Principal {
        credential_id: "cred-conpty".into(),
        id: "alice".into(),
        scopes: vec!["*".into()],
        path_mode: crate::auth::PathMode::Allow,
        roots: vec![dir.path().to_path_buf()],
        denied_paths: vec![],
        prompt_mode: None,
        request_prompt_mode: None,
        tool_surface: None,
        request_tool_surface: None,
        default_cwd: Some(dir.path().to_path_buf()),
        request_default_cwd: None,
    };

    let rewrites = || hand.audit.telemetry().snapshot().ergonomics.alias_rewrites;
    let base = rewrites();

    // 1. PTY (ConPTY): bare LF and CRLF in non-paste text normalize to CR and record 1 rewrite each.
    let open_reply = hand
        .execute_for(
            &p,
            "ProcOpen",
            json!({"pty": true, "argv": ["cmd.exe", "/d", "/q"]}),
        )
        .await
        .unwrap();
    let pty_id = serde_json::to_value(&open_reply).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let pty_uuid = crate::types::parse_proc_or_uuid(&pty_id).unwrap();

    let _ = hand
        .execute_for(
            &p,
            "ProcSend",
            json!({"id": pty_id, "text": "echo CONPTY_LF_OK\n"}),
        )
        .await
        .unwrap();
    assert_eq!(
        rewrites(),
        base + 1,
        "bare LF on Windows ConPTY must record 1 alias_rewrite"
    );
    screen(&hand.terminals, "alice", pty_uuid, "CONPTY_LF_OK").await;

    let _ = hand
        .execute_for(
            &p,
            "ProcSend",
            json!({"id": pty_id, "text": "echo CONPTY_CRLF_OK\r\n"}),
        )
        .await
        .unwrap();
    assert_eq!(
        rewrites(),
        base + 2,
        "CRLF on Windows ConPTY must record 1 alias_rewrite"
    );
    screen(&hand.terminals, "alice", pty_uuid, "CONPTY_CRLF_OK").await;

    // 2. CR-only, paste: true, and key: "ctrl+j" must NOT rewrite or bump alias_rewrites.
    let _ = hand
        .execute_for(
            &p,
            "ProcSend",
            json!({"id": pty_id, "text": "echo CONPTY_CR_OK\r"}),
        )
        .await
        .unwrap();
    assert_eq!(rewrites(), base + 2, "CR-only must not bump alias_rewrites");
    screen(&hand.terminals, "alice", pty_uuid, "CONPTY_CR_OK").await;

    let _ = hand
        .execute_for(
            &p,
            "ProcSend",
            json!({"id": pty_id, "text": "rem paste\r\nline2\n", "paste": true}),
        )
        .await
        .unwrap();
    assert_eq!(
        rewrites(),
        base + 2,
        "paste: true must never rewrite or bump alias_rewrites"
    );

    let _ = hand
        .execute_for(&p, "ProcSend", json!({"id": pty_id, "key": "ctrl+j"}))
        .await
        .unwrap();
    assert_eq!(
        rewrites(),
        base + 2,
        "key: ctrl+j must never rewrite or bump alias_rewrites"
    );

    let _ = hand.terminals.close("alice", pty_uuid);

    // 3. pty: false pipe must NEVER rewrite CRLF/LF and must preserve exact bytes on stdin.
    let pipe_open = hand
        .execute_for(
            &p,
            "ProcOpen",
            json!({
                "pty": false,
                "argv": [
                    "powershell.exe",
                    "-NoLogo",
                    "-NoProfile",
                    "-Command",
                    "$ms = New-Object IO.MemoryStream; [Console]::OpenStandardInput().CopyTo($ms); [Console]::Out.Write(([BitConverter]::ToString($ms.ToArray())))"
                ]
            }),
        )
        .await
        .unwrap();
    let pipe_id = serde_json::to_value(&pipe_open).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let pipe_send = hand
        .execute_for(
            &p,
            "ProcSend",
            json!({"id": pipe_id, "text": "A\r\nB\n", "eof": true, "wait_ms": 5000}),
        )
        .await
        .unwrap();
    assert_eq!(
        rewrites(),
        base + 2,
        "pty: false pipe must never bump alias_rewrites"
    );
    let pipe_val = serde_json::to_value(&pipe_send).unwrap();
    let hex_out = pipe_val["stream"]["text"].as_str().unwrap_or("");
    assert!(
        hex_out.contains("41-0D-0A-42-0A"),
        "pty: false stdin bytes must stay exact (A\r\nB\n -> 41-0D-0A-42-0A), got: {hex_out:?}"
    );
}
